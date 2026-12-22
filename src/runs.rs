//! An explicit end can publish one private, projected snapshot. Only authored fields and projected traffic reach the writer.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::rules::{Action, Count, Match, Methods, Rule};
use crate::sessions::Session;

const LIMIT: u64 = 2_000_000_000;
const AGE: u64 = 30 * 86_400_000;
const MAX_RUNS: usize = 1000;

#[derive(Debug)]
pub(crate) struct Recording {
    pub id: String,
    label: Option<String>,
    rules: Vec<SavedRule>,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct SavedMatch {
    host: Option<String>,
    path: Option<String>,
    path_regex: Option<String>,
    methods: Vec<String>,
    headers: bool,
    query: bool,
    body: bool,
}

impl SavedMatch {
    fn new(m: &Match, body_keys: bool) -> Self {
        Self {
            host: m.host.clone(),
            path: m.path.clone(),
            path_regex: m.path_regex.clone(),
            methods: match &m.method {
                None => vec![],
                Some(Methods::One(v)) => vec![v.clone()],
                Some(Methods::Many(v)) => v.clone(),
            },
            headers: !m.headers.is_empty(),
            query: !m.query.is_empty(),
            body: body_keys || !m.body.is_empty(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct SavedRule {
    #[serde(skip)]
    arm: u64,
    id: String,
    r#match: SavedMatch,
    action: String,
    status: Option<u16>,
    times: Option<u64>,
    after: u64,
    probability: Option<f64>,
    window_ms: Option<u64>,
    matches: u64,
    hits: u64,
    disarmed: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct SavedCheck {
    name: String,
    r#match: SavedMatch,
    expected: Count,
    within_ms: Option<u64>,
    count: u64,
    passed: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct SavedFlow {
    id: u64,
    at_ms: u64,
    host: String,
    port: Option<u16>,
    method: Option<String>,
    path: Option<String>,
    status: Option<u16>,
    outcome: String,
    /// One-based position in rules, distinguishing re-armed IDs.
    rule: Option<usize>,
    duration_ms: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct RunHeader {
    id: String,
    version: u8,
    label: Option<String>,
    started_ms: u64,
    daemon_version: String,
    saved_ms: u64,
    ordinal: u64,
    verdict: Option<Verdict>,
    total: u64,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SavedRun {
    header: RunHeader,
    rules: Vec<SavedRule>,
    checks: Vec<SavedCheck>,
    flows: Vec<SavedFlow>,
    evicted_flows: u64,
}

#[derive(Default, Serialize, JsonSchema)]
pub struct RunsReply {
    runs: Vec<RunHeader>,
    skipped: usize,
}

#[derive(Serialize, JsonSchema)]
pub struct DeletedRun {
    deleted: String,
}

#[derive(Serialize, Deserialize, JsonSchema, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum SaveState {
    Saved,
    Failed,
    Uncertain,
}

#[derive(Serialize, Deserialize, JsonSchema)]
pub struct RunReceipt {
    pub id: String,
    pub state: SaveState,
    pub verdict: Option<Verdict>,
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn random_id() -> io::Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(hex::encode(bytes))
}

impl Recording {
    pub fn start(label: Option<String>) -> io::Result<Self> {
        Store::current(true)?;
        Ok(Self { id: random_id()?, label, rules: vec![] })
    }

    pub fn rule(&mut self, arm: u64, id: &str, rule: &Rule, matches: u64, hits: u64, disarmed: bool) {
        let (action, status) = match &rule.action {
            Action::Respond(r) => ("respond", r.answer.status),
            Action::Fail(_) => ("fail", None),
            Action::Block(b) => ("block", b.status),
            Action::Pass(_) => ("pass", None),
            Action::Forward(_) => ("forward", None),
            Action::Throttle(_) => ("throttle", None),
        };
        self.rules.push(SavedRule {
            arm,
            id: id.to_owned(),
            r#match: SavedMatch::new(&rule.matcher, false),
            action: action.into(),
            status,
            times: rule.limits.times,
            after: rule.limits.after,
            probability: rule.limits.probability,
            window_ms: rule.limits.window_ms,
            matches,
            hits,
            disarmed,
        });
    }

    pub fn finish(mut self, session: &Session) -> SavedRun {
        let checks: Vec<_> = session
            .engine
            .checks()
            .map(|(e, count)| SavedCheck {
                name: e.name.clone(),
                r#match: SavedMatch::new(&e.matcher, !e.body_keys.is_empty()),
                expected: e.count,
                within_ms: e.within_ms,
                count,
                passed: e.count.accepts(count),
            })
            .collect();
        let verdict = if checks.is_empty() {
            None
        } else if checks.iter().all(|c| c.passed) {
            Some(Verdict::Pass)
        } else {
            Some(Verdict::Fail)
        };
        // Stable order preserves the engine's precedence, with removed rules last.
        self.rules.sort_by_key(|r| r.disarmed);
        let positions: BTreeMap<_, _> = self.rules.iter().enumerate().map(|(i, r)| (r.arm, i + 1)).collect();
        let mut hosts = BTreeMap::new();
        let mut paths = BTreeMap::new();
        let flows: Vec<_> = session
            .flows
            .list()
            .into_iter()
            .map(|mut f| {
                let next = hosts.len() + 1;
                f.host = format!("h{}.invalid", hosts.entry(std::mem::take(&mut f.host)).or_insert(next));
                if let Some(path) = &mut f.path {
                    let next = paths.len() + 1;
                    *path = format!("/p{}", paths.entry(std::mem::take(path)).or_insert(next));
                }
                if let Some(method) = &mut f.method
                    && !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE")
                {
                    *method = "OTHER".into();
                }
                SavedFlow {
                    id: f.id,
                    at_ms: f.at_ms,
                    host: f.host,
                    port: f.port,
                    method: f.method,
                    path: f.path,
                    status: f.status,
                    outcome: f.outcome,
                    duration_ms: f.duration_ms,
                    rule: f.arm.and_then(|a| positions.get(&a).copied()),
                }
            })
            .collect();
        let total = session.flows.summary().total;
        SavedRun {
            header: RunHeader {
                id: self.id,
                version: 1,
                label: self.label,
                started_ms: session.flows.started_unix_ms(),
                daemon_version: env!("CARGO_PKG_VERSION").into(),
                saved_ms: 0,
                ordinal: 0,
                verdict,
                total,
            },
            rules: self.rules,
            checks,
            evicted_flows: total - flows.len() as u64,
            flows,
        }
    }
}

impl SavedRun {
    pub(crate) fn save(mut self) -> RunReceipt {
        let state = Store::current(true)
            .and_then(|store| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_millis() as u64;
                store.publish(&mut self, now, LIMIT)
            })
            .unwrap_or(SaveState::Failed);
        RunReceipt { id: self.header.id, state, verdict: self.header.verdict }
    }
}

// Lock the opened directory itself. Every operation below uses that same descriptor and a single basename.
pub(crate) struct Store(File);

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl Store {
    pub fn current(create: bool) -> io::Result<Self> {
        let home = std::env::var_os("HOME").ok_or_else(invalid)?;
        Self::open(Path::new(&home), create)
    }

    fn open(home: &Path, create: bool) -> io::Result<Self> {
        let dir = Self::locate(home, create)?;
        let until = Instant::now() + Duration::from_secs(2);
        loop {
            match dir.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::Error(e)) => return Err(e),
                Err(_) if Instant::now() >= until => return Err(io::ErrorKind::TimedOut.into()),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        // The directory may have been moved while we waited.
        let current = Self::locate(home, false)?.metadata()?;
        let held = dir.metadata()?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(invalid());
        }
        Ok(Self(dir))
    }

    fn locate(home: &Path, create: bool) -> io::Result<File> {
        if !home.is_absolute() || home.parent().is_none() {
            return Err(invalid());
        }
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
        let mut dir = File::open("/")?;
        for component in home.components().skip(1) {
            let Component::Normal(name) = component else {
                return Err(invalid());
            };
            dir = fs::openat(&dir, name, flags, Mode::empty())?.into();
        }
        let uid = rustix::process::geteuid().as_raw();
        if dir.metadata()?.uid() != uid {
            return Err(invalid());
        }
        let base = if cfg!(target_os = "macos") { ["Library", "Application Support"] } else { [".local", "share"] };
        for name in base.into_iter().chain(["zesty", "runs"]) {
            if create {
                match fs::mkdirat(&dir, name, Mode::RWXU) {
                    Ok(()) => dir.sync_all()?,
                    Err(rustix::io::Errno::EXIST) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            dir = fs::openat(&dir, name, flags, Mode::empty())?.into();
            let m = dir.metadata()?;
            let forbidden = if matches!(name, "zesty" | "runs") { 0o077 } else { 0o022 };
            if m.uid() != uid || m.mode() & forbidden != 0 {
                return Err(invalid());
            }
        }
        Ok(dir)
    }

    fn private_file(&self, name: &str) -> io::Result<File> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = File::from(fs::openat(&self.0, name, flags, Mode::empty())?);
        let m = file.metadata()?;
        if !m.is_file() || m.nlink() != 1 || m.uid() != rustix::process::geteuid().as_raw() || m.mode() & 0o777 != 0o600 || m.len() > LIMIT {
            return Err(invalid());
        }
        Ok(file)
    }

    fn verify_name(&self, name: &str, file: &File) -> io::Result<()> {
        let m = fs::fstat(file)?;
        let current = fs::statat(&self.0, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if current.st_dev != m.st_dev || current.st_ino != m.st_ino || current.st_nlink != 1 {
            return Err(invalid());
        }
        Ok(())
    }

    fn read(&self, id: &str) -> io::Result<(SavedRun, File)> {
        if !valid_id(id) {
            return Err(invalid());
        }
        let file = self.private_file(&format!("{id}.json"))?;
        let mut bytes = Vec::new();
        (&file).take(file.metadata()?.len()).read_to_end(&mut bytes)?;
        let run: SavedRun = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if run.header.id != id || run.header.version != 1 {
            return Err(invalid());
        }
        Ok((run, file))
    }

    // The writer puts the bounded header first. Show and delete always validate the complete record.
    fn header(file: &File, id: &str) -> io::Result<(RunHeader, u64)> {
        let len = file.metadata()?.len();
        let mut bytes = Vec::new();
        file.take(4096).read_to_end(&mut bytes)?;
        let header = if len <= 4096 {
            serde_json::from_slice::<SavedRun>(&bytes).map_err(|_| invalid())?.header
        } else {
            // A killed or truncated write may still have a good header. The last field is always evicted_flows.
            let mut tail = [0; 48];
            file.read_exact_at(&mut tail, len - 48)?;
            if !tail.ends_with(b"}") || !tail.windows(16).any(|w| w == b"\"evicted_flows\":") {
                return Err(invalid());
            }
            let prefix = bytes.strip_prefix(b"{\"header\":").ok_or_else(invalid)?;
            RunHeader::deserialize(&mut serde_json::Deserializer::from_slice(prefix)).map_err(|_| invalid())?
        };
        if header.id != id || header.version != 1 || header.ordinal == u64::MAX {
            return Err(invalid());
        }
        Ok((header, len))
    }

    fn entries(&self, recover: bool) -> io::Result<(Vec<(RunHeader, u64)>, usize)> {
        let mut entries = Vec::new();
        let mut skipped = 0;
        for entry in fs::Dir::read_from(&self.0)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) {
                match self.private_file(name).and_then(|f| Self::header(&f, id)) {
                    Ok(entry) => entries.push(entry),
                    Err(_) => skipped += 1,
                }
            } else if recover
                && let Some(id) = name.strip_prefix(".writing-").filter(|id| valid_id(id))
                && let Ok(file) = self.private_file(name)
                && Self::header(&file, id).is_ok()
                && self.verify_name(name, &file).is_ok()
            {
                let _ = fs::unlinkat(&self.0, name, AtFlags::empty());
            }
        }
        entries.sort_by_key(|(h, _)| h.ordinal);
        Ok((entries, skipped))
    }

    pub fn list(&self) -> io::Result<RunsReply> {
        let (entries, skipped) = self.entries(false)?;
        Ok(RunsReply { runs: entries.into_iter().rev().map(|(h, _)| h).collect(), skipped })
    }

    pub fn show(&self, id: &str) -> io::Result<SavedRun> {
        self.read(id).map(|(r, _)| r)
    }

    pub fn delete(&self, id: &str) -> io::Result<DeletedRun> {
        let (_, file) = self.read(id)?;
        let name = format!("{id}.json");
        self.verify_name(&name, &file)?;
        fs::unlinkat(&self.0, name, AtFlags::empty())?;
        self.0.sync_all()?;
        Ok(DeletedRun { deleted: id.into() })
    }

    fn publish(&self, run: &mut SavedRun, now: u64, limit: u64) -> io::Result<SaveState> {
        if !valid_id(&run.header.id) {
            return Err(invalid());
        }
        let (entries, _) = self.entries(true)?;
        run.header.ordinal = entries.last().map_or(0, |(h, _)| h.ordinal).checked_add(1).ok_or_else(invalid)?;
        run.header.saved_ms = now;
        let bytes = serde_json::to_vec(run)?;
        if bytes.len() as u64 > limit {
            return Err(invalid());
        }
        let name = format!("{}.json", run.header.id);
        let tmp = format!(".writing-{}", run.header.id);
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut f = File::from(fs::openat(&self.0, &tmp, flags, Mode::RUSR | Mode::WUSR)?);
        let stage = || -> io::Result<()> {
            f.write_all(&bytes)?;
            f.sync_all()?;
            self.verify_name(&tmp, &f)?;
            if f.metadata()?.mode() & 0o777 != 0o600 {
                return Err(invalid());
            }
            fs::renameat_with(&self.0, &tmp, &self.0, name, RenameFlags::NOREPLACE)?;
            Ok(())
        };
        if let Err(e) = stage() {
            if self.verify_name(&tmp, &f).is_ok() {
                let _ = fs::unlinkat(&self.0, &tmp, AtFlags::empty());
            }
            return Err(e);
        }
        if self.0.sync_all().is_err() {
            return Ok(SaveState::Uncertain);
        }
        // Only a committed save can evict evidence.
        let mut total = entries.iter().fold(bytes.len() as u64, |n, (_, size)| n.saturating_add(*size));
        let mut count = entries.len() + 1;
        for (h, size) in entries {
            if (count > MAX_RUNS || total > limit || now.saturating_sub(h.saved_ms) >= AGE) && self.delete(&h.id).is_ok() {
                total -= size;
                count -= 1;
            }
        }
        Ok(SaveState::Saved)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs as disk;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn run() -> SavedRun {
        let mut sessions = crate::sessions::Sessions::new(&Default::default(), 1, Instant::now()).unwrap();
        let s = sessions.get_mut("default").unwrap();
        Recording { id: random_id().unwrap(), rules: vec![], label: None }.finish(s)
    }

    #[test]
    fn raw_values_and_captures_never_reach_the_serialized_record() {
        let mut sessions = crate::sessions::Sessions::new(&Default::default(), 1, Instant::now()).unwrap();
        let s = sessions.get_mut("default").unwrap();
        let id = s.flows.record(
            crate::flows::NewFlow {
                method: Some("CANARY".into()),
                host: "canary".into(),
                path: Some("/canary".into()),
                rule: Some("canary".into()),
                outcome: "forwarded".into(),
                ..Default::default()
            },
            Instant::now(),
        );
        s.flows.finish(id, 10, "forwarded", "forwarded");
        assert_eq!(s.flows.list()[0].receive_ms, Some(10));
        s.capture = Some(Default::default());
        s.captures.push(crate::capture::Captured {
            flow: id,
            host: "canary".into(),
            method: "GET".into(),
            path: "/canary".into(),
            status: 200,
            body: serde_json::json!({"innocent":"canary"}),
            redacted: vec![],
        });
        s.flows.record(crate::flows::NewFlow { host: "canary".into(), outcome: "tunnelled".into(), ..Default::default() }, Instant::now());
        let saved = Recording { id: random_id().unwrap(), label: None, rules: vec![] }.finish(s);
        let json = serde_json::to_value(&saved).unwrap();
        for field in ["change", "started", "arm", "receive_ms"] {
            assert!(json["flows"][0].get(field).is_none());
        }
        assert!(json.get("marks").is_none() && json.get("har").is_none());
        assert_eq!(saved.flows.len(), 2);
        assert!(!serde_json::to_string(&saved).unwrap().to_lowercase().contains("canary"));
    }

    #[test]
    fn retention_uses_commit_order_and_only_follows_a_successful_publish() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::open(&home.path().canonicalize().unwrap(), true).unwrap();
        let mut first = run();
        store.publish(&mut first, 100, LIMIT).unwrap();
        let size = store.read(&first.header.id).unwrap().1.metadata().unwrap().len();
        let mut second = run();
        store.publish(&mut second, 100, size * 2).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 2);
        let mut third = run();
        assert!(store.publish(&mut third, 100 + AGE, 1).is_err());
        assert!(store.publish(&mut first, 100 + AGE, LIMIT).is_err());
        assert_eq!(store.list().unwrap().runs.len(), 2);
        store.publish(&mut third, 100, size * 3 - 1).unwrap();
        assert!(store.show(&first.header.id).is_err());
        assert_eq!(store.list().unwrap().runs.len(), 2);
        store.publish(&mut run(), 99, LIMIT).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 3);
        store.publish(&mut run(), 99 + AGE, LIMIT).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 3);
        store.publish(&mut run(), 100 + AGE, LIMIT).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 2);
    }

    #[test]
    fn never_follows_links_or_deletes_an_unrecognized_file() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let base = home.join(if cfg!(target_os = "macos") { "Library/Application Support" } else { ".local/share" });
        let dir = base.join("zesty/runs");
        let other = home.join("outside");
        disk::create_dir_all(&base).unwrap();
        disk::create_dir(&other).unwrap();
        disk::set_permissions(&other, disk::Permissions::from_mode(0o700)).unwrap();
        symlink(&other, base.join("zesty")).unwrap();
        assert!(Store::open(&home, true).is_err());
        assert!(!other.join("runs").exists());
        disk::remove_file(base.join("zesty")).unwrap();
        disk::write(home.join(".git"), "gitdir: elsewhere").unwrap();
        let store = Store::open(&home, true).unwrap();
        let mut saved = run();
        store.publish(&mut saved, 1, LIMIT).unwrap();
        let id = &saved.header.id;
        let path = dir.join(format!("{id}.json"));
        let sentinel = other.join("sentinel");
        disk::rename(&path, &sentinel).unwrap();
        let content = disk::read(&sentinel).unwrap();
        for invalid in ["..", "a/b", "%2f", "", &"A".repeat(32), &format!("../{id}")] {
            assert!(!valid_id(invalid));
        }
        symlink(&sentinel, &path).unwrap();
        assert!(store.show(id).is_err());
        assert!(store.delete(id).is_err());
        assert_eq!(store.list().unwrap().skipped, 1);
        store.publish(&mut run(), AGE + 1, LIMIT).unwrap();
        disk::remove_file(&path).unwrap();
        disk::hard_link(&sentinel, &path).unwrap();
        assert!(store.show(id).is_err());
        assert!(store.delete(id).is_err());
        disk::remove_file(&path).unwrap();
        disk::copy(&sentinel, &path).unwrap();
        disk::set_permissions(&path, disk::Permissions::from_mode(0o644)).unwrap();
        assert!(store.delete(id).is_err());
        disk::set_permissions(&path, disk::Permissions::from_mode(0o600)).unwrap();
        disk::write(&path, b"{").unwrap();
        assert!(store.delete(id).is_err());
        disk::write(&path, serde_json::to_vec(&run()).unwrap()).unwrap();
        assert!(store.delete(id).is_err());
        assert_eq!(disk::read(&sentinel).unwrap(), content);
        drop(store);
        disk::set_permissions(&dir, disk::Permissions::from_mode(0o755)).unwrap();
        assert!(Store::open(&home, true).is_err());
    }

    #[test]
    fn publication_requires_a_generated_id() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::open(&t.path().canonicalize().unwrap(), true).unwrap();
        let mut saved = run();
        saved.header.id = "foreign".into();
        assert!(store.publish(&mut saved, 1, LIMIT).is_err());
    }

    #[test]
    fn a_future_run_does_not_protect_old_runs() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::open(&t.path().canonicalize().unwrap(), true).unwrap();
        store.publish(&mut run(), AGE + 1, LIMIT).unwrap();
        store.publish(&mut run(), 0, LIMIT).unwrap();
        store.publish(&mut run(), AGE, LIMIT).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 2);
    }

    #[test]
    fn skip_damaged_records_without_blocking_saves() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::open(&t.path().canonicalize().unwrap(), true).unwrap();
        let mut old = run();
        old.checks = (0..100)
            .map(|_| SavedCheck {
                within_ms: None,
                name: "long".repeat(20),
                r#match: SavedMatch::new(&Match::default(), false),
                expected: Count::Exactly(1),
                count: 0,
                passed: false,
            })
            .collect();
        store.publish(&mut old, 1, LIMIT).unwrap();
        assert_eq!(store.list().unwrap().runs.len(), 1);
        let name = format!("{}.json", old.header.id);
        let file = File::from(fs::openat(&store.0, &name, OFlags::WRONLY, Mode::empty()).unwrap());
        file.set_len(5000).unwrap();
        store.publish(&mut run(), AGE + 1, LIMIT).unwrap();
        let list = store.list().unwrap();
        assert_eq!(list.skipped, 1);
        assert_eq!(list.runs.len(), 1);
        assert_eq!(file.metadata().unwrap().nlink(), 1);
    }

    #[test]
    fn limit_history_even_for_small_runs() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::open(&t.path().canonicalize().unwrap(), true).unwrap();
        for ordinal in 1..=1000 {
            let mut old = run();
            old.header.ordinal = ordinal;
            let name = format!("{}.json", old.header.id);
            let f = File::from(fs::openat(&store.0, name, OFlags::CREATE | OFlags::WRONLY, Mode::RUSR | Mode::WUSR).unwrap());
            serde_json::to_writer(f, &old).unwrap();
        }
        store.publish(&mut run(), 1, LIMIT).unwrap();
        let list = store.list().unwrap();
        assert_eq!(list.runs.len(), 1000);
        assert_eq!(list.runs.last().unwrap().ordinal, 2);
    }

    #[test]
    fn bounded_wait_for_busy_store() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let store = Store::open(&home, true).unwrap();
        std::thread::scope(|scope| {
            let attempt = scope.spawn(|| Store::open(&home, true));
            std::thread::sleep(std::time::Duration::from_millis(2500));
            drop(store);
            assert_eq!(attempt.join().unwrap().err().map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        });
    }

    #[test]
    fn clean_abandoned_stages_only_while_locked_and_only_if_private() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let store = Store::open(&home, true).unwrap();
        let name = format!(".writing-{}", random_id().unwrap());
        let file = File::from(fs::openat(&store.0, &name, OFlags::CREATE | OFlags::WRONLY, Mode::RUSR | Mode::WUSR).unwrap());
        (&file).write_all(b"private note").unwrap();
        let abandoned = run();
        let stage = format!(".writing-{}", abandoned.header.id);
        let complete = File::from(fs::openat(&store.0, &stage, OFlags::CREATE | OFlags::WRONLY, Mode::RUSR | Mode::WUSR).unwrap());
        serde_json::to_writer(&complete, &abandoned).unwrap();
        let other = format!(".writing-{}", random_id().unwrap());
        fs::symlinkat("missing", &store.0, &other).unwrap();
        store.publish(&mut run(), 100, LIMIT).unwrap();
        assert_eq!(complete.metadata().unwrap().nlink(), 0);
        assert_eq!(file.metadata().unwrap().nlink(), 1);
        assert!(fs::statat(&store.0, &other, AtFlags::SYMLINK_NOFOLLOW).is_ok());
    }

    #[test]
    fn writers_serialize_and_unpublished_files_are_invisible() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().canonicalize().unwrap();
        let store = Store::open(&path, true).unwrap();
        let other = File::from(fs::openat(&store.0, ".", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap());
        assert!(matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        let tmp = File::from(fs::openat(&store.0, ".writing-interrupted", OFlags::CREATE | OFlags::WRONLY, Mode::RUSR | Mode::WUSR).unwrap());
        serde_json::to_writer(tmp, &run()).unwrap();
        assert!(store.list().unwrap().runs.is_empty());
        drop(store);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| Store::open(&path, true).unwrap().publish(&mut run(), 42, LIMIT).unwrap());
            }
        });
        let headers = Store::open(&path, true).unwrap().list().unwrap().runs;
        assert_eq!(headers.iter().map(|h| h.ordinal).collect::<Vec<_>>(), [2, 1]);
    }
}
