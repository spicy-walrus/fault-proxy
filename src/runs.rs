//! An explicit end can publish one private, projected snapshot. Raw session data never reaches the writer.
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::flows::Flow;
use crate::rules::{Action, Rule};
use crate::sessions::Session;

const LIMIT: u64 = 2_000_000_000;
const AGE: u64 = 30 * 86_400_000;
const MAX_EVENTS: usize = 10_000;

#[derive(Debug)]
pub(crate) struct Recording {
    pub id: String,
    rules: BTreeMap<u64, SavedRule>,
    marks: Vec<String>,
    dropped: usize,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
struct SavedRule {
    id: String,
    action: String,
    status: Option<u16>,
    times: Option<u64>,
    after: u64,
    probability: Option<f64>,
    window_ms: Option<u64>,
    match_fields: Vec<String>,
    matches: u64,
    hits: u64,
    disarmed: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct SavedCheck {
    count: u64,
    passed: bool,
}

#[derive(Serialize, Deserialize, JsonSchema)]
struct Omitted {
    evicted_flows: u64,
    rules_and_marks: usize,
    connection_only: usize,
    bodies: bool,
    identifiers: bool,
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
    marks: Vec<String>,
    checks: Vec<SavedCheck>,
    flows: Vec<Flow>,
    har: serde_json::Value,
    omitted: Omitted,
}

#[derive(Serialize, JsonSchema)]
pub struct RunsReply {
    runs: Vec<RunHeader>,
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
    RetentionPending,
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
    pub fn start() -> io::Result<Self> {
        Store::current()?;
        Ok(Self {
            id: random_id()?,
            rules: BTreeMap::new(),
            marks: Vec::new(),
            dropped: 0,
        })
    }

    pub fn mark(&mut self, mark: u64) {
        if self.marks.len() < MAX_EVENTS {
            self.marks.push(mark.to_string());
        } else {
            self.dropped += 1;
        }
    }

    pub fn rule(&mut self, arm: u64, rule: &Rule, matches: u64, hits: u64, disarmed: bool) {
        if self.rules.len() == MAX_EVENTS {
            self.dropped += 1;
            return;
        }
        let (action, status) = match &rule.action {
            Action::Respond(r) => ("respond", r.answer.status),
            Action::Fail(_) => ("fail", None),
            Action::Block(b) => ("block", b.status),
            Action::Pass(_) => ("pass", None),
            Action::Forward(_) => ("forward", None),
            Action::Throttle(_) => ("throttle", None),
        };
        let m = &rule.matcher;
        let match_fields = [
            ("host", m.host.is_some()),
            ("path", m.path.is_some()),
            ("method", m.method.is_some()),
            ("path_regex", m.path_regex.is_some()),
            ("body", !m.body.is_empty()),
            ("query", !m.query.is_empty()),
            ("headers", !m.headers.is_empty()),
        ]
        .into_iter()
        .filter(|(_, set)| *set)
        .map(|(key, _)| key.to_string())
        .collect();
        self.rules.insert(
            arm,
            SavedRule {
                id: String::new(),
                action: action.into(),
                status,
                times: rule.limits.times,
                after: rule.limits.after,
                probability: rule.limits.probability,
                window_ms: rule.limits.window_ms,
                match_fields,
                matches,
                hits,
                disarmed,
            },
        );
    }

    pub fn finish(mut self, session: &Session) -> SavedRun {
        let checks: Vec<_> = session
            .engine
            .verify()
            .into_iter()
            .map(|e| SavedCheck {
                count: e.count,
                passed: e.passed,
            })
            .collect();
        let verdict = if checks.is_empty() {
            None
        } else if checks.iter().all(|c| c.passed) {
            Some(Verdict::Pass)
        } else {
            Some(Verdict::Fail)
        };
        for (i, r) in self.rules.values_mut().enumerate() {
            r.id = format!("r{}", i + 1);
        }
        let mut hosts = BTreeMap::new();
        let mut paths = BTreeMap::new();
        let mut flows = session.flows.list();
        for f in &mut flows {
            let next = hosts.len() + 1;
            f.host = format!("h{}.invalid", hosts.entry(std::mem::take(&mut f.host)).or_insert(next));
            if let Some(path) = &mut f.path {
                let next = paths.len() + 1;
                *path = format!("/p{}", paths.entry(std::mem::take(path)).or_insert(next));
            }
            if let Some(method) = &mut f.method
                && !matches!(
                    method.as_str(),
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE"
                )
            {
                *method = "OTHER".into();
            }
            f.rule = f.arm.and_then(|arm| self.rules.get(&arm)).map(|r| r.id.clone());
        }
        let total = session.flows.summary().total;
        let har = crate::har::build(&flows, session.flows.started_unix_ms(), &Default::default(), &[], true);
        let omitted = Omitted {
            evicted_flows: total - flows.len() as u64,
            rules_and_marks: self.dropped,
            connection_only: flows.iter().filter(|f| f.method.is_none() || f.path.is_none()).count(),
            bodies: true,
            identifiers: true,
        };
        SavedRun {
            header: RunHeader {
                id: self.id,
                version: 1,
                saved_ms: 0,
                ordinal: 0,
                verdict,
                total,
            },
            rules: self.rules.into_values().collect(),
            marks: self.marks,
            checks,
            flows,
            har,
            omitted,
        }
    }
}

impl SavedRun {
    pub(crate) fn save(mut self) -> RunReceipt {
        let state = Store::current()
            .and_then(|store| {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(io::Error::other)?
                    .as_millis() as u64;
                store.publish(&mut self, now, LIMIT)
            })
            .unwrap_or(SaveState::Failed);
        RunReceipt {
            id: self.header.id,
            state,
            verdict: self.header.verdict,
        }
    }
}

// Lock the opened directory itself. Every operation below uses that same descriptor and a single basename.
pub(crate) struct Store(File, std::path::PathBuf);

fn invalid() -> io::Error {
    io::Error::other("unsafe or invalid saved run")
}

fn outside_repo(dir: &File) -> io::Result<()> {
    match fs::statat(dir, ".git", AtFlags::SYMLINK_NOFOLLOW) {
        Err(rustix::io::Errno::NOENT) => Ok(()),
        _ => Err(invalid()),
    }
}

impl Store {
    pub fn current() -> io::Result<Self> {
        let home = std::env::var_os("HOME").ok_or_else(invalid)?;
        Self::open(Path::new(&home))
    }

    fn open(home: &Path) -> io::Result<Self> {
        let dir = Self::locate(home, true)?;
        dir.lock()?;
        let store = Self(dir, home.to_owned());
        store.verify_root()?;
        Ok(store)
    }

    // A descriptor pins the directory even if it is moved elsewhere while we wait for the lock.
    fn verify_root(&self) -> io::Result<()> {
        let current = Self::locate(&self.1, false)?.metadata()?;
        let held = self.0.metadata()?;
        if current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(invalid());
        }
        Ok(())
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
            outside_repo(&dir)?;
        }
        let uid = rustix::process::geteuid().as_raw();
        if dir.metadata()?.uid() != uid {
            return Err(invalid());
        }
        let base = if cfg!(target_os = "macos") {
            ["Library", "Application Support"]
        } else {
            [".local", "share"]
        };
        for name in base.into_iter().chain(["zesty", "runs"]) {
            if create {
                match fs::mkdirat(&dir, name, Mode::RWXU) {
                    Ok(()) => dir.sync_all()?,
                    Err(rustix::io::Errno::EXIST) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            dir = fs::openat(&dir, name, flags, Mode::empty())?.into();
            outside_repo(&dir)?;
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
        if !m.is_file()
            || m.nlink() != 1
            || m.uid() != rustix::process::geteuid().as_raw()
            || m.mode() & 0o777 != 0o600
            || m.len() > LIMIT
        {
            return Err(invalid());
        }
        Ok(file)
    }

    fn verify_name(&self, name: &str, file: &File) -> io::Result<()> {
        self.verify_root()?;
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
        if run.header.id != id || run.header.version != 1 || run.har["log"]["_shared"] != true {
            return Err(invalid());
        }
        Ok((run, file))
    }

    fn entries(&self, recover: bool) -> io::Result<Vec<(RunHeader, u64)>> {
        let mut entries = Vec::new();
        for entry in fs::Dir::read_from(&self.0)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else { continue };
            if recover
                && name.strip_prefix(".writing-").is_some_and(valid_id)
                && let Ok(file) = self.private_file(name)
            {
                self.verify_name(name, &file)?;
                fs::unlinkat(&self.0, name, AtFlags::empty())?;
            }
            let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) else {
                continue;
            };
            let (run, file) = self.read(id)?;
            entries.push((run.header, file.metadata()?.len()));
        }
        entries.sort_by_key(|(h, _)| h.ordinal);
        Ok(entries)
    }

    pub fn list(&self) -> io::Result<RunsReply> {
        Ok(RunsReply {
            runs: self.entries(false)?.into_iter().rev().map(|(h, _)| h).collect(),
        })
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
        let entries = self.entries(true)?;
        run.header.ordinal = entries
            .last()
            .map_or(0, |(h, _)| h.ordinal)
            .checked_add(1)
            .ok_or_else(invalid)?;
        run.header.saved_ms = now;
        let bytes = serde_json::to_vec(run)?;
        if bytes.len() as u64 > limit {
            return Err(invalid());
        }
        let name = format!("{}.json", run.header.id);
        let tmp = format!(".writing-{}", random_id()?);
        let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        self.verify_root()?;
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
        // Only a committed save can evict evidence. A backward jump suspends age eviction.
        let mut total = entries
            .iter()
            .fold(bytes.len() as u64, |n, (_, size)| n.saturating_add(*size));
        let clock_ok = entries.iter().all(|(h, _)| h.saved_ms <= now);
        for (h, size) in entries {
            if total > limit || (clock_ok && now.saturating_sub(h.saved_ms) >= AGE) {
                if self.delete(&h.id).is_err() {
                    return Ok(SaveState::RetentionPending);
                }
                total -= size;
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
    use std::time::Instant;

    fn run() -> SavedRun {
        let mut sessions = crate::sessions::Sessions::new(&Default::default(), 1, Instant::now()).unwrap();
        let s = sessions.get_mut("default").unwrap();
        Recording {
            id: random_id().unwrap(),
            rules: BTreeMap::new(),
            marks: vec![],
            dropped: 0,
        }
        .finish(s)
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
        s.flows.record(
            crate::flows::NewFlow {
                host: "canary".into(),
                outcome: "tunnelled".into(),
                ..Default::default()
            },
            Instant::now(),
        );
        let mut rec = Recording {
            id: random_id().unwrap(),
            rules: BTreeMap::new(),
            marks: vec![],
            dropped: 0,
        };
        for i in 0..=MAX_EVENTS {
            rec.mark(i as u64);
        }
        let saved = rec.finish(s);
        assert_eq!(saved.omitted.rules_and_marks, 1);
        assert_eq!(saved.omitted.connection_only, 1);
        assert_eq!(saved.har["log"]["entries"].as_array().unwrap().len(), 1);
        assert_eq!(saved.har["log"]["_shared"], true);
        assert!(!serde_json::to_string(&saved).unwrap().to_lowercase().contains("canary"));
    }

    #[test]
    fn retention_uses_commit_order_and_only_follows_a_successful_publish() {
        let home = tempfile::tempdir().unwrap();
        let store = Store::open(&home.path().canonicalize().unwrap()).unwrap();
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
        let base = home.join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else {
            ".local/share"
        });
        let dir = base.join("zesty/runs");
        let other = home.join("outside");
        disk::create_dir_all(&base).unwrap();
        disk::create_dir(&other).unwrap();
        disk::set_permissions(&other, disk::Permissions::from_mode(0o700)).unwrap();
        symlink(&other, base.join("zesty")).unwrap();
        assert!(Store::open(&home).is_err());
        assert!(!other.join("runs").exists());
        disk::remove_file(base.join("zesty")).unwrap();
        disk::write(home.join(".git"), "gitdir: elsewhere").unwrap();
        assert!(Store::open(&home).is_err());
        disk::remove_file(home.join(".git")).unwrap();
        let store = Store::open(&home).unwrap();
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
        assert!(store.publish(&mut run(), AGE + 1, LIMIT).is_err());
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
        assert!(Store::open(&home).is_err());
    }

    #[test]
    fn publication_requires_a_generated_id() {
        let t = tempfile::tempdir().unwrap();
        let store = Store::open(&t.path().canonicalize().unwrap()).unwrap();
        let mut saved = run();
        saved.header.id = "foreign".into();
        assert!(store.publish(&mut saved, 1, LIMIT).is_err());
    }

    #[test]
    fn a_moved_store_is_no_longer_a_deletion_target() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let store = Store::open(&home).unwrap();
        let mut saved = run();
        store.publish(&mut saved, 1, LIMIT).unwrap();
        let dir = home.join(if cfg!(target_os = "macos") {
            "Library/Application Support/zesty/runs"
        } else {
            ".local/share/zesty/runs"
        });
        let moved = home.join("moved");
        disk::rename(&dir, &moved).unwrap();
        disk::create_dir(&dir).unwrap();
        disk::set_permissions(&dir, disk::Permissions::from_mode(0o700)).unwrap();
        assert!(store.delete(&saved.header.id).is_err());
        assert!(moved.join(format!("{}.json", saved.header.id)).is_file());
    }

    #[test]
    fn clean_abandoned_stages_only_while_locked_and_only_if_private() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let store = Store::open(&home).unwrap();
        let name = format!(".writing-{}", random_id().unwrap());
        let file = File::from(fs::openat(&store.0, &name, OFlags::CREATE | OFlags::WRONLY, Mode::RUSR | Mode::WUSR).unwrap());
        let other = format!(".writing-{}", random_id().unwrap());
        fs::symlinkat("missing", &store.0, &other).unwrap();
        store.publish(&mut run(), 100, LIMIT).unwrap();
        assert_eq!(file.metadata().unwrap().nlink(), 0);
        assert!(fs::statat(&store.0, &other, AtFlags::SYMLINK_NOFOLLOW).is_ok());
    }

    #[test]
    fn writers_serialize_and_unpublished_files_are_invisible() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().canonicalize().unwrap();
        let store = Store::open(&path).unwrap();
        let other = File::from(fs::openat(&store.0, ".", OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap());
        assert!(matches!(other.try_lock(), Err(std::fs::TryLockError::WouldBlock)));
        let tmp = File::from(
            fs::openat(
                &store.0,
                ".writing-interrupted",
                OFlags::CREATE | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .unwrap(),
        );
        serde_json::to_writer(tmp, &run()).unwrap();
        assert!(store.list().unwrap().runs.is_empty());
        drop(store);
        std::thread::scope(|scope| {
            for _ in 0..2 {
                scope.spawn(|| Store::open(&path).unwrap().publish(&mut run(), 42, LIMIT).unwrap());
            }
        });
        let headers = Store::open(&path).unwrap().list().unwrap().runs;
        assert_eq!(headers.iter().map(|h| h.ordinal).collect::<Vec<_>>(), [2, 1]);
    }
}
