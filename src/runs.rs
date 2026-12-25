//! An explicit end can publish one private, projected snapshot. Only authored fields and projected traffic reach the writer.
use std::collections::BTreeMap;
#[cfg(unix)]
use std::fs::File;
use std::io;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::PathBuf;
#[cfg(unix)]
use std::time::Instant;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::rules::{Action, Count, Match, Methods, Rule};
use crate::sessions::Session;

const LIMIT: u64 = 2_000_000_000;
#[cfg(unix)]
/// 30 days, in milliseconds.
const AGE: u64 = 2_592_000_000;
#[cfg(unix)]
const MAX_RUNS: usize = 1000;
/// How long a request waits for the store. An end waits longer: its session is gone, so giving up loses the run.
pub(crate) const WAIT: Duration = Duration::from_secs(2);
const END_WAIT: Duration = Duration::from_secs(30);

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
    /// An agent added it, over MCP. Runs from before 0.7 don't say.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    agent: bool,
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
    /// How far a request the app didn't wait for had got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reached: Option<crate::flows::Reached>,
    /// One-based position in rules, distinguishing re-armed IDs.
    rule: Option<usize>,
    duration_ms: u64,
    /// The phone's line was bad on purpose meanwhile. Runs from before 0.7 don't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network: Option<crate::network::Kind>,
    /// For a WebSocket that is over. No check sees its messages, so this alone shows that the app sent any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    websocket: Option<crate::flows::Talk>,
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
    /// Those of `total` that zesty read nothing of. Runs from before 0.5.2 don't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unread: Option<u64>,
    /// WebSockets over which the app sent something it was allowed to. No check sees that, so a `pass` says nothing of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    talked: Option<u64>,
    /// The requests during which the phone's line was bad on purpose. Runs from before 0.7 don't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on_bad_line: Option<u64>,
    /// For how many seconds of the run the phone's line was bad on purpose. Absent: never, or a run from before 0.7.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bad_line_secs: Option<u64>,
}

#[derive(Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SavedRun {
    header: RunHeader,
    rules: Vec<SavedRule>,
    checks: Vec<SavedCheck>,
    /// The newest 10,000; `header.total` counts them all. Last, so a file cut short doesn't end like a whole one.
    flows: Vec<SavedFlow>,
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
    Ok(hex::encode(crate::private::random::<16>()?))
}

impl Recording {
    pub fn start(place: &Place, label: Option<String>) -> io::Result<Self> {
        Store::open(place, true, WAIT)?;
        Ok(Self { id: random_id()?, label, rules: vec![] })
    }

    pub fn rule(&mut self, arm: u64, id: &str, rule: &Rule, matches: u64, hits: u64, disarmed: bool) {
        let (action, status) = match &rule.action {
            // A row of answers has no one status.
            Action::Respond(r) => ("respond", r.answer.status.filter(|_| r.sequence.is_empty())),
            Action::Fail(_) => ("fail", None),
            Action::Block(b) => ("block", b.status),
            Action::Pass(_) => ("pass", None),
            // Never where to: the address was not one of the things the tester is told is saved.
            Action::Forward(fw) => (if fw.to.is_some() { "reroute" } else { "forward" }, None),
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
            .map(|(e, count, agent)| SavedCheck {
                name: e.name.clone(),
                r#match: SavedMatch::new(&e.matcher, !e.body_keys.is_empty()),
                expected: e.count,
                within_ms: e.within_ms,
                count,
                passed: e.count.accepts(count),
                agent,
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
                    && !matches!(method.as_str(), "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "CONNECT" | "TRACE" | crate::engine::WEBSOCKET)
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
                    reached: f.reached,
                    duration_ms: f.duration_ms,
                    websocket: f.websocket,
                    network: f.network,
                    rule: f.arm.and_then(|a| positions.get(&a).copied()),
                }
            })
            .collect();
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
                total: session.flows.summary().total,
                unread: Some(session.flows.unread()),
                talked: Some(session.engine.talked),
                on_bad_line: Some(session.flows.summary().on_bad_line),
                bad_line_secs: session.flows.bad_line_secs(),
            },
            rules: self.rules,
            checks,
            flows,
        }
    }
}

impl SavedRun {
    pub(crate) fn save(mut self, place: &Place) -> RunReceipt {
        let state = Store::open(place, true, END_WAIT)
            .and_then(|store| {
                let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(io::Error::other)?.as_millis() as u64;
                store.publish(&mut self, now, LIMIT)
            })
            .unwrap_or(SaveState::Failed);
        RunReceipt { id: self.header.id, state, verdict: self.header.verdict }
    }
}

/// The folders below the user's home that lead to the runs.
const USUAL: [&str; 4] = if cfg!(target_os = "macos") { ["Library", "Application Support", "zesty", "runs"] } else { [".local", "share", "zesty", "runs"] };

/// Where the runs are kept.
#[derive(Debug, Clone)]
pub struct Place {
    root: PathBuf,
    below: &'static [&'static str],
}

impl Place {
    /// In the user's home, where the system keeps such things. All daemons without a folder of their own share it.
    pub fn usual(home: impl Into<PathBuf>) -> Self {
        Self { root: home.into(), below: &USUAL }
    }

    /// In a daemon's own folder (`FAULT_PROXY_HOME`).
    pub fn of_folder(folder: impl Into<PathBuf>) -> Self {
        Self { root: folder.into(), below: &["runs"] }
    }

    pub fn path(&self) -> PathBuf {
        self.root.join(self.below.iter().collect::<PathBuf>())
    }
}

#[cfg(unix)]
// Lock the opened directory itself. Every operation below uses that same descriptor and a single basename.
pub(crate) struct Store(File);

#[cfg(unix)]
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

/// Not on Windows yet: every step above goes by calls that it doesn't have. So there is none, and a session that is to save its run is refused.
#[cfg(windows)]
pub(crate) enum Store {}

#[cfg(windows)]
impl Store {
    pub fn open(_: &Place, _: bool, _: Duration) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn list(&self) -> io::Result<RunsReply> {
        match *self {}
    }

    pub fn show(&self, _: &str) -> io::Result<SavedRun> {
        match *self {}
    }

    pub fn delete(&self, _: &str) -> io::Result<DeletedRun> {
        match *self {}
    }

    fn publish(&self, _: &mut SavedRun, _: u64, _: u64) -> io::Result<SaveState> {
        match *self {}
    }
}

#[cfg(unix)]
impl Store {
    pub fn open(place: &Place, create: bool, wait: Duration) -> io::Result<Self> {
        Self::open_pausing(place, create, wait, || std::thread::sleep(Duration::from_millis(20)))
    }

    fn open_pausing(place: &Place, create: bool, wait: Duration, mut pause: impl FnMut()) -> io::Result<Self> {
        let start = Instant::now();
        let mut dir = Self::locate(place, create)?;
        loop {
            match dir.try_lock() {
                Ok(()) => {
                    // Moved away while we waited: a run written there would not be in the history. Start over.
                    let current = Self::locate(place, create)?;
                    let same = |d: &File| d.metadata().map(|m| (m.dev(), m.ino()));
                    if same(&dir)? == same(&current)? {
                        return Ok(Self(dir));
                    }
                    dir = current;
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(e),
                Err(_) if start.elapsed() >= wait => return Err(io::ErrorKind::TimedOut.into()),
                Err(_) => pause(),
            }
        }
    }

    fn locate(place: &Place, create: bool) -> io::Result<File> {
        let root = &place.root;
        let flags = OFlags::from_iter([OFlags::CLOEXEC, OFlags::DIRECTORY, OFlags::NOFOLLOW]);
        if !root.is_absolute() || root.components().skip(1).any(|part| !matches!(part, std::path::Component::Normal(_))) {
            return Err(invalid());
        }
        // The folder itself may be behind a link, as the system or its owner made it. Below it, none is followed.
        let mut dir = File::open(root)?;
        let uid = rustix::process::geteuid().as_raw();
        for &name in place.below {
            if create {
                match fs::mkdirat(&dir, name, Mode::RWXU) {
                    Ok(()) => dir.sync_all()?,
                    Err(rustix::io::Errno::EXIST) => (),
                    Err(e) => return Err(e.into()),
                }
            }
            dir = fs::openat(&dir, name, flags, Mode::empty())?.into();
            // Only our own two: the ones above are as the system made them (a umask of 002 is common on Linux).
            let m = dir.metadata()?;
            if matches!(name, "zesty" | "runs") && (m.uid() != uid || m.mode() & 0o077 != 0) {
                return Err(invalid());
            }
        }
        Ok(dir)
    }

    /// Opens a file of this folder: never through a link, and only one that nobody else can read or shares.
    fn private_file(&self, name: &str) -> io::Result<File> {
        let flags = OFlags::from_iter([OFlags::CLOEXEC, OFlags::NOFOLLOW, OFlags::NONBLOCK]);
        let file = File::from(fs::openat(&self.0, name, flags, Mode::empty())?);
        let m = file.metadata()?;
        if m.nlink() != 1 || m.mode() & 0o777 != 0o600 {
            return Err(invalid());
        }
        Ok(file)
    }

    /// The header and size, without reading the rest: the writer puts the header first and ends with the flows.
    fn header(&self, id: &str) -> io::Result<(RunHeader, u64)> {
        let file = self.private_file(&format!("{id}.json"))?;
        let mut start = Vec::new();
        (&file).take(4096).read_to_end(&mut start)?;
        let start = start.strip_prefix(b"{\"header\":").ok_or_else(invalid)?;
        let header = RunHeader::deserialize(&mut serde_json::Deserializer::from_slice(start)).map_err(|_| invalid())?;
        let len = file.metadata()?.len();
        let mut end = [0; 2];
        file.read_exact_at(&mut end, len - 2)?;
        // No run can follow the largest ordinal: one damaged number must not spoil the order of all the others.
        if header.id != id || header.version != 1 || header.ordinal == u64::MAX || &end != b"]}" {
            return Err(invalid());
        }
        Ok((header, len))
    }

    /// Whether `file` holds the beginning of run `id`, however little of it was written.
    fn is_stage(file: &File, id: &str) -> io::Result<bool> {
        let whole = format!("{{\"header\":{{\"id\":\"{id}\"");
        let mut start = Vec::new();
        file.take(whole.len() as u64).read_to_end(&mut start)?;
        Ok(whole.as_bytes().starts_with(&start))
    }

    /// The runs, oldest first, and how many files could not be read as one. We hold the lock, so a stage found here
    /// was abandoned: it is removed.
    fn entries(&self) -> io::Result<(Vec<(RunHeader, u64)>, usize)> {
        let mut entries = Vec::new();
        let mut skipped = 0;
        for entry in fs::Dir::read_from(&self.0)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().to_str() else {
                continue;
            };
            if let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) {
                match self.header(id) {
                    Ok(entry) => entries.push(entry),
                    Err(_) => skipped += 1,
                }
            } else if let Some(id) = name.strip_prefix(".writing-").filter(|id| valid_id(id))
                && self.private_file(name).and_then(|f| Self::is_stage(&f, id)).unwrap_or(false)
            {
                let _ = fs::unlinkat(&self.0, name, AtFlags::empty());
            }
        }
        entries.sort_by_key(|(h, _)| h.ordinal);
        Ok((entries, skipped))
    }

    pub fn list(&self) -> io::Result<RunsReply> {
        let (entries, skipped) = self.entries()?;
        Ok(RunsReply { runs: entries.into_iter().rev().map(|(h, _)| h).collect(), skipped })
    }

    pub fn show(&self, id: &str) -> io::Result<SavedRun> {
        self.header(id)?;
        let mut bytes = Vec::new();
        self.private_file(&format!("{id}.json"))?.read_to_end(&mut bytes)?;
        serde_json::from_slice(&bytes).map_err(|_| invalid())
    }

    /// By name alone, so a damaged run, or one from a newer version, can be removed too. Unlinking never follows a link.
    pub fn delete(&self, id: &str) -> io::Result<DeletedRun> {
        fs::unlinkat(&self.0, format!("{id}.json"), AtFlags::empty())?;
        self.0.sync_all()?;
        Ok(DeletedRun { deleted: id.into() })
    }

    fn publish(&self, run: &mut SavedRun, now: u64, limit: u64) -> io::Result<SaveState> {
        let (entries, _) = self.entries()?;
        run.header.ordinal = entries.last().map_or(0, |(h, _)| h.ordinal) + 1;
        run.header.saved_ms = now;
        let bytes = serde_json::to_vec(run)?;
        let name = format!("{}.json", run.header.id);
        let tmp = format!(".writing-{}", run.header.id);
        let flags = OFlags::from_iter([OFlags::WRONLY, OFlags::CREATE, OFlags::EXCL, OFlags::NOFOLLOW, OFlags::CLOEXEC]);
        let mut f = File::from(fs::openat(&self.0, &tmp, flags, Mode::from_raw_mode(0o600))?);
        let written = f.write_all(&bytes).and_then(|()| f.sync_all());
        written
            .and_then(|()| Ok(fs::renameat_with(&self.0, &tmp, &self.0, name, RenameFlags::NOREPLACE)?))
            .inspect_err(|_| {
                let _ = fs::unlinkat(&self.0, &tmp, AtFlags::empty());
            })?;
        if self.0.sync_all().is_err() {
            return Ok(SaveState::Uncertain);
        }
        // Only a committed save can evict evidence.
        let mut total = bytes.len() as u64 + entries.iter().map(|(_, size)| size).sum::<u64>();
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

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::fs as disk;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;

    fn run() -> SavedRun {
        let mut sessions = crate::sessions::Sessions::new(&Default::default(), 1, Instant::now()).unwrap();
        let s = sessions.get_mut("default").unwrap();
        Recording { id: random_id().unwrap(), rules: vec![], label: None }.finish(s)
    }

    #[test]
    fn what_was_not_read_is_counted_also_when_its_row_is_gone() {
        let mut sessions = crate::sessions::Sessions::new(&Default::default(), 1, Instant::now()).unwrap();
        let s = sessions.get_mut("default").unwrap();
        let flow = |outcome: &str, method: Option<&str>| crate::flows::NewFlow { host: "h.test".into(), outcome: outcome.into(), method: method.map(str::to_string), ..Default::default() };
        let counted = |s: &Session| {
            let run = Recording { id: random_id().unwrap(), rules: vec![], label: None }.finish(s);
            (run.header.total, run.header.unread, run.flows.len())
        };
        s.flows.record(flow("refused", None), Instant::now());
        for _ in 0..9_999 {
            s.flows.record(flow("tunnelled", None), Instant::now());
        }
        assert_eq!(counted(s), (10_000, Some(10_000), 10_000), "all rows are kept");
        s.flows.record(flow("tunnelled", None), Instant::now());
        assert_eq!(counted(s), (10_001, Some(10_001), 10_000), "the refused one's row is gone, and it was no request");
        s.flows.record(flow("refused", Some("GET")), Instant::now());
        assert_eq!(counted(s).1, Some(10_001), "a request that was refused had been read");
        s.flows.clear();
        s.flows.record(flow("refused", None), Instant::now());
        assert_eq!(counted(s), (1, Some(1), 1), "a reset begins again");
        s.flows.line_on(crate::network::Kind::Slow, Instant::now());
        s.flows.record(crate::flows::NewFlow { phone: true, ..flow("forwarded", Some("GET")) }, Instant::now());
        let run = Recording { id: random_id().unwrap(), rules: vec![], label: None }.finish(s);
        assert_eq!(run.header.bad_line_secs, Some(1));
        assert_eq!((run.header.on_bad_line, run.flows.iter().map(|f| f.network).collect::<Vec<_>>()), (Some(1), vec![None, Some(crate::network::Kind::Slow)]));
    }

    /// A temporary home, its open store and the store's folder.
    fn store() -> (tempfile::TempDir, PathBuf, Store, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().canonicalize().unwrap();
        let store = Store::open(&Place::usual(&home), true, WAIT).unwrap();
        let dir = home.join(if cfg!(target_os = "macos") { "Library/Application Support/zesty/runs" } else { ".local/share/zesty/runs" });
        (t, home, store, dir)
    }

    fn write(path: &Path, bytes: &[u8]) {
        disk::write(path, bytes).unwrap();
        disk::set_permissions(path, disk::Permissions::from_mode(0o600)).unwrap();
    }

    fn save(store: &Store, now: u64, limit: u64) -> String {
        let mut run = run();
        store.publish(&mut run, now, limit).unwrap();
        run.header.id
    }

    fn ids(store: &Store) -> Vec<String> {
        store.list().unwrap().runs.into_iter().map(|h| h.id).collect()
    }

    #[test]
    fn a_run_id_is_32_lowercase_hex_digits() {
        assert!(valid_id("0123456789abcdef0123456789abcdef"));
        for bad in ["", "..", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdef0", "0123456789ABCDEF0123456789abcdef", "0123456789abcdeg0123456789abcdef", "../3456789abcdef0123456789abcdef"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn the_oldest_runs_go_when_over_the_size_or_the_age_and_no_more_than_needed() {
        let (_t, _, store, _) = store();
        let a = save(&store, 100, LIMIT);
        let size = store.header(&a).unwrap().1;
        let b = save(&store, 100, size * 2);
        assert_eq!(ids(&store), [b.as_str(), &a], "exactly the limit fits; newest first");
        let c = save(&store, 100, size * 3 - 1);
        assert_eq!(ids(&store), [c.as_str(), &b]);
        let d = save(&store, 100, size * 2 - 1);
        assert_eq!(ids(&store), [d.as_str()], "one was not enough");
        let e = save(&store, 99 + AGE, LIMIT);
        assert_eq!(ids(&store), [e.as_str(), &d], "a millisecond short of 30 days");
        let f = save(&store, 100 + AGE, LIMIT);
        assert_eq!(ids(&store), [f.as_str(), &e]);
        let g = save(&store, 0, LIMIT);
        let h = save(&store, AGE, LIMIT);
        assert_eq!(ids(&store), [h.as_str(), &f, &e], "runs dated in the future don't keep an old one");
        assert!(store.show(&g).is_err());
    }

    #[test]
    fn a_thousand_runs_are_kept() {
        let (_t, _, store, dir) = store();
        for ordinal in 1..=1000 {
            let mut old = run();
            old.header.ordinal = ordinal;
            write(&dir.join(format!("{}.json", old.header.id)), &serde_json::to_vec(&old).unwrap());
        }
        save(&store, 1, LIMIT);
        let runs = store.list().unwrap().runs;
        assert_eq!((runs.len(), runs[0].ordinal, runs[999].ordinal), (1000, 1001, 2));
    }

    #[test]
    fn a_file_that_is_not_a_whole_run_is_skipped_blocks_nothing_and_can_be_deleted() {
        let (_t, _, store, dir) = store();
        let good = save(&store, 1, LIMIT);
        let whole = String::from_utf8(disk::read(dir.join(format!("{good}.json"))).unwrap()).unwrap();
        let bad = "0".repeat(32);
        let path = dir.join(format!("{bad}.json"));
        let named = whole.replace(&good, &bad);
        for text in ["{", "", &whole, &named.replace("\"version\":1", "\"version\":2"), &named.replace("\"ordinal\":1", &format!("\"ordinal\":{}", u64::MAX)), &named[..named.len() - 1]] {
            write(&path, text.as_bytes());
            let list = store.list().unwrap();
            assert_eq!((list.runs.len(), list.skipped), (1, 1), "{text}");
            assert!(store.show(&bad).is_err());
            store.delete(&bad).unwrap();
        }
        // Whole at both ends, not in between: listed, and still no obstacle to pruning.
        write(&path, named.replace("\"rules\":[", "\"rules\":[0").as_bytes());
        assert_eq!(ids(&store).len(), 2);
        assert!(store.show(&bad).is_err());
        let next = save(&store, 1 + AGE, LIMIT);
        assert_eq!(ids(&store), [next]);
    }

    #[test]
    fn links_and_files_others_can_read_are_refused_and_what_a_link_points_to_is_left_alone() {
        let (_t, home, store, dir) = store();
        let id = save(&store, 1, LIMIT);
        let (path, outside) = (dir.join(format!("{id}.json")), home.join("outside"));
        disk::rename(&path, &outside).unwrap();
        let shared = |p: &Path| disk::set_permissions(p, disk::Permissions::from_mode(0o644)).unwrap();
        let ways: [&dyn Fn(); 3] = [&|| symlink(&outside, &path).unwrap(), &|| disk::hard_link(&outside, &path).unwrap(), &|| {
            disk::copy(&outside, &path).unwrap();
            shared(&path);
        }];
        for way in ways {
            way();
            assert!(store.show(&id).is_err());
            assert_eq!(store.list().unwrap().skipped, 1);
            save(&store, 1 + AGE, LIMIT);
            store.delete(&id).unwrap();
            assert!(outside.is_file());
        }
        drop(store);
        let open = |home: &Path| Store::open(&Place::usual(home), true, WAIT).err().map(|e| e.kind());
        shared(&home.join("outside"));
        for folder in [dir.as_path(), dir.parent().unwrap()] {
            disk::set_permissions(folder, disk::Permissions::from_mode(0o750)).unwrap();
            assert_eq!(open(&home), Some(io::ErrorKind::InvalidData), "{}", folder.display());
            disk::set_permissions(folder, disk::Permissions::from_mode(0o700)).unwrap();
        }
        // What the system's umask made of the folders above is not ours to judge.
        disk::set_permissions(dir.ancestors().nth(2).unwrap(), disk::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(open(&home), None);
        assert_eq!(open(Path::new("relative")), Some(io::ErrorKind::InvalidData));
        assert_eq!(open(&home.join("../x")), Some(io::ErrorKind::InvalidData));
        // A home behind a link is common; a link in its place below that is not the system's.
        symlink(&home, home.join("link")).unwrap();
        assert_eq!(open(&home.join("link")), None);
        let runs = dir.with_file_name("moved");
        disk::rename(&dir, &runs).unwrap();
        symlink(&runs, &dir).unwrap();
        assert_eq!(open(&home), Some(io::ErrorKind::NotADirectory));
        // The same in a daemon's own folder.
        let own = |create| Store::open(&Place::of_folder(&home), create, WAIT).err().map(|e| e.kind());
        assert_eq!((own(false), own(true)), (Some(io::ErrorKind::NotFound), None));
        let there = home.join("runs");
        disk::set_permissions(&there, disk::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(own(true), Some(io::ErrorKind::InvalidData));
        disk::remove_dir(&there).unwrap();
        symlink(&runs, &there).unwrap();
        assert_eq!(own(true), Some(io::ErrorKind::NotADirectory));
    }

    #[test]
    fn a_failed_save_leaves_the_older_run_and_what_a_crash_left_is_cleaned_up() {
        let (_t, _, store, dir) = store();
        let mut first = run();
        store.publish(&mut first, 1, LIMIT).unwrap();
        let id = &first.header.id;
        let kept = disk::read(dir.join(format!("{id}.json"))).unwrap();
        let mut again = run();
        again.header.id = id.clone();
        assert!(store.publish(&mut again, 1 + AGE, LIMIT).is_err(), "never replaced");
        assert_eq!(disk::read(dir.join(format!("{id}.json"))).unwrap(), kept);
        assert_eq!(disk::read_dir(&dir).unwrap().count(), 1, "its own stage is gone");

        let stage = |id: &str| dir.join(format!(".writing-{id}"));
        for left in [&b""[..], b"{\"hea", &kept[..60], &kept] {
            write(&stage(id), left);
            assert_eq!(ids(&store).len(), 1, "a stage is not a run");
            assert!(!stage(id).exists());
        }
        let note = stage(&"1".repeat(32));
        write(&note, b"private note");
        write(&dir.join(".writing-note"), b"");
        store.list().unwrap();
        assert!(note.exists() && dir.join(".writing-note").exists(), "not ours");
    }

    #[test]
    fn a_run_is_saved_where_the_history_is_when_the_folder_was_moved_during_the_wait() {
        let (_t, home, held, dir) = store();
        let old = save(&held, 1, LIMIT);
        let mut held = Some(held);
        let away = home.join("away");
        let moved = Store::open_pausing(&Place::usual(&home), true, END_WAIT, || {
            // Once only: a process another test starts can hold a copy of the lock a moment longer.
            if let Some(held) = held.take() {
                disk::rename(&dir, &away).unwrap();
                drop(held);
            }
        });
        let new = save(&moved.unwrap(), 1, LIMIT);
        assert!(dir.join(format!("{new}.json")).is_file());
        assert_eq!(disk::read_dir(&away).unwrap().map(|e| e.unwrap().file_name()).collect::<Vec<_>>(), [format!("{old}.json").as_str()]);
    }

    #[test]
    fn one_at_a_time_and_a_busy_store_is_given_up_on() {
        let (_t, home, store, _) = store();
        let short = Duration::from_millis(200);
        let mut pauses = 0;
        let start = Instant::now();
        let slow = || {
            pauses += 1;
            std::thread::sleep(short / 2);
        };
        assert_eq!(Store::open_pausing(&Place::usual(&home), true, short, slow).err().map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
        assert!(start.elapsed() >= short && pauses <= 2, "by the clock, however long each pause takes: {pauses}");
        std::thread::scope(|scope| {
            let waiting: Vec<_> = (0..2).map(|_| scope.spawn(|| save(&Store::open(&Place::usual(&home), true, END_WAIT).unwrap(), 1, LIMIT))).collect();
            std::thread::sleep(short);
            drop(store);
            waiting.into_iter().for_each(|w| drop(w.join().unwrap()));
        });
        let runs = Store::open(&Place::usual(&home), false, WAIT).unwrap().list().unwrap().runs;
        assert_eq!(runs.iter().map(|h| h.ordinal).collect::<Vec<_>>(), [2, 1]);
    }
}
