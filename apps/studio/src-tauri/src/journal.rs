//! What this copy of the app armed and hasn't taken back, kept on disk so that the next opening can undo it after a crash.
//!
//! Each copy has a file of its own and holds its lock while it runs. The system lets go of the lock when the copy ends,
//! however it ends, so a file that can be locked was left behind, and one that can't belongs to a copy that is still open.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

use crate::Wanted;

/// One rule armed here.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Entry {
    /// The daemon it was armed in.
    pub control: SocketAddr,
    pub session: String,
    pub id: String,
    /// From the daemon's own reply. A line without one, by an earlier version, is passed over: the rule can't be told from another with its id.
    pub arm: u64,
    /// The request it was made from.
    pub flow: u64,
    pub wanted: Wanted,
}

/// A session that this copy of the app asked to keep its answers, to be turned off again.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
pub struct Kept {
    pub control: SocketAddr,
    pub session: String,
    /// What the daemon gave for it, to give back when done. None until it has answered.
    pub turn: Option<u64>,
}

/// Lines are only ever added, so a crash can spoil no more than the last one.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Line {
    Armed(Entry),
    Gone(String),
    Keeping(Kept),
    NotKeeping(Kept),
}

#[derive(Default)]
pub struct Journal {
    /// None: nothing can be written there. Closing the app still undoes its faults, a crash doesn't.
    file: Option<(File, PathBuf)>,
    pub entries: Vec<Entry>,
    pub kept: Vec<Kept>,
}

impl Journal {
    /// This copy's journal, with what copies that are gone left behind.
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let private = |path: &Path| OpenOptions::new().read(true).append(true).create(true).mode(0o600).open(path);
        // One copy at a time, or one could take over a file that another has made and not locked yet.
        let turn = private(&dir.join("opening"))?;
        turn.lock()?;
        let mut left = Vec::new();
        let mut journal = Self::default();
        for path in std::fs::read_dir(dir)?.filter_map(|e| Some(e.ok()?.path())).filter(|p| p.extension().is_some_and(|x| x == "jsonl")) {
            let mut file = private(&path)?;
            if file.try_lock().is_ok() {
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                for line in bytes.split(|b| *b == b'\n').filter_map(|l| serde_json::from_slice(l).ok()) {
                    journal.keep(line);
                }
                left.push(path);
            }
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros();
        let path = dir.join(format!("{}-{now}.jsonl", std::process::id()));
        let file = private(&path)?;
        file.lock()?;
        journal.file = Some((file, path));
        for entry in journal.entries.clone() {
            journal.write(&Line::Armed(entry))?;
        }
        for kept in journal.kept.clone() {
            journal.write(&Line::Keeping(kept))?;
        }
        for path in left {
            std::fs::remove_file(path)?;
        }
        Ok(journal)
    }

    fn keep(&mut self, line: Line) {
        match line {
            Line::Armed(entry) => {
                self.entries.retain(|e| e.id != entry.id);
                self.entries.push(entry);
            }
            Line::Gone(id) => self.entries.retain(|e| e.id != id),
            Line::Keeping(kept) => {
                self.kept.retain(|k| (k.control, &k.session) != (kept.control, &kept.session));
                self.kept.push(kept);
            }
            Line::NotKeeping(kept) => self.kept.retain(|k| (k.control, &k.session) != (kept.control, &kept.session)),
        }
    }

    fn write(&mut self, line: &Line) -> std::io::Result<()> {
        let Some((file, _)) = &mut self.file else { return Ok(()) };
        file.write_all(format!("{}\n", serde_json::to_string(line)?).as_bytes())
    }

    /// A line that can't be written is no reason not to arm or undo: this copy still knows.
    fn add(&mut self, line: Line) {
        let _ = self.write(&line);
        self.keep(line);
    }

    /// It is armed. One already there is replaced.
    pub fn armed(&mut self, entry: Entry) {
        self.add(Line::Armed(entry));
    }

    /// It is not armed any more.
    pub fn gone(&mut self, id: &str) {
        self.add(Line::Gone(id.into()));
    }

    /// The session keeps its answers because this copy asked for it.
    pub fn keeping(&mut self, kept: Kept) {
        self.add(Line::Keeping(kept));
    }

    pub fn not_keeping(&mut self, kept: Kept) {
        self.add(Line::NotKeeping(kept));
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        let Some((file, path)) = self.file.take() else { return };
        if self.entries.is_empty() && self.kept.is_empty() {
            let _ = std::fs::remove_file(path);
        }
        // A program that is being started right now has the file too, for a moment, and closing it here wouldn't free it.
        let _ = file.unlock();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::Fault;

    fn entry(id: &str, arm: u64) -> Entry {
        let wanted = Wanted { host: "api.example.com".into(), method: "GET".into(), path: "/v1/bills".into(), fault: Fault::Error { status: 503 }, once: true };
        Entry { control: "127.0.0.1:8790".parse().unwrap(), session: "phone".into(), id: id.into(), arm, flow: 3, wanted }
    }

    /// A folder of its own, removed afterwards.
    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("zesty-studio-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            Self(dir)
        }
        fn files(&self) -> Vec<PathBuf> {
            std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some()).collect()
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_next_opening_finds_what_was_left_and_only_that() {
        let dir = Dir::new("left");
        let mut first = Journal::open(&dir.0).unwrap();
        first.armed(entry("studio-1", 7));
        first.armed(entry("studio-2", 8));
        first.gone("studio-2");
        drop(first);
        assert_eq!(Journal::open(&dir.0).unwrap().entries, [entry("studio-1", 7)]);
        // It was taken over, not copied, and is still there for the opening after that.
        assert_eq!(dir.files().len(), 1);
        assert_eq!(Journal::open(&dir.0).unwrap().entries, [entry("studio-1", 7)]);
    }

    #[test]
    fn a_session_that_was_asked_to_keep_answers_is_found_again_too() {
        let dir = Dir::new("kept");
        let kept = |session: &str, turn| Kept { control: "127.0.0.1:8790".parse().unwrap(), session: session.into(), turn };
        let mut first = Journal::open(&dir.0).unwrap();
        first.keeping(kept("phone", None));
        first.keeping(kept("phone", Some(1)));
        first.keeping(kept("tablet", Some(2)));
        first.not_keeping(kept("tablet", None));
        drop(first);
        let mut next = Journal::open(&dir.0).unwrap();
        assert_eq!((next.kept.clone(), dir.files().len()), (vec![kept("phone", Some(1))], 1));
        next.not_keeping(kept("phone", Some(1)));
        drop(next);
        assert_eq!(dir.files().len(), 0);
    }

    #[test]
    fn a_copy_that_is_still_open_keeps_its_own() {
        let dir = Dir::new("open");
        let mut first = Journal::open(&dir.0).unwrap();
        first.armed(entry("studio-1", 7));
        let second = Journal::open(&dir.0).unwrap();
        assert_eq!(second.entries, []);
        assert_eq!(dir.files().len(), 2);
        drop(second);
        // As a program has it that is being started at that moment.
        let _child = first.file.as_ref().unwrap().0.try_clone().unwrap();
        drop(first);
        assert_eq!(Journal::open(&dir.0).unwrap().entries.len(), 1);
    }

    #[test]
    fn a_line_cut_short_by_a_crash_spoils_nothing_else() {
        let dir = Dir::new("cut");
        let mut first = Journal::open(&dir.0).unwrap();
        first.armed(entry("studio-1", 7));
        let (file, _) = first.file.as_mut().unwrap();
        // And one without an arm, as an earlier version wrote it.
        let unknown = serde_json::to_string(&Line::Armed(entry("studio-2", 8))).unwrap().replace("\"arm\":8", "\"arm\":null");
        file.write_all(format!("{unknown}\n{{\"armed\":{{\"control\":\"127.0").as_bytes()).unwrap();
        drop(first);
        assert_eq!(Journal::open(&dir.0).unwrap().entries, [entry("studio-1", 7)]);
    }

    #[test]
    fn nothing_is_left_on_disk_when_all_was_undone_and_what_is_there_is_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = Dir::new("private");
        let mut journal = Journal::open(&dir.0).unwrap();
        journal.armed(entry("studio-1", 7));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(&dir.0), mode(&dir.files()[0])), (0o700, 0o600));
        journal.gone("studio-1");
        drop(journal);
        assert_eq!(dir.files(), Vec::<PathBuf>::new());
    }

    #[test]
    fn without_a_folder_it_still_knows_its_own() {
        let mut journal = Journal::default();
        journal.armed(entry("studio-1", 7));
        assert_eq!(journal.entries.len(), 1);
    }
}
