//! What agents may do over MCP that only a person can allow. Off until a person turns it on, and it stays as it was set. A file each in the
//! settings folder, so that the app, the command line and the daemon see the same.

use std::path::Path;

use anyhow::{Context as _, Result, ensure};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum May {
    /// Let writes through to the real API: give a session leave, or undo what holds one back.
    AllowWrites,
    /// Read the values in the app's answers. They leave this computer with it, for whoever runs the agent.
    ReadAnswers,
    /// Make a phone's line bad. What the phone's other apps send again can arrive twice then, such as a payment, on hosts that nobody reads.
    SlowPhones,
}

impl May {
    fn file(self) -> &'static str {
        match self {
            Self::AllowWrites => "agents-may-let-writes-through",
            Self::ReadAnswers => "agents-may-read-answers",
            Self::SlowPhones => "agents-may-slow-phones",
        }
    }

    /// Whether they may. An error is as good as no: whoever asks says why, and lets nothing through.
    pub fn is_on(self, dir: &Path) -> Result<bool> {
        let path = dir.join(self.file());
        let text = match std::fs::read_to_string(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            read => read.with_context(|| format!("read {}", path.display()))?,
        };
        ensure!(text.trim() == "on", "{} says something else than \"on\": delete it, and it is off", path.display());
        Ok(true)
    }

    /// Only by a person's own hand: the app, or the command. Sessions that run keep what they have.
    pub fn set(self, dir: &Path, on: bool) -> Result<()> {
        let path = dir.join(self.file());
        if on {
            crate::private::folder(dir).with_context(|| format!("create {}", dir.display()))?;
            return crate::private::write(&path, "on\n");
        }
        match crate::private::patiently(|| std::fs::remove_file(&path)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("remove {}", path.display())),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn each_is_off_until_it_is_turned_on_and_whenever_it_cant_be_read() {
        const ALL: [May; 3] = [May::AllowWrites, May::ReadAnswers, May::SlowPhones];
        for may in ALL {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("not there yet");
            assert!(!may.is_on(&dir).unwrap());
            may.set(&dir, false).unwrap();
            for _ in 0..2 {
                may.set(&dir, true).unwrap();
                assert_eq!(ALL.map(|m| m.is_on(&dir).unwrap()), ALL.map(|m| m == may), "one says nothing of the others");
            }
            may.set(&dir, false).unwrap();
            assert!(!may.is_on(&dir).unwrap());
            for odd in ["", "off", "on on", "true"] {
                std::fs::write(dir.join(may.file()), odd).unwrap();
                assert!(may.is_on(&dir).is_err(), "{odd:?}");
            }
            std::fs::remove_file(dir.join(may.file())).unwrap();
            std::fs::create_dir(dir.join(may.file())).unwrap();
            assert!(may.is_on(&dir).is_err(), "unreadable");
        }
    }
}
