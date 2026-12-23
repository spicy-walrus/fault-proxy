//! Files that only this user may read, such as keys. Each is in place whole or not at all: a full disk or a crash leaves no half of one.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result};

/// From the system: for keys, secrets and ids that nobody may guess.
pub fn random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Holds `dir`, made if it is missing, until the file returned is dropped: what two processes make at once is made once.
pub fn hold(dir: &Path) -> Result<File> {
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    let held = File::open(dir).with_context(|| format!("open {}", dir.display()))?;
    held.lock().with_context(|| format!("lock {}", dir.display()))?;
    Ok(held)
}

/// Put `text` at `path`, in a new file with mode 0600: one with looser permissions is replaced, never written into.
pub fn write(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // what a crash left: in a container, every process has the same id
    let written = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()));
    written.and_then(|()| std::fs::rename(&tmp, path)).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("write {}", path.display())
    })
}

/// The text at `path`. If there is none, or only an empty file that a start cut short has left, `make` says what it becomes.
pub fn read_or_make(path: &Path, make: impl FnOnce() -> Result<String>) -> Result<String> {
    let read = || match std::fs::read_to_string(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("read {}", path.display())),
        found => Ok(found.ok().filter(|text| !text.trim().is_empty())),
    };
    if let Some(text) = read()? {
        return Ok(text);
    }
    let _held = hold(path.parent().unwrap_or(Path::new(".")))?;
    if let Some(text) = read()? {
        return Ok(text); // somebody else has made it meanwhile
    }
    let text = make()?;
    write(path, &text)?;
    Ok(text)
}
