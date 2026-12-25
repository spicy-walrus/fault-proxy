//! Files that only this user may read, such as keys. Each is in place whole or not at all: a full disk or a crash leaves no half of one.

use std::fs::File;
use std::io::{Error, ErrorKind, Write as _};
use std::path::Path;

use anyhow::Result;

/// From the system: for keys, secrets and ids that nobody may guess.
pub fn random<const N: usize>() -> std::io::Result<[u8; N]> {
    let mut bytes = [0; N];
    #[cfg(unix)]
    std::io::Read::read_exact(&mut File::open("/dev/urandom")?, &mut bytes)?;
    #[cfg(windows)]
    zesty_windows::random(&mut bytes)?;
    Ok(bytes)
}

/// "write /data/ca.pem", and what to do about it where the system's own words don't say: whoever starts a container sees nothing but this.
fn plainly(what: &str, path: &Path, e: &Error) -> String {
    let way: String = match e.kind() {
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => "there is no room left. Make some, then try again".into(),
        ErrorKind::ReadOnlyFilesystem => "this folder is read-only. It must be writable at the first start, which makes the CA and the secret, and to add a phone".into(),
        #[cfg(unix)]
        ErrorKind::PermissionDenied => {
            use std::os::unix::fs::MetadataExt as _;
            let me = rustix::process::geteuid().as_raw();
            match path.ancestors().find_map(|at| Some((at, std::fs::metadata(at).ok()?.uid()))) {
                Some((at, owner)) if owner != me => format!(
                    "{} belongs to user {owner}, and this is user {me}. Give zesty-fault-proxy a folder of its own: FAULT_PROXY_HOME, in a container another volume{}",
                    at.display(),
                    if owner == 0 { String::new() } else { format!(". Or run it as user {owner}") } // never as root for this
                ),
                _ => return format!("{what} {}", path.display()),
            }
        }
        _ => return format!("{what} {}", path.display()),
    };
    format!("{what} {}: {way}", path.display())
}

fn failed(what: &str, path: &Path, e: Error) -> anyhow::Error {
    let said = plainly(what, path, &e);
    anyhow::Error::new(e).context(said)
}

/// Makes `dir`, and what is missing above it, for this user alone: whoever can read a lock file can hold it. The usual folder is
/// ours, so it is closed as well if an older version left it open.
#[cfg(unix)]
pub fn folder(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    if dir == crate::client::usual_dir() && std::fs::metadata(dir)?.mode() & 0o077 != 0 {
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)); // the keys in it are 0600 all the same
    }
    Ok(())
}

/// On Windows a new file gets its rights from its folder, and in a new folder on C:\ everybody who is signed in may change what is there. So one that
/// somebody else may get at is refused: closing it could lock out whoever it is for.
#[cfg(windows)]
pub fn folder(dir: &Path) -> std::io::Result<()> {
    // Before anything is made in it: one inside the settings folder is no better than that one.
    let settings = crate::client::config_dir();
    if dir != settings && dir.starts_with(&settings) && settings.exists() {
        only_mine(&settings)?;
    }
    let missing: Vec<&Path> = dir.ancestors().take_while(|d| !d.as_os_str().is_empty() && !d.exists()).collect();
    for d in missing.into_iter().rev() {
        match zesty_windows::create_dir(d) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
            _ => {}
        }
    }
    only_mine(if dir.as_os_str().is_empty() { Path::new(".") } else { dir })
}

/// An error, unless only this user, the system and administrators may get at `path`.
#[cfg(windows)]
pub fn only_mine(path: &Path) -> std::io::Result<()> {
    let who = zesty_windows::strangers_at(path)?;
    if who.is_empty() {
        return Ok(());
    }
    Err(Error::new(ErrorKind::PermissionDenied, format!(
        "others may get at {}: {}. Whoever does can read what your apps send, and allow writes. Give zesty-fault-proxy a folder that isn't there yet, or one below your own user folder: FAULT_PROXY_HOME",
        path.display(), who.join(", ")
    )))
}

/// Does it, and on Windows again for a second if another program has the file: one that reads it, such as a virus scanner, may keep others from replacing it.
pub fn patiently<T>(act: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    #[cfg(windows)]
    for _ in 0..20 {
        const DENIED: i32 = 5; // what replacing one that is open says
        const IN_USE: i32 = 32;
        match act() {
            Err(e) if matches!(e.raw_os_error(), Some(DENIED | IN_USE)) => std::thread::sleep(std::time::Duration::from_millis(50)),
            done => return done,
        }
    }
    act()
}

/// A new file for this user alone, open to write. One that is there is an error.
pub fn new_file(path: &Path) -> std::io::Result<File> {
    #[cfg(unix)]
    return std::os::unix::fs::OpenOptionsExt::mode(std::fs::OpenOptions::new().write(true).create_new(true), 0o600).open(path);
    #[cfg(windows)]
    zesty_windows::create_new(path)
}

/// Holds `dir`, made if it is missing, until the file returned is dropped: what two processes make at once is made once.
pub fn hold(dir: &Path) -> Result<File> {
    folder(dir).map_err(|e| failed("create", dir, e))?;
    #[cfg(unix)]
    let held = File::open(dir).map_err(|e| failed("open", dir, e))?;
    #[cfg(windows)] // a folder itself can't be held there
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("held.lock")).map_err(|e| failed("open", dir, e))?;
    held.lock().map_err(|e| failed("lock", dir, e))?;
    Ok(held)
}

/// Put `text` at `path`, in a new file with mode 0600: one with looser permissions is replaced, never written into.
pub fn write(path: &Path, text: &str) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp); // what a crash left: in a container, every process has the same id
    let written = new_file(&tmp).and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()));
    written.and_then(|()| patiently(|| std::fs::rename(&tmp, path))).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        failed("write", path, e)
    })
}

/// The text at `path`. If there is none, or only an empty file that a start cut short has left, `make` says what it becomes.
pub fn read_or_make(path: &Path, make: impl FnOnce() -> Result<String>) -> Result<String> {
    let read = || match patiently(|| std::fs::read_to_string(path)) {
        // Somebody else may know it, or have put it there.
        #[cfg(windows)]
        Ok(text) if !text.trim().is_empty() => only_mine(path).map(|()| Some(text)).map_err(|e| failed("use", path, e)),
        Err(e) if e.kind() != ErrorKind::NotFound => Err(failed("read", path, e)),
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[cfg(unix)]
    use super::*;

    #[cfg(unix)] // it goes by the number of who owns the folder
    #[test]
    fn says_what_to_do_about_a_folder_that_is_full_or_somebody_elses() {
        let said = |path: &str, kind: ErrorKind| plainly("write", Path::new(path), &kind.into());
        assert_eq!(said("/data/ca.pem", ErrorKind::StorageFull), "write /data/ca.pem: there is no room left. Make some, then try again");
        assert!(said("/data/ca.pem", ErrorKind::ReadOnlyFilesystem).contains("read-only"));
        let me = rustix::process::geteuid().as_raw();
        if me != 0 {
            let other = said("/etc/fault-proxy-none/ca.pem", ErrorKind::PermissionDenied);
            assert!(other.contains(&format!("/etc belongs to user 0, and this is user {me}. Give")) && !other.contains("as user 0"), "{other}");
        }
        // Our own folder: whose it is explains nothing, so nothing is claimed.
        let own = tempfile::tempdir().unwrap(); // the one it is in may be root's
        let mine = own.path().join("none");
        assert_eq!(said(mine.to_str().unwrap(), ErrorKind::PermissionDenied), format!("write {}", mine.display()));
        assert_eq!(said("/data/ca.pem", ErrorKind::Other), "write /data/ca.pem");
    }
}
