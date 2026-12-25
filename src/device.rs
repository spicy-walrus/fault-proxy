//! Android device routing over adb, journaled so every change can be undone (`detach`, `restore`). Stale proxies
//! left on devices were the most common real failure; this sets and clears them deliberately.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

/// One device's changes, with what to put back.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    pub serial: String,
    /// `settings get global http_proxy` before we touched it.
    pub previous_proxy: String,
    pub proxy: String,
    /// `adb reverse` port we added (USB devices).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reverse_port: Option<u16>,
    /// User-store CA file we added (emulators).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<String>,
    /// The certificate (PEM) we put there: undo removes the file only while it still holds this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    /// Whether our install is confirmed (the link into the slot succeeded). Until then the slot is only claimed:
    /// an identical certificate someone else put there, or a crash before the link, gives no right to delete it.
    /// Older journals didn't record this; their entries count as confirmed, as they did then.
    #[serde(default = "confirmed", skip_serializing_if = "is_true")]
    pub ca_placed: bool,
    /// There was no user CA folder: attach made it, so undo removes it once it is empty.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ca_folder_made: bool,
    /// When it was attached (milliseconds since the Unix epoch): traffic on its port before then was another's. Older
    /// journals didn't record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attached_unix_ms: Option<u64>,
    /// What the device was called when it was attached, if it said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

fn confirmed() -> bool {
    true
}

/// Written only when false (pending): a journal without the field reads as confirmed.
fn is_true(b: &bool) -> bool {
    *b
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join("device-journal.json")
}

/// The journaled changes. No file is no changes; a file that can't be read or parsed is an error, never "nothing
/// to undo": it may be the only record of a device left on a proxy.
pub fn journal(dir: &Path) -> Result<Vec<Entry>> {
    let path = journal_path(dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).with_context(|| format!("{} is unreadable; move it aside after undoing its devices by hand", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

/// Hold the journal's lock while `f` reads and rewrites it: two lanes attaching at once must not lose an entry
/// (an emulator left on a proxy that `restore` doesn't know about). Released when the file closes.
fn locked<T>(dir: &Path, f: impl FnOnce() -> T) -> Result<T> {
    crate::private::folder(dir)?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("device-journal.lock"))?;
    lock.lock().context("lock the device journal")?;
    Ok(f())
}

const DEVICES: &str = ".local/state/fault-proxy/devices";

/// Where every config home of this user keeps per-device locks and owner records: `$HOME/.local/state/fault-proxy/
/// devices`. shortcut: per user, not machine-wide; two users driving one device need one account.
fn devices_dir() -> Result<PathBuf> {
    let dir = crate::client::home().context("HOME is not set")?.join(DEVICES);
    crate::private::folder(&dir).with_context(|| format!("create {}", dir.display()))?;
    Ok(dir)
}

/// A lock for one device, shared by every config home of this user, held from the slot check to the journal write
/// (attach) or from undo to the journal write (detach, restore). Taken after the journal lock, always, so the two
/// never deadlock.
fn device_lock(devices: &Path, serial: &str) -> Result<std::fs::File> {
    let path = devices.join(format!("{}.lock", device_file_name(serial)));
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).with_context(|| format!("open {}", path.display()))?;
    f.lock().context("lock the device")?;
    Ok(f)
}

/// A file name for a serial (which may hold `:` for a Wi-Fi device): anything but letters, digits, `.`, `-` is `_`.
fn device_file_name(serial: &str) -> String {
    serial.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect()
}

/// Which config home has a device attached: a record kept from attach to undo, so a second home can't attach the
/// same device and later have the first home's detach undo it (or remove the CA) underneath it.
fn owner_path(devices: &Path, serial: &str) -> PathBuf {
    devices.join(format!("{}.owner", device_file_name(serial)))
}

/// The other home that has `serial` attached, for `doctor`: it only looks, so no folder is made.
pub fn attached_elsewhere(dir: &Path, serial: &str) -> Option<PathBuf> {
    let devices = crate::client::home()?.join(DEVICES);
    other_owner(&devices, &std::fs::canonicalize(dir).unwrap_or_else(|_| dir.into()), serial).ok().flatten()
}

/// The other home that has `serial` attached, if any. A record whose home no longer journals the device is stale.
fn other_owner(devices: &Path, dir: &Path, serial: &str) -> Result<Option<PathBuf>> {
    let owner = match std::fs::read(owner_path(devices, serial)) {
        Ok(bytes) => path_of(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("read the device's owner record"),
    };
    // The same home under another spelling (a symlink, `..`) is this home, never "another".
    // A home that no longer exists can't be this one (and holds nothing: its journal reads as empty below). One that
    // can't be resolved is an error, never a guess: read as "another", this home's own entry would look stale.
    if owner == dir {
        return Ok(None);
    }
    match std::fs::canonicalize(&owner) {
        Ok(o) if o == dir => return Ok(None),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("resolve the device owner's home {}", owner.display())),
    }
    // Their journal unreadable: assume they still hold it (the safe side).
    Ok(journal(&owner).map_or(true, |j| j.iter().any(|e| e.serial == serial)).then_some(owner))
}

#[cfg(unix)]
fn bytes_of(path: &Path) -> Result<&[u8]> {
    Ok(std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()))
}

#[cfg(unix)]
fn path_of(bytes: Vec<u8>) -> PathBuf {
    <std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(bytes).into()
}

/// A path that is no text is refused there: it wouldn't read back as itself.
#[cfg(windows)]
fn bytes_of(path: &Path) -> Result<&[u8]> {
    path.to_str().map(str::as_bytes).with_context(|| format!("the folder {} has a name that can't be written down", path.display()))
}

#[cfg(windows)]
fn path_of(bytes: Vec<u8>) -> PathBuf {
    String::from_utf8_lossy(&bytes).into_owned().into()
}

fn set_owner(devices: &Path, dir: &Path, serial: &str, ours: bool) -> Result<()> {
    let path = owner_path(devices, serial);
    if ours {
        // The path's exact bytes: a folder name with a trailing space or non-UTF-8 bytes must read back as itself.
        write_atomically(&path, bytes_of(dir)?)
    } else {
        let recorded = std::fs::read(&path).ok().map(path_of);
        if recorded.is_some_and(|o| o == dir || std::fs::canonicalize(&o).is_ok_and(|c| c == dir)) {
            std::fs::remove_file(&path).context("remove the device's owner record")?;
        }
        Ok(())
    }
}

/// A config home as one canonical path (created if missing): owner records compare homes, and the same folder
/// reached through a symlink or a relative path must be recognised as the same home.
fn home(dir: &Path) -> Result<PathBuf> {
    crate::private::folder(dir).with_context(|| format!("create {}", dir.display()))?;
    std::fs::canonicalize(dir).with_context(|| format!("resolve {}", dir.display()))
}

/// Write a file as a whole or not at all: a temporary file beside it, then a rename.
pub(crate) fn write_atomically(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))
}

fn save(dir: &Path, entries: &[Entry]) -> Result<()> {
    let path = journal_path(dir);
    if entries.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).with_context(|| format!("remove {}", path.display())),
            _ => Ok(()),
        };
    }
    write_atomically(&path, &serde_json::to_string_pretty(entries)?)
}

/// Runs a command for at most `limit`, then stops it: None. For little output: it is read once the command has ended.
pub(crate) fn output_within(command: &mut Command, limit: Duration) -> std::io::Result<Option<Output>> {
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let deadline = Instant::now() + limit;
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    child.wait_with_output().map(Some)
}

/// `normal`, or the milliseconds in `variable`, for tests that run the real binary and can't sit out every wait. Only a debug
/// build looks: in a released one nobody can shorten a wait, not even by accident.
pub(crate) fn wait(normal: Duration, variable: &str) -> Duration {
    let set = if cfg!(debug_assertions) { std::env::var(variable).ok() } else { None };
    set.and_then(|ms| ms.parse().ok()).map_or(normal, Duration::from_millis)
}

/// The longest one `adb` may take: a frozen emulator never answers, and other devices wait for this one.
const LIMIT: Duration = Duration::from_secs(15);

fn adb(serial: &str, args: &[&str]) -> Result<String> {
    let limit = wait(LIMIT, "FAULT_PROXY_TEST_ADB_MS");
    let out = output_within(Command::new("adb").arg("-s").arg(serial).args(args).stdin(Stdio::null()), limit).context("run adb (is it installed?)")?;
    let out = out.with_context(|| format!("adb {}: {serial} did not answer in {} seconds", args.join(" "), limit.as_secs()))?;
    if !out.status.success() {
        bail!("adb {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn is_emulator(serial: &str) -> bool {
    serial.starts_with("emulator-")
}

/// What a person calls the device: an emulator's AVD, or the name in a phone's settings, else its model. None if it doesn't
/// say: attaching never fails for want of a name.
fn name(serial: &str) -> Option<String> {
    let ask = |args: &[&str]| adb(serial, args).ok().and_then(|said| said_name(&said));
    if is_emulator(serial) {
        return ask(&["emu", "avd", "name"]);
    }
    ask(&["shell", "settings", "get", "global", "device_name"]).or_else(|| ask(&["shell", "getprop", "ro.product.model"]))
}

/// Whether what is at this entry's serial now, called `now`, may be what was attached. An emulator's serial is only its port, and
/// the next one gets it; a phone's serial is its own, and its name may change. No name says nothing.
pub fn may_be(e: &Entry, now: Option<&str>) -> bool {
    !is_emulator(&e.serial) || e.name.as_deref().zip(now).is_none_or(|(was, now)| was == now)
}

/// The name in an answer of adb: its first line (an emulator adds "OK"). A setting that isn't there reads as "null", and the
/// emulator's console says "KO" to what it can't do.
pub fn said_name(said: &str) -> Option<String> {
    let name: String = said.lines().next()?.chars().filter(|c| !c.is_control()).take(64).collect();
    let name = name.trim();
    (!name.is_empty() && name != "null" && !name.starts_with("KO:")).then(|| name.to_string())
}

/// The proxy address a device should use for `port` on this machine.
pub fn proxy_for(serial: &str, port: u16) -> String {
    if is_emulator(serial) { format!("10.0.2.2:{port}") } else { format!("127.0.0.1:{port}") }
}

/// Point a device at `port`. Journals first, so a failure halfway can still be restored.
pub fn attach(dir: &Path, serial: &str, port: u16, ca_pem: Option<&str>) -> Result<Entry> {
    let devices = devices_dir()?;
    // Canonical: the owner record names this home, read by other processes from other folders and spellings.
    let dir = &home(dir)?;
    locked(dir, || attach_locked(&devices, dir, serial, port, ca_pem))?
}

fn attach_locked(devices: &Path, dir: &Path, serial: &str, port: u16, ca_pem: Option<&str>) -> Result<Entry> {
    let _device = device_lock(devices, serial)?;
    let mut entries = journal(dir)?;
    let called = name(serial);
    if entries.iter().any(|e| e.serial == serial && may_be(e, called.as_deref())) {
        bail!("{serial} is already attached; detach it first");
    }
    if let Some(other) = other_owner(devices, dir, serial)? {
        bail!("{serial} is attached from another zesty-fault-proxy home ({}); detach it there first", other.display());
    }
    if ca_pem.is_some() && !is_emulator(serial) {
        bail!("--ca only works on emulators (it needs root); on a phone, install the CA from its settings");
    }
    let previous = adb(serial, &["shell", "settings", "get", "global", "http_proxy"])?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_millis() as u64);
    let mut entry = Entry { serial: serial.into(), previous_proxy: previous, proxy: proxy_for(serial, port), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: now, name: called };
    if !is_emulator(serial) {
        entry.reverse_port = Some(port);
    }
    let target = ca_pem.map(ca_user_store_path).transpose()?;
    if let (Some(pem), Some(target)) = (ca_pem, &target) {
        // Checked before journaling: a journaled path is removed on restore. Only a slot confirmed free is
        // installed into and journaled; one already holding this CA is left as it is (and is not removed later).
        ensure_root(serial)?;
        let read = read_slot(serial, target)?;
        entry.ca_folder_made = read.lines().nth(1).is_some_and(|l| l.trim() == NO_FOLDER);
        match ca_slot(&read, pem) {
            Slot::Free => {
                entry.ca_file = Some(target.clone());
                entry.ca_cert = Some(cert_only(pem)?);
                entry.ca_placed = false; // claimed, not yet confirmed
            }
            Slot::Ours => {}
            Slot::Other => bail!("{target} on {serial} already holds a different CA; remove it or attach without --ca"),
        }
    }
    entries.push(entry.clone());
    save(dir, &entries)?;
    set_owner(devices, dir, serial, true)?;

    if let Some(p) = entry.reverse_port {
        adb(serial, &["reverse", &format!("tcp:{p}"), &format!("tcp:{p}")])?;
    }
    if target.is_some() {
        adb(serial, &["shell", &folder_command()])?;
    }
    if let (Some(pem), Some(target)) = (ca_pem, &entry.ca_file) {
        let (placed, result) = install_ca(serial, pem, target);
        let mine = entries.last_mut().context("the journal entry just written")?;
        if placed {
            mine.ca_placed = true; // our link went in: confirmed
        } // Else it stays claimed only: undo removes what we pushed beside the slot, and never what is in the slot.
        save(dir, &entries)?;
        result?;
    }
    adb(serial, &["shell", "settings", "put", "global", "http_proxy", &entry.proxy])?;
    flush(serial);
    Ok(entry)
}

/// Undo one device's changes and drop its journal entry.
pub fn detach(dir: &Path, serial: &str) -> Result<(Entry, Option<String>)> {
    let devices = devices_dir()?;
    let dir = &home(dir)?;
    locked(dir, || detach_locked(&devices, dir, serial))?
}

/// Undone, with a note when a CA file was left in place for a person to look at (never silently: the device may
/// still trust it).
fn detach_locked(devices: &Path, dir: &Path, serial: &str) -> Result<(Entry, Option<String>)> {
    let _device = device_lock(devices, serial)?;
    let mut entries = journal(dir)?;
    // The one attached now, else another emulator's, which `undo` refuses with the way out.
    let called = name(serial);
    let of = |now: Option<&str>| entries.iter().position(|e| e.serial == serial && may_be(e, now));
    let i = of(called.as_deref()).or_else(|| of(None)).ok_or_else(|| anyhow!("{serial} has no journaled changes"))?;
    let entry = entries[i].clone();
    // Another home attached it since this entry was written: the entry is stale, and undoing it would undo theirs.
    if let Some(other) = other_owner(devices, dir, serial)? {
        entries.remove(i);
        save(dir, &entries)?;
        bail!("{serial} is attached from another zesty-fault-proxy home ({}) now; this home's stale entry was dropped without touching the device", other.display());
    }
    let note = undo(&entry)?;
    entries.remove(i);
    save(dir, &entries)?; // a failure here keeps the owner record: the journal still holds the entry
    if let Err(e) = set_owner(devices, dir, serial, entries.iter().any(|e| e.serial == serial)) {
        // The journal no longer holds it: a note about a CA left in place must not be lost with this error.
        return Err(match note {
            Some(n) => e.context(format!("undone, but {n}")),
            None => e,
        });
    }
    Ok((entry, note))
}

/// Put a device back. A CA file that may still be trusted but isn't provably ours stays, and comes back as a note.
fn undo(e: &Entry) -> Result<Option<String>> {
    if let (Some(was), Some(now)) = (&e.name, name(&e.serial))
        && !may_be(e, Some(&now))
    {
        bail!("{s} is another emulator now, {now}. {was} was attached, and still has our changes: start it again on port {port} (emulator -port {port}), then detach {s}", s = e.serial, port = e.serial.trim_start_matches("emulator-"));
    }
    adb(&e.serial, &["shell", "settings", "put", "global", "http_proxy", previous_setting(&e.previous_proxy)])?;
    if let Some(p) = e.reverse_port {
        let _ = adb(&e.serial, &["reverse", "--remove", &format!("tcp:{p}")]);
    }
    if e.ca_file.is_some() || e.ca_folder_made {
        ensure_root(&e.serial)?;
    }
    let mut note = None;
    if let Some(f) = &e.ca_file {
        // What an attach cut off before its link left. Android's own files have no such name.
        adb(&e.serial, &["shell", &format!("rm -f {f}{STAGED}*")])?;
        let read = read_slot(&e.serial, f)?;
        let check = |why: &str| format!("{f} left in place ({why}); the device may still trust it. To see whose it is: adb -s {s} shell cat {f} | openssl x509 -noout -subject -fingerprint -sha256", s = crate::flows::for_shell(&e.serial));
        note = if !e.ca_placed && ca_slot(&read, "") != Slot::Free {
            Some(check("zesty-fault-proxy's install was never confirmed"))
        } else if removable(&read, e.ca_cert.as_deref()) {
            adb(&e.serial, &["shell", "rm", "-f", f])?;
            None
        } else if ca_slot(&read, "") != Slot::Free {
            // Replaced since, or journaled by an older zesty-fault-proxy that did not record the certificate: not ours to delete.
            Some(check("not provably the CA zesty-fault-proxy installed"))
        } else {
            None
        };
    }
    if e.ca_folder_made {
        // Not once another CA is in it.
        adb(&e.serial, &["shell", &format!("[ ! -d {CA_FOLDER} ] || [ -n \"$(ls -A {CA_FOLDER})\" ] || rmdir {CA_FOLDER}")])?;
    }
    if is_emulator(&e.serial) {
        // Android writes a setting up to 2 seconds later. An emulator killed before that would start with our proxy again, and
        // by then nothing here remembers it.
        std::thread::sleep(wait(Duration::from_millis(2500), "FAULT_PROXY_TEST_SAVED_MS"));
    }
    flush(&e.serial);
    Ok(note)
}

/// What to put back: an unset proxy reads back as "" or "null", and is cleared with ":0".
pub fn previous_setting(previous: &str) -> &str {
    if previous.is_empty() || previous == "null" { ":0" } else { previous }
}

/// Emulators write settings and files lazily: an emulator shut down right after a change can come back without it
/// (seen 20 Dec: a cleared proxy and a removed CA both reappeared). Flush to disk after every change.
fn flush(serial: &str) {
    let _ = adb(serial, &["shell", "sync"]);
}

/// Undo every journaled change. Devices that aren't connected stay in the journal.
pub fn restore(dir: &Path) -> Vec<(String, Result<Option<String>>)> {
    devices_dir()
        .and_then(|devices| Ok((devices, home(dir)?)))
        .and_then(|(devices, dir)| locked(&dir, || restore_locked(&devices, &dir)))
        .unwrap_or_else(|e| vec![("journal".into(), Err(e))])
}

fn restore_locked(devices: &Path, dir: &Path) -> Vec<(String, Result<Option<String>>)> {
    let entries = match journal(dir) {
        Ok(entries) => entries,
        Err(e) => return vec![("journal".into(), Err(e))],
    };
    let mut left = Vec::new();
    let mut report = Vec::new();
    for e in entries {
        let mut stale = false;
        let r = device_lock(devices, &e.serial).and_then(|_held| match other_owner(devices, dir, &e.serial)? {
            // Stale: another home has it now. Dropped from this journal, the device left alone.
            Some(other) => {
                stale = true;
                Err(anyhow!("attached from another zesty-fault-proxy home ({}) now; stale entry dropped, device untouched", other.display()))
            }
            None => undo(&e),
        });
        let r = match r {
            Err(err) if !stale => {
                left.push(e.clone());
                Err(anyhow!("{err:#}; still in the journal"))
            }
            other => other,
        };
        report.push((e.serial.clone(), r));
    }
    // Owner records go only once the journal no longer holds the entries; if it can't be saved, they stay.
    if let Err(e) = save(dir, &left) {
        report.push(("journal".into(), Err(e)));
        return report;
    }
    for (serial, r) in &mut report {
        if r.is_ok() && serial.as_str() != "journal" && !left.iter().any(|e| e.serial == *serial) {
            // Under the device's lock again: another home may be attaching it right now.
            if let Err(e) = device_lock(devices, serial).and_then(|_held| set_owner(devices, dir, serial, false)) {
                let note = r.as_ref().ok().cloned().flatten();
                *r = Err(match note {
                    Some(n) => e.context(format!("undone, but {n}")),
                    None => e,
                });
            }
        }
    }
    report
}

/// Android names user CAs by OpenSSL's old subject hash: `/data/misc/user/0/cacerts-added/<hash>.0`.
fn ca_user_store_path(pem: &str) -> Result<String> {
    let out = Command::new("openssl")
        .args(["x509", "-noout", "-subject_hash_old"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            use std::io::Write as _;
            let cert = cert_only(pem).map_err(std::io::Error::other)?;
            child.stdin.take().map(|mut s| s.write_all(cert.as_bytes()));
            child.wait_with_output()
        })
        .context(if cfg!(windows) { "run openssl, which gives the CA its name on a device. It isn't part of Windows" } else { "run openssl" })?;
    let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if hash.len() != 8 {
        bail!("couldn't hash the CA certificate");
    }
    Ok(format!("{CA_FOLDER}/{hash}.0"))
}

/// Where Android keeps the CAs a user added.
const CA_FOLDER: &str = "/data/misc/user/0/cacerts-added";

/// The shell that makes the user CA folder when it is missing, as Android does. Left to `adb push`, it would be 1771
/// system:misc: apps can open a file there by name, but Chrome, which lists the folder, finds no CA. A folder exactly like that is
/// one we (or another tool's push) made, and is repaired. Any other is left as it is, and so are the files in it.
fn folder_command() -> String {
    let dir = CA_FOLDER;
    format!(
        "if [ ! -d {dir} ]; then mkdir -m 755 {dir} && chown system:system {dir} && restorecon {dir}; \
         elif [ \"$(stat -c '%a %U:%G' {dir})\" = '1771 system:misc' ]; then chown system:system {dir} && chmod 755 {dir}; fi"
    )
}

/// The slot of a user-store CA file: a first line PRESENT followed by its contents as base64 (Android writes user
/// CAs as binary DER, which text would mangle), or ABSENT when it is confirmed missing. Absence counts only after a
/// successful listing of the folder (or, when the folder is missing, of its parent), so a lookup that failed is
/// never taken for a free slot (`exit 3` is an adb error). Nothing is created here: the folder belongs to Android.
fn read_slot(serial: &str, file: &str) -> Result<String> {
    adb(serial, &["shell", &slot_command(file)])
}

/// The shell for `read_slot` (POSIX sh, toybox): the slot's PRESENT + base64 contents, ABSENT (then NO_FOLDER if so), or exit 3.
fn slot_command(file: &str) -> String {
    let (dir, name) = file.rsplit_once('/').unwrap_or(("/", file));
    let parent = dir.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p });
    // Present or absent as one listing says (not a separate lookup that could fail on its own). Each listing is
    // read once; grep's 0 is a match, 1 a clean miss, anything else (and any failed listing) an error, never absent.
    let dn = dir.rsplit('/').next().unwrap_or(dir);
    format!(
            "if [ -d {dir} ]; then L=$(ls -a {dir}) || exit 3; printf '%s\\n' \"$L\" | grep -qxF {name}; r=$?; \
             if [ $r = 0 ]; then echo {PRESENT}; base64 {file} || exit 3; elif [ $r = 1 ]; then echo {ABSENT}; else exit 3; fi; \
             else P=$(ls -a {parent}) || exit 3; printf '%s\\n' \"$P\" | grep -qxF {dn}; r=$?; \
             if [ $r = 1 ]; then echo {ABSENT}; echo {NO_FOLDER}; else exit 3; fi; fi"
    )
}

/// `adb root`, then a check that it took effect: some images report success and leave adbd unprivileged.
fn ensure_root(serial: &str) -> Result<()> {
    adb(serial, &["root"])?;
    adb(serial, &["wait-for-device"])?;
    if !root_effective(&adb(serial, &["shell", "id", "-u"])?) {
        bail!("{serial}: adb root did not take effect; --ca needs a rootable emulator image (Google APIs, not Google Play)");
    }
    Ok(())
}

/// Whether undo may delete the CA file it journaled: only while the file holds exactly the certificate it put there
/// (one certificate, the same bytes). A journal entry from before `ca_cert` was recorded can't prove that.
fn removable(read: &str, ours: Option<&str>) -> bool {
    ours.is_some_and(|cert| ca_slot(read, cert) == Slot::Ours)
}

/// Whether `id -u` output says the shell runs as root.
fn root_effective(id_u: &str) -> bool {
    id_u.trim() == "0"
}

/// The slot read's first line: the file does not exist (a failed read is an adb error, never this), or it does.
const ABSENT: &str = "FAULT_PROXY_CA_SLOT_ABSENT";
/// The line after ABSENT when the folder itself doesn't exist.
const NO_FOLDER: &str = "FAULT_PROXY_CA_NO_FOLDER";
const PRESENT: &str = "FAULT_PROXY_CA_SLOT_PRESENT";

#[derive(Debug, PartialEq)]
enum Slot {
    Free,
    /// Holds exactly this CA: one certificate with the same DER bytes (PEM or binary DER, line endings aside).
    Ours,
    /// Holds something else, or something unreadable as a certificate: refused.
    Other,
}

fn ca_slot(read: &str, pem: &str) -> Slot {
    use base64::Engine as _;
    let read = read.replace("\r\n", "\n");
    let (first, rest) = read.split_once('\n').unwrap_or((read.as_str(), ""));
    match first.trim() {
        ABSENT => Slot::Free,
        PRESENT => {
            let squashed: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
            let file = base64::engine::general_purpose::STANDARD.decode(squashed).unwrap_or_default();
            let on_device = match std::str::from_utf8(&file) {
                // PEM: exactly one certificate, nothing else that could be in use.
                Ok(text) if text.matches("-----BEGIN").count() == 1 => crate::ca::pem_certificate_der(text).ok(),
                // Binary DER, as Android writes it: the whole file is the certificate (a PEM bundle never equals it).
                _ => Some(file),
            };
            match (on_device, crate::ca::pem_certificate_der(pem)) {
                (Some(d), Ok(ours)) if d == ours => Slot::Ours,
                _ => Slot::Other,
            }
        }
        _ => Slot::Other, // not a slot read at all: never treated as free
    }
}

/// The certificate block of a PEM that also holds the private key: only the certificate goes to a device.
pub fn cert_only(pem: &str) -> Result<String> {
    crate::ca::pem_certificate(pem).context("the CA file has no certificate")
}

/// What the name of a certificate pushed beside its slot has after the slot's.
const STAGED: &str = ".fault-proxy-new-";

/// Called after `ensure_root` (attach checks the slot first), so root is already in effect. Pushed beside the slot
/// under a name of its own, then hard-linked into it: the link fails if anything took the slot since it was
/// checked, so nothing is replaced. Says whether our file was placed, with the outcome.
fn install_ca(serial: &str, pem: &str, target: &str) -> (bool, Result<()>) {
    let unique = format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
    let staged = format!("{target}{STAGED}{unique}");
    let pushed = (|| {
        let cert = cert_only(pem)?;
        let local = std::env::temp_dir().join(format!("fault-proxy-ca-{unique}.0"));
        std::fs::write(&local, cert)?;
        let r = adb(serial, &["push", &local.to_string_lossy(), &staged]);
        let _ = std::fs::remove_file(&local);
        r.map(|_| ())
    })();
    if let Err(e) = pushed {
        let _ = adb(serial, &["shell", "rm", "-f", &staged]);
        return (false, Err(e));
    }
    let linked = adb(serial, &["shell", &format!("ln {staged} {target}; r=$?; rm -f {staged}; exit $r")]);
    if let Err(e) = linked {
        return (false, Err(e).with_context(|| format!("{target} was taken since it was checked; nothing replaced")));
    }
    (true, adb(serial, &["shell", &format!("chown system:system {target} && chmod 644 {target} && restorecon {target}")]).map(|_| ()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_is_shorter_only_where_a_test_says_so() {
        assert_eq!(LIMIT, Duration::from_secs(15), "the tests of the real binary set a shorter one");
        assert_eq!(wait(LIMIT, "FAULT_PROXY_TEST_UNSET_MS"), LIMIT);
    }

    #[test]
    fn routes_and_cert_extraction() {
        assert_eq!(proxy_for("emulator-5554", 8901), "10.0.2.2:8901");
        assert_eq!(proxy_for("RFCT42N944B", 8901), "127.0.0.1:8901");
        let pem = "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n";
        let cert = cert_only(pem).unwrap();
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----") && !cert.contains("SECRET"), "only the certificate is kept, never the key");
    }

    /// A real CA's certificate, and another one's.
    fn two_certs() -> (String, String) {
        let a = crate::ca::generate_pem("slot test a").unwrap();
        let b = crate::ca::generate_pem("slot test b").unwrap();
        (cert_only(&a).unwrap(), cert_only(&b).unwrap())
    }

    /// What `read_slot` prints for a file holding `bytes` (wrapped base64, as toybox writes it).
    fn present(bytes: &[u8]) -> String {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
        let wrapped: Vec<&str> = b64.as_bytes().chunks(76).map(|c| std::str::from_utf8(c).unwrap()).collect();
        format!("{PRESENT}\n{}\n", wrapped.join("\n"))
    }

    #[test]
    fn undo_removes_only_the_certificate_it_installed() {
        let (cert, other) = two_certs();
        assert!(removable(&present(cert.as_bytes()), Some(&cert)));
        assert!(removable(&present(cert.as_bytes()).replace('\n', "\r\n"), Some(&cert)), "line endings aside");
        assert!(!removable(&present(other.as_bytes()), Some(&cert)), "replaced since: someone else's");
        assert!(!removable(&present(format!("{cert}{other}").as_bytes()), Some(&cert)), "a bundle that starts with ours is not ours");
        assert!(!removable(&format!("{ABSENT}\n"), Some(&cert)), "already gone: nothing to remove");
        assert!(!removable(&format!("{ABSENT}\n"), None));
        assert!(!removable(&present(cert.as_bytes()), None), "an old journal entry can't prove ownership, so it never deletes");
    }

    #[test]
    fn a_name_is_the_first_line_and_no_answer_is_no_name() {
        for (said, name) in [("Jo’s phone", Some("Jo’s phone")), ("Pixel_9\r\nOK", Some("Pixel_9")), (" a\u{1b}b ", Some("ab")), ("null", None), ("", None), (" \r\nOK", None), ("KO: unknown command", None)] {
            assert_eq!(said_name(said).as_deref(), name, "{said:?}");
        }
        assert_eq!(said_name(&"é".repeat(99)).unwrap().chars().count(), 64);
    }

    #[test]
    fn root_is_effective_only_for_uid_0() {
        assert!(root_effective("0") && root_effective("0\r\n"));
        assert!(!root_effective("2000") && !root_effective("") && !root_effective("10"));
    }

    #[test]
    fn a_ca_slot_is_free_only_when_confirmed_absent() {
        let (cert, other) = two_certs();
        let with_key = format!("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n{cert}");
        let der = crate::ca::pem_certificate_der(&cert).unwrap();
        assert_eq!(ca_slot(&format!("{ABSENT}\n"), &with_key), Slot::Free);
        assert_eq!(ca_slot(&present(cert.as_bytes()), &with_key), Slot::Ours);
        assert_eq!(ca_slot(&present(cert.replace('\n', "\r\n").as_bytes()), &with_key), Slot::Ours, "CRLF in the file doesn't matter");
        assert_eq!(ca_slot(&present(&der), &with_key), Slot::Ours, "binary DER, as Android's own installer writes it");
        assert_eq!(ca_slot(&present(&[der.clone(), vec![0]].concat()), &with_key), Slot::Other, "DER with anything after it");
        assert_eq!(ca_slot(&present(other.as_bytes()), &with_key), Slot::Other);
        assert_eq!(ca_slot(&present(format!("{other}{cert}").as_bytes()), &with_key), Slot::Other, "a bundle");
        assert_eq!(ca_slot(&present(b""), &with_key), Slot::Other, "an existing empty file is not ours, and not free");
        assert_eq!(ca_slot(&present(format!("{ABSENT}\n").as_bytes()), &with_key), Slot::Other, "a file that holds the marker is still a file");
        assert_eq!(ca_slot("", &with_key), Slot::Other, "no marker: never free");
        assert_eq!(ca_slot(&cert, &with_key), Slot::Other, "no marker: never ours either");
        assert!(cert_only("-----BEGIN PRIVATE KEY-----\nK\n-----END PRIVATE KEY-----\n").is_err(), "a key alone is never sent as a certificate");
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_second_user_of_a_device_waits_for_the_first() {
        let devices = scratch("devlock");
        let held = device_lock(&devices, "emulator-5554").unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let d = devices.clone();
        let t = std::thread::spawn(move || {
            let _second = device_lock(&d, "emulator-5554").unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "it waits while the first holds the device");
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        t.join().unwrap();
        std::fs::remove_dir_all(&devices).unwrap();
    }

    /// Run `slot_command` in a local POSIX shell (with a `base64 FILE` shim, as toybox takes it).
    #[cfg(unix)]
    fn run_slot(root: &Path, file: &Path) -> (Option<i32>, String) {
        use std::os::unix::fs::PermissionsExt as _;
        let shim = root.join("shim");
        std::fs::create_dir_all(&shim).unwrap();
        std::fs::write(shim.join("base64"), "#!/bin/sh\nexec /usr/bin/base64 -i \"$1\" 2>/dev/null || exec /usr/bin/base64 \"$1\"\n").unwrap();
        std::fs::set_permissions(shim.join("base64"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:{}", shim.display(), std::env::var("PATH").unwrap_or_default());
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(slot_command(file.to_str().unwrap())).env("PATH", path).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
    }

    #[cfg(unix)] // it runs the command that a phone gets in a POSIX shell
    #[test]
    fn the_slot_read_says_present_or_absent_only_from_a_listing_it_could_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = scratch("slot-sh");
        let dir = root.join("cacerts-added");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("abcd1234.0");
        assert_eq!(run_slot(&root, &file), (Some(0), format!("{ABSENT}\n")), "folder there, file not");
        std::fs::write(&file, b"\x30\x82binary").unwrap();
        let (code, out) = run_slot(&root, &file);
        assert_eq!(code, Some(0));
        assert!(out.starts_with(&format!("{PRESENT}\n")) && out.contains("MIJiaW5hcnk="), "{out}");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = run_slot(&root, &file).0;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(unreadable, Some(3), "listed but unreadable is an error, never absent");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unlistable = run_slot(&root, &file).0;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(unlistable, Some(3), "a folder that can't be listed is an error");
        let missing = root.join("not-yet/x.0");
        assert_eq!(run_slot(&root, &missing), (Some(0), format!("{ABSENT}\n{NO_FOLDER}\n")), "no folder yet, parent listable: absent");
        let locked = root.join("locked");
        std::fs::create_dir_all(locked.join("inner")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let blind = run_slot(&root, &locked.join("inner/x.0")).0;
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(blind, Some(3), "a parent that can't be listed is an error, never absent");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)] // a link to a folder needs an administrator there, or Developer Mode
    #[test]
    fn the_same_home_through_a_symlink_is_never_another_owner() {
        let root = scratch("alias");
        let (devices, real) = (root.join("devices"), root.join("real-home"));
        std::fs::create_dir_all(&devices).unwrap();
        std::fs::create_dir_all(&real).unwrap();
        let alias = root.join("alias-home");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let entry = Entry { serial: "emulator-5554".into(), previous_proxy: String::new(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: None, name: None };
        // Attached through the alias (recorded canonically), detached through the real path, and the other way.
        let (via_alias, via_real) = (home(&alias).unwrap(), home(&real).unwrap());
        assert_eq!(via_alias, via_real, "one canonical home");
        save(&via_alias, std::slice::from_ref(&entry)).unwrap();
        set_owner(&devices, &via_alias, "emulator-5554", true).unwrap();
        assert_eq!(other_owner(&devices, &via_real, "emulator-5554").unwrap(), None, "not someone else: no stale-drop");
        // A record written with the alias spelling (as an older build would) is still recognised.
        std::fs::write(owner_path(&devices, "emulator-5554"), alias.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(other_owner(&devices, &via_real, "emulator-5554").unwrap(), None);
        set_owner(&devices, &via_real, "emulator-5554", false).unwrap();
        assert!(!owner_path(&devices, "emulator-5554").exists(), "and released by the real path");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_owner_whose_home_is_gone_holds_nothing_but_its_record_is_not_ours_to_remove() {
        let root = scratch("gone-owner");
        let devices = root.join("devices");
        let mine = root.join("mine");
        std::fs::create_dir_all(&mine).unwrap();
        std::fs::create_dir_all(&devices).unwrap();
        let gone = root.join("gone"); // never created: its journal can't be read
        set_owner(&devices, &gone, "emulator-5554", true).unwrap();
        assert_eq!(other_owner(&devices, &mine, "emulator-5554").unwrap(), None, "no journal, no claim: a stale record");
        set_owner(&devices, &mine, "emulator-5554", false).unwrap();
        assert!(owner_path(&devices, "emulator-5554").exists(), "releasing ours never removes another home's record");
    }

    #[cfg(unix)] // it shuts a folder by its mode
    #[test]
    fn an_owner_home_that_cannot_be_resolved_is_an_error_not_another_owner() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = scratch("unresolvable-owner");
        let devices = root.join("devices");
        let (mine, locked) = (root.join("mine"), root.join("locked"));
        let theirs = locked.join("home");
        for d in [&devices, &mine, &theirs] {
            std::fs::create_dir_all(d).unwrap();
        }
        set_owner(&devices, &theirs, "emulator-5554", true).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = other_owner(&devices, &mine, "emulator-5554");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(r.is_err(), "can't tell whose it is: {r:?}");
    }

    #[cfg(not(windows))] // it drops a space at the end of a name: both are the same folder there
    #[test]
    fn an_owner_record_keeps_a_home_name_exactly() {
        let root = scratch("owner-bytes");
        let devices = root.join("devices");
        std::fs::create_dir_all(&devices).unwrap();
        let spaced = home(&root.join("home ")).unwrap(); // a trailing space
        let plain = home(&root.join("home")).unwrap(); // its neighbour without one
        let entry = Entry { serial: "emulator-5554".into(), previous_proxy: String::new(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: None, name: None };
        save(&spaced, std::slice::from_ref(&entry)).unwrap();
        set_owner(&devices, &spaced, "emulator-5554", true).unwrap();
        assert_eq!(other_owner(&devices, &plain, "emulator-5554").unwrap(), Some(spaced.clone()), "the neighbour sees the spaced home as the owner");
        assert_eq!(other_owner(&devices, &spaced, "emulator-5554").unwrap(), None, "and the spaced home sees itself");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_device_file_name_is_a_plain_file_name() {
        assert_eq!(device_file_name("emulator-5554"), "emulator-5554");
        assert_eq!(device_file_name("192.168.1.20:5555"), "192.168.1.20_5555");
        assert_eq!(device_file_name("../x/y"), ".._x_y");
    }

    #[test]
    fn a_device_attached_from_one_home_is_refused_to_another_until_detached_there() {
        let root = scratch("owner");
        let devices = root.join("devices");
        std::fs::create_dir_all(&devices).unwrap();
        // Homes as attach/detach see them: canonical (on macOS the temp folder itself is behind a symlink).
        let (a, b) = (home(&root.join("home-a")).unwrap(), home(&root.join("home-b")).unwrap());
        let entry = |serial: &str| Entry { serial: serial.into(), previous_proxy: String::new(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: None, name: None };
        assert_eq!(other_owner(&devices, &b, "emulator-5554").unwrap(), None, "nobody has it");
        save(&a, &[entry("emulator-5554")]).unwrap();
        set_owner(&devices, &a, "emulator-5554", true).unwrap();
        assert_eq!(other_owner(&devices, &a, "emulator-5554").unwrap(), None, "its own home may detach it");
        assert_eq!(other_owner(&devices, &b, "emulator-5554").unwrap(), Some(a.clone()), "another home is refused");
        set_owner(&devices, &b, "emulator-5554", false).unwrap();
        assert!(owner_path(&devices, "emulator-5554").exists(), "another home can't clear the record");
        // A record whose home no longer journals the device is stale.
        save(&a, &[]).unwrap();
        assert_eq!(other_owner(&devices, &b, "emulator-5554").unwrap(), None);
        // An unreadable journal is never "nothing to undo", and its owner keeps the device.
        save(&a, &[entry("emulator-5554")]).unwrap();
        std::fs::write(journal_path(&a), "{not json").unwrap();
        assert!(journal(&a).is_err());
        let as_folder = root.join("folder-journal");
        std::fs::create_dir_all(journal_path(&as_folder)).unwrap();
        assert!(journal(&as_folder).is_err(), "a journal that can't be read (here a folder) is an error, not empty");
        std::fs::create_dir_all(owner_path(&devices, "emulator-5560")).unwrap();
        assert!(other_owner(&devices, &b, "emulator-5560").is_err(), "an owner record that can't be read is an error, not free");
        assert_eq!(other_owner(&devices, &b, "emulator-5554").unwrap(), Some(a.clone()));
        // A stale entry in B's journal while A holds the device: B's detach drops it and never touches the device.
        save(&a, &[entry("emulator-5554")]).unwrap();
        save(&b, &[entry("emulator-5554")]).unwrap();
        let stale = detach_locked(&devices, &b, "emulator-5554").unwrap_err().to_string();
        assert!(stale.contains("stale entry was dropped"), "{stale}");
        assert!(journal(&b).unwrap().is_empty(), "dropped from B's journal");
        assert_eq!(other_owner(&devices, &b, "emulator-5554").unwrap(), Some(a.clone()), "A still owns it");
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(not(windows))] // openssl, which reads the name, isn't part of Windows: without it, no CA is put on a device
    #[test]
    fn two_new_cas_get_different_android_file_names() {
        let dir = std::env::temp_dir().join(format!("fp-ca-names-{}", std::process::id()));
        let (a, b) = (dir.join("a/ca.pem"), dir.join("b/ca.pem"));
        crate::ca::Ca::load_or_create(&a).unwrap();
        crate::ca::Ca::load_or_create(&b).unwrap();
        let (pa, pb) = (std::fs::read_to_string(&a).unwrap(), std::fs::read_to_string(&b).unwrap());
        let (na, nb) = (ca_user_store_path(&pa).unwrap(), ca_user_store_path(&pb).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_ne!(na, nb, "each CA has its own subject, so its own /data/misc/user/0/cacerts-added file");
    }

    #[test]
    fn a_claimed_ca_stays_claimed_through_the_journal_and_old_entries_read_as_confirmed() {
        let mut e = Entry { serial: "emulator-5554".into(), previous_proxy: String::new(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: Some("/x.0".into()), ca_cert: Some("c".into()), ca_placed: false, ca_folder_made: false, attached_unix_ms: None, name: None };
        let back: Entry = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert!(!back.ca_placed, "pending survives a save and load");
        e.ca_placed = true;
        let text = serde_json::to_string(&e).unwrap();
        assert!(!text.contains("ca_placed"), "confirmed is the default, not written: {text}");
        let old: Entry = serde_json::from_str(r#"{"serial":"s","previous_proxy":"","proxy":"p","ca_file":"/x.0","ca_cert":"c"}"#).unwrap();
        assert!(old.ca_placed, "an older journal's entry counts as confirmed, as it did then");
    }

    #[test]
    fn journal_round_trips_and_disappears_when_empty() {
        let dir = std::env::temp_dir().join(format!("fp-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = Entry { serial: "emulator-5554".into(), previous_proxy: ":0".into(), proxy: "10.0.2.2:8901".into(), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: None, name: None };
        save(&dir, std::slice::from_ref(&e)).unwrap();
        assert_eq!(journal(&dir).unwrap(), vec![e]);
        assert!(journal(&dir).unwrap().len() == 1 && !dir.read_dir().unwrap().any(|f| f.unwrap().file_name().to_string_lossy().contains("tmp-")), "written whole, no temporary file left");
        save(&dir, &[]).unwrap();
        assert!(!journal_path(&dir).exists());
        save(&dir, &[]).unwrap(); // nothing to remove: fine
        std::fs::create_dir_all(journal_path(&dir).join("x")).unwrap();
        assert!(save(&dir, &[]).is_err(), "a journal that can't be removed is an error, not silently kept");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attach_refuses_before_touching_the_device() {
        let dir = std::env::temp_dir().join(format!("fp-device-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = Entry { serial: "emulator-5554".into(), previous_proxy: ":0".into(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: None, ca_cert: None, ca_placed: true, ca_folder_made: false, attached_unix_ms: None, name: None };
        save(&dir, &[e]).unwrap();
        // Both refusals come before any adb call (this test has no device).
        let devices = scratch("refuse-devices");
        let twice = attach_locked(&devices, &dir, "emulator-5554", 2, None).unwrap_err().to_string();
        let ca_on_phone = attach_locked(&devices, &dir, "R5CX1", 2, Some("pem")).unwrap_err().to_string();
        let unknown = detach_locked(&devices, &dir, "emulator-5556").unwrap_err().to_string();
        // (A phone without --ca would pass these guards and call adb: not run here, so no device is ever touched.)
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&devices).unwrap();
        assert!(twice.contains("already attached"), "{twice}");
        assert!(ca_on_phone.contains("only works on emulators"), "{ca_on_phone}");
        assert!(unknown.contains("has no journaled changes"), "{unknown}");
    }

    #[test]
    fn a_second_journal_writer_waits_for_the_first() {
        let dir = std::env::temp_dir().join(format!("fp-lock-{}", std::process::id()));
        let (tx, rx) = std::sync::mpsc::channel();
        locked(&dir, || {
            let d = dir.clone();
            std::thread::spawn(move || {
                locked(&d, || ()).unwrap();
                tx.send(()).unwrap();
            });
            assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "it waits while the first holds the lock");
        })
        .unwrap();
        assert!(rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok(), "then it gets its turn");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_unset_previous_proxy_is_restored_as_cleared() {
        assert_eq!(previous_setting(""), ":0");
        assert_eq!(previous_setting("null"), ":0");
        assert_eq!(previous_setting("10.0.2.2:8899"), "10.0.2.2:8899");
    }
}
