//! Android device routing over adb, journaled so every change can be undone (`detach`, `restore`). Stale proxies
//! left on devices were the most common real failure; this sets and clears them deliberately.

use std::path::{Path, PathBuf};
use std::process::Command;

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
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join("device-journal.json")
}

pub fn journal(dir: &Path) -> Vec<Entry> {
    std::fs::read_to_string(journal_path(dir)).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Hold the journal's lock while `f` reads and rewrites it: two lanes attaching at once must not lose an entry
/// (an emulator left on a proxy that `restore` doesn't know about). Released when the file closes.
fn locked<T>(dir: &Path, f: impl FnOnce() -> T) -> Result<T> {
    std::fs::create_dir_all(dir)?;
    let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("device-journal.lock"))?;
    lock.lock().context("lock the device journal")?;
    Ok(f())
}

/// A machine-wide lock for one device, held while its CA slot is checked and changed: two config folders (or users)
/// must not both find the slot free and write it. Taken after the journal lock, always, so the two never deadlock.
fn device_lock(serial: &str) -> Result<std::fs::File> {
    let path = std::env::temp_dir().join(device_lock_name(serial));
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path).with_context(|| format!("open {}", path.display()))?;
    f.lock().context("lock the device")?;
    Ok(f)
}

/// A lock file name for a serial (which may hold `:` for a Wi-Fi device): anything but letters, digits, `.`, `-` is `_`.
fn device_lock_name(serial: &str) -> String {
    let safe: String = serial.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    format!("fault-proxy-device-{safe}.lock")
}

fn save(dir: &Path, entries: &[Entry]) -> Result<()> {
    let path = journal_path(dir);
    if entries.is_empty() {
        let _ = std::fs::remove_file(&path);
        return Ok(());
    }
    std::fs::write(&path, serde_json::to_string_pretty(entries)?).with_context(|| format!("write {}", path.display()))
}

fn adb(serial: &str, args: &[&str]) -> Result<String> {
    let out = Command::new("adb").arg("-s").arg(serial).args(args).output().context("run adb (is it installed?)")?;
    if !out.status.success() {
        bail!("adb {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn is_emulator(serial: &str) -> bool {
    serial.starts_with("emulator-")
}

/// The proxy address a device should use for `port` on this machine.
pub fn proxy_for(serial: &str, port: u16) -> String {
    if is_emulator(serial) { format!("10.0.2.2:{port}") } else { format!("127.0.0.1:{port}") }
}

/// Point a device at `port`. Journals first, so a failure halfway can still be restored.
pub fn attach(dir: &Path, serial: &str, port: u16, ca_pem: Option<&str>) -> Result<Entry> {
    locked(dir, || attach_locked(dir, serial, port, ca_pem))?
}

fn attach_locked(dir: &Path, serial: &str, port: u16, ca_pem: Option<&str>) -> Result<Entry> {
    let _device = device_lock(serial)?;
    let mut entries = journal(dir);
    if entries.iter().any(|e| e.serial == serial) {
        bail!("{serial} is already attached; detach it first");
    }
    if ca_pem.is_some() && !is_emulator(serial) {
        bail!("--ca only works on emulators (it needs root); on a phone, install the CA from its settings");
    }
    let previous = adb(serial, &["shell", "settings", "get", "global", "http_proxy"])?;
    let mut entry = Entry { serial: serial.into(), previous_proxy: previous, proxy: proxy_for(serial, port), reverse_port: None, ca_file: None, ca_cert: None };
    if !is_emulator(serial) {
        entry.reverse_port = Some(port);
    }
    if let Some(pem) = ca_pem {
        let target = ca_user_store_path(pem)?;
        // Checked before journaling: a journaled path is removed on restore. Only a slot confirmed free is
        // installed into and journaled; one already holding this CA is left as it is (and is not removed later).
        ensure_root(serial)?;
        let read = read_slot(serial, &target)?;
        match ca_slot(&read, pem) {
            Slot::Free => {
                entry.ca_file = Some(target);
                entry.ca_cert = Some(cert_only(pem));
            }
            Slot::Ours => {}
            Slot::Other => bail!("{target} on {serial} already holds a different CA; remove it or attach without --ca"),
        }
    }
    entries.push(entry.clone());
    save(dir, &entries)?;

    if let Some(p) = entry.reverse_port {
        adb(serial, &["reverse", &format!("tcp:{p}"), &format!("tcp:{p}")])?;
    }
    if let (Some(pem), Some(target)) = (ca_pem, &entry.ca_file) {
        install_ca(serial, pem, target)?;
    }
    adb(serial, &["shell", "settings", "put", "global", "http_proxy", &entry.proxy])?;
    flush(serial);
    Ok(entry)
}

/// Undo one device's changes and drop its journal entry.
pub fn detach(dir: &Path, serial: &str) -> Result<Entry> {
    locked(dir, || detach_locked(dir, serial))?
}

fn detach_locked(dir: &Path, serial: &str) -> Result<Entry> {
    let _device = device_lock(serial)?;
    let mut entries = journal(dir);
    let i = entries.iter().position(|e| e.serial == serial).ok_or_else(|| anyhow!("{serial} has no journaled changes"))?;
    let entry = entries[i].clone();
    undo(&entry)?;
    entries.remove(i);
    save(dir, &entries)?;
    Ok(entry)
}

fn undo(e: &Entry) -> Result<()> {
    adb(&e.serial, &["shell", "settings", "put", "global", "http_proxy", previous_setting(&e.previous_proxy)])?;
    if let Some(p) = e.reverse_port {
        let _ = adb(&e.serial, &["reverse", "--remove", &format!("tcp:{p}")]);
    }
    if let Some(f) = &e.ca_file {
        ensure_root(&e.serial)?;
        let read = read_slot(&e.serial, f)?;
        if removable(&read, e.ca_cert.as_deref()) {
            adb(&e.serial, &["shell", "rm", "-f", f])?;
        } else if ca_slot(&read, "") != Slot::Free {
            // Replaced since, or journaled by an older fault-proxy that did not record the certificate: not ours to delete.
            eprintln!(
                "{s}: {f} left in place (not provably the CA fault-proxy installed). To see whose it is: adb -s {s} shell cat {f} | openssl x509 -noout -subject -fingerprint -sha256",
                s = e.serial
            );
        }
    }
    flush(&e.serial);
    Ok(())
}

/// What to put back: an unset proxy reads back as "" or "null", and is cleared with ":0".
fn previous_setting(previous: &str) -> &str {
    if previous.is_empty() || previous == "null" { ":0" } else { previous }
}

/// Emulators write settings and files lazily: an emulator shut down right after a change can come back without it
/// (seen 20 Dec: a cleared proxy and a removed CA both reappeared). Flush to disk after every change.
fn flush(serial: &str) {
    let _ = adb(serial, &["shell", "sync"]);
}

/// Undo every journaled change. Devices that aren't connected stay in the journal.
pub fn restore(dir: &Path) -> Vec<(String, Result<()>)> {
    locked(dir, || restore_locked(dir)).unwrap_or_else(|e| vec![("journal".into(), Err(e))])
}

fn restore_locked(dir: &Path) -> Vec<(String, Result<()>)> {
    let mut left = Vec::new();
    let mut report = Vec::new();
    for e in journal(dir) {
        let r = device_lock(&e.serial).and_then(|_held| undo(&e));
        if r.is_err() {
            left.push(e.clone());
        }
        report.push((e.serial.clone(), r));
    }
    let _ = save(dir, &left);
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
            child.stdin.take().map(|mut s| s.write_all(cert_only(pem).as_bytes()));
            child.wait_with_output()
        })
        .context("run openssl")?;
    let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if hash.len() != 8 {
        bail!("couldn't hash the CA certificate");
    }
    Ok(format!("/data/misc/user/0/cacerts-added/{hash}.0"))
}

/// The slot of a user-store CA file: a first line PRESENT followed by its contents, or ABSENT when it is confirmed
/// missing. The folder is listed first, so a file the shell cannot see is never taken for a free slot (`exit 3` is
/// an adb error). Nothing is created here: the folder belongs to Android, and `adb push` makes it when needed.
fn read_slot(serial: &str, file: &str) -> Result<String> {
    let dir = file.rsplit_once('/').map_or("/", |(d, _)| d);
    adb(serial, &["shell", &format!("if [ ! -e {dir} ]; then echo {ABSENT}; elif ls {dir} >/dev/null 2>&1; then if [ -e {file} ]; then echo {PRESENT}; cat {file}; else echo {ABSENT}; fi; else exit 3; fi")])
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

/// Whether undo may delete the CA file it journaled: only while the file still holds the certificate it put there.
/// A journal entry from before `ca_cert` was recorded can't prove that, so it never deletes.
fn removable(read: &str, ours: Option<&str>) -> bool {
    ours.is_some_and(|cert| ca_slot(read, cert) == Slot::Ours)
}

/// Whether `id -u` output says the shell runs as root.
fn root_effective(id_u: &str) -> bool {
    id_u.trim() == "0"
}

/// The slot read's first line: the file does not exist (a failed read is an adb error, never this), or it does.
const ABSENT: &str = "FAULT_PROXY_CA_SLOT_ABSENT";
const PRESENT: &str = "FAULT_PROXY_CA_SLOT_PRESENT";

#[derive(Debug, PartialEq)]
enum Slot {
    Free,
    /// Already holds this CA: the same certificate, compared as DER bytes (so line endings and wrapping don't matter).
    Ours,
    /// Holds something else, or something unreadable as a certificate: refused.
    Other,
}

fn ca_slot(read: &str, pem: &str) -> Slot {
    let read = read.replace("\r\n", "\n");
    let (first, rest) = read.split_once('\n').unwrap_or((read.as_str(), ""));
    match first.trim() {
        ABSENT => Slot::Free,
        PRESENT => match (crate::ca::pem_certificate_der(rest), crate::ca::pem_certificate_der(pem)) {
            (Ok(on_device), Ok(ours)) if on_device == ours => Slot::Ours,
            _ => Slot::Other,
        },
        _ => Slot::Other, // not a slot read at all: never treated as free
    }
}

/// The certificate block of a PEM that also holds the private key: only the certificate goes to a device. A file
/// without a certificate block is returned as it is (it then never matches a slot, and is refused upstream of here).
pub fn cert_only(pem: &str) -> String {
    crate::ca::pem_certificate(pem).unwrap_or_else(|| pem.to_string())
}

/// Called after `ensure_root` (attach checks the slot first), so root is already in effect.
fn install_ca(serial: &str, pem: &str, target: &str) -> Result<()> {
    let tmp = std::env::temp_dir().join(format!("fault-proxy-ca-{}.0", std::process::id()));
    std::fs::write(&tmp, cert_only(pem))?;
    let pushed = adb(serial, &["push", &tmp.to_string_lossy(), target]);
    let _ = std::fs::remove_file(&tmp);
    pushed?;
    adb(serial, &["shell", &format!("chown system:system {target} && chmod 644 {target} && restorecon {target}")])?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_cert_extraction() {
        assert_eq!(proxy_for("emulator-5554", 8901), "10.0.2.2:8901");
        assert_eq!(proxy_for("RFCT42N944B", 8901), "127.0.0.1:8901");
        let pem = "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n";
        let cert = cert_only(pem);
        assert!(cert.starts_with("-----BEGIN CERTIFICATE-----") && !cert.contains("SECRET"), "{cert}");
    }

    /// A real CA's certificate, and another one's.
    fn two_certs() -> (String, String) {
        let a = crate::ca::generate_pem("slot test a").unwrap();
        let b = crate::ca::generate_pem("slot test b").unwrap();
        (cert_only(&a), cert_only(&b))
    }

    #[test]
    fn undo_removes_only_the_certificate_it_installed() {
        let (cert, other) = two_certs();
        let present = |body: &str| format!("{PRESENT}\n{body}");
        assert!(removable(&present(&cert), Some(&cert)));
        assert!(removable(&present(&cert).replace('\n', "\r\n"), Some(&cert)), "line endings aside");
        assert!(!removable(&present(&other), Some(&cert)), "replaced since: someone else's");
        assert!(!removable(&format!("{ABSENT}\n"), Some(&cert)), "already gone: nothing to remove");
        assert!(!removable(&format!("{ABSENT}\n"), None));
        assert!(!removable(&present(&cert), None), "an old journal entry can't prove ownership, so it never deletes");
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
        assert_eq!(ca_slot(&format!("{ABSENT}\n"), &with_key), Slot::Free);
        assert_eq!(ca_slot(&format!("{PRESENT}\n{cert}"), &with_key), Slot::Ours);
        let rewrapped = cert.lines().collect::<Vec<_>>().join("\r\n");
        assert_eq!(ca_slot(&format!("{PRESENT}\r\n{rewrapped}"), &with_key), Slot::Ours, "CRLF doesn't matter");
        assert_eq!(ca_slot(&format!("{PRESENT}\n{other}"), &with_key), Slot::Other);
        assert_eq!(ca_slot(&format!("{PRESENT}\n"), &with_key), Slot::Other, "an existing empty file is not ours, and not free");
        assert_eq!(ca_slot(&format!("{PRESENT}\n{ABSENT}\n"), &with_key), Slot::Other, "a file that holds the marker is still a file");
        assert_eq!(ca_slot("", &with_key), Slot::Other, "no marker: never free");
        assert_eq!(ca_slot(&cert, &with_key), Slot::Other, "no marker: never ours either");
    }

    #[test]
    fn a_second_user_of_a_device_waits_for_the_first() {
        let serial = format!("fp-test-{}", std::process::id());
        let held = device_lock(&serial).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let s = serial.clone();
        let t = std::thread::spawn(move || {
            let _second = device_lock(&s).unwrap();
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(), "it waits while the first holds the device");
        drop(held);
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        t.join().unwrap();
        let _ = std::fs::remove_file(std::env::temp_dir().join(device_lock_name(&serial)));
    }

    #[test]
    fn a_device_lock_name_is_a_plain_file_name() {
        assert_eq!(device_lock_name("emulator-5554"), "fault-proxy-device-emulator-5554.lock");
        assert_eq!(device_lock_name("192.168.1.20:5555"), "fault-proxy-device-192.168.1.20_5555.lock");
        assert_eq!(device_lock_name("../x/y"), "fault-proxy-device-.._x_y.lock");
    }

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
    fn journal_round_trips_and_disappears_when_empty() {
        let dir = std::env::temp_dir().join(format!("fp-journal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = Entry { serial: "emulator-5554".into(), previous_proxy: ":0".into(), proxy: "10.0.2.2:8901".into(), reverse_port: None, ca_file: None, ca_cert: None };
        save(&dir, std::slice::from_ref(&e)).unwrap();
        assert_eq!(journal(&dir), vec![e]);
        save(&dir, &[]).unwrap();
        assert!(!journal_path(&dir).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn attach_refuses_before_touching_the_device() {
        let dir = std::env::temp_dir().join(format!("fp-device-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let e = Entry { serial: "emulator-5554".into(), previous_proxy: ":0".into(), proxy: "10.0.2.2:1".into(), reverse_port: None, ca_file: None, ca_cert: None };
        save(&dir, &[e]).unwrap();
        // Both refusals come before any adb call (this test has no device).
        let twice = attach(&dir, "emulator-5554", 2, None).unwrap_err().to_string();
        let ca_on_phone = attach(&dir, "R5CX1", 2, Some("pem")).unwrap_err().to_string();
        let unknown = detach(&dir, "emulator-5556").unwrap_err().to_string();
        // A phone without --ca passes the guard and only then fails at adb (no device here).
        let phone = attach(&dir, "R5CX1", 2, None).unwrap_err().to_string();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(twice.contains("already attached"), "{twice}");
        assert!(ca_on_phone.contains("only works on emulators"), "{ca_on_phone}");
        assert!(unknown.contains("has no journaled changes"), "{unknown}");
        assert!(!phone.contains("only works on emulators"), "{phone}");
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
