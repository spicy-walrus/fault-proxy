//! What the first start makes: the CA, the control secret and the WireGuard keys. Each is there whole or not at all, and two
//! processes that make it at the same moment end up with the same one.
#![allow(clippy::unwrap_used)] // tests panic on purpose

use std::path::{Path, PathBuf};

use fault_proxy::ca::Ca;
use fault_proxy::control::load_or_create_secret;
use fault_proxy::wireguard::{add_peer, list_peers, remove_peer, server_secret};

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fp-first-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("wireguard")).unwrap();
    dir
}

type Make = fn(&Path) -> anyhow::Result<Vec<u8>>;

/// Each file, and how it is made or read.
const FILES: [(&str, Make); 3] = [
    ("ca.pem", |d| Ok(Ca::load_or_create(&d.join("ca.pem"))?.cert_der().to_vec())),
    ("control-secret", |d| Ok(load_or_create_secret(&d.join("control-secret"))?.into_bytes())),
    ("wireguard/server.key", |d| Ok(server_secret(d)?.to_bytes().to_vec())),
];

/// What `make` gives to each of eight who ask at the same moment.
fn at_once<T: Send>(make: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let start = std::sync::Barrier::new(8);
    std::thread::scope(|s| {
        let all: Vec<_> = (0..8).map(|i| { let (start, make) = (&start, &make); s.spawn(move || { start.wait(); make(i) }) }).collect();
        all.into_iter().map(|t| t.join().unwrap()).collect()
    })
}

#[test]
fn a_file_that_a_cut_short_start_left_empty_is_made_anew() {
    let dir = dir("empty");
    for (file, make) in FILES {
        let path = dir.join(file);
        std::fs::write(&path, "").unwrap();
        // In a container the next start has the same process id, and so the same name for its unfinished file.
        let unfinished = path.with_extension(format!("tmp-{}", std::process::id()));
        std::fs::write(&unfinished, "half").unwrap();
        let made = make(&dir).unwrap_or_else(|e| panic!("{file}: {e:#}"));
        assert!(!made.is_empty(), "{file}");
        assert_eq!(make(&dir).unwrap(), made, "{file} stays the same");
        assert!(!unfinished.exists(), "{file}");
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777, 0o600, "{file}");
        #[cfg(windows)]
        fault_proxy::private::only_mine(&path).unwrap();
    }
}

#[test]
fn starts_at_the_same_moment_end_up_with_the_same_files() {
    for round in 0..5 {
        let dir = dir(&format!("race{round}"));
        for (file, make) in FILES {
            let all: Vec<_> = at_once(|_| make(&dir)).into_iter().map(|r| r.unwrap_or_else(|e| panic!("{file}: {e:#}"))).collect();
            assert!(all.iter().all(|one| *one == all[0]), "{file}");
            assert_eq!(make(&dir).unwrap(), all[0], "{file}: and it is the one on disk");
        }
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        // Windows can't hold a folder, so a file is held. It stays: removed, two could each hold one of their own.
        assert_eq!(names.len(), if cfg!(windows) { 4 } else { 3 }, "nothing else is left: {names:?}");
    }
}

#[test]
fn peers_added_at_the_same_moment_get_an_address_each() {
    let dir = dir("peers");
    let made = at_once(|i| add_peer(&dir, &format!("phone{i}")).unwrap());
    let mut kept = made.clone();
    kept.sort_by_key(|p| p.address);
    assert!(kept.windows(2).all(|two| two[0].address != two[1].address), "{kept:?}");
    assert_eq!(list_peers(&dir).unwrap(), kept);
    let same = at_once(|_| add_peer(&dir, "one").is_ok());
    assert_eq!(same.iter().filter(|ok| **ok).count(), 1, "one name, one phone");
}

#[test]
fn a_name_that_differs_only_in_its_capitals_never_replaces_a_phone() {
    // On a Mac's usual file system both are the same file.
    let dir = dir("capitals");
    let first = add_peer(&dir, "Phone").unwrap();
    let why = add_peer(&dir, "phone").unwrap_err().to_string();
    assert!(why.contains("Phone"), "it says which is there: {why}");
    assert_eq!(list_peers(&dir).unwrap(), [first]);
    assert!(!remove_peer(&dir, "phone").unwrap(), "nor removes one");
    assert_eq!(list_peers(&dir).unwrap().len(), 1);
    assert!(remove_peer(&dir, "Phone").unwrap());
}

#[test]
fn a_damaged_file_is_named() {
    let dir = dir("damaged");
    for (file, make) in FILES {
        if file == "control-secret" {
            continue; // any text is a secret
        }
        std::fs::write(dir.join(file), "-----BEGIN PRIV").unwrap();
        let why = format!("{:#}", make(&dir).unwrap_err());
        assert!(why.replace('\\', "/").contains(file), "{why}");
        assert_eq!(std::fs::read_to_string(dir.join(file)).unwrap(), "-----BEGIN PRIV", "never overwritten: a key may be in it");
    }
}
