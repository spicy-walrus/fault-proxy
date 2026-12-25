//! `zesty-fault-proxy start` and `stop`, through the real binary. Each test has a home and ports of its own.
#![allow(clippy::unwrap_used)]

use std::io::{Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

mod common;

struct Home {
    dir: tempfile::TempDir,
    control: String,
}

impl Home {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap(), control: format!("127.0.0.1:{}", common::free_port()) }
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join("cfg")
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
        c.args(args).env("HOME", self.dir.path()).env("FAULT_PROXY_HOME", self.folder()).env("FAULT_PROXY_CONTROL", &self.control).env_remove("FAULT_PROXY_SECRET").stdin(Stdio::null());
        c
    }

    /// Starts it, or says why not.
    fn started(&self) {
        let (code, out, err) = self.run(&["start", "--port", "0"]);
        assert_eq!(code, Some(0), "start: {out}{err}");
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        said(self.command(args).output().unwrap())
    }

    fn health(&self) -> Option<Value> {
        let (code, out, _) = self.run(&["status"]);
        (code == Some(0)).then(|| serde_json::from_str::<Value>(&out).unwrap()["health"].clone())
    }
}

/// Nothing that a test started goes on after it.
impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.command(&["stop", "--anyway"]).output();
    }
}

fn said(out: Output) -> (Option<i32>, String, String) {
    (out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn start_puts_it_in_the_background_says_what_it_reads_and_stop_ends_it() {
    let h = Home::new();
    // `output()` waits until nobody holds its pipes any more: the daemon must not.
    let (code, out, err) = h.run(&["start", "--port", "0"]);
    assert_eq!((code, err.as_str()), (Some(0), ""), "{out}");
    assert!(out.contains(" started: ") && out.contains(&h.control) && out.contains("It reads: nothing yet. What gets through it is real"), "{out}");
    let health = h.health().unwrap();
    assert_eq!(health["started_by"], "start");
    let pid = health["pid"].as_u64().unwrap();
    assert!(out.contains(&format!("process {pid}")), "{out}");
    #[cfg(unix)]
    assert_eq!(std::fs::metadata(h.folder().join("start.log")).unwrap().permissions().mode() & 0o777, 0o600);
    #[cfg(windows)]
    fault_proxy::private::only_mine(&h.folder().join("start.log")).unwrap();

    let (code, out, err) = h.run(&["start"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(out.contains("runs already") && out.contains("It reads: nothing yet"), "{out}");
    // What wasn't done isn't passed over.
    let (code, out, err) = h.run(&["start", "--target", "api.example.test", "--wireguard"]);
    assert_eq!(code, Some(3));
    assert!(out.contains("It reads: nothing yet") && err.contains("NOT applied: --target api.example.test --wireguard"), "{out}{err}");
    // One that is as it is by itself was asked for all the same. The port it has is no news.
    let (code, _, err) = h.run(&["start", "--port", "8899", "--seed", "1"]);
    assert!(code == Some(3) && err.contains("NOT applied: --port 8899 --seed 1"), "{err}");
    let port = health["proxy"].as_str().unwrap().rsplit(':').next().unwrap();
    assert_eq!(h.run(&["start", "--port", port]).0, Some(0));
    assert_eq!(h.health().unwrap()["pid"], pid);

    let (code, out, err) = h.run(&["stop"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(out.starts_with("Stopped."), "{out}");
    #[cfg(unix)]
    {
        // Z: it has ended, and nobody has collected it, as in a container without an init process.
        let state = Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap().stdout;
        assert!(state.trim_ascii().is_empty() || state.trim_ascii().starts_with(b"Z"), "it still runs: {}", String::from_utf8_lossy(&state));
    }
    let (code, out, _) = h.run(&["stop"]);
    assert!(code == Some(0) && out.contains("isn't running"), "{out}");
}

#[test]
fn start_reads_the_hosts_it_is_given_from_the_first_moment_and_finds_no_file_of_the_users() {
    let h = Home::new();
    let (code, out, err) = said(h.command(&["start", "--port", "0", "--target", "api.example.test", "--target", "shop.example.test"]).current_dir("/").output().unwrap());
    assert_eq!((code, err.as_str()), (Some(0), ""));
    assert!(out.contains("It reads: api.example.test, shop.example.test. Everything else passes unread"), "{out}");
    // Two windows may start it together: only what isn't so is told.
    let (code, _, err) = h.run(&["start", "--target", "Shop.example.test"]);
    assert_eq!((code, err.as_str()), (Some(0), ""));
    let (code, _, err) = h.run(&["start", "--target", "shop.example.test", "--target", "new.example.test", "--wireguard"]);
    assert!(code == Some(3) && err.contains("NOT applied: --target new.example.test --wireguard"), "{err}");

    // Started in `/`, as a window does: a path from there would lead to any file of the user.
    let private = h.dir.path().canonicalize().unwrap().join("private");
    std::fs::write(&private, "mine").unwrap();
    std::fs::write(h.folder().join("files/here"), "of its own folder").unwrap();
    let proxy = h.health().unwrap()["proxy"].as_str().unwrap().to_string();
    let served = |file: &str| {
        let secret = std::fs::read_to_string(h.folder().join("control-secret")).unwrap();
        let body = serde_json::json!({"id": "f", "match": {"path": "/a"}, "respond": {"status": 200, "body_file": file}}).to_string();
        let curl = |args: &[&str]| String::from_utf8(Command::new("curl").args(["-sS", "-m", "10"]).args(args).output().unwrap().stdout).unwrap();
        curl(&["-X", "DELETE", "-H", &format!("Authorization: Bearer {}", secret.trim()), &format!("http://{}/v1/sessions/default/rules", h.control)]);
        curl(&["-H", &format!("Authorization: Bearer {}", secret.trim()), "-d", &body, &format!("http://{}/v1/sessions/default/rules", h.control)]);
        curl(&["-k", "--noproxy", "", "--proxy", &format!("http://{proxy}"), "https://api.example.test/a"])
    };
    assert_eq!(served("here"), "of its own folder");
    for file in [private.strip_prefix(private.ancestors().last().unwrap()).unwrap(), &private, std::path::Path::new("../../private")] {
        assert!(!served(file.to_str().unwrap()).contains("mine"), "{file:?}");
    }
}

#[test]
fn two_starts_at_once_make_one_daemon_and_leave_its_log_alone() {
    let h = Home::new();
    let both: Vec<_> = (0..2).map(|_| h.command(&["start", "--port", "0"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap()).collect();
    let mut ends: Vec<_> = both.into_iter().map(|c| said(c.wait_with_output().unwrap())).collect();
    ends.sort();
    assert!(ends[0].0 == Some(0) && ends[0].1.contains(" started: "), "{ends:?}");
    assert!(ends[1].0 == Some(3) && ends[1].1.contains("runs already") && ends[1].2.contains("NOT applied: --port 0"), "{ends:?}");
    assert!(std::fs::read_to_string(h.folder().join("start.log")).unwrap().contains(&format!("\n  control  {}", h.control)), "the log of the one that runs");
    assert!(!h.folder().join("start.log.old").exists());
}

#[test]
fn a_secret_in_the_environment_is_for_another_daemon() {
    let h = Home::new();
    let (code, out, err) = said(h.command(&["start", "--port", "0"]).env("FAULT_PROXY_SECRET", "of another one").output().unwrap());
    assert_eq!(code, Some(0), "{out}{err}");
    let (code, out, err) = said(h.command(&["stop"]).env("FAULT_PROXY_SECRET", "of another one").output().unwrap());
    assert_eq!(code, Some(0), "{out}{err}");
}

#[test]
fn start_says_why_it_did_not() {
    let h = Home::new();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let udp = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    let wg = udp.local_addr().unwrap().port().to_string();
    let rules = h.dir.path().join("none.yaml");
    for (args, why) in [
        (vec!["start", "--port", &port], "with --port"),
        // Before it answers: else it would be said to run, and die.
        (vec!["start", "--port", "0", "--wireguard", "--wg-port", &wg], "with --wg-port"),
        (vec!["start", "--port", "0", "--target", "not a host"], "--target"),
        (vec!["start", "--port", "0", "--rules", rules.to_str().unwrap()], "none.yaml"),
    ] {
        let (code, out, err) = h.run(&args);
        assert!(code == Some(3) && out.is_empty() && err.contains("didn't start") && err.contains(why), "{args:?}: {out}{err}");
        assert!(h.health().is_none(), "{args:?}: nothing is left running");
    }
    // None of these came up. The words of one that did, and died, outlive any number of them.
    std::fs::write(h.folder().join("start.log"), "zesty-fault-proxy 0\n  proxy    x\n  control  x\nwhy it died\n").unwrap();
    for _ in 0..2 {
        assert_eq!(h.run(&["start", "--port", &port]).0, Some(3));
        assert!(std::fs::read_to_string(h.folder().join("start.log.old")).unwrap().contains("why it died"));
    }

    // One that answers, and then not any more: it runs, and what it reads isn't known.
    let stalls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = stalls.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let mut silent = Vec::new();
        while let Ok((mut sock, _)) = stalls.accept() {
            let mut request = [0; 1024];
            let n = sock.read(&mut request).unwrap_or(0);
            if String::from_utf8_lossy(&request[..n]).starts_with("GET /v1/health ") {
                let body = r#"{"version":"9","proxy":"127.0.0.1:1","pid":1}"#;
                let _ = write!(sock, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            } else {
                silent.push(sock);
            }
        }
    });
    let from = std::time::Instant::now();
    let (code, out, err) = said(h.command(&["start"]).env("FAULT_PROXY_CONTROL", &address).output().unwrap());
    assert!(code == Some(3) && out.contains("runs already") && err.contains("What it reads isn't known"), "{out}{err}");
    // And a start that waits for another one doesn't wait for ever.
    let lock = std::fs::File::create(h.folder().join("start.lock")).unwrap();
    lock.lock().unwrap();
    let (code, _, err) = h.run(&["start", "--port", "0"]);
    assert!(code == Some(3) && err.contains("Another start"), "{err}");
    drop(lock);
    assert!(from.elapsed().as_secs() < 25, "{:?}", from.elapsed());

    // The control address: another program, another machine, and one more word of `serve`.
    let elsewhere = |control: &str, args: &[&str]| said(h.command(args).env("FAULT_PROXY_CONTROL", control).output().unwrap());
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = other.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        while let Ok((mut sock, _)) = other.accept() {
            let _ = sock.read(&mut [0; 1024]);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        }
    });
    for args in [["start"], ["stop"]] {
        let (code, _, err) = elsewhere(&address, &args);
        assert!(code == Some(3) && err.contains("isn't zesty-fault-proxy, or it hangs. Nothing was st"), "{args:?}: {err}");
    }
    for control in ["192.0.2.1:8790", "127.0.0.1:0", "[::1]:8790"] {
        let (code, _, err) = elsewhere(control, &["start"]);
        assert!(code == Some(3) && err.contains("this machine only"), "{control}: {err}");
    }
    assert_eq!(h.run(&["start", "--control-port", "9000"]).0, Some(2));
    assert_eq!(h.run(&["serve", "--started-by", "start"]).0, Some(2), "stop goes by it");
}

#[test]
fn stop_ends_only_what_start_started_and_nothing_that_is_in_use_unasked() {
    let h = Home::new();
    let port = h.control.rsplit(':').next().unwrap().to_string();
    let mut typed = h.command(&["serve", "--port", "0", "--control-port", &port]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let up = || (0..200).any(|_| h.health().is_some() || { std::thread::sleep(std::time::Duration::from_millis(50)); false });
    assert!(up());
    for args in [&["stop"][..], &["stop", "--anyway"]] {
        let (code, _, err) = h.run(args);
        assert!(code == Some(3) && err.contains("wasn't started with zesty-fault-proxy start"), "{err}");
    }
    // Another folder: neither is touched, nor asked with the other's secret.
    let theirs = Home { dir: tempfile::tempdir().unwrap(), control: h.control.clone() };
    for (args, why) in [(["start"], "another zesty-fault-proxy runs"), (["stop"], "folder of its own")] {
        let (code, _, err) = theirs.run(&args);
        assert!(code == Some(3) && err.contains(why), "{err}");
    }
    assert!(typed.try_wait().unwrap().is_none(), "it still runs");
    typed.kill().unwrap();
    typed.wait().unwrap();

    h.started();
    let pid = h.health().unwrap()["pid"].clone();
    assert_eq!(h.run(&["session", "new", "lane", "--port", "0", "--target", "api.example.test"]).0, Some(0));
    // What any session reads is read, whoever asks.
    let (code, out, _) = h.run(&["start"]);
    assert!(code == Some(0) && out.contains("It reads: nothing in the session default, and api.example.test in others. Everything else passes unread"), "{out}");
    let (code, out, err) = h.run(&["stop"]);
    assert!(code == Some(3) && out.is_empty() && err.contains("session lane ends, with 0 rules armed\n") && err.contains("--anyway"), "{out}{err}");
    #[cfg(not(windows))] // no saved runs there yet
    {
        assert_eq!(h.run(&["session", "new", "rec", "--port", "0", "--save-run"]).0, Some(0));
        assert!(h.run(&["stop"]).2.contains("session rec ends, with 0 rules armed, and its run is NOT saved"));
        let run = serde_json::from_str::<Value>(&h.run(&["session", "list"]).1).unwrap()["sessions"].as_array().unwrap().iter().find_map(|s| s["run_id"].as_str().map(str::to_string)).unwrap();
        assert_eq!(h.run(&["session", "end", "rec", "--run-id", &run]).0, Some(0));
    }
    assert_eq!(h.health().unwrap()["pid"], pid);
    assert_eq!(h.run(&["session", "end", "lane"]).0, Some(0));
    let rules = h.dir.path().join("rules.yaml");
    std::fs::write(&rules, "version: 1\nrules:\n  - { id: one, match: { path: /a }, respond: { status: 503 } }\n").unwrap();
    assert_eq!(h.run(&["arm", rules.to_str().unwrap()]).0, Some(0));
    let (code, _, err) = h.run(&["stop"]);
    assert!(code == Some(3) && err.contains("session default ends, with 1 rule armed"), "{err}");
    let (code, out, _) = h.run(&["stop", "--anyway"]);
    assert!(code == Some(0) && out.starts_with("Stopped."), "{out}");
}

#[cfg(unix)] // Windows ends no process by its number: tests/windows.rs has what stands in for this
#[test]
fn stop_ends_no_process_that_only_the_answer_calls_ours() {
    let h = Home::new();
    let (code, _, err) = h.run(&["start", "--port", "0"]);
    assert_eq!(code, Some(0), "{err}");
    let mut other = Command::new("sleep").arg("60").spawn().unwrap();
    let mut gone = Command::new("true").spawn().unwrap();
    gone.wait().unwrap();
    // One that isn't ours, one of ours at another address, and one that nobody can look at.
    let theirs = h.health().unwrap()["pid"].as_u64().unwrap();
    for (pid, why) in [(u64::from(other.id()), "is no zesty-fault-proxy that start started there"), (theirs, "is no zesty-fault-proxy that start started there"), (gone.id().into(), "can't be looked at")] {
        let control = stand_in(move |path| if path == "/v1/health" { format!(r#"{{"version": "1", "proxy": "127.0.0.1:1", "started_by": "start", "pid": {pid}}}"#) } else { r#"{"sessions": [{"name": "default", "armed": 0}]}"#.into() });
        for args in [&["stop"][..], &["stop", "--anyway"]] {
            let (code, out, err) = said(h.command(args).env("FAULT_PROXY_CONTROL", &control).output().unwrap());
            assert!(code == Some(3) && out.is_empty() && err.contains(why) && err.contains("Nothing was stopped"), "{pid}: {out}{err}");
        }
    }
    assert!(other.try_wait().unwrap().is_none() && h.health().is_some(), "both still run");
    other.kill().unwrap();
    other.wait().unwrap();
}

#[cfg(unix)] // by its mode. tests/windows.rs has what counts there
#[test]
fn the_settings_folder_is_for_its_user_alone() {
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let new = Home::new();
    assert_eq!(new.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(mode(&new.folder()), 0o700);
    // The usual one, as an older version made it. The folder above it is not ours, nor is one that somebody named.
    let (old, named) = (Home::new(), Home::new());
    let config = old.dir.path().join(".config");
    for dir in [&config, &config.join("fault-proxy"), &named.folder()] {
        std::fs::create_dir(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(old.command(&["start", "--port", "0"]).env_remove("FAULT_PROXY_HOME").output().unwrap().status.success());
    let stopped = old.command(&["stop"]).env_remove("FAULT_PROXY_HOME").output().unwrap();
    assert!(stopped.status.success(), "{}", String::from_utf8_lossy(&stopped.stderr));
    assert_eq!(named.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!([mode(&config), mode(&config.join("fault-proxy")), mode(&named.folder())], [0o755, 0o700, 0o755]);
}

#[tokio::test]
async fn a_zesty_is_known_without_its_secret() {
    let h = Home::new();
    assert!(!fault_proxy::client::is_zesty(h.control.parse().unwrap()).await);
    h.started();
    assert!(fault_proxy::client::is_zesty(h.control.parse().unwrap()).await);
    // One that sends a byte now and then doesn't hold a command up.
    let drips = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = drips.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut sock, _) = drips.accept().unwrap();
        while sock.write_all(b"H").is_ok() {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    });
    let from = std::time::Instant::now();
    assert!(!fault_proxy::client::is_zesty(address).await && from.elapsed().as_secs() < 3, "{:?}", from.elapsed());
    assert_eq!(fault_proxy::client::another(fault_proxy::client::DEFAULT_CONTROL.parse().unwrap()).await, None, "it is no other than itself");
}

/// What the last one said may tell why it died. If it can't be put away, it is kept, and nothing is started over it.
#[test]
fn a_log_that_cannot_be_put_away_is_not_lost() {
    let h = Home::new();
    let log = h.folder().join("start.log");
    std::fs::create_dir_all(h.folder().join("start.log.old/something")).unwrap();
    // Not all of it is text: a panic can print what an app sent.
    let last = b"zesty-fault-proxy 0\n  proxy    x\n  control  x\nwhy it died \xff\n";
    std::fs::write(&log, last).unwrap();
    let (code, out, err) = h.run(&["start", "--port", "0"]);
    assert!(code == Some(3) && out.is_empty() && err.contains("start.log.old") && err.contains("Nothing was started"), "{code:?} {out}{err}");
    assert_eq!(std::fs::read(&log).unwrap(), last);
    assert!(h.health().is_none());
    // Out of the way, it goes on, and the last words are where they belong.
    std::fs::remove_dir_all(h.folder().join("start.log.old")).unwrap();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(std::fs::read(h.folder().join("start.log.old")).unwrap(), last);
    // One that can't be read, as after `sudo`, may say it too.
    #[cfg(unix)] // it shuts the file by its mode
    {
        assert_eq!(h.run(&["stop", "--anyway"]).0, Some(0));
        std::fs::write(&log, "not to be read\n  control  x\n").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
        let old = h.folder().join("start.log.old");
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(std::fs::read_to_string(&old).unwrap().starts_with("not to be read"));
    }
}

/// Stands where zesty would, and answers each path with what `reply` has for it.
#[cfg(unix)]
fn stand_in(reply: impl Fn(&str) -> String + Send + 'static) -> String {
    let there = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = there.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        while let Ok((mut sock, _)) = there.accept() {
            let mut request = [0; 1024];
            let n = sock.read(&mut request).unwrap_or(0);
            let body = reply(String::from_utf8_lossy(&request[..n]).split(' ').nth(1).unwrap_or_default());
            let _ = write!(sock, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    address
}

/// The file may be somebody else's.
#[test]
fn a_rules_file_that_lets_writes_through_says_so_at_the_start() {
    // Also when its log is slow, as on a busy machine: the daemon gives it a second.
    for ms in ["0", "1200"] {
        let h = Home::new();
        let file = h.dir.path().join("theirs.yaml");
        std::fs::write(&file, "version: 1\ntargets: [api.example.test]\nallow_writes: [{ method: POST, path: '/pay/**' }]\n").unwrap();
        let (code, _, err) = said(h.command(&["start", "--port", "0", "--rules", file.to_str().unwrap()]).env("FAULT_PROXY_TEST_LOG_MS", ms).output().unwrap());
        assert!(code == Some(0) && err.contains("theirs.yaml lets these writes reach the real API (allow_writes): POST any host it reads/pay/**\n"), "{ms}: {err}");
        assert!(ms == "0" || err.contains("not all that zesty-fault-proxy warned of at this start is written yet"), "{err}");
    }
    let many: String = (1..=200).map(|n| format!("  - {{ method: POST, path: /p{n} }}\n")).collect();
    let many = fault_proxy::rules::parse(&format!("version: 1\nallow_writes:\n{many}")).unwrap().lets_through().unwrap();
    assert!(many.contains("/p5, and 195 more") && !many.contains("/p6"), "{many}");
}
