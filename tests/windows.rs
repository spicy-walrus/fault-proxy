//! What is another thing on Windows: who may get at the keys, `start` and `stop`, and what isn't done yet.
#![cfg(windows)]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod common;
use common::open_to_others;

struct Home {
    dir: tempfile::TempDir,
    /// Where in it the settings are.
    below: PathBuf,
    control: String,
}

impl Home {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap(), below: "cfg".into(), control: format!("127.0.0.1:{}", common::free_port()) }
    }

    fn folder(&self) -> PathBuf {
        self.dir.path().join(&self.below)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
        c.args(args).env("FAULT_PROXY_HOME", self.folder()).env("FAULT_PROXY_CONTROL", &self.control).env_remove("FAULT_PROXY_SECRET").env_remove("HOME").stdin(Stdio::null());
        c
    }

    fn run(&self, args: &[&str]) -> (Option<i32>, String) {
        let out = self.command(args).output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = self.command(&["stop", "--anyway"]).output();
    }
}

/// `doctor` goes by the same list of rights, and names who else is on it.
#[test]
fn doctor_says_who_else_may_get_at_a_secret() {
    let h = Home::new();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    let (_, said) = h.run(&["doctor"]);
    assert!(said.matches("(yours alone)").count() == 2 && !said.contains("is open to"), "{said}");
    open_to_others(&h.folder().join("control-secret"), "");
    let (code, said) = h.run(&["doctor"]);
    assert!(code == Some(1) && said.contains("Other users of this machine can read a secret.") && said.contains("control-secret is open to AU (") && said.matches("(yours alone)").count() == 1, "{code:?} {said}");
}

#[test]
fn every_file_with_a_secret_is_for_its_user_alone() {
    let h = Home::new();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(h.run(&["wg", "peer", "add", "phone", "--endpoint", "192.0.2.1"]).0, Some(0));
    assert_eq!(h.run(&["agents", "allow-writes", "on"]).0, Some(0));
    for file in ["", "ca.pem", "control-secret", "start.log", "agents-may-let-writes-through", "wireguard", "wireguard/server.key", "wireguard/peers/phone.json", "wireguard/phone.conf"] {
        let path = h.folder().join(file);
        assert!(path.exists() || file.ends_with(".key"), "{file}");
        if path.exists() {
            fault_proxy::private::only_mine(&path).unwrap_or_else(|e| panic!("{file}: {e}"));
        }
    }
}

#[test]
fn a_folder_that_others_may_change_is_refused_and_nothing_is_put_there() {
    let h = Home::new();
    std::fs::create_dir(h.folder()).unwrap();
    open_to_others(&h.folder(), "(OI)(CI)");
    for args in [&["start", "--port", "0"][..], &["serve", "--port", "0", "--control-port", "0"], &["wg", "peer", "add", "phone", "--endpoint", "192.0.2.1"]] {
        let (code, said) = h.run(args);
        assert!(code != Some(0) && said.contains("others may get at") && said.contains("AU"), "{args:?}: {said}");
    }
    for file in ["ca.pem", "control-secret", "wireguard/peers/phone.json"] {
        assert!(!h.folder().join(file).exists(), "{file}");
    }
}

#[test]
fn a_secret_that_others_may_read_is_not_used() {
    let h = Home::new();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(h.run(&["stop"]).0, Some(0));
    for file in ["control-secret", "ca.pem"] {
        let path = h.folder().join(file);
        let kept = std::fs::read(&path).unwrap();
        open_to_others(&path, "");
        let (code, said) = h.run(&["start", "--port", "0"]);
        assert!(code != Some(0) && said.contains("others may get at") && said.contains(file), "{file}: {said}");
        assert_eq!(std::fs::read(&path).unwrap(), kept, "{file}");
        assert!(Command::new("icacls").arg(&path).args(["/remove", "*S-1-5-11"]).output().unwrap().status.success());
    }
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
}

/// Windows needs two seconds to say that nobody listens, and `start` once took that for a program that hangs.
#[test]
fn it_starts_again_right_after_it_was_stopped_on_the_same_ports() {
    let h = Home::new();
    let port = common::free_port().to_string();
    for _ in 0..3 {
        let began = Instant::now();
        let (code, said) = h.run(&["start", "--port", &port]);
        assert!(code == Some(0) && said.contains(" started: "), "{said}");
        println!("start took {:?}", began.elapsed());
        let began = Instant::now();
        let (code, said) = h.run(&["stop"]);
        assert!(code == Some(0) && said.starts_with("Stopped."), "{said}");
        println!("stop took {:?}", began.elapsed());
        // It is over, and not only about to be: its port is free.
        std::net::TcpListener::bind(("127.0.0.1", port.parse().unwrap())).unwrap();
    }
}

#[test]
fn stop_leaves_one_alone_that_start_did_not_start() {
    let h = Home::new();
    let port = h.control.rsplit(':').next().unwrap();
    let mut serve = h.command(&["serve", "--port", "0", "--control-port", port]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while h.run(&["status"]).0 != Some(0) {
        assert!(Instant::now() < until, "it never came");
    }
    let (code, said) = h.run(&["stop", "--anyway"]);
    assert!(code != Some(0) && said.contains("wasn't started with zesty-fault-proxy start"), "{said}");
    // Nor by the API alone.
    let secret = std::fs::read_to_string(h.folder().join("control-secret")).unwrap();
    let asked = std::thread::scope(|_| {
        let client = fault_proxy::client::Client::new(h.control.parse().unwrap(), secret.trim().into());
        tokio::runtime::Runtime::new().unwrap().block_on(async { client.call("POST", "/v1/stop", None).await.unwrap().0 })
    });
    assert_eq!(asked, 409);
    assert!(serve.try_wait().unwrap().is_none(), "it runs on");
    serve.kill().unwrap();
    serve.wait().unwrap();
}

#[test]
fn what_isnt_done_yet_says_so_and_refuses() {
    let h = Home::new();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    let (code, said) = h.run(&["session", "new", "s", "--save-run"]);
    assert!(code != Some(0) && said.contains("don't work on Windows yet"), "{said}");
    let (_, there) = h.run(&["session", "list"]);
    assert!(!there.contains("\"s\""), "no session that seems to save: {there}");
    let (code, said) = h.run(&["runs", "list"]);
    assert!(code != Some(0) && said.contains("don't work on Windows yet"), "{said}");
    let (code, said) = h.run(&["runs", "list"]);
    assert!(code == Some(3) && said.contains("Nothing is saved, and a session works without it"), "{said}");
    // Windows has a `route` too, which is another program.
    assert_eq!(h.run(&["read", "api.example.test"]).0, Some(0));
    let (code, said) = h.run(&["simulator", "attach"]);
    assert!(code == Some(3) && said.contains("a part of macOS only"), "{said}");
}

/// No process is looked at there before it is told to stop. So what isn't running with this folder and address isn't told, and "Stopped" is never said of it.
#[test]
fn stop_says_nothing_was_stopped_of_a_program_that_only_calls_itself_ours() {
    use std::io::{Read as _, Write as _};
    let h = Home::new();
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    let there = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = there.local_addr().unwrap().to_string();
    let (told, asked) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        while let Ok((mut sock, _)) = there.accept() {
            let mut request = [0; 1024];
            let n = sock.read(&mut request).unwrap_or(0);
            let line = String::from_utf8_lossy(&request[..n]).lines().next().unwrap_or_default().to_string();
            let body = if line.contains("/v1/health") { r#"{"version": "1", "proxy": "127.0.0.1:1", "started_by": "start", "pid": 4321}"# } else { r#"{"sessions": [{"name": "default", "armed": 0}]}"# };
            let _ = told.send(line);
            let _ = write!(sock, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    for args in [&["stop"][..], &["stop", "--anyway"]] {
        let out = h.command(args).env("FAULT_PROXY_CONTROL", &address).output().unwrap();
        let said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.code() == Some(3) && said.contains("Nothing was stopped"), "{args:?}: {:?} {said}", out.status);
    }
    assert!(asked.try_iter().all(|line| !line.contains("/v1/stop")), "it isn't told either");
    assert_eq!(h.run(&["status"]).0, Some(0), "ours runs on");
}

/// A script waits for the end of what it reads. PowerShell and cmd hand on more than what is written to: a daemon that kept any of it would keep the script waiting.
#[test]
fn whoever_reads_what_start_says_through_another_shell_isnt_kept_waiting() {
    let exe = env!("CARGO_BIN_EXE_zesty-fault-proxy");
    for shell in ["powershell", "cmd"] {
        let h = Home::new();
        let mut c = Command::new(shell);
        if shell == "cmd" {
            std::os::windows::process::CommandExt::raw_arg(&mut c, format!("/d /s /c \"\"{exe}\" start --port 0 | findstr proxy\""));
        } else {
            c.args(["-NoProfile", "-Command", &format!("$said = & '{exe}' start --port 0; $said")]);
        }
        c.env("FAULT_PROXY_HOME", h.folder()).env("FAULT_PROXY_CONTROL", &h.control).env_remove("FAULT_PROXY_SECRET").stdin(Stdio::null());
        let (done, said) = std::sync::mpsc::channel();
        std::thread::spawn(move || done.send(c.output()));
        let said = said.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{shell} still waits")).unwrap();
        let said = String::from_utf8_lossy(&said.stdout).into_owned();
        assert!(said.contains(" started: proxy "), "{shell}: {said}");
        assert_eq!(h.run(&["status"]).0, Some(0), "{shell}: it runs on");
    }
}

/// Rust's own calls take a path of any length. Windows' take 247 characters for a folder and 259 for a file, unless it is written in another way.
#[test]
fn a_settings_folder_may_have_a_long_path() {
    for len in [230, 250, 262, 400] {
        let mut h = Home::new();
        while h.folder().as_os_str().len() < len {
            let more = (len - h.folder().as_os_str().len()).clamp(2, 60);
            h.below.push("d".repeat(more - 1));
        }
        let (code, said) = h.run(&["start", "--port", "0"]);
        assert!(code == Some(0) && said.contains(" started: "), "{len}: {said}");
        let (code, said) = h.run(&["wg", "peer", "add", "phone", "--endpoint", "192.0.2.1"]);
        assert!(code == Some(0), "{len}: {said}");
        fault_proxy::private::only_mine(&h.folder().join("wireguard/peers/phone.json")).unwrap();
        assert_eq!(h.run(&["agents", "allow-writes", "on"]).0, Some(0), "{len}");
        let (code, said) = h.run(&["stop"]);
        assert!(code == Some(0) && said.starts_with("Stopped."), "{len}: {said}");
        // One that is open to others is found out there too.
        open_to_others(&h.folder(), "(OI)(CI)");
        let (code, said) = h.run(&["start", "--port", "0"]);
        assert!(code != Some(0) && said.contains("others may get at"), "{len}: {said}");
    }
}

/// Windows says no for a program that is too busy to let anybody in, as if nobody were there. What it holds as long as it lives knows better.
#[test]
fn one_that_lives_and_lets_nobody_in_is_not_taken_for_gone() {
    let h = Home::new();
    std::fs::create_dir(h.folder()).unwrap();
    std::fs::write(h.folder().join("start.log"), "x\n  control  x\n").unwrap();
    let held = fault_proxy::start::running_lock(&h.folder(), h.control.parse().unwrap()).unwrap().unwrap();
    for (args, not) in [(&["stop"][..], "Nothing was stopped"), (&["stop", "--anyway"], "Nothing was stopped"), (&["start", "--port", "0"], "Nothing was started")] {
        let (code, said) = h.run(args);
        assert!(code == Some(3) && said.contains("or it hangs") && said.contains(not), "{args:?}: {code:?} {said}");
    }
    assert!(!h.folder().join("start.log.old").exists(), "its log is left alone");
    drop(held);
    let (code, said) = h.run(&["stop"]);
    assert!(code == Some(0) && said.contains("isn't running"), "{said}");
}

/// A virus scanner or a backup may have a file for a moment, and not every one lets others write meanwhile.
#[test]
fn a_file_that_another_program_has_for_a_moment_is_waited_for() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let h = Home::new();
    assert_eq!(h.run(&["agents", "allow-writes", "on"]).0, Some(0));
    assert_eq!(h.run(&["wg", "peer", "add", "a", "--endpoint", "192.0.2.1"]).0, Some(0));
    assert_eq!(h.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(h.run(&["stop"]).0, Some(0));
    const READ_AND_WRITE: u32 = 3; // but not take away or replace
    let hold = |file: &str, others_may: u32| std::fs::OpenOptions::new().read(true).share_mode(others_may).open(h.folder().join(file)).unwrap();
    for (file, others_may, args) in [
        ("agents-may-let-writes-through", READ_AND_WRITE, &["agents", "allow-writes", "on"][..]),
        ("agents-may-let-writes-through", READ_AND_WRITE, &["agents", "allow-writes", "off"]),
        ("wireguard/last-address", READ_AND_WRITE, &["wg", "peer", "add", "b", "--endpoint", "192.0.2.1"]),
        ("wireguard/peers/a.json", READ_AND_WRITE, &["wg", "peer", "rm", "a"]),
        ("start.log", READ_AND_WRITE, &["start", "--port", "0"]),
        ("ca.pem", 0, &["start", "--port", "0"]),
    ] {
        let _ = h.run(&["stop"]);
        let held = hold(file, others_may);
        let (code, said) = std::thread::scope(|all| {
            all.spawn(move || {
                std::thread::sleep(Duration::from_millis(400));
                drop(held);
            });
            h.run(args)
        });
        assert_eq!(code, Some(0), "{file}, {args:?}: {said}");
    }
    assert!(!h.folder().join("agents-may-let-writes-through").exists());
    // Not for ever, and then it isn't said to be done.
    assert_eq!(h.run(&["agents", "allow-writes", "on"]).0, Some(0));
    let held = hold("agents-may-let-writes-through", READ_AND_WRITE);
    let (code, said) = h.run(&["agents", "allow-writes", "off"]);
    assert!(code == Some(3) && said.contains("agents-may-let-writes-through"), "{said}");
    drop(held);
}

/// Another `stop` looks at that lock too, and one that is ending has it to the last. Neither is one that hangs, and neither may end one that is just starting.
#[test]
fn what_is_held_only_for_a_moment_fools_nobody() {
    let h = Home::new();
    std::fs::create_dir(h.folder()).unwrap();
    let for_a_moment = || {
        // Windows may free that of a process a little after its end.
        let held = tokio::runtime::Runtime::new().unwrap().block_on(fault_proxy::start::keep_running_lock(&h.folder(), h.control.parse().unwrap())).unwrap().unwrap();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(held);
        })
    };
    let moment = for_a_moment();
    let (code, said) = h.run(&["stop"]);
    assert!(code == Some(0) && said.contains("isn't running"), "{said}");
    moment.join().unwrap();

    let moment = for_a_moment();
    let port = h.control.rsplit(':').next().unwrap();
    let mut serve = h.command(&["serve", "--port", "0", "--control-port", port]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    moment.join().unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while h.run(&["status"]).0 != Some(0) {
        assert!(serve.try_wait().unwrap().is_none() && Instant::now() < until, "it gave up");
    }
    serve.kill().unwrap();
    serve.wait().unwrap();

    let moment = for_a_moment();
    let (code, said) = h.run(&["start", "--port", "0"]);
    assert!(code == Some(0) && said.contains(" started: "), "{said}");
    moment.join().unwrap();
}
