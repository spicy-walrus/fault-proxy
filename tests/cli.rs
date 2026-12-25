//! The real binary's startup checks.

#[cfg(windows)]
#[allow(dead_code)] // of what it has, only one thing is needed here
mod common;

#[test]
fn serve_refuses_a_bad_upstream_proxy_before_listening_and_never_echoes_it() {
    let home = std::env::temp_dir().join(format!("fp-cli-{}", std::process::id()));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["serve", "--port", "0", "--control-port", "0", "--upstream-proxy", "user:secret@proxy.test:9090"])
        .env("FAULT_PROXY_HOME", &home)
        .output()
        .expect("run zesty-fault-proxy");
    let _ = std::fs::remove_dir_all(&home);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "refused: {err}");
    assert!(err.contains("expected host:port"), "{err}");
    assert!(!err.contains("secret"), "the value (it may hold credentials) is not printed: {err}");
}

/// A stand-in daemon on loopback: answers every request with `reply(method, path)` (one request per connection) and
/// records what it was asked.
fn stub_daemon(reply: fn(&str, &str) -> String) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let mut reader = std::io::BufReader::new(conn);
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let mut header = String::new();
            while reader.read_line(&mut header).is_ok_and(|n| n > 2) {
                header.clear();
            }
            let mut parts = line.split_whitespace();
            let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
            log.lock().expect("log").push(format!("{method} {path}"));
            let body = reply(&method, &path);
            let _ = write!(reader.get_mut(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    (addr, seen)
}

#[test]
fn session_end_share_against_an_older_daemon_refuses_before_ending() {
    let (addr, seen) = stub_daemon(|_, path| if path == "/v1/health" { r#"{"version":"0.2.0"}"#.into() } else { r#"{"ended":"s","flows":{"total":1},"expectations":[],"har":{"log":{"entries":[]}}}"#.into() });
    let dir = std::env::temp_dir().join(format!("fp-cli-share-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["session", "end", "s", "--har"])
        .arg(dir.join("run.har"))
        .arg("--share")
        .env("FAULT_PROXY_HOME", &dir)
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    let err = String::from_utf8_lossy(&out.stderr);
    let files: Vec<_> = std::fs::read_dir(&dir).expect("read").flatten().map(|e| e.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && err.contains("share-safe"), "{err}");
    assert!(!seen.lock().expect("log").iter().any(|r| r.starts_with("DELETE")), "never ended: {:?}", seen.lock().expect("log"));
    assert!(files.is_empty(), "no HAR, no temporary file: {files:?}");
}

#[test]
fn har_share_refuses_an_unmarked_har_and_writes_nothing() {
    let (addr, _) = stub_daemon(|_, _| r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://h/accounts/123"},"response":{"status":200}}]}}"#.into());
    let dir = std::env::temp_dir().join(format!("fp-cli-har-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["har", "--share", "--out"])
        .arg(dir.join("run.har"))
        .env("FAULT_PROXY_HOME", &dir)
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    let err = String::from_utf8_lossy(&out.stderr);
    let files: Vec<_> = std::fs::read_dir(&dir).expect("read").flatten().map(|e| e.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && err.contains("ignored share"), "{err}");
    assert!(files.is_empty(), "nothing written: {files:?}");
}

fn run(home: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).args(args).env("FAULT_PROXY_HOME", home).output().expect("run zesty-fault-proxy")
}

#[test]
fn ca_export_writes_der_or_pem_of_the_same_certificate_and_never_the_key() {
    let home = std::env::temp_dir().join(format!("fp-cli-ca-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let (der, pem) = (home.join("ca.der"), home.join("ca.crt"));
    assert!(run(&home, &["ca", "export", der.to_str().expect("path")]).status.success());
    assert!(run(&home, &["ca", "export", "--pem", pem.to_str().expect("path")]).status.success());
    let (der, pem) = (std::fs::read(&der).expect("der"), std::fs::read_to_string(&pem).expect("pem"));
    let _ = std::fs::remove_dir_all(&home);
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n") && !pem.contains("PRIVATE KEY"), "{pem}");
    assert_eq!(fault_proxy::ca::pem_certificate_der(&pem).expect("parses"), der, "the same certificate");
}

#[test]
fn ca_export_never_overwrites_a_file_least_of_all_the_ca_itself() {
    let home = std::env::temp_dir().join(format!("fp-cli-ca-keep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    assert!(run(&home, &["ca", "show"]).status.success(), "the CA is made");
    let ca = home.join("ca.pem");
    let before = std::fs::read_to_string(&ca).expect("ca.pem");
    let link = home.join("link.pem");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&ca, &link).expect("symlink");
    #[cfg(windows)] // a link to a file needs an administrator there, or Developer Mode: another name of the same file doesn't
    std::fs::hard_link(&ca, &link).expect("link");
    let direct = run(&home, &["ca", "export", "--pem", ca.to_str().expect("path")]);
    let aliased = run(&home, &["ca", "export", link.to_str().expect("path")]);
    let after = std::fs::read_to_string(&ca).expect("ca.pem");
    let still_signs = run(&home, &["ca", "show"]).status.success();
    let _ = std::fs::remove_dir_all(&home);
    assert!(!direct.status.success() && !aliased.status.success(), "both refused");
    assert_eq!(after, before, "the key and certificate are untouched");
    assert!(before.contains("PRIVATE KEY") && still_signs, "and the CA still loads with its key");
}

#[test]
fn a_wireguard_peer_with_a_bad_endpoint_is_not_written() {
    let home = std::env::temp_dir().join(format!("fp-cli-wg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let bad = run(&home, &["wg", "peer", "add", "pixel", "--endpoint", "192.168.1.300"]);
    assert!(!bad.status.success(), "a typo is refused");
    let list = String::from_utf8_lossy(&run(&home, &["wg", "peer", "list"]).stdout).to_string();
    let retry = run(&home, &["wg", "peer", "add", "pixel", "--endpoint", "192.168.1.30"]);
    let _ = std::fs::remove_dir_all(&home);
    assert!(!list.contains("pixel"), "nothing written by the failed add: {list}");
    assert!(retry.status.success(), "the corrected retry works: {}", String::from_utf8_lossy(&retry.stderr));
}

#[test]
fn a_peer_config_is_never_reachable_at_port_0_and_is_always_written_private() {
    let home = std::env::temp_dir().join(format!("fp-cli-wg0-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let zero = run(&home, &["wg", "peer", "add", "pixel", "--endpoint", "192.168.1.30:0"]);
    assert!(run(&home, &["wg", "peer", "add", "pixel", "--endpoint", "192.168.1.30"]).status.success());
    let conf = home.join("wireguard/pixel.conf");
    #[cfg(unix)]
    std::fs::set_permissions(&conf, std::os::unix::fs::PermissionsExt::from_mode(0o644)).expect("loosen it");
    #[cfg(windows)]
    {
        common::open_to_others(&conf, "");
        assert!(fault_proxy::private::only_mine(&conf).is_err(), "it is loose");
    }
    let again = run(&home, &["wg", "peer", "config", "pixel", "--endpoint", "192.168.1.30"]);
    #[cfg(unix)]
    let private = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&conf).expect("conf").permissions()) & 0o777 == 0o600;
    #[cfg(windows)]
    let private = fault_proxy::private::only_mine(&conf).is_ok();
    let _ = std::fs::remove_dir_all(&home);
    assert!(!zero.status.success(), "port 0 refused");
    assert!(again.status.success());
    assert!(private, "rewritten private, whatever the old file's mode");
}

#[test]
fn session_end_share_against_a_current_daemon_writes_the_shared_har() {
    let (addr, seen) = stub_daemon(|_, path| {
        if path == "/v1/health" {
            r#"{"version":"0.3.0","features":["har_share"]}"#.into()
        } else {
            r#"{"ended":"s","flows":{"total":1},"rules":[],"expectations":[],"har":{"log":{"_shared":true,"entries":[{"request":{"method":"GET","url":"https://h/accounts/{id}"},"response":{"status":200}}]}}}"#.into()
        }
    });
    let dir = std::env::temp_dir().join(format!("fp-cli-share-ok-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["session", "end", "s", "--har"])
        .arg(dir.join("run.har"))
        .arg("--share")
        .env("FAULT_PROXY_HOME", &dir)
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    let har = std::fs::read_to_string(dir.join("run.har")).unwrap_or_default();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(seen.lock().expect("log").iter().any(|r| r == "DELETE /v1/sessions/s?har=1&share=1"), "{:?}", seen.lock().expect("log"));
    assert!(har.contains("accounts/{id}"), "{har}");
}

#[test]
fn lint_finds_fixtures_next_to_a_rules_file_named_without_a_folder() {
    let examples = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    for name in ["empty-state-and-safe-submit.yaml", "./empty-state-and-safe-submit.yaml"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).args(["lint", name]).current_dir(&examples).output().expect("run");
        assert!(out.status.success(), "{name}: {}", String::from_utf8_lossy(&out.stderr));
    }
}

/// Where a daemon that was just started is, once it has said so. The rest of its output comes along: dropped, the daemon could not write it.
fn address(daemon: &mut std::process::Child) -> (String, impl Iterator<Item = String> + use<>) {
    use std::io::BufRead as _;
    let mut lines = std::io::BufReader::new(daemon.stdout.take().expect("stdout")).lines().map_while(Result::ok);
    (lines.find_map(|l| l.trim().strip_prefix("control ").and_then(|r| r.split_whitespace().next().map(str::to_string))).expect("its address"), lines)
}

/// Runs `f` against the real daemon started with `args`, handing it a way to run the CLI, then stops the daemon.
fn with_daemon<T>(home: &std::path::Path, args: &[&str], f: impl FnOnce(&dyn Fn(&[&str]) -> std::process::Output) -> T) -> T {
    with_daemon_at(home, args, |run, _| f(run))
}

/// The same, with the address of its control API.
fn with_daemon_at<T>(home: &std::path::Path, args: &[&str], f: impl FnOnce(&dyn Fn(&[&str]) -> std::process::Output, &str) -> T) -> T {
    let command = || {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
        c.env("FAULT_PROXY_HOME", home).env("HOME", home).env_remove("FAULT_PROXY_SECRET").env_remove("FAULT_PROXY_SESSION");
        c
    };
    let mut daemon = command().args(["serve", "--port", "0", "--control-port", "0"]).args(args).stdout(std::process::Stdio::piped()).spawn().expect("start the daemon");
    let (addr, _output) = address(&mut daemon);
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&|args| command().args(args).env("FAULT_PROXY_CONTROL", &addr).output().expect("run zesty-fault-proxy"), &addr)));
    let _ = daemon.kill();
    let _ = daemon.wait();
    out.unwrap_or_else(|e| std::panic::resume_unwind(e))
}

/// What a command that succeeded printed.
fn printed(out: &std::process::Output) -> serde_json::Value {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("prints JSON")
}

/// Without a rules file: a session with targets lets no write to them out, and never asks before an undo.
#[test]
fn hosts_to_read_are_named_in_the_command() {
    let tmp = tempfile::tempdir().expect("home");
    with_daemon(tmp.path(), &["--target", "api.example.test", "--target", "*.example.org"], |run| {
        let targets = |name: &str| printed(&run(&["session", "list"]))["sessions"].as_array().expect("sessions").iter().find(|s| s["name"] == name).expect("it")["hosts"].clone();
        let both = serde_json::json!(["*.example.org", "api.example.test"]);
        assert_eq!(targets("default"), both);
        printed(&run(&["session", "new", "lane", "--port", "0", "--target", "api.example.test", "--target", "*.example.org"]));
        assert_eq!(targets("lane"), both);
        // And while it runs. Taking one away warns.
        let more = run(&["--session", "lane", "read", "b.example.test"]);
        assert!(printed(&more)["targets"].as_array().expect("targets").len() == 3 && more.stderr.is_empty(), "{more:?}");
        assert_eq!(run(&["--session", "lane", "read", "c.example.test", "d.example.test"]).status.code(), Some(2), "one at a time: each has its own answer");
        let less = run(&["--session", "lane", "read", "--stop", "--anyway", "b.example.test"]);
        assert!(printed(&less)["targets"].as_array().expect("targets").len() == 2 && stderr(&less).trim_end() == "WARNING: Undone, a write may reach the real API.", "{less:?}");
        assert_eq!(run(&["read", "--stop", "b.example.test"]).status.code(), Some(3), "never a target of default");
        // What a rule had brought in stays with the first target, and is said.
        run(&["session", "new", "ruled"]);
        std::fs::write(tmp.path().join("wide.yaml"), "version: 1\nrules: [{ match: { host: '*.example.com' }, block: {} }]\n").expect("write");
        printed(&run(&["--session", "ruled", "arm", tmp.path().join("wide.yaml").to_str().expect("utf-8")]));
        assert_eq!(stderr(&run(&["--session", "ruled", "read", "h.test"])).trim_end(), "WARNING: Also read from now on, as rules name them: *.example.com");
        assert_eq!(run(&["read"]).status.code(), Some(2));
        let wrong = run(&["session", "new", "wrong", "--target", "https://api.example.test/v1"]);
        assert!(wrong.status.code() == Some(3) && stderr(&wrong).contains("targets[0]"), "{wrong:?}");
        let twice = run(&["session", "new", "wrong", "--target", "h.test", "--rules", "app.yaml"]);
        assert!(twice.status.code() == Some(2) && stderr(&twice).contains("cannot be used with"), "a file has its own list: {twice:?}");
    });
}

fn health_of(home: &std::path::Path, args: &[&str]) -> serde_json::Value {
    with_daemon(home, args, |run| printed(&run(&["status"]))["health"].clone())
}

#[cfg(unix)] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[test]
fn a_saved_run_from_the_command_line() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let har = home.join("run.har");
    with_daemon(&home, &[], |run| {
        assert!(printed(&run(&["session", "new", "plain"])).get("run_id").is_none());
        assert!(printed(&run(&["session", "end", "plain"])).get("run").is_none());
        assert!(!run(&["session", "new", "s", "--label", "x"]).status.success(), "a label needs --save-run");
        let new = || printed(&run(&["session", "new", "s", "--save-run", "--label", "Build 42"]))["run_id"].as_str().expect("an id").to_string();
        let id = new();
        assert!(!run(&["session", "end", "s"]).status.success(), "it needs the id");
        for args in [["session", "end", "s", "--run-id", "../x"].as_slice(), &["runs", "show", "../x"], &["runs", "delete", "../x"]] {
            assert!(String::from_utf8_lossy(&run(args).stderr).contains("32 hex digits"), "{args:?}");
        }
        let ended = printed(&run(&["session", "end", "s", "--run-id", &id, "--har", har.to_str().expect("utf-8"), "--share"]));
        assert_eq!(ended["run"], serde_json::json!({"id": id, "state": "saved", "verdict": null}));
        assert!(har.is_file());
        assert_eq!(printed(&run(&["runs", "list"]))["runs"][0]["id"], id.as_str());
        assert_eq!(printed(&run(&["runs", "show", &id]))["header"]["label"], "Build 42");
        assert_eq!(printed(&run(&["runs", "delete", &id])), serde_json::json!({"deleted": id}));
        assert!(!run(&["runs", "show", &id]).status.success());

        let id = new();
        std::fs::set_permissions(home.join("runs"), std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let refused = stderr(&run(&["runs", "list"]));
        assert!(refused.contains("unsafe permissions") && refused.contains(home.join("runs").to_str().expect("utf-8")), "it names the folder: {refused}");
        let out = run(&["session", "end", "s", "--run-id", &id]);
        assert_eq!(out.status.code(), Some(3), "the run was asked for and is not there");
        assert!(String::from_utf8_lossy(&out.stdout).contains("\"state\": \"failed\""), "after the summary");
    });
}

#[test]
fn an_older_daemon_is_not_asked_to_save_a_run_it_would_silently_drop() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"version":"0.3.0","features":["har_share"]}"#.into());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["session", "new", "s", "--save-run"])
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("does not support"));
    assert_eq!(*seen.lock().expect("log"), ["GET /v1/health"]);
}

#[test]
fn health_says_who_can_come_in_and_which_way_out() {
    let home = std::env::temp_dir().join(format!("fp-cli-ways-{}", std::process::id()));
    let plain = health_of(&home, &[]);
    assert!(plain.get("wireguard_port").is_none() && plain.get("upstream_proxy").is_none(), "{plain}");
    let port = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind").local_addr().expect("addr").port();
    let both = health_of(&home, &["--wireguard", "--wg-port", &port.to_string(), "--upstream-proxy", "127.0.0.1:9"]);
    assert_eq!((both["wireguard_port"].as_u64(), both["upstream_proxy"].as_str()), (Some(port.into()), Some("127.0.0.1:9")), "{both}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn serve_reports_who_started_it_and_refuses_a_bad_label() {
    let home = std::env::temp_dir().join(format!("fp-cli-label-{}", std::process::id()));
    let longest = "a".repeat(32);
    assert_eq!(health_of(&home, &[])["started_by"], "cli");
    let app = health_of(&home, &["--started-by", "desktop-app"]);
    assert_eq!(app["started_by"], "desktop-app");
    assert_eq!(app["active_sessions"], serde_json::json!([]), "`status` only looks");
    assert_eq!(health_of(&home, &["--started-by", &longest])["started_by"], longest.as_str());
    for bad in ["", "two words", "a\nb", "caf\u{e9}", &"a".repeat(33)] {
        // A taken control port, so a label let through by mistake still ends instead of serving forever.
        let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = taken.local_addr().expect("addr").port().to_string();
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
            .args(["serve", "--port", "0", "--control-port", &port, "--started-by", bad])
            .env("FAULT_PROXY_HOME", &home)
            .output()
            .expect("run zesty-fault-proxy");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && err.contains("1 to 32 letters"), "{bad:?}: {err}");
    }
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn a_rule_made_from_a_flow_warns_that_it_holds_the_real_path() {
    let (addr, _) = stub_daemon(|_, _| r#"{"host":"api.example.com","method":"GET","path":"/accounts/123456","status":200,"body":{},"redacted":[]}"#.into());
    let dir = tempfile::tempdir().expect("dir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["fixture", "from-flow", "1", "--out"])
        .arg(dir.path().join("f.json"))
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    let text = String::from_utf8_lossy(&out.stdout);
    let warning = text.lines().find(|l| l.contains("real host and path")).expect(&text);
    assert!(warning.starts_with("# ") && warning.contains("{id}"), "still YAML: {text}");
}

#[test]
fn a_daemon_stopped_before_it_answers_is_named_as_the_reason() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        use std::io::Read as _;
        for mut conn in listener.incoming().flatten() {
            let _ = conn.read(&mut [0; 4096]);
        }
    });
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(["session", "end", "s", "--run-id", &"a".repeat(32)])
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run zesty-fault-proxy");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("the daemon stopped") && err.contains("runs list"), "{err}");
}

#[test]
fn rules_explain_asks_the_daemon_about_a_flow_or_reads_a_file_never_both() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"flow":42,"result":"handled by down"}"#.into());
    let run = |args: &[&str]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
            .args(args)
            .env_remove("FAULT_PROXY_SESSION")
            .env("FAULT_PROXY_HOME", std::env::temp_dir())
            .env("FAULT_PROXY_CONTROL", &addr)
            .env("FAULT_PROXY_SECRET", "x")
            .output()
            .expect("run zesty-fault-proxy")
    };
    let out = run(&["--session", "lane", "rules", "explain", "--flow", "42"]);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stdout).contains("handled by down"), "{out:?}");
    for bad in [&["rules", "explain"][..], &["rules", "explain", "app.yaml", "GET"], &["rules", "explain", "app.yaml", "GET", "https://h/", "--flow", "42"], &["rules", "explain", "--flow", "42", "--body", "{}"]] {
        assert_eq!(run(bad).status.code(), Some(2), "{bad:?}");
    }
    assert_eq!(*seen.lock().expect("seen"), ["GET /v1/sessions/lane/flows/42/explain"]);
}

#[test]
fn a_flows_answer_is_changed_from_the_command_line() {
    let home = tempfile::tempdir().expect("home");
    let edited = home.path().join("edited.json");
    with_daemon(home.path(), &[], |run| {
        for (state, on) in [("on", true), ("off", false)] {
            let turned = printed(&run(&["capture", state]));
            assert_eq!((&turned["capture_bodies"], turned["turn"].is_u64()), (&on.into(), on), "{turned}");
            assert!(on || !run(&["capture", "on", "--turn", "1"]).status.success());
            assert!(on || String::from_utf8_lossy(&run(&["capture", "off", "--turn", "1"]).stderr).is_empty(), "off already");
            assert_eq!(printed(&run(&["session", "list"]))["sessions"].as_array().map(Vec::len), Some(1));
        }
        assert!(!run(&["capture", "maybe"]).status.success());
        assert!(!run(&["change", "1"]).status.success(), "a body or a status");
        let missing = run(&["change", "1", "--status", "500"]);
        assert!(String::from_utf8_lossy(&missing.stderr).contains("no flow 1"), "{missing:?}");
        let unnamed = run(&["change", "1", "--status", "500", "--id", "a b"]);
        assert!(String::from_utf8_lossy(&unnamed.stderr).contains("400: id"), "{unnamed:?}");
        std::fs::write(&edited, "{ not json").expect("write");
        let bad = run(&["change", "1", "--body", edited.to_str().expect("utf-8")]);
        assert!(String::from_utf8_lossy(&bad.stderr).contains("is not JSON"), "{bad:?}");
    });
    let (addr, seen) = stub_daemon(|_, _| r#"{"how":"next_answer","rule":{"id":"from-flow-1"}}"#.into());
    std::fs::write(&edited, "{}").expect("write");
    let change = |more: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).args(["change", "1", "--body"]).arg(&edited).args(more).env("FAULT_PROXY_CONTROL", &addr).env("FAULT_PROXY_SECRET", "x").env_remove("FAULT_PROXY_SESSION").output().expect("run zesty-fault-proxy");
        printed(&out)
    };
    assert_eq!(change(&[])["how"], "next_answer");
    assert_eq!(change(&["--print"])["rules"], serde_json::json!([{"id": "from-flow-1"}]), "the rule, to keep");
    assert_eq!(*seen.lock().expect("log"), ["POST /v1/sessions/default/flows/1/change"; 2]);
}

#[test]
fn following_an_older_daemon_is_refused_and_a_page_size_makes_no_sense() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"version":"0.3.0","features":["har_share"]}"#.into());
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).arg("flows").args(args).env("FAULT_PROXY_CONTROL", &addr).env("FAULT_PROXY_SECRET", "x").output().expect("run zesty-fault-proxy");
        assert!(!out.status.success() && out.stdout.is_empty());
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert!(run(&["--follow"]).contains("too old for --follow"));
    assert!(run(&["--follow", "--path", "bills"]).contains("path"), "a bad filter is refused before the daemon is asked");
    assert!(run(&["--follow", "--limit", "5"]).contains("cannot be used with"));
    assert_eq!(*seen.lock().expect("log"), ["GET /v1/health"]);
}

#[test]
fn verify_fails_when_nothing_was_expected_and_warns_when_nothing_was_seen() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let rules = home.join("rules.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.test]\nexpect: [{ name: never paid, match: { path: /pay }, count: 0 }]\n").expect("write");
    let said = |out: &std::process::Output| (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned());
    with_daemon(&home, &[], |run| {
        let (code, err) = said(&run(&["verify"]));
        assert!(code == Some(1) && err.contains("session default has no expectations, so nothing was checked") && err.contains("--session"), "{code:?} {err}");
        run(&["session", "new", "lane", "--rules", rules.to_str().expect("utf-8")]);
        let (code, err) = said(&run(&["--session", "lane", "verify"]));
        assert!(code == Some(0) && err.contains("nothing that an expectation here could count"), "{code:?} {err}");
        let out = run(&["session", "end", "lane"]);
        let (code, err) = said(&out);
        assert!(code == Some(0) && err.contains("nothing that an expectation here could count"), "{code:?} {err}");
        let summary: serde_json::Value = serde_json::from_slice(&out.stdout).expect("JSON");
        assert_eq!((&summary["passed"], &summary["requests"]), (&true.into(), &0.into()), "{summary}");
        run(&["session", "new", "plain"]);
        let (code, err) = said(&run(&["session", "end", "plain"]));
        assert_eq!((code, err.as_str()), (Some(0), ""), "ending a session that expects nothing is no failure");
        let (code, err) = said(&run(&["wait", "--path", "/x", "--count", "0"]));
        assert!(code == Some(2) && err.contains("count must be at least 1"), "{code:?} {err}");
    });
    // An older daemon calls no expectations a pass, and counts no requests.
    let (addr, _) = stub_daemon(|_, _| r#"{"passed":true,"expectations":[]}"#.into());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).arg("verify").env("FAULT_PROXY_CONTROL", &addr).env("FAULT_PROXY_SECRET", "x").output().expect("run");
    let (code, err) = said(&out);
    assert!(code == Some(1) && err.contains("no expectations") && !err.contains("nothing that an expectation here could count"), "{code:?} {err}");
    // What no expectation checks is said to a person too, with the pass.
    let (addr, _) = stub_daemon(|_, _| r#"{"ended":"lane","passed":true,"requests":1,"flows":{"total":1},"expectations":[{"name":"a","count":0,"wanted":0,"passed":true}],"unchecked":"Not checked."}"#.into());
    for args in [&["verify"][..], &["session", "end", "lane"]] {
        let (code, err) = said(&against(&addr, &home, args));
        assert!(code == Some(0) && err.contains("Not checked."), "{args:?}: {code:?} {err}");
    }
}

/// The command line against a stand-in daemon, in `dir`.
fn against(addr: &str, dir: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .args(args)
        .current_dir(dir)
        .env("FAULT_PROXY_HOME", dir)
        .env("FAULT_PROXY_CONTROL", addr)
        .env("FAULT_PROXY_SECRET", "x")
        .env_remove("FAULT_PROXY_SESSION")
        .output()
        .expect("run zesty-fault-proxy")
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

const CAPTURED: &str = r#"{"host":"api.example.com","method":"GET","path":"/bills","status":200,"body":{"bills":[1]},"redacted":[]}"#;

#[test]
fn a_fixture_never_replaces_an_edited_file() {
    let (addr, seen) = stub_daemon(|_, _| CAPTURED.into());
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("bills.json");
    let from_flow = || against(&addr, dir.path(), &["fixture", "from-flow", "1", "--out", "bills.json"]);
    assert!(from_flow().status.success());
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&std::fs::read(&file).expect("read")).expect("JSON"), serde_json::json!({"bills": [1]}));
    std::fs::write(&file, "my edit").expect("write");
    let again = from_flow();
    assert!(!again.status.success() && again.stdout.is_empty() && stderr(&again).contains("bills.json") && stderr(&again).contains("already there"), "{again:?}");
    assert_eq!(std::fs::read_to_string(&file).expect("read"), "my edit");
    assert_eq!(seen.lock().expect("log").len(), 1, "refused before the daemon is asked");
    // Nothing is left behind when the daemon has no such body.
    let gone = "127.0.0.1:1".to_string();
    assert!(!against(&gone, dir.path(), &["fixture", "from-flow", "1", "--out", "other.json"]).status.success());
    let files: Vec<_> = std::fs::read_dir(dir.path()).expect("read").flatten().map(|e| e.file_name()).collect();
    assert_eq!(files, ["bills.json"]);
}

#[test]
fn a_printed_rule_is_a_document_that_lint_and_arm_take() {
    let (addr, _) = stub_daemon(|_, path| {
        if path.ends_with("/change") {
            r#"{"how":"keep","rule":{"id":"from-flow-1","match":{"host":"api.example.com","method":"GET","path":"/bills"},"forward":{"rewrite":{"set":[{"pointer":"/bills","value":[]}]}}}}"#.into()
        } else {
            CAPTURED.into()
        }
    });
    let dir = tempfile::tempdir().expect("dir");
    let dir = dir.path().canonicalize().expect("path");
    std::fs::create_dir(dir.join("sub")).expect("dir");
    let absolute = dir.join("sub/abs.json");
    let mut printed = Vec::new();
    // Where the rules file belongs, for its `body_file` to be found.
    for (out, folder) in [("plain.json", "."), ("./dot.json", "."), ("sub/in.json", "."), ("sub/../up.json", "."), (absolute.to_str().expect("utf-8"), "sub")] {
        let made = against(&addr, &dir, &["fixture", "from-flow", "1", "--out", out]);
        assert!(made.status.success(), "{made:?}");
        printed.push((folder, made.stdout));
    }
    printed.push((".", against(&addr, &dir, &["change", "1", "--status", "500", "--print"]).stdout));
    for (i, (folder, text)) in printed.iter().enumerate() {
        let file = dir.join(folder).join(format!("rules-{i}.yaml"));
        std::fs::write(&file, text).expect("write");
        let text = String::from_utf8_lossy(text);
        let lint = against(&addr, &dir, &["lint", file.to_str().expect("utf-8")]);
        assert!(lint.status.success(), "{text}\n{lint:?}");
        with_daemon(&dir, &[], |run| {
            // Its targets come with it, so a session can start from it.
            let new = run(&["session", "new", "s", "--rules", file.to_str().expect("utf-8")]);
            assert!(new.status.success(), "{text}\n{new:?}");
            let again = run(&["--session", "s", "arm", file.to_str().expect("utf-8")]);
            assert!(!again.status.success() && stderr(&again).contains("already armed: disarm it first"), "{again:?}");
        });
        assert!(text.contains("api.example.com") && text.contains("targets"), "{text}");
    }
}

#[test]
fn a_fixture_of_an_odd_path_matches_that_path_only() {
    let (addr, _) = stub_daemon(|_, _| CAPTURED.replace("/bills", "/v1/a*b/{x}/c.json"));
    let dir = tempfile::tempdir().expect("dir");
    let made = against(&addr, dir.path(), &["fixture", "from-flow", "1", "--out", "odd.json"]);
    assert!(String::from_utf8_lossy(&made.stdout).contains("put [^/]+ in place of an id"), "in a pattern `{{id}}` means itself: {made:?}");
    std::fs::write(dir.path().join("odd.yaml"), &made.stdout).expect("write");
    for (path, result) in [("/v1/a*b/{x}/c.json", "handled by fixture-1"), ("/v1/a*b/{x}/cxjson", "forwarded unchanged"), ("/v1/aab/1/c.json", "forwarded unchanged")] {
        let says = printed(&against(&addr, dir.path(), &["rules", "explain", "odd.yaml", "GET", &format!("https://api.example.com{path}")]));
        assert!(says["result"].as_str().expect("text").starts_with(result), "{path}: {says}");
    }
}

#[test]
fn one_id_for_two_rules_is_a_mistake_in_the_file() {
    let home = tempfile::tempdir().expect("home");
    let file = home.path().join("twice.yaml");
    std::fs::write(&file, "version: 1\nrules:\n  - { id: a, match: { path: /a }, block: {} }\n  - { match: { path: /b }, block: {} }\n  - { match: { path: /c }, block: {} }\n  - { id: a, match: { path: /d }, block: {} }\n").expect("write");
    with_daemon(home.path(), &[], |run| {
        for command in ["lint", "arm"] {
            let out = run(&[command, file.to_str().expect("utf-8")]);
            let err = stderr(&out);
            assert!(!out.status.success() && err.contains("rules[3]: id a is used twice in this document") && !err.contains("already armed"), "{command}: {err}");
        }
    });
}

#[test]
fn an_empty_list_of_flows_names_the_session() {
    let home = tempfile::tempdir().expect("home");
    with_daemon(home.path(), &[], |run| {
        let none = run(&["flows"]);
        assert_eq!((none.status.code(), stderr(&none).as_str()), (Some(0), "session default has no such request\n"));
        assert!(none.stdout.is_empty());
        let json = run(&["flows", "--json"]);
        assert_eq!((printed(&json), stderr(&json).as_str()), (serde_json::json!({"flows": []}), "session default has no such request\n"));
    });
}

#[test]
fn flows_are_a_line_each_or_json_when_asked() {
    const ROWS: &str = r#"{"flows":[{"id":2,"at_ms":9,"duration_ms":3,"host":"api.example.com","method":"GET","outcome":"forwarded","path":"/bills","rule":null,"status":200},{"id":1,"at_ms":5,"duration_ms":0,"host":"api.example.com","method":"GET","outcome":"served","path":"/bills","rule":"down","status":503}]}"#;
    let (addr, _) = stub_daemon(|_, _| ROWS.into());
    let home = tempfile::tempdir().expect("home");
    let run = |more: &[&str]| against(&addr, home.path(), &[&["flows"], more].concat());
    let lines = run(&[]);
    let text = String::from_utf8_lossy(&lines.stdout).into_owned();
    let words: Vec<Vec<&str>> = text.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(words, [["2", "forwarded", "GET", "200", "3", "ms", "api.example.com/bills"], ["1", "served", "GET", "503", "0", "ms", "api.example.com/bills"]]);
    assert_eq!(stderr(&lines), "", "fewer than the limit: that is all of them");
    assert_eq!(printed(&run(&["--json"])), serde_json::from_str::<serde_json::Value>(ROWS).expect("JSON"));
    let (many, _) = stub_daemon(|_, _| {
        let row = &ROWS[r#"{"flows":["#.len()..ROWS.len() - "]}".len()];
        format!(r#"{{"flows":[{}]}}"#, vec![row; 500].join(","))
    });
    assert_eq!(stderr(&against(&many, home.path(), &["flows", "--limit", "5000"])), "1000 shown, and there may be more: see --limit\n", "the most a reply holds");
    for more in [&["--limit", "2"][..], &["--limit", "2", "--json"]] {
        assert_eq!(stderr(&run(more)), "2 shown, and there may be more: see --limit\n");
    }
}

#[test]
fn a_reader_that_goes_away_is_no_crash() {
    let (addr, _) = stub_daemon(|_, _| format!(r#"{{"log":{{"entries":[]}},"expectations":[{{"name":"e","count":0,"passed":false}}],"passed":false,"pad":"{}"}}"#, "x".repeat(300_000)));
    let home = tempfile::tempdir().expect("home");
    // A check that failed still says so.
    for (command, code) in [("har", 0), ("verify", 1)] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
            .arg(command)
            .env("FAULT_PROXY_HOME", home.path())
            .env("FAULT_PROXY_CONTROL", &addr)
            .env("FAULT_PROXY_SECRET", "x")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("run zesty-fault-proxy");
        drop(child.stdout.take());
        let out = child.wait_with_output().expect("wait");
        assert_eq!((out.status.code(), stderr(&out).as_str()), (Some(code), ""), "{command}");
    }
}

#[test]
fn a_failed_check_says_how_many_it_wanted() {
    let tmp = tempfile::tempdir().expect("home");
    let rules = tmp.path().join("rules.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.test]\nexpect:\n  - { name: twice, match: { path: /a }, count: 2 }\n  - { name: some, match: { path: /a }, count: { min: 1, max: 3 } }\n").expect("write");
    with_daemon(tmp.path(), &[], |run| {
        run(&["session", "new", "lane", "--rules", rules.to_str().expect("utf-8")]);
        let said = |out: std::process::Output| serde_json::from_slice::<serde_json::Value>(&out.stdout).expect("JSON")["expectations"].clone();
        let wanted = serde_json::json!([{"name": "twice", "count": 0, "wanted": 2, "passed": false}, {"name": "some", "count": 0, "wanted": {"min": 1, "max": 3}, "passed": false}]);
        assert_eq!(said(run(&["--session", "lane", "verify"])), wanted);
        assert_eq!(said(run(&["session", "end", "lane"])), wanted, "the end says the same");
    });
}

#[test]
fn a_mistake_is_shown_where_the_file_has_it() {
    let dir = tempfile::tempdir().expect("dir");
    std::fs::write(dir.path().join("body.json"), "{}").expect("write");
    std::fs::write(
        dir.path().join("app.yaml"),
        "version: 1\ntargets: [api.example.com]\nrules:\n  - id: a\n    match: { path: /a }\n    respond: { status: 200, body_file: body.json }\n  - id: slow\n    match: { path: /b }\n    throttle: { delay_ms: 3 }\n",
    )
    .expect("write");
    let (addr, seen) = stub_daemon(|_, _| "{}".into());
    for args in [&["lint", "app.yaml"][..], &["arm", "app.yaml"], &["session", "new", "s", "--rules", "app.yaml"], &["rules", "explain", "app.yaml", "GET", "https://api.example.com/a"]] {
        let out = against(&addr, dir.path(), args);
        let err = stderr(&out);
        assert!(!out.status.success() && err.contains("app.yaml") && err.contains("line 9") && err.contains("latency_ms") && err.contains("throttle: { delay_ms: 3 }"), "{args:?}: {err}");
    }
    assert!(seen.lock().expect("log").is_empty(), "the daemon isn't asked");
}

#[test]
fn several_sessions_end_in_one_command() {
    let tmp = tempfile::tempdir().expect("home");
    let rules = tmp.path().join("rules.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.test]\nexpect: [{ name: once, match: { path: /a }, count: 1 }]\n").expect("write");
    with_daemon(tmp.path(), &[], |run| {
        let new = |name: &str| assert!(run(&["session", "new", name]).status.success());
        let left = || printed(&run(&["session", "list"]))["sessions"].as_array().map(Vec::len);
        ["a", "b", "c"].iter().for_each(|n| new(n));
        for alone in [&["--har", "x.har"][..], &["--run-id", &"a".repeat(32)]] {
            let out = run(&[&["session", "end", "a", "b"], alone].concat());
            assert!(!out.status.success() && stderr(&out).contains("one session at a time"), "{out:?}");
        }
        assert!(!run(&["session", "end"]).status.success() && left() == Some(4), "nothing ended");
        let out = run(&["session", "end", "a", "b"]);
        let ended: Vec<_> = serde_json::Deserializer::from_slice(&out.stdout).into_iter::<serde_json::Value>().map(|v| v.expect("JSON")["ended"].clone()).collect();
        assert!(out.status.success() && ended == ["a", "b"], "{out:?}");
        // One that can't be ended doesn't keep the rest open, and the command still fails.
        let out = run(&["session", "end", "gone", "c"]);
        assert!(out.status.code() == Some(3) && stderr(&out).contains("no session gone") && left() == Some(1), "{out:?}");
        assert!(run(&["session", "new", "strict", "--rules", rules.to_str().expect("utf-8")]).status.success());
        new("z");
        assert_eq!((run(&["session", "end", "strict", "z"]).status.code(), left()), (Some(1), Some(1)), "a failed check of any of them");
    });
}

#[test]
fn the_help_says_how_to_reach_a_daemon_that_is_not_at_the_usual_place() {
    let dir = tempfile::tempdir().expect("dir");
    for (args, names) in [(&["--help"][..], &["FAULT_PROXY_CONTROL", "FAULT_PROXY_HOME"][..]), (&["serve", "--help"], &["FAULT_PROXY_CONTROL", "SSL_CERT_EXTRA_FILE"])] {
        let out = against("127.0.0.1:9", dir.path(), args);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(names.iter().all(|n| text.contains(n)), "{args:?}: {text}");
    }
}

#[test]
fn a_wait_takes_a_mark_as_it_was_printed() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"flows":[1],"matched":1}"#.into());
    let dir = tempfile::tempdir().expect("dir");
    let wait = |after: &str| against(&addr, dir.path(), &["wait-flow", "--after", after]);
    for mark in ["61735756917", "{\n  \"at_ms\": 1473,\n  \"mark\": 61735756917\n}\n"] {
        assert!(wait(mark).status.success(), "{mark}");
        assert!(seen.lock().expect("log").pop().expect("asked").contains("after=61735756917&"), "{mark}");
    }
    for bad in ["", "soon", "1.5", "{}", r#"{"at_ms": 1473}"#, r#"{"mark": "1"}"#] {
        let out = wait(bad);
        assert!(out.status.code() == Some(2) && stderr(&out).contains("what `zesty-fault-proxy mark` printed"), "{bad:?}: {out:?}");
    }
    assert!(seen.lock().expect("log").is_empty());
    with_daemon(dir.path(), &[], |run| {
        let mark = String::from_utf8(run(&["mark"]).stdout).expect("utf-8");
        let out = run(&["wait-flow", "--after", &mark, "--timeout-ms", "50"]);
        assert!(stderr(&out).contains("saw 0 of 1"), "a real mark is understood: {out:?}");
        let out = run(&["session", "end", "default"]);
        assert!(!out.status.success() && stderr(&out).contains("zesty-fault-proxy disarm --all") && !stderr(&out).contains("reset"), "{out:?}");
        assert!(run(&["disarm", "--all"]).status.success());
    });
}

#[test]
fn a_program_can_name_a_method_that_is_also_a_fault() {
    let home = tempfile::tempdir().expect("home");
    let rules = home.path().join("r.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.com]\n").expect("write");
    with_daemon(home.path(), &["--rules", rules.to_str().expect("utf-8")], |run| {
        let armed = |args: &[&str]| serde_json::from_slice::<serde_json::Value>(&run(&[&["fail", "--json"], args].concat()).stdout).expect("json")["rule"].clone();
        let one = armed(&["--method", "login", "/first", "503"]);
        assert_eq!((&one["match"]["method"], &one["match"]["path"], &one["respond"]["status"]), (&"LOGIN".into(), &"/first".into(), &503.into()), "{one}");
        assert!(armed(&["login", "/first", "503"])["match"]["method"].is_null(), "among the words it is the fault");
        assert_eq!(run(&["fail", "--method", "GET", "POST", "/first", "503"]).status.code(), Some(2));
    });
}

#[test]
fn a_check_is_taken_back_and_a_request_without_an_answer_is_told() {
    const WAITS: &str = r#"{"flows":[],"waiting":[{"method":"GET","host":"api.example.com","path":"/v1/b\\u001b[2J","rule":"late","waiting_ms":2100}]}"#;
    let (addr, seen) = stub_daemon(|method, _| if method == "GET" { WAITS } else { r#"{"count":1}"# }.into());
    let dir = tempfile::tempdir().expect("dir");
    assert!(against(&addr, dir.path(), &["disarm", "--check", "paid & once"]).status.success());
    assert_eq!(seen.lock().expect("log").as_slice(), ["DELETE /v1/sessions/default/expect?name=paid%20%26%20once"]);
    assert_eq!(against(&addr, dir.path(), &["disarm", "a", "--check", "b"]).status.code(), Some(2));
    seen.lock().expect("log").clear();
    assert!(against(&addr, dir.path(), &["cut", "7"]).status.success());
    assert_eq!(seen.lock().expect("log").as_slice(), ["POST /v1/sessions/default/flows/7/cut"]);
    let said = stderr(&against(&addr, dir.path(), &["flows"]));
    assert!(said.contains("no answer yet for 2.1 s, rule late: GET api.example.com/v1/b") && !said.contains('\u{1b}'), "{said:?}");
}

#[test]
fn whoever_waits_for_news_of_the_sessions_gets_them_and_never_takes_a_hang_for_calm() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static LOOKS: AtomicUsize = AtomicUsize::new(0);
    // The list changes at the fifth look.
    let (addr, seen) = stub_daemon(|_, _| format!(r#"{{"sessions":[{{"name":"s","flows_rev":{}}}]}}"#, if LOOKS.fetch_add(1, Ordering::SeqCst) < 4 { 1 } else { 2 }));
    let dir = tempfile::tempdir().expect("dir");
    let list = |more: &[&str]| -> serde_json::Value { serde_json::from_slice(&against(&addr, dir.path(), &[&["session", "list"], more].concat()).stdout).expect("JSON") };
    let looks = || seen.lock().expect("log").len();
    let first = list(&["--news", "none"]);
    let mark = first["mark"].as_str().expect("a mark");
    assert_eq!((&first["sessions"][0]["flows_rev"], looks()), (&1.into(), 1), "without a mark that fits: at once");
    let same = list(&["--news", mark, "--wait", "0"]);
    assert_eq!((&same["mark"], looks()), (&mark.into(), 2), "time is up, and nothing is new");
    let news = list(&["--news", mark]);
    assert_eq!((&news["sessions"][0]["flows_rev"], looks()), (&2.into(), 5), "at the first look that finds some");
    assert!(news["mark"] != mark && list(&[]).get("mark").is_none(), "without --news the list is as it was");
    // One that takes the question and never answers.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let asked = std::time::Instant::now();
    let out = against(&silent.local_addr().expect("addr").to_string(), dir.path(), &["session", "list", "--news", mark, "--wait", "60"]);
    assert!(out.status.code() == Some(3) && stderr(&out).contains("no answer for 2 seconds"), "{out:?}");
    assert!(asked.elapsed().as_secs() < 15, "long before the wait is over, also on a busy machine: {:?}", asked.elapsed());
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[test]
fn a_session_can_be_reset_from_the_command_line() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"reset":true}"#.into());
    let dir = tempfile::tempdir().expect("dir");
    assert!(against(&addr, dir.path(), &["--session", "lane", "reset"]).status.success());
    assert_eq!(seen.lock().expect("log").as_slice(), ["POST /v1/sessions/lane/reset"]);
    with_daemon(&dir.path().canonicalize().expect("path"), &[], |run| {
        let out = run(&["reset"]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(run(&["--session", "nobody", "reset"]).status.code(), Some(3));
        assert!(run(&["session", "new", "kept", "--save-run"]).status.success());
        let out = run(&["--session", "kept", "reset"]);
        assert!(out.status.code() == Some(3) && stderr(&out).contains("end the saved run"), "{out:?}");
    });
}

#[test]
fn what_is_armed_is_listed_with_who_did_it_and_one_arming_is_undone_not_the_next_of_that_name() {
    let tmp = tempfile::tempdir().expect("home");
    std::fs::write(tmp.path().join("app.yaml"), "version: 1\ntargets: [api.example.test]\nallow_writes: [{ host: api.example.test, method: POST, path: /pay }]\nrules:\n  - { id: pay, match: { method: POST, path: /pay }, respond: { status: 402, body: { a: hush } } }\n").expect("write");
    let file = tmp.path().join("app.yaml").to_str().expect("utf-8").to_string();
    with_daemon(tmp.path(), &[], |run| {
        let app = |args: &[&str]| run(&[&["--session", "app"], args].concat());
        let out = |o: &std::process::Output| String::from_utf8(o.stdout.clone()).expect("utf-8");
        let empty = run(&["rules", "armed"]);
        assert!(empty.status.success() && empty.stdout.is_empty() && stderr(&empty).contains("nothing is armed in session default"), "{empty:?}");
        assert!(run(&["session", "new", "app", "--port", "0", "--rules", &file]).status.success());
        assert!(app(&["fail", "GET", "/bills", "503", "--id", "mine"]).status.success());
        let list = || serde_json::from_str::<serde_json::Value>(&out(&app(&["rules", "armed", "--json"]))).expect("JSON");
        // The daemon's own sentences, whatever they are, and nothing of ours before them.
        let guards = list()["rules"][1]["if_undone"].as_str().expect("a write that the session lets through").to_string();
        let said = out(&app(&["rules", "armed"]));
        assert_eq!(said.lines().collect::<Vec<_>>(), [
            format!("The next GET /bills on api.example.test gets a 503 from zesty-fault-proxy.  (mine, by command line, not used yet)  {guards}"),
            format!("{}  (pay, by rules file, not used yet)  {guards}", list()["rules"][1]["says"].as_str().expect("says")),
        ]);
        let json = out(&app(&["rules", "armed", "--json"]));
        assert!(!json.contains("hush"), "{json}");
        let first = serde_json::from_str::<serde_json::Value>(&json).expect("JSON")["rules"][0].clone();
        let arm = first["arm"].as_u64().expect("arm").to_string();
        assert_eq!((first["id"].as_str(), first["by"].as_str(), first["hits"].as_u64(), first["remaining"].as_u64()), (Some("mine"), Some("command line"), Some(0), Some(1)));

        // A program that calls this one gives its own name.
        assert!(app(&["fail", "GET", "/bills", "503", "--id", "theirs", "--by", "A panel"]).status.success());
        let more = tmp.path().join("more.yaml");
        std::fs::write(&more, "version: 1\nrules: [{ id: filed, match: { method: GET, path: /filed }, block: {} }]\n").expect("written");
        let filed = app(&["arm", more.to_str().expect("utf-8"), "--by", "A panel"]);
        assert!(filed.status.success(), "{filed:?}");
        let by = |id: &str| list()["rules"].as_array().expect("rules").iter().find(|r| r["id"] == id).expect("armed")["by"].clone();
        assert_eq!((by("theirs"), by("filed"), by("pay"), by("mine")), ("A panel".into(), "A panel".into(), "rules file".into(), "command line".into()));
        assert!(app(&["disarm", "theirs", "--anyway"]).status.success() && app(&["disarm", "filed", "--anyway"]).status.success());

        // Somebody undoes it and arms another under the same id: an Undo of the first leaves that alone.
        assert!(app(&["disarm", "mine", "--anyway"]).status.success());
        assert!(app(&["fail", "GET", "/usage", "500", "--id", "mine"]).status.success());
        let late = app(&["disarm", "mine", "--arm", &arm]);
        assert!(late.status.code() == Some(3) && stderr(&late).contains("no armed rule mine from that arming"), "{late:?}");
        assert!(out(&app(&["rules", "armed"])).contains("/usage"));
        let now = serde_json::from_str::<serde_json::Value>(&out(&app(&["rules", "armed", "--json"]))).expect("JSON")["rules"][0]["arm"].to_string();
        assert!(app(&["disarm", "mine", "--anyway", "--arm", &now]).status.success());
        assert!(!out(&app(&["rules", "armed"])).contains("mine"));
        // A session that lets some writes through warns of every undo, one or all. One with targets that lets none through never does.
        assert_eq!(list()["if_all_undone"], guards.as_str());
        assert_eq!(stderr(&app(&["disarm", "--all", "--anyway"])).trim_end(), format!("WARNING: {guards}"));
        assert!(list().get("if_all_undone").is_none());
        assert!(app(&["arm", &file]).status.success());
        assert_eq!(stderr(&app(&["disarm", "pay", "--anyway"])).trim_end(), format!("WARNING: {guards}"));
        std::fs::write(tmp.path().join("sure.yaml"), "version: 1\ntargets: [h.example.test]\nrules:\n  - { id: a, match: { method: POST, path: /a }, block: {} }\n  - { id: b, match: { path: /b }, block: {} }\n").expect("write");
        assert!(run(&["session", "new", "sure", "--port", "0", "--rules", tmp.path().join("sure.yaml").to_str().expect("utf-8")]).status.success());
        for undo in [&["--session", "sure", "disarm", "a"][..], &["--session", "sure", "disarm", "--all"]] {
            let quiet = run(undo);
            assert!(quiet.status.success() && quiet.stderr.is_empty() && out(&quiet).contains("still lets no write"), "{quiet:?}");
        }
        for args in [&["disarm", "--arm", "5"][..], &["disarm", "--all", "--arm", "5"], &["disarm", "mine", "--arm", "x"]] {
            assert_eq!(run(args).status.code(), Some(2), "asked wrongly: {args:?}");
        }
    });
}

#[test]
fn a_script_can_tell_a_failed_check_from_one_that_could_not_be_made() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path();
    std::fs::write(home.join("bad.yaml"), "version: 1\nrules: [{ id: a }]\n").expect("write");
    std::fs::write(home.join("typo.yaml"), "version: 1\nrulez: []\n").expect("write");
    std::fs::write(home.join("strict.yaml"), "version: 1\ntargets: [api.example.test]\nexpect: [{ name: once, match: { path: /a }, count: 1 }]\n").expect("write");
    let path = |name: &str| home.join(name).to_str().expect("utf-8").to_string();
    let gone = "127.0.0.1:1".to_string();
    for args in [&["flows"][..], &["verify"], &["wait", "--path", "/a"], &["session", "end", "s"], &["arm", "strict.yaml"]] {
        assert_eq!(against(&gone, home, args).status.code(), Some(3), "no daemon: {args:?}");
    }
    with_daemon(home, &[], |run| {
        let code = |args: &[&str]| run(args).status.code();
        assert_eq!(code(&["session", "new", "s", "--rules", &path("strict.yaml")]), Some(0));
        let checks: [&[&str]; 6] = [&["verify"], &["--session", "s", "verify"], &["wait", "--path", "/a", "--timeout-ms", "50"], &["wait-flow", "--timeout-ms", "50"], &["lint", &path("bad.yaml")], &["lint", &path("typo.yaml")]];
        for args in checks {
            assert_eq!(code(args), Some(1), "the answer is no: {args:?}");
        }
        for args in [&["disarm"][..], &["disarm", "a", "--all"], &["session", "end", "s", "x", "--har", "f.har"], &["session", "end"], &["--session", "a b", "status"], &["session", "new", "a b"],
            &["flows", "--path", "x"], &["flows", "--follow", "--path", "x"], &["wait", "--path", "/a", "--count", "0"], &["disarm", "a/b"], &["serve", "--bind", "here"], &["serve", "--upstream-proxy", "x"],
            &["rules", "explain", &path("strict.yaml"), "GET", "ftp://h/"], &["wg", "peer", "add", "p", "--endpoint", "here"],
            &["wait", "--path", "x"], &["wg", "peer", "add", "a/b", "--endpoint", "192.0.2.1"]] {
            assert_eq!(code(args), Some(2), "asked wrongly: {args:?}");
        }
        for args in [&["--session", "none", "flows"][..], &["--session", "none", "verify"], &["session", "end", "none"], &["lint", &path("none.yaml")], &["arm", &path("bad.yaml")], &["disarm", "none"], &["rules", "explain", &path("bad.yaml"), "GET", "https://h/"]] {
            assert_eq!(code(args), Some(3), "couldn't be asked: {args:?}");
        }
        assert_eq!(code(&["session", "end", "s"]), Some(1), "an expectation failed");
        // Its session is gone then, so whatever else went wrong must not hide it.
        for more in [&["s", "none"][..], &["none", "s"]] {
            assert_eq!(code(&["session", "new", "s", "--rules", &path("strict.yaml")]), Some(0));
            assert_eq!(code(&[&["session", "end"], more].concat()), Some(1), "{more:?}");
        }
        assert_eq!(code(&["session", "end", "none", "nor-this"]), Some(3));
        for rules in ["bad.yaml", "none.yaml"] {
            assert_eq!(code(&["serve", "--port", "0", "--control-port", "0", "--rules", &path(rules)]), Some(3), "it never started: {rules}");
        }
    });
}

#[test]
fn a_failed_expectation_counts_even_when_the_har_was_not_written() {
    let home = tempfile::tempdir().expect("home");
    let end = |daemon: fn(&str, &str) -> String| against(&stub_daemon(daemon).0, home.path(), &["session", "end", "s", "--har", "s.har"]);
    let failed = end(|_, _| r#"{"ended":"s","flows":{"total":1},"expectations":[{"name":"e","count":0,"passed":false}]}"#.into());
    assert!(failed.status.code() == Some(1) && stderr(&failed).contains("was not written"), "{failed:?}");
    let passed = end(|_, _| r#"{"ended":"s","flows":{"total":1},"expectations":[{"name":"e","count":1,"passed":true}]}"#.into());
    assert!(passed.status.code() == Some(3) && stderr(&passed).contains("was not written"), "{passed:?}");
}

#[test]
fn an_empty_host_in_allow_writes_is_refused_wherever_a_file_is_read() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let file = home.join("empty.yaml");
    std::fs::write(&file, "version: 1\ntargets: [a.test, b.test]\nallow_writes:\n  - host:\n    method: POST\n    path: /pay\n").expect("write");
    let file = file.to_str().expect("utf-8");
    with_daemon(&home, &[], |run| {
        for args in [&["lint", file][..], &["arm", file], &["session", "new", "s", "--rules", file], &["serve", "--port", "0", "--control-port", "0", "--rules", file]] {
            let out = run(args);
            let all = String::from_utf8_lossy(&[out.stdout.as_slice(), &out.stderr].concat()).into_owned();
            assert!(!out.status.success() && all.contains("allow_writes[0]: host is empty"), "{args:?}: {all}");
        }
    });
}

#[test]
fn serve_checks_its_rules_file_as_arm_does() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    std::fs::write(home.join("picture.png"), [0xff, 0, 0xfe]).expect("write");
    let file = |name: &str, fixture: &str| {
        let text = format!("version: 1\ntargets: [api.example.com]\nrules:\n  - {{ id: late, match: {{ method: POST, path: /pay }}, throttle: {{ latency_ms: 5 }} }}\n  - {{ id: mock, match: {{ path: /a }}, respond: {{ sequence: [{{ status: 200 }}, {{ status: 200, body_file: {fixture} }}] }} }}\n");
        std::fs::write(home.join(name), text).expect("write");
        home.join(name).to_str().expect("utf-8").to_string()
    };
    // Its control port is taken, so it always ends.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("address").port().to_string();
    let serve = |rules: &str| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).env("FAULT_PROXY_HOME", &home).env("HOME", &home)
            .args(["serve", "--port", "0", "--control-port", &port, "--rules", rules]).output().expect("run zesty-fault-proxy");
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        stderr(&out)
    };
    let (gone, there) = (serve(&file("gone.yaml", "gone.json")), serve(&file("there.yaml", "picture.png")));
    for said in [&gone, &there] {
        assert!(said.contains("yaml: late: it needs the backend, but matches only writes"), "a rule that can never work: {said}");
    }
    assert!(gone.contains("gone.yaml: mock") && gone.contains("read fixture gone.json") && !gone.contains("bind control"), "it doesn't start: {gone}");
    assert!(there.contains("bind control"), "a file that is no text is fine here: {there}");
}

#[test]
fn a_folder_that_cant_be_read_doesnt_claim_a_simulator_route() {
    let tmp = tempfile::tempdir().expect("home");
    for unreadable in ["simulator-journal.json", "ca.pem"] {
        std::fs::create_dir(tmp.path().join(unreadable)).expect("folder");
    }
    let out = run(tmp.path(), &["serve", "--port", "0", "--control-port", "0"]);
    let said = stderr(&out);
    assert!(out.status.code() == Some(3) && said.contains("ca.pem"), "it ends by its own folder: {said}");
    assert!(!said.contains("route was left behind"), "nobody knows that: {said}");
    assert_eq!(said.contains("may have been left behind"), cfg!(target_os = "macos"), "{said}");
}

#[test]
fn a_word_in_a_rules_file_reaches_the_app_as_it_was_written() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let file = |name: &str, text: &str| {
        std::fs::write(home.join(name), text).expect("write");
        home.join(name).to_str().expect("utf-8").to_string()
    };
    let good = file("good.yaml", "version: 1\nexpect: [{ name: n, match: {}, count: 0 }]\nrules:\n  - id: r\n    match: { path: /x }\n    respond: { status: 200, body: { country: NO, code: 0123, light: on } }\n");
    let bad = file("bad.yaml", "version: 1\nrules:\n  - match: { path: /x }\n    respond: { status: 200, body: { price: 0x10 } }\n");
    with_daemon(&home, &[], |run| {
        let ok = run(&["session", "new", "s", "--rules", &good]);
        assert!(ok.status.success(), "{ok:?}");
        let said = String::from_utf8(run(&["--session", "s", "verify"]).stdout).expect("utf-8");
        assert!(said.contains("\"n\"") || said.contains("n:") || said.contains(" n "), "the expectation keeps its name: {said}");
        let big = file("big.yaml", "version: 1\nrules:\n  - match: { path: /x }\n    respond: { status: 200, body: { id: 18446744073709551616 } }\n");
        let out = run(&["session", "new", "t", "--rules", &big]);
        assert!(String::from_utf8_lossy(&out.stderr).contains("line 4: 18446744073709551616 is no number an answer can hold: put it in quotes"), "{out:?}");
        // A last zero is no reason to refuse a file, but it is said, on stderr: stdout stays as it was.
        let zero = file("zero.yaml", "version: 1\nrules:\n  - id: z\n    match: { path: /x }\n    respond: { status: 200, body: { version: 1.10 } }\n");
        for args in [["lint", zero.as_str()].as_slice(), &["arm", &zero], &["session", "new", "z", "--rules", &zero]] {
            let out = run(args);
            assert!(out.status.success(), "{args:?}: {out:?}");
            assert_eq!(String::from_utf8_lossy(&out.stderr), format!("WARNING: {zero}: line 5: 1.10 is sent as 1.1; for text, put it in quotes\n"), "{args:?}");
        }
        // The same for a mock in a file of its own, where a very long id becomes another one.
        file("bill.json", "{\n  \"text\": \"1.10 \\\" 2.20\",\n  \"amount\": 12.50, \"plain\": [0, -1, 12.5, 1.5e-7],\n  \"id\": 12345678901234567890123, \"cents\": 3.00\n}");
        file("fine.json", r#"{"amount": 12.5, "text": "12.50"}"#);
        let mock = file("mock.yaml", "version: 1\nrules:\n  - id: m\n    match: { path: /x }\n    respond: { status: 200, sequence: [{ body_file: fine.json }, { body_file: bill.json }] }\n");
        for args in [["lint", mock.as_str()].as_slice(), &["arm", &mock], &["session", "new", "m", "--rules", &mock]] {
            let out = run(args);
            assert!(out.status.success(), "{args:?}: {out:?}");
            assert_eq!(String::from_utf8_lossy(&out.stderr), format!("WARNING: {mock}: bill.json, line 3: 12.50 is sent as 12.5, and 2 more numbers in it change too: only `serve --rules` sends them as written\n"), "{args:?}");
        }
        for args in [["lint", bad.as_str()].as_slice(), &["session", "new", "t", "--rules", &bad]] {
            let out = run(args);
            let all = [out.stdout, out.stderr].concat();
            let all = String::from_utf8_lossy(&all);
            assert!(!out.status.success() && all.contains("bad.yaml") && all.contains("line 4: 0x10 would become 16: write 16, or \"0x10\" in quotes"), "{args:?}: {all}");
        }
    });
}

#[test]
fn one_line_makes_one_request_fail_and_says_how_to_undo_it() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let rules = home.join("app.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.com]\n").expect("rules");
    with_daemon(&home, &[], |run| {
        printed(&run(&["session", "new", "app", "--rules", rules.to_str().expect("path")]));
        let app = |args: &[&str]| {
            let out = run(&if args.first() == Some(&"--session") { args.to_vec() } else { [&["--session", "app"], args].concat() });
            (out.status.code(), String::from_utf8(out.stdout).expect("text"), String::from_utf8(out.stderr).expect("text"))
        };
        let armed = || printed(&run(&["session", "list"]))["sessions"].as_array().expect("sessions").iter().find(|s| s["name"] == "app").expect("app")["armed"].clone();

        let (code, said, warned) = app(&["fail", "GET", "/v1/bills", "503"]);
        assert_eq!((code, said.as_str(), warned.as_str()), (Some(0), "The next GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. The real API is not called. The one after that gets the real answer.\nUndo: zesty-fault-proxy --session app disarm fail-1\n", ""));
        assert_eq!(armed(), 1);
        // The line it printed, as it stands.
        let undo: Vec<&str> = said.lines().last().expect("undo").split(' ').skip(2).collect();
        assert!(run(&undo).status.success());
        assert_eq!(armed(), 0);

        // A document to keep, which arm takes. Nothing is armed by looking.
        let (code, document, _) = app(&["fail", "payment", "/v1/payments", "--print"]);
        std::fs::write(home.join("pay.yaml"), &document).expect("document");
        assert_eq!((code, armed()), (Some(0), 0.into()));
        let kept: serde_json::Value = serde_json::from_str(&document).expect("JSON");
        assert_eq!(kept["targets"], serde_json::json!(["api.example.com"]), "a session made with it reads that host");
        assert_eq!(app(&["arm", home.join("pay.yaml").to_str().expect("path")]).0, Some(0), "{document}");
        assert_eq!(armed(), 1);
        printed(&run(&["--session", "app", "disarm", "--all"]));

        let (_, json, _) = app(&["fail", "login", "--times", "2", "--id", "out", "--json"]);
        let reply: serde_json::Value = serde_json::from_str(&json).expect("JSON");
        assert_eq!((&reply["id"], &reply["until_undone"], &reply["rule"]["limits"]["times"]), (&"out".into(), &false.into(), &2.into()));
        let (_, _, warned) = app(&["fail", "GET", "/v1/bills", "no-connection", "--times", "1"]);
        assert!(warned.starts_with("WARNING: a browser sends a request again"), "{warned}");
        let before = armed();

        // Without a person at the keyboard a missing value is an error, and nothing is armed.
        for (args, exit, says) in [
            (&["fail", "payment"][..], 2, "which path?"), (&["fail", "empty-list", "/v1/bills"], 2, "which list?"), (&["fail", "GET", "/v1/bills"], 2, "what should go wrong?"),
            (&["fail", "login", "--host", "other.example"], 2, "is no target of session app"), (&["fail", "GET", "/v1/bills", "503", "--then-real"], 2, "--times"),
            (&["fail", "GET", "/v1/bills", "200"], 2, "is no error"), (&["--session", "gone", "fail", "login"], 3, "gone"),
        ] {
            let (code, said, why) = app(args);
            assert!(code == Some(exit) && said.is_empty() && why.contains(says), "{args:?}: {code:?} {said}{why}");
        }
        let out = run(&["fail", "login"]);
        assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("session default has no targets"), "the session it forgot to name");
        assert_eq!(armed(), before);
    });
}

#[test]
fn an_older_daemon_is_not_asked_to_fail_anything() {
    let (addr, seen) = stub_daemon(|_, _| r#"{"version": "0.4.0", "features": ["change_answer"]}"#.into());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).args(["fail", "login"]).env("FAULT_PROXY_CONTROL", &addr).env("FAULT_PROXY_SECRET", "x").output().expect("run");
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("restart zesty-fault-proxy serve"), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(seen.lock().expect("seen").iter().all(|l| !l.contains("/fail")), "never sent");
}

#[cfg(unix)] // `script`, which plays the terminal, isn't part of Windows
#[test]
fn at_a_terminal_a_guess_is_armed_only_after_a_yes() {
    use std::io::{Read as _, Write as _};
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let rules = home.join("app.yaml");
    std::fs::write(&rules, "version: 1\ntargets: [api.example.com]\nrules:\n  - { match: { path: /** }, respond: { status: 201 } }\n").expect("rules");
    with_daemon_at(&home, &[], |run, control| {
        let port = printed(&run(&["session", "new", "app", "--port", "0", "--rules", rules.to_str().expect("path")]))["port"].clone();
        let ca = home.join("z.pem");
        assert!(run(&["ca", "export", "--pem", ca.to_str().expect("path")]).status.success());
        // The payment it can guess from.
        let paid = std::process::Command::new("curl").args(["-sS", "-m", "10", "-o", "/dev/null", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{port}"), "--cacert"]).arg(&ca).args(["-X", "POST", "https://api.example.com/v1/orders/1234567/pay"]).output().expect("curl");
        assert!(paid.status.success(), "{}", String::from_utf8_lossy(&paid.stderr));
        let rules = || printed(&run(&["--session", "app", "summary"]))["rules"].as_array().expect("rules").len();

        for (answer, arms) in [("n\n", false), ("\n", false), ("y\n", true)] {
            // In a terminal of its own; `script` is spelt differently on Linux.
            let command = [env!("CARGO_BIN_EXE_zesty-fault-proxy"), "--session", "app", "fail", "payment"];
            let mut terminal = std::process::Command::new("script");
            if cfg!(target_os = "macos") { terminal.args(["-q", "/dev/null"]).args(command) } else { terminal.args(["-qec", &command.join(" "), "/dev/null"]) };
            terminal.env("FAULT_PROXY_HOME", &home).env("HOME", &home).env("FAULT_PROXY_CONTROL", control).env_remove("FAULT_PROXY_SECRET");
            let mut child = terminal.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().expect("script");
            let (mut keys, mut screen) = (child.stdin.take().expect("stdin"), child.stdout.take().expect("stdout"));
            let (mut shown, mut byte) = (Vec::new(), [0]);
            while !shown.ends_with(b"[y/N] ") && screen.read(&mut byte).expect("read") == 1 {
                shown.push(byte[0]);
            }
            let asked = String::from_utf8_lossy(&shown).into_owned();
            assert!(asked.contains("Every POST /v1/orders/{id}/pay on api.example.com gets a 402") && asked.contains("1 of the newest 1 requests would have matched"), "what it would do, before the question: {asked}");
            assert_eq!(rules(), 1, "nothing armed yet");
            keys.write_all(answer.as_bytes()).expect("answer");
            let mut after = String::new();
            screen.read_to_string(&mut after).expect("the rest");
            drop(keys);
            assert_eq!((child.wait().expect("ended").success(), rules()), (arms, if arms { 2 } else { 1 }), "{answer:?}: {after}");
            assert_eq!((after.contains("Undo: zesty-fault-proxy --session app disarm fail-1"), after.contains("nothing was armed")), (arms, !arms), "{after}");
        }
    });
}

/// With a phone that the daemon serves; none has to be connected.
#[test]
fn a_phones_line_is_made_bad_and_good_again_from_the_command_line() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    let port = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind").local_addr().expect("addr").port().to_string();
    with_daemon_at(&home, &["--wireguard", "--wg-port", &port], |run, addr| {
        let rules = home.join("pay.yaml");
        std::fs::write(&rules, "version: 1\nallow_writes: [{ method: POST, path: /pay }]\n").expect("rules");
        assert!(run(&["wg", "peer", "add", "pixel", "--endpoint", "192.0.2.1"]).status.success());
        assert!(run(&["session", "new", "app", "--peer", "pixel", "--rules", rules.to_str().expect("path")]).status.success());
        let network = |words: &[&str]| run(&[&["--session", "app", "network"], words].concat());
        assert_eq!(printed(&network(&[]))["line"], "off");
        // Before it is too late: a lift is over in 10 seconds.
        let help = String::from_utf8_lossy(&network(&["--help"]).stdout).split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(fault_proxy::network::HEED.iter().all(|h| help.contains(h)), "{help}");
        let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let slow = loop {
            let out = network(&["slow", "--for", "60"]); // the daemon looks for new phones four times a second
            if out.status.success() || std::time::Instant::now() > until {
                break out;
            }
        };
        assert_eq!((&printed(&slow)["line"], &printed(&slow)["left_secs"]), (&"slow".into(), &60.into()), "{slow:?}");
        // What matters most comes first, and the way out last.
        let mut rest = &stderr(&slow)[..];
        for said in ["Leave WireGuard on", "Keep mobile data off", "Don't pay or send anything with its other apps", "WARNING: This session lets some writes through", "To end it now: zesty-fault-proxy --session app network off"] {
            rest = rest.split_once(said).unwrap_or_else(|| panic!("{said:?} is missing, or not in its place: {slow:?}")).1;
        }
        assert!(!stderr(&slow).contains("10 seconds"));
        let twice = network(&["lift"]);
        assert!(twice.status.code() == Some(3) && stderr(&twice).split_once("Leave WireGuard on").expect("said before the line, whatever becomes of it").1.contains("has a bad line already"), "{twice:?}");
        assert_eq!(printed(&network(&[]))["line"], "slow");
        // Where somebody looks who wonders why the app is slow.
        assert_eq!(printed(&run(&["status"]))["health"]["bad_lines"], serde_json::json!(["app"]));
        let devices = printed(&run(&["device", "list"]));
        assert_eq!((&devices["devices"][0]["id"], &devices["devices"][0]["network"]["line"]), (&"wireguard:pixel".into(), &"slow".into()), "{devices}");
        assert!(devices["devices"][0]["network"]["by"].is_string(), "the command line says who it is: {devices}");
        // Without adb: it would ask the phones that are plugged into this machine. Windows opens no connection for a program that doesn't know SystemRoot.
        let doctor = || {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).arg("doctor").env_clear().envs(std::env::var_os("SystemRoot").map(|r| ("SystemRoot", r))).env("PATH", "/nowhere").env("HOME", &home).env("FAULT_PROXY_HOME", &home).env("FAULT_PROXY_CONTROL", addr).output().expect("run doctor");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let said = doctor();
        assert!(said.contains("This phone's line is bad on purpose.") && said.contains("zesty-fault-proxy --session app network off"), "{said}");
        let off = network(&["off"]);
        assert!(printed(&off)["line"] == "off" && stderr(&off).is_empty(), "{off:?}");
        assert!(!doctor().contains("bad on purpose") && printed(&run(&["status"]))["health"]["bad_lines"] == serde_json::json!([]));
        let lift = network(&["lift"]);
        assert!(printed(&lift)["line"] == "lift" && stderr(&lift).contains("how the app bears those 10 seconds"), "{lift:?}");
        for wrong in [&["lift", "--for", "5"][..], &["off", "--for", "5"], &["slow", "--for", "0"], &["slow", "--for", "601"], &["--for", "5"], &["train"]] {
            assert_eq!(network(wrong).status.code(), Some(2), "{wrong:?}");
        }
        for (to, heed) in [("on", true), ("off", false)] {
            let said = String::from_utf8_lossy(&run(&["agents", "slow-phones", to]).stdout).into_owned();
            assert_eq!(fault_proxy::network::HEED.iter().all(|h| said.contains(h)), heed, "{said}");
        }
        let elsewhere = run(&["network", "slow"]);
        assert!(!elsewhere.status.success() && stderr(&elsewhere).contains("`throttle`"), "a session without a phone: {elsewhere:?}");
    });
    let older = home.join("older");
    std::fs::create_dir_all(&older).expect("dir");
    let (addr, seen) = stub_daemon(|_, _| r#"{"features":["devices"]}"#.into());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy")).args(["network", "slow"]).env("FAULT_PROXY_HOME", &older).env("FAULT_PROXY_CONTROL", &addr).env("FAULT_PROXY_SECRET", "x").output().expect("run");
    assert!(!out.status.success() && stderr(&out).contains("knows no bad line"), "{out:?}");
    assert_eq!(*seen.lock().expect("log"), ["GET /v1/health"]);
}

#[test]
fn removing_a_phone_names_the_session_that_stays_for_the_next_one_of_that_name() {
    let tmp = tempfile::tempdir().expect("home");
    let home = tmp.path().canonicalize().expect("path");
    with_daemon(&home, &[], |run| {
        let rm = |name: &str| {
            assert!(run(&["wg", "peer", "add", name, "--endpoint", "192.0.2.1"]).status.success());
            let out = run(&["wg", "peer", "rm", name]);
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        assert!(run(&["session", "new", "checkout", "--peer", "pixel"]).status.success());
        let said = rm("pixel");
        assert!(said.contains("Session checkout stays, and so do its allow_writes: a new phone called pixel gets them. End it with: zesty-fault-proxy session end checkout"), "{said}");
        assert!(!rm("other").contains("stays"));
        assert!(!String::from_utf8_lossy(&run(&["wg", "peer", "rm", "pixel"]).stdout).contains("stays"), "nothing was removed");
    });
    // Without a daemon it is removed all the same.
    assert!(run(&home, &["wg", "peer", "add", "pixel", "--endpoint", "192.0.2.1"]).status.success());
    let out = run(&home, &["wg", "peer", "rm", "pixel"]);
    assert!(out.status.success() && out.stderr.is_empty() && String::from_utf8_lossy(&out.stdout).starts_with("removed"), "{}", String::from_utf8_lossy(&out.stderr));
}

/// "Nothing is armed" is only said of a list that is there and empty.
#[test]
fn an_answer_without_a_list_of_rules_does_not_say_that_nothing_is_armed() {
    let dir = tempfile::tempdir().expect("dir");
    let ask = |reply: fn(&str, &str) -> String, more: &[&str]| against(&stub_daemon(reply).0, dir.path(), &[&["rules", "armed"], more].concat());
    for more in [&[][..], &["--json"]] {
        for reply in [(|_, _| r#"{"name":"default"}"#.into()) as fn(&str, &str) -> String, |_, _| r#"{"rules":{"r1":{}}}"#.into(), |_, _| r#"{"rules":null}"#.into()] {
            let out = ask(reply, more);
            assert!(!out.status.success() && out.stdout.is_empty() && stderr(&out).contains("which rules are armed isn't known") && !stderr(&out).contains("nothing is armed"), "{more:?}: {out:?}");
        }
        let empty = ask(|_, _| r#"{"rules":[]}"#.into(), more);
        assert!(empty.status.success(), "{empty:?}");
    }
}

/// `docker stop`, a CI job that is broken off, Ctrl+C: a run is saved when its session ends, and here it doesn't.
#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[test]
fn a_daemon_that_is_stopped_names_the_runs_that_are_lost() {
    use std::io::Read as _;
    for signal in ["-TERM", "-INT"] {
        for recorded in [&["one", "two"][..], &[]] {
            let tmp = tempfile::tempdir().expect("home");
            let command = || {
                let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
                c.env("FAULT_PROXY_HOME", tmp.path()).env("HOME", tmp.path()).env_remove("FAULT_PROXY_SECRET").env_remove("FAULT_PROXY_SESSION");
                c
            };
            let mut daemon = command().args(["serve", "--port", "0", "--control-port", "0"]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().expect("start the daemon");
            let (addr, _output) = address(&mut daemon);
            let new = |args: &[&str]| printed(&command().args(["session", "new"]).args(args).env("FAULT_PROXY_CONTROL", &addr).output().expect("run zesty-fault-proxy"));
            new(&["plain", "--port", "0"]);
            let runs: Vec<String> = recorded.iter().map(|name| new(&[name, "--port", "0", "--save-run"])["run_id"].as_str().expect("a run").to_string()).collect();
            assert!(std::process::Command::new("kill").args([signal, &daemon.id().to_string()]).status().expect("kill").success());
            let mut log = String::new();
            daemon.stderr.take().expect("stderr").read_to_string(&mut log).expect("its log");
            assert!(daemon.wait().expect("its end").success(), "{log}");
            let lost: Vec<&str> = log.lines().filter(|l| l.contains("NOT saved")).collect();
            if recorded.is_empty() {
                assert!(lost.is_empty(), "{log}");
            } else {
                assert!(lost.len() == 1 && !log.contains("plain"), "one line for all: {log}");
                assert!(recorded.iter().zip(&runs).all(|(name, run)| lost[0].contains(&format!("{name} (run {run})"))), "{log}");
            }
        }
    }
}

/// With a folder of its own a daemon keeps its runs there, and leaves those of the person's other one alone.
#[cfg(unix)] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[test]
fn saved_runs_are_kept_in_the_folder_that_was_named_and_else_in_the_usual_place() {
    let tmp = tempfile::tempdir().expect("home");
    let usual = tmp.path().join(if cfg!(target_os = "macos") { "Library/Application Support/zesty/runs" } else { ".local/share/zesty/runs" });
    let files = |dir: &std::path::Path| -> std::collections::BTreeMap<String, Vec<u8>> { std::fs::read_dir(dir).into_iter().flatten().map(|f| f.expect("file").path()).map(|p| (p.file_name().expect("name").to_string_lossy().into_owned(), std::fs::read(p).expect("read"))).collect() };
    // Saves a run with such a daemon. Gives the run's id, and all that its list has.
    let save = |folder: Option<&str>| {
        let command = || {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
            c.current_dir(tmp.path()).env("HOME", tmp.path()).env_remove("FAULT_PROXY_HOME").env_remove("FAULT_PROXY_SECRET").env_remove("FAULT_PROXY_SESSION").envs(folder.map(|f| ("FAULT_PROXY_HOME", f)));
            c
        };
        let mut daemon = command().args(["serve", "--port", "0", "--control-port", "0"]).stdout(std::process::Stdio::piped()).spawn().expect("start the daemon");
        let (addr, _output) = address(&mut daemon);
        let run = |args: &[&str]| printed(&command().args(args).env("FAULT_PROXY_CONTROL", &addr).output().expect("run zesty-fault-proxy"));
        let id = run(&["session", "new", "s", "--save-run"])["run_id"].as_str().expect("an id").to_string();
        assert_eq!(run(&["session", "end", "s", "--run-id", &id])["run"]["state"], "saved", "{folder:?}");
        let listed: Vec<String> = run(&["runs", "list"])["runs"].as_array().expect("runs").iter().map(|r| r["id"].as_str().expect("id").to_string()).collect();
        let _ = daemon.kill();
        let _ = daemon.wait();
        (id, listed)
    };
    let (first, listed) = save(None);
    assert_eq!(listed, [first.as_str()]);
    let before = files(&usual);
    assert!(before.contains_key(&format!("{first}.json")), "{:?}", before.keys());
    // Named whole, or from where it is started, or behind a link, as a temporary folder is on a Mac.
    std::fs::create_dir(tmp.path().join("real")).expect("folder");
    std::os::unix::fs::symlink("real", tmp.path().join("linked")).expect("link");
    let whole = tmp.path().join("own").to_str().expect("utf-8").to_string();
    for (folder, there) in [(whole.as_str(), "own"), ("from-here", "from-here"), ("linked", "real")] {
        let (id, listed) = save(Some(folder));
        assert_eq!(listed, [id.as_str()], "{folder}: only its own");
        assert_eq!(files(&tmp.path().join(there).join("runs")).into_keys().collect::<Vec<_>>(), [format!("{id}.json")], "{folder}");
        assert_eq!(files(&usual), before, "{folder}: nothing moved, nothing deleted");
    }
    // Set to nothing, as a script does with a variable that it doesn't have: as if it weren't set.
    let (second, listed) = save(Some(""));
    assert_eq!(listed, [second.as_str(), &first]);
}

/// The release takes its text from there. Missed only after the tag, which nobody can move, the version would be lost.
#[test]
fn this_version_has_a_text_for_its_release() {
    let text = concat!("docs/releases/", env!("CARGO_PKG_VERSION"), ".md");
    assert!(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(text).is_file(), "write {text}, from docs/releases/next.md");
}

/// The fifth promise: a warning after the deed is no guard.
#[test]
fn nothing_that_holds_a_write_back_is_undone_without_a_yes() {
    let tmp = tempfile::tempdir().expect("home");
    let file = tmp.path().join("pays.yaml");
    std::fs::write(&file, "version: 1\ntargets: [api.example.test]\nallow_writes: [{ host: api.example.test, method: [POST, PUT], path: /pay }]\nrules:\n  - { id: held, match: { path: /pay }, respond: { status: 402 } }\n  - { id: other, match: { path: /pay }, respond: { status: 402 } }\n").expect("write");
    with_daemon(tmp.path(), &["--target", "api.example.test"], |run| {
        let made = run(&["session", "new", "pays", "--rules", file.to_str().expect("utf-8")]);
        assert!(made.status.success() && stderr(&made).contains("pays.yaml lets these writes reach the real API (allow_writes): POST, PUT api.example.test/pay"), "{made:?}");
        let pays = |args: &[&str]| run(&[&["--session", "pays"], args].concat());
        let there = || printed(&pays(&["rules", "armed", "--json"]))["rules"].as_array().map(Vec::len);
        for args in [&["disarm", "held"][..], &["disarm", "--all"], &["read", "--stop", "api.example.test"]] {
            let out = pays(args);
            assert!(out.status.code() == Some(3) && out.stdout.is_empty() && stderr(&out).contains("nothing was undone") && stderr(&out).contains("--anyway"), "{args:?}: {out:?}");
            assert_eq!(there(), Some(2), "{args:?}");
        }
        assert_eq!(pays(&["disarm", "gone"]).status.code(), Some(3));
        for (args, left) in [(&["disarm", "held", "--anyway"][..], 1), (&["disarm", "--all", "--anyway"], 0), (&["read", "--stop", "api.example.test", "--anyway"], 0)] {
            let out = pays(args);
            assert!(out.status.success() && stderr(&out).contains("a write may reach the real API"), "{args:?}: {out:?}");
            assert_eq!(there(), Some(left), "{args:?}");
        }
        // Where none can follow, no more is asked than before.
        for args in [&["fail", "GET", "/a", "503", "--id", "mine"][..], &["disarm", "mine"], &["fail", "GET", "/a", "503"], &["disarm", "--all"], &["disarm", "--all"]] {
            assert!(run(args).status.success(), "{args:?}");
        }
    });
}

#[test]
fn an_older_daemon_that_cannot_tell_beforehand_undoes_nothing() {
    let dir = tempfile::tempdir().expect("dir");
    let old = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = old.local_addr().expect("address").to_string();
    std::thread::spawn(move || {
        use std::io::{Read as _, Write as _};
        for mut sock in old.incoming().flatten() {
            let _ = sock.read(&mut [0; 4096]);
            let body = r#"{"detail":"this route takes no query (got \"if_safe\")"}"#;
            let _ = write!(sock, "HTTP/1.1 400 X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    let out = against(&addr, dir.path(), &["disarm", "--all"]);
    assert!(out.status.code() == Some(3) && stderr(&out).contains("nothing was undone: the daemon is older") && stderr(&out).contains("--anyway"), "{out:?}");
}
