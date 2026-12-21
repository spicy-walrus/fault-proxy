//! The real binary's startup checks.

#[test]
fn serve_refuses_a_bad_upstream_proxy_before_listening_and_never_echoes_it() {
    let home = std::env::temp_dir().join(format!("fp-cli-{}", std::process::id()));
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fault-proxy"))
        .args(["serve", "--port", "0", "--control-port", "0", "--upstream-proxy", "user:secret@proxy.test:9090"])
        .env("FAULT_PROXY_HOME", &home)
        .output()
        .expect("run fault-proxy");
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
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fault-proxy"))
        .args(["session", "end", "s", "--har"])
        .arg(dir.join("run.har"))
        .arg("--share")
        .env("FAULT_PROXY_HOME", &dir)
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run fault-proxy");
    let err = String::from_utf8_lossy(&out.stderr);
    let files: Vec<_> = std::fs::read_dir(&dir).expect("read").flatten().map(|e| e.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && err.contains("share-safe"), "{err}");
    assert!(!seen.lock().expect("log").iter().any(|r| r.starts_with("DELETE")), "never ended: {:?}", seen.lock().expect("log"));
    assert!(files.is_empty(), "no HAR, no temporary file: {files:?}");
}

#[test]
fn har_share_refuses_an_unmarked_har_and_writes_nothing() {
    let (addr, _) = stub_daemon(|_, _| r#"{"log":{"entries":[{"request":{"url":"https://h/accounts/123"},"response":{}}]}}"#.into());
    let dir = std::env::temp_dir().join(format!("fp-cli-har-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_fault-proxy"))
        .args(["har", "--share", "--out"])
        .arg(dir.join("run.har"))
        .env("FAULT_PROXY_HOME", &dir)
        .env("FAULT_PROXY_CONTROL", &addr)
        .env("FAULT_PROXY_SECRET", "x")
        .output()
        .expect("run fault-proxy");
    let err = String::from_utf8_lossy(&out.stderr);
    let files: Vec<_> = std::fs::read_dir(&dir).expect("read").flatten().map(|e| e.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!out.status.success() && err.contains("ignored share"), "{err}");
    assert!(files.is_empty(), "nothing written: {files:?}");
}
