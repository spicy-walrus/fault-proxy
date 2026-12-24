//! The program's old name goes on working until 0.8: the same program, the same daemon, and one line more on stderr.
#![cfg(unix)] // its stand-ins are shell scripts and links
#![allow(clippy::unwrap_used)]

use std::io::Write as _;
use std::process::{Command, Stdio};

const NEW: &str = env!("CARGO_BIN_EXE_zesty-fault-proxy");
const LINE: &str = "fault-proxy is called zesty-fault-proxy now. This name works until 0.8\n"; // old name

struct Home {
    dir: tempfile::TempDir,
    control: String,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(NEW, dir.path().join("fault-proxy")).unwrap(); // old name
        std::fs::write(dir.path().join("r.yaml"), "version: 1\ntargets: [api.example.test]\nrules:\n  - { id: down, match: { path: /a }, respond: { status: 503 } }\n").unwrap();
        let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        Self { dir, control }
    }

    /// (exit code, stdout, stderr)
    fn run(&self, old: bool, args: &[&str], input: &str) -> (Option<i32>, String, String) {
        let program = if old { self.dir.path().join("fault-proxy") } else { NEW.into() }; // old name
        let mut c = Command::new(program);
        c.args(args).current_dir(self.dir.path()).env("HOME", self.dir.path()).env("FAULT_PROXY_HOME", self.dir.path().join("cfg")).env("FAULT_PROXY_CONTROL", &self.control).env_remove("FAULT_PROXY_SECRET");
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        self.run(false, &["stop", "--anyway"], "");
    }
}

#[test]
fn both_names_start_ask_and_stop_the_same_daemon() {
    for old in [true, false] {
        let h = Home::new();
        let (code, out, err) = h.run(old, &["start", "--port", "0"], "");
        assert_eq!((code, err.as_str()), (Some(0), if old { LINE } else { "" }), "{out}");
        let health = |old| serde_json::from_str::<serde_json::Value>(&h.run(old, &["status"], "").1).unwrap()["health"].clone();
        let (one, other) = (health(old), health(!old));
        assert!(one["pid"].is_u64() && one["pid"] == other["pid"] && one["ca_sha256"] == other["ca_sha256"], "{one} {other}");
        assert!(h.run(!old, &["start"], "").1.contains("runs already"));
        // What the old name says has no place in the daemon's log, whose last lines are the reason when a start fails.
        assert!(!std::fs::read_to_string(h.dir.path().join("cfg/start.log")).unwrap().contains(LINE.trim()));
        let (code, out, _) = h.run(!old, &["stop"], "");
        assert!(code == Some(0) && out.starts_with("Stopped."), "{out}");
    }
}

#[test]
fn the_old_name_prints_what_the_new_one_does_and_one_line_more_on_stderr() {
    let h = Home::new();
    assert_eq!(h.run(false, &["start", "--port", "0", "--rules", "r.yaml"], "").0, Some(0));
    let url = "https://api.example.test/a";
    for args in [&["lint", "r.yaml"][..], &["rules", "explain", "r.yaml", "GET", url], &["rules", "armed", "--json"], &["flows"], &["verify"], &["wg", "peer", "list"], &["session", "end", "none"], &["flows", "--no-such"], &["--help"]] {
        let (new, old) = (h.run(false, args, ""), h.run(true, args, ""));
        // A usage line names the program as it was called.
        let as_new = |s: &str| s.replace("Usage: fault-proxy", "Usage: zesty-fault-proxy"); // old name
        assert_eq!((old.0, as_new(&old.1), as_new(&old.2)), (new.0, new.1, format!("{LINE}{}", new.2)), "{args:?}");
    }
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(h.run(true, &["--version"], ""), (Some(0), format!("fault-proxy {version}\n"), LINE.into())); // old name
    assert_eq!(h.run(false, &["--version"], ""), (Some(0), format!("zesty-fault-proxy {version}\n"), String::new()));
}

#[test]
fn an_agent_that_calls_the_old_name_gets_the_same_tools_and_nothing_else_on_stdout() {
    let h = Home::new();
    assert_eq!(h.run(false, &["start", "--port", "0"], "").0, Some(0));
    let ask = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, "\n"
    );
    let tools = |old| {
        let (_, out, err) = h.run(old, &["mcp"], ask);
        let answers: Vec<serde_json::Value> = out.lines().map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"))).collect();
        assert_eq!(err.contains(LINE), old, "{err}");
        answers.into_iter().find(|a| a["id"] == 2).unwrap_or_else(|| panic!("no tools: {out}{err}"))["result"]["tools"].clone()
    };
    let new = tools(false);
    assert!(new.as_array().unwrap().len() > 30 && new == tools(true));
}
