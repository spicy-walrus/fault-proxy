//! zesty isn't running: which program this window would start, and what a person has to know before. `zesty-fault-proxy start` does the rest.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fault_proxy::client::{self, Client, DEFAULT_CONTROL};
use fault_proxy::flows::for_shell;

/// This window looks at the usual zesty instead of its own, because somebody said so. Until it is closed.
static INSTEAD: AtomicBool = AtomicBool::new(false);
const NAMES: [&str; 3] = ["FAULT_PROXY_HOME", "FAULT_PROXY_CONTROL", "FAULT_PROXY_SECRET"];

fn usual() -> Client {
    Client::of_folder(DEFAULT_CONTROL.parse().expect("a valid address"), &client::usual_dir())
}

/// The zesty that this window looks at.
pub fn client() -> Client {
    if INSTEAD.load(Ordering::Relaxed) {
        return usual();
    }
    // Without a secret to read, ask anyway: whether a daemon is there is what the window has to say.
    Client::from_env(&folder()).unwrap_or_else(|_| Client::new(client::control_address().unwrap_or(DEFAULT_CONTROL.parse().expect("a valid address")), String::new()))
}

pub fn folder() -> PathBuf {
    if INSTEAD.load(Ordering::Relaxed) { client::usual_dir() } else { client::config_dir() }
}

/// What the window says when nothing answers. `Missing` in start.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
pub struct Begin {
    /// The program that the button starts. None: there is none.
    program: Option<PathBuf>,
    /// What `FAULT_PROXY_BIN` names, if that isn't there: no other is tried.
    named: Option<PathBuf>,
    /// The line for a terminal that makes this window work.
    command: String,
    /// The usual address, if another zesty answers there.
    another: Option<String>,
    /// Phones have the settings of this one's tunnel, and the button doesn't open it. A program of another name does as it likes.
    phones: bool,
    /// The one that is gone left the Simulator's route behind.
    simulator: bool,
}

pub async fn begin(client: &Client) -> Begin {
    let dir = folder();
    let bin = std::env::var_os("FAULT_PROXY_BIN").filter(|b| !b.is_empty() && !INSTEAD.load(Ordering::Relaxed)).map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    let program = find(bin.as_deref(), std::env::var_os("PATH"), &home);
    let set: Vec<(&str, String)> = if INSTEAD.load(Ordering::Relaxed) { vec![] } else { NAMES[..2].iter().filter_map(|n| Some((*n, std::env::var(n).ok()?))).collect() };
    let ours = program.as_ref().is_none_or(|p| PROGRAMS.iter().any(|name| p.file_name() == Some(name.as_ref())));
    Begin {
        command: line(program.as_deref().unwrap_or(Path::new("zesty-fault-proxy")), &set),
        named: bin.filter(|_| program.is_none()),
        program,
        another: client::another(client.addr).await.map(|a| a.to_string()),
        phones: ours && fault_proxy::wireguard::list_peers(&dir).is_ok_and(|p| !p.is_empty()),
        simulator: fault_proxy::start::left(&dir),
    }
}

/// By its name everywhere first, then by the old name: from before 0.6, or for scripts until 0.8.
const PROGRAMS: [&str; 2] = ["zesty-fault-proxy", "fault-proxy"]; // old name

fn line(program: &Path, set: &[(&str, String)]) -> String {
    let quoted = |s: &str| if s.chars().all(|c| c.is_ascii_alphanumeric() || "/.:_-".contains(c)) { s.to_string() } else { for_shell(s) };
    let words: Vec<String> = set.iter().map(|(name, value)| format!("{name}={}", quoted(value))).chain([quoted(&program.to_string_lossy()), "start".into()]).collect();
    words.join(" ")
}

/// `bin` alone, if it is named. Else the first in `path`, and in the places it is installed in: an app opened from the Finder has nearly no `PATH`.
fn find(bin: Option<&Path>, path: Option<OsString>, home: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let runs = |p: &PathBuf| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
    if let Some(bin) = bin {
        return Some(bin.to_path_buf()).filter(runs);
    }
    let known = ["/opt/homebrew/bin".into(), "/usr/local/bin".into(), home.join(".local/bin"), home.join(".cargo/bin")];
    let folders: Vec<PathBuf> = std::env::split_paths(&path.unwrap_or_default()).chain(known).filter(|d| d.is_absolute()).collect();
    PROGRAMS.iter().flat_map(|name| folders.iter().map(move |d| d.join(name))).find(runs)
}

/// What came of pressing the button. Whether it runs now, and what it reads, the window asks from zesty itself.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Pressed {
    /// It ended, with what a person has to know in its own words; nothing, if there is nothing.
    Done { said: String },
    /// This program is from before 0.5.2.
    Old,
    /// It has no end yet, or none that it told.
    Unsure,
    /// It is gone, or this Mac won't run it.
    NoProgram,
}

/// Start zesty in the background, reading `hosts` from the first moment.
#[tauri::command]
pub async fn start(hosts: Vec<String>) -> Pressed {
    match begin(&client()).await.program {
        Some(program) => {
            let args: Vec<String> = std::iter::once("start".into()).chain(hosts.iter().map(|h| format!("--target={h}"))).collect();
            press(&program, &args, LONG).await
        }
        None => Pressed::NoProgram,
    }
}

/// The program may wait for phones, or for the Mac's settings.
const LONG: Duration = Duration::from_secs(60);

/// What came of "Stop".
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(untagged)]
pub enum Stopping {
    /// Nothing is stopped yet: this would be lost, and wasn't in what the person said yes to.
    Ask { lost: Vec<String> },
    Pressed(Pressed),
}

/// End zesty. `seen`: what the person was told is lost by it, and said yes to.
#[tauri::command]
pub async fn stop(seen: Option<Vec<String>>) -> Stopping {
    let lost = fault_proxy::start::in_use(&folder(), &client()).await;
    if seen.as_ref() != Some(&lost) {
        return Stopping::Ask { lost };
    }
    Stopping::Pressed(match begin(&client()).await.program {
        Some(program) => press(&program, &["stop".into(), "--anyway".into()], LONG).await,
        None => Pressed::NoProgram,
    })
}

/// What `doctor` finds wrong, each with what to do about it. None: it didn't say.
#[tauri::command]
pub async fn check_setup() -> Option<Vec<Finding>> {
    let program = begin(&client()).await.program?;
    findings(&run(&program, &["doctor".into(), "--json".into()], LONG).await??.stdout)
}

#[derive(serde::Serialize, Debug, PartialEq)]
pub struct Finding {
    problem: String,
    fix: Option<String>,
}

fn findings(json: &[u8]) -> Option<Vec<Finding>> {
    let said: serde_json::Value = serde_json::from_slice(json).ok()?;
    let text = |v: &serde_json::Value| v.as_str().map(str::to_string);
    Some(said["checks"].as_array()?.iter().filter(|c| c["status"] != "ok").map(|c| Finding { problem: text(&c["problem"]).or_else(|| text(&c["detail"])).unwrap_or_default(), fix: text(&c["fix"]) }).collect())
}

/// Run the program, for at most `limit`. None: it can't be run, or (`Some(None)`) it has no end yet. It isn't killed then: it may be about to say that
/// it did what it was asked.
async fn run(program: &Path, args: &[String], limit: Duration) -> Option<Option<std::process::Output>> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    if INSTEAD.load(Ordering::Relaxed) {
        for name in NAMES {
            command.env_remove(name);
        }
    }
    let child = command.spawn().ok()?;
    Some(tokio::time::timeout(limit, child.wait_with_output()).await.ok().and_then(Result::ok))
}

async fn press(program: &Path, args: &[String], limit: Duration) -> Pressed {
    let out = match run(program, args, limit).await {
        None => return Pressed::NoProgram,
        Some(None) => return Pressed::Unsure,
        Some(Some(out)) => out,
    };
    let said = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && said.contains("unrecognized subcommand") {
        return Pressed::Old;
    }
    let lines: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let said = lines[lines.len().saturating_sub(5)..].join("\n");
    if said.is_empty() && !out.status.success() { Pressed::Unsure } else { Pressed::Done { said } }
}

/// What came of "Use that one".
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Turned {
    /// The window looks at it from now on.
    Yes,
    /// It said no to the secret of the usual folder.
    Refused,
    /// It gave no answer that says so, or none in time.
    Silent,
}

/// Look at the usual zesty from now on, if it takes the secret of the usual folder. If not, nothing has changed.
#[tauri::command]
pub async fn use_other() -> Turned {
    let turned = takes(&usual(), Duration::from_secs(5)).await;
    if turned == Turned::Yes {
        INSTEAD.store(true, Ordering::Relaxed);
    }
    turned
}

async fn takes(client: &Client, limit: Duration) -> Turned {
    match tokio::time::timeout(limit, client.call("GET", "/v1/health", None)).await {
        Ok(Ok((200, _))) => Turned::Yes,
        Ok(Ok((401, _))) => Turned::Refused,
        _ => Turned::Silent,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A program in a folder of its own.
    fn program(folder: &Path, text: &str) -> PathBuf {
        std::fs::create_dir_all(folder).unwrap();
        let file = folder.join("zesty-fault-proxy");
        std::fs::write(&file, format!("#!/bin/sh\n{text}\n")).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        file
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("studio-begin-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_program_is_the_named_one_or_the_first_of_path_and_the_known_places() {
        let home = scratch("find");
        let cargo = program(&home.join(".cargo/bin"), "");
        // Nothing of this Mac's own may be in the way of the last ones.
        if !["/opt/homebrew/bin/zesty-fault-proxy", "/usr/local/bin/zesty-fault-proxy"].iter().any(|p| Path::new(p).exists()) {
            assert_eq!(find(None, None, &home), Some(cargo));
            let local = program(&home.join(".local/bin"), "");
            assert_eq!(find(None, Some("/nowhere:bin".into()), &home), Some(local));
        }
        let first = program(&home.join("first"), "");
        assert_eq!(find(None, Some(home.join("first").into()), &home), Some(first.clone()));
        std::fs::set_permissions(&first, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_ne!(find(None, Some(home.join("first").into()), &home), Some(first.clone()), "it can't be run");
        assert_eq!(find(Some(&first), Some(home.join(".cargo/bin").into()), &home), None, "named, and no other is tried");
        std::fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn the_line_for_a_terminal_has_this_windows_own_folder_and_address() {
        assert_eq!(line(Path::new("/opt/homebrew/bin/zesty-fault-proxy"), &[]), "/opt/homebrew/bin/zesty-fault-proxy start");
        let set = [("FAULT_PROXY_HOME", "/Users/a b/x".to_string()), ("FAULT_PROXY_CONTROL", "127.0.0.1:8991".to_string())];
        assert_eq!(line(Path::new("/x/zesty"), &set), "FAULT_PROXY_HOME='/Users/a b/x' FAULT_PROXY_CONTROL=127.0.0.1:8991 /x/zesty start");
    }

    #[test]
    fn a_zesty_that_does_not_answer_did_not_refuse() {
        use std::io::{Read as _, Write as _};
        let takes = |reply: Option<&'static str>| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let _ = sock.read(&mut [0; 1024]);
                match reply {
                    Some(status) => _ = write!(sock, "HTTP/1.1 {status}\r\nContent-Length: 2\r\n\r\n{{}}"),
                    None => _ = sock.read(&mut [0; 1]), // until it is given up on
                }
            });
            let turned = tauri::async_runtime::block_on(takes(&Client::new(addr, "x".into()), Duration::from_millis(300)));
            server.join().unwrap();
            turned
        };
        assert_eq!([takes(Some("200 OK")), takes(Some("401 No")), takes(Some("500 Oh")), takes(None)], [Turned::Yes, Turned::Refused, Turned::Silent, Turned::Silent]);
        let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert_eq!(tauri::async_runtime::block_on(super::takes(&Client::new(nobody, "x".into()), Duration::from_millis(300))), Turned::Silent);
    }

    #[test]
    fn of_the_checks_only_what_is_wrong_is_told() {
        let json = r#"{"status":"warn","checks":[{"status":"ok","detail":"fine"},{"status":"warn","problem":"The firewall.","detail":"x","fix":"click Allow"},{"status":"fail","detail":"no problem named"}]}"#;
        assert_eq!(findings(json.as_bytes()), Some(vec![Finding { problem: "The firewall.".into(), fix: Some("click Allow".into()) }, Finding { problem: "no problem named".into(), fix: None }]));
        assert_eq!((findings(b"{\"checks\":[]}"), findings(b"Error: x"), findings(b"{}")), (Some(vec![]), None, None));
    }

    #[test]
    fn what_came_of_it_is_in_the_programs_own_words() {
        let dir = scratch("press");
        let press = |text: &str, ms: u64| tauri::async_runtime::block_on(press(&program(&dir, text), &["start".into(), "--target=x".into()], Duration::from_millis(ms)));
        let done = |said: &str| Pressed::Done { said: said.into() };
        assert_eq!(press("echo \"$@\" >&2", 5000), done("start --target=x"));
        assert_eq!(press("echo started", 5000), done(""));
        assert_eq!(press("seq 9 >&2; exit 3", 5000), done("5\n6\n7\n8\n9"));
        assert_eq!(press("exit 3", 5000), Pressed::Unsure, "it failed without a word");
        assert_eq!(press("echo \"error: unrecognized subcommand 'start'\" >&2; exit 2", 5000), Pressed::Old);
        assert_eq!(press("sleep 2", 100), Pressed::Unsure);
        assert_eq!(tauri::async_runtime::block_on(super::press(&dir.join("none"), &[], Duration::from_secs(5))), Pressed::NoProgram);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
