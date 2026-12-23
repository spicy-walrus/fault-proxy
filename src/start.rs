//! `fault-proxy start` and `stop`: the daemon in the background, for the app, a script or an agent as for a person (docs/spec/04-cli.md).
//! What is said of it is asked from it: never what was wanted, or what it read before.

use std::ffi::OsString;
use std::fs::TryLockError;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use serde_json::Value;

use crate::client::Client;
use crate::{sessions, simulator};

/// What a daemon that `start` started says in `started_by`.
pub const LABEL: &str = "start";
/// Where such a daemon looks for a `body_file` without a rules file, in the config folder. A window starts it in `/`: from there
/// a rule could serve any file of the user.
pub const FILES: &str = "files";

/// How long a start may take, waiting for another start included. A new daemon waits up to 3 s for a Simulator route that another one holds.
const WAIT: Duration = Duration::from_secs(10);
/// How long to stop: it puts the Mac's proxy settings back first.
const STOPPING: Duration = Duration::from_secs(30);
const PAUSE: Duration = Duration::from_millis(50);

enum There {
    Nobody,
    /// It takes our folder's secret: its health.
    Ours(Value),
    /// A fault-proxy with another folder.
    Another,
    Other,
}

async fn look(client: &Client) -> There {
    match tokio::time::timeout(Duration::from_secs(2), client.call("GET", "/v1/health", None)).await {
        Ok(Ok((200, health))) if health["version"].is_string() && health["proxy"].is_string() => There::Ours(health),
        Ok(Err(e)) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => There::Nobody,
        _ if crate::client::is_zesty(client.addr).await => There::Another,
        _ => There::Other,
    }
}

/// What to say, and whether it is as it was asked for.
pub struct Said {
    pub out: String,
    /// What a person has to know.
    pub warn: Vec<String>,
    pub done: bool,
}

/// Start the daemon with these options of `serve`, unless it runs.
pub async fn start(dir: &Path, control: SocketAddr, options: &[OsString]) -> Result<Said> {
    ensure!(control.ip() == Ipv4Addr::LOCALHOST && control.port() != 0, "FAULT_PROXY_CONTROL is {control}: fault-proxy can be started at an address of this machine only, 127.0.0.1 and a port");
    let until = Instant::now() + WAIT;
    std::fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    // One at a time, from before it looks until it is done: another one would move this one's log away.
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("start.lock")).context("open start.lock")?;
    while let Err(e) = held.try_lock() {
        ensure!(matches!(e, TryLockError::WouldBlock), "lock start.lock: {e}");
        ensure!(Instant::now() < until, "Another start is at work in {}, for more than {} s. Nothing was started", dir.display(), WAIT.as_secs());
        tokio::time::sleep(PAUSE).await;
    }

    match look(&Client::of_folder(control, dir)).await {
        There::Ours(health) => return running(dir, control, &health, options).await,
        There::Another => bail!("another fault-proxy runs at {control}, with a settings folder of its own: this one is {}. Nothing was started", dir.display()),
        There::Other => bail!("what answers at {control} isn't fault-proxy, or it hangs. Nothing was started. Choose another address with FAULT_PROXY_CONTROL=127.0.0.1:PORT"),
        There::Nobody => {}
    }

    // A route that nobody holds is a dead daemon's. The new one undoes it before anything else, also if it then fails.
    let left = left(dir);
    let log = dir.join("start.log");
    // It may say why the last one died. One that never came up has told its reason already.
    if std::fs::read_to_string(&log).is_ok_and(|t| t.contains("\n  control  ")) {
        let _ = std::fs::rename(&log, dir.join("start.log.old"));
    }
    let _ = std::fs::remove_file(&log);
    let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&log).with_context(|| format!("create {}", log.display()))?;
    let mut child = Command::new(std::env::current_exe()?)
        .args(["serve", "--background", "--control-port", &control.port().to_string()])
        .args(options)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .process_group(0) // it goes on when the terminal closes, and when whoever called this ends what it started
        .spawn()
        .context("start fault-proxy serve")?;
    let came = came_up(dir, control, &mut child, until).await;
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    let mut warn: Vec<String> = left.then(|| route(dir)).flatten().into_iter().collect();
    match came {
        Came::Up(health) => {
            warn.extend(said.lines().filter(|l| l.starts_with("WARNING")).map(str::to_string));
            let text = |key: &str| health[key].as_str().unwrap_or_default().to_string();
            let mut said = Said {
                out: format!(
                    "fault-proxy {} started: proxy {}, control {control}, process {}\nIt goes on in the background. To end it: fault-proxy stop\nIts log: {}",
                    text("version"), text("proxy"), child.id(), log.display()
                ),
                warn,
                done: true,
            };
            said.reads(&Read::now(dir, control).await);
            Ok(said)
        }
        Came::Before(health) => {
            let mut said = running(dir, control, &health, options).await?;
            said.warn.splice(0..0, warn);
            Ok(said)
        }
        Came::Died => {
            let lines: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
            warn.push(format!("fault-proxy didn't start: {}", lines[lines.len().saturating_sub(6)..].join(" ")));
            if said.contains("in use") {
                warn.push(format!("Another program, perhaps another fault-proxy, has that port. Choose another with {}", if said.contains("bind WireGuard") { "--wg-port" } else { "--port" }));
            }
            Ok(Said { out: String::new(), warn, done: false })
        }
        Came::Silent => {
            warn.push(format!("It may still be starting: process {} runs, and doesn't answer at {control} yet. Its log: {}", child.id(), log.display()));
            Ok(Said { out: String::new(), warn, done: false })
        }
    }
}

enum Came {
    Up(Value),
    /// Somebody typed `serve` in the same moment, and that one won.
    Before(Value),
    Died,
    Silent,
}

async fn came_up(dir: &Path, control: SocketAddr, child: &mut Child, mut until: Instant) -> Came {
    let mut died = false;
    while Instant::now() < until {
        // The first start makes the secret, so it is read again each time.
        if let There::Ours(health) = look(&Client::of_folder(control, dir)).await {
            return if !died && health["pid"] == child.id() { Came::Up(health) } else { Came::Before(health) };
        }
        if !died && !matches!(child.try_wait(), Ok(None)) {
            died = true;
            until = Instant::now() + Duration::from_secs(1); // the one that has the port may not answer yet
        }
        tokio::time::sleep(PAUSE).await;
    }
    if died { Came::Died } else { Came::Silent }
}

async fn running(dir: &Path, control: SocketAddr, health: &Value, options: &[OsString]) -> Result<Said> {
    let read = Read::now(dir, control).await;
    let proxy = health["proxy"].as_str().unwrap_or_default();
    // What is so already is as it was asked for: two windows may start it together.
    let mut asked: Vec<String> = Vec::new();
    let mut options = options.iter().map(|o| o.to_string_lossy().into_owned());
    while let Some(option) = options.next() {
        let value = if option == "--wireguard" { None } else { options.next() };
        let so = value.as_ref().is_some_and(|v| match option.as_str() {
            "--target" => read.as_ref().is_ok_and(|r| r.targets.iter().any(|t| t.eq_ignore_ascii_case(v))),
            "--port" => proxy.rsplit(':').next() == Some(v),
            _ => false,
        });
        if !so {
            asked.push(option);
            asked.extend(value);
        }
    }
    let done = asked.is_empty();
    let mut warn = if done { vec![] } else { vec![format!("It ran already, so this was NOT applied: {}", asked.join(" "))] };
    if health["version"] != env!("CARGO_PKG_VERSION") {
        warn.push(format!("This program is {}, the one that runs isn't. To change over, end it (fault-proxy stop, or where it was started), then start it with --target and the hosts that it reads now", env!("CARGO_PKG_VERSION")));
    }
    let mut said = Said { out: format!("fault-proxy {} runs already: proxy {proxy}, control {control}", health["version"].as_str().unwrap_or_default()), warn, done };
    said.reads(&read);
    Ok(said)
}

impl Said {
    /// Ends with what is read now. If that isn't known, it isn't as it was asked for either.
    fn reads(&mut self, read: &Result<Read>) {
        match read {
            Ok(r) => self.out += &format!("\n{r}"),
            Err(e) => {
                self.warn.push(format!("What it reads isn't known, so count on nothing: {e:#}"));
                self.done = false;
            }
        }
    }
}

/// What the daemon reads now: a host that any session reads is opened, and its writes blocked, on every port.
struct Read {
    /// The hosts that `default` was told to read, not those that only a rule of it names.
    targets: Vec<String>,
    own: Vec<String>,
    others: Vec<String>,
}

impl Read {
    async fn now(dir: &Path, control: SocketAddr) -> Result<Self> {
        let client = Client::of_folder(control, dir);
        let default = format!("/v1/sessions/{}", sessions::DEFAULT);
        let ask = async { Ok::<_, anyhow::Error>((client.ok("GET", &default, None).await?, client.ok("GET", "/v1/sessions", None).await?)) };
        let (default, all) = tokio::time::timeout(Duration::from_secs(2), ask).await.context("it didn't say in time")??;
        let hosts = |v: &Value| v.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>();
        let (mut own, mut others) = (Vec::new(), Vec::new());
        for s in all["sessions"].as_array().into_iter().flatten() {
            if s["name"] == sessions::DEFAULT { own.extend(hosts(&s["hosts"])) } else { others.extend(hosts(&s["hosts"])) }
        }
        others.retain(|h| !own.contains(h));
        others.sort_unstable();
        others.dedup();
        Ok(Self { targets: hosts(&default["targets"]), own, others })
    }
}

impl std::fmt::Display for Read {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let own = if self.own.is_empty() { "nothing".to_string() } else { self.own.join(", ") };
        match (self.own.is_empty(), self.others.is_empty()) {
            (true, true) => write!(f, "It reads: nothing yet. What your apps send through it is real, until you name your API: fault-proxy read HOST"),
            (false, true) => write!(f, "It reads: {own}. Everything else passes unread"),
            (_, false) => write!(f, "It reads: {own} in the session default, and {} in others. Everything else passes unread", self.others.join(", ")),
        }
    }
}

/// Whether a daemon that is gone left a Simulator route behind. One that can't be read counts.
pub fn left(dir: &Path) -> bool {
    !matches!(simulator::journal(dir), Ok(None)) && matches!(simulator::lock(dir), Ok(Some(_)))
}

/// What became of the route that was left behind.
fn route(dir: &Path) -> Option<String> {
    Some(match simulator::journal(dir) {
        Ok(None) => "The iOS Simulator went through a fault-proxy that is gone. That route is undone and NOT set again: the Simulator's apps go straight to the real API, until fault-proxy simulator attach".into(),
        Ok(Some(_)) => "The iOS Simulator went through a fault-proxy that is gone. That route is NOT undone: fault-proxy restore".into(),
        Err(e) => format!("Whether the iOS Simulator's route is undone can't be told: {e:#}"),
    })
}

/// End the daemon that `start` started. `anyway`: also while something would be lost by it, or let out.
pub async fn stop(dir: &Path, control: SocketAddr, anyway: bool) -> Result<String> {
    let client = Client::of_folder(control, dir);
    let health = match look(&client).await {
        There::Ours(health) => health,
        There::Nobody => return Ok(format!("fault-proxy isn't running at {control}")),
        There::Another => bail!("the fault-proxy at {control} has a settings folder of its own, so it isn't this one. Nothing was stopped"),
        There::Other => bail!("what answers at {control} isn't fault-proxy, or it hangs. Nothing was stopped"),
    };
    ensure!(health["started_by"] == LABEL, "this fault-proxy wasn't started with fault-proxy start. End it where it was started. Nothing was stopped");
    let pid = process(&health).context("fault-proxy doesn't say which process it is. Nothing was stopped")?;
    let lost = in_use(dir, &client).await;
    ensure!(anyway || lost.is_empty(), "nothing was stopped, as it is in use:\n  {}\nTo stop it all the same: fault-proxy stop --anyway", lost.join("\n  "));
    kill_process(pid, Signal::TERM).context("stop fault-proxy")?;
    let until = Instant::now() + STOPPING;
    while !ended(pid) {
        ensure!(Instant::now() < until, "fault-proxy was told to stop, and still runs as process {}", pid.as_raw_nonzero());
        tokio::time::sleep(PAUSE).await;
    }
    match simulator::journal(dir) {
        Ok(Some(j)) if j.goes_by(control) => bail!("fault-proxy has stopped, but the Simulator's route is NOT undone: fault-proxy restore"),
        Ok(_) => Ok("Stopped. Its sessions, rules and hosts are forgotten".into()),
        Err(e) => Err(e.context("fault-proxy has stopped. Whether the Simulator's route is undone can't be told")),
    }
}

/// The process to end. Never 1: that is the machine's own, or all of a container.
fn process(health: &Value) -> Option<Pid> {
    health["pid"].as_i64().and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 1).and_then(Pid::from_raw)
}

/// In a container without an init process nobody collects one that has ended: it keeps its number, as a zombie.
fn ended(pid: Pid) -> bool {
    let zombie = |stat: String| stat.rsplit_once(") ").is_some_and(|(_, state)| state.starts_with('Z'));
    test_kill_process(pid).is_err() || std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).is_ok_and(zombie)
}

/// What ends with it, or is real after it. What can't be told counts.
async fn in_use(dir: &Path, client: &Client) -> Vec<String> {
    let mut lost = Vec::new();
    match client.ok("GET", "/v1/sessions", None).await {
        Ok(all) => {
            for s in all["sessions"].as_array().into_iter().flatten() {
                let (name, armed) = (s["name"].as_str().unwrap_or("?"), s["armed"].as_u64().unwrap_or(0));
                if name != sessions::DEFAULT || armed > 0 {
                    let run = if s["run_id"].is_string() { ", and its run is NOT saved" } else { "" };
                    lost.push(format!("session {name} ends, with {armed} {} armed{run}", if armed == 1 { "rule" } else { "rules" }));
                }
            }
        }
        Err(e) => lost.push(format!("which sessions there are can't be told: {e:#}")),
    }
    if simulator::journal(dir).map_or(true, |j| j.is_some_and(|j| j.goes_by(client.addr))) {
        lost.push("the iOS Simulator loses its route: its apps go straight to the real API then, and their writes are real".into());
    }
    lost
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const NOBODY: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 1);

    #[tokio::test]
    async fn only_a_refused_connection_says_that_nobody_is_there() {
        // Not a port closed again: a process that another test starts just then can hold it open.
        assert!(matches!(look(&Client::new(NOBODY, "x".into())).await, There::Nobody));
        assert!(matches!(look(&Client::new(answers(String::new(), usize::MAX), "x".into())).await, There::Other), "it hangs up");
    }

    #[test]
    fn only_a_process_of_its_own_is_ever_ended() {
        let read = |pid: &str| process(&serde_json::from_str(&format!(r#"{{"pid": {pid}}}"#)).unwrap()).map(|p| p.as_raw_nonzero().get());
        assert_eq!(["2", "4321"].map(read), [Some(2), Some(4321)]);
        for pid in ["1", "0", "-1", "-4321", "4294967298", "null", "\"4321\""] {
            assert_eq!(read(pid), None, "{pid}");
        }
    }

    /// A program that answers everything with this, until the tests end; first it hangs up so many times.
    fn answers(body: String, hang_ups: usize) -> SocketAddr {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut sock in listener.incoming().skip(hang_ups).flatten() {
                let _ = sock.read(&mut [0; 1024]);
                let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes());
            }
        });
        at
    }

    #[tokio::test]
    async fn another_program_that_has_a_version_is_not_taken_for_ours() {
        for (body, ours) in [(r#"{"version": "1"}"#, false), (r#"{"proxy": "127.0.0.1:1"}"#, false), (r#"{"version": "1", "proxy": "127.0.0.1:1"}"#, true)] {
            assert_eq!(matches!(look(&Client::new(answers(body.into(), 0), "x".into())).await, There::Ours(_)), ours, "{body}");
        }
    }

    #[tokio::test]
    async fn a_daemon_that_somebody_else_started_in_the_same_moment_is_not_taken_for_ones_own() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new("sleep").arg("60").spawn().unwrap();
        for (pid, own) in [(child.id(), true), (1, false)] {
            let at = answers(format!(r#"{{"version": "1", "proxy": "127.0.0.1:1", "pid": {pid}}}"#), 0);
            let came = came_up(dir.path(), at, &mut child, Instant::now() + WAIT).await;
            assert!(if own { matches!(came, Came::Up(_)) } else { matches!(came, Came::Before(_)) }, "process {pid}");
        }
        child.kill().unwrap();
        child.wait().unwrap();
        // Its own has died, as the other one has the port, but that one doesn't answer at once.
        let at = answers(r#"{"version": "1", "proxy": "127.0.0.1:1", "pid": 1}"#.into(), 2);
        assert!(matches!(came_up(dir.path(), at, &mut child, Instant::now() + WAIT).await, Came::Before(_)), "it is asked once more");
    }
}
