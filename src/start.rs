//! `zesty-fault-proxy start` and `stop`: the daemon in the background, for the app, a script or an agent as for a person (docs/spec/04-cli.md).
//! What is said of it is asked from it: never what was wanted, or what it read before.

use std::ffi::OsString;
use std::fs::TryLockError;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process, test_kill_process};
use serde_json::Value;

use crate::client::{Client, list};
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
/// How long a lock may be held by one that only looks at it, or that is about to end.
#[cfg(windows)]
const MOMENT: Duration = Duration::from_secs(1);
/// How long it takes to hear that nobody listens at an address of this machine. Windows asks three times first: 2.04 to 2.07 s, measured.
pub(crate) const REFUSED: Duration = Duration::from_millis(if cfg!(windows) { 2_500 } else { 0 });
/// How long whoever has the address may take to let one in, and then to answer.
const ANSWER: Duration = Duration::from_secs(2).saturating_add(REFUSED);

/// Of the lines a daemon says when it is up. What it warns of stands above them.
const UP: &str = "\n  control  ";

enum There {
    Nobody,
    /// It takes our folder's secret: its health.
    Ours(Value),
    /// A zesty-fault-proxy with another folder.
    Another,
    Other,
}

async fn look(client: &Client) -> There {
    // Not left to `call`: refused, it asks at the usual address too, and a slow one there would make this one count as hanging.
    if matches!(tokio::time::timeout(ANSWER, crate::upstream::connect_once(client.addr)).await, Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused) {
        return There::Nobody;
    }
    match tokio::time::timeout(ANSWER, client.call("GET", "/v1/health", None)).await {
        Ok(Ok((200, health))) if health["version"].is_string() && health["proxy"].is_string() => There::Ours(health),
        Ok(Err(e)) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => There::Nobody,
        _ if crate::client::is_zesty(client.addr).await => There::Another,
        _ => There::Other,
    }
}

/// As `look`, before anything is done or said for good. Windows refuses a connection too when a program is too busy to let one in: what this folder's daemon
/// there holds as long as it lives knows better.
async fn look_well(client: &Client, dir: &Path) -> There {
    #[cfg(windows)]
    {
        let until = Instant::now() + MOMENT;
        loop {
            let there = look(client).await;
            if !matches!(there, There::Nobody) || !matches!(running_lock(dir, client.addr), Ok(None)) {
                return there;
            }
            if Instant::now() >= until {
                return There::Other;
            }
            tokio::time::sleep(PAUSE).await;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        look(client).await
    }
}

/// What to say, and whether it is as it was asked for.
pub struct Said {
    pub out: String,
    /// What a person has to know.
    pub warn: Vec<String>,
    pub done: bool,
}

/// Whether that port can't be had. Windows says it in the user's language, and its number is the same in each: taken, or kept for itself.
fn port_taken(said: &str) -> bool {
    ["in use", "(os error 10048)", "(os error 10013)"].iter().any(|s| said.contains(s))
}

/// What chooses another port than the one that was in use, by what the daemon said before it ended.
fn another_port(said: &str) -> &'static str {
    match said {
        s if s.contains("bind WireGuard") => "--wg-port PORT",
        s if s.contains("bind control") => "FAULT_PROXY_CONTROL=127.0.0.1:PORT",
        _ => "--port PORT",
    }
}

/// Start the daemon with these options of `serve`, unless it runs.
pub async fn start(dir: &Path, control: SocketAddr, options: &[OsString]) -> Result<Said> {
    ensure!(control.ip() == Ipv4Addr::LOCALHOST && control.port() != 0, "FAULT_PROXY_CONTROL is {control}: zesty-fault-proxy can be started at an address of this machine only, 127.0.0.1 and a port");
    let until = Instant::now() + WAIT;
    crate::private::folder(dir).with_context(|| format!("create {}", dir.display()))?;
    // One at a time, from before it looks until it is done: another one would move this one's log away.
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("start.lock")).context("open start.lock")?;
    while let Err(e) = held.try_lock() {
        ensure!(matches!(e, TryLockError::WouldBlock), "lock start.lock: {e}");
        ensure!(Instant::now() < until, "Another start is at work in {}, for more than {} s. Nothing was started", dir.display(), WAIT.as_secs());
        tokio::time::sleep(PAUSE).await;
    }

    match look_well(&Client::of_folder(control, dir), dir).await {
        There::Ours(health) => return running(dir, control, &health, options).await,
        There::Another => bail!("another zesty-fault-proxy runs at {control}, with a settings folder of its own: this one is {}. Nothing was started", dir.display()),
        There::Other => bail!("what answers at {control} isn't zesty-fault-proxy, or it hangs. Nothing was started. Choose another address with FAULT_PROXY_CONTROL=127.0.0.1:PORT"),
        There::Nobody => {}
    }

    // A route that nobody holds is a dead daemon's. The new one undoes it before anything else, also if it then fails.
    let left = left(dir);
    let log = dir.join("start.log");
    // It may say why the last one died, also if it can't be read. One that never came up has told its reason already.
    let may_say = match crate::private::patiently(|| std::fs::read(&log)) {
        Ok(t) => String::from_utf8_lossy(&t).contains(UP),
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    };
    if may_say {
        let old = dir.join("start.log.old");
        crate::private::patiently(|| std::fs::rename(&log, &old)).with_context(|| format!("the last log, {}, may say why the last one died, and can't be put away as {}. Nothing was started. Move one of them", log.display(), old.display()))?;
    }
    let _ = crate::private::patiently(|| std::fs::remove_file(&log));
    let file = crate::private::new_file(&log).with_context(|| format!("create {}", log.display()))?;
    let mut command = Command::new(std::env::current_exe()?);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.arg0("zesty-fault-proxy"); // also if this one was called by its old name: what that says has no place in the log
        command.process_group(0); // it goes on when the terminal closes, and when whoever called this ends what it started
    }
    #[cfg(windows)]
    {
        const NEW_PROCESS_GROUP: u32 = 0x200;
        const NO_WINDOW: u32 = 0x0800_0000; // a console of its own that nobody sees, so it goes on when this one closes
        std::os::windows::process::CommandExt::creation_flags(&mut command, NEW_PROCESS_GROUP | NO_WINDOW);
        zesty_windows::hand_on_nothing();
    }
    let mut child = command
        .args(["serve", "--background", "--control-port", &control.port().to_string()])
        .args(options)
        .stdin(Stdio::null())
        .stdout(file.try_clone()?)
        .stderr(file)
        .spawn()
        .context("start zesty-fault-proxy serve")?;
    let came = came_up(dir, control, &mut child, until).await;
    let said = std::fs::read_to_string(&log).unwrap_or_default();
    let mut warn: Vec<String> = left.then(|| route(dir)).flatten().into_iter().collect();
    match came {
        Came::Up(health) => {
            warn.extend(warned(&log, until).await);
            let text = |key: &str| health[key].as_str().unwrap_or_default().to_string();
            let mut said = Said {
                out: format!(
                    "zesty-fault-proxy {} started: proxy {}, control {control}, process {}\nIt goes on in the background. To end it: zesty-fault-proxy stop\nIts log: {}",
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
            warn.push(format!("zesty-fault-proxy didn't start: {}", lines[lines.len().saturating_sub(6)..].join(" ")));
            if port_taken(&said) {
                warn.push(format!("Another program, perhaps another zesty-fault-proxy, has that port. Choose another with {}", another_port(&said)));
            }
            Ok(Said { out: String::new(), warn, done: false })
        }
        Came::Silent => {
            warn.push(format!("It may still be starting: process {} runs, and doesn't answer at {control} yet. Its log: {}", child.id(), log.display()));
            Ok(Said { out: String::new(), warn, done: false })
        }
    }
}

/// What the new daemon warned of. It answers before all of its log is written, so its own lines are waited for.
async fn warned(log: &Path, until: Instant) -> Vec<String> {
    loop {
        let said = std::fs::read_to_string(log).unwrap_or_default();
        if said.contains(UP) {
            return said.lines().filter(|l| l.starts_with("WARNING")).map(str::to_string).collect();
        }
        if Instant::now() >= until {
            return vec![format!("WARNING: what zesty-fault-proxy warned of at its start can't be read yet, such as writes that a rules file lets through. Look in its log: {}", log.display())];
        }
        tokio::time::sleep(PAUSE).await;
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
        if !died && gone(child.try_wait(), child.id()) {
            died = true;
            until = Instant::now() + Duration::from_secs(1); // the one that has the port may not answer yet
        }
        tokio::time::sleep(PAUSE).await;
    }
    if died { Came::Died } else { Came::Silent }
}

/// Asking for a child's end fails when somebody else was told of it, and may fail for other reasons: then the process itself is asked for.
#[cfg(windows)]
fn gone(asked: std::io::Result<Option<ExitStatus>>, _: u32) -> bool {
    asked.is_ok_and(|end| end.is_some())
}

#[cfg(unix)]
fn gone(asked: std::io::Result<Option<ExitStatus>>, pid: u32) -> bool {
    asked.map_or_else(|_| i32::try_from(pid).ok().and_then(Pid::from_raw).is_none_or(ended), |end| end.is_some())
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
        warn.push(format!("This program is {}, the one that runs isn't. To change over, end it (zesty-fault-proxy stop, or where it was started), then start it with --target and the hosts that it reads now", env!("CARGO_PKG_VERSION")));
    }
    let mut said = Said { out: format!("zesty-fault-proxy {} runs already: proxy {proxy}, control {control}", health["version"].as_str().unwrap_or_default()), warn, done };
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
        let hosts = |v: &Value, key| Ok::<_, anyhow::Error>(list(v, key, "which hosts it reads")?.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>());
        let (mut own, mut others) = (Vec::new(), Vec::new());
        let all = list(&all, "sessions", "which sessions there are")?;
        // It is always there: without it this isn't the whole list.
        ensure!(all.iter().any(|s| s["name"] == sessions::DEFAULT), "the daemon doesn't name the session {}", sessions::DEFAULT);
        for s in all {
            if s["name"] == sessions::DEFAULT { own.extend(hosts(s, "hosts")?) } else { others.extend(hosts(s, "hosts")?) }
        }
        others.retain(|h| !own.contains(h));
        others.sort_unstable();
        others.dedup();
        Ok(Self { targets: hosts(&default, "targets")?, own, others })
    }
}

impl std::fmt::Display for Read {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let own = if self.own.is_empty() { "nothing".to_string() } else { self.own.join(", ") };
        match (self.own.is_empty(), self.others.is_empty()) {
            (true, true) => write!(f, "It reads: nothing yet. What gets through it is real, until you name your API: zesty-fault-proxy read HOST"),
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
        Ok(None) => "The iOS Simulator went through a zesty-fault-proxy that is gone. That route is undone and NOT set again: the Simulator's apps go straight to the real API, until zesty-fault-proxy simulator attach".into(),
        Ok(Some(_)) => "The iOS Simulator went through a zesty-fault-proxy that is gone. That route is NOT undone: zesty-fault-proxy restore".into(),
        Err(e) => format!("Whether the iOS Simulator's route is undone can't be told: {e:#}"),
    })
}

/// End the daemon that `start` started. `anyway`: also while something would be lost by it, or let out.
pub async fn stop(dir: &Path, control: SocketAddr, anyway: bool) -> Result<String> {
    let client = Client::of_folder(control, dir);
    let health = match look_well(&client, dir).await {
        There::Ours(health) => health,
        There::Nobody => return Ok(format!("zesty-fault-proxy isn't running at {control}")),
        There::Another => bail!("the zesty-fault-proxy at {control} has a settings folder of its own, so it isn't this one. Nothing was stopped"),
        There::Other => bail!("what answers at {control} isn't zesty-fault-proxy, or it hangs. Nothing was stopped"),
    };
    ensure!(health["started_by"] == LABEL, "this zesty-fault-proxy wasn't started with zesty-fault-proxy start. End it where it was started. Nothing was stopped");
    #[cfg(unix)]
    let pid = {
        let pid = process(&health).context("zesty-fault-proxy doesn't say which process it is. Nothing was stopped")?;
        // Whoever answers names the process: it is looked at before it is ended.
        let line = command_line(pid).with_context(|| format!("process {}, which zesty-fault-proxy says it is, can't be looked at. Nothing was stopped", pid.as_raw_nonzero()))?;
        ensure!(line.contains(&format!(" serve --background --control-port {} ", control.port())), "process {}, which the answer at {control} names, is no zesty-fault-proxy that start started there. Nothing was stopped", pid.as_raw_nonzero());
        pid
    };
    // No process is looked at there. One that `start` started holds its lock as long as it lives: without that, whatever answers is something else.
    #[cfg(windows)]
    ensure!(running_lock(dir, control).context("look whether zesty-fault-proxy runs")?.is_none(), "what answers at {control} is no zesty-fault-proxy that start started there. Nothing was stopped");
    let lost = in_use(dir, &client).await;
    ensure!(anyway || lost.is_empty(), "nothing was stopped, as it is in use:\n  {}\nTo stop it all the same: zesty-fault-proxy stop --anyway", lost.join("\n  "));
    #[cfg(unix)]
    kill_process(pid, Signal::TERM).context("stop zesty-fault-proxy")?;
    // Whoever has the secret may ask. The answer may be lost, as it ends: what counts is that it is gone. A no is a no.
    #[cfg(windows)]
    if let Err(e) = client.ok("POST", "/v1/stop", None).await
        && e.is::<crate::client::Refused>()
    {
        return Err(e.context("stop zesty-fault-proxy"));
    }
    #[cfg(windows)]
    let ended = |_: &Value| running_lock(dir, control).is_ok_and(|held| held.is_some());
    #[cfg(windows)]
    let pid = &health["pid"];
    let until = Instant::now() + STOPPING;
    while !ended(pid) {
        ensure!(Instant::now() < until, "zesty-fault-proxy was told to stop, and still runs as process {}", health["pid"]);
        tokio::time::sleep(PAUSE).await;
    }
    match simulator::journal(dir) {
        Ok(Some(j)) if j.goes_by(control) => bail!("zesty-fault-proxy has stopped, but the Simulator's route is NOT undone: zesty-fault-proxy restore"),
        Ok(_) => Ok("Stopped. Its sessions, rules and hosts are forgotten".into()),
        Err(e) => Err(e.context("zesty-fault-proxy has stopped. Whether the Simulator's route is undone can't be told")),
    }
}

/// Held by the daemon at `control` as long as it lives, and freed by the system when it is gone, however that came. None: it lives.
#[cfg(windows)]
pub fn running_lock(dir: &Path, control: SocketAddr) -> std::io::Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join(format!("running-{}.lock", control.port())))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// For the daemon itself: that lock, to keep. Whoever only looks at it, or is about to end, lets go in a moment.
#[cfg(windows)]
pub async fn keep_running_lock(dir: &Path, control: SocketAddr) -> std::io::Result<Option<std::fs::File>> {
    let until = Instant::now() + MOMENT;
    loop {
        let held = running_lock(dir, control)?;
        if held.is_some() || Instant::now() >= until {
            return Ok(held);
        }
        tokio::time::sleep(PAUSE).await;
    }
}

/// The process to end. Never 1: that is the machine's own, or all of a container.
#[cfg(unix)]
fn process(health: &Value) -> Option<Pid> {
    health["pid"].as_i64().and_then(|p| i32::try_from(p).ok()).filter(|p| *p > 1).and_then(Pid::from_raw)
}

/// The command line of a process, each part with a space behind it. None: it can't be read.
#[cfg(unix)]
fn command_line(pid: Pid) -> Option<String> {
    let id = pid.as_raw_nonzero().to_string();
    let raw = if cfg!(target_os = "linux") { std::fs::read(format!("/proc/{id}/cmdline")).ok()? } else { Command::new("/bin/ps").args(["-ww", "-o", "args=", "-p", &id]).output().ok()?.stdout };
    Some(String::from_utf8_lossy(&raw).replace(['\0', '\n'], " ")).filter(|line| !line.trim().is_empty())
}

/// In a container without an init process nobody collects one that has ended: it keeps its number, as a zombie.
#[cfg(unix)]
fn ended(pid: Pid) -> bool {
    let zombie = |stat: String| stat.rsplit_once(") ").is_some_and(|(_, state)| state.starts_with('Z'));
    test_kill_process(pid).is_err() || std::fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).is_ok_and(zombie)
}

/// What ends with it, or is real after it. What can't be told counts.
pub async fn in_use(dir: &Path, client: &Client) -> Vec<String> {
    let mut lost = Vec::new();
    let all = client.ok("GET", "/v1/sessions", None).await;
    match all.as_ref().map_err(|e| format!("which sessions there are can't be told: {e:#}")).and_then(|all| list(all, "sessions", "which sessions there are").map_err(|e| e.to_string())) {
        Ok(all) => {
            // It is always there: without it this isn't the whole list.
            if !all.iter().any(|s| s["name"] == sessions::DEFAULT) {
                lost.push(format!("which sessions there are isn't known: the daemon doesn't name {}", sessions::DEFAULT));
            }
            for s in all {
                let (name, armed) = (s["name"].as_str().unwrap_or("?"), s["armed"].as_u64());
                if name != sessions::DEFAULT || armed != Some(0) {
                    let run = if s["run_id"].is_string() { ", and its run is NOT saved" } else { "" };
                    let armed = match armed { Some(1) => "with 1 rule armed".into(), Some(n) => format!("with {n} rules armed"), None => "and how many rules are armed in it isn't known".to_string() };
                    lost.push(format!("session {name} ends, {armed}{run}"));
                }
            }
        }
        Err(why) => lost.push(why),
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

    #[test]
    fn a_taken_port_is_told_with_what_chooses_that_one() {
        let says = |what: &str| another_port(&format!("Error: bind {what} 127.0.0.1:1\n\nCaused by:\n    Address already in use (os error 48)"));
        assert_eq!(["proxy", "control", "WireGuard UDP"].map(says), ["--port PORT", "FAULT_PROXY_CONTROL=127.0.0.1:PORT", "--wg-port PORT"]);
    }

    #[tokio::test]
    async fn only_a_refused_connection_says_that_nobody_is_there() {
        // Not a port closed again: a process that another test starts just then can hold it open.
        assert!(matches!(look(&Client::new(NOBODY, "x".into())).await, There::Nobody));
        assert!(matches!(look(&Client::new(answers(String::new(), usize::MAX), "x".into())).await, There::Other), "it hangs up");
    }

    /// Windows takes two seconds over it, unless it is told to ask only once.
    #[tokio::test]
    async fn that_nobody_is_there_is_known_at_once() {
        let start = Instant::now();
        assert!(matches!(look(&Client::new(NOBODY, "x".into())).await, There::Nobody));
        assert!(start.elapsed() < Duration::from_secs(1), "{:?}", start.elapsed());
    }

    #[cfg(unix)] // Windows says no for a full queue, as if nobody were there. `start` finds the port taken all the same, when it wants it itself
    #[tokio::test]
    async fn a_program_that_lets_nobody_in_is_not_waited_for() {
        let full = tokio::net::TcpSocket::new_v4().unwrap();
        full.bind((Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let full = full.listen(1).unwrap(); // and never accepts
        let at = full.local_addr().unwrap();
        let waiting: Vec<_> = (0..20).map(|_| tokio::spawn(tokio::net::TcpStream::connect(at))).collect();
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(waiting.iter().any(|w| !w.is_finished()), "its queue is full");
        let start = Instant::now();
        assert!(matches!(look(&Client::new(at, "x".into())).await, There::Other));
        assert!(start.elapsed() < Duration::from_secs(7), "{:?}", start.elapsed());
    }

    #[tokio::test]
    async fn what_it_warned_of_is_waited_for_or_said_to_be_missing() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("start.log");
        let missing = warned(&log, Instant::now()).await;
        assert!(missing.len() == 1 && missing[0].contains("can't be read yet") && missing[0].contains("start.log"), "no log: {missing:?}");
        std::fs::write(&log, "WARNING: a\n").unwrap();
        assert!(warned(&log, Instant::now()).await[0].contains("can't be read yet"), "there may be more");
        let write = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::write(&log, "WARNING: a\nWARNING: b\nzesty-fault-proxy 0\n  proxy    x\n  control  x\n").unwrap();
        };
        assert_eq!(tokio::join!(warned(&log, Instant::now() + WAIT), write).0, ["WARNING: a", "WARNING: b"]);
    }

    #[cfg(unix)] // Windows ends no process by its number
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
        let mut child = if cfg!(windows) { Command::new("ping").args(["-n", "60", "127.0.0.1"]).stdout(Stdio::null()).spawn() } else { Command::new("sleep").arg("60").spawn() }.unwrap();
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

    #[cfg(unix)] // on Windows nobody else is told of a child's end, so asking doesn't fail for that
    #[test]
    fn a_process_is_gone_when_it_is_and_not_when_nobody_can_say() {
        let mut child = Command::new("true").spawn().unwrap();
        let (ended, pid) = (child.wait().unwrap(), child.id());
        let failed = || Err(std::io::Error::from_raw_os_error(10));
        assert!(gone(Ok(Some(ended)), pid) && !gone(Ok(None), pid));
        // Asking fails too when somebody else was told of its end: then the process itself is asked for.
        assert!(gone(failed(), pid));
        assert!(!gone(failed(), std::process::id()), "this one runs");
    }

    /// The Simulator goes through the daemon at `control`, as its folder says.
    fn attached(dir: &Path, control: SocketAddr) {
        let off = simulator::Pac { url: None, on: false };
        let pac = format!("http://{control}{}?v=1", simulator::PAC_PATH);
        let j = simulator::Journal { location: "Automatic".into(), service: "Wi-Fi".into(), device: "en0".into(), pac, session: "sim".into(), hosts: vec![], newest_flow: 0, previous: off, switched_off: vec![], restoring: false };
        std::fs::write(dir.join("simulator-journal.json"), serde_json::to_string(&j).unwrap()).unwrap();
    }

    #[test]
    fn a_route_is_left_behind_only_when_nobody_holds_it_and_one_that_cannot_be_read_counts() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let says = |what: &str| assert!(route(dir).unwrap().contains(what), "{:?}", route(dir));
        assert!(!left(dir), "there was none");
        says("undone and NOT set again");
        attached(dir, NOBODY);
        assert!(left(dir));
        says("NOT undone: zesty-fault-proxy restore");
        let held = simulator::lock(dir).unwrap().unwrap();
        assert!(!left(dir), "a living one's");
        drop(held);
        std::fs::write(dir.join("simulator-journal.json"), "{").unwrap();
        assert!(left(dir));
        says("can't be told");
    }

    #[tokio::test]
    async fn whatever_would_be_lost_or_let_out_is_named_and_so_is_what_cannot_be_told() {
        let dir = tempfile::tempdir().unwrap();
        for (sessions, lost) in [
            (r#"[{"name": "default", "armed": 0}]"#, vec![]),
            (r#"[{"name": "default", "armed": 1}]"#, vec!["session default ends, with 1 rule armed"]),
            (r#"[{"name": "default"}]"#, vec!["session default ends, and how many rules are armed in it isn't known"]),
            (r#"[{"name": "default", "armed": 0}, {"name": "a", "armed": 0}, {"name": "b", "armed": 2, "run_id": "r"}]"#, vec!["session a ends, with 0 rules armed", "session b ends, with 2 rules armed, and its run is NOT saved"]),
            ("[]", vec!["which sessions there are isn't known: the daemon doesn't name default"]),
            ("null", vec!["which sessions there are isn't known: the daemon's answer has no list of them"]),
        ] {
            let client = Client::new(answers(format!(r#"{{"sessions": {sessions}}}"#), 0), "x".into());
            assert_eq!(in_use(dir.path(), &client).await, lost, "{sessions}");
        }

        let client = Client::new(answers(r#"{"sessions": [{"name": "default", "armed": 0}]}"#.into(), 0), "x".into());
        attached(dir.path(), NOBODY);
        assert_eq!(in_use(dir.path(), &client).await, Vec::<String>::new(), "another daemon's route");
        attached(dir.path(), client.addr);
        let lost = in_use(dir.path(), &client).await;
        assert!(lost.len() == 1 && lost[0].contains("their writes are real"), "{lost:?}");
        std::fs::write(dir.path().join("simulator-journal.json"), "{").unwrap();
        assert_eq!(in_use(dir.path(), &client).await, lost, "whose it is can't be told");
    }

    #[tokio::test]
    async fn what_is_so_already_was_applied_and_everything_else_is_named_as_not_applied() {
        let dir = tempfile::tempdir().unwrap();
        let at = answers(r#"{"targets": ["api.example.com"], "sessions": [{"name": "default", "hosts": ["api.example.com"]}, {"name": "b", "hosts": ["b.example.com", "api.example.com"]}]}"#.into(), 0);
        let health = serde_json::json!({"version": env!("CARGO_PKG_VERSION"), "proxy": "127.0.0.1:8899"});
        for (options, not) in [
            (&[][..], None),
            (&["--target", "API.example.com", "--port", "8899"], None),
            (&["--target", "b.example.com"], Some("--target b.example.com")), // only another session reads it
            (&["--port", "8898", "--target", "api.example.com"], Some("--port 8898")),
            (&["--wireguard", "--port", "8899"], Some("--wireguard")),
            (&["--wg-port", "8899"], Some("--wg-port 8899")),
        ] {
            let options: Vec<OsString> = options.iter().map(OsString::from).collect();
            let said = running(dir.path(), at, &health, &options).await.unwrap();
            assert_eq!(said.warn, Vec::from_iter(not.map(|n| format!("It ran already, so this was NOT applied: {n}"))), "{options:?}");
            assert_eq!(said.done, not.is_none(), "{options:?}");
            assert!(said.out.ends_with("It reads: api.example.com in the session default, and b.example.com in others. Everything else passes unread"), "{}", said.out);
        }

        // What it reads can't be told: then it isn't as it was asked for, even if nothing was.
        let said = running(dir.path(), answers("{}".into(), 0), &health, &[]).await.unwrap();
        assert!(!said.done && said.warn.len() == 1 && said.warn[0].contains("count on nothing"), "{:?}", said.warn);
    }
}
