//! `zesty-fault-proxy` — the CLI (docs/spec/04-cli.md). `serve` runs the daemon; most other commands call its control API.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use clap::{CommandFactory as _, FromArgMatches as _, Parser, Subcommand};
use fault_proxy::agents::May;
use fault_proxy::ca::Ca;
use fault_proxy::client::{self, Client};
use fault_proxy::control::{self, Control, SESSION};
use fault_proxy::log;
use fault_proxy::proxy::{self, ProxyConfig, Shared};
use fault_proxy::rules;
use fault_proxy::sessions::Sessions;
use fault_proxy::simulator;
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Std's `println!` panics when its reader has gone (`har | head`). That is no failure, and a check's exit code still counts.
macro_rules! println {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        match writeln!(std::io::stdout(), $($arg)*) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                eprintln!("can't write the output: {e}");
                std::process::exit(COULD_NOT)
            }
            _ => {}
        }
    }};
}

/// Exit codes. A check that said no: a failed expectation, a wait that
/// ran out, a rules file with mistakes.
const SAID_NO: i32 = 1;
/// The command line makes no sense, as clap has it.
const WRONGLY_ASKED: i32 = 2;
/// What was asked couldn't be done: no daemon, no such session, no such file.
const COULD_NOT: i32 = 3;

/// Something on the command line that clap can't judge.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Usage(String);

/// What it was called before 0.6 (old name). A link of that name goes on working until 0.8.
const OLD_NAME: &str = "fault-proxy"; // old name

const ENVIRONMENT: &str = "Exit codes:
  1  A check said no: an expectation failed (or there was none), a wait ran out, lint or doctor found something
  2  The command line is wrong
  3  It couldn't be done: no daemon, no such session or file

Environment:
  FAULT_PROXY_CONTROL  Where the other commands find the daemon, and start puts it, if not at 127.0.0.1:8790 (see serve --control-port)
  FAULT_PROXY_HOME     Folder of the CA, the control secret and saved runs, if not ~/.config/fault-proxy. The same for serve and the others";

#[derive(Parser)]
#[command(name = "zesty-fault-proxy", version, about = "Programmable HTTPS fault proxy for mobile and web tests", after_help = ENVIRONMENT)]
struct Cli {
    /// Session the client commands act on (one per device or test).
    #[arg(long, global = true, env = "FAULT_PROXY_SESSION", default_value = SESSION)]
    session: String,
    #[command(subcommand)]
    command: Command,
}

/// What `serve` and `start` take alike.
#[derive(clap::Args)]
struct ServeOptions {
    /// Address the proxy listens on. With `0.0.0.0` anybody on the network can use it, without a password; the control API stays local. [default: 127.0.0.1]
    #[arg(long)]
    bind: Option<String>,
    /// The main proxy port, for traffic no session claims (0 = any free port). [default: 8899]
    #[arg(long)]
    port: Option<u16>,
    /// Rules document to start with (YAML or JSON).
    #[arg(long)]
    rules: Option<PathBuf>,
    /// A host to read, such as `api.example.com` or `*.example.com`, for the session `default`. Repeat it for more. Its writes are
    /// blocked. A rules document has its own list, `targets`.
    #[arg(long = "target", value_name = "HOST", conflicts_with = "rules")]
    targets: Vec<String>,
    /// Seed for probability limits (same seed, same pattern). [default: 1]
    #[arg(long)]
    seed: Option<u64>,
    /// Also accept phones over WireGuard (one peer per device: `zesty-fault-proxy wg peer add`).
    #[arg(long)]
    wireguard: bool,
    /// UDP port the phones' tunnels connect to. [default: 51820]
    #[arg(long)]
    wg_port: Option<u16>,
    /// Send everything on through this HTTP proxy (`host:port`), e.g. Proxyman, to watch the run there.
    #[arg(long)]
    upstream_proxy: Option<String>,
    /// PEM file of a CA to trust for upstream TLS: the upstream proxy's own CA, if it decrypts too.
    /// Without an upstream proxy, for an API with a private certificate: start serve with `SSL_CERT_EXTRA_FILE=ca.pem`.
    #[arg(long, requires = "upstream_proxy")]
    upstream_ca: Option<PathBuf>,
}

impl ServeOptions {
    /// Those that were given, as they are typed, also where that changes nothing: a daemon that runs may have another.
    fn given(self) -> Vec<std::ffi::OsString> {
        let mut out: Vec<std::ffi::OsString> = Vec::new();
        let mut add = |name: &str, value: std::ffi::OsString| out.extend([name.into(), value]);
        if let Some(b) = self.bind { add("--bind", b.into()) }
        if let Some(p) = self.port { add("--port", p.to_string().into()) }
        if let Some(f) = self.rules { add("--rules", f.into()) }
        for host in self.targets { add("--target", host.into()) }
        if let Some(s) = self.seed { add("--seed", s.to_string().into()) }
        if let Some(p) = self.wg_port { add("--wg-port", p.to_string().into()) }
        if let Some(p) = self.upstream_proxy { add("--upstream-proxy", p.into()) }
        if let Some(f) = self.upstream_ca { add("--upstream-ca", f.into()) }
        if self.wireguard { out.push("--wireguard".into()) }
        out
    }
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy and the control API in the foreground.
    Serve {
        #[command(flatten)]
        options: ServeOptions,
        /// The control API's port, on this machine only. With another than 8790, the other commands need
        /// `FAULT_PROXY_CONTROL=127.0.0.1:PORT`.
        #[arg(long, default_value_t = 8790)]
        control_port: u16,
        /// Who is starting this daemon, shown in its health: 1 to 32 letters, digits, - or _.
        #[arg(long, default_value = "cli", value_parser = label)]
        started_by: String,
        /// As `start` runs it.
        #[arg(long, hide = true, conflicts_with = "started_by")]
        background: bool,
    },
    /// Start `serve` in the background, unless it runs already, and say what it reads. It goes on when the terminal closes.
    /// The control API's address is `FAULT_PROXY_CONTROL`.
    Start {
        #[command(flatten)]
        options: ServeOptions,
    },
    /// End what `start` started. With a session, an armed rule or the Simulator attached it says what would be lost, and stops nothing.
    Stop {
        /// Stop it all the same.
        #[arg(long)]
        anyway: bool,
    },
    /// Sessions: one per device or test, each with its own rules, counters and flows.
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Private saved runs on this machine.
    Runs {
        #[command(subcommand)]
        action: RunAction,
    },
    /// Android devices over adb: point one at a session's port, and undo it. Every change is journaled.
    Device {
        #[command(subcommand)]
        action: DeviceAction,
    },
    /// The iOS Simulator: send the session's target hosts here with a PAC on this Mac, and undo it. Journaled.
    Simulator {
        #[command(subcommand)]
        action: SimulatorAction,
    },
    /// Undo every journaled change: devices (proxies, adb reverse, emulator CAs) and this Mac's PAC.
    Restore,
    /// Turn a captured (redacted) response into a fixture file and print a rules document that serves it.
    /// The session needs `--capture-bodies`, or `capture on` before the request; flow ids come from `flows`.
    Fixture {
        #[command(subcommand)]
        action: FixtureAction,
    },
    /// WireGuard peers: one per phone.
    Wg {
        #[command(subcommand)]
        action: WgAction,
    },
    /// Daemon health, CA fingerprint and the session summary.
    Status,
    /// Arm a rules document (all its rules and expectations).
    Arm {
        /// Rules document (YAML or JSON).
        file: PathBuf,
        /// Who arms it, for a program that calls this one: shown beside the rule, 40 characters at most.
        #[arg(long, value_name = "NAME")]
        by: Option<String>,
    },
    /// Make one request fail, or be slow, without a file. It says what will happen and how to undo it.
    /// `fail GET /v1/bills 503`, `fail GET /v1/bills slow 3`, `fail GET /v1/bills no-connection`, `fail payment /v1/payments`,
    /// `fail login`, `fail empty-list /v1/bills bills`, `fail /live cut 3` for a WebSocket. A read fails once. A write, or a whole host, until you undo it.
    Fail {
        /// Method, path and fault, in any order. Without a path, `slow`, `no-connection`, `cut` and `login` are for the whole host.
        #[arg(required = true)]
        words: Vec<String>,
        /// The method, for a program: among the words, a method called `login` or `slow` would be the fault of that name.
        #[arg(long, value_name = "METHOD")]
        method: Option<String>,
        /// Which target, when the session has more than one.
        #[arg(long)]
        host: Option<String>,
        /// How often, instead of once or until undone.
        #[arg(long, conflicts_with = "until_undone")]
        times: Option<u64>,
        /// A read, too, until you undo it.
        #[arg(long)]
        until_undone: bool,
        /// With `--times`, for a write the session lets through: the one after that may be real.
        #[arg(long, requires = "times")]
        then_real: bool,
        /// A name of your own for the rule.
        #[arg(long)]
        id: Option<String>,
        /// Who arms it, for a program that calls this one: shown beside the rule, 40 characters at most.
        #[arg(long, value_name = "NAME")]
        by: Option<String>,
        /// Print the rules document instead of arming it.
        #[arg(long)]
        print: bool,
        /// The daemon's reply as JSON, for a program.
        #[arg(long, conflicts_with = "print")]
        json: bool,
    },
    /// Disarm one rule, or all of them.
    Disarm {
        /// The rule's id.
        #[arg(required_unless_present_any = ["all", "check"], conflicts_with = "all")]
        id: Option<String>,
        /// Only if it is still this arming, the `arm` that `rules armed --json` gives: an id can be given out again.
        #[arg(long, value_name = "N", requires = "id", conflicts_with_all = ["all", "check"])]
        arm: Option<u64>,
        /// Every rule in the session. Expectations stay.
        #[arg(long)]
        all: bool,
        /// Also where a write may reach the real API afterwards.
        #[arg(long, conflicts_with = "check")]
        anyway: bool,
        /// Take back an expectation instead, by its name.
        #[arg(long, value_name = "NAME", conflicts_with_all = ["id", "all"])]
        check: Option<String>,
    },
    /// Validate a rules document locally (no daemon needed).
    Lint {
        /// Rules document (YAML or JSON).
        file: PathBuf,
    },
    /// Questions about rules. Nothing is sent and no counter moves.
    Rules {
        #[command(subcommand)]
        action: RulesAction,
    },
    /// Recent flows, a line each, newest first. Every filter given must match.
    Flows {
        /// How many, at most 1000.
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// The API host.
        #[arg(long)]
        host: Option<String>,
        /// e.g. served, forwarded, blocked, failed:reset.
        #[arg(long)]
        outcome: Option<String>,
        /// A path pattern, as in rules: `{name}` for one segment, `**` for the rest.
        #[arg(long)]
        path: Option<String>,
        /// e.g. GET.
        #[arg(long)]
        method: Option<String>,
        /// The status the app got.
        #[arg(long)]
        status: Option<u16>,
        /// The id of the rule that handled it.
        #[arg(long)]
        rule: Option<String>,
        /// Only flows after this flow id.
        #[arg(long)]
        since: Option<u64>,
        /// Print a line for each request as it happens, after those still kept, until the session ends or Ctrl+C.
        #[arg(long, conflicts_with = "limit")]
        follow: bool,
        /// JSON instead of lines. With `--follow`, each line is a flow, or `{"event": "gap" | "reset" | "end"}`.
        #[arg(long)]
        json: bool,
    },
    /// One flow by id; `--curl` prints a cURL command for its method and path (no query, headers or body are kept).
    Flow {
        /// Its id, from `flows`.
        id: u64,
        /// Print the cURL command.
        #[arg(long)]
        curl: bool,
    },
    /// Cut an open WebSocket now, without a word, as when a network is lost. `flows --outcome websocket-open` lists them.
    Cut {
        /// The flow's id, from `flows`.
        id: u64,
    },
    /// A bad line for the session's phone, over WireGuard: `slow`, or `lift` (nothing passes for 10 seconds). `off` ends it. Without a word: how
    /// it is now.
    #[command(after_help = fault_proxy::network::HEED.join("\n"))]
    Network {
        /// `slow` is 1.6 Mbit/s down, 0.75 up, and 150 ms there and back.
        #[arg(value_parser = ["slow", "lift", "off"])]
        line: Option<String>,
        /// How long it stays slow. It ends by itself then, also when this command has long returned.
        #[arg(long = "for", value_name = "SECONDS", requires = "line", value_parser = clap::value_parser!(u64).range(1..=600))]
        for_secs: Option<u64>,
    },
    /// Change a flow's answer, for the app's next request: edit the copy `fixture from-flow` wrote and give it here.
    /// Hidden values you leave alone stay real. A write is answered with the edited copy and not sent; changed to an error,
    /// it stays so until you undo it.
    Change {
        /// The flow's id, from `flows`.
        id: u64,
        /// The edited JSON file (the session must keep answers: `capture on`).
        #[arg(long, required_unless_present = "status")]
        body: Option<PathBuf>,
        /// Another status, 200 to 599.
        #[arg(long)]
        status: Option<u16>,
        /// A name of your own for it, unlike anyone else's: no other change for the same request then takes its place.
        #[arg(long = "id", value_name = "NAME")]
        name: Option<String>,
        /// Print a rules document to keep instead of arming the change for the next request.
        #[arg(long)]
        print: bool,
    },
    /// Keep the session's JSON answers (redacted, the last 50), or stop and drop them.
    Capture {
        /// `off` also drops the answers kept so far.
        #[arg(value_parser = ["on", "off"])]
        state: String,
        /// With `off`: the turn that `on` printed. It stays on while somebody else still wants them.
        #[arg(long)]
        turn: Option<u64>,
    },
    /// The session's flows as a HAR 1.2 file (redacted; captured bodies only). Prints it, or writes `--out`.
    Har {
        /// File to write. Without it, the HAR is printed.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Share-safe: id-like path segments as {id}, no bodies.
        #[arg(long)]
        share: bool,
    },
    /// Counts per outcome and rule, rule hits, expectation results.
    Summary,
    /// Check expectations now. Exits 1 if any fail.
    Verify,
    /// Block until requests match.
    Wait {
        /// A path pattern, as in rules: `{name}` for one segment, `**` for the rest.
        #[arg(long)]
        path: String,
        /// e.g. GET.
        #[arg(long)]
        method: Option<String>,
        /// How many requests to wait for.
        #[arg(long, default_value_t = 1)]
        count: u64,
        /// Give up, with exit 1, after this long (at most 120000).
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
    },
    /// Wait until flows with a final outcome match: the fault was served by the rule you meant, not only "a request
    /// arrived" (e.g. `--rule bills-503 --status 503`, then `--outcome forwarded --status 200` for the retry).
    /// Counts from the last arm or reset. Prints the matching flow ids; exits 1 when the time runs out.
    WaitFlow {
        /// The id of the rule that handled it.
        #[arg(long)]
        rule: Option<String>,
        /// The API host.
        #[arg(long)]
        host: Option<String>,
        /// The status the app got.
        #[arg(long)]
        status: Option<u16>,
        /// e.g. served, forwarded, failed:reset, abandoned.
        #[arg(long)]
        outcome: Option<String>,
        /// A path pattern, as in rules: `{name}` for one segment, `**` for the rest.
        #[arg(long)]
        path: Option<String>,
        /// e.g. GET.
        #[arg(long)]
        method: Option<String>,
        /// Only flows after this flow id (a log position).
        #[arg(long)]
        since: Option<u64>,
        /// Only requests that started after this mark (`zesty-fault-proxy mark`, taken right before the action you're
        /// checking): a background request already in flight can't stand in for it. The number, or all that `mark` printed.
        #[arg(long, value_parser = mark)]
        after: Option<u64>,
        /// How many flows to wait for.
        #[arg(long, default_value_t = 1)]
        count: u64,
        /// Give up after this long (at most 120000).
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
    },
    /// Read this host too, from now on: its requests can fail, and its writes are blocked unless the session allows them. For the
    /// session `default` as well.
    Read {
        /// Such as `api.example.com`.
        host: String,
        /// Stop reading it instead: a write may reach the real API then, so it wants `--anyway` too.
        #[arg(long)]
        stop: bool,
        /// With `--stop`: yes, all the same.
        #[arg(long, requires = "stop")]
        anyway: bool,
    },
    /// Start a new run in the session: forget its requests and counts, keep its rules. A request still on its way counts for
    /// nothing afterwards, and a write that is still arriving or held back is not sent. A session with a saved run can't: end it.
    Reset,
    /// A mark in the session's time, to take right before an action; then `wait-flow --after MARK` counts only
    /// requests that started after it.
    Mark,
    /// Pre-flight checks: daemon, CA, this Mac's proxy and firewall, Android proxies, WireGuard endpoints.
    /// Exits 1 on any fail, and 3 when something couldn't be looked at. Reads only.
    Doctor {
        /// The checks as JSON, for a program.
        #[arg(long)]
        json: bool,
    },
    /// MCP server on stdio for AI agents (needs `zesty-fault-proxy serve` running).
    Mcp,
    /// What agents may do over MCP. Only for you to decide: they are never asked to run this.
    Agents {
        #[command(subcommand)]
        action: AgentsAction,
    },
    /// The CA: fingerprint, or export the certificate for a device.
    Ca {
        #[command(subcommand)]
        action: CaAction,
    },
}

#[derive(Subcommand)]
enum RunAction {
    /// Each saved run's id, label, verdict and time, newest first.
    List,
    /// One saved run whole: its rules, checks and flows.
    Show {
        /// The run's id, from `runs list`.
        #[arg(value_parser = run_id)]
        id: String,
    },
    /// Delete one saved run for good.
    Delete {
        /// The run's id, from `runs list`.
        #[arg(value_parser = run_id)]
        id: String,
    },
}

#[derive(Subcommand)]
enum SessionAction {
    /// Start a session. It claims the traffic of a WireGuard peer, a source IP or a port of its own; with none of them, only
    /// requests carrying `X-Fault-Session: NAME` reach it.
    New {
        /// Letters, digits, - and _.
        name: String,
        /// Claim this WireGuard peer's traffic (`wg peer list`).
        #[arg(long)]
        peer: Option<String>,
        /// Claim the traffic from this address: another machine whose proxy is set to this one.
        #[arg(long)]
        source: Option<std::net::IpAddr>,
        /// Give the session a proxy port of its own (0 = any free port): for devices that share an address, like
        /// emulators on one Mac or cloud-farm tunnels. Point the device's proxy at it.
        #[arg(long)]
        port: Option<u16>,
        /// Rules document to start with.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// A host to read, such as `api.example.com` or `*.example.com`. Repeat it for more. Its writes are blocked. A rules document
        /// has its own list, `targets`.
        #[arg(long = "target", value_name = "HOST", conflicts_with = "rules")]
        targets: Vec<String>,
        /// Seed for this session's probability limits, at most 2^53 - 1. Default: the daemon's.
        #[arg(long)]
        seed: Option<u64>,
        /// Save a private run when explicitly ended. Keep the returned run_id.
        #[arg(long)]
        save_run: bool,
        /// Label stored as written in the run (up to 80 characters).
        #[arg(long, requires = "save_run")]
        label: Option<String>,
        /// End it after this many idle seconds (no traffic, no API calls); 0 = never. Default: 1800 with only --port, which
        /// closes, else never. A device or browser still connected then carries on without this session's rules and write block: its writes
        /// reach the real API.
        #[arg(long)]
        ttl: Option<u64>,
        /// Keep redacted JSON response bodies of forwarded requests, for `fixture from-flow`.
        #[arg(long)]
        capture_bodies: bool,
        /// Stop the app caching target responses (no 304s, nothing kept), so every request reaches the rules.
        #[arg(long)]
        no_cache: bool,
    },
    /// The sessions there are now, each with its port, rules and flow count.
    List {
        /// Wait until the list is another than the one that gave MARK, then print it with its new `mark`. With any other word: at once.
        #[arg(long, value_name = "MARK")]
        news: Option<String>,
        /// With `--news`: for so many seconds at most.
        #[arg(long, value_name = "SECONDS", default_value_t = 30, requires = "news", value_parser = clap::value_parser!(u64).range(0..=3600))]
        wait: u64,
    },
    /// End sessions and print each one's final summary. Exits 1 if any expectation failed, whatever else went wrong, and 3 if a session couldn't be ended.
    End {
        /// The session's name, or several.
        #[arg(required = true)]
        names: Vec<String>,
        /// Required for a recording session. Use the run_id returned by session new.
        #[arg(long, value_parser = run_id)]
        run_id: Option<String>,
        /// Save the session's flows as a HAR file, from the same step that ends it.
        #[arg(long)]
        har: Option<PathBuf>,
        /// Make that HAR share-safe: id-like path segments as {id}, no bodies.
        #[arg(long, requires = "har")]
        share: bool,
    },
}

#[derive(Subcommand)]
enum FixtureAction {
    /// Write a flow's kept answer to a new file, and print a rules document that serves it.
    FromFlow {
        /// The flow's id, from `flows`.
        id: u64,
        /// Where to write the JSON body: a new file, never over one that is there.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum DeviceAction {
    /// Set the device's global proxy to a session's port (emulators via 10.0.2.2, USB phones via adb reverse).
    Attach {
        /// As `adb devices` lists it, e.g. emulator-5554.
        serial: String,
        /// Session whose own port to use (create it with --port 0). Without it: the main proxy port.
        #[arg(long)]
        session: Option<String>,
        /// Also add the CA to an emulator's user store (needs root; emulators only).
        #[arg(long)]
        ca: bool,
    },
    /// Put the device back as it was.
    Detach {
        /// As `adb devices` lists it.
        serial: String,
    },
    /// The devices the daemon knows, and what their traffic has shown; with no daemon, the attached ones.
    List,
}

#[derive(Subcommand)]
enum SimulatorAction {
    /// Set a PAC on the primary network service: the session's targets come here, everything else goes direct. The
    /// Mac's own apps follow it too. One session at a time.
    Attach {
        /// Switch off a proxy or PAC that something else turned on; it is put back afterwards.
        #[arg(long)]
        replace: bool,
        /// Also trust the CA's certificate in each running Simulator. `detach` leaves it there: macOS can only empty a
        /// Simulator's whole keychain.
        #[arg(long)]
        ca: bool,
    },
    /// Put the Mac's settings back as they were.
    Detach,
}

#[derive(Subcommand)]
enum WgAction {
    /// Manage peers.
    Peer {
        #[command(subcommand)]
        action: PeerAction,
    },
}

#[derive(Subcommand)]
enum PeerAction {
    /// Add a peer and print its config and QR code. A running `serve --wireguard` lets it in within a second. `endpoint` is this Mac's LAN address (port defaults to 51820).
    Add {
        /// Letters, digits, - and _: one peer per phone.
        name: String,
        /// This machine's address on the phone's network, e.g. 192.168.1.20.
        #[arg(long)]
        endpoint: String,
    },
    /// Print a peer's config and QR code again.
    Config {
        /// The peer's name.
        name: String,
        /// This machine's address on the phone's network, e.g. 192.168.1.20.
        #[arg(long)]
        endpoint: String,
    },
    /// The peers and their tunnel addresses.
    List,
    /// Remove a peer. A running daemon puts its phone out within a second, open connections too.
    Rm {
        /// The peer's name.
        name: String,
    },
}

fn label(s: &str) -> Result<String, String> {
    if s.len() > 32 || fault_proxy::sessions::check_name(s).is_err() {
        return Err("use 1 to 32 letters, digits, - or _".into());
    }
    if s == fault_proxy::start::LABEL {
        return Err("that one is for zesty-fault-proxy start: zesty-fault-proxy stop goes by it".into());
    }
    Ok(s.into())
}

/// A mark: its number, or the JSON `zesty-fault-proxy mark` prints.
fn mark(s: &str) -> Result<u64, String> {
    let v: Value = serde_json::from_str(s).unwrap_or_default();
    v.as_u64().or_else(|| v["mark"].as_u64()).ok_or_else(|| "use what `zesty-fault-proxy mark` printed, or the number in it".into())
}

fn run_id(s: &str) -> Result<String, String> {
    if fault_proxy::runs::valid_id(s) { Ok(s.into()) } else { Err("use the 32 hex digits session new printed".into()) }
}

fn endpoint(s: &str) -> Result<SocketAddr> {
    let a = match s.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => SocketAddr::new(s.parse().map_err(|_| Usage(format!("not an IP address: {s}")))?, 51820),
    };
    anyhow::ensure!(a.port() != 0, Usage(format!("{s}: port 0 can't be reached; leave the port out for 51820")));
    Ok(a)
}

fn show_peer(dir: &std::path::Path, peer: &fault_proxy::wireguard::PeerFile, endpoint: SocketAddr) -> Result<()> {
    use fault_proxy::wireguard;
    let server = boringtun::x25519::PublicKey::from(&wireguard::server_secret(dir)?);
    let config = wireguard::client_config(peer, &server, endpoint);
    let qr = qrcode::QrCode::new(config.as_bytes())?.render::<qrcode::render::unicode::Dense1x2>().quiet_zone(true).build();
    let file = dir.join("wireguard").join(format!("{}.conf", peer.name));
    fault_proxy::private::write(&file, &config)?;
    println!("{qr}
Peer {} ({}): scan in the WireGuard app, or import {}
The QR code and file hold this phone's private key; don't share them.", peer.name, peer.address, file.display());
    Ok(())
}

#[derive(Subcommand)]
enum RulesAction {
    /// What is armed in the session, in the order it is tried: what each rule still does, who armed it and how often it was used.
    /// Undo one with `zesty-fault-proxy disarm ID`.
    Armed {
        /// As JSON: `{rules: [{id, says, by?, hits, spent?, if_undone?, ...}], if_all_undone?}`, as `GET /v1/sessions/S` has them.
        #[arg(long)]
        json: bool,
    },
    /// Which rule would handle a request, and why the others don't: target, write policy, each rule's verdict.
    /// e.g. `zesty-fault-proxy rules explain app.yaml GET https://api.example.com/v2/bills/42`
    /// With a daemon: `rules explain --flow 42` asks what the rules armed now would do with a request already seen.
    Explain {
        /// Rules document (YAML or JSON).
        #[arg(required_unless_present = "flow")]
        file: Option<PathBuf>,
        /// e.g. GET.
        #[arg(required_unless_present = "flow")]
        method: Option<String>,
        /// The whole address, with `https://`.
        #[arg(required_unless_present = "flow")]
        url: Option<String>,
        /// A flow of the session (its id, from `flows`), judged by the session's own rules and counts.
        #[arg(long, conflicts_with_all = ["file", "method", "url", "headers", "body"])]
        flow: Option<u64>,
        /// A request header, `Name: value` (repeatable).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// A JSON request body.
        #[arg(long)]
        body: Option<String>,
    },
}

#[derive(Subcommand)]
enum AgentsAction {
    /// Whether agents may start sessions whose writes reach the real API: a payment in such a test is real. Off until you turn it on.
    /// Sessions that run keep what they have.
    AllowWrites {
        /// Without it: how it stands.
        #[arg(value_parser = ["on", "off"])]
        to: Option<String>,
    },
    /// Whether agents may read the values in the app's answers. They leave this computer with it, for whoever runs the agent. Off until you
    /// turn it on: then agents see the names of the fields and how long each is.
    ReadAnswers {
        /// Without it: how it stands.
        #[arg(value_parser = ["on", "off"])]
        to: Option<String>,
    },
    /// Whether agents may make the line of a phone bad, in a session that they made for it. The whole phone has that line: what its other apps
    /// send again can arrive twice, such as a payment. Off until you turn it on; turned off, a line that an agent made bad is over.
    SlowPhones {
        /// Without it: how it stands.
        #[arg(value_parser = ["on", "off"])]
        to: Option<String>,
    },
}

#[derive(Subcommand)]
enum CaAction {
    /// Print the CA certificate's SHA-256 fingerprint and file location.
    Show,
    /// Write the CA certificate to a file: DER (for phones), or PEM with --pem (for curl, Node, Python). Never the key.
    Export {
        /// A new file (an existing one is never overwritten).
        out: PathBuf,
        /// As text, for curl, Node or Python.
        #[arg(long)]
        pem: bool,
    },
}

/// Takes something away that may keep a write in. Unless it was allowed with `--anyway`, the daemon refuses that before it does anything.
async fn undo(c: &Client, path: &str, mut query: Vec<String>, anyway: bool) -> Result<()> {
    if !anyway {
        query.push("if_safe=1".into());
    }
    let q = if query.is_empty() { String::new() } else { format!("?{}", query.join("&")) };
    let undone = c.ok("DELETE", &format!("{path}{q}"), None).await.map_err(|e| {
        let said = if e.is::<client::Refused>() { e.to_string() } else { String::new() };
        if said.ends_with(fault_proxy::engine::UNDONE) {
            anyhow::anyhow!("nothing was undone: a write may reach the real API then. To do it all the same, add --anyway")
        } else if said.starts_with("400") && said.contains("if_safe") {
            anyhow::anyhow!("nothing was undone: the daemon is older than this command and can't tell beforehand whether a write may reach the real API then. Restart it, or do it all the same with --anyway")
        } else {
            e
        }
    })?;
    disarmed(&undone);
    client::says_what_gets_out(&undone)
}

/// The reply of a disarm, or of a host added or taken away. What it lets out, and what else to know, is said beside it, where a person looks.
fn disarmed(r: &Value) {
    print(r);
    if let Some(note) = r["note"].as_str() {
        eprintln!("WARNING: {note}");
    }
    for w in r["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        eprintln!("WARNING: {w}");
    }
}

/// A rule as `rules armed` shows it. What others wrote (an id, a path, a name) can't move the cursor.
fn armed_line(r: &Value) -> String {
    let by = r["by"].as_str().map(|b| format!(", by {b}")).unwrap_or_default() + if r["agent"] == true { ", an agent" } else { "" };
    let used = match r["hits"].as_u64().unwrap_or_default() {
        0 => "not used yet".into(),
        1 => "used once".into(),
        n => format!("used {n} times"),
    };
    let real = r["if_undone"].as_str().map(|why| format!("  {why}")).unwrap_or_default();
    format!("{}  ({}{by}, {used}){real}", r["says"].as_str().unwrap_or("this daemon doesn't say what it does"), text(&r["id"])).chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

/// Undo the Simulator's route: through the daemon that holds it, or here when none does (it crashed).
async fn undo_simulator(dir: &std::path::Path) -> Result<Option<simulator::Undone>> {
    let Some(j) = simulator::journal(dir)? else { return Ok(None) };
    if let Some(u) = simulator::recover(dir, std::time::Duration::ZERO)? {
        return Ok(Some(u));
    }
    let mut c = Client::from_env(dir)?;
    // The daemon that holds it, whatever port it listens on: the PAC is served from there.
    c.addr = j.pac.strip_prefix("http://").and_then(|r| r.split('/').next()).context("the journal's PAC address")?.parse()?;
    match c.read("DELETE", "/v1/simulator", None).await {
        Ok((200, v)) => Ok(Some(serde_json::from_value(v)?)),
        Ok((status, v)) => anyhow::bail!("{status}: {}", text(&v["detail"])),
        // Nobody there: the lock was only taken for a moment (a new daemon checking it, or a killed one's last command).
        Err(e) => match simulator::recover(dir, std::time::Duration::from_secs(3))? {
            None if simulator::journal(dir)?.is_some() => Err(e),
            undone => Ok(undone),
        },
    }
}

fn undone(u: &simulator::Undone) -> String {
    format!("{}: settings put back{}", u.service, u.notes.iter().map(|n| format!("\n  {n}")).collect::<String>())
}

/// Which exit code to keep when ending sessions: a failed expectation, whatever else went wrong. With its session gone,
/// nothing else would show it.
fn worse(a: i32, b: i32) -> i32 {
    if [a, b].contains(&SAID_NO) { SAID_NO } else { a.max(b) }
}

/// End session `name` and print its summary. The exit code: whether an expectation failed, or its run or HAR could not be saved.
async fn end_session(c: &Client, name: &str, har: Option<&std::path::Path>, share: bool, run_id: Option<&str>) -> Result<i32> {
    // The HAR comes back with the end itself, from the same flow log as the summary. It is staged first
    // (a bad path fails while the session still exists) and only a complete file replaces one at the path.
    let staged = har.map(|p| client::Staged::stage(p, true).with_context(|| format!("{} (the session was not ended)", p.display()))).transpose()?;
    if share && !client::supports(c, "har_share").await? {
        anyhow::bail!("this daemon can't make a share-safe HAR (it is older than this CLI); the session was not ended");
    }
    let query = client::query(&[
        ("har", staged.is_some().then(|| "1".into())),
        ("share", share.then(|| "1".into())),
        ("run_id", run_id.map(str::to_string)),
    ]);
    let mut v = c.ok("DELETE", &format!("/v1/sessions/{name}?{query}"), None).await?;
    let doc = v.as_object_mut().and_then(|o| o.shift_remove("har"));
    if !client::is_end_summary(&v, name) {
        // Not echoed: a malformed reply can hold evidence (a partial HAR).
        anyhow::bail!("the daemon's reply is not the summary of session {name}, so the outcome is unknown (the session may have ended)");
    }
    let mut summary = client::summary_fields(&v);
    let mut code = if v["expectations"].as_array().is_some_and(|e| e.iter().any(|x| x["passed"] == false)) { SAID_NO } else { 0 };
    if run_id.is_some() {
        summary["run"] = v["run"].take();
        if summary["run"]["state"] != "saved" {
            code = worse(code, COULD_NOT);
        }
    }
    print(&summary);
    for said in [&v["note"], &v["unchecked"]].into_iter().filter_map(Value::as_str) {
        eprintln!("{}", fault_proxy::says::plain(said));
    }
    client::nothing_seen(&summary).iter().for_each(|w| eprintln!("{w}"));
    if let (Some(path), Some(staged)) = (har, staged) {
        match staged.publish_har(doc.as_ref(), share) {
            Ok(entries) => eprintln!("{entries} entries -> {}", path.display()),
            Err(why) => {
                eprintln!("{} was not written: {why}", path.display());
                code = worse(code, COULD_NOT);
            }
        }
    }
    Ok(code)
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or("?")
}

/// A rules file for the daemon. It gets JSON, so what only the file shows is said here.
fn read_rules(file: &std::path::Path) -> Result<String> {
    let (document, warnings) = client::read_document(file)?;
    for w in warnings {
        eprintln!("WARNING: {}: {w}", file.display());
    }
    Ok(document)
}

/// A rules document that only names the hosts to read.
fn reading(targets: &[String]) -> String {
    json!({"version": 1, "targets": targets}).to_string()
}

/// What a fault does, in the daemon's words, and what to know about it.
fn tell(v: &Value) {
    println!("{}", v["note"].as_str().unwrap_or_default());
    if let (Some(count), Some(of @ 1..)) = (v["matching"]["count"].as_u64(), v["matching"]["of"].as_u64()) {
        println!("{count} of the newest {of} requests would have matched.");
    }
    for w in v["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str) {
        eprintln!("WARNING: {w}");
    }
}

/// Where the proxy listens, and who that lets in.
fn listens(proxy: SocketAddr) -> String {
    let open = if proxy.ip().is_loopback() { "" } else { "\n           Open to the network: anybody on it can send traffic through this machine. There is no password." };
    format!("{proxy} (HTTP CONNECT){open}")
}

fn yes(question: &str) -> Result<bool> {
    eprint!("{question} [y/N] ");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

#[cfg(not(windows))]
fn main() {
    begin();
}

/// Windows gives the first thread 1 MB of stack, and that is too little to read the command line in a debug build; a release build was seen to
/// do with it. So it all happens on one with 8 MB, as macOS and Linux give the first.
#[cfg(windows)]
fn main() {
    let all = std::thread::Builder::new().name("main".into()).stack_size(8 << 20).spawn(begin);
    if all.map_or(true, |t| t.join().is_err()) {
        std::process::exit(101); // it has said why: as a panic on the first thread ends
    }
}

#[tokio::main]
async fn begin() {
    let mut command = Cli::command();
    if std::env::args_os().next().is_some_and(|called| std::path::Path::new(&called).file_name() == Some(OLD_NAME.as_ref())) {
        eprintln!("{OLD_NAME} is called zesty-fault-proxy now. This name works until 0.8");
        command = command.name(OLD_NAME); // for --version: scripts compare what it prints
    }
    let cli = Cli::from_arg_matches(&command.get_matches()).unwrap_or_else(|e| e.exit());
    if let Err(e) = run(cli).await {
        eprintln!("Error: {e:?}");
        std::process::exit(match e.downcast_ref::<client::Refused>().map(|r| r.status) {
            Some(408) => SAID_NO, // a wait ran out
            Some(400) => WRONGLY_ASKED,
            None if e.is::<Usage>() => WRONGLY_ASKED,
            _ => COULD_NOT,
        });
    }
}

async fn run(cli: Cli) -> Result<()> {
    // Every session name the CLI sends ends up in a URL: refuse anything the daemon wouldn't accept, up front.
    let named: Vec<&str> = match &cli.command {
        Command::Session { action: SessionAction::New { name, .. } } => vec![name],
        Command::Session { action: SessionAction::End { names, .. } } => names.iter().map(String::as_str).collect(),
        Command::Device { action: DeviceAction::Attach { session, .. } } => session.iter().map(String::as_str).collect(),
        _ => vec![],
    };
    for name in std::iter::once(cli.session.as_str()).chain(named) {
        fault_proxy::sessions::check_name(name).map_err(Usage)?;
    }
    let dir = client::config_dir();
    let session = format!("/v1/sessions/{}", cli.session);
    match cli.command {
        Command::Start { options } => {
            let said = fault_proxy::start::start(&dir, client::control_address()?, &options.given()).await?;
            if !said.out.is_empty() {
                println!("{}", said.out);
            }
            said.warn.iter().for_each(|w| eprintln!("{w}"));
            if !said.done {
                std::process::exit(COULD_NOT);
            }
            Ok(())
        }
        Command::Stop { anyway } => {
            println!("{}", fault_proxy::start::stop(&dir, client::control_address()?, anyway).await?);
            Ok(())
        }
        Command::Serve { options, control_port, started_by, background } => {
            let ServeOptions { bind, port, rules: rules_file, targets, seed, wireguard, wg_port, upstream_proxy, upstream_ca } = options;
            let (bind, port, seed, wg_port) = (bind.unwrap_or_else(|| "127.0.0.1".into()), port.unwrap_or(8899), seed.unwrap_or(1), wg_port.unwrap_or(51820));
            let files = dir.join(fault_proxy::start::FILES);
            if background {
                fault_proxy::private::folder(&files).with_context(|| format!("create {}", files.display()))?;
            }
            let upstream_ca = match upstream_ca {
                Some(f) => {
                    let pem = std::fs::read_to_string(&f).with_context(|| format!("read {}", f.display()))?;
                    Some(fault_proxy::ca::pem_certificate_der(&pem).with_context(|| format!("{}: no certificate", f.display()))?)
                }
                None => None,
            };
            if let Some(up) = &upstream_proxy {
                fault_proxy::upstream::check_address(up).map_err(|e| Usage(e.to_string()))?;
            }
            let base = ProxyConfig {
                bind: bind.parse().map_err(|_| Usage(format!("--bind {bind}: not an IP address")))?,
                upstream_proxy,
                upstream_ca,
                wireguard_port: wireguard.then_some(wg_port),
                started_by: if background { fault_proxy::start::LABEL.into() } else { started_by },
                rules_dir: if background { files } else { PathBuf::from(".") },
                config_dir: dir.clone(),
                ..Default::default()
            };
            std::panic::set_hook(Box::new(log::panicked));
            let ended = {
                let _last = log::LastLines;
                let ended = serve(&dir, base, (port, control_port), rules_file, &targets, seed, wireguard.then_some(wg_port)).await;
                if let Err(e) = &ended {
                    log::err(format!("Error: {e:?}"));
                }
                ended
            };
            if ended.is_err() {
                std::process::exit(COULD_NOT); // returned, it would be printed by Rust, which waits for the reader
            }
            Ok(())
        }
        Command::Doctor { json } => {
            let client = Client::from_env(&dir);
            let checks = fault_proxy::doctor::run(&dir, client.as_ref(), &std::env::current_exe()?).await;
            if json {
                print(&fault_proxy::doctor::as_json(checks.clone()));
            } else {
                for c in &checks {
                    let mark = match c.status {
                        _ if c.unknown => "?   ",
                        fault_proxy::doctor::Status::Ok => "ok  ",
                        fault_proxy::doctor::Status::Warn => "warn",
                        fault_proxy::doctor::Status::Fail => "FAIL",
                    };
                    println!("{mark}  {:<22} {}", c.name, c.problem.as_ref().unwrap_or(&c.detail));
                    if c.problem.is_some() {
                        println!("      {:<22} why: {}", "", c.detail);
                    }
                    if let Some(fix) = &c.fix {
                        println!("      {:<22} fix: {fix}", "");
                    }
                }
            }
            if fault_proxy::doctor::worst(&checks) == fault_proxy::doctor::Status::Fail {
                std::process::exit(SAID_NO);
            }
            // Not "all is well" either.
            if checks.iter().any(|c| c.unknown) {
                std::process::exit(COULD_NOT);
            }
            Ok(())
        }
        Command::Device { action } => {
            use fault_proxy::{device, devices};
            match action {
                DeviceAction::Attach { serial, session: name, ca } => {
                    let c = Client::from_env(&dir)?;
                    // `default` has no port of its own: it is the main proxy port (the global --session flag fills
                    // this one with `default` when it is left out).
                    let port = match name.as_deref().filter(|s| *s != fault_proxy::sessions::DEFAULT) {
                        Some(s) => {
                            let all = c.ok("GET", "/v1/sessions", None).await?;
                            let one = client::list(&all, "sessions", "which sessions there are")?.iter().find(|x| x["name"] == s).with_context(|| format!("no session {s}"))?;
                            let unknown = || format!("which port session {s} has isn't known: the daemon doesn't say");
                            // Without one, zesty leaves it out.
                            let port = one["client"].as_object().with_context(unknown)?.get("port").with_context(|| format!("session {s} has no port of its own: zesty-fault-proxy session new {s} --port 0"))?;
                            port.as_u64().and_then(|p| u16::try_from(p).ok()).with_context(unknown)?
                        }
                        None => c.ok("GET", "/v1/health", None).await?["proxy"]
                            .as_str()
                            .and_then(|p| p.rsplit(':').next())
                            .and_then(|p| p.parse().ok())
                            .ok_or_else(|| anyhow::anyhow!("couldn't read the proxy port"))?,
                    };
                    let pem = if ca { Some(std::fs::read_to_string(dir.join("ca.pem")).context("read the CA")?) } else { None };
                    let e = device::attach(&dir, &serial, port, pem.as_deref())?;
                    let named = if fault_proxy::doctor::pasteable(&serial) { serial.clone() } else { fault_proxy::flows::for_shell(&serial) };
                    let dashes = if serial.starts_with('-') { "-- " } else { "" };
                    println!("{serial}: proxy {} (was {:?}){}{}  — undo: zesty-fault-proxy device detach {dashes}{named}", e.proxy, e.previous_proxy,
                        e.reverse_port.map_or(String::new(), |p| format!(", adb reverse tcp:{p}")),
                        if e.ca_file.is_some() { ", CA in the user store" } else { "" });
                }
                DeviceAction::Detach { serial } => {
                    let (e, note) = device::detach(&dir, &serial)?;
                    println!("{serial}: proxy back to {}", device::previous_setting(&e.previous_proxy));
                    if let Some(note) = note {
                        // Undone, but a person should look: exit 1 so an unattended run notices.
                        eprintln!("{serial}: {note}");
                        std::process::exit(1);
                    }
                }
                DeviceAction::List => print(&match Client::from_env(&dir) {
                    // No daemon: what is attached is still known.
                    Ok(c) => match c.ok("GET", "/v1/devices", None).await {
                        Err(e) if client::nobody_there(&e) => json!(devices::DevicesReply { devices: devices::attached(&dir)? }),
                        said => said?,
                    },
                    Err(_) => json!(devices::DevicesReply { devices: devices::attached(&dir)? }),
                }),
            }
            Ok(())
        }
        Command::Simulator { action: SimulatorAction::Attach { replace, ca } } => {
            let c = Client::from_env(&dir)?;
            // First: when no Simulator takes it, the Mac's settings are left alone.
            if ca {
                let (trusted, refused) = simulator::trust(&std::fs::read_to_string(dir.join("ca.pem")).context("read the CA")?)?;
                println!("Certificate trusted in {}. detach leaves it there: macOS can only empty a Simulator's whole keychain (xcrun simctl keychain UDID reset).", trusted.join(", "));
                for w in refused {
                    eprintln!("WARNING: {w}");
                }
            }
            let r = c.ok("POST", "/v1/simulator", Some(&json!({"session": cli.session, "replace": replace}).to_string())).await?;
            let hosts: Vec<&str> = client::list(&r, "hosts", "which hosts go through the PAC")?.iter().filter_map(Value::as_str).collect();
            let (Some(service), Some(proxy)) = (r["service"].as_str(), r["proxy"].as_str()) else { anyhow::bail!("where the PAC is on isn't known: the daemon doesn't say. zesty-fault-proxy doctor looks") };
            println!("{}: PAC on, {} → {} (session {})  — undo: zesty-fault-proxy simulator detach", service, hosts.join(", "), proxy, cli.session);
            println!("This Mac's own apps follow it too. If the daemon dies, macOS sends these hosts straight to the real API: no faults, and NO WRITE BLOCK. Stop the app under test if that happens. It stays on {service}: after a network change, detach and attach again.");
            println!("Before you trust a test, see one request of the app in `zesty-fault-proxy --session {} flows`: Safari, and perhaps web views, can skip the PAC over HTTP/3.", cli.session);
            for w in r["warnings"].as_array().into_iter().flatten() {
                eprintln!("WARNING: {}", text(w));
            }
            Ok(())
        }
        Command::Simulator { action: SimulatorAction::Detach } => {
            match undo_simulator(&dir).await? {
                Some(u) => println!("{}", undone(&u)),
                None => anyhow::bail!("the Simulator is not attached"),
            }
            Ok(())
        }
        Command::Fixture { action: FixtureAction::FromFlow { id, out } } => {
            let c = Client::from_env(&dir)?;
            // Staged first: a file already there may hold an edit.
            let staged = client::Staged::stage(&out, false).with_context(|| format!("{}", out.display()))?;
            let cap = c.ok("GET", &format!("{session}/flows/{id}/body"), None).await?;
            anyhow::ensure!(cap.get("body").is_some(), "the daemon's answer has no body for flow {id}");
            let redacted = client::list(&cap, "redacted", "what was hidden in it")?;
            staged.publish(&(serde_json::to_string_pretty(&cap["body"])? + "\n")).with_context(|| format!("write {}", out.display()))?;
            let redacted: Vec<&str> = redacted.iter().filter_map(Value::as_str).collect();
            // A rules file finds its fixtures under its own folder only.
            let below = out.components().all(|c| matches!(c, std::path::Component::Normal(_)));
            let (folder, fixture) = if below { ("this folder".into(), out.clone()) } else {
                (out.parent().unwrap_or(&out).display().to_string(), out.file_name().map(PathBuf::from).unwrap_or_default())
            };
            // In a pattern, `{id}` would mean itself.
            let (path, any) = match cap["path"].as_str().and_then(|p| fault_proxy::change::literal(p, |_| false)) {
                Some(pattern) => (format!("path_regex: {}", Value::String(pattern)), "[^/]+"),
                None => (format!("path: {}", cap["path"]), "{id}"),
            };
            println!(
                "# {} written{}\n# Save these rules in {folder}: body_file is looked up from there.\n# The match holds the real host and path: put {any} in place of an id before arming this in a session you save.\nversion: 1\ntargets: [{}]\nrules:\n  - id: fixture-{id}\n    match: {{ host: {}, method: {}, {path} }}\n    respond: {{ status: {}, body_file: {} }}",
                out.display(),
                if redacted.is_empty() { String::new() } else { format!("; redacted: {}", redacted.join(", ")) },
                // JSON strings are valid YAML, quoted and escaped whatever the path holds.
                cap["host"],
                cap["host"],
                cap["method"],
                cap["status"],
                Value::String(fixture.display().to_string())
            );
            Ok(())
        }
        Command::Restore => {
            // The Mac first: a device may take long to answer.
            let simulator = undo_simulator(&dir).await;
            let none = matches!(simulator, Ok(None));
            let mut code = 0;
            match simulator {
                Ok(None) => {}
                Ok(Some(u)) => println!("{}", undone(&u)),
                Err(e) => { code = COULD_NOT; println!("Simulator route: NOT restored ({e:#})") }
            }
            let report = fault_proxy::device::restore(&dir);
            for (serial, r) in &report {
                match r {
                    Ok(None) => println!("{serial}: restored"),
                    Ok(Some(note)) => { code = code.max(SAID_NO); println!("{serial}: restored, but {note}") }
                    Err(e) => { code = COULD_NOT; println!("{serial}: NOT restored ({e:#})") }
                }
            }
            if report.is_empty() && none { println!("nothing to restore"); }
            if code != 0 { std::process::exit(code); }
            Ok(())
        }
        Command::Runs { action } => {
            let c = Client::from_env(&dir)?;
            let (method, path) = match action {
                RunAction::List => ("GET", "/v1/runs".to_string()),
                RunAction::Show { id } => ("GET", format!("/v1/runs/{id}")),
                RunAction::Delete { id } => ("DELETE", format!("/v1/runs/{id}")),
            };
            print(&c.ok(method, &path, None).await?);
            Ok(())
        }
        Command::Session { action } => {
            let c = Client::from_env(&dir)?.named("rules file");
            match action {
                SessionAction::New { name, peer, source, port, rules: file, targets, seed, ttl, capture_bodies, no_cache, save_run, label } => {
                    anyhow::ensure!(!save_run || client::supports(&c, "saved_runs_v1").await?, "daemon does not support saved runs");
                    let document = match file {
                        Some(f) => {
                            let document = read_rules(&f)?;
                            if let Some(w) = rules::parse(&document).ok().and_then(|d| d.lets_through()) {
                                eprintln!("WARNING: {} {w}", f.display());
                            }
                            document
                        }
                        None => reading(&targets),
                    };
                    let body = json!({"name": name, "save_run": save_run, "label": label, "client": {"wireguard_peer": peer, "source": source, "port": port}, "seed": seed, "document": document, "ttl_secs": ttl, "capture_bodies": capture_bodies, "no_cache": no_cache});
                    let v = c.ok("POST", "/v1/sessions", Some(&body.to_string())).await?;
                    anyhow::ensure!(v["name"].is_string(), "whether the session was made isn't known: the daemon doesn't say. session list shows it");
                    print(&v);
                }
                SessionAction::List { news: None, .. } => print(&c.ok("GET", "/v1/sessions", None).await?),
                SessionAction::List { news: Some(seen), wait } => {
                    let until = Instant::now() + Duration::from_secs(wait);
                    loop {
                        // Each look has a limit of its own: a zesty that hangs must not pass for one without news.
                        let mut list = tokio::time::timeout(Duration::from_secs(2), c.ok("GET", "/v1/sessions", None)).await.context("zesty-fault-proxy gave no answer for 2 seconds")??;
                        client::list(&list, "sessions", "which sessions there are")?;
                        let mark = client::mark_of(&list);
                        if mark != seen || Instant::now() >= until {
                            list["mark"] = mark.into();
                            print(&list);
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(500).min(until.saturating_duration_since(Instant::now()))).await;
                    }
                }
                SessionAction::End { names, har, share, run_id } => {
                    if names.len() > 1 && (har.is_some() || run_id.is_some()) {
                        use clap::CommandFactory as _;
                        Cli::command().error(clap::error::ErrorKind::ArgumentConflict, "--har and --run-id are for one session at a time").exit();
                    }
                    let mut code = 0;
                    for name in &names {
                        // One that can't be ended doesn't keep the others open.
                        code = worse(code, end_session(&c, name, har.as_deref(), share, run_id.as_deref()).await.unwrap_or_else(|e| {
                            eprintln!("Error: {e:?}");
                            COULD_NOT
                        }));
                    }
                    if code != 0 {
                        std::process::exit(code);
                    }
                }
            }
            Ok(())
        }
        Command::Wg { action: WgAction::Peer { action } } => {
            use fault_proxy::wireguard;
            match action {
                PeerAction::Add { name, endpoint: e } => {
                    // The endpoint first: a typo must not leave a peer behind that blocks the corrected retry.
                    let at = endpoint(&e)?;
                    wireguard::check_name(&name).map_err(Usage)?;
                    show_peer(&dir, &wireguard::add_peer(&dir, &name)?, at)?
                }
                PeerAction::Config { name, endpoint: e } => {
                    let peer = wireguard::list_peers(&dir)?.into_iter().find(|p| p.name == name).with_context(|| format!("no peer {name}"))?;
                    show_peer(&dir, &peer, endpoint(&e)?)?;
                }
                PeerAction::List => {
                    for p in wireguard::list_peers(&dir)? {
                        println!("{:<20} {}", p.name, p.address);
                    }
                }
                PeerAction::Rm { name } if wireguard::remove_peer(&dir, &name)? => {
                    println!("removed: a running daemon puts it out within a second");
                    // Without a daemon there is no session.
                    let Ok(c) = Client::from_env(&dir) else { return Ok(()) };
                    let sessions = match c.ok("GET", "/v1/sessions", None).await {
                        Err(e) if client::nobody_there(&e) => return Ok(()),
                        said => said.with_context(|| format!("whether a session stays, whose allow_writes a new phone called {name} would get, isn't known"))?,
                    };
                    for s in client::list(&sessions, "sessions", &format!("whether a session stays, whose allow_writes a new phone called {name} would get,"))?.iter().filter(|s| s["client"]["wireguard_peer"] == name.as_str()) {
                        let s = text(&s["name"]);
                        println!("Session {s} stays, and so do its allow_writes: a new phone called {name} gets them. End it with: zesty-fault-proxy session end {s}");
                    }
                }
                PeerAction::Rm { .. } => println!("no such peer"),
            }
            Ok(())
        }
        Command::Rules { action: RulesAction::Armed { json } } => {
            let s = Client::from_env(&dir)?.ok("GET", &session, None).await?;
            let rules = client::list(&s, "rules", "which rules are armed")?;
            if json {
                let mut all = json!({"rules": rules});
                if let Some(why) = s.get("if_all_undone") {
                    all["if_all_undone"] = why.clone();
                }
                print(&all);
                return Ok(());
            }
            rules.iter().for_each(|r| println!("{}", armed_line(r)));
            if rules.is_empty() {
                eprintln!("nothing is armed in session {}", cli.session);
            }
            Ok(())
        }
        Command::Rules { action: RulesAction::Explain { flow: Some(id), .. } } => {
            print(&Client::from_env(&dir)?.ok("GET", &format!("{session}/flows/{id}/explain"), None).await?);
            Ok(())
        }
        Command::Rules { action: RulesAction::Explain { file, method, url, headers, body, flow: None } } => {
            let (Some(file), Some(method), Some(url)) = (file, method, url) else { anyhow::bail!("needs FILE METHOD URL, or --flow ID") };
            let doc = rules::parse(&read_rules(&file)?).map_err(|e| anyhow::anyhow!("{}: {e}", file.display()))?;
            print(&fault_proxy::engine::explain_request(&doc, &method, &url, &headers, body.as_deref()).map_err(Usage)?);
            Ok(())
        }
        Command::Lint { file } => {
            std::fs::read(&file).with_context(|| format!("read {}", file.display()))?;
            // The same reading as arm and session new: fixtures included, so a missing one fails here first.
            let text = read_rules(&file).unwrap_or_else(|e| {
                eprintln!("{e:#}");
                std::process::exit(SAID_NO)
            });
            match rules::parse(&text) {
                Ok(doc) => {
                    println!("{}: valid, {} rules, {} expectations", file.display(), doc.rules.len(), doc.expect.len());
                    fault_proxy::engine::Engine::file_warnings(&doc).iter().for_each(|w| eprintln!("warning: {w}"));
                    Ok(())
                }
                Err(e) => {
                    eprintln!("{}:\n{e}", file.display());
                    std::process::exit(SAID_NO);
                }
            }
        }
        Command::Agents { action } => {
            let (may, to, what) = match action {
                AgentsAction::AllowWrites { to } => (May::AllowWrites, to, "let writes through to the real API"),
                AgentsAction::ReadAnswers { to } => (May::ReadAnswers, to, "read the values in the app's answers"),
                AgentsAction::SlowPhones { to } => (May::SlowPhones, to, "make a phone's line bad"),
            };
            if let Some(to) = to {
                may.set(&dir, to == "on")?;
            }
            println!("Agents may {}{what}.", if may.is_on(&dir)? { "" } else { "not " });
            if may == May::SlowPhones && may.is_on(&dir)? {
                println!("When one does:"); // nobody is asked again then, so it is said here
                fault_proxy::network::HEED.iter().for_each(|h| println!("{h}"));
            }
            Ok(())
        }
        Command::Ca { action } => {
            let ca = Ca::load_or_create(&dir.join("ca.pem"))?;
            match action {
                CaAction::Show => println!("{}\nsha256 {}", dir.join("ca.pem").display(), control::fingerprint(ca.cert_der())),
                CaAction::Export { out, pem } => {
                    let bytes = if pem { fault_proxy::ca::der_to_pem(ca.cert_der()).into_bytes() } else { ca.cert_der().to_vec() };
                    // A new file only: never over an existing one (the CA's own ca.pem, or a link to it, holds the key).
                    use std::io::Write as _;
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&out)
                        .and_then(|mut f| f.write_all(&bytes))
                        .with_context(|| format!("{}: choose a new file name (an existing file is never overwritten)", out.display()))?;
                    println!("wrote {} (sha256 {})", out.display(), control::fingerprint(ca.cert_der()));
                }
            }
            Ok(())
        }
        Command::Mcp => {
            use rmcp::ServiceExt as _;
            let server = fault_proxy::mcp::FaultProxyMcp::of_folder(dir, &cli.session)?;
            server.serve(rmcp::transport::stdio()).await?.waiting().await?;
            Ok(())
        }
        command => {
            let by = match &command {
                Command::Arm { by: Some(name), .. } | Command::Fail { by: Some(name), .. } => name.clone(),
                Command::Arm { .. } => "rules file".into(),
                _ => "command line".into(),
            };
            let c = Client::from_env(&dir)?.named(by);
            match command {
                Command::Status => {
                    let health = c.ok("GET", "/v1/health", None).await?;
                    let summary = c.ok("GET", &format!("{session}/summary"), None).await?;
                    print(&json!({"health": health, "summary": summary}));
                }
                Command::Arm { file, .. } => {
                    let text = read_rules(&file)?;
                    print(&c.ok("POST", &format!("{session}/scenarios"), Some(&text)).await?);
                }
                Command::Fail { words, method, host, times, until_undone, then_real, id, print: only_print, json: as_json, .. } => {
                    let mut ask = fault_proxy::fail::words(&words).map_err(Usage)?;
                    if let Some(m) = method {
                        anyhow::ensure!(ask.insert("method".into(), json!(m)).is_none(), Usage(format!("{m}: a second method")));
                    }
                    anyhow::ensure!(client::supports(&c, "fail").await?, "the running daemon doesn't know fail (it is older than this command): restart zesty-fault-proxy serve");
                    for (key, value) in [("host", json!(host)), ("times", json!(times)), ("until_undone", json!(until_undone)), ("then_real", json!(then_real)), ("id", json!(id)), ("arm", json!(!only_print))] {
                        ask.insert(key.into(), value);
                    }
                    let path = format!("{session}/fail");
                    let send = async |ask: &serde_json::Map<String, Value>| c.read("POST", &path, Some(&json!(ask).to_string())).await;
                    let (mut status, mut v) = send(&ask).await?;
                    // What is missing may be guessed, but only a person can say yes to that.
                    let mut told = false;
                    let asked = std::io::IsTerminal::is_terminal(&std::io::stdin()) && std::io::IsTerminal::is_terminal(&std::io::stderr());
                    if status == 422 && asked && !as_json {
                        let mut look = ask.clone();
                        look.insert("guess".into(), json!(true));
                        look.insert("arm".into(), json!(false));
                        if let (200, seen) = send(&look).await? {
                            tell(&seen);
                            told = true;
                            if !yes("Is that right?")? {
                                anyhow::bail!("nothing was armed");
                            }
                            ask.extend(seen["guessed"].as_object().cloned().unwrap_or_default());
                            (status, v) = send(&ask).await?;
                        }
                    }
                    if !(200..300).contains(&status) {
                        // Its fields by the names they have here.
                        let why = v["detail"].as_str().unwrap_or("the daemon refused it").replace("then_real", "--then-real").replace("until_undone", "--until-undone");
                        anyhow::ensure!(status != 422, Usage(why));
                        anyhow::bail!(why);
                    }
                    if only_print {
                        print(&json!({"version": 1, "targets": [v["rule"]["match"]["host"]], "rules": [v["rule"]]}));
                        return Ok(());
                    }
                    let (Some(armed), Some(_)) = (v["id"].as_str(), v["note"].as_str()) else { anyhow::bail!("what was armed isn't known: the daemon doesn't say. zesty-fault-proxy rules armed shows it") };
                    if as_json {
                        print(&v);
                    } else {
                        if !told {
                            tell(&v);
                        }
                        let own = if cli.session == SESSION { String::new() } else { format!("--session {} ", cli.session) };
                        println!("Undo: zesty-fault-proxy {own}disarm {armed}");
                    }
                }
                Command::Disarm { id: Some(id), arm, anyway, .. } => {
                    anyhow::ensure!(rules::valid_id(&id), Usage(format!("{id:?} is not a rule id")));
                    undo(&c, &format!("{session}/rules/{id}"), arm.iter().map(|n| format!("arm={n}")).collect(), anyway).await?;
                }
                Command::Disarm { check: Some(name), .. } => print(&c.ok("DELETE", &format!("{session}/expect?{}", client::query(&[("name", Some(name))])), None).await?),
                Command::Disarm { anyway, .. } => undo(&c, &format!("{session}/rules"), vec![], anyway).await?,
                Command::Read { host, stop: true, anyway } => undo(&c, &format!("{session}/targets/{}", client::encode(&host)), vec![], anyway).await?,
                Command::Read { host, .. } => disarmed(&c.ok("POST", &format!("{session}/targets"), Some(&json!({"host": host}).to_string())).await?),
                Command::Flows { limit, host, outcome, path, method, status, rule, since, follow, json } => {
                    let q = fault_proxy::client::query(&[
                        ("limit", Some(limit.to_string())),
                        ("host", host),
                        ("outcome", outcome),
                        ("path", path),
                        ("method", method),
                        ("status", status.map(|s| s.to_string())),
                        ("rule", rule),
                        ("since", since.map(|s| s.to_string())),
                    ]);
                    if follow {
                        let filter = fault_proxy::flows::FlowFilter::from_query(&q).map_err(Usage)?;
                        if !client::supports(&c, "flow_stream").await? {
                            anyhow::bail!("this daemon is too old for --follow: restart it with this version");
                        }
                        // In a task of its own: writing to a reader that has stalled blocks this one.
                        tokio::spawn(async {
                            if tokio::signal::ctrl_c().await.is_ok() {
                                std::process::exit(0);
                            }
                        });
                        return fault_proxy::follow::print(&c, &cli.session, filter, json, std::io::stdout(), std::io::stderr()).await;
                    }
                    let v = c.ok("GET", &format!("{session}/flows?{q}"), None).await?;
                    let flows: Vec<fault_proxy::flows::Flow> = serde_json::from_value(v["flows"].clone())?;
                    if json {
                        print(&v);
                    } else {
                        flows.iter().for_each(|f| println!("{}", fault_proxy::follow::line(f)));
                    }
                    for w in v["waiting"].as_array().into_iter().flatten() {
                        let by = w["rule"].as_str().map(|r| format!(", rule {r}")).unwrap_or_default();
                        eprintln!("no answer yet for {:.1} s{by}: {} {}{}", w["waiting_ms"].as_f64().unwrap_or_default() / 1000.0, text(&w["method"]), text(&w["host"]), text(&w["path"]).escape_debug());
                    }
                    if flows.is_empty() {
                        eprintln!("session {} has no such request", cli.session);
                    } else if flows.len() >= limit.min(1000) {
                        eprintln!("{} shown, and there may be more: see --limit", flows.len());
                    }
                }
                Command::Flow { id, curl } => {
                    let v = c.ok("GET", &format!("{session}/flows/{id}"), None).await?;
                    match (curl, v.get("curl")) {
                        (true, Some(Value::String(cmd))) => println!("{cmd}"),
                        (true, Some(Value::Null)) => anyhow::bail!("flow {id} has no request line (a tunnelled or refused connection)"),
                        (true, _) => anyhow::bail!("the daemon's answer has no cURL command for flow {id}, nor does it say that there is none"),
                        (false, _) => print(&v["flow"]),
                    }
                }
                Command::Change { id, body, status, name, print: only_print } => {
                    let body: Option<Value> = match body {
                        Some(f) => Some(serde_json::from_str(&std::fs::read_to_string(&f).with_context(|| format!("read {}", f.display()))?).with_context(|| format!("{} is not JSON", f.display()))?),
                        None => None,
                    };
                    let mut change = json!({"status": status, "id": name, "arm": !only_print});
                    if let Some(body) = body {
                        change["body"] = body;
                    }
                    let v = c.ok("POST", &format!("{session}/flows/{id}/change"), Some(&change.to_string())).await?;
                    if only_print {
                        print(&json!({"version": 1, "targets": [v["rule"]["match"]["host"]], "rules": [v["rule"]]}));
                    } else {
                        print(&v);
                    }
                }
                Command::Capture { state, turn } => print(&c.ok("POST", &format!("{session}/capture"), Some(&json!({"on": state == "on", "turn": turn}).to_string())).await?),
                Command::Har { out, share } => {
                    let staged = out.as_ref().map(|p| client::Staged::stage(p, true).with_context(|| format!("{}", p.display()))).transpose()?;
                    let har = c.ok("GET", &format!("{session}/har{}", if share { "?share=1" } else { "" }), None).await?;
                    match (out, staged) {
                        (Some(path), Some(staged)) => {
                            let entries = staged.publish_har(Some(&har), share).map_err(|why| anyhow::anyhow!("{} was not written: {why}", path.display()))?;
                            println!("{entries} entries -> {}", path.display());
                        }
                        _ => {
                            client::har_problem(&har, share).map_or(Ok(()), |why| Err(anyhow::anyhow!(why)))?;
                            print(&har);
                        }
                    }
                }
                Command::Cut { id } => print(&c.ok("POST", &format!("{session}/flows/{id}/cut"), None).await?),
                Command::Network { line, for_secs } => {
                    anyhow::ensure!(for_secs.is_none() || line.as_deref() == Some("slow"), Usage("--for goes with `slow` alone: a lift lasts 10 seconds".into()));
                    anyhow::ensure!(client::supports(&c, "network").await?, "the daemon is older than this command and knows no bad line: restart it");
                    let path = format!("{session}/network");
                    let goes_on = matches!(line.as_deref(), Some("slow" | "lift"));
                    if goes_on {
                        fault_proxy::network::HEED.iter().for_each(|h| eprintln!("{h}")); // before the line: the phone is in somebody's hand
                    }
                    let v = match line.as_deref() {
                        None => c.ok("GET", &path, None).await?,
                        Some("off") => c.ok("DELETE", &path, None).await?,
                        Some(kind) => c.ok("POST", &path, Some(&json!({"line": kind, "for_secs": for_secs}).to_string())).await?,
                    };
                    anyhow::ensure!(v["line"].is_string() && (!goes_on || v["left_secs"].is_u64()), "how the line is now isn't known: the daemon doesn't say. Look again: zesty-fault-proxy --session {} network", cli.session);
                    print(&v);
                    match line.as_deref() {
                        Some("off") if v["line"] != "off" => eprintln!("Not over yet: something that the phone had begun still waits for its server. Until then a change may be refused. Look again: zesty-fault-proxy --session {} network", cli.session),
                        None | Some("off") => {}
                        Some(kind) => {
                            v["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str).for_each(|w| eprintln!("WARNING: {w}"));
                            if kind == "lift" {
                                eprintln!("{}", fault_proxy::network::LIFT_SHOWS);
                            }
                            eprintln!("It ends by itself after {} s. To end it now: zesty-fault-proxy --session {} network off", v["left_secs"], cli.session);
                        }
                    }
                }
                Command::Summary => print(&c.ok("GET", &format!("{session}/summary"), None).await?),
                Command::Verify => {
                    let v = c.ok("POST", &format!("{session}/verify"), None).await?;
                    let checks = client::list(&v, "expectations", "what was checked")?;
                    print(&v);
                    client::nothing_seen(&v).iter().for_each(|w| eprintln!("{w}"));
                    v["unchecked"].as_str().iter().for_each(|said| eprintln!("{}", fault_proxy::says::plain(said)));
                    // Asked of the list: an older daemon calls none a pass.
                    if checks.is_empty() {
                        eprintln!("Error: session {} has no expectations, so nothing was checked: add one, or name the session with --session", cli.session);
                        std::process::exit(SAID_NO);
                    }
                    if !v["passed"].as_bool().context("whether they passed isn't known: the daemon doesn't say")? {
                        std::process::exit(SAID_NO);
                    }
                }
                Command::Wait { path, method, count, timeout_ms } => {
                    let mut matcher = json!({"path": path});
                    if let Some(m) = method {
                        matcher["method"] = json!(m);
                    }
                    let problems = rules::check_match(&serde_json::from_value(matcher.clone())?);
                    anyhow::ensure!(problems.is_empty(), Usage(problems.join("; ")));
                    let body = json!({"match": matcher, "count": count, "timeout_ms": timeout_ms}).to_string();
                    let v = c.ok("POST", &format!("{session}/wait"), Some(&body)).await?;
                    anyhow::ensure!(v["matched"].is_u64(), "whether they came isn't known: the daemon doesn't say");
                    print(&v);
                }
                Command::Reset => print(&c.ok("POST", &format!("{session}/reset"), None).await?),
                Command::Mark => print(&c.ok("POST", &format!("{session}/mark"), None).await?),
                Command::WaitFlow { rule, host, status, outcome, path, method, since, after, count, timeout_ms } => {
                    let q = client::query(&[
                        ("host", host),
                        ("since", since.map(|s| s.to_string())),
                        ("after", after.map(|s| s.to_string())),
                        ("rule", rule),
                        ("status", status.map(|s| s.to_string())),
                        ("outcome", outcome),
                        ("path", path),
                        ("method", method),
                        ("count", Some(count.to_string())),
                        ("timeout_ms", Some(timeout_ms.to_string())),
                    ]);
                    let v = c.ok("POST", &format!("{session}/flows/wait?{q}"), None).await?;
                    client::list(&v, "flows", "whether they came")?;
                    print(&v);
                }
                _ => unreachable!("handled above"),
            }
            Ok(())
        }
    }
}

/// Each forwarded request holds two files, and macOS starts a program with room for 256.
#[cfg(unix)]
fn raise_file_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    const WANTED: u64 = 10_240; // the most macOS gives without a change to the system
    let now = getrlimit(Resource::Nofile);
    let wanted = now.maximum.map_or(WANTED, |max| max.min(WANTED));
    if now.current.is_some_and(|n| n < wanted)
        && let Err(e) = setrlimit(Resource::Nofile, Rlimit { current: Some(wanted), maximum: now.maximum })
    {
        log::err(format!("can't raise the limit on open files, so many connections at once may have to wait: {e}"));
    }
}

#[deny(clippy::print_stdout, clippy::print_stderr)] // they wait for the reader: use `log`
async fn serve(dir: &std::path::Path, base: ProxyConfig, (port, control_port): (u16, u16), rules_file: Option<PathBuf>, targets: &[String], seed: u64, wg_port: Option<u16>) -> Result<()> {
    let bind = base.bind;
    #[cfg(unix)]
    raise_file_limit();
    // Everything in it goes by who may get at it: the keys, the secret, and what agents may do.
    #[cfg(windows)]
    fault_proxy::private::folder(dir).with_context(|| format!("use {}", dir.display()))?;
    match simulator::recover(dir, std::time::Duration::from_secs(3)) {
        Ok(None) => {}
        Ok(Some(u)) => log::err(format!("a Simulator route was left behind. {}", undone(&u))),
        Err(e) if cfg!(target_os = "macos") => log::err(format!("a Simulator route may have been left behind, and is NOT undone ({e:#}): zesty-fault-proxy restore")),
        Err(_) => {} // no Simulator here: the folder's own trouble is told below
    }
    let ca = Arc::new(Ca::load_or_create(&dir.join("ca.pem"))?);
    let secret = control::load_or_create_secret(&dir.join("control-secret"))?;
    let (doc, rules_dir) = match &rules_file {
        Some(f) => {
            let text = std::fs::read_to_string(f).with_context(|| format!("read {}", f.display()))?;
            for w in fault_proxy::yaml::warnings(&text) {
                log::err(format!("WARNING: {}: {w}", f.display()));
            }
            let doc = rules::parse(&text).map_err(|e| anyhow::anyhow!("{}:\n{e}", f.display()))?;
            if let Some(w) = doc.lets_through() {
                log::err(format!("WARNING: {} {w}", f.display()));
            }
            (doc, f.parent().map(PathBuf::from).unwrap_or_default())
        }
        None => (rules::parse(&reading(targets)).map_err(|e| anyhow::anyhow!("--target:\n{e}"))?, base.rules_dir.clone()),
    };
    let scope = rama::graceful::Scope::new();
    let mut sessions = Sessions::new(&doc, seed, Instant::now()).map_err(anyhow::Error::msg)?;
    if let (Some(f), Some(s)) = (&rules_file, sessions.get_mut("default")) {
        let ids: Vec<String> = s.engine.rules().into_iter().map(|r| r.id).collect();
        s.engine.armed_by(&ids, 0, Some("rules file"), false);
        s.by = Some("rules file".into());
        for w in s.engine.rule_warnings(&doc.rules) {
            log::err(format!("WARNING: {}: {w}", f.display()));
        }
        // Each answer is made once, to find a missing file now and not in a test. The files are still read when they are served.
        for (i, rule) in doc.rules.iter().enumerate() {
            let rules::Action::Respond(r) = &rule.action else { continue };
            for answer in std::iter::once(&r.answer).chain(&r.sequence) {
                proxy::respond(answer, &rules_dir).with_context(|| format!("{}: {}", f.display(), rule.id.clone().unwrap_or_else(|| format!("rules[{i}]"))))?;
            }
        }
    }
    // Whoever names a folder for the daemon finds its runs there too.
    let runs = match client::named_dir() {
        Some(_) => fault_proxy::runs::Place::of_folder(std::fs::canonicalize(dir).with_context(|| format!("find {}", dir.display()))?),
        None => base.runs.clone(),
    };
    let shared = Arc::new(Shared::new(sessions, ca.clone(), ProxyConfig { rules_dir, runs, ..base }, scope.clone_weak()));
    {
        // End idle sessions so a crashed runner's sessions and ports don't linger.
        let shared = shared.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                // Like every change, it waits for what a phone on a bad line had begun, and if that takes too long for the next turn.
                let due = shared.sessions.lock().is_ok_and(|mut s| !s.due(Instant::now()).is_empty());
                let settled = if due { fault_proxy::network::settled_for(&shared, || "a session that ran out".into(), || false).await.ok() } else { None };
                let ended = settled.and_then(|_settled| Some(shared.sessions.lock().ok()?.expire(Instant::now()))).unwrap_or_default();
                for (name, note) in ended {
                    log::err(format!("session {name} ended: idle past its ttl{}", note.map_or(String::new(), |n| format!(". {n}"))));
                }
                simulator::tick(&shared).await;
            }
        });
    }
    let proxy_listener = TcpListener::bind((bind, port)).await.with_context(|| format!("bind proxy {bind}:{port}"))?;
    let proxy_addr: SocketAddr = proxy_listener.local_addr()?;
    // Before the control API answers: whoever hears it may count on all of it.
    let wireguard = match wg_port {
        Some(wg_port) => {
            let peers = fault_proxy::wireguard::list_peers(dir)?;
            let core = Arc::new(fault_proxy::wireguard::WgCore::new(fault_proxy::wireguard::server_secret(dir)?, &peers)?);
            let socket = tokio::net::UdpSocket::bind(("0.0.0.0", wg_port)).await.with_context(|| format!("bind WireGuard UDP {wg_port}"))?;
            Some((wg_port, peers, core, socket))
        }
        None => None,
    };
    // The control API is loopback-only, whatever the proxy binds to.
    let control_listener = TcpListener::bind(("127.0.0.1", control_port)).await.with_context(|| format!("bind control 127.0.0.1:{control_port}"))?;
    #[cfg(windows)]
    let stop = Arc::new(tokio::sync::Notify::new());
    let control = Arc::new(Control { shared: shared.clone(), secret, proxy_addr, control_addr: control_listener.local_addr()?, #[cfg(windows)] stop: stop.clone() });
    #[cfg(windows)]
    let _running = fault_proxy::start::keep_running_lock(dir, control.control_addr).await.context("hold running.lock")?.context("another zesty-fault-proxy with this folder and control port is still ending")?;
    // `start` waits for the lines below, and counts on it that every warning stands above them.
    if !log::warned() {
        log::out("WARNING: not all that zesty-fault-proxy warned of at this start is written yet. Look in its log again".into());
    }
    log::out(format!(
        "zesty-fault-proxy {}\n  proxy    {}\n  control  {} (bearer secret in {})\n  CA       {} (sha256 {})\n  rules    {}",
        env!("CARGO_PKG_VERSION"),
        listens(proxy_addr),
        control_listener.local_addr()?,
        dir.join("control-secret").display(),
        dir.join("ca.pem").display(),
        control::fingerprint(ca.cert_der()),
        rules_file.map(|f| f.display().to_string()).unwrap_or_else(|| "none (arm some with `zesty-fault-proxy arm`)".into()),
    ));
    let wireguard = async {
        let Some((wg_port, peers, core, socket)) = wireguard else { return std::future::pending::<Result<()>>().await };
        log::out(format!("  wireguard udp {wg_port}, {} peer(s): {}  (CA for phones: http://10.66.0.1/ca.crt)", peers.len(), peers.iter().map(|p| p.name.as_str()).collect::<Vec<_>>().join(", ")));
        fault_proxy::wireguard::serve(socket, core, shared.clone()).await
    };
    #[cfg(unix)]
    use tokio::signal::unix::{SignalKind, signal};
    #[cfg(unix)]
    let mut terminate = signal(SignalKind::terminate())?;
    #[cfg(windows)]
    let mut terminate = tokio::signal::windows::ctrl_break()?;
    // The terminal closed. Without one (nohup, or started by a program) it is left as it was: nohup asks to live on.
    #[cfg(windows)]
    let mut hangup = Some(tokio::signal::windows::ctrl_close()?);
    #[cfg(unix)]
    let mut hangup = if std::io::IsTerminal::is_terminal(&std::io::stdout()) { Some(signal(SignalKind::hangup())?) } else { None };
    #[cfg(windows)]
    let asked = stop.notified();
    #[cfg(unix)]
    let asked = std::future::pending::<()>();
    let ended = tokio::select! {
        r = wireguard => r,
        r = proxy::serve(proxy_listener, shared.clone()) => r,
        r = control::serve(control_listener, control) => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
        _ = terminate.recv() => Ok(()),
        () = asked => Ok(()),
        _ = async { match &mut hangup { Some(h) => h.recv().await, None => std::future::pending().await } } => Ok(()),
    };
    // Before anything that takes a while: Docker waits 10 seconds, and then kills.
    let left = shared.sessions.lock().unwrap_or_else(std::sync::PoisonError::into_inner).list(Instant::now());
    let lost: Vec<String> = left.into_iter().filter_map(|s| Some(format!("{} (run {})", s.name, s.run_id?))).collect();
    if !lost.is_empty() {
        log::err(format!("A run is saved when its session ends. These hadn't ended, so they are NOT saved: {}", lost.join(", ")));
    }
    match simulator::detach(&shared).await {
        Ok(None) => {}
        Ok(Some(u)) => log::err(format!("Simulator detached. {}", undone(&u))),
        Err(e) => log::err(format!("the Simulator's route is NOT undone ({e:#}): zesty-fault-proxy restore")),
    }
    ended
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn an_armed_rule_is_one_line_that_says_what_who_and_how_often() {
        let line = |more: Value| {
            let mut r = json!({"id": "r1", "arm": 7, "hits": 0, "says": "The next GET /p gets a 503."});
            r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            armed_line(&r)
        };
        assert_eq!(line(json!({})), "The next GET /p gets a 503.  (r1, not used yet)");
        assert_eq!(line(json!({"by": "claude-code", "hits": 1, "spent": true})), "The next GET /p gets a 503.  (r1, by claude-code, used once)");
        assert_eq!(line(json!({"hits": 3, "real_after": true, "if_undone": "Undone, x is real."})), "The next GET /p gets a 503.  (r1, used 3 times)  Undone, x is real.");
        assert!(!line(json!({"by": "a\u{1b}[2J\nb", "says": "x\ry"})).contains(char::is_control));
        assert!(armed_line(&json!({"id": "old", "hits": 0})).starts_with("this daemon doesn't say"), "an older daemon");
    }

    #[test]
    fn a_proxy_that_is_open_to_the_network_says_so() {
        for (address, open) in [("127.0.0.1:8899", false), ("[::1]:8899", false), ("0.0.0.0:8899", true), ("[::]:8899", true), ("192.0.2.4:8899", true)] {
            let said = listens(address.parse().unwrap());
            assert!(said.starts_with(&format!("{address} (HTTP CONNECT)")) && said.contains("There is no password") == open, "{said}");
        }
    }

    #[test]
    fn every_command_and_argument_says_what_it_is_for() {
        fn silent(c: &clap::Command, name: &str, out: &mut Vec<String>) {
            if c.get_about().is_none() {
                out.push(name.into());
            }
            out.extend(c.get_arguments().filter(|a| a.get_help().is_none()).map(|a| format!("{name} {}", a.get_id())));
            c.get_subcommands().for_each(|s| silent(s, &format!("{name} {}", s.get_name()), out));
        }
        let mut out = Vec::new();
        silent(&Cli::command(), "zesty-fault-proxy", &mut out);
        assert!(out.is_empty(), "no help for: {out:#?}");
    }

    /// What is written `like this` or in a block of code, a line each.
    fn code(text: &str) -> Vec<String> {
        let blocks = text.split("```").enumerate();
        blocks.flat_map(|(i, t)| if i % 2 == 1 { t.lines().skip(1).map(str::to_string).collect::<Vec<_>>() } else { t.split('`').skip(1).step_by(2).map(|s| s.replace('\n', " ")).collect() }).collect()
    }

    /// Why a line of code that is a command of ours would not run. A command is written with `zesty-fault-proxy` in front.
    fn wrong(line: &str) -> Option<String> {
        let mut root = Cli::command();
        root.build(); // adds --help and --version
        let mut words = line.split_whitespace().skip_while(|w| *w != "zesty-fault-proxy").skip(1).peekable();
        words.peek()?;
        let (mut at, mut value) = (&root, false);
        for word in words.take_while(|w| !w.starts_with('#') && !["|", "&&", "||", ";"].contains(w)) {
            let word = word.trim_matches(['[', ']', ',', ')', '.']);
            if let Some(flag) = word.strip_prefix("--") {
                let known = |c: &clap::Command| c.get_arguments().find(|a| a.get_long() == Some(flag)).map(|a| a.get_action().takes_values());
                match known(at).or_else(|| known(&root)) {
                    Some(takes) => value = takes,
                    None => return Some(format!("{line}: {} has no --{flag}", at.get_name())),
                }
            } else if !std::mem::take(&mut value) && at.has_subcommands() {
                match at.get_subcommands().find(|c| c.get_name() == word) {
                    Some(next) => at = next,
                    None => return Some(format!("{line}: {} has no command {word}", at.get_name())),
                }
            }
        }
        None
    }

    #[test]
    fn the_skill_the_readme_and_the_mcp_page_name_only_what_exists() {
        let skill = include_str!("../skills/zesty-fault-proxy/SKILL.md");
        let page = include_str!("../docs/spec/03-mcp.md");
        let (readme, install) = (include_str!("../README.md"), include_str!("../docs/install.md"));
        assert!(skill.contains(concat!("**", env!("CARGO_PKG_VERSION"), "**")), "the skill says which version it describes: check it against this one");
        assert!(readme.contains(concat!("zesty-fault-proxy:", env!("CARGO_PKG_VERSION"), " ")) && install.contains(concat!("v=v", env!("CARGO_PKG_VERSION"), ";")), "the README's image and the download in docs/install.md are of another version");
        assert_eq!([wrong("zesty-fault-proxy flows --follow"), wrong("x"), wrong("zesty-fault-proxy --session S mark  # now")], [None, None, None]);
        assert!(wrong("zesty-fault-proxy flow --follow").is_some() && wrong("zesty-fault-proxy session begin x").is_some() && wrong("zesty-fault-proxy --session S marks").is_some());

        let tools = fault_proxy::mcp::FaultProxyMcp::tools();
        // Rule fields, what the API replies, and what the tools take: the other words written like a tool's name.
        let args: String = tools.iter().map(|t| serde_json::to_string(&t.input_schema).unwrap()).collect();
        let words = [include_str!("../schema/rules.schema.json"), include_str!("../adapters/npm/test/replies.json"), &args];
        let names = |text: &str| code(text).iter().flat_map(|c| c.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')).filter(|w| w.contains('_') && w.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')).map(str::to_string).collect::<std::collections::BTreeSet<_>>();
        let unknown: Vec<_> = names(skill).into_iter().filter(|n| !tools.iter().any(|t| t.name == *n) && !words.iter().any(|w| w.contains(&format!("\"{n}\"")))).collect();
        assert!(unknown.is_empty(), "the skill names a tool or a field that doesn't exist: {unknown:?}");
        let broken: Vec<_> = [skill, page, readme, install].iter().flat_map(|text| code(text)).filter_map(|l| wrong(&l)).collect();
        assert!(broken.is_empty(), "{broken:#?}");
        // `fail` reads its words itself: every line that shows it, here and elsewhere.
        let shown = [skill, include_str!("../README.md"), include_str!("../docs/spec/04-cli.md"), &Cli::command().find_subcommand("fail").unwrap().get_about().unwrap().to_string()].map(code).concat();
        let lines: Vec<Vec<String>> = shown.iter().filter_map(|l| l.split_once("fail ").filter(|(before, _)| before.is_empty() || before.contains("zesty-fault-proxy") && before.ends_with(' '))).map(|(_, l)| {
            l.split_whitespace().take_while(|w| !w.starts_with("--") && !w.starts_with('#')).map(str::to_string).collect()
        }).filter(|w: &Vec<String>| !w.iter().any(|w| w.contains('['))).collect();
        assert!(lines.len() > 20, "{lines:?}");
        let refused: Vec<_> = lines.iter().filter_map(|w| fault_proxy::fail::words(w).err()).collect();
        assert!(refused.is_empty(), "{refused:#?}");
        // A command without `zesty-fault-proxy` in front wouldn't be checked.
        let bare: Vec<_> = code(skill).into_iter().filter(|l| l.split_once(' ').is_some_and(|(first, rest)| Cli::command().get_subcommands().any(|c| c.get_name() == first) && (rest.contains("--") || rest.split(' ').next().is_some_and(|w| w.chars().all(char::is_alphabetic))))).collect();
        assert!(bare.is_empty(), "write the whole command: {bare:?}");

        let example = skill.split("```yaml\n").nth(1).unwrap().split("```").next().unwrap();
        rules::parse(example).unwrap();

        // The page lists every tool there is, and no other.
        let (_, listed) = page.split_once("## Tools").unwrap();
        let listed = listed.split("\n## ").next().unwrap();
        let rows: std::collections::BTreeSet<_> = listed.lines().filter_map(|l| l.strip_prefix("| `")?.split_once('`')).map(|(n, _)| n.to_string()).collect();
        assert_eq!(rows, tools.iter().map(|t| t.name.to_string()).collect());
    }
}
