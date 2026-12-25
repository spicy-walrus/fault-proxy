//! zesty Studio: a window that finds the zesty-fault-proxy daemon, shows one session's flows as they happen and can make one
//! request fail. The control secret stays on this side: the page gets typed replies, never an error as the daemon wrote it.

mod answer;
mod begin;
mod icon;
mod journal;
mod last;
mod lines;
mod picture;
mod settings;
mod worn;

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fault_proxy::client::Client;
use fault_proxy::follow::{self, Event};
use journal::{Entry, Journal};
use serde_json::{Value, json};
use tauri::ipc::Channel;
use tauri::menu::{Menu, MenuItem};
use tauri::{Manager as _, State};

/// What the page shows. App.svelte has the same type.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Daemon {
    Connected { address: String, version: String, pid: Option<u64>, proxy: String, wireguard: bool, upstream: Option<String>, sessions: Vec<String>, slows: bool, bad_lines: Vec<String>, devices: Vec<Value>, counts: Vec<Value>, agents: Vec<Value> },
    /// Nothing listens there.
    Missing { address: String, begin: begin::Begin },
    /// Something listens, but it refused our secret or (`secret: false`) gave no answer a daemon would.
    Refused { address: String, secret: bool },
    /// Something listens, and gave no answer, or none in time. It may well be zesty.
    Silent { address: String },
    /// It can't stream flows, which the app is built on.
    Old { address: String, version: String },
}

fn client() -> Client {
    begin::client().named(NAME)
}

#[tauri::command]
async fn daemon() -> Daemon {
    find(&client(), Duration::from_secs(5)).await
}

/// The one stream there is. An open one keeps its session from expiring, so a new one ends the last.
#[derive(Default)]
struct Watching(Mutex<Option<tauri::async_runtime::JoinHandle<()>>>);

#[tauri::command]
fn watch(session: String, to: Channel<Event>, watching: tauri::State<'_, Watching>) -> Result<(), String> {
    fault_proxy::sessions::check_name(&session)?;
    let mut current = watching.0.lock().map_err(|e| e.to_string())?;
    if let Some(last) = current.take() {
        last.abort();
    }
    *current = Some(tauri::async_runtime::spawn(async move { follow::relay(client, &follow::flows(&session), page(|e| to.send(e).is_ok()), follow::SILENCE, follow::RETRY).await }));
    Ok(())
}

/// What the page is told of a stream. A refused secret is no news to it: the next try reads the file again.
fn page(send: impl Fn(Event) -> bool) -> impl FnMut(Event) -> bool {
    move |e| e.event == "refused" || send(e)
}

async fn find(client: &Client, limit: Duration) -> Daemon {
    let address = client.addr.to_string();
    let (status, health) = match tokio::time::timeout(limit, client.call("GET", "/v1/health", None)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => return Daemon::Missing { address, begin: begin::begin(client).await },
        _ => return Daemon::Silent { address },
    };
    let text = |key: &str| health[key].as_str().map(str::to_string);
    let list = |key: &str| health[key].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>());
    match (status, text("version"), text("proxy"), list("sessions")) {
        (401, ..) => Daemon::Refused { address, secret: true },
        (200, Some(version), Some(proxy), Some(sessions)) => {
            if list("features").is_some_and(|f| f.iter().any(|f| f == "flow_stream")) {
                // Only what the page shows. Without an answer, or from an older daemon, it shows the sessions' names.
                let devices = match tokio::time::timeout(limit, client.call("GET", "/v1/devices", None)).await {
                    Ok(Ok((200, v))) => v["devices"].as_array().into_iter().flatten().map(place).collect(),
                    _ => Vec::new(),
                };
                // One request for all of them, and it keeps none from expiring.
                let counts = match tokio::time::timeout(limit, client.call("GET", "/v1/sessions", None)).await {
                    Ok(Ok((200, v))) => v["sessions"].as_array().into_iter().flatten().map(count).collect::<Option<Vec<_>>>().unwrap_or_default(),
                    _ => Vec::new(),
                };
                Daemon::Connected { address, version, pid: health["pid"].as_u64(), proxy, wireguard: health["wireguard_port"].is_u64(), upstream: text("upstream_proxy"), sessions, slows: list("bad_lines").is_some(), bad_lines: list("bad_lines").unwrap_or_default(), devices, counts, agents: agents_may(&health).map(|(id, on)| json!({"id": id, "on": on})).collect() }
            } else {
                Daemon::Old { address, version }
            }
        }
        _ => Daemon::Refused { address, secret: false },
    }
}

/// What the page shows of a session. None: it lacks what the page counts on, and then the whole list is as good as none. Something else that isn't
/// said, or makes no sense, stays away: that isn't "none" either. `Count` in devices.ts.
fn count(s: &Value) -> Option<Value> {
    let said = |key: &str| {
        let v = &s[key];
        let fits = match key {
            "name" | "allowed_by" => v.is_string(),
            "hosts" | "allow_writes" => v.as_array().is_some_and(|all| all.iter().all(Value::is_string)),
            _ => v.is_u64(),
        };
        fits.then(|| (key.to_string(), v.clone()))
    };
    let mut all = ["name", "armed", "flows"].into_iter().map(said).collect::<Option<serde_json::Map<_, _>>>()?;
    all.extend(["hosts", "rules_rev", "started_ms", "allow_writes", "allowed_by"].into_iter().filter_map(said));
    Some(all.into())
}

/// A phone's line that is bad on purpose, whoever made it so. `BadLine` in devices.ts has more, for the window.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
struct BadLine {
    name: String,
    session: String,
    /// Which one of this phone's it is: a later one has another.
    id: u64,
    /// `slow`, `lift`, or `ending`: it is off, and something that the phone had begun isn't done.
    line: String,
    left_secs: Option<u64>,
    by: Option<String>,
}

impl BadLine {
    /// Of a device as zesty or `place` has it. None: its line is as usual.
    fn of(device: &Value) -> Option<Self> {
        let (on, text) = (&device["network"], |v: &Value| v.as_str().map(str::to_string));
        let session = text(&device["session"])?;
        Some(Self { name: text(&device["names"][0]).unwrap_or_else(|| session.clone()), session, id: on["id"].as_u64()?, line: text(&on["line"])?, left_secs: on["left_secs"].as_u64(), by: text(&on["by"]) })
    }
}

/// All that are bad now and don't end already. It names no session, so it keeps none from expiring. None: zesty didn't say.
async fn bad_lines(client: &Client) -> Option<Vec<BadLine>> {
    match ask(client, "GET", "/v1/devices", None).await.ok()? {
        (200, all) => Some(all["devices"].as_array()?.iter().filter_map(BadLine::of).filter(|l| l.line != "ending").collect()),
        (404, _) => Some(Vec::new()), // an old one, which knows of no line
        _ => None,
    }
}

/// End this one, and no other that the phone has by now. Whether it is over; if not, it is off, and zesty still finishes what the phone had begun.
async fn end_line_in(client: &Client, session: &str, id: u64) -> Result<bool, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match alter(client, "DELETE", &format!("/v1/sessions/{session}/network?id={id}"), None).await? {
        (200, now) if now["line"].is_string() => Ok(now["id"] != id),
        (404, _) => Ok(true),
        (400..500, _) => Err(Problem::Refused),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn end_line(session: String, id: u64) -> Result<bool, Problem> {
    end_line_in(&client(), &session, id).await
}

/// Why no line was made bad. `Unsure`: it may be.
#[derive(serde::Serialize, Debug, PartialEq)]
struct NotBad {
    why: Problem,
    /// zesty's words, if it gave any.
    says: String,
}

/// Make the line of this session's phone bad: slow for so many seconds, or stopped as in a lift. `said`: the person was told what that means where the
/// session lets writes through. If not, zesty refuses it there.
async fn make_bad_in(client: &Client, faults: &Faults, session: &str, slow_secs: Option<u64>, said: bool) -> Result<(), NotBad> {
    let not = |why| NotBad { why, says: String::new() };
    fault_proxy::sessions::check_name(session).map_err(|_| not(Problem::Refused))?;
    let _arming = faults.arming.lock().await;
    if faults.closing.load(Ordering::Relaxed) {
        return Err(not(Problem::Refused));
    }
    let body = slow_secs.map_or(json!({"line": "lift"}), |secs| json!({"line": "slow", "for_secs": secs})).to_string();
    match alter(client, "POST", &format!("/v1/sessions/{session}/network{}", if said { "" } else { "?if_safe=1" }), Some(&body)).await.map_err(not)? {
        (201, on) => {
            let id = on["id"].as_u64().ok_or(not(Problem::Unsure))?;
            faults.lines().push((client.addr, session.into(), id));
            Ok(())
        }
        (400..500, no) => Err(NotBad { why: Problem::Refused, says: no["detail"].as_str().unwrap_or_default().into() }),
        _ => Err(not(Problem::Unsure)),
    }
}

#[tauri::command]
async fn make_bad(session: String, slow_secs: Option<u64>, said: bool, faults: State<'_, Faults>) -> Result<(), NotBad> {
    make_bad_in(&client(), &faults, &session, slow_secs, said).await
}

/// The lines that this copy made bad and that still are. If zesty doesn't say, any may be.
async fn own_lines(client: &Client, faults: &Faults) -> Vec<(String, u64)> {
    let mut own = faults.lines_at(client);
    if !own.is_empty() && let Some(bad) = bad_lines(client).await {
        own.retain(|(_, id)| bad.iter().any(|l| l.id == *id));
    }
    own
}

/// How the last `lift` of this session's phone was ended before its time, in zesty's words. None: it wasn't, or by hand. Asked once after each lift
/// that this window saw, as it names the session.
#[tauri::command]
async fn cut_short(session: String) -> Option<String> {
    fault_proxy::sessions::check_name(&session).ok()?;
    let (200, now) = ask(&client(), "GET", &format!("/v1/sessions/{session}/network"), None).await.ok()? else { return None };
    now["ended_early"].as_str().map(str::to_string)
}

/// What a person can allow agents, as `/v1/agents` names it, and as the menu does. `MAY` in leave.ts.
const AGENTS_MAY: [(&str, &str); 3] = [("allow_writes", "Agents may let writes through"), ("read_answers", "Agents may read whole answers"), ("slow_phones", "Agents may make a phone’s line bad")];

/// How that stands, by zesty's health. One that this zesty doesn't have isn't there.
fn agents_may(health: &Value) -> impl Iterator<Item = (&'static str, bool)> {
    AGENTS_MAY.iter().filter_map(|(id, _)| Some((*id, health[format!("agents_{id}")].as_bool()?)))
}

/// Allow agents one of these, or not any more, in the zesty on the screen. What went wrong, in words, or nothing.
#[tauri::command]
async fn let_agents(id: &str, on: bool) -> Result<String, Problem> {
    let_agents_in(&client(), id, on).await
}

async fn let_agents_in(client: &Client, id: &str, on: bool) -> Result<String, Problem> {
    if !AGENTS_MAY.iter().any(|(known, _)| *known == id) {
        return Err(Problem::Refused);
    }
    match ask(client, "POST", "/v1/agents", Some(&json!({ id: on }).to_string())).await? {
        (200, now) if now[id] == on => Ok(String::new()),
        (400.., why) => Ok(why["detail"].as_str().map_or("zesty didn’t do it, and gave no reason.".into(), |why| format!("zesty: {why}"))),
        _ => Err(Problem::Unsure),
    }
}

/// A device as the page may know it: no serial, and no address but this computer's own. `Place` in devices.ts.
fn place(d: &Value) -> Value {
    let emulator = d["id"].as_str().is_some_and(|id| id.starts_with("android:emulator-"));
    // A phone's tunnel says hello every two minutes while it is used.
    let on = d["open_connections"].as_u64().is_some_and(|n| n > 0) || d["handshake_ms_ago"].as_u64().is_some_and(|ms| ms < 180_000);
    let seen = [&d["connected_ms_ago"], &d["handshake_ms_ago"]].into_iter().filter_map(Value::as_u64).min();
    let read = &d["decrypted"];
    let failed = &d["handshake_failed"];
    let alert = failed["alert"].is_string();
    // As `zesty-fault-proxy doctor` has it: an app that works leaves unused connections behind too.
    let fine = !read.is_null() && !(failed["ms_ago"].as_u64() < read["ms_ago"].as_u64() && (alert || failed["host"] != read["host"]));
    let refused = failed["alert"].as_str().is_some_and(|a| ["UnknownCA", "BadCertificate", "CertificateUnknown", "CertificateExpired", "CertificateRevoked", "UnsupportedCertificate", "AccessDenied"].contains(&a));
    let hung = if failed.is_null() || fine { Value::Null } else { json!({"host": failed["host"], "ms": failed["ms_ago"], "refused": refused}) };
    json!({"read_ms": read["ms_ago"], "hung": hung, "attached_earlier": d["attached_earlier"] == true, "old_address": d["old_address"], "network": d["network"], "session": d["session"], "names": d.get("names").cloned().unwrap_or_else(|| json!([])), "kind": if emulator { json!("emulator") } else { d["kind"].clone() }, "on": on, "seen_ms": seen})
}

/// The faults the page can ask for. It can't send a rule of its own. A changed answer is armed by `change` only.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Fault {
    Error { status: u16 },
    Slow { ms: u64 },
    NoConnection,
    /// Only for a WebSocket: it opens, and breaks so long after.
    Cut { ms: u64 },
    /// Only how much was changed: the journal is on disk, and what was typed may be private.
    Answer {
        edits: usize,
        status: Option<u16>,
        /// zesty answers, and the request isn't sent.
        instead: bool,
    },
}

/// What the page wants to fail. FailNext.svelte sends the same names.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
struct Wanted {
    host: String,
    method: String,
    path: String,
    fault: Fault,
    once: bool,
}

/// How the ids of the rules armed here start. A number follows, so no two are the same.
const OURS: &str = "studio-";

fn rule(id: &str, wanted: &Wanted) -> Option<Value> {
    // Such a write is sent again, by the browser itself or with a tap, and that one could be real.
    let sent_again = wanted.once && fault_proxy::engine::is_write(&wanted.method);
    // It has no answer: `cut` is for it.
    if wanted.method == fault_proxy::engine::WEBSOCKET {
        return None;
    }
    let (action, how) = match wanted.fault {
        Fault::Error { status } if (400..600).contains(&status) && !sent_again => ("respond", json!({ "status": status })),
        Fault::Slow { ms } if (1..=60_000).contains(&ms) => ("throttle", json!({ "latency_ms": ms })),
        Fault::NoConnection if !sent_again => ("fail", json!({ "kind": "reset" })),
        _ => return None,
    };
    let limits = if wanted.once { json!({ "times": 1 }) } else { json!({}) };
    Some(json!({ "id": id, "match": { "host": wanted.host, "method": wanted.method, "path": wanted.path }, action: how, "limits": limits }))
}

/// What to ask `fail` for a cut: it knows the place among the rules that lets out nothing that one of them holds back, and says what will happen. None: `wanted`
/// is no cut.
fn cut(id: &str, wanted: &Wanted, arm: bool) -> Option<Value> {
    let Fault::Cut { ms } = wanted.fault else { return None };
    let mut ask = json!({ "what": "cut", "id": id, "host": wanted.host, "path": wanted.path, "seconds": ms as f64 / 1000.0, "arm": arm });
    ask[if wanted.once { "times" } else { "until_undone" }] = if wanted.once { json!(1) } else { json!(true) };
    Some(ask)
}

/// What a cut would do, or why it can't be armed, in zesty's words.
#[derive(serde::Serialize, Debug, PartialEq)]
struct Preview {
    says: String,
    possible: bool,
}

/// Asked with nothing armed.
async fn preview_in(client: &Client, session: &str, wanted: &Wanted) -> Result<Preview, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    let body = cut("studio-0", wanted, false).ok_or(Problem::Refused)?.to_string();
    match ask(client, "POST", &format!("/v1/sessions/{session}/fail"), Some(&body)).await? {
        (200, said) => said["note"].as_str().map(|says| Preview { says: says.into(), possible: true }).ok_or(Problem::Unsure),
        (404, _) => Err(Problem::Ended),
        (400..500, no) => no["detail"].as_str().map(|says| Preview { says: says.into(), possible: false }).ok_or(Problem::Refused),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn preview(session: String, wanted: Wanted) -> Result<Preview, Problem> {
    preview_in(&client(), &session, &wanted).await
}

/// Why something wasn't done.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Problem {
    /// There is no such session any more.
    Ended,
    /// The daemon won't have this rule.
    Refused,
    /// Nothing was changed: a phone on a bad line still has something under way.
    Busy,
    /// No clear answer, so nobody knows whether it was done.
    Unsure,
}

/// Ask the daemon one thing. No answer within 5 seconds is no answer, and neither is a 200 that is no JSON object: something else listens there.
async fn ask(client: &Client, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value), Problem> {
    ask_for(Duration::from_secs(5), client, method, path, body).await
}

/// Have the daemon change what becomes of requests. While a phone's line is bad, anybody's, that waits until all that the phone had begun is
/// judged: up to 15 seconds, and as long again for each change that came before it. As long as the command line and npm wait.
async fn alter(client: &Client, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value), Problem> {
    match ask_for(Duration::from_secs(60), client, method, path, body).await? {
        // Any other 409 is about what was asked for, such as a write that may get out.
        (409, no) if no["busy"].is_u64() => Err(Problem::Busy),
        answer => Ok(answer),
    }
}

/// Whether some phone's line is bad on purpose now, or ending. An older daemon knows no such thing.
async fn bad_line(client: &Client) -> Result<bool, Problem> {
    match ask_for(Duration::from_secs(1), client, "GET", "/v1/health", None).await? {
        (200, health) => Ok(health["bad_lines"].as_array().is_some_and(|all| !all.is_empty())),
        _ => Err(Problem::Unsure),
    }
}

async fn ask_for(limit: Duration, client: &Client, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value), Problem> {
    match tokio::time::timeout(limit, client.read(method, path, body)).await {
        Ok(Ok((status, reply))) if status != 200 || reply.is_object() => Ok((status, reply)),
        _ => Err(Problem::Unsure),
    }
}

/// The faults this copy of the app armed, or took over from one that is gone.
#[derive(Default)]
struct Faults {
    /// Those it took over, until it is known whether to ask about them.
    earlier: Mutex<HashSet<String>>,
    journal: Mutex<Journal>,
    /// The phones' lines it made bad: in which zesty, session and number. Not kept on disk: each ends by itself, and the next start shows it like any other.
    lines: Mutex<Vec<(SocketAddr, String, u64)>>,
    /// Held while one is on its way to the daemon: until it has answered, it isn't in the journal.
    arming: tokio::sync::Mutex<()>,
    /// Held while one that is done with is taken away.
    tidying: tokio::sync::Mutex<()>,
    /// The page is asking whether to undo them and close.
    asked: AtomicBool,
    /// Those of which it says that undoing them lets a write out, or may: a yes to that is for no other.
    shown: Mutex<HashSet<String>>,
    /// Nothing more may be armed.
    closing: AtomicBool,
    /// The page has an edit that isn't armed.
    editing: AtomicBool,
}

impl Faults {
    fn journal(&self) -> std::sync::MutexGuard<'_, Journal> {
        self.journal.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lines(&self) -> std::sync::MutexGuard<'_, Vec<(SocketAddr, String, u64)>> {
        self.lines.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn shown(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.shown.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Closing has nothing to undo or to wait for. One on its way to the daemon isn't in the journal yet.
    fn nothing_to_do(&self, client: &Client) -> bool {
        self.arming.try_lock().is_ok() && self.at(client).is_empty() && self.journal().kept.is_empty()
    }

    /// Every line this copy made bad in this daemon, also those that are over.
    fn lines_at(&self, client: &Client) -> Vec<(String, u64)> {
        self.lines().iter().filter(|(at, ..)| *at == client.addr).map(|(_, session, id)| (session.clone(), *id)).collect()
    }

    /// Those in this daemon. One armed in another waits for the app to be opened with that one.
    fn at(&self, client: &Client) -> Vec<Entry> {
        self.journal().entries.iter().filter(|e| e.control == client.addr).cloned().collect()
    }
}

/// Microseconds since 1970.
fn now() -> u128 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros()
}

async fn arm_in(client: &Client, faults: &Faults, session: &str, flow: u64, wanted: Wanted) -> Result<Entry, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    let id = format!("{OURS}{}", now());
    let (how, body) = match cut(&id, &wanted, true) {
        Some(ask) => ("fail", ask),
        None => ("rules", rule(&id, &wanted).ok_or(Problem::Refused)?),
    };
    let armed = |arm| Entry { control: client.addr, session: session.into(), id, arm, flow, wanted };
    send(client, faults, armed, &format!("/v1/sessions/{session}/{how}"), &body.to_string()).await.map_err(|refused| match refused {
        Err(problem) => problem,
        Ok((404, _)) => Problem::Ended,
        Ok(_) => Problem::Refused,
    })
}

/// Arm a rule by posting `body`; `armed` makes the entry for it from the daemon's own arm. `Err(Ok)`: the daemon's status and words, and nothing was
/// armed. `Err(Err)`: `Busy`, or `Unsure`: it may be armed, but nobody here can tell it from another rule with its id, so it isn't this copy's: it
/// stands in the list of all rules as somebody's.
async fn send(client: &Client, faults: &Faults, armed: impl FnOnce(u64) -> Entry, path: &str, body: &str) -> Result<Entry, Result<(u16, String), Problem>> {
    let _arming = faults.arming.lock().await;
    if faults.closing.load(Ordering::Relaxed) {
        return Err(Ok((0, String::new())));
    }
    match alter(client, "POST", path, Some(body)).await.map_err(Err)? {
        (201, reply) => {
            let entry = armed(reply["arm"].as_u64().ok_or(Err(Problem::Unsure))?);
            faults.journal().armed(entry.clone());
            Ok(entry)
        }
        (status @ 400..500, problem) => Err(Ok((status, problem["detail"].as_str().unwrap_or_default().into()))),
        _ => Err(Err(Problem::Unsure)),
    }
}

/// Make the next request like this one fail, ahead of every rule there is now.
#[tauri::command]
async fn arm(session: String, flow: u64, wanted: Wanted, faults: State<'_, Faults>) -> Result<Entry, Problem> {
    arm_in(&client(), &faults, &session, flow, wanted).await
}

/// Whether this is the id of a rule that some copy of the app armed.
fn ours(id: &str) -> bool {
    id.strip_prefix(OURS).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// How taking a rule away went.
#[derive(Debug, PartialEq)]
enum Taken {
    /// Or it was gone already, or armed again since.
    Away,
    /// Still armed: undoing it lets a write out, or may. In a sentence to ask with.
    Stays(String),
}

/// Take away a rule: only that `arm`, never by the id alone. `said`: the person was told that a write may get out by it, and said yes. If not, the daemon
/// decides, as only it can look and undo in one step: another copy of the app may be undoing the only other rule that keeps those writes in.
async fn take_away(client: &Client, session: &str, id: &str, arm: u64, said: bool) -> Result<Taken, Problem> {
    if !said {
        let (_, health) = ask(client, "GET", "/v1/health", None).await?;
        // One that doesn't say that it knows the question is never asked it: nothing here has to rely on how it takes it (0.4 refuses with a 400).
        if !health["features"].as_array().is_some_and(|f| f.iter().any(|f| f == "disarm_if_safe")) {
            return match look_at(client, session, id, arm).await {
                Look::Rule(rule) => Ok(Taken::Stays(why(&rule).unwrap_or_else(|| MAY.into()))),
                Look::Gone => Ok(Taken::Away),
                Look::Nobody | Look::Unknown => Err(Problem::Unsure),
            };
        }
    }
    let guard = if said { "" } else { "&if_safe=1" };
    match alter(client, "DELETE", &format!("/v1/sessions/{session}/rules/{id}?arm={arm}{guard}"), None).await? {
        (200 | 404, _) => Ok(Taken::Away),
        (409, refused) if !said => Ok(Taken::Stays(refused["detail"].as_str().unwrap_or(MAY).into())),
        _ => Err(Problem::Unsure),
    }
}

/// Take back one of this copy's own faults. There is no way to name another's. `said` as for `take_away`. Gives why it stays armed, if it does.
async fn undo_in(client: &Client, faults: &Faults, id: &str, said: bool) -> Result<Option<String>, Problem> {
    let Some(entry) = faults.at(client).into_iter().find(|e| e.id == id) else {
        return Ok(None); // undone already
    };
    if let Taken::Stays(why) = take_away(client, &entry.session, id, entry.arm, said).await? {
        return Ok(Some(why));
    }
    faults.journal().gone(id);
    Ok(None)
}

#[tauri::command]
async fn undo(id: String, said: bool, faults: State<'_, Faults>) -> Result<Option<String>, Problem> {
    undo_in(&client(), &faults, &id, said).await
}

/// Whether `rule` is the one with this `id`, as it was armed then: another arming of the same id is somebody else's.
fn is_that(rule: &Value, id: &str, arm: u64) -> bool {
    rule["id"] == id && rule["arm"] == arm
}

/// What is known of a rule when it is looked at once.
enum Look {
    /// As the daemon tells it (`RuleStatus`).
    Rule(Value),
    /// It isn't there, or its session is gone.
    Gone,
    /// Nothing listens there any more, so no rule is left either.
    Nobody,
    /// No clear answer. What the app doesn't know, it doesn't undo.
    Unknown,
}

async fn look_at(client: &Client, session: &str, id: &str, arm: u64) -> Look {
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await {
        Ok((200, mut s)) => match s["rules"].as_array_mut() {
            Some(rules) => rules.iter_mut().find(|r| is_that(r, id, arm)).map_or(Look::Gone, |r| Look::Rule(r.take())),
            None => Look::Unknown,
        },
        Ok((404, _)) => Look::Gone,
        Err(_) if tokio::net::TcpStream::connect(client.addr).await.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => Look::Nobody,
        _ => Look::Unknown,
    }
}

/// Take back one that is done with, although nobody asked for it. Not while a phone's line is bad: any change ends a `lift` early, and nobody would
/// know why.
async fn undo_unasked(client: &Client, faults: &Faults, id: &str) -> Result<(), Problem> {
    if bad_line(client).await? {
        return Err(Problem::Busy);
    }
    undo_in(client, faults, id, false).await.map(drop)
}

/// Take away a rule that is done with, unasked: a reset would arm it again. Not one that keeps a write from the real API even so, or may. It
/// stays, and closing the app asks. One after another, and after the last bad line is over.
#[tauri::command]
async fn tidy(id: String, faults: State<'_, Faults>) -> Result<(), Problem> {
    tidy_in(&client(), &faults, &id, Duration::from_secs(2)).await
}

async fn tidy_in(client: &Client, faults: &Faults, id: &str, again: Duration) -> Result<(), Problem> {
    let _alone = faults.tidying.lock().await;
    loop {
        match undo_unasked(client, faults, id).await {
            Err(Problem::Busy) => tokio::time::sleep(again).await,
            done => return done,
        }
    }
}

/// Every rule of the session, in the order they are tried, whoever armed it. `Rule` in rules.ts.
async fn armed_in(client: &Client, session: &str) -> Result<Vec<Value>, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await? {
        // Not from `/rules`, which has each rule whole, with its answers and header values.
        (200, mut s) => s["rules"].as_array_mut().map(std::mem::take).ok_or(Problem::Unsure),
        (404, _) => Err(Problem::Ended),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn armed(session: String) -> Result<Vec<Value>, Problem> {
    armed_in(&client(), &session).await
}

/// A session's rules as zesty last described them, behind the numbers that the list of sessions had for them then.
type Described = (Value, Vec<Value>);

/// Those of each session, by zesty's address and its name.
#[derive(Default)]
struct Heard(Mutex<BTreeMap<(SocketAddr, String), Described>>);

static HEARD: Heard = Heard(Mutex::new(BTreeMap::new()));

/// As `armed_in`, and when the session began, for what is looked at every second: described anew only when the list says that something moved.
/// Describing a thousand rules holds up all traffic for a tenth of a second. What decides something asks with `armed_in`.
async fn shown_in(client: &Client, heard: &Heard, session: &str) -> Result<(u64, Vec<Value>), Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    let (200, list) = ask(client, "GET", "/v1/sessions", None).await? else { return Err(Problem::Unsure) };
    let sessions = list["sessions"].as_array().ok_or(Problem::Unsure)?;
    let s = sessions.iter().find(|s| s["name"] == session).ok_or(Problem::Ended)?;
    let began = s["started_ms"].as_u64().unwrap_or_default();
    // `armed` too: a rule whose time ran out moves no other number.
    let (at, now) = ((client.addr, session.to_string()), json!([s["rules_rev"], s["armed"], began]));
    let known = || heard.0.lock().unwrap_or_else(PoisonError::into_inner);
    // An older zesty has no such number.
    if s["rules_rev"].is_u64() && let Some((was, rules)) = known().get(&at) && *was == now {
        return Ok((began, rules.clone()));
    }
    let rules = armed_in(client, session).await?;
    let mut known = known();
    known.retain(|(addr, name), _| *addr == client.addr && sessions.iter().any(|s| s["name"] == **name));
    known.insert(at, (now, rules.clone()));
    Ok((began, rules))
}

#[tauri::command]
async fn rules(session: String) -> Result<Vec<Value>, Problem> {
    shown_in(&client(), &HEARD, &session).await.map(|(_, rules)| rules)
}

/// Cut an open WebSocket now. Whether it was open still. Nothing gets out by it: the app may only open another, which is judged by itself.
async fn cut_in(client: &Client, session: &str, flow: u64) -> Result<bool, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "POST", &format!("/v1/sessions/{session}/flows/{flow}/cut"), None).await? {
        (200, _) => Ok(true),
        (409, _) => Ok(false),
        (404, _) => Err(Problem::Ended),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn cut_now(session: String, flow: u64) -> Result<bool, Problem> {
    cut_in(&client(), &session, flow).await
}

/// What tests, agents and the command line saved: the heads, or one run whole. The daemon keeps no real host or path of the traffic in them.
async fn runs_in(client: &Client, id: Option<&str>) -> Result<Value, Problem> {
    if id.is_some_and(|id| !fault_proxy::runs::valid_id(id)) {
        return Err(Problem::Refused);
    }
    match ask(client, "GET", &id.map_or("/v1/runs".into(), |id| format!("/v1/runs/{id}")), None).await? {
        (200, found) => Ok(found),
        (404, _) => Err(Problem::Ended),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn runs() -> Result<Value, Problem> {
    runs_in(&client(), None).await
}

#[tauri::command]
async fn run(id: String) -> Result<Value, Problem> {
    runs_in(&client(), Some(&id)).await
}

/// Undo a rule that this window didn't arm: the page has asked first. `arm`: only as it was when the person saw it. `said` as for `take_away`.
async fn disarm_in(client: &Client, session: &str, id: &str, arm: u64, said: bool) -> Result<Option<String>, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    if !fault_proxy::rules::valid_id(id) {
        return Err(Problem::Refused);
    }
    Ok(match take_away(client, session, id, arm, said).await? {
        Taken::Stays(why) => Some(why),
        Taken::Away => None,
    })
}

#[tauri::command]
async fn disarm(session: String, id: String, arm: u64, said: bool) -> Result<Option<String>, Problem> {
    disarm_in(&client(), &session, &id, arm, said).await
}

/// The session's requests that have no answer yet. `Held` in rules.ts.
async fn held_in(client: &Client, session: &str) -> Result<Value, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "GET", &format!("/v1/sessions/{session}/flows?limit=1"), None).await? {
        (200, mut v) => Ok(v["waiting"].take()),
        _ => Err(Problem::Unsure),
    }
}

#[tauri::command]
async fn held(session: String) -> Result<Value, Problem> {
    held_in(&client(), &session).await
}

/// Take back all of them. One that can't be undone now stays in the journal, for the next opening. So does one that keeps a write from the
/// real API, or may, unless the person was told so of that very one, and said yes (`said`). At the first that a phone on a bad line holds up it
/// stops: each of the others would wait as long for the same answer.
async fn undo_all(client: &Client, faults: &Faults, limit: Duration, said: &HashSet<String>) {
    let all = async {
        let _none_on_its_way = faults.arming.lock().await;
        for entry in faults.at(client) {
            if undo_in(client, faults, &entry.id, said.contains(&entry.id)).await == Err(Problem::Busy) {
                break;
            }
        }
        answer::stop_keeping(client, faults).await;
    };
    let _ = tokio::time::timeout(limit, all).await;
}

/// The app is ending, and can neither ask nor wait: all its undos are sent at the same time. zesty finishes an undo also when nobody is there any more to
/// hear its answer, and judges them one by one, so of two rules that only together keep a write in one stays. This copy's bad lines go first: only that
/// frees what a phone that sleeps still holds, and an undo that zesty takes up before it would wait for that phone in vain.
async fn send_undos(client: &Client, faults: &Faults, limit: Duration) {
    let end = tokio::time::Instant::now() + limit;
    let _none_on_its_way = tokio::time::timeout(limit / 5, faults.arming.lock()).await;
    let lines = tokio::time::timeout(limit / 10, own_lines(client, faults)).await.unwrap_or_else(|_| faults.lines_at(client));
    let ends = lines.iter().cloned().map(|(session, id)| {
        let client = client.clone();
        ((), async move { end_line_in(&client, &session, id).await })
    });
    let ends = icon::each(end - tokio::time::Instant::now(), ends);
    let undos = async {
        if !lines.is_empty() {
            // Each call has a connection of its own, so sent first isn't there first.
            let off = async { while !own_lines(client, faults).await.is_empty() { tokio::time::sleep(Duration::from_millis(20)).await } };
            let _ = tokio::time::timeout(Duration::from_millis(300), off).await;
        }
        undo_at_once(client, faults, end - tokio::time::Instant::now()).await;
    };
    tokio::join!(ends, undos);
}

async fn undo_at_once(client: &Client, faults: &Faults, left: Duration) {
    let undos = faults.at(client).into_iter().map(|e| {
        let client = client.clone();
        (e.id.clone(), async move { take_away(&client, &e.session, &e.id, e.arm, false).await })
    });
    let (done, _) = tokio::join!(icon::each(left, undos), tokio::time::timeout(left, answer::stop_keeping(client, faults)));
    for (id, _) in done.into_iter().filter(|(_, done)| *done == Ok(Taken::Away)) {
        faults.journal().gone(&id);
    }
}

/// Do `work`, but wait for it no longer than `limit`. For the main thread: the app's workers may be waiting for that very
/// thread, to hand the page an answer, and a limit that those workers keep would then never end. The system keeps this one.
fn within(limit: Duration, work: impl FnOnce() + Send + 'static) {
    let (done, over) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        work();
        let _ = done.send(());
    });
    let _ = over.recv_timeout(limit);
}

/// A fault of this copy at closing time.
struct Waiting {
    entry: Entry,
    /// It can still fail a request.
    live: bool,
    /// What undoing it lets out, or may.
    why: Option<String>,
    /// The daemon said nothing in time.
    silent: bool,
    /// The daemon is too old to say it.
    older: bool,
}

/// What is said where the daemon has no sentence, or none for just these.
const MAY: &str = "Undone, a write may reach the real API.";

/// What undoing `rule` lets out, in the daemon's words. An older daemon has none for any rule: then it may.
fn why(rule: &Value) -> Option<String> {
    rule["if_undone"].as_str().or_else(|| older(rule).then_some(MAY)).map(str::to_string)
}

/// Whether it comes from a daemon that doesn't say what a rule does.
fn older(rule: &Value) -> bool {
    !rule["says"].is_string()
}

/// What the page asks before the window closes.
#[derive(serde::Serialize, Default, Debug, PartialEq)]
struct Closing {
    /// How many can still fail a request.
    count: usize,
    /// How many are used up.
    used: usize,
    why: Vec<String>,
    /// Why no more is known.
    silent: bool,
    older: bool,
}

/// Look at what closing would undo, for at most `limit`, and remember of which it says that a write may get out: a yes to that is for these only.
async fn closing_undoes(client: &Client, faults: &Faults, limit: Duration) -> Closing {
    let end = tokio::time::Instant::now() + limit;
    let left = waiting(client, faults, end).await;
    let mut closing = Closing { count: left.iter().filter(|w| w.live).count(), used: left.iter().filter(|w| !w.live).count(), why: left.iter().filter_map(|w| w.why.clone()).collect(), silent: left.iter().any(|w| w.silent), older: left.iter().any(|w| w.older) };
    let mut told: HashSet<&str> = left.iter().filter(|w| w.why.is_some()).map(|w| w.entry.session.as_str()).collect();
    // Together they may let out more than each alone. Where one is unknown, that is said already.
    let sessions: std::collections::BTreeSet<&str> = left.iter().map(|w| w.entry.session.as_str()).collect();
    for session in sessions {
        let own: Vec<&Waiting> = left.iter().filter(|w| w.entry.session == session).collect();
        if own.len() < 2 || own.iter().any(|w| w.silent) {
            continue;
        }
        match tokio::time::timeout_at(end, ask(client, "GET", &format!("/v1/sessions/{session}"), None)).await {
            Ok(Ok((200, s))) => {
                if let Some(all) = s["if_all_undone"].as_str() {
                    let only_ours = s["rules"].as_array().is_some_and(|rules| rules.iter().all(|r| own.iter().any(|w| r["id"] == *w.entry.id)));
                    closing.why.push(if only_ours { all.into() } else { MAY.into() });
                    told.insert(session);
                }
            }
            Ok(Ok((404, _))) => {}
            _ => {
                closing.why.push(MAY.into());
                closing.silent = true;
                told.insert(session);
            }
        }
    }
    closing.why.sort_unstable();
    closing.why.dedup();
    *faults.shown() = left.iter().filter(|w| told.contains(w.entry.session.as_str())).map(|w| w.entry.id.clone()).collect();
    closing
}

/// This copy's faults that can still fail a request, those that keep a write in although they are used up, and those that nothing is known
/// about by `end`. Any other that is used up, or gone with its session, is tidied away, but not while the request that used it up is still held.
async fn waiting(client: &Client, faults: &Faults, end: tokio::time::Instant) -> Vec<Waiting> {
    let unknown = |entry| Waiting { entry, live: true, why: Some(MAY.into()), silent: true, older: false };
    let Ok(_none_on_its_way) = tokio::time::timeout_at(end, faults.arming.lock()).await else { return faults.at(client).into_iter().map(unknown).collect() };
    let mut found = Vec::new();
    for entry in faults.at(client) {
        let rule = match tokio::time::timeout_at(end, look_at(client, &entry.session, &entry.id, entry.arm)).await.unwrap_or(Look::Unknown) {
            Look::Rule(rule) => rule,
            Look::Gone => {
                faults.journal().gone(&entry.id);
                continue;
            }
            Look::Nobody => continue,
            Look::Unknown => {
                found.push(unknown(entry));
                continue;
            }
        };
        let live = rule["remaining"] != 0;
        let why = why(&rule);
        if live || why.is_some() {
            found.push(Waiting { entry, live, why, silent: false, older: older(&rule) });
            continue;
        }
        let served = format!("/v1/sessions/{}/flows?limit=1&rule={}", entry.session, entry.id);
        if let Ok(Ok((200, page))) = tokio::time::timeout_at(end, ask(client, "GET", &served, None)).await
            && page["flows"].get(0).is_some()
        {
            let _ = tokio::time::timeout_at(end, undo_unasked(client, faults, &entry.id)).await;
        }
    }
    found
}

/// The faults of this copy, and those it took over from one that crashed. The page asks each time a stream opens, so that
/// none can be armed and out of its sight.
#[tauri::command]
async fn left(faults: State<'_, Faults>) -> Result<Vec<Entry>, Problem> {
    Ok(waiting(&client(), &faults, tokio::time::Instant::now() + Duration::from_secs(5)).await.into_iter().filter(|w| w.live && !w.silent).map(|w| w.entry).collect())
}

/// All that this copy has in its journal here, used up or not: closing will ask about them. `left` gives only those that can still be met.
#[tauri::command]
fn own(faults: State<'_, Faults>) -> Vec<Entry> {
    faults.at(&client())
}

/// A rule that an earlier run left armed, as it could not ask. `Earlier` in rules.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
struct Earlier {
    id: String,
    session: String,
    says: String,
    why: String,
    /// The daemon is too old to say more.
    older: bool,
}

/// What an earlier run left that keeps a write from the real API: to be asked about, once. An answer that doesn't come is asked for again.
async fn earlier_in(client: &Client, faults: &Faults) -> Vec<Earlier> {
    let told = |id: &str| faults.earlier.lock().map(|mut ids| ids.remove(id));
    let mut found = Vec::new();
    for entry in faults.at(client) {
        if !faults.earlier.lock().is_ok_and(|ids| ids.contains(&entry.id)) {
            continue;
        }
        match look_at(client, &entry.session, &entry.id, entry.arm).await {
            Look::Rule(rule) => {
                let _ = told(&entry.id);
                if let Some(why) = why(&rule) {
                    let Wanted { method, path, host, .. } = &entry.wanted;
                    let says = rule["says"].as_str().map_or_else(|| format!("A fault for {method} {path} on {host}."), str::to_string);
                    found.push(Earlier { says, why, older: older(&rule), id: entry.id, session: entry.session });
                }
            }
            Look::Gone => drop(told(&entry.id)),
            Look::Nobody | Look::Unknown => {}
        }
    }
    found
}

#[tauri::command]
async fn earlier(faults: State<'_, Faults>) -> Result<Vec<Earlier>, Problem> {
    Ok(earlier_in(&client(), &faults).await)
}

/// A fault that somebody else armed.
#[derive(Debug, PartialEq)]
struct Other {
    session: String,
    id: String,
    arm: u64,
    by: String,
    /// It keeps a write from the real API, or may: nobody undoes it without having been asked about it.
    keeps: bool,
}

/// Those in any session. None: zesty didn't say.
async fn others(client: &Client, faults: &Faults) -> Option<Vec<Other>> {
    let own = faults.at(client);
    let (200, list) = ask(client, "GET", "/v1/sessions", None).await.ok()? else { return None };
    let mut found = Vec::new();
    for s in list["sessions"].as_array()?.iter().filter(|s| s["armed"].as_u64().is_some_and(|n| n > 0)) {
        let session = s["name"].as_str()?;
        let rules = match armed_in(client, session).await {
            Ok(rules) => rules,
            Err(Problem::Ended) => continue,
            Err(_) => return None,
        };
        for rule in rules.iter().filter(|r| r["spent"] != true && !own.iter().any(|e| e.session == session && is_that(r, &e.id, e.arm))) {
            found.push(Other { session: session.into(), id: rule["id"].as_str()?.into(), arm: rule["arm"].as_u64()?, by: rule["by"].as_str().unwrap_or("somebody").into(), keeps: why(rule).is_some() });
        }
    }
    Some(found)
}

/// What quitting couldn't undo, as a phone on a bad line held it up. `Left` in Closing.svelte.
#[derive(serde::Serialize, Debug, Default, PartialEq)]
struct Left {
    /// The sessions whose phone's line was to end, and may still be bad.
    lines: Vec<String>,
    own: Vec<Entry>,
    /// Those of others, if they were to go too. None: zesty didn't say.
    others: Option<usize>,
}

/// Undo this copy's faults, and those of others too if `all`, but for one that keeps a write from the real API, or may. Bad lines come first, or
/// each undo would wait for them. `waits`: a phone's line is bad. A daemon that doesn't answer can't keep the app open.
async fn undo_to_quit(client: &Client, faults: &Faults, all: bool, waits: bool) -> Left {
    let limit = |secs| Duration::from_secs(if waits { 25 } else { secs });
    let mut lines = faults.lines_at(client);
    let _ = tokio::time::timeout(limit(3), async {
        let _none_on_its_way = faults.arming.lock().await;
        lines = own_lines(client, faults).await;
        if all {
            let more: Vec<_> = bad_lines(client).await.unwrap_or_default().into_iter().map(|l| (l.session, l.id)).filter(|l| !lines.contains(l)).collect();
            lines.extend(more);
        }
        while let Some((session, id)) = lines.first() {
            if end_line_in(client, session, *id).await.is_err() {
                break; // the rest would get no answer either
            }
            lines.remove(0);
        }
    })
    .await;
    if all {
        let _ = tokio::time::timeout(limit(10), async {
            for o in others(client, faults).await.unwrap_or_default() {
                if disarm_in(client, &o.session, &o.id, o.arm, false).await == Err(Problem::Busy) {
                    break;
                }
            }
        })
        .await;
    }
    let said = faults.shown().clone();
    undo_all(client, faults, limit(3), &said).await;
    if !waits {
        return Left { others: Some(0), ..Left::default() };
    }
    Left { lines: lines.into_iter().map(|(session, _)| session).collect(), own: faults.at(client), others: if all { others(client, faults).await.map(|o| o.iter().filter(|o| !o.keeps).count()) } else { Some(0) } }
}

/// What `work` gives, and `say` meanwhile, once it has taken a second.
async fn or_say<T>(work: impl Future<Output = T>, say: impl FnOnce()) -> T {
    let mut work = std::pin::pin!(work);
    if let Ok(done) = tokio::time::timeout(Duration::from_secs(1), &mut work).await {
        return done;
    }
    say();
    work.await
}

/// Undo what was armed here, then quit. `now`: without waiting for it any longer.
#[tauri::command]
async fn close(all: bool, now: bool, window: tauri::Window) {
    let (client, faults) = (client(), window.state::<Faults>());
    // From here on quitting again doesn't wait.
    faults.closing.store(true, Ordering::Relaxed);
    let tell = |event: &str, detail: Value| {
        let _ = window.show().and(window.unminimize());
        window.webviews().first().is_some_and(|page| page.eval(format!("dispatchEvent(new CustomEvent('{event}', {{ detail: {detail} }}))")).is_ok())
    };
    if !now {
        let waits = bad_line(&client).await == Ok(true);
        // Often there is nothing to wait for, and then a hidden window stays away.
        let left = or_say(undo_to_quit(&client, &faults, all, waits), || _ = waits && tell("closing-waits", Value::Null)).await;
        if left != (Left { others: Some(0), ..Left::default() }) && tell("closing-left", json!(left)) {
            return;
        }
    }
    let _ = window.destroy();
}

/// Not closing after all.
#[tauri::command]
fn stay(faults: State<'_, Faults>) {
    faults.closing.store(false, Ordering::Relaxed);
    faults.asked.store(false, Ordering::Relaxed);
    faults.shown().clear();
}

/// Whether the page has an edit that closing would drop.
#[tauri::command]
fn editing(on: bool, faults: State<'_, Faults>) {
    faults.editing.store(on, Ordering::Relaxed);
}

/// Closing the window isn't quitting: the icon goes on, and shows the faults. That is said once.
fn goes_on(window: &tauri::Window) {
    let said = window.app_handle().path().app_data_dir().map(|d| d.join("closing-said"));
    if !said.as_ref().is_ok_and(|p| p.exists()) && let Some(page) = window.webviews().first() {
        // Kept before it is said: a page that hangs can't keep the window open a second time.
        let kept = said.is_ok_and(|p| p.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(p, "")).is_ok());
        let count = window.state::<Faults>().at(&client()).len();
        if kept && page.eval(format!("dispatchEvent(new CustomEvent('goes-on', {{ detail: {count} }}))")).is_ok() {
            return;
        }
    }
    let _ = window.hide();
}

#[tauri::command]
fn go_on(window: tauri::Window) {
    let _ = window.hide();
}

/// The app is to quit: undo what was armed here, asking first if a request could still meet it, if others have something armed, or a phone's line bad, that
/// nothing would show any more, or if an edit would be lost. Asked again while the page asks it counts as a yes, so a page that hangs can't keep the app open.
fn quit(window: &tauri::Window) {
    let faults = window.state::<Faults>();
    if faults.closing.load(Ordering::Relaxed) {
        let _ = window.destroy(); // it was waiting for a phone
        return;
    }
    let editing = faults.editing.load(Ordering::Relaxed);
    let sure = faults.asked.swap(true, Ordering::Relaxed);
    let window = window.clone();
    tauri::async_runtime::spawn(async move {
        let faults = window.state::<Faults>();
        let undoes = if sure || faults.nothing_to_do(&client()) { Closing::default() } else { closing_undoes(&client(), &faults, Duration::from_secs(3)).await };
        let found = if sure { Some(Vec::new()) } else { tokio::time::timeout(Duration::from_secs(3), others(&client(), &faults)).await.ok().flatten() };
        let lines = if sure { Some(Vec::new()) } else { tokio::time::timeout(Duration::from_secs(3), bad_lines(&client())).await.ok().flatten() };
        // No answer isn't "nobody", unless zesty is gone, and its rules with it.
        let unknown = (found.is_none() || lines.is_none()) && !matches!(find(&client(), Duration::from_secs(1)).await, Daemon::Missing { .. });
        let (others, lines) = (found.unwrap_or_default(), lines.unwrap_or_default());
        let own: HashSet<u64> = faults.lines().iter().filter(|(at, ..)| *at == client().addr).map(|(.., id)| *id).collect();
        if undoes == Closing::default() && others.is_empty() && lines.is_empty() && !unknown && (sure || !editing) {
            close(false, false, window.clone()).await;
        } else if let Some(page) = window.webviews().first() {
            let _ = window.show().and(window.unminimize()).and(window.set_focus());
            let mut detail = json!(undoes);
            detail["editing"] = json!(editing);
            detail["unknown"] = json!(unknown);
            detail["others"] = json!(others.len());
            detail["lines"] = lines.iter().map(|l| json!({"name": l.name, "id": l.id, "line": l.line, "left_secs": l.left_secs, "by": l.by, "own": own.contains(&l.id)})).collect();
            detail["by"] = json!(others.iter().map(|o| &o.by).collect::<std::collections::BTreeSet<_>>());
            detail["keeps"] = json!(others.iter().filter(|o| o.keeps).count());
            let _ = page.eval(format!("dispatchEvent(new CustomEvent('closing', {{ detail: {detail} }}))"));
        }
    });
}

/// How a fault stands, or would. `Check` in fault.ts.
#[derive(serde::Serialize, Debug, Default, PartialEq)]
struct Check {
    /// What the rules armed now would do with the request (`FlowExplained`). None: the daemon no longer has it.
    explained: Option<Value>,
    /// The rule asked about (`RuleStatus`). None: it isn't armed any more.
    rule: Option<Value>,
    /// The newest request it handled (`Flow`).
    served: Option<Value>,
    /// The first one like it that began after it had ended: what the app did next.
    next: Option<Value>,
    /// When the session began, in Unix ms.
    started_ms: u64,
}

async fn check_in(client: &Client, heard: &Heard, session: &str, flow: u64, rule: Option<(&str, u64)>) -> Result<Check, Problem> {
    if rule.is_some_and(|(id, _)| !ours(id)) {
        return Err(Problem::Refused);
    }
    let (started_ms, rules) = shown_in(client, heard, session).await?;
    let base = format!("/v1/sessions/{session}");
    let mut check = Check { started_ms, ..Default::default() };
    if let Some((id, arm)) = rule {
        check.rule = rules.into_iter().find(|r| is_that(r, id, arm));
        if let (200, mut page) = ask(client, "GET", &format!("{base}/flows?limit=1&rule={id}"), None).await? {
            check.served = page["flows"].get_mut(0).map(Value::take);
        }
        // A WebSocket names its rule from the opening on: only one that was cut was served.
        if check.served.as_ref().is_some_and(|f| f["method"] == fault_proxy::engine::WEBSOCKET)
            && let (200, mut page) = ask(client, "GET", &format!("{base}/flows?limit=1&rule={id}&outcome=failed%3Acut"), None).await?
        {
            check.served = page["flows"].get_mut(0).map(Value::take);
        }
        if let Some(served) = &check.served {
            check.next = next(client, &base, served).await?;
        }
    }
    if let (200, explained) = ask(client, "GET", &format!("{base}/flows/{flow}/explain"), None).await? {
        check.explained = Some(explained);
    }
    Ok(check)
}

/// The first request to the same method, host and path that began after `served` had ended. One that was under way already
/// is no answer to what the app got. Of a WebSocket the first that opened, if one did: an app tries until it is back.
async fn next(client: &Client, base: &str, served: &Value) -> Result<Option<Value>, Problem> {
    let text = |key: &str| served[key].as_str().map(str::to_string);
    let end = served["at_ms"].as_u64().unwrap_or_default() + served["duration_ms"].as_u64().unwrap_or_default();
    // Asked for first, as a page holds 100 and an app may be refused more often than that.
    let opened = (served["method"] == fault_proxy::engine::WEBSOCKET).then_some("101");
    for status in opened.map(Some).into_iter().chain([None]) {
        // As a filter, `{x}` and `*` would mean something else.
        let path = text("path").filter(|p| !p.contains(['{', '*']));
        let query = fault_proxy::client::query(&[("limit", Some("100".into())), ("since", served["id"].as_u64().map(|id| id.to_string())), ("method", text("method")), ("host", text("host")), ("path", path), ("status", status.map(str::to_string))]);
        let (200, mut page) = ask(client, "GET", &format!("{base}/flows?{query}"), None).await? else { return Ok(None) };
        let later = page["flows"].as_array_mut().map(std::mem::take).unwrap_or_default();
        let first = later.into_iter().filter(|f| f["path"] == served["path"] && f["at_ms"].as_u64() >= Some(end)).min_by_key(|f| f["at_ms"].as_u64());
        if first.is_some() {
            return Ok(first);
        }
    }
    Ok(None)
}

/// What is known about a session's way in, for a window that has nothing to show yet. `About` in setup.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
struct About {
    port: Option<u64>,
    peer: Option<String>,
    address: Option<std::net::IpAddr>,
    /// The hosts it was told to read. Without any it reads those that its rules name.
    targets: Vec<String>,
    /// Which state of them this is. None: this daemon can't change them while it runs.
    rev: Option<u64>,
}

/// What came of `read_host`. `Read` in reads.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Read {
    Done { targets: Vec<String>, rev: Option<u64>, added: Vec<String> },
    /// Nothing was changed: a write may get out by it, and nobody was told.
    Ask { why: String },
    /// Nothing was changed: the hosts aren't those that the person saw, or the session is another one.
    Changed,
}

fn texts(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

/// Have `session` read `host`, or `stop` it. `rev`: the person was told that a write may get out by it and said yes, when the hosts were at that
/// state. Without it the daemon refuses if one may, and that is what to ask with. Stopping is always asked about first.
async fn read_in(client: &Client, session: &str, host: &str, stop: bool, rev: Option<u64>) -> Result<Read, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_*:".contains(&b)) || stop && rev.is_none() {
        return Err(Problem::Refused);
    }
    let targets = format!("/v1/sessions/{session}/targets");
    let guard = rev.map_or("if_safe=1".into(), |rev| format!("rev={rev}"));
    let done = if stop {
        alter(client, "DELETE", &format!("{targets}/{host}?{guard}"), None).await?
    } else {
        alter(client, "POST", &format!("{targets}?{guard}"), Some(&json!({ "host": host }).to_string())).await?
    };
    match done {
        (200, s) => Ok(Read::Done { targets: texts(&s["targets"]), rev: s["targets_rev"].as_u64(), added: texts(&s["added"]) }),
        (409, _) if rev.is_some() => Ok(Read::Changed),
        (409, refused) => Ok(Read::Ask { why: refused["detail"].as_str().unwrap_or(MAY).into() }),
        (404, _) if stop => Ok(Read::Changed),
        (404, _) => Err(Problem::Ended),
        (400..500, _) => Err(Problem::Refused),
        _ => Err(Problem::Unsure),
    }
}

/// What the end of `session` lets out, in the daemon's words. None: nothing, or it doesn't say.
async fn ended_in(client: &Client, session: &str) -> Option<String> {
    fault_proxy::sessions::check_name(session).ok()?;
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await {
        Ok((404, s)) => s["detail"].as_str()?.strip_prefix(&format!("no session {session}. ")).map(str::to_string),
        _ => None,
    }
}

#[tauri::command]
async fn ended(session: String) -> Option<String> {
    ended_in(&client(), &session).await
}

#[tauri::command]
async fn read_host(session: String, host: String, stop: bool, rev: Option<u64>) -> Result<Read, Problem> {
    read_in(&client(), &session, &host, stop, rev).await
}

async fn about_in(client: &Client, session: &str) -> Result<(u64, About), Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await? {
        (200, s) => {
            // The address on the default route. Nothing is sent: connecting a UDP socket only picks one.
            let address = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and(s.local_addr())).ok().map(|a| a.ip());
            let about = About { port: s["client"]["port"].as_u64(), peer: s["client"]["wireguard_peer"].as_str().map(str::to_string), address, targets: texts(&s["targets"]), rev: s["targets_rev"].as_u64() };
            Ok((s["started_ms"].as_u64().unwrap_or_default(), about))
        }
        (404, _) => Err(Problem::Ended),
        _ => Err(Problem::Unsure),
    }
}

/// When the session began (Unix ms), and how something can be pointed at it.
#[tauri::command]
async fn about(session: String) -> Result<(u64, About), Problem> {
    about_in(&client(), &session).await
}

/// What the rules would do with a request seen before, and how a rule armed here stands. It changes nothing.
#[tauri::command]
async fn check(session: String, flow: u64, rule: Option<(String, u64)>) -> Result<Check, Problem> {
    check_in(&client(), &HEARD, &session, flow, rule.as_ref().map(|(id, arm)| (id.as_str(), *arm))).await
}

/// Who arms, for zesty.
const NAME: &str = "zesty Studio";
const QUIT: &str = "quit";
/// Menu id, words, key, and what it does to the size of the page. The built-in keys would need the page to have a permission.
type Zoom = (&'static str, &'static str, &'static str, fn(f64) -> f64);
const ZOOM: [Zoom; 3] =
    [("larger", "Larger", "CmdOrCtrl+=", |z| (z + 0.2).min(3.0)), ("smaller", "Smaller", "CmdOrCtrl+-", |z| (z - 0.2).max(0.6)), ("actual", "Actual Size", "CmdOrCtrl+0", |_| 1.0)];

/// The usual menu, with sizes for the page. Quit closes the window like its close button does: the system's own asks nobody.
fn menu(app: &tauri::AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::default(app)?;
    if let Some(first) = menu.items()?.first().and_then(|item| item.as_submenu().cloned()) {
        if let Some(quit) = first.items()?.last() {
            first.remove(quit)?;
        }
        first.append(&MenuItem::with_id(app, QUIT, "Quit zesty Studio", true, Some("CmdOrCtrl+Q"))?)?;
    }
    let view = menu.items()?.iter().filter_map(|item| item.as_submenu().cloned()).find(|m| m.text().is_ok_and(|t| t == "View"));
    if let Some(view) = view {
        for (id, words, key, _) in ZOOM {
            view.append(&MenuItem::with_id(app, id, words, true, Some(key))?)?;
        }
    }
    Ok(menu)
}

fn main() {
    let zoom = Mutex::new(1.0);
    tauri::Builder::default()
        .manage(Watching::default())
        .menu(menu)
        .on_menu_event(move |app, event| {
            if icon::pressed(app, event.id().as_ref()) {
                return;
            }
            let Some(window) = app.get_webview_window("main") else { return };
            if event.id() == QUIT {
                quit(&window.as_ref().window());
            } else if let Some((.., change)) = ZOOM.iter().find(|(id, ..)| event.id() == id)
                && let Ok(mut zoom) = zoom.lock()
            {
                *zoom = change(*zoom);
                let _ = window.set_zoom(*zoom);
            }
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::Focused(is) = event {
                icon::front(window.app_handle(), *is);
            }
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                if window.try_state::<icon::There>().is_some() { goes_on(window) } else { quit(window) }
            }
        })
        .setup(|app| {
            app.manage(settings::Settings::open(app.path().app_data_dir()?));
            let worn = worn::Worn::open(&app.path().app_data_dir()?);
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_theme(Some(worn.theme()));
            }
            app.manage(worn);
            let journal = Journal::open(&app.path().app_data_dir()?.join("armed")).unwrap_or_default();
            let earlier = journal.entries.iter().map(|e| e.id.clone()).collect();
            app.manage(Faults { earlier: Mutex::new(earlier), journal: Mutex::new(journal), ..Default::default() });
            if let Err(e) = icon::show(app.handle()) {
                eprintln!("no icon in the menu bar: {e}");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![daemon, watch, armed, rules, disarm, held, check, preview, arm, undo, tidy, left, own, read_host, ended, cut_now, runs, run, earlier, close, go_on, stay, editing, about, begin::start, begin::stop, begin::check_setup, begin::use_other, settings::agents, settings::settings, settings::set, let_agents, make_bad, end_line, cut_short, worn::look_kept, worn::look_keep, icon::look, answer::answer, answer::compare, answer::keep, answer::change])
        .build(tauri::generate_context!())
        .expect("zesty Studio could not start")
        .run(|app, event| {
            // A click on the Dock's icon.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                icon::open(app, "");
            }
            // Quit from the Dock, or by logging out, comes straight here: too late to ask, not to undo what needs no asking.
            if let tauri::RunEvent::Exit = event {
                let faults = app.state::<Faults>();
                faults.closing.store(true, Ordering::Relaxed);
                let app = app.clone();
                within(Duration::from_secs(2), move || {
                    if let Ok(own) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        own.block_on(send_undos(&client(), &app.state::<Faults>(), Duration::from_millis(1900)));
                    }
                });
                drop(std::mem::take(&mut *faults.journal()));
            }
        });
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
pub(crate) mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;

    use super::*;

    pub const SECRET: &str = "the-control-secret";

    /// A stand-in daemon that gives one reply (none: it reads the request and stays silent), then what `find` made of it.
    fn found(reply: Option<(u16, Value)>) -> (Daemon, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            let n = sock.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..n]).into_owned();
            match reply {
                Some((status, body)) => {
                    let body = body.to_string();
                    write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                }
                None => drop(sock.read(&mut [0; 1])), // until the app gives up
            }
            request
        });
        let daemon = found_at(addr);
        (daemon, server.join().unwrap())
    }

    fn found_at(addr: SocketAddr) -> Daemon {
        tauri::async_runtime::block_on(find(&Client::new(addr, SECRET.into()), Duration::from_millis(500)))
    }

    /// A health reply that also repeats the secret, as nothing should.
    fn health(features: &[&str]) -> Value {
        serde_json::json!({"version": "9.9.9", "proxy": "127.0.0.1:8899", "sessions": ["default", "phone"], "features": features, "echo": SECRET})
    }

    #[test]
    fn a_daemon_that_streams_flows_is_connected() {
        let (daemon, request) = found(Some((200, health(&["har_share", "flow_stream"]))));
        assert!(matches!(&daemon, Daemon::Connected { version, proxy, sessions, .. } if version == "9.9.9" && proxy == "127.0.0.1:8899" && sessions == &["default", "phone"]), "{daemon:?}");
        assert!(request.starts_with("GET /v1/health ") && request.contains(SECRET), "{request}");
    }

    #[test]
    fn agents_may_let_writes_through_only_if_zesty_says_so() {
        let let_them = |status: u16, reply: Value| answered(vec![(status, reply)], async |c| let_agents_in(&c, "allow_writes", true).await);
        let (got, requests) = let_them(200, json!({"allow_writes": true}));
        assert_eq!((got, requests[0].starts_with("POST /v1/agents "), requests[0].ends_with(r#"{"allow_writes":true}"#)), (Ok(String::new()), true, true));
        assert_eq!(let_them(200, json!({"allow_writes": false})).0, Err(Problem::Unsure), "it says otherwise");
        assert_eq!(let_them(200, json!({})).0, Err(Problem::Unsure));
        assert_eq!(answered(vec![], async |c| let_agents_in(&c, "anything", true).await).0, Err(Problem::Refused), "never sent");
        assert_eq!(agents_may(&json!({"agents_allow_writes": false})).collect::<Vec<_>>(), [("allow_writes", false)], "an older zesty has only this one, or none");
        assert_eq!(agents_may(&json!({"agents_slow_phones": true})).collect::<Vec<_>>(), [("slow_phones", true)]);
        assert_eq!(let_them(500, json!({"detail": "not changed: the disk is full"})).0, Ok("zesty: not changed: the disk is full".into()));
        assert!(!let_them(404, json!({})).0.unwrap().is_empty(), "an older zesty has no such setting: nothing is done, and that is said");
    }

    #[test]
    fn of_devices_and_sessions_the_page_gets_what_its_list_shows_and_no_more() {
        let devices = json!({"devices": [
            {"id": "android:SERIAL", "kind": "android", "session": "phone", "names": ["Jo’s phone"], "port": 1, "open_connections": 0, "connected_ms_ago": 70},
            {"id": "android:emulator-5554", "kind": "android", "session": "emu", "open_connections": 1},
            {"id": "wireguard:p", "kind": "wireguard", "session": "p", "names": ["p"], "open_connections": 0, "connected_ms_ago": 400_000, "handshake_ms_ago": 179_999, "network": {"line": "slow", "id": 4, "left_secs": 9, "by": "codex"}},
            {"id": "wireguard:q", "kind": "wireguard", "names": ["q"], "open_connections": 0, "handshake_ms_ago": 180_000, "old_address": {"was": "192.0.2.1:51820", "now": "192.0.2.2:51820"}},
        ]});
        let sessions = json!({"sessions": [{"name": "phone", "armed": 2, "flows": 9, "hosts": ["h.test"], "rules_rev": 4, "started_ms": 7, "allow_writes": ["POST /a"], "client": {"source": "192.0.2.1"}}, {"name": "old", "armed": 1, "flows": 0, "allow_writes": null}]});
        let (daemon, requests) = answered(vec![(200, health(&["flow_stream"])), (200, devices), (200, sessions)], async |c| find(&c, Duration::from_secs(5)).await);
        let Daemon::Connected { devices, counts, .. } = daemon else { panic!("{daemon:?}") };
        assert_eq!(devices, [
            json!({"session": "phone", "names": ["Jo’s phone"], "kind": "android", "on": false, "seen_ms": 70, "read_ms": null, "hung": null, "attached_earlier": false, "old_address": null, "network": null}),
            json!({"session": "emu", "names": [], "kind": "emulator", "on": true, "seen_ms": null, "read_ms": null, "hung": null, "attached_earlier": false, "old_address": null, "network": null}),
            json!({"session": "p", "names": ["p"], "kind": "wireguard", "on": true, "seen_ms": 179_999, "read_ms": null, "hung": null, "attached_earlier": false, "old_address": null, "network": {"line": "slow", "id": 4, "left_secs": 9, "by": "codex"}}),
            json!({"session": null, "names": ["q"], "kind": "wireguard", "on": false, "seen_ms": 180_000, "read_ms": null, "hung": null, "attached_earlier": false, "old_address": {"was": "192.0.2.1:51820", "now": "192.0.2.2:51820"}, "network": null}),
        ]);
        assert_eq!(counts, [json!({"name": "phone", "armed": 2, "flows": 9, "hosts": ["h.test"], "rules_rev": 4, "started_ms": 7, "allow_writes": ["POST /a"]}), json!({"name": "old", "armed": 1, "flows": 0})], "what isn't said isn't made up");
        let whole = json!({"name": "x", "armed": 0, "flows": 0, "hosts": ["h.test"]});
        assert_eq!(count(&whole), Some(whole.clone()));
        for (key, odd) in [("armed", Value::Null), ("armed", json!("2")), ("flows", Value::Null), ("name", json!(7))] {
            let mut s = whole.clone();
            s[key] = odd;
            assert_eq!(count(&s), None, "{s}");
        }
        for odd in [Value::Null, json!(false), json!("POST /a"), json!([1])] {
            let mut s = whole.clone();
            s["allow_writes"] = odd;
            assert_eq!(count(&s), Some(whole.clone()), "{s}");
        }
        assert_eq!(asked(&requests), ["GET /v1/health", "GET /v1/devices", "GET /v1/sessions"], "however many sessions there are");
        // An error there is no reason to lose the daemon.
        let (daemon, _) = answered(vec![(200, health(&["flow_stream"])), (500, json!({"error": "x"})), (500, json!({}))], async |c| find(&c, Duration::from_secs(5)).await);
        assert!(matches!(daemon, Daemon::Connected { devices, counts, .. } if devices.is_empty() && counts.is_empty()));
    }

    #[test]
    fn a_hang_up_is_passed_on_until_that_host_was_read_and_only_an_alert_makes_it_certain() {
        let hung = |read: Value, failed: Value| place(&json!({"id": "port:1", "kind": "port", "decrypted": read, "handshake_failed": failed}))["hung"].clone();
        let failed = json!({"host": "h", "ms_ago": 600});
        assert_eq!(hung(Value::Null, failed.clone()), json!({"host": "h", "ms": 600, "refused": false}));
        assert_eq!(hung(json!({"host": "h", "ms_ago": 100}), failed.clone()), Value::Null, "read since");
        assert_eq!(hung(json!({"host": "h", "ms_ago": 900}), failed.clone()), Value::Null, "read before: a spare connection");
        assert_eq!(hung(json!({"host": "h", "ms_ago": 900}), json!({"host": "h", "ms_ago": 600, "alert": "UnknownCA"}))["refused"], true, "read before, but now it says no");
        assert_eq!(hung(json!({"host": "other", "ms_ago": 900}), failed.clone())["host"], "h", "another host says nothing about this one");
        assert_eq!(hung(json!({"host": "other", "ms_ago": 100}), failed), Value::Null, "it goes on working");
        assert_eq!(hung(Value::Null, Value::Null), Value::Null);
        for (alert, refused) in [("UnknownCA", true), ("HandshakeFailure", false)] {
            assert_eq!(hung(Value::Null, json!({"host": "h", "ms_ago": 1, "alert": alert}))["refused"], refused);
        }
    }

    #[test]
    fn what_agents_show_is_passed_on_and_an_older_daemon_has_no_such_stream() {
        let run = |reply: &'static str| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
            let server = std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let mut request = [0; 2048];
                let n = sock.read(&mut request).unwrap();
                sock.write_all(reply.as_bytes()).unwrap();
                String::from_utf8_lossy(&request[..n]).into_owned()
            });
            let heard = Mutex::new(Vec::new());
            let relay = follow::relay(|| client.clone(), "/v1/show/stream", page(|e| { heard.lock().unwrap().push(e.event.clone()); e.event != "show" }), Duration::from_secs(2), Duration::from_millis(1));
            tauri::async_runtime::block_on(async { tokio::time::timeout(Duration::from_secs(5), relay).await }).expect("it stops");
            (heard.into_inner().unwrap(), server.join().unwrap())
        };
        let (heard, request) = run("HTTP/1.0 200 OK\r\n\r\nevent: show\ndata: {\"session\":\"phone\"}\n\n");
        assert_eq!(heard, ["open", "show"]);
        assert!(request.starts_with("GET /v1/show/stream ") && request.contains(SECRET));
        assert_eq!(run("HTTP/1.0 404 Not Found\r\n\r\n{\"detail\":\"no route GET /v1/show/stream\"}").0, ["missing"]);
    }

    #[test]
    fn one_that_cannot_is_old() {
        assert!(matches!(found(Some((200, health(&["har_share"])))).0, Daemon::Old { version, .. } if version == "9.9.9"));
        let mut before_features = health(&[]);
        before_features.as_object_mut().unwrap().shift_remove("features");
        assert!(matches!(found(Some((200, before_features))).0, Daemon::Old { .. }));
    }

    #[test]
    fn nothing_listening_is_missing() {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(); // closed again
        assert!(matches!(found_at(addr), Daemon::Missing { address, .. } if address == addr.to_string()));
    }

    #[test]
    fn a_wrong_secret_is_told_apart_from_another_program() {
        assert!(matches!(found(Some((401, Value::Null))).0, Daemon::Refused { secret: true, .. }));
        for other in [Some((404, health(&["flow_stream"]))), Some((200, serde_json::json!("hello")))] {
            assert!(matches!(found(other).0, Daemon::Refused { secret: false, .. }));
        }
        assert!(matches!(found(None).0, Daemon::Silent { .. }), "no answer in time says nothing of who it is");
    }

    #[test]
    fn a_program_that_hangs_up_is_not_taken_for_no_daemon() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert_eq!(found_at(addr), Daemon::Silent { address: addr.to_string() });
        server.join().unwrap();
    }

    #[test]
    fn the_page_never_gets_the_secret() {
        for reply in [(200, health(&["flow_stream"])), (200, health(&[])), (401, serde_json::json!({"detail": SECRET})), (500, serde_json::json!({"detail": SECRET}))] {
            let (daemon, request) = found(Some(reply));
            assert!(request.contains(SECRET), "the stand-in never saw it, so this proves nothing");
            let page = serde_json::to_string(&daemon).unwrap();
            assert!(!page.contains(SECRET), "{page}");
        }
    }

    /// What zesty says to an undo. Its yes always says what may get out now: one that says nothing is no answer.
    pub fn undone(status: u16) -> (u16, Value) {
        (status, json!({"disarmed": "studio-1", "now": "Undone, this session still lets no write to its targets through."}))
    }

    /// Stand-in replies, one per connection; then what `act` made of them, and each request as it came in.
    pub fn answered<T>(replies: Vec<(u16, Value)>, act: impl AsyncFnOnce(Client) -> T) -> (T, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let out = tauri::async_runtime::block_on(async move {
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                for (status, body) in replies {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut request = [0; 4096];
                    let n = sock.read(&mut request).await.unwrap();
                    seen.lock().unwrap().push(String::from_utf8_lossy(&request[..n]).into_owned());
                    let body = body.to_string();
                    sock.write_all(format!("HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                }
            });
            let out = act(client).await;
            server.abort();
            out
        });
        let requests = requests.lock().unwrap().clone();
        (out, requests)
    }

    fn wanted(fault: Value, once: bool) -> Wanted {
        serde_json::from_value(json!({"host": "api.example.com", "method": "GET", "path": "/v1/accounts/{id}", "fault": fault, "once": once})).unwrap()
    }

    #[test]
    fn each_fault_is_an_ordinary_rule_the_daemon_accepts() {
        for (fault, once, action) in [
            (json!({"kind": "error", "status": 503}), true, json!({"respond": {"status": 503}})),
            (json!({"kind": "slow", "ms": 5000}), true, json!({"throttle": {"latency_ms": 5000}})),
            (json!({"kind": "no_connection"}), false, json!({"fail": {"kind": "reset"}})),
        ] {
            let mut expected = json!({"id": "studio-1", "match": {"host": "api.example.com", "method": "GET", "path": "/v1/accounts/{id}"}, "limits": if once { json!({"times": 1}) } else { json!({}) }});
            expected.as_object_mut().unwrap().extend(action.as_object().unwrap().clone());
            let made = rule("studio-1", &wanted(fault, once)).unwrap();
            assert_eq!(made, expected);
            let document = fault_proxy::rules::Document { version: 1, rules: vec![serde_json::from_value(made).unwrap()], ..Default::default() };
            assert_eq!(fault_proxy::rules::validate(&document), Vec::<String>::new());
        }
    }

    #[test]
    fn a_websocket_is_cut_and_nothing_else_by_the_word_that_knows_its_place() {
        let socket = |fault: Value, once: bool| Wanted { method: "WEBSOCKET".into(), path: "/live".into(), ..wanted(fault, once) };
        let faults = Faults::default();
        for (once, often) in [(true, ("times", json!(1))), (false, ("until_undone", json!(true)))] {
            let ask = cut("studio-1", &socket(json!({"kind": "cut", "ms": 3500}), once), true).unwrap();
            assert_eq!(ask, json!({"what": "cut", "id": "studio-1", "host": "api.example.com", "path": "/live", "seconds": 3.5, "arm": true, often.0: often.1}));
            assert!(serde_json::from_value::<fault_proxy::fail::Ask>(ask).is_ok());
        }
        for fault in [json!({"kind": "error", "status": 503}), json!({"kind": "slow", "ms": 5}), json!({"kind": "no_connection"})] {
            assert_eq!(rule("studio-1", &socket(fault.clone(), false)), None, "{fault}");
        }
        assert_eq!(rule("studio-1", &wanted(json!({"kind": "cut", "ms": 0}), true)), None, "it is no rule of ours");
        let (armed, requests) = answered(vec![(201, json!({"arm": 7}))], async |c| arm_in(&c, &faults, "phone", 3, socket(json!({"kind": "cut", "ms": 0}), true)).await);
        assert!(armed.is_ok_and(|e| e.arm == 7) && asked(&requests) == ["POST /v1/sessions/phone/fail"], "{requests:?}");

        let look = |status: u16, reply: Value| answered(vec![(status, reply)], async |c| preview_in(&c, "phone", &socket(json!({"kind": "cut", "ms": 0}), true)).await);
        let (said, requests) = look(200, json!({"note": "It is cut."}));
        assert!(said == Ok(Preview { says: "It is cut.".into(), possible: true }) && requests[0].contains("\"arm\":false"), "only looked at: {requests:?}");
        assert_eq!(look(422, json!({"detail": "a path starts with /"})).0, Ok(Preview { says: "a path starts with /".into(), possible: false }));
        assert_eq!([422, 404, 500].map(|s| look(s, json!({})).0), [Err(Problem::Refused), Err(Problem::Ended), Err(Problem::Unsure)]);
        assert_eq!(answered(vec![], async |c| preview_in(&c, "phone", &wanted(json!({"kind": "no_connection"}), true)).await).0, Err(Problem::Refused));
    }

    #[test]
    fn cutting_one_by_hand_tells_one_that_was_over_from_one_that_nobody_knows_of() {
        let cut = |status: u16| answered(vec![(status, json!({"flow": {"id": 5}}))], async |c| cut_in(&c, "phone", 5).await);
        assert_eq!([200, 409, 404, 500].map(|status| cut(status).0), [Ok(true), Ok(false), Err(Problem::Ended), Err(Problem::Unsure)]);
        assert_eq!(asked(&cut(200).1), ["POST /v1/sessions/phone/flows/5/cut"]);
        assert_eq!(answered(vec![], async |c| cut_in(&c, "a/b", 5).await).0, Err(Problem::Refused));
    }

    #[test]
    fn a_websocket_that_is_open_was_not_cut_yet() {
        let session = || (200, json!({"started_ms": 9, "rules": [{"id": "studio-1", "arm": 7, "hits": 0}]}));
        let open = json!({"flows": [{"id": 5, "method": "WEBSOCKET", "outcome": "websocket-open"}]});
        let (check, requests) = answered(vec![listed(1), session(), (200, open), (200, json!({"flows": []})), (200, json!({"result": "r"}))], async |c| check_in(&c, &Heard::default(), "phone", 3, Some(("studio-1", 7))).await);
        assert_eq!(check.unwrap().served, None);
        assert_eq!(asked(&requests)[3], "GET /v1/sessions/phone/flows?limit=1&rule=studio-1&outcome=failed%3Acut");
    }

    #[test]
    fn a_write_is_never_failed_or_cut_off_just_once() {
        // It is sent again, by the browser itself or with a tap, and that one could be real.
        for fault in [json!({"kind": "no_connection"}), json!({"kind": "error", "status": 503})] {
            for (method, once, made) in [("POST", true, false), ("POST", false, true), ("delete", true, false), ("GET", true, true), ("HEAD", true, true)] {
                let wanted = Wanted { method: method.into(), ..wanted(fault.clone(), once) };
                assert_eq!(rule("studio-1", &wanted).is_some(), made, "{method} {once} {fault}");
            }
        }
        assert!(rule("studio-1", &Wanted { method: "POST".into(), ..wanted(json!({"kind": "slow", "ms": 2000}), true) }).is_some());
    }

    #[test]
    fn work_at_the_end_is_waited_for_but_never_for_long() {
        let start = std::time::Instant::now();
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let mark = done.clone();
        within(Duration::from_secs(5), move || {
            std::thread::sleep(Duration::from_millis(50));
            mark.store(true, Ordering::Relaxed);
        });
        assert!(done.load(Ordering::Relaxed) && start.elapsed() < Duration::from_secs(4), "it waits, and only as long as it takes");
        within(Duration::from_millis(50), || std::thread::sleep(Duration::from_secs(5)));
        assert!(start.elapsed() < Duration::from_secs(4), "it gives up");
    }

    #[test]
    fn a_fault_outside_the_sheets_choices_is_never_sent() {
        for (fault, sent) in [
            (json!({"kind": "error", "status": 399}), false),
            (json!({"kind": "error", "status": 400}), true),
            (json!({"kind": "error", "status": 599}), true),
            (json!({"kind": "error", "status": 600}), false),
            (json!({"kind": "slow", "ms": 0}), false),
            (json!({"kind": "slow", "ms": 1}), true),
            (json!({"kind": "slow", "ms": 60_000}), true),
            (json!({"kind": "slow", "ms": 60_001}), false),
        ] {
            assert_eq!(rule("studio-1", &wanted(fault.clone(), true)).is_some(), sent, "{fault}");
        }
        assert!(serde_json::from_value::<Fault>(json!({"kind": "pass"})).is_err());
    }

    #[test]
    fn arming_sends_the_rule_and_gives_back_its_token() {
        let faults = Faults::default();
        let (armed, requests) = answered(vec![(201, json!({"id": "x", "arm": 7}))], async |c| arm_in(&c, &faults, "phone", 3, wanted(json!({"kind": "error", "status": 503}), true)).await);
        let armed = armed.unwrap();
        assert!(ours(&armed.id) && armed.arm == 7, "{armed:?}");
        assert_eq!(faults.journal().entries, std::slice::from_ref(&armed));
        assert!(requests[0].starts_with("POST /v1/sessions/phone/rules HTTP") && requests[0].contains(&format!(r#""id":"{}""#, armed.id)), "{}", requests[0]);
    }

    #[test]
    fn a_rule_that_was_not_armed_says_why_and_never_in_the_daemons_words() {
        for (status, why) in [(404, Problem::Ended), (422, Problem::Refused)] {
            let faults = Faults::default();
            let (armed, requests) = answered(vec![(status, json!({"detail": SECRET}))], async |c| arm_in(&c, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true)).await);
            assert!(requests[0].contains(SECRET), "the stand-in never saw it, so this proves nothing");
            assert_eq!(armed, Err(why));
            assert!(!serde_json::to_string(&armed.unwrap_err()).unwrap().contains(SECRET));
            assert_eq!(faults.journal().entries, []);
        }
        let faults = Faults::default();
        assert_eq!(answered(vec![], async |c| arm_in(&c, &faults, "../default", 3, wanted(json!({"kind": "no_connection"}), true)).await).0, Err(Problem::Refused));
        assert_eq!(faults.journal().entries, []);
    }

    #[test]
    fn a_fault_whose_reply_was_lost_is_not_this_copys_whatever_stands_under_its_id() {
        // The daemon may well have armed it. By the time the app closes, somebody else's rule may have that id.
        let theirs = || (200, json!({"rules": [{"id": "x", "arm": 8, "remaining": 1, "says": "x"}]}));
        let can = || (200, json!({"features": ["disarm_if_safe"]}));
        for lost in [(500, json!({})), (201, json!({"id": "x"}))] {
            let ((armed, kept), requests) = answered(vec![lost, theirs(), can(), undone(200), can(), undone(200)], async |c| {
                let faults = Faults::default();
                let armed = arm_in(&c, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true)).await;
                closing_undoes(&c, &faults, Duration::from_secs(1)).await;
                undo_all(&c, &faults, Duration::from_secs(1), &yes(&c, &faults)).await;
                undo_all(&c, &faults, Duration::from_secs(1), &HashSet::new()).await;
                (armed.map(|_| ()), faults.at(&c).len())
            });
            assert_eq!((armed, kept), (Err(Problem::Unsure), 0));
            assert!(!requests.iter().any(|r| r.starts_with("DELETE")), "{requests:?}");
        }
    }

    /// A journal that holds one fault for each (id, token), in the daemon `client` talks to.
    fn holding(client: &Client, held: &[(&str, u64)]) -> Faults {
        let faults = Faults::default();
        for (id, arm) in held {
            faults.journal().armed(Entry { control: client.addr, session: "phone".into(), id: (*id).into(), arm: *arm, flow: 3, wanted: wanted(json!({"kind": "no_connection"}), true) });
        }
        faults
    }

    /// The arm that `holding` gets for it in these tests: studio-1 has 7.
    fn armed_as(id: &str) -> Option<u64> {
        Some(id.strip_prefix(OURS)?.parse::<u64>().ok()? + 6)
    }

    /// The person was asked about all there are.
    pub fn yes(client: &Client, faults: &Faults) -> HashSet<String> {
        faults.at(client).into_iter().map(|e| e.id).collect()
    }

    pub fn asked(requests: &[String]) -> Vec<&str> {
        requests.iter().map(|r| r.split(" HTTP").next().unwrap()).collect()
    }

    #[test]
    fn only_a_fault_of_this_copy_can_be_undone_and_only_that_arming() {
        for (status, said, kept) in [(200, Ok(None), 0), (404, Ok(None), 0), (409, Err(Problem::Unsure), 1), (500, Err(Problem::Unsure), 1)] {
            let ((done, left), requests) = answered(vec![undone(status)], async |c| {
                let faults = holding(&c, &[("studio-12", 7)]);
                (undo_in(&c, &faults, "studio-12", true).await, faults.at(&c).len())
            });
            assert_eq!((done, left), (said, kept), "{status}");
            assert_eq!(asked(&requests), ["DELETE /v1/sessions/phone/rules/studio-12?arm=7"]);
        }
        // Another copy's, someone else's, or one armed in another daemon: nothing is sent.
        for id in ["studio-13", "bills-down"] {
            let (done, requests) = answered(vec![(200, json!({}))], async |c| undo_in(&c, &holding(&c, &[("studio-12", 7)]), id, true).await);
            assert_eq!((done, requests.len()), (Ok(None), 0), "{id}");
        }
        let elsewhere = holding(&Client::new("127.0.0.1:1".parse().unwrap(), String::new()), &[("studio-12", 7)]);
        assert_eq!(answered(vec![(200, json!({}))], async |c| undo_in(&c, &elsewhere, "studio-12", true).await).1.len(), 0);
        assert_eq!(elsewhere.journal().entries.len(), 1);
    }

    #[test]
    fn before_quitting_the_faults_of_others_are_named_and_only_those() {
        let list = json!({"sessions": [{"name": "phone", "armed": 3}, {"name": "idle", "armed": 0}, {"name": "gone", "armed": 1}]});
        let rules = json!({"rules": [
            {"id": "studio-1", "arm": 7, "by": "zesty Studio", "says": "x"},
            {"id": "studio-1", "arm": 9, "by": "zesty Studio", "says": "x"},
            {"id": "bills", "arm": 8, "by": "claude-code", "says": "x"},
            {"id": "used", "arm": 6, "by": "claude-code", "spent": true},
            {"id": "file", "arm": 5, "says": "x", "if_undone": "Undone, a write may reach the real API."}
        ]});
        let look = |second: u16| answered(vec![(200, list.clone()), (second, rules.clone()), (404, json!({}))], async |c| others(&c, &holding(&c, &[("studio-1", 7)])).await);
        let (found, requests) = look(200);
        let one = |id: &str, arm, by: &str, keeps| Other { session: "phone".into(), id: id.into(), arm, by: by.into(), keeps };
        assert_eq!(found, Some(vec![one("studio-1", 9, "zesty Studio", false), one("bills", 8, "claude-code", false), one("file", 5, "somebody", true)]), "another copy's arming of the same id is another's");
        assert_eq!(asked(&requests), ["GET /v1/sessions", "GET /v1/sessions/phone", "GET /v1/sessions/gone"]);
        assert_eq!(look(500).0, None, "half an answer is none");
    }

    #[test]
    fn closing_undoes_every_fault_and_keeps_what_it_could_not() {
        let (left, requests) = answered(vec![undone(200), (500, json!({})), (404, json!({}))], async |c| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-2", 8), ("studio-3", 9)]);
            undo_all(&c, &faults, Duration::from_secs(5), &yes(&c, &faults)).await;
            faults.at(&c)
        });
        assert_eq!(asked(&requests), ["DELETE /v1/sessions/phone/rules/studio-1?arm=7", "DELETE /v1/sessions/phone/rules/studio-2?arm=8", "DELETE /v1/sessions/phone/rules/studio-3?arm=9"]);
        assert_eq!(left.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["studio-2"]);
        // A daemon that never answers holds nothing up.
        let start = std::time::Instant::now();
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(silent.local_addr().unwrap(), SECRET.into());
        let faults = holding(&client, &[("studio-1", 7)]);
        tauri::async_runtime::block_on(undo_all(&client, &faults, Duration::from_millis(200), &yes(&client, &faults)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    /// A zesty in which a phone's line is bad for so many looks at its health. Then what `act` made of it, and what was asked meanwhile.
    fn on_a_bad_line<T>(looks: usize, reply: impl Fn(&str) -> Option<(u16, Value)> + Send + 'static, act: impl AsyncFnOnce(Client) -> T) -> (T, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            let (mut healths, mut silent) = (0, Vec::new());
            for sock in listener.incoming() {
                let mut sock = sock.unwrap();
                let mut request = [0; 4096];
                let n = sock.read(&mut request).unwrap();
                let asked = String::from_utf8_lossy(&request[..n]).split(" HTTP").next().unwrap().to_string();
                seen.lock().unwrap().push(asked.clone());
                let reply = if asked == "GET /v1/health" {
                    healths += 1;
                    Some((200, json!({"features": ["disarm_if_safe", "network"], "bad_lines": if healths > looks { json!([]) } else { json!(["phone"]) }})))
                } else {
                    reply(&asked)
                };
                let Some((status, body)) = reply else {
                    silent.push(sock); // it never answers, and doesn't hang up either
                    continue;
                };
                let body = body.to_string();
                let _ = write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
        });
        let out = tauri::async_runtime::block_on(act(client));
        let requests = requests.lock().unwrap().clone();
        (out, requests)
    }

    fn still_under_way() -> (u16, Value) {
        (409, json!({"detail": "nothing was changed: 1 connection of a phone on a bad line still has something under way.", "busy": 1}))
    }

    fn undos(requests: &[String]) -> Vec<&str> {
        requests.iter().filter(|r| r.starts_with("DELETE")).map(String::as_str).collect()
    }

    #[test]
    fn a_change_that_a_phone_holds_up_is_no_question_about_a_write() {
        for said in [false, true] {
            let ((undone, left), _) = on_a_bad_line(9, |_| Some(still_under_way()), async |c| {
                let faults = holding(&c, &[("studio-1", 7)]);
                (undo_in(&c, &faults, "studio-1", said).await, faults.at(&c).len())
            });
            assert_eq!((undone, left), (Err(Problem::Busy), 1), "told that a write may get out: {said}");
        }
        for (stop, rev) in [(false, None), (false, Some(3)), (true, Some(3))] {
            assert_eq!(on_a_bad_line(9, |_| Some(still_under_way()), async |c| read_in(&c, "phone", "h.test", stop, rev).await).0, Err(Problem::Busy), "{stop} {rev:?}");
        }
        let armed = on_a_bad_line(9, |_| Some(still_under_way()), async |c| arm_in(&c, &Faults::default(), "phone", 3, wanted(json!({"kind": "no_connection"}), true)).await);
        assert_eq!(armed.0, Err(Problem::Busy));
    }

    #[test]
    fn a_change_may_take_longer_than_a_look() {
        let slow = |method: &'static str| {
            tauri::async_runtime::block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
                let taken = std::time::Instant::now();
                let got = async { if method == "GET" { ask(&client, method, "/x", None).await } else { alter(&client, method, "/x", None).await } };
                let answer = async {
                    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let _ = sock.read(&mut [0; 4096]).await;
                    tokio::time::sleep(Duration::from_secs(6)).await;
                    let _ = sock.write_all(b"HTTP/1.1 200 x\r\nContent-Length: 7\r\n\r\n{\"a\":1}").await;
                };
                (tokio::join!(got, answer).0.is_ok(), taken.elapsed())
            })
        };
        let look = std::thread::spawn(move || slow("GET").0);
        assert_eq!((slow("DELETE").0, look.join().unwrap()), (true, false), "zesty answers after 6 s");
    }

    #[test]
    fn nothing_is_undone_unasked_while_a_line_is_bad_and_it_is_afterwards() {
        let ((), requests) = on_a_bad_line(2, |_| Some(undone(200)), async |c| {
            let faults = holding(&c, &[("studio-1", 7)]);
            tidy_in(&c, &faults, "studio-1", Duration::from_millis(20)).await.unwrap();
            assert_eq!(faults.at(&c), []);
        });
        assert_eq!(requests, ["GET /v1/health", "GET /v1/health", "GET /v1/health", "GET /v1/health", "DELETE /v1/sessions/phone/rules/studio-1?arm=7&if_safe=1"]);
        // The page asks what is left each time a stream opens.
        let spent = |r: &str| Some((200, if r.contains("/flows") { json!({"flows": [{"id": 5}]}) } else { json!({"rules": [{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}]}) }));
        let look = async |c: Client| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-9", 8)]);
            (waiting(&c, &faults, tokio::time::Instant::now() + Duration::from_secs(5)).await.len(), faults.at(&c).iter().map(|e| e.id.clone()).collect::<Vec<_>>())
        };
        let (left, requests) = on_a_bad_line(9, spent, look);
        assert_eq!((left, undos(&requests)), ((0, vec!["studio-1".into()]), vec![]), "one that zesty doesn't have any more is forgotten without a word to it");
    }

    #[test]
    fn a_line_is_ended_by_its_number_and_no_other() {
        let end = |status: u16, now: Value| answered(vec![(status, now)], async |c| end_line_in(&c, "phone", 4).await);
        for (status, now, said) in [
            (200, json!({"line": "off"}), Ok(true)),
            (200, json!({"line": "slow", "id": 5, "left_secs": 9}), Ok(true)), // somebody has made it bad again
            (200, json!({"line": "ending", "id": 4}), Ok(false)),
            (404, json!({"detail": "no session phone"}), Ok(true)),
            (400, json!({}), Err(Problem::Refused)),
            (200, json!({"ok": true}), Err(Problem::Unsure)),
            (500, json!({}), Err(Problem::Unsure)),
        ] {
            let (got, requests) = end(status, now.clone());
            assert_eq!((got, asked(&requests)), (said, vec!["DELETE /v1/sessions/phone/network?id=4"]), "{status} {now}");
        }
        assert_eq!(answered(vec![], async |c| end_line_in(&c, "a/b", 4).await).0, Err(Problem::Refused), "never sent");
    }

    #[test]
    fn the_bad_lines_are_known_without_naming_a_session() {
        let devices = json!({"devices": [
            {"id": "wireguard:p", "kind": "wireguard", "session": "p", "names": ["my-iphone"], "network": {"line": "slow", "id": 4, "left_secs": 90, "by": "codex"}},
            {"id": "wireguard:q", "kind": "wireguard", "session": "q", "network": {"line": "lift", "id": 5, "left_secs": 9}},
            {"id": "wireguard:r", "kind": "wireguard", "session": "r", "names": ["r"], "network": {"line": "ending", "id": 3}},
            {"id": "wireguard:s", "kind": "wireguard", "session": "s", "names": ["s"]},
        ]});
        let line = |name: &str, session: &str, id, line: &str, left, by: Option<&str>| BadLine { name: name.into(), session: session.into(), id, line: line.into(), left_secs: Some(left), by: by.map(str::to_string) };
        let look = |status| answered(vec![(status, devices.clone())], async |c| bad_lines(&c).await);
        let (found, requests) = look(200);
        assert_eq!(found, Some(vec![line("my-iphone", "p", 4, "slow", 90, Some("codex")), line("q", "q", 5, "lift", 9, None)]));
        assert_eq!(asked(&requests), ["GET /v1/devices"], "a session that is named doesn't expire");
        assert_eq!((look(404).0, look(500).0), (Some(vec![]), None));
    }

    #[test]
    fn a_line_is_made_bad_and_its_number_kept() {
        let make = |reply: (u16, Value), secs, said| {
            let ((done, kept), requests) = answered(vec![reply], async |c| {
                let faults = Faults::default();
                (make_bad_in(&c, &faults, "phone", secs, said).await, faults.lines().iter().map(|(at, session, id)| (*at == c.addr, session.clone(), *id)).collect::<Vec<_>>())
            });
            (done, kept, asked(&requests).join(""), requests[0].split("\r\n\r\n").nth(1).unwrap().to_string())
        };
        let (done, kept, asked, body) = make((201, json!({"line": "slow", "id": 4, "left_secs": 300})), Some(300), true);
        assert_eq!((done, kept, asked.as_str(), body.as_str()), (Ok(()), vec![(true, "phone".into(), 4)], "POST /v1/sessions/phone/network", r#"{"line":"slow","for_secs":300}"#));
        let (.., asked, body) = make((201, json!({"line": "lift", "id": 4, "left_secs": 10})), None, false);
        assert_eq!((asked.as_str(), body.as_str()), ("POST /v1/sessions/phone/network?if_safe=1", r#"{"line":"lift"}"#), "nobody was told of the writes that it lets through");
        let not = |why, says: &str| Err(NotBad { why, says: says.into() });
        for (reply, says) in [
            ((409, json!({"detail": "session phone has a bad line already"})), not(Problem::Refused, "session phone has a bad line already")),
            (still_under_way(), not(Problem::Busy, "")),
            ((201, json!({"line": "slow"})), not(Problem::Unsure, "")),
            ((500, json!({})), not(Problem::Unsure, "")),
        ] {
            let (done, kept, ..) = make(reply, Some(60), true);
            assert_eq!((done, kept), (says, vec![]));
        }
        let quitting = answered(vec![], async |c| {
            let faults = Faults::default();
            faults.closing.store(true, Ordering::Relaxed);
            make_bad_in(&c, &faults, "phone", None, true).await
        });
        assert_eq!(quitting.0, not(Problem::Refused, ""), "never sent");
    }

    /// The faults of `holding`, and a line that this copy made bad.
    fn with_a_line(client: &Client, held: &[(&str, u64)], id: u64) -> Faults {
        let faults = holding(client, held);
        faults.lines().push((client.addr, "a".into(), id));
        faults
    }

    #[test]
    fn quitting_ends_its_own_line_first_and_says_if_it_could_not() {
        let quit = |all, id, off: fn() -> Option<(u16, Value)>| {
            let reply = move |r: &str| match r {
                "GET /v1/devices" => Some((200, json!({"devices": [{"session": "a", "names": ["a"], "network": {"line": "slow", "id": 4}}, {"session": "b", "names": ["b"], "network": {"line": "slow", "id": 6}}]}))),
                "GET /v1/sessions" => Some((200, json!({"sessions": []}))),
                r if r.contains("/network") => off(),
                _ => Some(undone(200)),
            };
            let (left, requests) = on_a_bad_line(99, reply, async |c| undo_to_quit(&c, &with_a_line(&c, &[("studio-1", 7)], id), all, true).await);
            (left.lines, undos(&requests).into_iter().map(|r| r.trim_start_matches("DELETE /v1/sessions/").to_string()).collect::<Vec<_>>())
        };
        let (own, undo) = ("a/network?id=4", "phone/rules/studio-1?arm=7&if_safe=1");
        let off = || Some((200, json!({"line": "off"})));
        assert_eq!(quit(false, 4, off), (vec![], vec![own.into(), undo.into()]), "somebody else's stays");
        assert_eq!(quit(false, 3, off), (vec![], vec![undo.into()]), "its time was over long ago");
        assert_eq!(quit(true, 4, off), (vec![], vec![own.into(), "b/network?id=6".into(), undo.into()]), "each once");
        assert_eq!(quit(false, 4, || Some((500, json!({})))).0, ["a"], "it may still be bad");
    }

    #[test]
    fn from_the_dock_its_own_line_is_off_before_any_undo_comes() {
        // As zesty does it: an undo that overtakes "off" is refused. `after`: so many looks later the line reads `ending`.
        // `hears`: whether it answers what is asked of the devices.
        let dock = |after: usize, hears: bool| {
            let (off, looks) = (AtomicBool::new(false), std::sync::atomic::AtomicUsize::new(0));
            let reply = move |r: &str| match r {
                "GET /v1/devices" if !hears => None,
                "GET /v1/devices" => {
                    let ending = off.load(Ordering::Relaxed) && looks.fetch_add(1, Ordering::Relaxed) >= after;
                    Some((200, json!({"devices": [{"session": "a", "names": ["a"], "network": {"line": if ending { "ending" } else { "slow" }, "id": 4}}]})))
                }
                r if r.contains("/network") => {
                    off.store(true, Ordering::Relaxed);
                    None // the phone sleeps
                }
                r if r.starts_with("DELETE") => Some(if looks.load(Ordering::Relaxed) > after { undone(200) } else { still_under_way() }),
                _ => None,
            };
            on_a_bad_line(99, reply, async |c| {
                let faults = with_a_line(&c, &[("studio-1", 7), ("studio-2", 8)], 4);
                let begun = std::time::Instant::now();
                send_undos(&c, &faults, Duration::from_millis(1000)).await;
                assert!(begun.elapsed() < Duration::from_millis(1100), "the main thread waits no longer than 2 s");
                faults.at(&c).len()
            })
        };
        let (left, requests) = dock(2, true);
        assert_eq!((left, undos(&requests).first().copied()), (0, Some("DELETE /v1/sessions/a/network?id=4")));
        let (left, requests) = dock(999, true);
        assert_eq!((left, undos(&requests).len()), (2, 3), "a zesty that never says so gets the undos all the same");
        let (_, requests) = dock(0, false);
        assert_eq!((undos(&requests).first().copied(), undos(&requests).len()), (Some("DELETE /v1/sessions/a/network?id=4"), 3), "no answer in time isn't: no line is bad");
    }

    #[test]
    fn undoing_all_ends_the_bad_lines_first() {
        let reply = |r: &str| Some(match r {
            "GET /v1/devices" => (200, json!({"devices": [{"session": "a", "names": ["a"], "network": {"line": "slow", "id": 4}}, {"session": "b", "names": ["b"], "network": {"line": "slow", "id": 6}}]})),
            "GET /v1/sessions" => (200, json!({"sessions": [{"name": "b", "armed": 1}]})),
            "GET /v1/sessions/b" => (200, json!({"rules": [{"id": "x", "arm": 1, "says": "x"}]})),
            r if r.contains("/network") => (200, json!({"line": "off"})),
            _ => undone(200),
        });
        let quit = |all| undos(&on_a_bad_line(99, reply, async |c| undo_to_quit(&c, &holding(&c, &[("studio-1", 7)]), all, true).await).1).into_iter().map(str::to_string).collect::<Vec<_>>();
        let own = "DELETE /v1/sessions/phone/rules/studio-1?arm=7&if_safe=1";
        assert_eq!(quit(true), ["DELETE /v1/sessions/a/network?id=4", "DELETE /v1/sessions/b/network?id=6", "DELETE /v1/sessions/b/rules/x?arm=1&if_safe=1", own]);
        assert_eq!(quit(false), [own], "somebody else's stay");
    }

    #[test]
    fn quitting_waits_for_a_phone_stops_at_the_first_that_it_holds_up_and_names_what_is_left() {
        let three = [("studio-1", 7), ("studio-2", 8), ("studio-3", 9)];
        let quit = |reply: fn(&str) -> Option<(u16, Value)>| {
            on_a_bad_line(99, reply, async move |c| {
                let faults = holding(&c, &three);
                undo_to_quit(&c, &faults, false, true).await.own.into_iter().map(|e| e.id).collect::<Vec<_>>()
            })
        };
        let (left, requests) = quit(|r| Some(if r.contains("studio-1") { undone(200) } else { still_under_way() }));
        assert_eq!((left, undos(&requests).len()), (vec!["studio-2".to_string(), "studio-3".into()], 2), "{requests:?}");
        // Slower than quitting may take without a bad line.
        let (left, _) = quit(|_| {
            std::thread::sleep(Duration::from_millis(1200));
            Some(undone(200))
        });
        assert_eq!(left, Vec::<String>::new());
        // Those of others, only if they were to go too.
        let others = |r: &str| Some(match r { "GET /v1/sessions" => (200, json!({"sessions": [{"name": "b", "armed": 2}]})), "GET /v1/sessions/b" => (200, json!({"rules": [{"id": "x", "arm": 1, "says": "x"}, {"id": "y", "arm": 2, "says": "x"}]})), _ => still_under_way() });
        for (all, left, sent) in [(false, 0, 0), (true, 2, 1)] {
            let (got, requests) = on_a_bad_line(99, others, async |c| undo_to_quit(&c, &Faults::default(), all, true).await);
            assert_eq!((got, undos(&requests).len()), (Left { others: Some(left), ..Left::default() }, sent), "{all}");
        }
    }

    #[test]
    fn quitting_says_that_it_waits_only_once_it_does() {
        for (ms, times) in [(100, 0), (1300, 1)] {
            let mut said = 0;
            let done = tauri::async_runtime::block_on(or_say(async { tokio::time::sleep(Duration::from_millis(ms)).await; 7 }, || said += 1));
            assert_eq!((done, said), (7, times), "it takes {ms} ms");
        }
    }

    #[test]
    fn an_app_that_can_wait_no_longer_sends_every_undo_all_the_same() {
        let (left, requests) = on_a_bad_line(99, |_| None, async |c| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-2", 8), ("studio-3", 9)]);
            let begun = std::time::Instant::now();
            send_undos(&c, &faults, Duration::from_millis(1000)).await;
            assert!(begun.elapsed() < Duration::from_millis(1100), "the main thread waits no longer than 2 s");
            faults.at(&c).len()
        });
        let mut sent = undos(&requests);
        sent.sort_unstable();
        assert_eq!((left, sent), (3, vec!["DELETE /v1/sessions/phone/rules/studio-1?arm=7&if_safe=1", "DELETE /v1/sessions/phone/rules/studio-2?arm=8&if_safe=1", "DELETE /v1/sessions/phone/rules/studio-3?arm=9&if_safe=1"]), "without an answer they stay in the journal");
        let (left, _) = on_a_bad_line(0, |_| Some(undone(200)), async |c| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-2", 8)]);
            send_undos(&c, &faults, Duration::from_millis(1000)).await;
            faults.at(&c).len()
        });
        assert_eq!(left, 0);
        // Two that keep a write in only together: zesty takes them one by one, and the last stays.
        let (client, left) = two_name_a_host(true);
        let faults = holding(&client, &[("studio-1", 7), ("studio-2", 8)]);
        tauri::async_runtime::block_on(send_undos(&client, &faults, Duration::from_millis(1000)));
        assert_eq!((left.lock().unwrap().len(), faults.at(&client).len()), (1, 1));
    }

    #[test]
    fn closing_waits_for_an_arm_that_is_on_its_way() {
        // The daemon takes 200 ms to arm. An undo that didn't wait would know of nothing to undo.
        let slow = |limit: u64| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
            let server = std::thread::spawn(move || {
                let mut asked = Vec::new();
                for (wait, status, body) in [(200, 201, r#"{"arm":7}"#), (0, 200, r#"{"features":["disarm_if_safe"]}"#), (0, 200, r#"{"disarmed":"studio-3","now":"x"}"#)] {
                    listener.set_nonblocking(false).unwrap();
                    let (mut sock, _) = listener.accept().unwrap();
                    let mut request = [0; 4096];
                    let n = sock.read(&mut request).unwrap();
                    asked.push(String::from_utf8_lossy(&request[..n]).split(" HTTP").next().unwrap().to_string());
                    std::thread::sleep(Duration::from_millis(wait));
                    let _ = write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    if limit < 200 {
                        break; // nothing more is asked
                    }
                }
                asked
            });
            let faults = Faults::default();
            let kept = tauri::async_runtime::block_on(async {
                let arming = arm_in(&client, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true));
                let closing = async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    undo_all(&client, &faults, Duration::from_millis(limit), &HashSet::new()).await;
                    faults.at(&client)
                };
                tokio::join!(arming, closing).1
            });
            (kept, server.join().unwrap())
        };
        let (kept, asked) = slow(5000);
        assert_eq!(kept, []);
        assert!(asked[2].starts_with("DELETE /v1/sessions/phone/rules/studio-") && asked[2].ends_with("?arm=7&if_safe=1"), "{asked:?}");
        // Out of time, before the daemon said its arm: nothing is undone by the id alone.
        let (kept, asked) = slow(50);
        assert_eq!((kept.len(), asked.len()), (0, 1));
    }

    #[test]
    fn the_window_does_not_just_close_while_one_is_on_its_way() {
        let client = Client::new("127.0.0.1:1".parse().unwrap(), String::new());
        let faults = Faults::default();
        assert!(faults.nothing_to_do(&client));
        let on_its_way = faults.arming.try_lock().unwrap();
        assert!(!faults.nothing_to_do(&client));
        drop(on_its_way);
        assert!(!holding(&client, &[("studio-1", 7)]).nothing_to_do(&client));
    }

    #[test]
    fn nothing_is_armed_once_the_app_is_closing() {
        let faults = Faults::default();
        faults.closing.store(true, Ordering::Relaxed);
        let (armed, requests) = answered(vec![(201, json!({"arm": 7}))], async |c| arm_in(&c, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true)).await);
        assert_eq!((armed, requests.len()), (Err(Problem::Refused), 0));
        assert_eq!(faults.journal().entries, []);
    }

    #[test]
    fn only_a_fault_that_can_still_be_met_is_waiting_and_a_spent_one_is_tidied_away() {
        let session = |rules: Value| (200, json!({ "rules": rules }));
        let can = || (200, json!({"features": ["disarm_if_safe"]}));
        let none = || (404, json!({}));
        for (replies, count, kept) in [
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 1}])), none(), none()], 1, 1),
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": null}])), none(), none()], 1, 1),
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), none(), none(), undone(200)], 0, 1), // held
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), (200, json!({"flows": [{"id": 5}]})), can(), can(), undone(200)], 0, 0),
            // By now it is the last that names its host: the daemon refuses, and the next start asks.
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), (200, json!({"flows": [{"id": 5}]})), can(), can(), (409, json!({"detail": GONE}))], 0, 1),
            // Used up, but the last that names its host: undone, writes there would be real. It stays, and closing asks.
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1, "if_undone": GONE}])), (200, json!({"flows": [{"id": 5}]})), none(), none()], 1, 1),
            (vec![session(json!([])), can(), none()], 0, 0),
            (vec![none(), can(), none()], 0, 0),
            (vec![none(), (200, json!({"features": []})), none()], 0, 0),
            (vec![(500, json!({}))], 1, 1), // nothing is known: closing asks
        ] {
            let ((found, left), _) = answered(replies, async |c| {
                let faults = holding(&c, &[("studio-1", 7)]);
                (waiting(&c, &faults, tokio::time::Instant::now() + Duration::from_secs(5)).await.len(), faults.at(&c).len())
            });
            assert_eq!((found, left), (count, kept));
        }
    }

    const GONE: &str = "h is no longer read, so its writes can reach the real API.";

    #[test]
    fn unasked_a_rule_goes_only_if_the_daemon_finds_that_no_write_gets_out() {
        let can = || (200, json!({"features": ["disarm_if_safe"]}));
        let rule = |more: Value| (200, json!({"rules": [{"id": "studio-1", "arm": 7, "remaining": 1, "says": more["says"], "if_undone": more["if_undone"]}]}));
        let old = || (200, json!({"features": ["show"]}));
        for (replies, done, left) in [
            (vec![can(), undone(200)], Ok(None), 0),
            (vec![can(), (404, json!({}))], Ok(None), 0),
            (vec![can(), (409, json!({"detail": GONE}))], Ok(Some(GONE.to_string())), 1),
            (vec![can(), (409, json!({}))], Ok(Some(MAY.to_string())), 1),
            (vec![can(), (500, json!({}))], Err(Problem::Unsure), 1),
            (vec![(500, json!({}))], Err(Problem::Unsure), 1),
            // One that can't refuse is never asked to undo, whatever it says of the rule.
            (vec![old(), rule(json!({"says": "x"}))], Ok(Some(MAY.to_string())), 1),
            (vec![old(), rule(json!({"says": "x", "if_undone": GONE}))], Ok(Some(GONE.to_string())), 1),
            (vec![old(), rule(json!({}))], Ok(Some(MAY.to_string())), 1),
            (vec![old(), (200, json!({"rules": []}))], Ok(None), 0),
            (vec![old(), (500, json!({}))], Err(Problem::Unsure), 1),
        ] {
            let knows = replies[0] == can();
            let ((got, kept), requests) = answered(replies.clone(), async |c| {
                let faults = holding(&c, &[("studio-1", 7)]);
                (undo_in(&c, &faults, "studio-1", false).await, faults.at(&c).len())
            });
            let then = if knows { "DELETE /v1/sessions/phone/rules/studio-1?arm=7&if_safe=1" } else { "GET /v1/sessions/phone" };
            let sent = ["GET /v1/health", then];
            assert_eq!((got, kept, asked(&requests)), (done, left, sent[..replies.len()].to_vec()), "{replies:?}");
        }
        // Somebody else's, where only "whoever armed it may count on it" was said.
        let (got, requests) = answered(vec![can(), (409, json!({"detail": GONE}))], async |c| disarm_in(&c, "phone", "by-agent", 5, false).await);
        assert_eq!((got, asked(&requests)[1]), (Ok(Some(GONE.into())), "DELETE /v1/sessions/phone/rules/by-agent?arm=5&if_safe=1"));
    }

    #[test]
    fn another_arming_of_the_same_id_is_not_this_copys() {
        let theirs = || (200, json!({"rules": [{"id": "studio-1", "arm": 8, "remaining": 1, "says": "x", "if_undone": GONE}]}));
        let ((closing, left), requests) = answered(vec![theirs(), (404, json!({}))], async |c| {
            let faults = holding(&c, &[("studio-1", 7)]);
            (closing_undoes(&c, &faults, Duration::from_secs(5)).await, faults.at(&c).len())
        });
        assert_eq!((closing, left), (Closing::default(), 0), "nothing of its own is left, so nothing is asked");
        assert_eq!(asked(&requests), ["GET /v1/sessions/phone"], "and nothing is sent about theirs");
        for (arm, there) in [(8, true), (7, false)] {
            let (check, _) = answered(vec![listed(1), theirs(), (404, json!({})), (404, json!({}))], async |c| check_in(&c, &Heard::default(), "phone", 3, Some(("studio-1", arm))).await);
            assert_eq!(check.unwrap().rule.is_some(), there, "{arm:?}");
        }
    }

    #[test]
    fn what_is_done_with_goes_one_after_another() {
        let (client, left) = two_name_a_host(true);
        let faults = holding(&client, &[("studio-1", 7), ("studio-2", 8)]);
        tauri::async_runtime::block_on(async {
            let hold = faults.tidying.lock().await;
            assert!(tokio::time::timeout(Duration::from_millis(100), tidy_in(&client, &faults, "studio-1", Duration::ZERO)).await.is_err(), "it waits for the one before");
            drop(hold);
            let (one, two) = tokio::join!(tidy_in(&client, &faults, "studio-1", Duration::ZERO), tidy_in(&client, &faults, "studio-2", Duration::ZERO));
            assert_eq!((one, two), (Ok(()), Ok(())));
        });
        assert_eq!(*left.lock().unwrap(), ["studio-2"]);
    }

    #[test]
    fn what_an_earlier_run_left_is_asked_about_once_if_undoing_it_lets_a_write_out() {
        let rule = |more: Value| { let mut r = json!({"id": "studio-1", "arm": 7, "remaining": 1, "says": "Every POST /p gets a 503."}); r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); (200, json!({"rules": [r]})) };
        let start = |first: (u16, Value), took_over: bool| answered(vec![first, rule(json!({"if_undone": GONE}))], async |c| {
            let faults = holding(&c, &[("studio-1", 7)]);
            if took_over { faults.earlier.lock().unwrap().insert("studio-1".into()); }
            (earlier_in(&c, &faults).await, earlier_in(&c, &faults).await.len())
        }).0;
        let (found, again) = start(rule(json!({"if_undone": GONE})), true);
        assert_eq!((found, again), (vec![Earlier { id: "studio-1".into(), session: "phone".into(), says: "Every POST /p gets a 503.".into(), why: GONE.into(), older: false }], 0));
        assert_eq!(start(rule(json!({})), true), (vec![], 0), "nothing to ask about");
        assert_eq!(start((500, json!({})), true).1, 1, "no answer: asked about the next time");
        let (found, _) = start((200, json!({"rules": [{"id": "studio-1", "arm": 7, "remaining": 1}]})), true);
        assert_eq!((found[0].says.as_str(), found[0].why.as_str(), found[0].older), ("A fault for GET /v1/accounts/{id} on api.example.com.", MAY, true));
        assert_eq!(start(rule(json!({"if_undone": GONE})), false), (vec![], 0), "this run's own");
    }

    #[test]
    fn closing_says_what_its_undoing_lets_out_also_when_only_all_together_do() {
        let rule = |id: &str, more: Value| { let mut r = json!({"id": id, "arm": armed_as(id), "remaining": 1, "says": "x"}); r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); r };
        let plain = || json!([rule("studio-1", json!({})), rule("studio-2", json!({}))]);
        let says = |rules: Value, then: Option<(u16, Value)>| answered([Some((200, json!({"rules": rules.clone()}))), Some((200, json!({ "rules": rules }))), then].into_iter().flatten().collect(), async |c| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-2", 8)]);
            let closing = closing_undoes(&c, &faults, Duration::from_secs(5)).await;
            assert_eq!(faults.shown().len(), if closing.why.is_empty() { 0 } else { 2 }, "a yes is for both, but only where it was said that a write may get out");
            closing
        }).0;
        let marked = json!({"if_undone": GONE});
        assert_eq!(says(json!([rule("studio-1", marked.clone()), rule("studio-2", marked)]), Some((200, json!({"rules": plain(), "if_all_undone": GONE})))), Closing { count: 2, used: 0, why: vec![GONE.into()], silent: false, older: false }, "once");
        assert_eq!(says(plain(), Some((200, json!({"rules": plain(), "if_all_undone": GONE})))).why, [GONE]);
        assert!(says(plain(), Some((200, json!({"rules": plain()})))).why.is_empty());
        // Somebody else's rule is there too: it can't be told whether that one keeps the host.
        assert_eq!(says(plain(), Some((200, json!({"rules": [{"id": "studio-1"}, {"id": "studio-2"}, {"id": "x"}], "if_all_undone": GONE})))).why, [MAY]);
        assert_eq!(says(plain(), Some((500, json!({})))), Closing { count: 2, used: 0, why: vec![MAY.into()], silent: true, older: false });
        // A daemon from before `says`.
        let old = json!([{"id": "studio-1", "arm": 7, "remaining": 1}, {"id": "studio-2", "arm": 8, "remaining": 0}]);
        assert_eq!(says(old.clone(), Some((200, json!({ "rules": old })))), Closing { count: 1, used: 1, why: vec![MAY.into()], silent: false, older: true });
    }

    #[test]
    fn a_yes_is_only_for_what_was_asked_about_and_no_daemon_is_no_question() {
        let (left, requests) = answered(vec![undone(200), (200, json!({"features": ["disarm_if_safe"]})), (409, json!({"detail": GONE}))], async |c| {
            let faults = holding(&c, &[("studio-1", 7), ("studio-2", 8)]);
            undo_all(&c, &faults, Duration::from_secs(5), &HashSet::from(["studio-1".to_string()])).await;
            yes(&c, &faults)
        });
        assert_eq!((left, asked(&requests).len()), (HashSet::from(["studio-2".to_string()]), 3));
        // Nothing listens there: its rules went with it, so the window may close.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let client = Client::new(gone, SECRET.into());
        let closing = tauri::async_runtime::block_on(closing_undoes(&client, &holding(&client, &[("studio-1", 7)]), Duration::from_secs(3)));
        assert_eq!(closing, Closing::default());
    }

    /// A daemon that answers each request by `reply`, after `wait`. Gives what the person is told before closing, and what was undone without a yes.
    fn closed_unasked(wait: u64, reply: impl Fn(usize, &str) -> (u16, Value) + Send + 'static) -> (Vec<String>, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for (n, sock) in listener.incoming().enumerate() {
                let mut sock = sock.unwrap();
                let mut request = [0; 4096];
                let got = sock.read(&mut request).unwrap();
                let asked = String::from_utf8_lossy(&request[..got]).split(" HTTP").next().unwrap().to_string();
                seen.lock().unwrap().push(asked.clone());
                std::thread::sleep(Duration::from_millis(wait));
                let (status, body) = reply(n, &asked);
                let body = body.to_string();
                let _ = write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
        });
        let faults = holding(&client, &[("studio-1", 7)]);
        let told = tauri::async_runtime::block_on(async {
            let undoes = closing_undoes(&client, &faults, Duration::from_secs(3)).await;
            if undoes == Closing::default() {
                let asked = faults.shown().clone();
                undo_all(&client, &faults, Duration::from_secs(3), &asked).await;
            }
            undoes.why
        });
        let undone = requests.lock().unwrap().iter().filter(|r| r.starts_with("DELETE")).cloned().collect();
        (told, undone)
    }

    /// A daemon with the rules studio-1 and studio-2, the only ones to name a host: whichever goes last lets writes there out. It answers a
    /// look only when both copies have looked, as if they quit at the same moment. `knows`: it can refuse such an undo.
    fn two_name_a_host(knows: bool) -> (Client, std::sync::Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let left = std::sync::Arc::new(Mutex::new(vec!["studio-1".to_string(), "studio-2".to_string()]));
        let (rules, both) = (left.clone(), std::sync::Arc::new(std::sync::Barrier::new(2)));
        std::thread::spawn(move || {
            for sock in listener.incoming() {
                let (mut sock, rules, both) = (sock.unwrap(), rules.clone(), both.clone());
                std::thread::spawn(move || {
                    let mut request = [0; 4096];
                    let got = sock.read(&mut request).unwrap();
                    let asked = String::from_utf8_lossy(&request[..got]).split(" HTTP").next().unwrap().to_string();
                    let (status, body) = if asked.starts_with("DELETE") {
                        let mut rules = rules.lock().unwrap();
                        let last = rules.len() == 1;
                        if knows && last && asked.contains("if_safe=1") {
                            (409, json!({ "detail": GONE }))
                        } else {
                            rules.retain(|id| !asked.contains(id.as_str()));
                            undone(200)
                        }
                    } else if asked.contains("/health") {
                        (200, json!({"features": if knows { json!(["disarm_if_safe"]) } else { json!(["show"]) }}))
                    } else {
                        let now = rules.lock().unwrap().clone();
                        both.wait();
                        (200, json!({"rules": now.iter().map(|id| { let mut r = json!({"id": id, "arm": armed_as(id), "remaining": 1, "says": "x"}); if now.len() == 1 { r["if_undone"] = json!(GONE); } r }).collect::<Vec<_>>()}))
                    };
                    let body = body.to_string();
                    let _ = write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                });
            }
        });
        (client, left)
    }

    #[test]
    fn two_copies_that_quit_at_once_never_undo_the_last_rule_that_keeps_writes_in() {
        for (knows, stay) in [(true, 1), (false, 2)] {
            let (client, left) = two_name_a_host(knows);
            let (one, two) = (holding(&client, &[("studio-1", 7)]), holding(&client, &[("studio-2", 8)]));
            let unasked = HashSet::new();
            tauri::async_runtime::block_on(async { tokio::join!(undo_all(&client, &one, Duration::from_secs(3), &unasked), undo_all(&client, &two, Duration::from_secs(3), &unasked)) });
            assert_eq!((left.lock().unwrap().len(), one.at(&client).len() + two.at(&client).len()), (stay, stay), "a daemon that can refuse: {knows}");
        }
    }

    /// Its one rule here, whose undoing lets writes out.
    fn keeps_in(remaining: u64) -> Value {
        json!({"rules": [{"id": "studio-1", "arm": 7, "remaining": remaining, "hits": 1, "says": "x", "if_undone": GONE}]})
    }

    #[test]
    fn closing_asks_about_a_fault_although_the_daemon_is_slow() {
        // The second is slower than there is time for.
        for (wait, says) in [(1100, GONE), (3500, MAY)] {
            let done = closed_unasked(wait, |_, r| (200, if r.contains("/flows") { json!({"flows": []}) } else { keeps_in(1) }));
            assert_eq!(done, (vec![says.to_string()], vec![]), "answers after {wait} ms");
        }
    }

    #[test]
    fn closing_asks_about_a_fault_although_the_one_look_at_it_failed() {
        assert_eq!(closed_unasked(0, |n, _| if n == 0 { (500, json!({})) } else { (200, keeps_in(1)) }), (vec![MAY.to_string()], vec![]));
    }

    #[test]
    fn an_answer_that_is_none_of_the_daemons_is_no_answer() {
        // Another program on its port, or a daemon that is broken: closing asks, and Undo in the window doesn't take the rule for gone.
        for body in [json!("hello"), json!([1]), json!(7), json!(null), json!({"ok": true})] {
            let other = body.clone();
            assert_eq!(closed_unasked(0, move |_, _| (200, other.clone())), (vec![MAY.to_string()], vec![]), "{body}");
            assert_eq!(answered(vec![(200, body.clone())], async |c| armed_in(&c, "phone").await).0, Err(Problem::Unsure), "{body}");
        }
    }

    #[test]
    fn closing_names_what_all_let_out_together_also_when_one_alone_lets_something_out() {
        const BOTH: &str = "All undone, one and two are no longer read, so their writes can reach the real API.";
        let of = |id: &str| json!({"id": id, "arm": armed_as(id), "remaining": 1, "says": "x"});
        let ours = || { let mut all = json!([of("studio-1"), of("studio-2"), of("studio-3")]); all[0]["if_undone"] = json!(GONE); all };
        let close = |rules: Value, last: Value| answered(vec![(200, json!({"rules": rules})); 3].into_iter().chain([(200, last)]).collect(), async |c| {
            closing_undoes(&c, &holding(&c, &[("studio-1", 7), ("studio-2", 8), ("studio-3", 9)]), Duration::from_secs(5)).await.why
        }).0;
        assert_eq!(close(ours(), json!({"rules": ours(), "if_all_undone": BOTH})), [BOTH, GONE]);
        let mut with_another = ours();
        with_another.as_array_mut().unwrap().push(of("x"));
        assert_eq!(close(with_another.clone(), json!({"rules": with_another, "if_all_undone": BOTH})), [MAY, GONE]);
    }

    #[test]
    fn the_look_at_all_together_ends_with_the_time_for_the_others() {
        let start = std::time::Instant::now();
        let session = json!({"rules": [{"id": "studio-1", "arm": 7, "remaining": 1, "says": "x"}, {"id": "studio-2", "arm": 8, "remaining": 1, "says": "x"}]});
        // It tells how each stands, and then it is silent.
        let quiet = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(quiet.local_addr().unwrap(), SECRET.into());
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = quiet.accept().unwrap();
                let _ = sock.read(&mut [0; 4096]).unwrap();
                let body = session.to_string();
                write!(sock, "HTTP/1.1 200 x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            }
            quiet
        });
        let faults = holding(&client, &[("studio-1", 7), ("studio-2", 8)]);
        let closing = tauri::async_runtime::block_on(closing_undoes(&client, &faults, Duration::from_millis(700)));
        assert_eq!(closing, Closing { count: 2, used: 0, why: vec![MAY.into()], silent: true, older: false });
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
        drop(server.join());
    }

    #[test]
    fn closing_asks_about_a_used_up_fault_whose_request_is_still_held() {
        assert_eq!(closed_unasked(0, |_, r| (200, if r.contains("/flows") { json!({"flows": []}) } else { keeps_in(0) })), (vec![GONE.to_string()], vec![]));
    }

    #[test]
    fn what_came_next_began_after_the_served_one_had_ended() {
        let served = json!({"id": 5, "method": "GET", "host": "h", "path": "/a b", "at_ms": 1000, "duration_ms": 500});
        let flow = |id: u64, at_ms: u64, path: &str| json!({"id": id, "at_ms": at_ms, "path": path});
        for (later, found) in [
            // Newest first, as the daemon lists them. The one that began at 1499 was under way already.
            (vec![flow(9, 3000, "/a b"), flow(8, 1500, "/a b"), flow(7, 2000, "/a b"), flow(6, 1499, "/a b")], Some(8)),
            (vec![flow(6, 1499, "/a b")], None),
            (vec![flow(6, 2000, "/other")], None),
            (vec![], None),
        ] {
            let (got, requests) = answered(vec![(200, json!({ "flows": later }))], async |c| next(&c, "/v1/sessions/phone", &served).await);
            assert_eq!(got.unwrap().map(|f| f["id"].as_u64().unwrap()), found);
            assert_eq!(asked(&requests), ["GET /v1/sessions/phone/flows?limit=100&since=5&method=GET&host=h&path=/a%20b"]);
        }
        // A path that would be read as a pattern is compared here only.
        let odd = json!({"id": 5, "method": "GET", "host": "h", "path": "/a/{x}", "at_ms": 0, "duration_ms": 0});
        let (got, requests) = answered(vec![(200, json!({"flows": [flow(6, 1, "/a/1"), flow(7, 2, "/a/{x}")]}))], async |c| next(&c, "/v1/sessions/phone", &odd).await);
        assert_eq!((got.unwrap().unwrap()["id"].as_u64(), requests[0].contains("path=")), (Some(7), false));
        assert_eq!(answered(vec![(500, json!({}))], async |c| next(&c, "/v1/sessions/phone", &odd).await).0, Ok(None));
        // A WebSocket: the first that opened, however often it was refused before. One that was open beside it doesn't count.
        let cut = json!({"id": 5, "method": "WEBSOCKET", "host": "h", "path": "/live", "at_ms": 0, "duration_ms": 1000});
        let tried = |id: u64, at_ms: u64| json!({"id": id, "at_ms": at_ms, "path": "/live"});
        for (opened, refused, found) in [(vec![tried(9, 3000), tried(8, 2000), tried(6, 500)], vec![tried(7, 1500)], 8), (vec![tried(6, 500)], vec![tried(8, 1800), tried(7, 1500)], 7)] {
            let (got, requests) = answered(vec![(200, json!({ "flows": opened })), (200, json!({ "flows": refused }))], async |c| next(&c, "/v1/sessions/phone", &cut).await);
            assert_eq!(got.unwrap().unwrap()["id"], found);
            assert!(asked(&requests)[0].ends_with("&path=/live&status=101"), "{requests:?}");
        }
    }

    #[test]
    fn a_session_says_how_it_can_be_reached() {
        let (got, requests) = answered(vec![(200, json!({"started_ms": 9, "client": {"port": 4000, "wireguard_peer": "pixel"}}))], async |c| about_in(&c, "phone").await);
        let (started, about) = got.unwrap();
        assert_eq!((started, about.port, about.peer.as_deref()), (9, Some(4000), Some("pixel")));
        assert_eq!(asked(&requests), ["GET /v1/sessions/phone"]);
        let (got, _) = answered(vec![(200, json!({"client": {}}))], async |c| about_in(&c, "phone").await);
        assert!(matches!(got.unwrap(), (0, About { port: None, peer: None, .. })));
        assert_eq!(answered(vec![(404, json!({}))], async |c| about_in(&c, "phone").await).0, Err(Problem::Ended));
        assert_eq!(answered(vec![(500, json!({}))], async |c| about_in(&c, "phone").await).0, Err(Problem::Unsure));
        assert_eq!(answered(vec![], async |c| about_in(&c, "a/b").await).0, Err(Problem::Refused));
    }

    #[test]
    fn a_host_is_read_unasked_only_if_no_write_gets_out_and_a_yes_is_for_the_hosts_that_were_seen() {
        let read = |status: u16, body: Value, stop: bool, rev: Option<u64>| answered(vec![(status, body)], async |c| read_in(&c, "phone", "api.example.com", stop, rev).await);
        let (got, requests) = read(200, json!({"targets": ["api.example.com"], "targets_rev": 4, "hosts": ["api.example.com"], "added": ["api.example.com"]}), false, None);
        let now = |added: &[&str]| Ok(Read::Done { targets: vec!["api.example.com".into()], rev: Some(4), added: added.iter().map(|h| h.to_string()).collect() });
        assert_eq!((got, asked(&requests)), (now(&["api.example.com"]), vec!["POST /v1/sessions/phone/targets?if_safe=1"]));
        assert!(requests[0].ends_with(r#"{"host":"api.example.com"}"#), "{}", requests[0]);
        assert_eq!(read(409, json!({"detail": GONE}), false, None).0, Ok(Read::Ask { why: GONE.into() }));
        let (got, requests) = read(200, json!({"targets": ["api.example.com"], "targets_rev": 4, "hosts": ["api.example.com"], "note": GONE}), false, Some(3));
        assert_eq!((got, asked(&requests)), (now(&[]), vec!["POST /v1/sessions/phone/targets?rev=3"]));
        assert_eq!(read(409, json!({}), false, Some(3)).0, Ok(Read::Changed));
        let (got, requests) = read(409, json!({}), true, Some(3));
        assert_eq!((got, asked(&requests)), (Ok(Read::Changed), vec!["DELETE /v1/sessions/phone/targets/api.example.com?rev=3"]));
        for (status, stop, why) in [(404, false, Err(Problem::Ended)), (404, true, Ok(Read::Changed)), (422, false, Err(Problem::Refused)), (500, false, Err(Problem::Unsure))] {
            assert_eq!(read(status, json!({}), stop, Some(3)).0, why, "{status}");
        }
        // Never sent: a stop that nobody was asked about, and what is no host.
        assert_eq!(asked(&answered(vec![(200, json!({"targets": [], "targets_rev": 4, "hosts": [], "warnings": []}))], async |c| read_in(&c, "phone", "2001:db8::1", true, Some(3)).await).1), ["DELETE /v1/sessions/phone/targets/2001:db8::1?rev=3"]);
        for (session, host, stop, rev) in [("phone", "a.test", true, None), ("phone", "", false, None), ("phone", "a/../b", false, None), ("phone", "a?x", false, None), ("a/b", "a.test", false, None)] {
            let (got, requests) = answered(vec![], async |c| read_in(&c, session, host, stop, rev).await);
            assert_eq!((got, requests.len()), (Err(Problem::Refused), 0), "{session} {host}");
        }
    }

    #[test]
    fn the_hosts_never_change_without_the_state_that_a_yes_was_for_or_the_daemons_own_refusal() {
        for stop in [false, true] {
            for rev in [None, Some(3)] {
                let (got, requests) = answered(vec![(409, json!({"detail": GONE}))], async |c| read_in(&c, "phone", "api.example.com", stop, rev).await);
                match (stop, rev) {
                    (true, None) => assert_eq!((got, requests.len()), (Err(Problem::Refused), 0), "taking one away always needs a yes"),
                    (false, None) => assert_eq!((got, asked(&requests)[0].ends_with("?if_safe=1")), (Ok(Read::Ask { why: GONE.into() }), true)),
                    (_, Some(_)) => assert_eq!((got, asked(&requests)[0].ends_with("?rev=3")), (Ok(Read::Changed), true)),
                }
            }
        }
    }

    #[test]
    fn what_the_end_of_a_session_lets_out_is_told_in_the_daemons_words() {
        let said = |status: u16, detail: &str| answered(vec![(status, json!({ "detail": detail }))], async |c| ended_in(&c, "phone").await).0;
        assert_eq!(said(404, "no session phone. Ended, a write may reach the real API.").as_deref(), Some("Ended, a write may reach the real API."));
        assert_eq!(said(404, "no session phone"), None);
        assert_eq!(said(200, "no session phone. x"), None, "one of that name is there again");
        assert_eq!(answered(vec![], async |c| ended_in(&c, "a/b").await).1.len(), 0);
    }

    #[test]
    fn saved_runs_are_only_read_and_by_an_id_that_can_be_one() {
        const ID: &str = "3fac4957227635caa13856bf2e3c39b1";
        let (got, requests) = answered(vec![(200, json!({"runs": [], "skipped": 2}))], async |c| runs_in(&c, None).await);
        assert_eq!((got, asked(&requests)), (Ok(json!({"runs": [], "skipped": 2})), vec!["GET /v1/runs"]));
        let one = |status: u16| answered(vec![(status, json!({"header": {}}))], async |c| runs_in(&c, Some(ID)).await);
        assert_eq!(asked(&one(200).1), [format!("GET /v1/runs/{ID}")]);
        assert_eq!((one(404).0, one(503).0), (Err(Problem::Ended), Err(Problem::Unsure)));
        for id in ["", "../sessions", "3FAC4957227635CAA13856BF2E3C39B1"] {
            let (got, requests) = answered(vec![], async |c| runs_in(&c, Some(id)).await);
            assert_eq!((got, requests.len()), (Err(Problem::Refused), 0), "{id}");
        }
    }

    #[test]
    fn every_rule_is_listed_whoever_armed_it_and_only_that_arming_is_undone() {
        let rules = json!([{"id": "by-agent", "arm": 5, "hits": 0, "says": "The next GET /p gets a 503.", "by": "claude-code"}]);
        let (got, requests) = answered(vec![(200, json!({"rules": rules, "name": "phone"}))], async |c| armed_in(&c, "phone").await);
        assert_eq!((json!(got.unwrap()), asked(&requests)), (rules, vec!["GET /v1/sessions/phone"]));
        assert_eq!(answered(vec![(404, json!({}))], async |c| armed_in(&c, "phone").await).0, Err(Problem::Ended));
        let undo = |status: u16| answered(vec![undone(status)], async |c| disarm_in(&c, "phone", "by-agent", 5, true).await);
        let (got, requests) = undo(200);
        assert_eq!((got, asked(&requests)), (Ok(None), vec!["DELETE /v1/sessions/phone/rules/by-agent?arm=5"]));
        assert_eq!((undo(404).0, undo(500).0), (Ok(None), Err(Problem::Unsure)));
        for (session, id) in [("a/b", "x"), ("phone", "x/../y"), ("phone", "")] {
            let (got, requests) = answered(vec![], async |c| disarm_in(&c, session, id, 5, true).await);
            assert_eq!((got, requests.len()), (Err(Problem::Refused), 0), "{session} {id}: never sent");
        }
        let (got, requests) = answered(vec![(200, json!({"flows": [], "waiting": [{"method": "GET", "waiting_ms": 5}]}))], async |c| held_in(&c, "phone").await);
        assert_eq!((got, asked(&requests)), (Ok(json!([{"method": "GET", "waiting_ms": 5}])), vec!["GET /v1/sessions/phone/flows?limit=1"]));
        assert_eq!(answered(vec![(200, json!({"flows": []}))], async |c| held_in(&c, "phone").await).0, Ok(Value::Null), "an older daemon");
    }

    /// The command as the page calls it: refused before anything is sent.
    #[test]
    fn the_page_may_not_ask_about_another_rule() {
        assert_eq!(tauri::async_runtime::block_on(check("phone".into(), 3, Some(("bills-down".into(), 7)))), Err(Problem::Refused));
    }

    /// The list of sessions, with `phone` in it, whose rules have moved `rev` times.
    fn listed(rev: u64) -> (u16, Value) {
        (200, json!({"sessions": [{"name": "default"}, {"name": "phone", "started_ms": 9, "rules_rev": rev, "armed": 1}]}))
    }

    #[test]
    fn rules_are_described_anew_only_when_something_moved() {
        let described = |id: &str| (200, json!({"rules": [{"id": id}]}));
        let gone = || (200, json!({"sessions": [{"name": "default"}]}));
        let other = |key: &str, to: Value| { let (_, mut list) = listed(2); list["sessions"][1][key] = to; (200, list) };
        let old = || other("rules_rev", Value::Null);
        let (got, requests) = answered(
            vec![listed(1), described("a"), listed(1), listed(2), described("b"), other("armed", json!(0)), described("c"), other("started_ms", json!(10)), described("d"), gone(), other("started_ms", json!(11)), described("e"), old(), described("f"), old(), described("g"), listed(3), (500, json!({})), listed(3), described("h"), (500, json!({}))],
            async |c| {
                let heard = Heard::default();
                let mut got = Vec::new();
                for _ in 0..12 {
                    got.push(shown_in(&c, &heard, "phone").await.map(|(began, rules)| format!("{} {began}", rules[0]["id"].as_str().unwrap())));
                }
                got
            },
        );
        let seen = |s: &str| Ok(s.to_string());
        assert_eq!(got, [seen("a 9"), seen("a 9"), seen("b 9"), seen("c 9"), seen("d 10"), Err(Problem::Ended), seen("e 11"), seen("f 9"), seen("g 9"), Err(Problem::Unsure), seen("h 9"), Err(Problem::Unsure)]);
        assert_eq!(asked(&requests).iter().filter(|r| **r == "GET /v1/sessions/phone").count(), 9);
    }

    #[test]
    fn a_check_gives_the_rule_what_it_served_and_what_would_happen() {
        let session = || (200, json!({"started_ms": 9, "rules": [{"id": "other", "hits": 9}, {"id": "studio-1", "arm": 7, "hits": 1}]}));
        let (check, requests) = answered(vec![listed(1), session(), (200, json!({"flows": [{"id": 5}]})), (200, json!({"flows": []})), (200, json!({"result": "r"}))], async |c| check_in(&c, &Heard::default(), "phone", 3, Some(("studio-1", 7))).await);
        assert_eq!(check, Ok(Check { explained: Some(json!({"result": "r"})), rule: Some(json!({"id": "studio-1", "arm": 7, "hits": 1})), served: Some(json!({"id": 5})), next: None, started_ms: 9 }));
        assert_eq!(asked(&requests), ["GET /v1/sessions", "GET /v1/sessions/phone", "GET /v1/sessions/phone/flows?limit=1&rule=studio-1", "GET /v1/sessions/phone/flows?limit=100&since=5", "GET /v1/sessions/phone/flows/3/explain"]);

        // Before arming there is no rule to ask about, and a request the daemon dropped can't be explained.
        assert_eq!(answered(vec![listed(1), session(), (404, json!({}))], async |c| check_in(&c, &Heard::default(), "phone", 3, None).await).0, Ok(Check { started_ms: 9, ..Default::default() }));
        assert_eq!(answered(vec![listed(1), (200, json!({"rules": []})), (200, json!({"flows": []})), (404, json!({}))], async |c| check_in(&c, &Heard::default(), "phone", 3, Some(("studio-1", 7))).await).0, Ok(Check { started_ms: 9, ..Default::default() }));
        assert_eq!(answered(vec![listed(1), (404, json!({}))], async |c| check_in(&c, &Heard::default(), "phone", 3, None).await).0, Err(Problem::Ended));
        assert_eq!(answered(vec![(500, json!({}))], async |c| check_in(&c, &Heard::default(), "phone", 3, None).await).0, Err(Problem::Unsure));
        for (session, id) in [("a/b", None), ("phone", Some("other"))] {
            let (check, requests) = answered(vec![(200, json!({}))], async |c| check_in(&c, &Heard::default(), session, 3, id.map(|id| (id, 7))).await);
            assert_eq!((check, requests.len()), (Err(Problem::Refused), 0));
        }
    }

    #[test]
    fn each_try_uses_the_secret_as_it_is_by_then() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            ["HTTP/1.0 401 No\r\n\r\n", "HTTP/1.0 404 Not Found\r\n\r\n{\"detail\":\"no session phone\"}"].map(|reply| {
                let (mut sock, _) = listener.accept().unwrap();
                let mut request = [0; 1024];
                let n = sock.read(&mut request).unwrap();
                sock.write_all(reply.as_bytes()).unwrap();
                String::from_utf8_lossy(&request[..n]).lines().find_map(|l| l.strip_prefix("Authorization: Bearer ").map(str::to_string)).unwrap()
            })
        });
        let tries = std::sync::atomic::AtomicUsize::new(0);
        let client = || Client::new(addr, format!("secret-{}", tries.fetch_add(1, Ordering::Relaxed)));
        let told = Mutex::new(Vec::new());
        let send = |e: Event| {
            told.lock().unwrap().push(e.event);
            true
        };
        let relay = follow::relay(client, "/v1/sessions/phone/flows/stream", page(send), Duration::from_secs(5), Duration::from_millis(1));
        tauri::async_runtime::block_on(async { tokio::time::timeout(Duration::from_secs(5), relay).await }).expect("it stops");
        assert_eq!(server.join().unwrap(), ["secret-0", "secret-1"]);
        assert_eq!(told.into_inner().unwrap(), ["lost", "missing"], "the page knows no `refused`");
    }

    #[test]
    fn the_page_gets_larger_and_smaller_within_reason() {
        let after = |id: &str, times: usize| (0..times).fold(1.0, |z, _| ZOOM.iter().find(|(name, ..)| *name == id).unwrap().3(z));
        assert_eq!([after("larger", 1), after("larger", 99), after("smaller", 1), after("smaller", 99), after("actual", 1)], [1.2, 3.0, 0.8, 0.6, 1.0]);
        assert_eq!(ZOOM[2].3(2.4), 1.0);
    }
}
