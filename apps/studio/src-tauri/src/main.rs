//! zesty Studio: a window that finds the fault-proxy daemon, shows one session's flows as they happen and can make one
//! request fail. The control secret stays on this side: the page gets typed replies, never an error as the daemon wrote it.

mod answer;
mod journal;

use std::collections::HashSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fault_proxy::client::{Client, DEFAULT_CONTROL, config_dir};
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
    Connected { address: String, version: String, proxy: String, sessions: Vec<String>, devices: Vec<Value>, counts: Vec<Value> },
    /// Nothing listens there.
    Missing { address: String },
    /// Something listens, but it refused our secret or (`secret: false`) gave no answer a daemon would.
    Refused { address: String, secret: bool },
    /// It can't stream flows, which the app is built on.
    Old { address: String, version: String },
}

fn client() -> Client {
    // Without a secret to read, ask anyway: whether a daemon is there is what the window has to say.
    Client::from_env(&config_dir()).unwrap_or_else(|_| Client::new(DEFAULT_CONTROL.parse().expect("a valid address"), String::new())).named("zesty Studio")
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

/// The stream of what agents show. Without it the daemon tells them that nobody is listening.
#[derive(Default)]
struct Agents(Mutex<Option<tauri::async_runtime::JoinHandle<()>>>);

/// Let agents show things in this window, or not.
#[tauri::command]
fn agents(on: bool, to: Channel<Event>, agents: tauri::State<'_, Agents>) -> Result<(), String> {
    let mut current = agents.0.lock().map_err(|e| e.to_string())?;
    if let Some(last) = current.take() {
        last.abort();
    }
    *current = on.then(|| tauri::async_runtime::spawn(async move { follow::relay(client, "/v1/show/stream", page(|e| to.send(e).is_ok()), follow::SILENCE, follow::RETRY).await }));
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
        Ok(Err(e)) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => return Daemon::Missing { address },
        _ => return Daemon::Refused { address, secret: false },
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
                    Ok(Ok((200, v))) => v["sessions"].as_array().into_iter().flatten().map(|s| json!({"name": s["name"], "armed": s["armed"], "flows": s["flows"]})).collect(),
                    _ => Vec::new(),
                };
                Daemon::Connected { address, version, proxy, sessions, devices, counts }
            } else {
                Daemon::Old { address, version }
            }
        }
        _ => Daemon::Refused { address, secret: false },
    }
}

/// A device as the page may know it: no serial, no address. `Place` in devices.ts.
fn place(d: &Value) -> Value {
    let emulator = d["id"].as_str().is_some_and(|id| id.starts_with("android:emulator-"));
    // A phone's tunnel says hello every two minutes while it is used.
    let on = d["open_connections"].as_u64().is_some_and(|n| n > 0) || d["handshake_ms_ago"].as_u64().is_some_and(|ms| ms < 180_000);
    let seen = [&d["connected_ms_ago"], &d["handshake_ms_ago"]].into_iter().filter_map(Value::as_u64).min();
    json!({"session": d["session"], "names": d.get("names").cloned().unwrap_or_else(|| json!([])), "kind": if emulator { json!("emulator") } else { d["kind"].clone() }, "on": on, "seen_ms": seen})
}

/// The faults the page can ask for. It can't send a rule of its own. A changed answer is armed by `change` only.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Fault {
    Error { status: u16 },
    Slow { ms: u64 },
    NoConnection,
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
    let (action, how) = match wanted.fault {
        Fault::Error { status } if (400..600).contains(&status) && !sent_again => ("respond", json!({ "status": status })),
        Fault::Slow { ms } if (1..=60_000).contains(&ms) => ("throttle", json!({ "latency_ms": ms })),
        Fault::NoConnection if !sent_again => ("fail", json!({ "kind": "reset" })),
        _ => return None,
    };
    let limits = if wanted.once { json!({ "times": 1 }) } else { json!({}) };
    Some(json!({ "id": id, "match": { "host": wanted.host, "method": wanted.method, "path": wanted.path }, action: how, "limits": limits }))
}

/// Why something wasn't done.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Problem {
    /// There is no such session any more.
    Ended,
    /// The daemon won't have this rule.
    Refused,
    /// No clear answer, so nobody knows whether it was done.
    Unsure,
}

/// Ask the daemon one thing. No answer within 5 seconds is no answer, and neither is a 200 that is no JSON object: something else listens there.
async fn ask(client: &Client, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value), Problem> {
    match tokio::time::timeout(Duration::from_secs(5), client.call(method, path, body)).await {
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
    /// Held while one is on its way to the daemon: until it has answered, a rule that isn't there may still come.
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

    fn shown(&self) -> std::sync::MutexGuard<'_, HashSet<String>> {
        self.shown.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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

/// Whether "no such rule" is the last word on it. An arm that got no answer may still be on its way: the daemon can be slow
/// to read what it was sent. After a minute it is not.
fn settled(entry: &Entry) -> bool {
    let sent: u128 = entry.id.strip_prefix(OURS).and_then(|n| n.parse().ok()).unwrap_or_default();
    entry.arm.is_some() || now().saturating_sub(sent) > 60_000_000
}

async fn arm_in(client: &Client, faults: &Faults, session: &str, flow: u64, wanted: Wanted) -> Result<Entry, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    let id = format!("{OURS}{}", now());
    let rule = rule(&id, &wanted).ok_or(Problem::Refused)?.to_string();
    let entry = Entry { control: client.addr, session: session.into(), id, arm: None, flow, wanted };
    send(client, faults, entry, &format!("/v1/sessions/{session}/rules"), &rule).await.map_err(|refused| if refused.0 == 404 { Problem::Ended } else { Problem::Refused })
}

/// Arm `entry` by posting `body`. `Err`: the daemon's status and words, and nothing was armed.
async fn send(client: &Client, faults: &Faults, mut entry: Entry, path: &str, body: &str) -> Result<Entry, (u16, String)> {
    let _arming = faults.arming.lock().await;
    if faults.closing.load(Ordering::Relaxed) {
        return Err((0, String::new()));
    }
    // Written down first, for a crash that comes before the answer.
    faults.journal().armed(entry.clone());
    match ask(client, "POST", path, Some(body)).await {
        Ok((201, reply)) => {
            entry.arm = reply["arm"].as_u64();
            faults.journal().armed(entry.clone());
            Ok(entry)
        }
        Ok((status @ 400..500, problem)) => {
            faults.journal().gone(&entry.id);
            Err((status, problem["detail"].as_str().unwrap_or_default().into()))
        }
        // It may be armed all the same. Without a token it is shown, checked and undone by its id, which is ours alone.
        _ => Ok(entry),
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
    Away,
    /// It isn't there.
    Missing,
    /// Still armed: undoing it lets a write out, or may. In a sentence to ask with.
    Stays(String),
}

/// Take away a rule: only that `arm`, if it is known. `said`: the person was told that a write may get out by it, and said yes. If not, the daemon
/// decides, as only it can look and undo in one step: another copy of the app may be undoing the only other rule that keeps those writes in.
async fn take_away(client: &Client, session: &str, id: &str, arm: Option<u64>, said: bool) -> Result<Taken, Problem> {
    if !said {
        let (_, health) = ask(client, "GET", "/v1/health", None).await?;
        // One that doesn't say that it knows the question is never asked it: nothing here has to rely on how it takes it (0.4 refuses with a 400).
        if !health["features"].as_array().is_some_and(|f| f.iter().any(|f| f == "disarm_if_safe")) {
            return match look_at(client, session, id, arm).await {
                Look::Rule(rule) => Ok(Taken::Stays(why(&rule).unwrap_or_else(|| MAY.into()))),
                Look::Gone => Ok(Taken::Missing),
                Look::Nobody | Look::Unknown => Err(Problem::Unsure),
            };
        }
    }
    let query = fault_proxy::client::query(&[("arm", arm.map(|arm| arm.to_string())), ("if_safe", (!said).then(|| "1".into()))]);
    let only = if query.is_empty() { query } else { format!("?{query}") };
    match ask(client, "DELETE", &format!("/v1/sessions/{session}/rules/{id}{only}"), None).await? {
        (200, _) => Ok(Taken::Away),
        (404, _) => Ok(Taken::Missing),
        (409, refused) if !said => Ok(Taken::Stays(refused["detail"].as_str().unwrap_or(MAY).into())),
        _ => Err(Problem::Unsure),
    }
}

/// Take back one of this copy's own faults. There is no way to name another's. `said` as for `take_away`. Gives why it stays armed, if it does.
async fn undo_in(client: &Client, faults: &Faults, id: &str, said: bool) -> Result<Option<String>, Problem> {
    let Some(entry) = faults.at(client).into_iter().find(|e| e.id == id) else {
        return Ok(None); // undone already
    };
    match take_away(client, &entry.session, id, entry.arm, said).await? {
        Taken::Stays(why) => return Ok(Some(why)),
        Taken::Missing if !settled(&entry) => {}
        Taken::Away | Taken::Missing => faults.journal().gone(id), // gone already is as good
    }
    Ok(None)
}

#[tauri::command]
async fn undo(id: String, said: bool, faults: State<'_, Faults>) -> Result<Option<String>, Problem> {
    undo_in(&client(), &faults, &id, said).await
}

/// Whether `rule` is the one with this `id`, as it was armed then: another arming of the same id is somebody else's. Without an `arm` the id has to do.
fn is_that(rule: &Value, id: &str, arm: Option<u64>) -> bool {
    rule["id"] == id && arm.is_none_or(|arm| rule["arm"] == arm)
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

async fn look_at(client: &Client, session: &str, id: &str, arm: Option<u64>) -> Look {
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

/// Take away a rule that is done with, unasked: a reset would arm it again. Not one that keeps a write from the real API even so, or may. It
/// stays, and closing the app asks. One after another.
#[tauri::command]
async fn tidy(id: String, faults: State<'_, Faults>) -> Result<(), Problem> {
    tidy_in(&client(), &faults, &id).await
}

async fn tidy_in(client: &Client, faults: &Faults, id: &str) -> Result<(), Problem> {
    let _alone = faults.tidying.lock().await;
    undo_in(client, faults, id, false).await.map(drop)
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

/// Undo a rule that this window didn't arm: the page has asked first. `arm`: only as it was when the person saw it. `said` as for `take_away`.
async fn disarm_in(client: &Client, session: &str, id: &str, arm: u64, said: bool) -> Result<Option<String>, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    if !fault_proxy::rules::valid_id(id) {
        return Err(Problem::Refused);
    }
    Ok(match take_away(client, session, id, Some(arm), said).await? {
        Taken::Stays(why) => Some(why),
        Taken::Away | Taken::Missing => None, // gone already is as good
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
/// real API, or may, unless the person was told so of that very one, and said yes (`said`).
async fn undo_all(client: &Client, faults: &Faults, limit: Duration, said: &HashSet<String>) {
    let all = async {
        let _none_on_its_way = faults.arming.lock().await;
        for entry in faults.at(client) {
            let _ = undo_in(client, faults, &entry.id, said.contains(&entry.id)).await;
        }
        answer::stop_keeping(client, faults).await;
    };
    let _ = tokio::time::timeout(limit, all).await;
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
    why: Vec<String>,
    /// Why no more is known.
    silent: bool,
    older: bool,
}

/// Look at what closing would undo, for at most `limit`, and remember of which it says that a write may get out: a yes to that is for these only.
async fn closing_undoes(client: &Client, faults: &Faults, limit: Duration) -> Closing {
    let end = tokio::time::Instant::now() + limit;
    let left = waiting(client, faults, end).await;
    let mut closing = Closing { count: left.iter().filter(|w| w.live).count(), why: left.iter().filter_map(|w| w.why.clone()).collect(), silent: left.iter().any(|w| w.silent), older: left.iter().any(|w| w.older) };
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
    for mut entry in faults.at(client) {
        let rule = match tokio::time::timeout_at(end, look_at(client, &entry.session, &entry.id, entry.arm)).await.unwrap_or(Look::Unknown) {
            Look::Rule(rule) => rule,
            Look::Gone => {
                let _ = tokio::time::timeout_at(end, undo_in(client, faults, &entry.id, false)).await;
                continue;
            }
            Look::Nobody => continue,
            Look::Unknown => {
                found.push(unknown(entry));
                continue;
            }
        };
        let live = rule["remaining"] != 0;
        if live && entry.arm.is_none() {
            entry.arm = rule["arm"].as_u64();
            faults.journal().armed(entry.clone());
        }
        let why = why(&rule);
        if live || why.is_some() {
            found.push(Waiting { entry, live, why, silent: false, older: older(&rule) });
            continue;
        }
        let served = format!("/v1/sessions/{}/flows?limit=1&rule={}", entry.session, entry.id);
        if let Ok(Ok((200, page))) = tokio::time::timeout_at(end, ask(client, "GET", &served, None)).await
            && page["flows"].get(0).is_some()
        {
            let _ = tokio::time::timeout_at(end, undo_in(client, faults, &entry.id, false)).await;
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

/// Undo this copy's faults, then close. A daemon that doesn't answer can't keep the app open.
#[tauri::command]
async fn close(window: tauri::Window) {
    let faults = window.state::<Faults>();
    faults.closing.store(true, Ordering::Relaxed);
    let said = faults.shown().clone();
    undo_all(&client(), &faults, Duration::from_secs(3), &said).await;
    let _ = window.destroy();
}

/// Not closing after all.
#[tauri::command]
fn stay(faults: State<'_, Faults>) {
    faults.asked.store(false, Ordering::Relaxed);
    faults.shown().clear();
}

/// Whether the page has an edit that closing would drop.
#[tauri::command]
fn editing(on: bool, faults: State<'_, Faults>) {
    faults.editing.store(on, Ordering::Relaxed);
}

/// The window is to close: undo what was armed here, asking first if a request could still meet it, or an edit would be lost. Closing again
/// while the page asks counts as a yes, so a page that hangs can't keep the app open.
fn on_close(window: &tauri::Window, api: &tauri::CloseRequestApi) {
    let faults = window.state::<Faults>();
    let editing = faults.editing.load(Ordering::Relaxed);
    if !editing && faults.at(&client()).is_empty() && faults.journal().kept.is_empty() {
        return;
    }
    api.prevent_close();
    let sure = faults.asked.swap(true, Ordering::Relaxed);
    let window = window.clone();
    tauri::async_runtime::spawn(async move {
        let undoes = if sure { Closing::default() } else { closing_undoes(&client(), &window.state::<Faults>(), Duration::from_secs(3)).await };
        if undoes == Closing::default() && (sure || !editing) {
            close(window).await;
        } else if let Some(page) = window.webviews().first() {
            let mut detail = json!(undoes);
            detail["editing"] = json!(editing);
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

async fn check_in(client: &Client, session: &str, flow: u64, id: Option<&str>, arm: Option<u64>) -> Result<Check, Problem> {
    if fault_proxy::sessions::check_name(session).is_err() || id.is_some_and(|id| !ours(id)) {
        return Err(Problem::Refused);
    }
    let base = format!("/v1/sessions/{session}");
    let mut found = match ask(client, "GET", &base, None).await? {
        (200, found) => found,
        (404, _) => return Err(Problem::Ended),
        _ => return Err(Problem::Unsure),
    };
    let mut check = Check { started_ms: found["started_ms"].as_u64().unwrap_or_default(), ..Default::default() };
    if let Some(id) = id {
        check.rule = found["rules"].as_array_mut().and_then(|rules| rules.iter_mut().find(|r| is_that(r, id, arm))).map(Value::take);
        if let (200, mut page) = ask(client, "GET", &format!("{base}/flows?limit=1&rule={id}"), None).await? {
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
/// is no answer to what the app got.
async fn next(client: &Client, base: &str, served: &Value) -> Result<Option<Value>, Problem> {
    let text = |key: &str| served[key].as_str().map(str::to_string);
    // As a filter, `{x}` and `*` would mean something else.
    let path = text("path").filter(|p| !p.contains(['{', '*']));
    let query = fault_proxy::client::query(&[("limit", Some("100".into())), ("since", served["id"].as_u64().map(|id| id.to_string())), ("method", text("method")), ("host", text("host")), ("path", path)]);
    let (200, mut page) = ask(client, "GET", &format!("{base}/flows?{query}"), None).await? else { return Ok(None) };
    let end = served["at_ms"].as_u64().unwrap_or_default() + served["duration_ms"].as_u64().unwrap_or_default();
    let later = page["flows"].as_array_mut().map(std::mem::take).unwrap_or_default();
    Ok(later.into_iter().filter(|f| f["path"] == served["path"] && f["at_ms"].as_u64() >= Some(end)).min_by_key(|f| f["at_ms"].as_u64()))
}

/// What is known about a session's way in, for a window that has nothing to show yet. `About` in setup.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
struct About {
    port: Option<u64>,
    peer: Option<String>,
    address: Option<std::net::IpAddr>,
}

async fn about_in(client: &Client, session: &str) -> Result<(u64, About), Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await? {
        (200, s) => {
            // The address on the default route. Nothing is sent: connecting a UDP socket only picks one.
            let address = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and(s.local_addr())).ok().map(|a| a.ip());
            let about = About { port: s["client"]["port"].as_u64(), peer: s["client"]["wireguard_peer"].as_str().map(str::to_string), address };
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
async fn check(session: String, flow: u64, id: Option<String>, arm: Option<u64>) -> Result<Check, Problem> {
    check_in(&client(), &session, flow, id.as_deref(), arm).await
}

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
        .manage(Agents::default())
        .menu(menu)
        .on_menu_event(move |app, event| {
            let Some(window) = app.get_webview_window("main") else { return };
            if event.id() == QUIT {
                let _ = window.unminimize().and(window.set_focus());
                let _ = window.close();
            } else if let Some((.., change)) = ZOOM.iter().find(|(id, ..)| event.id() == id)
                && let Ok(mut zoom) = zoom.lock()
            {
                *zoom = change(*zoom);
                let _ = window.set_zoom(*zoom);
            }
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                on_close(window, api);
            }
        })
        .setup(|app| {
            let journal = Journal::open(&app.path().app_data_dir()?.join("armed")).unwrap_or_default();
            let earlier = journal.entries.iter().map(|e| e.id.clone()).collect();
            app.manage(Faults { earlier: Mutex::new(earlier), journal: Mutex::new(journal), ..Default::default() });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![daemon, watch, agents, armed, disarm, held, check, arm, undo, tidy, left, earlier, close, stay, editing, about, answer::answer, answer::compare, answer::keep, answer::change])
        .build(tauri::generate_context!())
        .expect("zesty Studio could not start")
        .run(|app, event| {
            // Quit from the Dock, or by logging out, comes straight here: too late to ask, not to undo what needs no asking.
            if let tauri::RunEvent::Exit = event {
                let faults = app.state::<Faults>();
                faults.closing.store(true, Ordering::Relaxed);
                let app = app.clone();
                within(Duration::from_secs(2), move || {
                    if let Ok(own) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                        own.block_on(undo_all(&client(), &app.state::<Faults>(), Duration::from_secs(2), &HashSet::new()));
                    }
                });
                drop(std::mem::take(&mut *faults.journal()));
            }
        });
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener};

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
    fn of_devices_and_sessions_the_page_gets_what_its_list_shows_and_no_more() {
        let devices = json!({"devices": [
            {"id": "android:SERIAL", "kind": "android", "session": "phone", "names": ["Jo’s phone"], "port": 1, "open_connections": 0, "connected_ms_ago": 70},
            {"id": "android:emulator-5554", "kind": "android", "session": "emu", "open_connections": 1},
            {"id": "wireguard:p", "kind": "wireguard", "session": "p", "names": ["p"], "open_connections": 0, "connected_ms_ago": 400_000, "handshake_ms_ago": 179_999},
            {"id": "wireguard:q", "kind": "wireguard", "names": ["q"], "open_connections": 0, "handshake_ms_ago": 180_000},
        ]});
        let sessions = json!({"sessions": [{"name": "phone", "armed": 2, "flows": 9, "client": {"source": "192.0.2.1"}}]});
        let (daemon, requests) = answered(vec![(200, health(&["flow_stream"])), (200, devices), (200, sessions)], async |c| find(&c, Duration::from_secs(5)).await);
        let Daemon::Connected { devices, counts, .. } = daemon else { panic!("{daemon:?}") };
        assert_eq!(devices, [
            json!({"session": "phone", "names": ["Jo’s phone"], "kind": "android", "on": false, "seen_ms": 70}),
            json!({"session": "emu", "names": [], "kind": "emulator", "on": true, "seen_ms": null}),
            json!({"session": "p", "names": ["p"], "kind": "wireguard", "on": true, "seen_ms": 179_999}),
            json!({"session": null, "names": ["q"], "kind": "wireguard", "on": false, "seen_ms": 180_000}),
        ]);
        assert_eq!(counts, [json!({"name": "phone", "armed": 2, "flows": 9})]);
        assert_eq!(asked(&requests), ["GET /v1/health", "GET /v1/devices", "GET /v1/sessions"], "however many sessions there are");
        // An error there is no reason to lose the daemon.
        let (daemon, _) = answered(vec![(200, health(&["flow_stream"])), (500, json!({"error": "x"})), (500, json!({}))], async |c| find(&c, Duration::from_secs(5)).await);
        assert!(matches!(daemon, Daemon::Connected { devices, counts, .. } if devices.is_empty() && counts.is_empty()));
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
            tauri::async_runtime::block_on(follow::relay(|| client.clone(), "/v1/show/stream", page(|e| { heard.lock().unwrap().push(e.event.clone()); e.event != "show" }), Duration::from_secs(2), Duration::from_millis(1)));
            (heard.into_inner().unwrap(), server.join().unwrap())
        };
        let (heard, request) = run("HTTP/1.0 200 OK\r\n\r\nevent: show\ndata: {\"session\":\"phone\"}\n\n");
        assert_eq!(heard, ["open", "show"]);
        assert!(request.starts_with("GET /v1/show/stream ") && request.contains(SECRET));
        assert_eq!(run("HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n").0, ["missing"]);
    }

    #[test]
    fn one_that_cannot_is_old() {
        assert!(matches!(found(Some((200, health(&["har_share"])))).0, Daemon::Old { version, .. } if version == "9.9.9"));
        let mut before_features = health(&[]);
        before_features.as_object_mut().unwrap().remove("features");
        assert!(matches!(found(Some((200, before_features))).0, Daemon::Old { .. }));
    }

    #[test]
    fn nothing_listening_is_missing() {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(); // closed again
        assert_eq!(found_at(addr), Daemon::Missing { address: addr.to_string() });
    }

    #[test]
    fn a_wrong_secret_is_told_apart_from_another_program() {
        assert!(matches!(found(Some((401, Value::Null))).0, Daemon::Refused { secret: true, .. }));
        for other in [Some((404, health(&["flow_stream"]))), Some((200, serde_json::json!("hello"))), None] {
            assert!(matches!(found(other).0, Daemon::Refused { secret: false, .. }));
        }
    }

    #[test]
    fn a_program_that_hangs_up_is_not_taken_for_no_daemon() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert_eq!(found_at(addr), Daemon::Refused { address: addr.to_string(), secret: false });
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
        assert!(ours(&armed.id) && armed.arm == Some(7), "{armed:?}");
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
    fn a_rule_whose_reply_was_lost_is_given_back_so_that_it_can_be_undone() {
        // The daemon read the request, and may well have armed it: a cut connection, and an answer that says nothing.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let cut = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let server = std::thread::spawn(move || listener.accept().unwrap().0.read(&mut [0; 4096]).unwrap());
        let faults = Faults::default();
        let armed = tauri::async_runtime::block_on(arm_in(&cut, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true))).unwrap();
        assert!(server.join().unwrap() > 0);
        assert!(ours(&armed.id) && armed.arm.is_none(), "{armed:?}");
        assert_eq!(faults.at(&cut), [armed]);

        let faults = Faults::default();
        let (armed, _) = answered(vec![(500, json!({}))], async |c| arm_in(&c, &faults, "phone", 3, wanted(json!({"kind": "no_connection"}), true)).await);
        assert_eq!(faults.journal().entries, [armed.unwrap()]);
    }

    /// A journal that holds one fault for each (id, token), in the daemon `client` talks to.
    fn holding(client: &Client, held: &[(&str, Option<u64>)]) -> Faults {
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
        for (status, undone, kept) in [(200, Ok(None), 0), (404, Ok(None), 0), (409, Err(Problem::Unsure), 1), (500, Err(Problem::Unsure), 1)] {
            let ((done, left), requests) = answered(vec![(status, json!({}))], async |c| {
                let faults = holding(&c, &[("studio-12", Some(7))]);
                (undo_in(&c, &faults, "studio-12", true).await, faults.at(&c).len())
            });
            assert_eq!((done, left), (undone, kept), "{status}");
            assert_eq!(asked(&requests), ["DELETE /v1/sessions/phone/rules/studio-12?arm=7"]);
        }
        // Another copy's, someone else's, or one armed in another daemon: nothing is sent.
        for id in ["studio-13", "bills-down"] {
            let (done, requests) = answered(vec![(200, json!({}))], async |c| undo_in(&c, &holding(&c, &[("studio-12", Some(7))]), id, true).await);
            assert_eq!((done, requests.len()), (Ok(None), 0), "{id}");
        }
        let elsewhere = holding(&Client::new("127.0.0.1:1".parse().unwrap(), String::new()), &[("studio-12", Some(7))]);
        assert_eq!(answered(vec![(200, json!({}))], async |c| undo_in(&c, &elsewhere, "studio-12", true).await).1.len(), 0);
        assert_eq!(elsewhere.journal().entries.len(), 1);
    }

    #[test]
    fn closing_undoes_every_fault_and_keeps_what_it_could_not() {
        let (left, requests) = answered(vec![(200, json!({})), (500, json!({})), (404, json!({}))], async |c| {
            let faults = holding(&c, &[("studio-1", Some(7)), ("studio-2", None), ("studio-3", Some(9))]);
            undo_all(&c, &faults, Duration::from_secs(5), &yes(&c, &faults)).await;
            faults.at(&c)
        });
        assert_eq!(asked(&requests), ["DELETE /v1/sessions/phone/rules/studio-1?arm=7", "DELETE /v1/sessions/phone/rules/studio-2", "DELETE /v1/sessions/phone/rules/studio-3?arm=9"]);
        assert_eq!(left.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["studio-2"]);
        // A daemon that never answers holds nothing up.
        let start = std::time::Instant::now();
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(silent.local_addr().unwrap(), SECRET.into());
        let faults = holding(&client, &[("studio-1", Some(7))]);
        tauri::async_runtime::block_on(undo_all(&client, &faults, Duration::from_millis(200), &yes(&client, &faults)));
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn closing_waits_for_an_arm_that_is_on_its_way() {
        // The daemon takes 200 ms to arm. An undo that didn't wait would go without the token, or find no rule and forget it.
        let slow = |limit: u64| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
            let server = std::thread::spawn(move || {
                let mut asked = Vec::new();
                for (wait, status, body) in [(200, 201, r#"{"arm":7}"#), (0, 200, "{}")] {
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
                    undo_all(&client, &faults, Duration::from_millis(limit), &yes(&client, &faults)).await;
                    faults.at(&client)
                };
                tokio::join!(arming, closing).1
            });
            (kept, server.join().unwrap())
        };
        let (kept, asked) = slow(5000);
        assert_eq!(kept, []);
        assert!(asked[1].starts_with("DELETE /v1/sessions/phone/rules/studio-") && asked[1].ends_with("?arm=7"), "{asked:?}");
        // Out of time: it stays on the list, for the next opening.
        let (kept, asked) = slow(50);
        assert_eq!((kept.len(), asked.len()), (1, 1));
    }

    #[test]
    fn an_arm_that_got_no_answer_is_not_forgotten_while_it_may_still_arrive() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros();
        let (fresh, old) = (format!("{OURS}{now}"), format!("{OURS}{}", now - 61_000_000));
        for (id, arm, kept) in [(&fresh, None, 1), (&fresh, Some(7), 0), (&old, None, 0)] {
            let (left, _) = answered(vec![(404, json!({}))], async |c| {
                let faults = holding(&c, &[(id, arm)]);
                undo_in(&c, &faults, id, true).await.unwrap();
                faults.at(&c).len()
            });
            assert_eq!(left, kept, "{id} {arm:?}");
        }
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
    fn a_rule_found_after_a_lost_reply_is_known_by_its_token_from_then_on() {
        let (known, _) = answered(vec![(200, json!({"rules": [{"id": "studio-1", "arm": 9, "remaining": 1}]})), (404, json!({})), (404, json!({}))], async |c| {
            let faults = holding(&c, &[("studio-1", None)]);
            waiting(&c, &faults, tokio::time::Instant::now() + Duration::from_secs(5)).await;
            faults.at(&c)
        });
        assert_eq!(known[0].arm, Some(9));
    }

    #[test]
    fn only_a_fault_that_can_still_be_met_is_waiting_and_a_spent_one_is_tidied_away() {
        let session = |rules: Value| (200, json!({ "rules": rules }));
        let can = || (200, json!({"features": ["disarm_if_safe"]}));
        let none = || (404, json!({}));
        for (replies, count, kept) in [
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 1}])), none(), none()], 1, 1),
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": null}])), none(), none()], 1, 1),
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), none(), none(), (200, json!({}))], 0, 1), // held
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), (200, json!({"flows": [{"id": 5}]})), can(), (200, json!({}))], 0, 0),
            // By now it is the last that names its host: the daemon refuses, and the next start asks.
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1}])), (200, json!({"flows": [{"id": 5}]})), can(), (409, json!({"detail": GONE}))], 0, 1),
            // Used up, but the last that names its host: undone, writes there would be real. It stays, and closing asks.
            (vec![session(json!([{"id": "studio-1", "arm": 7, "says": "x", "remaining": 0, "hits": 1, "if_undone": GONE}])), (200, json!({"flows": [{"id": 5}]})), none(), none()], 1, 1),
            (vec![session(json!([])), can(), none()], 0, 0),
            (vec![none(), can(), none()], 0, 0),
            (vec![none(), (200, json!({"features": []})), none()], 0, 0),
            (vec![(500, json!({}))], 1, 1), // nothing is known: closing asks
        ] {
            let ((found, left), _) = answered(replies, async |c| {
                let faults = holding(&c, &[("studio-1", Some(7))]);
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
            (vec![can(), (200, json!({}))], Ok(None), 0),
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
                let faults = holding(&c, &[("studio-1", Some(7))]);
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
        let can = (200, json!({"features": ["disarm_if_safe"]}));
        let ((closing, left), requests) = answered(vec![theirs(), can, (404, json!({}))], async |c| {
            let faults = holding(&c, &[("studio-1", Some(7))]);
            (closing_undoes(&c, &faults, Duration::from_secs(5)).await, faults.at(&c).len())
        });
        assert_eq!((closing, left), (Closing::default(), 0), "nothing of its own is left, so nothing is asked");
        assert_eq!(asked(&requests)[2], "DELETE /v1/sessions/phone/rules/studio-1?arm=7&if_safe=1");
        for (arm, there) in [(Some(8), true), (None, true), (Some(7), false)] {
            let (check, _) = answered(vec![theirs(), (404, json!({})), (404, json!({}))], async |c| check_in(&c, "phone", 3, Some("studio-1"), arm).await);
            assert_eq!(check.unwrap().rule.is_some(), there, "{arm:?}");
        }
    }

    #[test]
    fn what_is_done_with_goes_one_after_another() {
        let (client, left) = two_name_a_host(true);
        let faults = holding(&client, &[("studio-1", Some(7)), ("studio-2", Some(8))]);
        tauri::async_runtime::block_on(async {
            let hold = faults.tidying.lock().await;
            assert!(tokio::time::timeout(Duration::from_millis(100), tidy_in(&client, &faults, "studio-1")).await.is_err(), "it waits for the one before");
            drop(hold);
            let (one, two) = tokio::join!(tidy_in(&client, &faults, "studio-1"), tidy_in(&client, &faults, "studio-2"));
            assert_eq!((one, two), (Ok(()), Ok(())));
        });
        assert_eq!(*left.lock().unwrap(), ["studio-2"]);
    }

    #[test]
    fn what_an_earlier_run_left_is_asked_about_once_if_undoing_it_lets_a_write_out() {
        let rule = |more: Value| { let mut r = json!({"id": "studio-1", "arm": 7, "remaining": 1, "says": "Every POST /p gets a 503."}); r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone()); (200, json!({"rules": [r]})) };
        let start = |first: (u16, Value), took_over: bool| answered(vec![first, rule(json!({"if_undone": GONE}))], async |c| {
            let faults = holding(&c, &[("studio-1", Some(7))]);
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
            let faults = holding(&c, &[("studio-1", Some(7)), ("studio-2", Some(8))]);
            let closing = closing_undoes(&c, &faults, Duration::from_secs(5)).await;
            assert_eq!(faults.shown().len(), if closing.why.is_empty() { 0 } else { 2 }, "a yes is for both, but only where it was said that a write may get out");
            closing
        }).0;
        let marked = json!({"if_undone": GONE});
        assert_eq!(says(json!([rule("studio-1", marked.clone()), rule("studio-2", marked)]), Some((200, json!({"rules": plain(), "if_all_undone": GONE})))), Closing { count: 2, why: vec![GONE.into()], silent: false, older: false }, "once");
        assert_eq!(says(plain(), Some((200, json!({"rules": plain(), "if_all_undone": GONE})))).why, [GONE]);
        assert!(says(plain(), Some((200, json!({"rules": plain()})))).why.is_empty());
        // Somebody else's rule is there too: it can't be told whether that one keeps the host.
        assert_eq!(says(plain(), Some((200, json!({"rules": [{"id": "studio-1"}, {"id": "studio-2"}, {"id": "x"}], "if_all_undone": GONE})))).why, [MAY]);
        assert_eq!(says(plain(), Some((500, json!({})))), Closing { count: 2, why: vec![MAY.into()], silent: true, older: false });
        // A daemon from before `says`.
        let old = json!([{"id": "studio-1", "arm": 7, "remaining": 1}, {"id": "studio-2", "arm": 8, "remaining": 0}]);
        assert_eq!(says(old.clone(), Some((200, json!({ "rules": old })))), Closing { count: 1, why: vec![MAY.into()], silent: false, older: true });
    }

    #[test]
    fn a_yes_is_only_for_what_was_asked_about_and_no_daemon_is_no_question() {
        let (left, requests) = answered(vec![(200, json!({})), (200, json!({"features": ["disarm_if_safe"]})), (409, json!({"detail": GONE}))], async |c| {
            let faults = holding(&c, &[("studio-1", Some(7)), ("studio-2", Some(8))]);
            undo_all(&c, &faults, Duration::from_secs(5), &HashSet::from(["studio-1".to_string()])).await;
            yes(&c, &faults)
        });
        assert_eq!((left, asked(&requests).len()), (HashSet::from(["studio-2".to_string()]), 3));
        // Nothing listens there: its rules went with it, so the window may close.
        let gone = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let client = Client::new(gone, SECRET.into());
        let closing = tauri::async_runtime::block_on(closing_undoes(&client, &holding(&client, &[("studio-1", Some(7))]), Duration::from_secs(3)));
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
        let faults = holding(&client, &[("studio-1", Some(7))]);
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
                            (200, json!({}))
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
            let (one, two) = (holding(&client, &[("studio-1", Some(7))]), holding(&client, &[("studio-2", Some(8))]));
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
            closing_undoes(&c, &holding(&c, &[("studio-1", Some(7)), ("studio-2", Some(8)), ("studio-3", Some(9))]), Duration::from_secs(5)).await.why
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
        let faults = holding(&client, &[("studio-1", Some(7)), ("studio-2", Some(8))]);
        let closing = tauri::async_runtime::block_on(closing_undoes(&client, &faults, Duration::from_millis(700)));
        assert_eq!(closing, Closing { count: 2, why: vec![MAY.into()], silent: true, older: false });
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
    fn every_rule_is_listed_whoever_armed_it_and_only_that_arming_is_undone() {
        let rules = json!([{"id": "by-agent", "arm": 5, "hits": 0, "says": "The next GET /p gets a 503.", "by": "claude-code"}]);
        let (got, requests) = answered(vec![(200, json!({"rules": rules, "name": "phone"}))], async |c| armed_in(&c, "phone").await);
        assert_eq!((json!(got.unwrap()), asked(&requests)), (rules, vec!["GET /v1/sessions/phone"]));
        assert_eq!(answered(vec![(404, json!({}))], async |c| armed_in(&c, "phone").await).0, Err(Problem::Ended));
        let undo = |status: u16| answered(vec![(status, json!({}))], async |c| disarm_in(&c, "phone", "by-agent", 5, true).await);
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
        assert_eq!(tauri::async_runtime::block_on(check("phone".into(), 3, Some("bills-down".into()), None)), Err(Problem::Refused));
    }

    #[test]
    fn a_check_gives_the_rule_what_it_served_and_what_would_happen() {
        let session = || (200, json!({"started_ms": 9, "rules": [{"id": "other", "hits": 9}, {"id": "studio-1", "arm": 7, "hits": 1}]}));
        let (check, requests) = answered(vec![session(), (200, json!({"flows": [{"id": 5}]})), (200, json!({"flows": []})), (200, json!({"result": "r"}))], async |c| check_in(&c, "phone", 3, Some("studio-1"), None).await);
        assert_eq!(check, Ok(Check { explained: Some(json!({"result": "r"})), rule: Some(json!({"id": "studio-1", "arm": 7, "hits": 1})), served: Some(json!({"id": 5})), next: None, started_ms: 9 }));
        assert_eq!(asked(&requests), ["GET /v1/sessions/phone", "GET /v1/sessions/phone/flows?limit=1&rule=studio-1", "GET /v1/sessions/phone/flows?limit=100&since=5", "GET /v1/sessions/phone/flows/3/explain"]);

        // Before arming there is no rule to ask about, and a request the daemon dropped can't be explained.
        assert_eq!(answered(vec![session(), (404, json!({}))], async |c| check_in(&c, "phone", 3, None, None).await).0, Ok(Check { started_ms: 9, ..Default::default() }));
        assert_eq!(answered(vec![(200, json!({"rules": []})), (200, json!({"flows": []})), (404, json!({}))], async |c| check_in(&c, "phone", 3, Some("studio-1"), None).await).0, Ok(Check::default()));
        assert_eq!(answered(vec![(404, json!({}))], async |c| check_in(&c, "phone", 3, None, None).await).0, Err(Problem::Ended));
        assert_eq!(answered(vec![(500, json!({}))], async |c| check_in(&c, "phone", 3, None, None).await).0, Err(Problem::Unsure));
        for (session, id) in [("a/b", None), ("phone", Some("other"))] {
            let (check, requests) = answered(vec![(200, json!({}))], async |c| check_in(&c, session, 3, id, None).await);
            assert_eq!((check, requests.len()), (Err(Problem::Refused), 0));
        }
    }

    #[test]
    fn each_try_uses_the_secret_as_it_is_by_then() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            ["HTTP/1.0 401 No\r\n\r\n", "HTTP/1.0 404 Not Found\r\n\r\n"].map(|reply| {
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
        tauri::async_runtime::block_on(follow::relay(client, "/v1/sessions/phone/flows/stream", page(send), Duration::from_secs(5), Duration::from_millis(1)));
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
