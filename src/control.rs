//! The control API (docs/spec/02-control-api.md): JSON over HTTP on loopback, bearer secret from a 0600 file.
//! Every route but health, CA, lint, saved runs and the Simulator's acts on one session: `/v1/sessions/{name}/…`.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use base64::Engine as _;
use rama::Service as _;
use rama::http::body::util::BodyExt as _;
use rama::http::server::HttpServer;
use rama::http::{Body, HeaderValue, Method, Request, Response, StatusCode, header};
use rama::service::service_fn;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::agents::May;
use crate::network;
use crate::proxy::{PrefixedIo, Shared};
use crate::rules::{self, Expectation, Match, Rule};
use crate::sessions::{ClientMatch, Session};
use crate::runs::{Recording, RunReceipt, Store};
use crate::simulator;

pub use crate::sessions::DEFAULT as SESSION;

/// Read the control secret, creating it (32 random bytes, hex, mode 0600) on first use.
pub fn load_or_create_secret(path: &Path) -> Result<String> {
    let secret = crate::private::read_or_make(path, || Ok(hex::encode(crate::private::random::<32>()?)))?;
    Ok(secret.trim().to_string())
}

/// SHA-256 fingerprint of a DER certificate, as `AB:CD:…`.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub struct Control {
    pub shared: Arc<Shared>,
    pub secret: String,
    pub proxy_addr: std::net::SocketAddr,
    pub control_addr: std::net::SocketAddr,
    /// Told when the daemon is asked to end: Windows has no signal for it.
    #[cfg(windows)]
    pub stop: Arc<tokio::sync::Notify>,
}

/// Serve the control API.
pub async fn serve(listener: TcpListener, control: Arc<Control>) -> Result<()> {
    loop {
        let (sock, _) = crate::proxy::accept(&listener).await;
        let control = control.clone();
        tokio::spawn(async move {
            let scope = control.shared.scope.clone();
            let svc = service_fn(move |req: Request| {
                let control = control.clone();
                async move {
                    // Not what arms: a fault that goes on after whoever wanted it has left is the opposite.
                    let undoes = req.method() == Method::DELETE && network::undoes(&req.uri().path_or_root().split('/').skip(1).collect::<Vec<_>>());
                    let resp = if undoes { whole(answer(req, control)).await } else { Some(answer(req, control).await) };
                    Ok::<_, Infallible>(resp.unwrap_or_else(|| problem(StatusCode::INTERNAL_SERVER_ERROR, "undoing it stopped part way: look at what is armed")))
                }
            });
            let _ = HttpServer::auto(scope).service(svc).serve(PrefixedIo::new(sock, Vec::new())).await;
        });
    }
}

fn reply(status: StatusCode, body: Value) -> Response {
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// The largest integer every JSON client reads exactly (2^53 - 1). Ids and arming tokens stay far below it.
const MAX_JSON_INTEGER: u64 = (1 << 53) - 1;

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct HealthReply {
    version: String,
    /// The main proxy listener's address.
    proxy: String,
    ca_sha256: String,
    /// Every session's name.
    sessions: Vec<String>,
    /// Requests and stream completions whose session had ended: recorded nowhere, only counted.
    orphaned_flows: u64,
    /// What this daemon can do, for a client that must check first: an older one lacks some of it.
    features: Vec<String>,
    /// Whether agents may start sessions that let writes through: a person's choice (`POST /v1/agents`), off at first. Over MCP it is asked each time.
    agents_allow_writes: bool,
    /// Whether agents may read the values in the app's answers: the same way.
    agents_read_answers: bool,
    /// Whether agents may make the line of a phone bad: the same way.
    agents_slow_phones: bool,
    /// The label `serve --started-by` was given; `cli` without one, `start` for one that `zesty-fault-proxy start` started.
    started_by: String,
    /// The daemon's process id, on the machine or in the container it runs in.
    pid: u32,
    /// The UDP port that phones reach over WireGuard. It is open to the network, whatever address `proxy` has. Absent: no tunnel.
    #[serde(skip_serializing_if = "Option::is_none")]
    wireguard_port: Option<u16>,
    /// The other proxy that everything goes on through, as `host:port`. Absent: straight to the API.
    #[serde(skip_serializing_if = "Option::is_none")]
    upstream_proxy: Option<String>,
    /// Proxy connections open now, including any whose session has ended.
    open_connections: usize,
    /// The sessions used within their ttl (30 minutes for `default`), by anyone: proxied traffic, or an API call that
    /// isn't only a read. Empty doesn't mean nobody needs the daemon.
    active_sessions: Vec<String>,
    /// The sessions whose phone has a bad line now, on purpose: `/v1/sessions/{id}/network`.
    bad_lines: Vec<String>,
}

/// What agents may do, for `POST /v1/agents` and in its answer.
#[derive(serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Agents {
    #[serde(default)]
    allow_writes: Option<bool>,
    #[serde(default)]
    read_answers: Option<bool>,
    #[serde(default)]
    slow_phones: Option<bool>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct SessionCreated {
    name: String,
    /// This very session, for `DELETE ...?instance=`: one of the same name made later has another.
    instance: String,
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<String>,
    /// With `capture_bodies`: to give back when the answers aren't wanted any more, as turning it on gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_turn: Option<u64>,
    /// About its document: rules that will never be served in it, and why; numbers that are sent without their last zeros.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct VerifyReply {
    /// Null without expectations: nothing was checked.
    passed: Option<bool>,
    expectations: Vec<crate::engine::ExpectationResult>,
    /// Requests to this session's targets since it began or was last reset. With 0, a `count: 0` passes though the app
    /// may never have reached the proxy. A WebSocket's opening counts only for an expectation that names `WEBSOCKET`; with several
    /// expectations, this is the number for the one that has the fewest.
    requests: u64,
    /// What to know beside the verdict: messages that the app sent over WebSockets it was allowed, which no expectation checks, and for how
    /// long the phone's line was bad on purpose in this run.
    #[serde(skip_serializing_if = "Option::is_none")]
    unchecked: Option<String>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct SessionEnded {
    ended: String,
    /// As in a `VerifyReply`, and so are `requests` and `unchecked`.
    passed: Option<bool>,
    requests: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    unchecked: Option<String>,
    flows: crate::flows::Summary,
    rules: Vec<crate::engine::RuleStatus>,
    expectations: Vec<crate::engine::ExpectationResult>,
    /// What can reach the real API now: writes to hosts that nothing reads any more, and those that the app's next session lets through.
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    har: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "RunReceipt")]
    run: Option<RunReceipt>,
}

/// What the rules armed now would do with a flow's request (`flows/{flow}/explain`).
#[derive(Debug, serde::Serialize, schemars::JsonSchema)]
pub struct FlowExplained {
    pub flow: u64,
    #[serde(flatten)]
    pub explained: crate::engine::Explained,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct SessionsReply {
    sessions: Vec<crate::sessions::SessionInfo>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct SessionReply {
    name: String,
    client: crate::sessions::ClientMatch,
    /// When the session started, in milliseconds since the Unix epoch. A flow's or mark's `at_ms` counts from here.
    started_ms: u64,
    /// The hosts it reads, as its document names them. Without any, a host counts while a rule that names it is armed.
    targets: Vec<String>,
    /// Another number than before: its targets or which rules are armed have changed, or it is another session of that name.
    targets_rev: u64,
    rules: Vec<crate::engine::RuleStatus>,
    /// Why not to disarm all of them unasked: a write may reach the real API then. Absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    if_all_undone: Option<String>,
    expectations: Vec<crate::engine::ExpectationResult>,
    write_block: bool,
    no_cache: bool,
    capture_bodies: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<String>,
}

/// What a session reads, once a target was added or taken away.
#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct TargetsReply {
    /// The session's own list.
    targets: Vec<String>,
    targets_rev: u64,
    /// Every host it reads: the same, or without a list those that its rules name.
    hosts: Vec<String>,
    /// What the list has gained: with the first target also the hosts that its rules name.
    #[serde(skip_serializing_if = "Option::is_none")]
    added: Option<Vec<String>>,
    /// The hosts that came along with the first target, and its rules that are never served, and why.
    warnings: Vec<String>,
    /// A write may reach the real API from now on.
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddTarget {
    host: String,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct RulesReply {
    rules: Vec<crate::shown::ArmedRule>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct MarkReply {
    /// For `flows/wait?after=`: the same in every session.
    mark: u64,
    /// The same moment on the clock of this session's flows: milliseconds since its `started_ms`.
    at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    /// An edited copy of what `GET .../body` returned. `null` is a body too.
    #[serde(default, deserialize_with = "rules::given")]
    body: Option<Value>,
    status: Option<u16>,
    /// The caller's own, so that no other change for the same request takes its place.
    id: Option<String>,
    #[serde(default = "yes")]
    arm: bool,
}

fn yes() -> bool {
    true
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct ChangeReply {
    /// `next_answer`: the API's next answer is changed on its way to the app. `instead`: a write is answered with this and
    /// not sent.
    how: &'static str,
    /// It answers every later request like it too, not only the next: a write changed to an error, which an app may retry.
    until_undone: bool,
    /// What happens next, for the person.
    note: String,
    rule: Rule,
    /// To disarm it: `DELETE .../rules/{id}?arm=`. Absent when it was not armed.
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    arm: Option<u64>,
    /// The id of a change for the same request that was still waiting and is gone now.
    #[serde(skip_serializing_if = "Option::is_none")]
    replaced: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    on: bool,
    /// What turning it on gave: it stops once everyone who asked is done. Without it, it stops for all.
    turn: Option<u64>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct CaptureReply {
    /// Whether answers are kept now. After turning it off with a `turn`: true while somebody else still wants them.
    capture_bodies: bool,
    /// To give back when turning it off. Only in the reply to turning it on.
    #[serde(skip_serializing_if = "Option::is_none")]
    turn: Option<u64>,
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct FlowsReply {
    flows: Vec<crate::flows::Flow>,
    /// Requests that have no answer yet, whatever the filter: a rule holds them back, or the API does. Absent without any, and in
    /// the stream.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    waiting: Vec<crate::flows::Waiting>,
}

/// One event of `flows/stream`: `event` is the SSE event name and `data` its JSON.
#[derive(serde::Serialize, schemars::JsonSchema)]
#[serde(tag = "event", content = "data", rename_all = "snake_case")]
pub enum FlowEvent {
    /// New and changed flows, oldest change first. A flow already seen (same `id`) replaces the earlier one.
    Flows(FlowsReply),
    /// The rows held so far are not this session's any more (it was reset, or replaced by another of the same name):
    /// drop them. The stream continues from here.
    Reset {},
    /// Changes were dropped from the log before they could be sent. What follows is what is still kept.
    Gap {},
    /// The session ended. Nothing follows.
    End {},
}

impl FlowEvent {
    /// The event as sent. A reconnecting client sends the last `id` it saw as `Last-Event-ID`.
    fn text(&self, id: Option<u64>) -> String {
        let v = json!(self);
        let id = id.map(|id| format!("id: {id}\n")).unwrap_or_default();
        format!("event: {}\n{id}data: {}\n\n", v["event"].as_str().unwrap_or_default(), v["data"])
    }
}

#[derive(serde::Serialize, schemars::JsonSchema)]
pub struct Problem {
    title: String,
    status: u16,
    detail: String,
    /// With a 409: nothing was changed, as so many connections of a phone on a bad line still have something under way.
    #[serde(skip_serializing_if = "Option::is_none")]
    busy: Option<usize>,
}

/// RFC 9457 problem details.
/// What a verdict on this session says nothing of.
fn unchecked(s: &Session) -> Option<String> {
    s.engine.unchecked().into_iter().chain(s.flows.bad_line()).reduce(|a, b| format!("{a} {b}"))
}

fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    problem_with(status, detail, None)
}

fn problem_with(status: StatusCode, detail: impl Into<String>, busy: Option<usize>) -> Response {
    let mut resp = reply(status, json!(Problem {
        title: status.canonical_reason().unwrap_or("error").into(),
        status: status.as_u16(),
        detail: detail.into(),
        busy,
    }));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    resp
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaitBody {
    #[serde(rename = "match")]
    matcher: Match,
    #[serde(default = "one")]
    count: u64,
    #[serde(default = "five_seconds")]
    timeout_ms: u64,
}

fn one() -> u64 {
    1
}

fn five_seconds() -> u64 {
    5000
}

fn run_problem(place: &crate::runs::Place, e: std::io::Error) -> Response {
    use std::io::ErrorKind::*;
    let reason = match e.kind() {
        Unsupported if cfg!(windows) => return problem(StatusCode::NOT_IMPLEMENTED, "saved runs don't work on Windows yet. Nothing is saved, and a session works without it: leave save_run out (CLI: --save-run)"),
        TimedOut => "saved runs store is busy",
        PermissionDenied | InvalidData => "invalid saved run or unsafe permissions",
        NotADirectory => "saved runs require real directories without links",
        _ => "cannot access saved runs storage",
    };
    problem(StatusCode::SERVICE_UNAVAILABLE, format!("{reason}: {}", place.path().display()))
}

/// Runs file work off the async threads.
async fn blocking<T: Send + 'static>(op: impl FnOnce() -> std::io::Result<T> + Send + 'static) -> std::io::Result<T> {
    tokio::task::spawn_blocking(op).await.unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

async fn run_reply<T: serde::Serialize>(shared: &Shared, op: impl FnOnce(Store) -> std::io::Result<T> + Send + 'static) -> Response {
    let place = shared.config.runs.clone();
    match blocking(move || Ok(json!(op(Store::open(&place, false, crate::runs::WAIT)?)?))).await {
        Ok(value) => reply(StatusCode::OK, value),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => problem(StatusCode::NOT_FOUND, "no such run"),
        Err(e) => run_problem(&shared.config.runs, e),
    }
}

async fn answer(req: Request, c: Arc<Control>) -> Response {
    // macOS fetches the PAC and can't send the secret. It holds the attached session's targets and nothing else, and
    // no web page may learn them: not by loading it as a script, nor under a name of its own that points here.
    if req.method() == Method::GET && req.uri().path_or_root() == simulator::PAC_PATH {
        if req.headers().get(header::HOST).is_none_or(|h| h.as_bytes() != c.control_addr.to_string().as_bytes()) {
            return problem(StatusCode::NOT_FOUND, "ask for it by this daemon's own address");
        }
        let mut resp = Response::new(Body::from(c.shared.simulator.script()));
        resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/x-ns-proxy-autoconfig"));
        resp.headers_mut().insert("cross-origin-resource-policy", HeaderValue::from_static("same-origin"));
        return resp;
    }
    let looks = req.method() == Method::GET;
    let mut ended = Vec::new();
    let resp = told(route(req, &c, &mut ended).await, ended).await;
    if !looks {
        // This call may have ended the attached session, or changed its targets.
        whole(async move { simulator::sync(&c.shared).await }).await;
    }
    resp
}

/// Runs to the end even if the client gives up waiting: the Mac's settings must not be left half changed, nor a rule armed that somebody took back.
async fn whole<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> Option<T> {
    tokio::spawn(work).await.ok()
}

/// A reply with what the change did beside what was asked for, in its `warnings`.
async fn told(resp: Response, more: Vec<String>) -> Response {
    if more.is_empty() || !resp.status().is_success() {
        return resp;
    }
    let status = resp.status();
    let body = resp.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    let mut v: Value = serde_json::from_slice(&body).unwrap_or_default();
    match v.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(w) => w.extend(more.into_iter().map(Value::from)),
        None => v["warnings"] = json!(more),
    }
    reply(status, v)
}

async fn route(req: Request, c: &Control, ended: &mut Vec<String>) -> Response {
    let authorised = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| constant_time_eq(token.as_bytes(), c.secret.as_bytes()));
    if !authorised {
        return problem(StatusCode::UNAUTHORIZED, "send Authorization: Bearer <secret from the control-secret file>");
    }
    let method = req.method().clone();
    let path = req.uri().path_or_root().into_owned();
    let query = req.uri().request_target().split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default();
    // Who arms, for showing only: nothing is allowed or refused by it.
    let by = req.headers().get("armed-by").and_then(|v| std::str::from_utf8(v.as_bytes()).ok()).map(str::trim).filter(|b| (1..=crate::client::BY_MAX).contains(&b.chars().count()) && !b.chars().any(char::is_control)).map(str::to_string);
    let agent = query_param(&query, "agent").is_some();
    let last_event_id = req.headers().get("last-event-id").map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).filter(|v| !v.is_empty());
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("read body: {e}")),
    };
    // Exactly as sent: a trailing slash or an empty segment is no route (".../rules/" must never mean ".../rules").
    let segments: Vec<&str> = path.strip_prefix('/').unwrap_or(&path).split('/').collect();
    if segments.iter().any(|s| s.is_empty()) {
        return problem(StatusCode::NOT_FOUND, format!("no route {method} {path}"));
    }
    // Every query key is checked before anything is done: a misspelled `shar=1` must not export full evidence,
    // nor a misspelled `ha=1` end a session without its HAR.
    if let Err(e) = check_query(&method, &segments, &query) {
        return problem(StatusCode::BAD_REQUEST, e);
    }
    let shared = &c.shared;
    // The door: before a lock is taken or anything is looked at, so that what a caller asks to be checked is checked after the wait.
    let _settled = if network::changes(&method, &segments, &body) {
        match network::settled(shared, &method, &segments, by.as_deref()).await {
            Ok(s) => {
                ended.extend(s.ended.iter().map(|session| network::cut_short(shared, *session)));
                Some(s)
            }
            Err(left) => return problem_with(StatusCode::CONFLICT, network::busy(left), Some(left)),
        }
    } else {
        None
    };
    let now = Instant::now();

    macro_rules! sessions {
        () => {
            match shared.sessions.lock() {
                Ok(s) => s,
                Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "sessions lock poisoned"),
            }
        };
    }
    // The named session, mutably, or a 404.
    macro_rules! session {
        ($guard:ident, $name:expr) => {{
            let missing = $guard.missing($name);
            match $guard.get_mut($name) {
                Some(s) => s,
                None => return problem(StatusCode::NOT_FOUND, missing),
            }
        }};
    }

    if let ["v1", "sessions", name, ..] = segments.as_slice()
        && let Ok(mut s) = shared.sessions.lock()
    {
        s.touch(name, now);
        // Looking isn't using: a viewer polling flows must not make the daemon look busy.
        if method != Method::GET
            && let Some(s) = s.get_mut(name)
        {
            s.last_used = s.last_used.max(Some(now));
        }
    }

    match (&method, segments.as_slice()) {
        (&Method::GET, ["v1", "runs"]) => {
            let found = run_reply(shared, |store| store.list()).await;
            // Nobody saved a run yet: no folder, which only a save makes.
            if found.status() == StatusCode::NOT_FOUND { reply(StatusCode::OK, json!(crate::runs::RunsReply::default())) } else { found }
        }
        (&Method::GET | &Method::DELETE, ["v1", "runs", id]) if !crate::runs::valid_id(id) => problem(StatusCode::BAD_REQUEST, "invalid run id"),
        (&Method::GET, ["v1", "runs", id]) => {
            let id = id.to_string();
            run_reply(shared, move |store| store.show(&id)).await
        }
        (&Method::DELETE, ["v1", "runs", id]) => {
            let id = id.to_string();
            run_reply(shared, move |store| store.delete(&id)).await
        }
        // Windows has no signal that asks a process to end. Killed, it would undo nothing.
        #[cfg(windows)]
        (&Method::POST, ["v1", "stop"]) => {
            if shared.config.started_by != crate::start::LABEL {
                return problem(StatusCode::CONFLICT, "this zesty-fault-proxy wasn't started with zesty-fault-proxy start. End it where it was started");
            }
            let stop = c.stop.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await; // so that this answer gets out
                stop.notify_one();
            });
            reply(StatusCode::ACCEPTED, json!({ "stopping": true }))
        }
        (&Method::GET, ["v1", "health"]) => {
            let bad = network::bad(shared);
            let (sessions, orphaned_flows, active_sessions, open_connections, bad_lines) = {
                let g = sessions!();
                // Counted under the lock: a request is recorded before its connection closes, so it shows as one or both.
                (g.iter().map(|s| s.name.clone()).collect(), g.orphaned, g.active(now), shared.open_connections(), g.iter().filter(|s| bad.contains(&s.instance)).map(|s| s.name.clone()).collect())
            };
            reply(StatusCode::OK, json!(HealthReply {
                version: env!("CARGO_PKG_VERSION").into(),
                proxy: c.proxy_addr.to_string(),
                ca_sha256: fingerprint(shared.ca.cert_der()),
                sessions,
                orphaned_flows,
                features: vec!["har_share".into(), "flow_stream".into(), "saved_runs_v1".into(), "devices".into(), "change_answer".into(), "fail".into(), "show".into(), "disarm_if_safe".into(), "targets_change".into(), "websockets".into(), "network".into(), "agents_own".into()],
                agents_allow_writes: May::AllowWrites.is_on(&shared.config.config_dir).unwrap_or(false),
                agents_read_answers: May::ReadAnswers.is_on(&shared.config.config_dir).unwrap_or(false),
                agents_slow_phones: May::SlowPhones.is_on(&shared.config.config_dir).unwrap_or(false),
                started_by: shared.config.started_by.clone(),
                pid: std::process::id(),
                wireguard_port: shared.config.wireguard_port,
                upstream_proxy: shared.config.upstream_proxy.clone(),
                open_connections,
                active_sessions,
                bad_lines,
            }))
        }
        (&Method::POST, ["v1", "agents"]) => {
            // One at a time: of two, the first might be kept and the second not.
            let (may, on) = match serde_json::from_slice::<Agents>(&body) {
                Ok(Agents { allow_writes: Some(on), read_answers: None, slow_phones: None }) => (May::AllowWrites, on),
                Ok(Agents { allow_writes: None, read_answers: Some(on), slow_phones: None }) => (May::ReadAnswers, on),
                Ok(Agents { allow_writes: None, read_answers: None, slow_phones: Some(on) }) => (May::SlowPhones, on),
                _ => return problem(StatusCode::BAD_REQUEST, "expected one of the three, {\"allow_writes\": true}, {\"read_answers\": true} or {\"slow_phones\": true}, or false"),
            };
            let dir = &shared.config.config_dir;
            // As `health` says it: one that can't be read is off, and doesn't make a failure of the other.
            let now = |may: May| Some(may.is_on(dir).unwrap_or(false));
            match may.set(dir, on) {
                Ok(()) => reply(StatusCode::OK, json!(Agents { allow_writes: now(May::AllowWrites), read_answers: now(May::ReadAnswers), slow_phones: now(May::SlowPhones) })),
                Err(e) => problem(StatusCode::INTERNAL_SERVER_ERROR, format!("not changed: {e:#}")),
            }
        }
        (&Method::POST, ["v1", "show"]) => {
            let show: crate::show::Show = match serde_json::from_slice(&body) {
                Ok(s) => s,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{session, flow? or search?}}: {e}")),
            };
            if let Err(e) = show.check() {
                return problem(StatusCode::BAD_REQUEST, e);
            }
            let started_ms = {
                let mut g = sessions!();
                let s = session!(g, &show.session);
                if let Some(id) = show.flow.filter(|id| s.flows.get(*id).is_none()) {
                    return problem(StatusCode::NOT_FOUND, format!("no flow {id} in session {} (the newest 10000 are kept)", show.session));
                }
                s.flows.started_unix_ms()
            };
            match shared.show.send(crate::show::ShowEvent { show, started_ms }, now) {
                Some(sent) => reply(StatusCode::OK, json!(sent)),
                None => problem(StatusCode::TOO_MANY_REQUESTS, "something was shown less than 3 seconds ago: a person can't follow faster. Show only what matters"),
            }
        }
        (&Method::GET, ["v1", "show", "stream"]) => {
            let mut resp = Response::new(shared.show.events());
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        (&Method::GET, ["v1", "devices"]) => match crate::devices::list(shared, c.proxy_addr, now).await {
            Ok(devices) => reply(StatusCode::OK, json!(crate::devices::DevicesReply { devices })),
            Err(e) => problem(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
        },
        (&Method::POST, ["v1", "simulator"]) => {
            let req: AttachSimulator = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{session, replace?}}: {e}")),
            };
            let (shared, main, control) = (shared.clone(), c.proxy_addr, c.control_addr);
            match whole(async move { simulator::attach(&shared, main, control, req.session, req.replace).await }).await {
                Some(Ok(r)) => reply(StatusCode::CREATED, json!(r)),
                Some(Err(e)) => problem(StatusCode::CONFLICT, format!("{e:#}")),
                None => problem(StatusCode::INTERNAL_SERVER_ERROR, "attaching the Simulator stopped part way: zesty-fault-proxy restore"),
            }
        }
        (&Method::DELETE, ["v1", "simulator"]) => {
            let shared = shared.clone();
            match whole(async move { simulator::detach(&shared).await }).await {
                Some(Ok(Some(u))) => reply(StatusCode::OK, json!(u)),
                Some(Ok(None)) => problem(StatusCode::NOT_FOUND, "the Simulator is not attached"),
                Some(Err(e)) => problem(StatusCode::CONFLICT, format!("{e:#}")),
                None => problem(StatusCode::INTERNAL_SERVER_ERROR, "detaching the Simulator stopped part way: zesty-fault-proxy restore"),
            }
        }
        (&Method::GET, ["v1", "ca"]) => reply(StatusCode::OK, json!({"sha256": fingerprint(shared.ca.cert_der()), "der_base64": base64::engine::general_purpose::STANDARD.encode(shared.ca.cert_der())})),
        (&Method::POST, ["v1", "lint"]) => match parse_doc(&body) {
            Ok(doc) => reply(StatusCode::OK, json!({"valid": true, "rules": doc.rules.len(), "expectations": doc.expect.len(), "warnings": crate::engine::Engine::file_warnings(&doc)})),
            Err(e) => reply(StatusCode::OK, json!({"valid": false, "problems": e.lines().collect::<Vec<_>>()})),
        },
        (&Method::GET, ["v1", "sessions"]) => reply(StatusCode::OK, json!(SessionsReply { sessions: sessions!().list(now) })),
        (&Method::POST, ["v1", "sessions"]) => {
            let req: CreateSession = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{name, client?, seed?, document?}}: {e}")),
            };
            if req.seed.is_some_and(|s| s > MAX_JSON_INTEGER) {
                return problem(StatusCode::BAD_REQUEST, format!("seed must be at most {MAX_JSON_INTEGER}, the largest integer every JSON client reads exactly"));
            }
            let doc = match req.document.as_deref().map(|d| parse_doc(d.as_bytes())).transpose() {
                Ok(d) => d.unwrap_or(rules::Document { version: 1, ..Default::default() }),
                Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
            };
            if let Some(label) = &req.label
                && (!req.save_run || label.trim().is_empty() || label.chars().count() > 80 || label.chars().any(char::is_control))
            {
                return problem(StatusCode::BAD_REQUEST, "label needs save_run and 1 to 80 characters on one line");
            }
            let recording = if req.save_run {
                if req.name == SESSION {
                    return problem(StatusCode::CONFLICT, "default cannot be saved");
                }
                let place = shared.config.runs.clone();
                match blocking(move || Recording::start(&place, req.label)).await {
                    Ok(r) => Some(r),
                    Err(e) => return run_problem(&shared.config.runs, e),
                }
            } else {
                None
            };
            let run_id = recording.as_ref().map(|r| r.id.clone());
            let mut capture_turn = None;
            let mut client = req.client.unwrap_or_default();
            // A port of its own: bind before creating, so a taken port leaves no half-made session. 0 = any free port.
            let listener = match client.port {
                Some(p) => match tokio::net::TcpListener::bind((shared.config.bind, p)).await {
                    Ok(l) => {
                        client.port = l.local_addr().ok().map(|a| a.port());
                        client.port.iter().for_each(|p| shared.devices.forget_port(*p));
                        Some(l)
                    }
                    Err(e) => return problem(StatusCode::CONFLICT, format!("can't listen on {}:{p}: {e}", shared.config.bind)),
                },
                None => None,
            };
            let port = client.port;
            let mut g = sessions!();
            if let Err(e) = g.create(&req.name, client, &doc, req.seed, now) {
                return problem(StatusCode::CONFLICT, e);
            }
            shared.retarget();
            let mut warnings = Vec::new();
            let mut instance = String::new();
            if let Some(s) = g.get_mut(&req.name) {
                instance = s.number();
                (s.by, s.agent) = (by.clone(), agent);
                // By the ids they got.
                let armed: Vec<Rule> = s.engine.armed_rules().into_iter().map(|(at, rule)| Rule { id: Some(at.id), ..rule }).collect();
                warnings = s.engine.rule_warnings(&armed);
                s.engine.armed_by(&armed.iter().filter_map(|r| r.id.clone()).collect::<Vec<_>>(), usize::MAX, by.as_deref(), agent);
                s.engine.recording = recording;
                capture_turn = (req.capture_bodies == Some(true)).then(|| s.capture_on(agent));
                crate::capture::add_keys(&mut s.redact, req.redact.unwrap_or_default());
                if let Some(ttl) = req.ttl_secs {
                    s.ttl = (ttl > 0).then(|| Duration::from_secs(ttl));
                }
                s.no_cache = req.no_cache == Some(true);
                if let Some(l) = listener {
                    s.listener = Some(tokio::spawn(crate::proxy::serve(l, shared.clone())).abort_handle());
                }
            }
            warnings.extend(req.document.as_deref().map(crate::yaml::warnings).unwrap_or_default());
            reply(StatusCode::CREATED, json!(SessionCreated { name: req.name, instance, port, run_id, capture_turn, warnings }))
        }
        (&Method::DELETE, ["v1", "sessions", name]) => {
            let (ended, note) = {
                let mut g = sessions!();
                let this = session!(g, name).number();
                if query_param(&query, "instance").is_some_and(|n| n != this) {
                    return problem(StatusCode::CONFLICT, format!("session {name} isn't that one any more: it was ended, and another of that name was made since. Nothing was ended"));
                }
                let requested = query_param(&query, "run_id");
                let risk = g.if_ended(name);
                let s = session!(g, name);
                if agent && !s.agent {
                    let run = s.engine.recording.as_ref().map(|r| format!(" --run-id {}", r.id)).unwrap_or_default();
                    return problem(StatusCode::CONFLICT, not_an_agents(&format!("session {name}"), s.by.as_deref(), &format!("session end {name}{run}"), risk.as_deref()));
                }
                let recording = session!(g, name).engine.recording.as_ref().map(|r| &r.id);
                if recording != requested.as_ref() {
                    return problem(StatusCode::CONFLICT, match recording {
                        Some(id) => format!("session {name} is recording run {id}: end it with that run_id (CLI: --run-id)"),
                        None => format!("session {name} is not recording a run: end it without a run_id"),
                    });
                }
                let note = g.if_ended(name);
                if query_param(&query, "if_safe").is_some() && let Some(why) = &note {
                    return problem(StatusCode::CONFLICT, why.clone());
                }
                (g.end(name), note)
            };
            match ended {
            Ok(mut s) => {
                let expectations = s.engine.verify();
                let mut out = SessionEnded {
                    ended: name.to_string(), passed: crate::engine::passed(&expectations), requests: s.engine.requests(), unchecked: unchecked(&s),
                    flows: s.flows.summary(), rules: s.engine.rules(), expectations,
                    note, har: None, run: None,
                };
                if query_param(&query, "har").as_deref() == Some("1") {
                    let share = query_param(&query, "share").as_deref() == Some("1");
                    out.har = Some(crate::har::build(&s.flows.list(), s.flows.started_unix_ms(), &s.captures, &s.redact, share));
                }
                s.engine.snapshot_rules(false, None);
                if let Some(recording) = s.engine.recording.take() {
                    let (id, place) = (recording.id.clone(), shared.config.runs.clone());
                    out.run = Some(tokio::task::spawn_blocking(move || recording.finish(&s).save(&place)).await
                        .unwrap_or(RunReceipt { id, state: crate::runs::SaveState::Uncertain, verdict: None }));
                }
                reply(StatusCode::OK, json!(out))
            }
            Err(e) => problem(if e.starts_with("no session") { StatusCode::NOT_FOUND } else { StatusCode::CONFLICT }, e),
            }
        }
        (&Method::GET, ["v1", "sessions", name]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            reply(StatusCode::OK, json!(SessionReply {
                name: s.name.clone(),
                client: s.client.clone(),
                started_ms: s.flows.started_unix_ms(),
                targets: s.engine.targets().to_vec(),
                targets_rev: s.engine.targets_rev,
                rules: s.engine.rules(),
                if_all_undone: s.engine.if_all_undone().map(str::to_string),
                expectations: s.engine.verify(),
                write_block: s.engine.write_block,
                no_cache: s.no_cache,
                capture_bodies: s.capturing(),
                run_id: s.engine.recording.as_ref().map(|r| r.id.clone()),
            }))
        }
        (&Method::POST, ["v1", "sessions", name, "network"]) => {
            let switch: network::Switch = match serde_json::from_slice(&body) {
                Ok(s) => s,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{line: \"slow\" or \"lift\", for_secs?}}: {e}")),
            };
            {
                let mut g = sessions!();
                session!(g, name);
            }
            let asked = network::Beforehand { agent, if_safe: query_param(&query, "if_safe").is_some(), instance: query_param(&query, "instance") };
            match network::switch_on(shared, name, switch, by.as_deref(), asked).await {
                Ok(on) => reply(StatusCode::CREATED, json!(on)),
                Err(network::No::Never(why)) => problem(StatusCode::UNPROCESSABLE_ENTITY, why),
                Err(network::No::NotNow(why)) => problem(StatusCode::CONFLICT, why),
            }
        }
        (&Method::GET | &Method::DELETE, ["v1", "sessions", name, "network"]) => {
            let session = {
                let mut g = sessions!();
                session!(g, name).instance
            };
            let id = match query_param(&query, "id").map(|id| id.parse::<u64>().map_err(|_| id)) {
                Some(Err(id)) => return problem(StatusCode::BAD_REQUEST, format!("id is the number that switching the line on gave, got {id}")),
                id => id.and_then(Result::ok),
            };
            if method == Method::GET {
                return reply(StatusCode::OK, json!(network::look(shared, session, None)));
            }
            if agent && let Some(by) = network::not_an_agents(shared, session, id) {
                return problem(StatusCode::CONFLICT, not_an_agents("the line that is on", by.as_deref(), &format!("--session {name} network off"), None));
            }
            reply(StatusCode::OK, json!(network::switch_off(shared, session, id, agent).await))
        }
        (&Method::POST | &Method::DELETE, ["v1", "sessions", name, "targets", which @ ..]) if which.len() == usize::from(method == Method::DELETE) => {
            let host = match which {
                [host] => crate::flows::percent_decode(host).unwrap_or_default(),
                _ => match serde_json::from_slice::<AddTarget>(&body) {
                    Ok(add) => add.host,
                    Err(e) => return problem(StatusCode::BAD_REQUEST, format!("not a host to read, as {{\"host\": \"api.example.com\"}}: {e}")),
                },
            };
            let adds = which.is_empty();
            if adds && host.starts_with('*') {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, format!("{host:?}: one host at a time while a session runs. A wildcard goes into the targets it starts with"));
            }
            if adds && let Some(why) = rules::host_problem(&host) {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, format!("{host:?}: {why}"));
            }
            let mut g = sessions!();
            let engine = &mut session!(g, name).engine;
            let there = engine.has_target(&host);
            if !adds && !there {
                return problem(StatusCode::NOT_FOUND, format!("{host} is no target of session {name}"));
            }
            if query_param(&query, "rev").is_some_and(|rev| rev != engine.targets_rev.to_string()) {
                return problem(StatusCode::CONFLICT, format!("the targets or rules of session {name} are not what they were: look again"));
            }
            // More hosts can also let a write out, where some are allowed: a rule for any host sends it on, or is used up by a request to the new one.
            let note = if adds { (!there && engine.grants_writes()).then_some("Added, a write may reach the real API.") } else { Some(crate::engine::UNDONE) };
            if query_param(&query, "if_safe").is_some() && let Some(why) = note {
                return problem(StatusCode::CONFLICT, why);
            }
            let added = if adds { Some(engine.add_target(&host)) } else { engine.remove_target(&host); None };
            shared.retarget();
            let mut warnings = engine.idle_rules();
            // Nobody asked for these: a rule named them, perhaps an agent's, and they stay when it is undone.
            let brought: Vec<&str> = added.iter().flatten().map(String::as_str).filter(|h| !crate::engine::same_host(h, &host)).collect();
            if !brought.is_empty() {
                warnings.insert(0, format!("Also read from now on, as rules name them: {}", brought.join(", ")));
            }
            reply(StatusCode::OK, json!(TargetsReply { targets: engine.targets().to_vec(), targets_rev: engine.targets_rev, hosts: engine.hosts(), added, warnings, note }))
        }
        (&Method::GET, ["v1", "sessions", name, "rules"]) => {
            // Copied out under the lock, checked after it: every proxied request needs this lock.
            let (rules, keys) = {
                let mut g = sessions!();
                let s = session!(g, name);
                (s.engine.armed_rules(), s.redact.clone())
            };
            reply(StatusCode::OK, json!(RulesReply { rules: crate::shown::rules(rules, &keys) }))
        }
        (&Method::POST, ["v1", "sessions", name, "rules"]) => {
            let raw: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("not a rule: {e}")),
            };
            let rule = match rules::parse_rule(raw) {
                Ok(r) => r,
                Err(e @ rules::RulesError::Parse(_)) => return problem(StatusCode::BAD_REQUEST, e.to_string()),
                Err(rules::RulesError::Invalid(problems)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, problems.join("; ")),
            };
            let position = query_param(&query, "position");
            let mut g = sessions!();
            let engine = &mut session!(g, name).engine;
            // Unasked, a rule that would let a request go on doesn't go ahead of a `fail` that said what will happen to it. For somebody who
            // may not let writes through (an agent), it goes ahead of nothing that holds one back, asked or not.
            let held = query_param(&query, "behind_answers").is_some();
            let behind = if crate::engine::lets_go_on(&rule.action) { engine.behind_answers(&rule.matcher, held, now) } else { 0 };
            let place = match position.as_deref() {
                Some("last") => usize::MAX,
                Some("first") if !held => 0,
                Some("first") | None => behind,
                Some(_) => return problem(StatusCode::BAD_REQUEST, "position is first or last"),
            };
            let ahead = if position.as_deref() == Some("last") { Vec::new() } else { engine.ahead(&rule.matcher, behind, now).0 };
            match engine.arm_at(rule.clone(), place, false, now) {
                Ok(id) => {
                    engine.armed_by(std::slice::from_ref(&id), 0, by.as_deref(), agent);
                    shared.retarget();
                    let mut warnings = engine.rule_warnings(&[Rule { id: Some(id.clone()), ..rule }]);
                    if !ahead.is_empty() {
                        warnings.push(if place == 0 {
                            format!("armed first, as asked, so a request gets past a fault: {}", ahead.join(" ").replace(" still ", " otherwise "))
                        } else {
                            format!("armed behind a rule that is still on: {}", ahead.join(" "))
                        });
                    }
                    warnings.extend(engine.ahead_of_a_persons(&id, now));
                    let arm = engine.arm_of(&id);
                    reply(StatusCode::CREATED, json!({"id": id, "arm": arm, "warnings": warnings}))
                }
                Err(e) => problem(StatusCode::CONFLICT, e),
            }
        }
        (&Method::DELETE, ["v1", "sessions", name, "rules"]) => {
            let mut g = sessions!();
            let engine = &mut session!(g, name).engine;
            let (go, stay): (Vec<_>, Vec<_>) = engine.rules().into_iter().partition(|r| !agent || r.agent);
            let ids = |rules: Vec<crate::engine::RuleStatus>| rules.into_iter().map(|r| r.id).collect::<Vec<_>>();
            let (count, stay) = (go.len(), ids(stay));
            let note = engine.if_all_undone().filter(|_| count > 0);
            if query_param(&query, "if_safe").is_some() && let Some(why) = note {
                if agent {
                    // Each by its id: a person who undoes all would undo their own with them.
                    return reply(StatusCode::CONFLICT, json!({"title": "Conflict", "status": 409, "detail": why, "rules": ids(go)}));
                }
                return problem(StatusCode::CONFLICT, why);
            }
            // The checks too, in the same step, or neither.
            if query_param(&query, "checks").is_some() {
                if engine.recording.is_some() {
                    return problem(StatusCode::CONFLICT, "nothing was undone: a saved run keeps its expectations, as its verdict rests on them. Without `checks` only its rules go");
                }
                engine.drop_expectations(None, agent);
            }
            engine.disarm_all(agent);
            let mut all = json!({"disarmed": "all", "count": count, "checks": engine.verify().len()});
            if !stay.is_empty() {
                (all["disarmed"], all["stay"]) = (json!("all that agents armed"), json!(stay));
            }
            reply(StatusCode::OK, if count > 0 { noted(all, note) } else { all })
        }
        (&Method::DELETE, ["v1", "sessions", name, "rules", id]) => {
            let mut g = sessions!();
            // With ?arm=N, only that arming of the rule: one re-armed since (by someone else) is left alone.
            let arm = match query_param(&query, "arm").map(|v| v.parse::<u64>()) {
                Some(Ok(a)) => Some(a),
                Some(Err(_)) => return problem(StatusCode::BAD_REQUEST, "arm must be the number arming returned"),
                None => None,
            };
            let engine = &mut session!(g, name).engine;
            if agent && engine.arm_of(id).is_some_and(|a| arm.is_none_or(|n| n == a)) && let Some((false, by)) = engine.whose(id) {
                return problem(StatusCode::CONFLICT, not_an_agents(&format!("rule {id}"), by, &format!("--session {name} disarm {id}"), engine.if_undone()));
            }
            let note = engine.if_undone();
            // Looked at and removed under one lock: two that each saw the other's rule can't both undo theirs.
            if query_param(&query, "if_safe").is_some() && engine.arm_of(id).is_some_and(|a| arm.is_none_or(|n| n == a)) && let Some(why) = note {
                return problem(StatusCode::CONFLICT, why);
            }
            let gone = match arm {
                Some(a) => engine.disarm_arm(id, a),
                None => engine.disarm(id),
            };
            if gone {
                reply(StatusCode::OK, noted(json!({"disarmed": id}), note))
            } else {
                problem(StatusCode::NOT_FOUND, if arm.is_some() { format!("no armed rule {id} from that arming (removed, or re-armed since)") } else { format!("no armed rule {id}") })
            }
        }
        (&Method::POST, ["v1", "sessions", name, "scenarios"]) => match parse_doc(&body) {
            Ok(doc) => {
                let mut g = sessions!();
                let s = session!(g, name);
                let mut warnings = s.engine.arm_warnings(&doc, name);
                warnings.extend(std::str::from_utf8(&body).map(crate::yaml::warnings).unwrap_or_default());
                let checks = doc.expect.len();
                match s.engine.arm_all(doc.rules, doc.expect, now) {
                    Ok(ids) => {
                        s.engine.armed_by(&ids, checks, by.as_deref(), agent);
                        shared.retarget();
                        crate::capture::add_keys(&mut s.redact, doc.redact);
                        let arms: Vec<Option<u64>> = ids.iter().map(|id| s.engine.arm_of(id)).collect();
                        reply(StatusCode::CREATED, json!({"armed": ids, "arms": arms, "warnings": warnings}))
                    }
                    Err(err) => problem(StatusCode::CONFLICT, err),
                }
            }
            Err(e) => problem(StatusCode::UNPROCESSABLE_ENTITY, e),
        },
        (&Method::POST, ["v1", "sessions", name, "expect"]) => {
            let list: Vec<Expectation> = match serde_json::from_slice(&body) {
                Ok(l) => l,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected a list of expectations: {e}")),
            };
            let problems = rules::check_expectations(&list);
            if !problems.is_empty() {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, problems.join("; "));
            }
            let mut g = sessions!();
            let s = session!(g, name);
            let checks = list.len();
            match s.engine.arm_all(Vec::new(), list, now) {
                Ok(_) => {
                    s.engine.armed_by(&[], checks, by.as_deref(), agent);
                    reply(StatusCode::OK, json!({"expectations": s.engine.verify()}))
                }
                Err(err) => problem(StatusCode::UNPROCESSABLE_ENTITY, err),
            }
        }
        (&Method::DELETE, ["v1", "sessions", name, "expect"]) => {
            let wanted = match query_param(&query, "name").map(|n| crate::flows::percent_decode(&n)) {
                Some(Ok(n)) => n,
                Some(Err(e)) => return problem(StatusCode::BAD_REQUEST, e),
                None => return problem(StatusCode::BAD_REQUEST, "which one? ?name=NAME"),
            };
            let mut g = sessions!();
            let engine = &mut session!(g, name).engine;
            if engine.recording.is_some() {
                return problem(StatusCode::CONFLICT, "a saved run keeps its expectations: its verdict rests on them");
            }
            let count = engine.drop_expectations(Some(&wanted), agent);
            if count == 0 {
                if engine.verify().iter().any(|e| e.name == wanted) {
                    return problem(StatusCode::CONFLICT, not_an_agents(&format!("the check {wanted:?}"), None, &format!("--session {name} disarm --check {}", crate::flows::for_shell(&wanted)), None));
                }
                let there: Vec<String> = engine.verify().iter().map(|e| format!("{:?}", e.name)).collect();
                return problem(StatusCode::NOT_FOUND, format!("no expectation {wanted:?}: there {}", if there.is_empty() { "is none".into() } else { format!("are {}", there.join(", ")) }));
            }
            reply(StatusCode::OK, json!({"dropped": wanted, "count": count, "expectations": engine.verify()}))
        }
        (&Method::POST, ["v1", "sessions", name, "verify"]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            let (engine, expectations) = (&s.engine, s.engine.verify());
            reply(StatusCode::OK, json!(VerifyReply { passed: crate::engine::passed(&expectations), expectations, requests: engine.requests(), unchecked: unchecked(s) }))
        }
        (&Method::POST, ["v1", "sessions", name, "reset"]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            if s.engine.recording.is_some() {
                return problem(StatusCode::CONFLICT, "end the saved run before starting a new one");
            }
            if agent && !s.agent {
                return problem(StatusCode::CONFLICT, format!("nothing was cleared: session {name} isn't an agent's, and others may count on what it has seen. To count from now on, take a flow_mark and give it to wait_for_flow as `after`"));
            }
            // Not `now`: a request may have come while this waited for the lock, and is cleared with the rest.
            s.engine.reset(Instant::now());
            s.flows.clear();
            s.close_sockets();
            s.captures.clear();
            reply(StatusCode::OK, json!({"reset": true}))
        }
        (&Method::GET, ["v1", "sessions", name, "flows"]) => {
            match crate::flows::FlowFilter::from_query(&query) {
                Ok(filter) => {
                    let page = {
                        let mut g = sessions!();
                        let log = &session!(g, name).flows;
                        FlowsReply { flows: filter.pick(log.iter()), waiting: log.waiting() }
                    };
                    reply(StatusCode::OK, json!(page))
                }
                Err(e) => problem(StatusCode::BAD_REQUEST, e),
            }
        }
        (&Method::GET, ["v1", "sessions", name, "flows", "stream"]) => {
            let num = |what: &str, v: Option<String>| v.map(|v| v.parse::<u64>().map_err(|_| format!("{what} must be a whole number, got {v}"))).transpose();
            // A reconnecting client repeats its first URL, so the header is the newer of the two cursors.
            let cursor = num("Last-Event-ID", last_event_id).and_then(|header| Ok(header.or(num("since", query_param(&query, "since"))?).filter(|c| *c > 0)));
            let (cursor, batch_ms) = match (cursor, num("batch_ms", query_param(&query, "batch_ms"))) {
                (Err(e), _) | (_, Err(e)) => return problem(StatusCode::BAD_REQUEST, e),
                (Ok(_), Ok(Some(b))) if b > 1000 => return problem(StatusCode::BAD_REQUEST, format!("batch_ms must be at most 1000, got {b}")),
                (Ok(c), Ok(b)) => (c, b.unwrap_or(16)),
            };
            // Bound to this session instance, like the waits: one of the same name made later is never streamed here.
            let (instance, changed) = {
                let mut g = sessions!();
                let s = session!(g, name);
                (s.instance, s.flows.subscribe())
            };
            let mut resp = Response::new(flow_events(shared.clone(), instance, cursor, Duration::from_millis(batch_ms), changed));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
            resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        (&Method::GET, ["v1", "sessions", name, "flows", id]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            match id.parse::<u64>().ok().and_then(|id| s.flows.get(id)) {
                Some(f) => {
                    let curl = f.curl();
                    reply(StatusCode::OK, json!({"flow": f, "curl": curl}))
                }
                None => problem(StatusCode::NOT_FOUND, format!("no flow {id} in session {name} (the newest 10000 are kept)")),
            }
        }
        (&Method::GET, ["v1", "sessions", name, "flows", id, "body"]) => {
            // Copied out under the lock, redacted after it (up to 256 KB of JSON to walk).
            let (found, capturing, keys) = {
                let mut g = sessions!();
                let s = session!(g, name);
                (id.parse::<u64>().ok().and_then(|id| s.captures.get(id).cloned()), s.capturing(), s.redact.clone())
            };
            match found {
                Some(c) => reply(StatusCode::OK, serde_json::to_value(c.redacted_again(&keys)).unwrap_or_default()),
                None if !capturing => problem(StatusCode::NOT_FOUND, format!("session {name} keeps no answers: turn capture on, and make the app ask again")),
                None => problem(StatusCode::NOT_FOUND, format!("no captured body for flow {id}: only the API's own JSON answers up to 256 KB are kept, the last 50, and none slowed by down_kbps")),
            }
        }
        (&Method::POST, ["v1", "sessions", name, "flows", id, "change"]) => {
            let change: Change = match serde_json::from_slice(&body) {
                Ok(c) => c,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{body?, status?, id?, arm?}}: {e}")),
            };
            if change.status.is_some_and(|s| !(200..=599).contains(&s)) {
                return problem(StatusCode::BAD_REQUEST, "status must be 200 to 599");
            }
            if change.id.as_deref().is_some_and(|id| !rules::valid_id(id)) {
                return problem(StatusCode::BAD_REQUEST, "id must be 1-64 letters, digits, ., - and _, starting with a letter or digit");
            }
            // Copied out under the lock, compared after it (up to 256 KB of JSON to walk).
            let (flow, kept, capturing, keys, instance, seen) = {
                let mut g = sessions!();
                let s = session!(g, name);
                let Some(flow) = id.parse::<u64>().ok().and_then(|id| s.flows.get(id)) else {
                    return problem(StatusCode::NOT_FOUND, format!("no flow {id} in session {name} (the newest 10000 are kept)"));
                };
                (flow.clone(), s.captures.get(id.parse().unwrap_or_default()).cloned(), s.capturing(), s.redact.clone(), s.instance, s.engine.can_target(&flow.host))
            };
            if change.arm && !seen {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, format!("session {name} doesn't target {}, so no rule of its own sees that host: change it in the session that does", flow.host));
            }
            if change.body.is_some() && kept.is_none() {
                return problem(StatusCode::CONFLICT, if capturing {
                    format!("no answer is kept for flow {id}, so only its status can be changed: only the API's own JSON answers up to 256 KB are, the last 50, and none slowed by down_kbps")
                } else {
                    format!("session {name} doesn't keep answers: turn it on (CLI: capture on), then make the app ask again")
                });
            }
            // Off the async threads: a long list takes a while to compare.
            let (edited, status, arm) = (change.body, change.status, change.arm);
            let json_edited = arm && edited.as_ref().is_some_and(|b| b.is_object() || b.is_array());
            let made = tokio::task::spawn_blocking(move || crate::change::rule(&flow, kept.map(|k| k.redacted_again(&keys)).as_ref(), edited, status, arm)).await;
            let rule = match made {
                Ok(Ok(r)) => Rule { id: change.id.or(r.id), ..r },
                Ok(Err(e)) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
                Err(e) => return problem(StatusCode::INTERNAL_SERVER_ERROR, format!("comparing the edit failed: {e}")),
            };
            let instead = matches!(rule.action, rules::Action::Respond(_));
            let until_undone = change.arm && rule.limits.times.is_none();
            let note = match (change.arm, instead, until_undone) {
                (false, ..) => "not armed: a rule to keep",
                (_, false, _) => "the app's next request like it, whatever its query, gets the API's answer with this change. An answer with another status passes as it came, and the change waits for the next",
                (_, _, true) => "every request like it is answered with this and not sent, until you undo it: an app may retry after an error",
                (_, _, false) => "the next request like it is answered with this and not sent; the one after that goes to the API, if allow_writes allows it",
            };
            let mut out = ChangeReply { how: if instead { "instead" } else { "next_answer" }, until_undone, note: format!("{note}{}", if json_edited { ". The JSON arrives on one line." } else { "" }), rule: rule.clone(), id: None, arm: None, replaced: None };
            if !change.arm {
                return reply(StatusCode::OK, json!(out));
            }
            let mut g = sessions!();
            let Some(s) = g.by_instance_mut(instance) else {
                return problem(StatusCode::CONFLICT, format!("session {name} ended meanwhile"));
            };
            // First, as no leave of a person's for writes would help.
            if agent && let Some(id) = s.engine.replaces_no_agents(&rule, Instant::now()) {
                let by = s.engine.whose(id).and_then(|(_, by)| by);
                return problem(StatusCode::CONFLICT, not_an_agents(&format!("the changed answer {id}, which waits for this request,"), by, &format!("--session {name} disarm {id}"), s.engine.if_undone()));
            }
            if query_param(&query, "if_safe").is_some() && let Some(id) = s.engine.held_by(&rule, Instant::now()) {
                return reply(StatusCode::CONFLICT, json!({"title": "Conflict", "status": 409, "detail": crate::engine::UNDONE, "rule": id}));
            }
            if agent && let Some(id) = s.engine.clears_no_agents(&rule, Instant::now()) {
                out.note += &format!(". The change {id}, which no agent made and which is used up, is gone with it");
            }
            // Not `now`: comparing took a while, and waits count from the last arming.
            match s.engine.arm_from_flow(rule, Instant::now()) {
                Ok(replaced) => {
                    out.id = out.rule.id.clone();
                    s.engine.armed_by(out.id.as_slice(), 0, by.as_deref(), agent);
                    out.arm = out.id.as_deref().and_then(|id| s.engine.arm_of(id));
                    out.replaced = replaced;
                    shared.retarget();
                    reply(StatusCode::CREATED, json!(out))
                }
                Err(e) => problem(StatusCode::CONFLICT, e),
            }
        }
        (&Method::POST, ["v1", "sessions", name, "fail"]) => {
            let ask: crate::fail::Ask = match serde_json::from_slice(&body) {
                Ok(a) => a,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{what, method?, path?, host?, status?, seconds?, list?, times?, until_undone?, then_real?, id?, guess?, arm?}}: {e}")),
            };
            let mut g = sessions!();
            let s = session!(g, name);
            let mut out = match crate::fail::plan(&ask, s) {
                Ok(p) => p,
                Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
            };
            // As strict as for a rule that somebody wrote.
            if let Err(e) = rules::parse_rule(json!(out.rule)) {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, e.to_string());
            }
            if let Some(host) = &out.rule.matcher.host && let Some(other) = g.comes_elsewhere(name, host) {
                out.warnings.push(format!("the list of session {name} has no request to {host}, but that of {other} has some. If the app you test sends its requests there, this never meets them: arm it in {other}"));
            }
            let s = session!(g, name);
            if !ask.arm {
                return reply(StatusCode::OK, json!(out));
            }
            let id = ask.id.unwrap_or_else(|| s.engine.fail_id());
            out.rule.id = Some(id.clone());
            match s.engine.arm_at(out.rule.clone(), out.place, true, now) {
                Ok(id) => {
                    s.engine.armed_by(std::slice::from_ref(&id), 0, by.as_deref(), agent);
                    out.warnings.extend(s.engine.ahead_of_a_persons(&id, now));
                    out.arm = s.engine.arm_of(&id);
                    out.id = Some(id);
                    shared.retarget();
                    reply(StatusCode::CREATED, json!(out))
                }
                Err(e) => problem(StatusCode::CONFLICT, e),
            }
        }
        (&Method::POST, ["v1", "sessions", name, "capture"]) => {
            let Capture { on, turn } = match serde_json::from_slice(&body) {
                Ok(c) => c,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{on: true or false, turn?}}: {e}")),
            };
            if on && turn.is_some() {
                return problem(StatusCode::BAD_REQUEST, "turn is for turning it off");
            }
            let mut g = sessions!();
            let s = session!(g, name);
            let turn = if on { Some(s.capture_on(agent)) } else { s.capture_off(turn, agent); None };
            reply(StatusCode::OK, json!(CaptureReply { capture_bodies: s.capturing(), turn }))
        }
        (&Method::POST, ["v1", "sessions", name, "flows", id, "cut"]) => {
            let run = {
                let mut g = sessions!();
                let s = session!(g, name);
                match id.parse::<u64>().ok().and_then(|id| s.flows.get(id)) {
                    Some(f) if let Some(key) = s.flows.socket(f.id) => {
                        s.sockets.send_modify(|cut| cut.extend([key]));
                        (s.instance, s.engine.resets, f.id)
                    }
                    Some(f) => return problem(StatusCode::CONFLICT, format!("flow {id} is no open WebSocket: it reads {}", f.outcome)),
                    None => return problem(StatusCode::NOT_FOUND, format!("no flow {id} in session {name} (the newest 10000 are kept)")),
                }
            };
            // Said only once it is so.
            let look = |s: &mut Session| match s.flows.get(run.2) {
                Some(f) if f.outcome == crate::carry::OPEN => Err(format!("flow {id} is still open")),
                f => Ok(json!({"flow": f})),
            };
            wait_until(shared, name, (run.0, run.1), now + Duration::from_secs(5), look).await
        }
        (&Method::GET, ["v1", "sessions", name, "flows", id, "explain"]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            match id.parse::<u64>().ok().and_then(|id| s.flows.get(id)) {
                Some(f) => match s.engine.explain_flow(&f, now) {
                    Ok(explained) => reply(StatusCode::OK, json!(FlowExplained { flow: f.id, explained })),
                    Err(e) => problem(StatusCode::NOT_FOUND, e),
                },
                None => problem(StatusCode::NOT_FOUND, format!("no flow {id} in session {name} (the newest 10000 are kept)")),
            }
        }
        (&Method::GET, ["v1", "sessions", name, "har"]) => {
            // Copied out under the lock, built after it: every proxied request needs this lock.
            let share = query_param(&query, "share").as_deref() == Some("1");
            let (flows, started, captures, keys) = {
                let mut g = sessions!();
                let s = session!(g, name);
                // A shared HAR has no bodies: don't copy them.
                let captures = if share { Default::default() } else { s.captures.clone() };
                (s.flows.list(), s.flows.started_unix_ms(), captures, s.redact.clone())
            };
            reply(StatusCode::OK, crate::har::build(&flows, started, &captures, &keys, share))
        }
        (&Method::GET, ["v1", "sessions", name, "summary"]) => {
            let mut g = sessions!();
            let s = session!(g, name);
            let mut out = json!({"session": name, "flows": s.flows.summary(), "rules": s.engine.rules(), "expectations": s.engine.verify()});
            unchecked(s).into_iter().for_each(|said| out["unchecked"] = said.into());
            reply(StatusCode::OK, out)
        }
        (&Method::POST, ["v1", "sessions", name, "mark"]) => {
            // Take this right before an action; `flows/wait?after=MARK` then counts only requests started after it.
            let mut g = sessions!();
            let s = session!(g, name);
            let t = Instant::now();
            reply(StatusCode::OK, json!(MarkReply { mark: s.flows.mark(t), at_ms: s.flows.at_ms(t) }))
        }
        (&Method::POST, ["v1", "sessions", name, "flows", "wait"]) => {
            // Until `count` flows match the filter with a final outcome (a paced one still pending doesn't count):
            // "the fault was served", not only "the request arrived". From the last arm or reset, or after `since`.
            let filter = match crate::flows::FlowFilter::from_query_with(&query, &["count", "timeout_ms", "after"]) {
                Ok(f) => f,
                Err(e) => return problem(StatusCode::BAD_REQUEST, e),
            };
            // Whole numbers only; a count of 0 would pass with no traffic at all.
            let num = |k: &str, default: u64| query_param(&query, k).map_or(Ok(default), |v| v.parse::<u64>().map_err(|_| format!("{k} must be a whole number, got {v}")));
            let (count, timeout_ms, after) = match (num("count", 1), num("timeout_ms", 5_000), num("after", 0)) {
                (Ok(0), _, _) => return problem(StatusCode::BAD_REQUEST, "count must be at least 1"),
                (Ok(c), Ok(t), Ok(a)) => (c, t, a),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return problem(StatusCode::BAD_REQUEST, e),
            };
            let deadline = now + Duration::from_millis(timeout_ms.min(120_000));
            // Since its last arm or reset (exact request start times), and with `since` given, after that flow too.
            let (instance, resets, armed) = {
                let mut g = sessions!();
                let s = session!(g, name);
                (s.instance, s.engine.resets, s.engine.last_armed)
            };
            let look = |s: &mut Session| {
                let done = |f: &&crate::flows::Flow| filter.matches(f) && !f.outcome.ends_with("-pending") && f.started.is_some_and(|t| t >= armed) && s.flows.started_after(f, after);
                let found: Vec<&crate::flows::Flow> = s.flows.iter().filter(done).collect();
                if found.len() as u64 >= count {
                    let ids: Vec<u64> = found.iter().map(|f| f.id).collect();
                    return Ok(json!({"matched": ids.len(), "flows": ids, "rows": &found[found.len().saturating_sub(20)..]}));
                }
                Err(format!("saw {} of {count} matching flows. {}", found.len(), instead(s, |t| t >= armed && s.flows.is_after(t, after), |f| !done(&f))))
            };
            wait_until(shared, name, (instance, resets), deadline, look).await
        }
        (&Method::POST, ["v1", "sessions", name, "wait"]) => {
            let w: WaitBody = match serde_json::from_slice(&body) {
                Ok(w) => w,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{match, count?, timeout_ms?}}: {e}")),
            };
            let problems = rules::check_match(&w.matcher);
            if !problems.is_empty() {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, problems.join("; "));
            }
            if w.count == 0 {
                return problem(StatusCode::BAD_REQUEST, "count must be at least 1: a wait can't show that no request came. Add an expectation with count 0 and verify it");
            }
            let deadline = now + Duration::from_millis(w.timeout_ms.min(120_000));
            // Count from the last arm (or reset) unless `?since=<ms>` reaches back: a request the app made before the
            // test armed its fault must not end the wait.
            let back = match query_param(&query, "since").map(|v| v.parse::<u64>().map_err(|_| v)) {
                Some(Err(v)) => return problem(StatusCode::BAD_REQUEST, format!("since must be a whole number of milliseconds, got {v}")),
                Some(Ok(ms)) => now.checked_sub(Duration::from_millis(ms)),
                None => None,
            };
            let (instance, resets, since) = {
                let mut g = sessions!();
                let s = session!(g, name);
                (s.instance, s.engine.resets, back.unwrap_or(s.engine.last_armed))
            };
            let mut counter = match crate::engine::Counter::new(&w.matcher, since) {
                Ok(c) => c,
                Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
            };
            let look = |s: &mut Session| {
                counter.look(&s.engine);
                let seen = counter.matched();
                if seen >= w.count { Ok(json!({"matched": seen})) } else { Err(format!("saw {seen} of {} matching requests. {}", w.count, instead(s, |t| t >= since, |_| true))) }
            };
            wait_until(shared, name, (instance, resets), deadline, look).await
        }
        _ => problem(StatusCode::NOT_FOUND, format!("no route {method} {path}")),
    }
}

/// `v` with what follows from undoing: a `note` is a warning, `now` says what holds when there is none.
fn noted(mut v: Value, note: Option<&str>) -> Value {
    match note {
        Some(note) => v["note"] = json!(note),
        None => v["now"] = json!("Undone, this session still lets no write to its targets through."),
    }
    v
}

/// For a wait that ran out: the newest requests that started within its time (`meant`), without an answer yet or `other` than the
/// ones it counted.
fn instead(s: &Session, meant: impl Fn(Instant) -> bool, other: impl Fn(&crate::flows::Flow) -> bool) -> String {
    const SHOWN: usize = 5;
    let read = |f: &&crate::flows::Flow| f.path.is_some() && f.started.is_some_and(&meant) && other(f);
    let came = s.flows.iter().rev().filter(read).take(SHOWN).map(|f| {
        let status = f.status.map_or("no answer".into(), |s| s.to_string());
        format!("{} {} got {status} ({}, flow {})", f.method.as_deref().unwrap_or("?"), f.path.as_deref().unwrap_or("?"), f.outcome, f.id)
    });
    let waiting = s.flows.waiting_since(&meant).into_iter().rev().take(SHOWN).map(|w| format!("{} {} has no answer yet{}", w.method, w.path, w.rule.map_or(String::new(), |r| format!(" (rule {r})"))));
    let all: Vec<String> = waiting.chain(came).collect();
    let came = if all.is_empty() { "No request was read since the last arm or reset, or the mark given".into() } else { format!("What came instead, newest first: {}", all.join("; ")) };
    s.flows.bad_line().map_or(came.clone(), |line| format!("{came}. {line}"))
}

/// Ask `look` every 50 ms until it has an answer; past `deadline`, what it saw instead is a 408. Both only of `run`: this
/// session instance (never another of the same name) and the resets it had, as the next run isn't this one's.
async fn wait_until(shared: &Shared, name: &str, run: (u64, u64), deadline: Instant, mut look: impl FnMut(&mut Session) -> Result<Value, String>) -> Response {
    loop {
        let seen = match shared.sessions.lock() {
            Ok(mut g) => match g.by_instance_mut(run.0) {
                None => return problem(StatusCode::CONFLICT, format!("session {name} ended (or was replaced) while waiting")),
                Some(s) if s.engine.resets != run.1 => return problem(StatusCode::CONFLICT, format!("session {name} was reset while waiting")),
                Some(s) => {
                    s.last_active = Instant::now(); // in use for as long as somebody waits: a caller that has gone drops this
                    look(s)
                }
            },
            Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "sessions lock poisoned"),
        };
        match seen {
            Ok(answer) => return reply(StatusCode::OK, answer),
            Err(saw) if Instant::now() >= deadline => return problem(StatusCode::REQUEST_TIMEOUT, saw),
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// The body of `flows/stream`. Nothing is queued per client: each read takes what changed since the client's cursor from
/// the log itself, so a slow client gets larger events, not a backlog. Dropping the body (a client that left) ends it.
fn flow_events(shared: Arc<Shared>, instance: u64, cursor: Option<u64>, batch: Duration, changed: FlowsChanged) -> Body {
    const PAGE: usize = 1000;
    const KEEP_ALIVE: Duration = Duration::from_secs(15);
    struct Reader {
        shared: Arc<Shared>,
        instance: u64,
        cursor: Option<u64>,
        /// The log's losses when this client was last told of one: a `gap` is said once, not on every page after it.
        told: u64,
        changed: FlowsChanged,
        /// All read so far: the next read waits for a change, then gathers for `batch`.
        idle: bool,
        ended: bool,
    }
    impl Drop for Reader {
        /// The session was in use until now, however long ago its last request was.
        fn drop(&mut self) {
            if let Ok(mut g) = self.shared.sessions.lock()
                && let Some(s) = g.by_instance_mut(self.instance)
            {
                s.last_active = Instant::now();
            }
        }
    }
    let reader = Reader { shared, instance, cursor, told: 0, changed, idle: false, ended: false };
    Body::from_stream(futures_util::stream::unfold(reader, move |mut r| {
        async move {
            while !r.ended {
                if r.idle {
                    match tokio::time::timeout(KEEP_ALIVE, r.changed.changed()).await {
                        Ok(_) => tokio::time::sleep(batch).await,
                        Err(_) => return Some((Ok::<_, Infallible>(": keep-alive\n\n".into()), r)),
                    }
                }
                r.changed.borrow_and_update();
                let live = r.shared.sessions.lock().ok().and_then(|mut g| g.by_instance_mut(r.instance).map(|s| s.flows.changes(r.cursor, PAGE)));
                let over = live.is_none();
                // Ended: the rows it left behind, then `end`.
                let read = live.or_else(|| r.changed.borrow().as_ref().map(|kept| kept.changes(r.cursor, PAGE)));
                // A full page has more behind it, and an ended session only its last rows: neither waits.
                r.idle = !over && read.as_ref().is_some_and(|read| read.flows.len() < PAGE);
                let mut out = String::new();
                if let Some(read) = read {
                    if read.reset {
                        out += &FlowEvent::Reset {}.text(None);
                    }
                    if let Some(lost) = read.lost.filter(|lost| *lost > r.told) {
                        r.told = lost;
                        out += &FlowEvent::Gap {}.text(None);
                    }
                    if !read.flows.is_empty() || !out.is_empty() {
                        // Always the last event of the read, and the only one with an id: a client cut off before it
                        // resumes from its old cursor and is told of the reset or the gap again.
                        out += &FlowEvent::Flows(FlowsReply { flows: read.flows, waiting: Vec::new() }).text(Some(read.cursor));
                    }
                    r.cursor = Some(read.cursor);
                }
                if over && out.is_empty() {
                    r.ended = true;
                    out = FlowEvent::End {}.text(None);
                }
                if !out.is_empty() {
                    return Some((Ok(out), r));
                }
            }
            None
        }
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachSimulator {
    session: String,
    /// Switch off a proxy or PAC something else turned on, for as long as the Simulator is attached.
    #[serde(default)]
    replace: bool,
}

type FlowsChanged = tokio::sync::watch::Receiver<Option<Arc<crate::flows::Kept>>>;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateSession {
    #[serde(default)]
    save_run: bool,
    /// Optional saved-run label. Stored as written.
    label: Option<String>,
    name: String,
    client: Option<ClientMatch>,
    seed: Option<u64>,
    /// A rules document (YAML or JSON) to start the session with.
    document: Option<String>,
    /// End the session after this long idle (no traffic, no API calls); 0 = never. Default: 1800 for one with only a
    /// `port`, which closes, else never. A device or browser still connected then carries on without this session's rules
    /// and write block: its writes reach the real API.
    ttl_secs: Option<u64>,
    /// Keep redacted JSON response bodies of forwarded requests, for `fixture from-flow`. Off by default.
    capture_bodies: Option<bool>,
    /// Stop the app caching target responses, so every request reaches the rules. Off by default.
    no_cache: Option<bool>,
    /// Additional keys to redact, in captured bodies and in rules read back.
    redact: Option<Vec<String>>,
}

fn parse_doc(body: &[u8]) -> Result<rules::Document, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not UTF-8".to_string())?;
    rules::parse(text).map_err(|e| e.to_string())
}

/// The query keys each route reads; any other key, a key without `=`, or a key given twice is an error.
fn check_query(method: &Method, segments: &[&str], query: &str) -> Result<(), String> {
    const FILTERS: [&str; 8] = ["host", "outcome", "path", "method", "status", "rule", "since", "limit"];
    let allowed: &[&str] = match (method, segments) {
        (&Method::DELETE, ["v1", "sessions", _]) => &["har", "share", "run_id", "if_safe", "instance"],
        (&Method::GET, ["v1", "sessions", _, "har"]) => &["share"],
        (&Method::GET, ["v1", "sessions", _, "flows"]) => &FILTERS,
        (&Method::GET, ["v1", "sessions", _, "flows", "stream"]) => &["since", "batch_ms"],
        (&Method::POST, ["v1", "sessions", _, "flows", "wait"]) => &["host", "outcome", "path", "method", "status", "rule", "since", "after", "count", "timeout_ms"],
        (&Method::POST, ["v1", "sessions", _, "wait"]) => &["since"],
        (&Method::POST, ["v1", "sessions", _, "rules"]) => &["position", "behind_answers"],
        (&Method::DELETE, ["v1", "sessions", _, "rules", _]) => &["arm", "if_safe"],
        (&Method::DELETE, ["v1", "sessions", _, "rules"]) => &["if_safe", "checks"],
        (&Method::POST, ["v1", "sessions", _, "targets"]) | (&Method::DELETE, ["v1", "sessions", _, "targets", _]) => &["if_safe", "rev"],
        (&Method::DELETE, ["v1", "sessions", _, "expect"]) => &["name"],
        (&Method::POST, ["v1", "sessions", _, "network"]) => &["if_safe", "instance"],
        (&Method::DELETE, ["v1", "sessions", _, "network"]) => &["id"],
        (&Method::POST, ["v1", "sessions", _, "flows", _, "change"]) => &["if_safe"],
        _ => &[],
    };
    let mut seen = Vec::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let Some((key, value)) = pair.split_once('=') else { return Err(format!("query key {pair:?} needs a value")) };
        // Switches take 1 only: `share=true` read as "not 1" would hand over a full HAR, `har=true` end a session
        // without its export.
        if matches!(key, "har" | "share" | "agent" | "if_safe" | "behind_answers" | "checks") && value != "1" {
            return Err(format!("{key} is a switch: {key}=1 (got {value:?})"));
        }
        if key == "position" && !matches!(value, "first" | "last") {
            return Err(format!("position is first or last (got {value:?})"));
        }
        if key == "agent" {
            if !for_agents(method, segments) {
                return Err("agent=1: an agent's tools may not do that".into());
            }
        } else if !allowed.contains(&key) {
            return Err(if allowed.is_empty() { format!("this route takes no query (got {key:?})") } else { format!("unknown query key {key:?} (this route takes: {})", allowed.join(", ")) });
        }
        if seen.contains(&key) {
            return Err(format!("query key {key:?} given twice"));
        }
        seen.push(key);
    }
    if seen.contains(&"share") && !seen.contains(&"har") && *method == Method::DELETE {
        return Err("share=1 needs har=1 (it says how the HAR is made)".into());
    }
    Ok(())
}

/// Whether an agent's tools (`agent=1`) may call it at all. What isn't named here is refused, a new route too: first somebody has to have thought about
/// what it takes away, and from whom.
fn for_agents(method: &Method, segments: &[&str]) -> bool {
    let ["v1", rest @ ..] = segments else { return false };
    // These only add. What only looks doesn't say who asks.
    let adds = *method == Method::POST && matches!(rest, ["sessions" | "show"] | ["sessions", _, "rules" | "scenarios" | "fail" | "expect"] | ["sessions", _, "flows", _, "cut"]);
    // These take away or replace. Each looks itself whether it was an agent's, under the lock under which it does it.
    let takes = if *method == Method::POST { matches!(rest, ["sessions", _, "reset" | "capture" | "network"] | ["sessions", _, "flows", _, "change"]) } else { matches!(rest, ["sessions", _] | ["sessions", _, "rules" | "expect" | "network"] | ["sessions", _, "rules", _]) };
    adds || takes
}

/// Why an agent is refused what would take away somebody else's: `what` it is, who made it as far as they said, and the command for the person.
/// `risk`: what that command lets out. The agent passes on what it reads here, and `session end` doesn't ask by itself.
fn not_an_agents(what: &str, by: Option<&str>, command: &str, risk: Option<&str>) -> String {
    let by = by.map(|b| format!(" ({b})")).unwrap_or_default();
    let app = if command.contains(" disarm ") && !command.contains(" --check ") { ", or with Undo in zesty Studio" } else { "" };
    let risk = risk.map(|r| format!(". Tell them beforehand what follows: {r}")).unwrap_or_default();
    format!("nothing was changed: {what} isn't an agent's{by}, and agents undo and end only what agents made. If it is in your way, tell the person, who can do it with `zesty-fault-proxy {command}`{app}{risk}")
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
