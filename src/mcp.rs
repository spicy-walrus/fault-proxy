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
    /// The session every tool acts on (this connection's agent): `session_use` changes it.
    session: Arc<Mutex<String>>,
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
    /// Also its kept answer (JSON up to 256 KB, sensitive keys masked). The session must keep answers: capture_set.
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
pub struct SessionUse {
    /// Session name: letters, digits, - and _.
    pub name: String,
    /// A host to read too: `api.example.com`.
    pub read: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct NewSession {
    /// Session name: letters, digits, - and _.
    pub name: String,
    /// Claim this WireGuard peer's traffic (`fault-proxy wg peer list`).
    pub wireguard_peer: Option<String>,
    /// Claim traffic from this source IP (an emulator or a second machine).
    pub source: Option<String>,
    /// Give it a proxy port of its own (0 = any free port) for devices that share an address, like emulators.
    /// Point the device's proxy at the returned port.
    pub port: Option<u16>,
    /// Rules document (YAML or JSON) to start with.
    pub document: Option<String>,
    /// Switch this connection to the new session (default true).
    pub r#use: Option<bool>,
    /// End it after this many idle seconds (no traffic, no API calls); 0 = never. Default: 1800 with only a port, which
    /// closes, else never. A device still connected then goes on without its rules and write block: its writes are real.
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
    /// Instead: the name of a check (`expect_add`). All of that name go.
    pub check: Option<String>,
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
allow_writes: [{ method: POST, path: /v1/drafts }]   # writes that may reach the API
rules:                                # the first match wins; one action each
  - id: bills-down
    match: { host: api.example.com, method: GET, path: "/v1/accounts/{id}/bills" }   # {id}: one segment; /** at the end: the rest. Or path_regex
    respond: { status: 503, body: { error: down } }   # or body_text; headers, delay_ms; or sequence: [{ status: 503 }, { status: 200 }]
    limits: { times: 1 }              # or after, probability, window_ms
  - match: { path: /v1/pay, query: { q: a }, headers: { x-key: { regex: ".+" } }, body: [{ pointer: /amount, equals: 5 }] }   # body: or exists, fields
    fail: { kind: reset }             # close, malformed; hang with for_ms, truncate with after_bytes, slow_body with bytes_per_sec
  - match: { path: /v1/user }
    forward: { delay_ms: 500, rewrite: { status: 200, merge: { name: Ann }, set: [{ pointer: /tags, value: [] }] } }   # or to: "http://localhost:3000"
  - match: { path: "/v1/**" }
    throttle: { latency_ms: 300, down_kbps: 256 }   # or block: { status: 403 }, or pass: true
expect:                               # checks, as for expect_add; `verify` looks at them
  - { name: paid once, match: { method: POST, path: /v1/pay }, count: 1 }   # or count: { min: 1, max: 3 }; within_ms, body_keys
"#;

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

#[tool_router]
impl FaultProxyMcp {
    pub fn new(client: Client, session: &str) -> Self {
        Self { client, session: Arc::new(Mutex::new(session.to_string())) }
    }

    /// Every tool, as an agent sees it.
    pub fn tools() -> Vec<rmcp::model::Tool> {
        Self::tool_router().list_all()
    }

    /// `/v1/sessions/<current>`.
    fn s(&self) -> String {
        format!("/v1/sessions/{}", self.current())
    }

    fn current(&self) -> String {
        self.session.lock().map(|s| s.clone()).unwrap_or_else(|_| crate::sessions::DEFAULT.into())
    }

    /// Session names go into URLs: refuse what the daemon wouldn't accept before building one.
    fn named(name: &str) -> Result<&str, McpError> {
        crate::sessions::check_name(name).map(|()| name).map_err(|e| McpError::invalid_params(e, None))
    }

    async fn api(&self, method: &str, path: &str, body: Option<String>) -> Result<CallToolResult, McpError> {
        match self.client.call(method, path, body.as_deref()).await {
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
        let q = match position {
            Some(Position::First) => "?position=first",
            Some(Position::Last) => "?position=last",
            None => "",
        };
        match self.client.call("POST", &format!("{}/rules{q}", self.s()), Some(&rule.to_string())).await {
            Ok((status, value)) if (200..300).contains(&status) => {
                let mut out = json!({"id": value["id"], "session": self.current(), "armed": rule_summary(&rule)});
                if value["warnings"].as_array().is_some_and(|w| !w.is_empty()) {
                    out["warnings"] = value["warnings"].clone();
                }
                Ok(CallToolResult::structured(out))
            }
            // The daemon's reason only: the rule as sent may hold a cookie in a match or data in a body.
            Ok((_, value)) => Ok(CallToolResult::structured_error(value)),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    #[tool(description = "The sessions, one per device or test, each with its own rules and requests, and which one you are on.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn session_list(&self) -> Result<CallToolResult, McpError> {
        let list = self.client.ok("GET", "/v1/sessions", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let current = self.current();
        if list["sessions"].as_array().is_some_and(|all| all.iter().any(|s| s["name"] == current)) {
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
        let body = json!({"name": p.name, "save_run": p.save_run.unwrap_or_default(), "label": p.label, "client": {"wireguard_peer": p.wireguard_peer, "source": p.source, "port": p.port}, "document": p.document, "ttl_secs": p.ttl_secs, "capture_bodies": p.capture_bodies, "no_cache": p.no_cache});
        let mut result = self.api("POST", "/v1/sessions", Some(body.to_string())).await?;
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
        Ok(result)
    }

    #[tool(description = "Make every other tool act on this session. Gives its hosts (`targets`), rules and checks.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn session_use(&self, Parameters(p): Parameters<SessionUse>) -> Result<CallToolResult, McpError> {
        let path = format!("/v1/sessions/{}", Self::named(&p.name)?);
        if let Some(host) = &p.read {
            let mut added = self.api("POST", &format!("{path}/targets?if_safe=1"), Some(json!({"host": host}).to_string())).await?;
            if added.is_error == Some(true) {
                if let Some(v) = &mut added.structured_content
                    && v["status"] == 409
                {
                    v["detail"] = json!(format!("{} Ask the person, who can run: fault-proxy --session {} read {host}", v["detail"].as_str().unwrap_or_default(), p.name));
                    return Ok(CallToolResult::structured_error(v.take()));
                }
                return Ok(added);
            }
        }
        let result = self.api("GET", &path, None).await?;
        if result.is_error != Some(true)
            && let Ok(mut s) = self.session.lock()
        {
            *s = p.name.clone();
        }
        Ok(result)
    }

    #[tool(description = "End a session: gives its final summary and check results, and frees its device for `default`. A `note`: a real write can follow. This connection goes back to `default` if it used it.", annotations(destructive_hint = true, open_world_hint = false))]
    async fn session_end(&self, Parameters(p): Parameters<SessionEnd>) -> Result<CallToolResult, McpError> {
        let name = Self::named(&p.name)?;
        // Staged before ending, so a bad path fails while the session still exists; dropped (removed) on any failure.
        let staged = p.har_path.as_deref().map(stage_new).transpose()?;
        if p.har_share == Some(true) && p.har_path.is_none() {
            return Err(McpError::invalid_params("har_share needs har_path (the share-safe HAR is written there)".to_string(), None));
        }
        if p.har_share == Some(true) && !crate::client::supports(&self.client, "har_share").await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))? {
            return Ok(CallToolResult::structured_error(json!({"detail": "this daemon can't make a share-safe HAR (it is older than this client); the session was not ended"})));
        }
        let query = crate::client::query(&[
            ("har", staged.is_some().then(|| "1".into())),
            ("share", (p.har_share == Some(true)).then(|| "1".into())),
            ("run_id", p.run_id.clone()),
        ]);
        let mut v = match self.client.call("DELETE", &format!("/v1/sessions/{name}?{query}"), None).await {
            Ok((200, v)) => v,
            Ok((_, v)) => return Ok(CallToolResult::structured_error(v)), // not ended
            Err(e) => return Err(McpError::internal_error(format!("{e:#} (the session may or may not have ended)"), None)),
        };
        // Ended: this connection falls back to default now, whatever happens next.
        if let Ok(mut s) = self.session.lock()
            && *s == p.name
        {
            *s = crate::sessions::DEFAULT.into();
        }
        let har = v.as_object_mut().and_then(|o| o.remove("har"));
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
            devices.iter_mut().filter_map(Value::as_object_mut).for_each(|d| drop(d.remove("names")));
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
            match self.client.call("GET", &format!("{path}/body"), None).await {
                Ok((200, c)) => flow["answer"] = json!({"status": c["status"], "body": c["body"], "redacted": c["redacted"]}),
                Ok((_, why)) => (flow["answer"], flow["no_answer"]) = (Value::Null, why["detail"].clone()),
                Err(e) => return Err(McpError::internal_error(format!("{e:#}"), None)),
            }
            return Ok(CallToolResult::structured(flow.take()));
        }
        Ok(result)
    }

    #[tool(description = "Keep this session's JSON answers from now on (sensitive keys masked, the last 50), or stop and drop them. Turning it on returns a `turn`: give it back when you turn it off, so that it stays on for others who asked.", annotations(destructive_hint = true, open_world_hint = false))]
    async fn capture_set(&self, Parameters(p): Parameters<CaptureSet>) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("{}/capture", self.s()), Some(json!({"on": p.on, "turn": p.turn}).to_string())).await
    }

    #[tool(description = "One real answer you have seen, edited by hand, for the next request like it: a read still goes to the API and gets your edits, a write is answered here and not sent. `note` says what happens. A browser may repeat a request by itself and use it up. Undo: rule_disarm.", annotations(open_world_hint = false))]
    async fn change_answer(&self, Parameters(p): Parameters<ChangeAnswer>) -> Result<CallToolResult, McpError> {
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
        let mut result = self.api("POST", &format!("{}/flows/{}/change", self.s(), p.flow), Some(body.to_string())).await?;
        if result.is_error != Some(true) && p.arm != Some(false)
            && let Some(v) = &mut result.structured_content
        {
            // The rule holds the body the agent just sent.
            v["armed"] = rule_summary(&v["rule"].take());
            v.as_object_mut().map(|o| o.remove("rule"));
            v["session"] = json!(self.current());
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Write this session's requests to a new local HAR 1.2 file: no header values, and only bodies that were kept, masked. Returns the path and the number of entries.", annotations(read_only_hint = false, destructive_hint = false, open_world_hint = false))]
    async fn har_export(&self, Parameters(p): Parameters<HarExport>) -> Result<CallToolResult, McpError> {
        let staged = stage_new(&p.path)?;
        let share = if p.share == Some(true) { "?share=1" } else { "" };
        let har = self.client.ok("GET", &format!("{}/har{share}", self.s()), None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let entries = staged.publish_har(Some(&har), p.share == Some(true)).map_err(|why| McpError::internal_error(format!("{} was not written: {why}", p.path), None))?;
        Ok(CallToolResult::structured(json!({"path": p.path, "entries": entries})))
    }

    #[tool(description = "A kept answer (see capture_set) as a rule that always gives it, for rule_arm: to freeze an answer, not to change one.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn fixture_from_flow(&self, Parameters(p): Parameters<FlowId>) -> Result<CallToolResult, McpError> {
        // A real path may hold `{x}` or `*`, which mean something in a rule's `path`.
        let matcher = |c: &Value| match c["path"].as_str().and_then(|p| crate::change::literal(p, |_| false)) {
            Some(regex) => json!({"host": c["host"], "method": c["method"], "path_regex": regex}),
            None => json!({"host": c["host"], "method": c["method"], "path": c["path"]}),
        };
        match self.client.call("GET", &format!("{}/flows/{}/body", self.s(), p.flow), None).await {
            Ok((200, c)) => Ok(CallToolResult::structured(json!({
                "rule": {"match": matcher(&c), "respond": {"status": c["status"], "body": c["body"]}},
                "redacted": c["redacted"],
            }))),
            Ok((_, v)) => Ok(CallToolResult::structured_error(v)),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    #[tool(description = "What this session has seen so far: counts by outcome and by rule, and its checks.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn status(&self) -> Result<CallToolResult, McpError> {
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let summary = self.api("GET", &format!("{}/summary", self.s()), None).await?;
        if summary.is_error == Some(true) {
            return Ok(summary);
        }
        let other = other_version(&health);
        let mut out = json!({"version": health["version"], "proxy": health["proxy"], "summary": summary.structured_content});
        other.into_iter().for_each(|o| warn(&mut out, o));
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
            *v = json!({"rules": v["rules"]});
            if !all.is_null() {
                v["if_all_undone"] = all;
            }
            v["rules"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut).for_each(|r| r.retain(|k, v| !matches!(k.as_str(), "arm" | "real_after") && !v.is_null()));
        }
        Ok(result)
    }

    #[tool(description = "Undo one rule by id, or take back the checks of a name. `rule_list` says with `if_undone` when a real write could follow: ask the person first.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm(&self, Parameters(p): Parameters<Undo>) -> Result<CallToolResult, McpError> {
        let path = match (p.id, p.check) {
            (Some(id), None) if crate::rules::valid_id(&id) => format!("rules/{id}"),
            (Some(id), None) => return Err(McpError::invalid_params(format!("no armed rule has the id {id:?}"), None)),
            (None, Some(name)) => format!("expect?{}", crate::client::query(&[("name", Some(name))])),
            _ => return Err(McpError::invalid_params("give either a rule's `id` or a `check`'s name", None)),
        };
        self.api("DELETE", &format!("{}/{path}", self.s()), None).await
    }

    #[tool(description = "Disarm every rule in the session. Checks stay. `note`: a real write can follow.", annotations(destructive_hint = true, idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm_all(&self) -> Result<CallToolResult, McpError> {
        self.api("DELETE", &format!("{}/rules", self.s()), None).await
    }

    #[tool(description = "Arm every rule and check in a rules document.", annotations(open_world_hint = false))]
    async fn scenario_arm(&self, Parameters(p): Parameters<Document>) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/scenarios", self.s()), Some(p.document)).await?;
        if result.is_error != Some(true)
            && let Some(v) = &mut result.structured_content
        {
            v["session"] = json!(self.current());
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Clear recorded flows and counters; keep the rules.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn session_reset(&self) -> Result<CallToolResult, McpError> {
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
        for flow in result.structured_content.iter_mut().filter_map(|v| v["flows"].as_array_mut()).flatten().filter_map(Value::as_object_mut) {
            flow.retain(|_, v| !v.is_null());
        }
        if read && let Some(v) = &mut result.structured_content && v["flows"].as_array().is_some_and(Vec::is_empty) {
            let other = self.client.ok("GET", &format!("{}/flows?limit=1000", self.s()), None).await.ok();
            let unread = other.iter().filter_map(|v| v["flows"].as_array()).flatten().filter(|f| f["path"].is_null()).count();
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
            return self.api("POST", &format!("{}/wait", self.s()), Some(body.to_string())).await;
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
        // The rows themselves, short: an id alone costs a second call.
        if let Some(v) = &mut result.structured_content
            && let Some(Value::Array(mut rows)) = v.as_object_mut().and_then(|o| o.remove("rows"))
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
            v["expectations"].as_array_mut().into_iter().flatten().filter_map(Value::as_object_mut).for_each(|e| drop(e.remove("passed")));
            return Ok(CallToolResult::structured(v.take()));
        }
        Ok(result)
    }

    #[tool(description = "Look at every check now. `passed` is null without any. With `requests` 0 the app never reached this session, so a check for none proves nothing.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn verify(&self) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/verify", self.s()), None).await?;
        if let Some(v) = &mut result.structured_content
            && v["expectations"].as_array().is_some_and(Vec::is_empty)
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

    #[tool(description = "Make one request fail or be slow: an error, slow, no-connection, payment (402), login (401 for everything), empty-list. `note` says what will happen and how long it holds: tell the person that. A read by its path fails once; a write, a cut connection or a whole host until rule_disarm. Then wait_for_flow with the `id` and `outcome`.", annotations(open_world_hint = false))]
    async fn fail(&self, Parameters(ask): Parameters<crate::fail::Ask>) -> Result<CallToolResult, McpError> {
        let mut result = self.api("POST", &format!("{}/fail", self.s()), Some(json!(ask).to_string())).await?;
        if result.is_error != Some(true)
            && let Some(v) = &mut result.structured_content
        {
            v["session"] = json!(self.current());
            if ask.arm {
                v["armed"] = rule_summary(&v["rule"].take());
                v.as_object_mut().map(|o| o.remove("rule"));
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

/// A result with its JSON once: the text is a line for a person, and every error is `{detail, status?}`, beside the summary of a
/// session that ended all the same.
fn once(mut result: CallToolResult) -> CallToolResult {
    if result.is_error == Some(true) && result.structured_content.is_none() {
        // The library's own, about an argument that is missing or of the wrong kind.
        result.structured_content = result.content.first().and_then(|c| c.as_text()).map(|t| json!({"detail": t.text}));
    }
    if let Some(v) = &mut result.structured_content {
        if result.is_error == Some(true) {
            v.as_object_mut().map(|o| o.remove("title"));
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
    (daemon != own).then(|| format!("the daemon is {daemon} and this MCP server {own}, so some of what the tools say may not hold: have a person restart `fault-proxy serve`"))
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

#[tool_handler]
impl ServerHandler for FaultProxyMcp {
    async fn call_tool(&self, request: CallToolRequestParams, context: rmcp::service::RequestContext<rmcp::RoleServer>) -> Result<CallToolResponse, McpError> {
        let router = Self::tool_router();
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
        let named = Self { client: self.client.clone().named(name), session: self.session.clone() };
        let reply = match request.arguments.as_ref().and_then(|a| unknown_argument(tool, a)) {
            Some(why) => Err(McpError::invalid_params(why, None)),
            None => router.call(rmcp::handler::server::tool::ToolCallContext::new(&named, request, context)).await,
        };
        Ok(match reply {
            Ok(CallToolResponse::Complete(result)) => CallToolResponse::Complete(once(result)),
            Ok(other) => other,
            // As the tool's own answer, so that the agent reads it and can put it right.
            Err(e) => CallToolResponse::Complete(once(CallToolResult::structured_error(json!({"detail": e.message})))),
        })
    }

    fn get_info(&self) -> ServerConfig {
        let config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(Implementation::new("fault-proxy", env!("CARGO_PKG_VERSION")));
        config.with_instructions(
            "fault-proxy makes chosen HTTPS requests of an app fail, slow down or get another answer. Its other name is zesty. \
             First: does the device have a session already (`devices_list`)? Then `session_use` it, which names its hosts. Else `session_create` with a \
             `document` that names the API's: `{version: 1, targets: [api.example.com]}`. Without a target no fault is served: read the `warnings`. \
             Then arm a fault (`fail`), drive the app, `wait_for_flow` with the rule's id (proof it was served), look at the screen, and undo it: \
             `rule_disarm`. `flows_list` shows what happened, `rules_explain` why a rule did or didn't match. \
             Another answer: `mock_response` makes one up, `rewrite_response` changes every real one, `change_answer` edits one you have seen \
             (`capture_set` on first, then `flow_get` with `include_body`). \
             Writes the app sends get 403 unless a rule answers them or the session's allow_writes lets them through. \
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
        let (addr, seen) = old_daemon().await;
        let out = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane").rule_list().await.unwrap();
        assert_eq!(out.structured_content.unwrap().as_object().unwrap().keys().collect::<Vec<_>>(), ["rules"], "nothing else of the session");
        assert_eq!(*seen.lock().unwrap(), ["GET /v1/sessions/lane HTTP/1.1"], "`/rules` holds each rule, fixtures included");
    }

    /// A daemon that answers health without `har_share` (an older one) and records every request it gets.
    async fn old_daemon() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
        daemon(r#"{"version":"0.2.0","passed":true,"expectations":[]}"#).await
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
    async fn session_end_with_a_shared_har_asks_the_daemon_first_and_never_ends_on_an_old_one() {
        let (addr, seen) = old_daemon().await;
        let mcp = FaultProxyMcp::new(Client::new(addr, "x".into()), "lane");
        let dir = std::env::temp_dir().join(format!("fp-mcp-share-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.har").to_string_lossy().into_owned();
        let out = mcp.session_end(Parameters(SessionEnd { name: "lane".into(), run_id: None, har_path: Some(path), har_share: Some(true) })).await.unwrap();
        let leftovers = std::fs::read_dir(&dir).unwrap().count();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(out.is_error, Some(true), "refused");
        assert!(serde_json::to_string(&out.structured_content).unwrap().contains("share-safe"));
        let requests = seen.lock().unwrap().clone();
        assert!(requests.iter().all(|r| !r.starts_with("DELETE")), "never ended: {requests:?}");
        assert_eq!(leftovers, 0, "no file left behind");
        let no_path = mcp.session_end(Parameters(SessionEnd { name: "lane".into(), run_id: None, har_path: None, har_share: Some(true) })).await;
        assert!(no_path.is_err(), "har_share without har_path is refused before anything is asked");
    }

    #[tokio::test]
    async fn an_ended_session_warns_also_when_its_har_could_not_be_written() {
        let (addr, _) = daemon(r#"{"ended":"lane","flows":{"total":0},"expectations":[],"note":"Ended, a write may reach the real API."}"#).await;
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
