//! The MCP server (docs/spec/03-mcp.md): tools for AI agents, backed by the control API of a running daemon.
//! Every tool returns structured content; mutating tools return what undoes them (the rule id).

use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::client::Client;
use crate::control::SESSION;

#[derive(Clone)]
pub struct FaultProxyMcp {
    client: Client,
}

#[derive(Deserialize, JsonSchema)]
pub struct Document {
    /// A rules document (YAML or JSON), as in docs/spec/01-rules.md.
    pub document: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct ArmRule {
    /// One rule: `{"id"?, "match": {...}, "respond"|"forward"|"fail"|"throttle"|"block"|"pass": ..., "limits"?: {...}}`.
    pub rule: Value,
    /// `first` (default) overrides everything armed earlier; `last` adds a fallback.
    pub position: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct RuleId {
    /// The id `rule_arm` or a shortcut returned.
    pub id: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct FlowsQuery {
    /// Newest first; default 50, max 1000.
    pub limit: Option<u32>,
    pub host: Option<String>,
    /// e.g. served, forwarded, blocked, failed:reset, tunnelled.
    pub outcome: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct WaitFor {
    /// A match: `{"path": "/v1/bills", "method"?: "GET", "host"?: ...}`.
    #[serde(rename = "match")]
    pub matcher: Value,
    /// How many matching requests to wait for (default 1).
    pub count: Option<u64>,
    /// Give up after this long (default 10000, max 120000).
    pub timeout_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct Expectations {
    /// A list of `{"name", "match", "count", "body_keys"?, "within_ms"?}`.
    pub expectations: Value,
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
pub struct FaultStatus {
    #[serde(flatten)]
    pub target: Target,
    /// HTTP status to answer with, e.g. 500, 503, 429.
    pub status: u16,
    /// Optional JSON body.
    pub body: Option<Value>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FaultDelay {
    #[serde(flatten)]
    pub target: Target,
    pub ms: u64,
    /// `request` (before forwarding, default) or `response` (after the upstream answers).
    pub phase: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FaultConnection {
    #[serde(flatten)]
    pub target: Target,
    /// reset | close | hang | truncate | slow_body | malformed
    pub kind: String,
    pub after_bytes: Option<u64>,
    pub bytes_per_sec: Option<u64>,
    pub for_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FaultFlaky {
    #[serde(flatten)]
    pub target: Target,
    /// Chance each matching request fails, (0, 1].
    pub probability: f64,
    /// Fail with this status (default 503) …
    pub status: Option<u16>,
    /// … or with this connection fault instead (reset, close, hang, malformed).
    pub kind: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct MockResponse {
    #[serde(flatten)]
    pub target: Target,
    pub status: Option<u16>,
    pub body: Option<Value>,
    /// Successive answers; the last repeats. Each: `{"status", "body"?}`.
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
    pub fn new(client: Client) -> Self {
        Self { client }
    }

    async fn api(&self, method: &str, path: &str, body: Option<String>) -> Result<CallToolResult, McpError> {
        match self.client.call(method, path, body.as_deref()).await {
            Ok((status, value)) if (200..300).contains(&status) => Ok(CallToolResult::structured(value)),
            Ok((_, value)) => Ok(CallToolResult::structured_error(value)),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    async fn arm(&self, rule: Map<String, Value>, position: Option<&str>) -> Result<CallToolResult, McpError> {
        let rule = Value::Object(rule);
        let q = if position == Some("last") { "?position=last" } else { "" };
        match self.client.call("POST", &format!("/v1/sessions/{SESSION}/rules{q}"), Some(&rule.to_string())).await {
            Ok((status, value)) if (200..300).contains(&status) => Ok(CallToolResult::structured(json!({"id": value["id"], "armed": rule}))),
            Ok((_, value)) => Ok(CallToolResult::structured_error(json!({"error": value, "rule": rule}))),
            Err(e) => Err(McpError::internal_error(format!("{e:#}"), None)),
        }
    }

    #[tool(description = "Daemon health (version, proxy address, CA fingerprint) and the session summary.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn status(&self) -> Result<CallToolResult, McpError> {
        let health = self.client.ok("GET", "/v1/health", None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        let summary = self.client.ok("GET", &format!("/v1/sessions/{SESSION}/summary"), None).await.map_err(|e| McpError::internal_error(format!("{e:#}"), None))?;
        Ok(CallToolResult::structured(json!({"health": health, "summary": summary})))
    }

    #[tool(description = "Validate a rules document without arming it. Returns problems, each naming its rule.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn rules_lint(&self, Parameters(p): Parameters<Document>) -> Result<CallToolResult, McpError> {
        self.api("POST", "/v1/lint", Some(p.document)).await
    }

    #[tool(description = "Arm one rule. Returns its id (to disarm) and the rule as armed.", annotations(open_world_hint = false))]
    async fn rule_arm(&self, Parameters(p): Parameters<ArmRule>) -> Result<CallToolResult, McpError> {
        match p.rule {
            Value::Object(m) => self.arm(m, p.position.as_deref()).await,
            _ => Err(McpError::invalid_params("rule must be a JSON object", None)),
        }
    }

    #[tool(description = "Armed rules with match counts, hits and remaining limits.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn rule_list(&self) -> Result<CallToolResult, McpError> {
        self.api("GET", &format!("/v1/sessions/{SESSION}/rules"), None).await
    }

    #[tool(description = "Disarm one rule by id.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm(&self, Parameters(p): Parameters<RuleId>) -> Result<CallToolResult, McpError> {
        self.api("DELETE", &format!("/v1/sessions/{SESSION}/rules/{}", p.id), None).await
    }

    #[tool(description = "Disarm every rule in the session.", annotations(destructive_hint = true, idempotent_hint = true, open_world_hint = false))]
    async fn rule_disarm_all(&self) -> Result<CallToolResult, McpError> {
        self.api("DELETE", &format!("/v1/sessions/{SESSION}/rules"), None).await
    }

    #[tool(description = "Arm every rule and expectation in a rules document (YAML or JSON).", annotations(open_world_hint = false))]
    async fn scenario_arm(&self, Parameters(p): Parameters<Document>) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("/v1/sessions/{SESSION}/scenarios"), Some(p.document)).await
    }

    #[tool(description = "Counts per outcome and rule, rule hits, and expectation results.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn session_summary(&self) -> Result<CallToolResult, McpError> {
        self.api("GET", &format!("/v1/sessions/{SESSION}/summary"), None).await
    }

    #[tool(description = "Clear recorded flows and counters; keep the rules.", annotations(idempotent_hint = true, open_world_hint = false))]
    async fn session_reset(&self) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("/v1/sessions/{SESSION}/reset"), None).await
    }

    #[tool(description = "Recent flows (newest first): host, method, path, status, outcome, rule. Never bodies or header values.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn flows_list(&self, Parameters(p): Parameters<FlowsQuery>) -> Result<CallToolResult, McpError> {
        let mut q = format!("limit={}", p.limit.unwrap_or(50).min(1000));
        if let Some(h) = p.host {
            q.push_str(&format!("&host={h}"));
        }
        if let Some(o) = p.outcome {
            q.push_str(&format!("&outcome={o}"));
        }
        self.api("GET", &format!("/v1/sessions/{SESSION}/flows?{q}"), None).await
    }

    #[tool(description = "Block until `count` requests match (or time out). Use it to sync with the app before checking the UI.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn wait_for(&self, Parameters(p): Parameters<WaitFor>) -> Result<CallToolResult, McpError> {
        let body = json!({"match": p.matcher, "count": p.count.unwrap_or(1), "timeout_ms": p.timeout_ms.unwrap_or(10_000).min(120_000)});
        self.api("POST", &format!("/v1/sessions/{SESSION}/wait"), Some(body.to_string())).await
    }

    #[tool(description = "Add expectations (checked by `verify`). Results report counts and pass/fail only.", annotations(open_world_hint = false))]
    async fn expect_add(&self, Parameters(p): Parameters<Expectations>) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("/v1/sessions/{SESSION}/expect"), Some(p.expectations.to_string())).await
    }

    #[tool(description = "Check every expectation now.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn verify(&self) -> Result<CallToolResult, McpError> {
        self.api("POST", &format!("/v1/sessions/{SESSION}/verify"), None).await
    }

    #[tool(description = "The CA certificate's SHA-256 fingerprint and DER (base64), to check or install trust on a device.", annotations(read_only_hint = true, open_world_hint = false))]
    async fn ca_info(&self) -> Result<CallToolResult, McpError> {
        self.api("GET", "/v1/ca", None).await
    }

    #[tool(description = "Shortcut: answer matching requests with an HTTP status (and optional JSON body) without contacting the backend.", annotations(open_world_hint = false))]
    async fn fault_status(&self, Parameters(p): Parameters<FaultStatus>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let mut respond = json!({"status": p.status});
        if let Some(b) = p.body {
            respond["body"] = b;
        }
        rule.insert("respond".into(), respond);
        self.arm(rule, None).await
    }

    #[tool(description = "Shortcut: forward matching requests, but hold them for `ms` before sending (`phase: request`) or before returning the response (`phase: response`).", annotations(open_world_hint = false))]
    async fn fault_delay(&self, Parameters(p): Parameters<FaultDelay>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let key = if p.phase.as_deref() == Some("response") { "response_delay_ms" } else { "delay_ms" };
        rule.insert("forward".into(), json!({key: p.ms}));
        self.arm(rule, None).await
    }

    #[tool(description = "Shortcut: a connection-level fault: reset, close, hang (for_ms), truncate (after_bytes), slow_body (bytes_per_sec), malformed.", annotations(open_world_hint = false))]
    async fn fault_connection(&self, Parameters(p): Parameters<FaultConnection>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let mut fail = json!({"kind": p.kind});
        for (k, v) in [("after_bytes", p.after_bytes), ("bytes_per_sec", p.bytes_per_sec), ("for_ms", p.for_ms)] {
            if let Some(v) = v {
                fail[k] = json!(v);
            }
        }
        rule.insert("fail".into(), fail);
        self.arm(rule, None).await
    }

    #[tool(description = "Shortcut: fail a share of matching requests at random (reproducible with the daemon's seed): a status, or a connection fault.", annotations(open_world_hint = false))]
    async fn fault_flaky(&self, Parameters(p): Parameters<FaultFlaky>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        match p.kind {
            Some(kind) => rule.insert("fail".into(), json!({"kind": kind})),
            None => rule.insert("respond".into(), json!({"status": p.status.unwrap_or(503)})),
        };
        let limits = rule.entry("limits").or_insert_with(|| json!({}));
        limits["probability"] = json!(p.probability);
        self.arm(rule, None).await
    }

    #[tool(description = "Shortcut: answer matching requests locally with a status and JSON body, or a sequence of answers (the last repeats).", annotations(open_world_hint = false))]
    async fn mock_response(&self, Parameters(p): Parameters<MockResponse>) -> Result<CallToolResult, McpError> {
        let mut rule = base_rule(&p.target);
        let mut respond = json!({});
        if let Some(seq) = p.sequence {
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

    #[tool(description = "Shortcut: forward to the real backend, then change the JSON response: merge patch, pointer sets, status.", annotations(open_world_hint = false))]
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

#[tool_handler]
impl ServerHandler for FaultProxyMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "fault-proxy makes chosen HTTPS requests fail, slow down or return fixtures, for testing an app's error states. \
             Typical loop: arm a fault (fault_status, fault_connection, mock_response…) with `times: 1`, drive the app, \
             `wait_for` the request, check the UI, then `rule_disarm` or `verify`. `flows_list` shows what happened. \
             Writes to target hosts are blocked unless a rule answers them.",
        )
    }
}
