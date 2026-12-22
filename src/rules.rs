//! The rules document (docs/spec/01-rules.md; schema/rules.schema.json): types, parsing, and the checks serde
//! alone can't express.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub version: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub allow_writes: Vec<WriteAllowance>,
    #[serde(default)]
    pub redact: Vec<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub expect: Vec<Expectation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteAllowance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub method: Methods,
    pub path: String,
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "match")]
    pub matcher: Match,
    #[serde(flatten)]
    pub action: Action,
    #[serde(default)]
    pub limits: Limits,
}

/// One method or a list of them.
#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Methods {
    One(String),
    Many(Vec<String>),
}

impl Methods {
    pub fn contains(&self, method: &str) -> bool {
        match self {
            Methods::One(m) => m.eq_ignore_ascii_case(method),
            Methods::Many(ms) => ms.iter().any(|m| m.eq_ignore_ascii_case(method)),
        }
    }
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<Methods>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_regex: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, QueryMatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, HeaderMatch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body: Vec<BodyCheck>,
    // No `session` field: a rule applies to the session it is armed in. One that named another session was
    // accepted and ignored before, so a document scoped "to lane A" also matched lane B; it is refused now.
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QueryMatch {
    Equals(String),
    Present { present: bool },
    Absent { absent: bool },
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderMatch {
    Equals(String),
    Regex { regex: String },
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyCheck {
    pub pointer: String,
    // `null` is a value too. Not a doc comment: the generated npm type would then be an object only.
    #[serde(default, deserialize_with = "given", skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
    /// An object with exactly this many fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fields: Option<usize>,
}

/// A value that was given, if only `null`.
pub(crate) fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

impl BodyCheck {
    pub fn holds(&self, body: Option<&Value>) -> bool {
        let found = body.and_then(|b| b.pointer(&self.pointer));
        self.exists.is_none_or(|e| found.is_some() == e)
            && self.equals.as_ref().is_none_or(|want| found == Some(want))
            && self.fields.is_none_or(|n| found.and_then(Value::as_object).is_some_and(|o| o.len() == n))
    }
}

/// Exactly one action per rule; the key names it (`respond:`, `forward:`, …).
#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Respond(Respond),
    Forward(Forward),
    Fail(Fail),
    Throttle(Throttle),
    Block(Block),
    Pass(bool),
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_file: Option<String>,
    /// Wait this long before answering (a slow backend that still answers from the fixture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delay_ms: Option<u64>,
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Respond {
    #[serde(flatten)]
    pub answer: Answer,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequence: Vec<Answer>,
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    /// Send it to this server instead of the real one: `http://localhost:3000`. Scheme, host and port only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub response_delay_ms: u64,
    #[serde(default)]
    pub on_error: OnError,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<Rewrite>,
}

#[derive(schemars::JsonSchema, Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    #[default]
    Pass,
    Fail,
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rewrite {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge: Option<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub set: Vec<PointerSet>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Option<String>>,
    #[serde(default = "only_200")]
    pub only_status: Vec<u16>,
    /// Only when the real body passes all of these; otherwise it is passed on as it came.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only_if: Vec<BodyCheck>,
}

impl Rewrite {
    /// Whether it needs the body: to change it, or to check it first.
    pub fn changes_body(&self) -> bool {
        self.merge.is_some() || !self.set.is_empty() || !self.only_if.is_empty()
    }
}

fn only_200() -> Vec<u16> {
    vec![200]
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerSet {
    pub pointer: String,
    pub value: Value,
}

#[derive(schemars::JsonSchema, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailKind {
    Reset,
    Close,
    Hang,
    Truncate,
    SlowBody,
    Malformed,
    TlsAlert,
    H2RstStream,
    DnsFail,
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fail {
    pub kind: FailKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub for_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes_per_sec: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_answer: Option<String>,
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Throttle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_kbps: Option<u64>,
    #[serde(default)]
    pub latency_ms: u64,
    // No loss_pct: a proxy sees requests, not packets. deny_unknown_fields refuses it, even as null.
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

#[derive(schemars::JsonSchema, Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<u64>,
    #[serde(default)]
    pub after: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probability: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    pub name: String,
    #[serde(rename = "match")]
    pub matcher: Match,
    pub count: Count,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged)]
pub enum Count {
    Exactly(u64),
    Range {
        #[serde(default)]
        min: Option<u64>,
        #[serde(default)]
        max: Option<u64>,
    },
}

impl Count {
    pub fn accepts(&self, n: u64) -> bool {
        match *self {
            Count::Exactly(want) => n == want,
            Count::Range { min, max } => min.is_none_or(|m| n >= m) && max.is_none_or(|m| n <= m),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("{0}")]
    Parse(String),
    #[error("{}", .0.join("\n"))]
    Invalid(Vec<String>),
}

/// The action keys; a rule has exactly one.
const ACTIONS: [&str; 6] = ["respond", "forward", "fail", "throttle", "block", "pass"];

/// A rule (as sent, before typing) with more than one action: the typed form keeps one, so a second would be
/// dropped without a word. `at` names it when it has no id.
pub fn action_problem(rule: &serde_json::Value, at: &str) -> Option<String> {
    let actions: Vec<&str> = ACTIONS.iter().copied().filter(|a| rule.get(*a).is_some()).collect();
    let at = rule.get("id").and_then(serde_json::Value::as_str).unwrap_or(at);
    (actions.len() > 1).then(|| format!("{at}: one action per rule, found {}", actions.join(" and ")))
}

/// Parse a rules document (YAML, which includes JSON) and check what the types can't.
pub fn parse(text: &str) -> Result<Document, RulesError> {
    let doc: Document = serde_saphyr::from_str(text).map_err(|e| RulesError::Parse(e.to_string()))?;
    let mut problems = validate(&doc);
    // Exactly one action per rule: the typed form keeps one action, so a second would be dropped without a word.
    let raw: serde_json::Value = serde_saphyr::from_str(text).map_err(|e| RulesError::Parse(e.to_string()))?;
    for (i, r) in raw.get("rules").and_then(serde_json::Value::as_array).into_iter().flatten().enumerate() {
        problems.extend(action_problem(r, &format!("rules[{i}]")));
    }
    if problems.is_empty() { Ok(doc) } else { Err(RulesError::Invalid(problems)) }
}

/// Checks beyond the types, mirroring the JSON Schema. Each problem names the rule it belongs to.
pub fn validate(doc: &Document) -> Vec<String> {
    let mut out = Vec::new();
    if doc.version != 1 {
        out.push(format!("version must be 1, found {}", doc.version));
    }
    for (i, rule) in doc.rules.iter().enumerate() {
        let at = rule.id.clone().unwrap_or_else(|| format!("rules[{i}]"));
        if let Some(id) = &rule.id
            && !valid_id(id)
        {
            out.push(format!("rules[{i}]: id {id:?}: 1-64 letters, digits, '.', '-' and '_', starting with a letter or digit"));
        }
        out.extend(check_match(&rule.matcher).into_iter().map(|p| format!("{at}: {p}")));
        match &rule.action {
            Action::Respond(r) => {
                if r.answer.status.is_none() && r.sequence.is_empty() {
                    out.push(format!("{at}: respond needs a status or a sequence"));
                }
                for a in std::iter::once(&r.answer).chain(&r.sequence) {
                    out.extend(check_answer(a).into_iter().map(|p| format!("{at}: {p}")));
                }
            }
            Action::Fail(f) => {
                if f.kind == FailKind::Truncate && f.after_bytes.is_some_and(|n| n > MAX_TRUNCATE_AFTER) {
                    out.push(format!("{at}: fail.after_bytes is at most {MAX_TRUNCATE_AFTER} (8 MB)"));
                }
                if f.kind == FailKind::Truncate && f.after_bytes.is_none() {
                    out.push(format!("{at}: fail.kind truncate needs after_bytes"));
                }
                if f.kind == FailKind::SlowBody && f.bytes_per_sec.unwrap_or(0) == 0 {
                    out.push(format!("{at}: fail.kind slow_body needs bytes_per_sec > 0"));
                }
            }
            Action::Forward(fw) => {
                if let Some(Err(p)) = fw.to.as_deref().map(destination) {
                    out.push(format!("{at}: {p}"));
                }
                // Framing belongs to the proxy: a rewritten length or encoding would no longer match the body sent.
                for h in fw.rewrite.iter().flat_map(|rw| rw.headers.keys()) {
                    if ["content-length", "transfer-encoding"].contains(&h.to_ascii_lowercase().as_str()) {
                        out.push(format!("{at}: rewrite.headers can't set {h} (the proxy frames the body)"));
                    }
                }
            }
            Action::Pass(false) => out.push(format!("{at}: pass must be true")),
            Action::Throttle(t) if t.down_kbps == Some(0) || t.up_kbps == Some(0) => {
                out.push(format!("{at}: throttle down_kbps and up_kbps must be at least 1"));
            }
            Action::Throttle(t) if t.down_kbps.is_none() && t.up_kbps.is_none() && t.latency_ms == 0 => {
                out.push(format!("{at}: throttle does nothing: set latency_ms (at least 1), up_kbps or down_kbps"));
            }
            _ => {}
        }
        if let Some(p) = rule.limits.probability
            && !(p > 0.0 && p <= 1.0)
        {
            out.push(format!("{at}: limits.probability must be in (0, 1]"));
        }
    }
    for (i, a) in doc.allow_writes.iter().enumerate() {
        if let Err(e) = PathPattern::parse(&a.path) {
            out.push(format!("allow_writes[{i}]: {e}"));
        }
    }
    for e in &doc.expect {
        out.extend(check_match(&e.matcher).into_iter().map(|p| format!("expect {}: {p}", e.name)));
    }
    out
}

/// The server a `forward` with `to` sends to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub https: bool,
    /// Lower case; an IPv6 address without its brackets.
    pub host: String,
    pub port: u16,
}

impl Destination {
    /// `host:port` as a `Host` header has it: the scheme's own port left out.
    pub fn authority(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == default_port(self.https) { host } else { format!("{host}:{}", self.port) }
    }

    /// This machine: the only place an app's credentials are sent on to.
    pub fn is_loopback(&self) -> bool {
        self.host == "localhost" || self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", if self.https { "https" } else { "http" }, self.authority())
    }
}

fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

/// Reads `to`. The value is not echoed back: a mistyped one can hold credentials (`http://user:pass@host`).
pub fn destination(to: &str) -> Result<Destination, String> {
    let bad = || "forward.to: expected http://host:port or https://host, with no path, e.g. http://localhost:3000".to_string();
    let (https, authority) = match to.split_once("://") {
        Some(("https", a)) => (true, a),
        Some(("http", a)) => (false, a),
        _ => return Err(bad()),
    };
    let named_port = authority.rsplit(']').next().is_some_and(|end| end.contains(':'));
    let full = if named_port { authority.to_string() } else { format!("{authority}:{}", default_port(https)) };
    crate::upstream::check_address(&full).map_err(|_| bad())?;
    let (host, port) = full.rsplit_once(':').ok_or_else(bad)?;
    let to = Destination { https, host: host.trim_matches(['[', ']']).to_ascii_lowercase(), port: port.parse().map_err(|_| bad())? };
    let private = match to.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_unique_local(),
        Err(_) => false,
    };
    if !https && !private && !to.is_loopback() {
        return Err("forward.to: http only to localhost or a loopback or private IP address; use https for any other host".into());
    }
    Ok(to)
}

/// What makes the name of a header or query field say it holds a credential: `X-API-Key`, `X-Auth-Token`, ... Matched
/// anywhere in it. JSON has ordinary names too, so `secret_field` is stricter.
const SECRET_NAMES: [&str; 16] = [
    "auth", "token", "secret", "password", "passwd", "passcode", "pwd", "otp", "key", "session", "cookie", "signature", "credential", "jwt", "csrf", "bearer",
];

/// Whether a header or query field looks like it holds a credential. The request history keeps only that such a header
/// was sent, never its value.
pub fn secret_header(name: &str) -> bool {
    let name = joined(name);
    SECRET_NAMES.iter().any(|w| name.contains(w))
}

/// `name` in lower case without its marks: `Pass-Word` is still a password.
fn joined(name: &str) -> String {
    name.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// Whether a JSON field looks like it holds a credential, going by the words of its name: `auth_token` and `authToken`
/// do, `author` doesn't. A `key` does only with a word that says what it opens (`api_key`, not `sort_key`).
pub fn secret_field(name: &str) -> bool {
    /// No ordinary name holds these, even across its words (`passWord`, `pass_word`).
    const ANYWHERE: [&str; 11] = ["password", "passwd", "passcode", "credential", "signature", "cookie", "jwt", "csrf", "bearer", "authorization", "authentication"];
    /// Nor these, once the ordinary words that do are taken out.
    const EXCEPT_IN: [&str; 3] = ["token", "secret", "session"];
    const ORDINARY: [&str; 4] = ["secretary", "secretarie", "secretaria", "tokeniz"];
    /// These are part of ordinary words (`author`, `hotpink`), so a word must end with one: `oauth`, `totp`.
    const ENDING: [&str; 3] = ["auth", "otp", "pwd"];
    const OPENS: [&str; 14] = ["api", "access", "private", "secret", "signing", "encryption", "client", "session", "auth", "master", "shared", "hmac", "ssh", "webhook"];
    let whole = joined(name);
    let left = ORDINARY.iter().fold(name.to_lowercase(), |left, word| left.replace(word, " "));
    if ANYWHERE.iter().any(|t| whole.contains(t)) || EXCEPT_IN.iter().any(|t| left.contains(t)) {
        return true;
    }
    let mut opens = false;
    words(name).iter().any(|word| {
        // `apikeys2` and `authid` are still `apikey` and `auth`.
        let w = word.trim_end_matches(|c: char| c.is_ascii_digit());
        let w = w.strip_suffix('s').unwrap_or(w);
        let w = ["id", "value", "code", "hash"].iter().find_map(|tail| w.strip_suffix(tail)).unwrap_or(w);
        let key = w.strip_suffix("key").is_some_and(|what| if what.is_empty() { opens } else { OPENS.iter().any(|o| what.ends_with(o)) });
        opens |= OPENS.iter().any(|o| word.ends_with(o));
        key || ENDING.iter().any(|t| w.ends_with(t))
    })
}

/// The words of a JSON name, in lower case: split at anything but letters and digits, and at capitals (`APIKey`: `api`, `key`).
fn words(name: &str) -> Vec<String> {
    let c: Vec<char> = name.chars().collect();
    let mut out = vec![String::new()];
    for i in 0..c.len() {
        let starts = c[i].is_uppercase() && i > 0 && (!c[i - 1].is_uppercase() || c.get(i + 1).is_some_and(|n| n.is_lowercase()));
        if starts || !c[i].is_alphanumeric() {
            out.push(String::new());
        }
        if c[i].is_alphanumeric()
            && let Some(word) = out.last_mut()
        {
            word.extend(c[i].to_lowercase());
        }
    }
    out
}

/// A rule id: 1-64 letters, digits, `.`, `-` and `_`, starting with a letter or digit. Ids go into URLs as they are
/// (`DELETE .../rules/ID`), where `.`, `..` or an empty id would be read as the rules list or the session itself.
pub fn valid_id(id: &str) -> bool {
    id.len() <= 64
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Why `wait` can't check `m` against the request history: an exact value for a header whose value is not kept
/// would never match, so it is refused instead of timing out. Rules and expectations match live requests.
pub fn history_match_problem(m: &Match) -> Option<String> {
    m.headers.iter().find_map(|(name, h)| {
        needs_value(name, h).then(|| format!("header {name}: its value is not kept for wait; match that it was sent with {{ regex: \".+\" }}"))
    })
}

/// Whether `h` asks for the value of a header whose value is not kept. Only "it was sent" can be asked of one: any
/// other pattern would test the placeholder.
pub(crate) fn needs_value(name: &str, h: &HeaderMatch) -> bool {
    let presence = matches!(h, HeaderMatch::Regex { regex } if [".+", ".*", "^.+$", "^.*$"].contains(&regex.as_str()));
    secret_header(name) && !presence
}

/// The most `fail: truncate` can send before cutting (what the proxy reads of a body at most).
pub const MAX_TRUNCATE_AFTER: u64 = 8 * 1024 * 1024;

/// Milliseconds to move `len` bytes at `kbps` kilobits a second (1 kbps = 1 bit per millisecond).
pub fn transfer_ms(len: usize, kbps: u64) -> u64 {
    (len as u64).saturating_mul(8).div_ceil(kbps.max(1))
}

/// Microseconds to send `len` bytes at `bytes_per_sec`, rounded up (0 bytes/s is treated as 1).
pub fn bytes_us(len: u64, bytes_per_sec: u64) -> u64 {
    len.saturating_mul(1_000_000).div_ceil(bytes_per_sec.max(1))
}

/// `kbps` kilobits a second as bytes a second.
pub fn kbps_to_bytes_per_sec(kbps: u64) -> u64 {
    kbps.saturating_mul(125) // 1000 bits / 8
}


fn check_match(m: &Match) -> Vec<String> {
    let mut out = Vec::new();
    if m.path.is_some() && m.path_regex.is_some() {
        out.push("use path or path_regex, not both".into());
    }
    if let Some(p) = &m.path
        && let Err(e) = PathPattern::parse(p)
    {
        out.push(e);
    }
    // The engine compiles these when it arms the rule; check them here so lint agrees with it.
    if let Some(r) = &m.path_regex
        && let Err(e) = regex::Regex::new(r)
    {
        out.push(format!("path_regex: {e}"));
    }
    for (name, h) in &m.headers {
        if let HeaderMatch::Regex { regex } = h
            && let Err(e) = regex::Regex::new(regex)
        {
            out.push(format!("headers.{name}: {e}"));
        }
    }
    out
}

fn check_answer(a: &Answer) -> Vec<String> {
    let mut out = Vec::new();
    if [a.body.is_some(), a.body_text.is_some(), a.body_file.is_some()].iter().filter(|x| **x).count() > 1 {
        out.push("use one of body, body_text, body_file".into());
    }
    if a.delay_ms.is_some_and(|ms| ms > 600_000) {
        out.push("delay_ms is at most 600000 (10 minutes)".into());
    }
    if let Some(f) = &a.body_file
        && (f.starts_with('/') || f.split('/').any(|seg| seg == ".."))
    {
        out.push(format!("body_file must stay inside the rules folder: {f}"));
    }
    if let Some(s) = a.status
        && !(100..=599).contains(&s)
    {
        out.push(format!("status {s} is not an HTTP status"));
    }
    out
}

/// A `match.path`: exact segments, `{name}` for one segment, `**` for the rest (last segment only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    segments: Vec<Segment>,
    rest: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Exact(String),
    Any,
}

impl PathPattern {
    pub fn parse(pattern: &str) -> Result<Self, String> {
        let Some(stripped) = pattern.strip_prefix('/') else {
            return Err(format!("path must start with /: {pattern}"));
        };
        let parts: Vec<&str> = if stripped.is_empty() { vec![] } else { stripped.split('/').collect() };
        let mut segments = Vec::new();
        let mut rest = false;
        for (i, part) in parts.iter().enumerate() {
            if *part == "**" {
                if i != parts.len() - 1 {
                    return Err(format!("** is only allowed at the end of a path: {pattern}"));
                }
                rest = true;
            } else if part.contains('*') {
                return Err(format!("* is only allowed as a whole ** segment at the end: {pattern}"));
            } else if part.starts_with('{') && part.ends_with('}') && part.len() > 2 {
                segments.push(Segment::Any);
            } else {
                segments.push(Segment::Exact((*part).to_string()));
            }
        }
        Ok(Self { segments, rest })
    }

    /// Does `path` (no query string) match?
    pub fn matches(&self, path: &str) -> bool {
        let stripped = path.strip_prefix('/').unwrap_or(path);
        let parts: Vec<&str> = if stripped.is_empty() { vec![] } else { stripped.split('/').collect() };
        if parts.len() < self.segments.len() || (!self.rest && parts.len() != self.segments.len()) {
            return false;
        }
        self.segments.iter().zip(&parts).all(|(seg, part)| match seg {
            Segment::Exact(s) => s == part,
            Segment::Any => !part.is_empty(),
        })
    }
}

/// Whether a server could read `path` as a different one: a `.` or `..` segment, also percent-encoded, behind an
/// encoded slash, a backslash or path parameters (`..;x`). Encoded over and over counts too: nobody needs that.
pub fn climbs(path: &str) -> bool {
    let mut path = path.as_bytes().to_vec();
    for _ in 0..4 {
        let decoded = percent_decoded(&path);
        if decoded == path {
            return path.split(|b| matches!(b, b'/' | b'\\')).any(|s| matches!(s.split(|b| *b == b';').next(), Some(b"." | b"..")));
        }
        path = decoded;
    }
    true
}

fn percent_decoded(s: &[u8]) -> Vec<u8> {
    let hex = |b: Option<&u8>| b.and_then(|b| char::from(*b).to_digit(16));
    let (mut out, mut i) = (Vec::with_capacity(s.len()), 0);
    while let Some(b) = s.get(i) {
        match (b, hex(s.get(i + 1)), hex(s.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            _ => {
                out.push(*b);
                i += 1;
            }
        }
    }
    out
}

/// `*.example.com` matches subdomains only; anything else matches exactly. Case-insensitive, and `example.com.` is
/// `example.com`: a trailing dot names the same host.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let plain = |name: &str| name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let (pattern, host) = (plain(pattern), plain(host));
    match pattern.strip_prefix("*.") {
        Some(base) => host.ends_with(&format!(".{base}")),
        None => pattern == host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_json_name_is_secret_by_its_words() {
        for name in [
            "auth", "auth_token", "authToken", "basicAuth", "oauth", "OAuth2", "authorization", "authentication", "token", "tokens", "token2", "access-token", "accesstoken", "tokenid", "IDToken", "tokenType", "secret",
            "client.secret", "clientsecret", "secretAnswer", "secret_answer", "SECRET", "session", "sessionId", "sessionid", "user session", "otp", "totp", "otpcode", "pwd", "userPwd", "password", "newPasswordAgain", "passwordhash", "Pass-Word", "pass_word", "passWord", "pass_code", "csrf_middleware",
            "passwd", "passcode", "credentials", "signature", "setCookie", "jwt", "csrfToken", "bearer",
            "apiKey", "api_key", "APIKey", "API_KEY", "apikey", "apikeys", "x-api-key", "xapikey", "api_test_key", "accessKeyId", "accesskeyid", "privateKey", "secret_key", "secretkey", "signingKey", "encryption-key",
            "sessiondata", "tokenstring", "SESSIONDATA", "tokeninfo", "tokenissuer", "secretarray", "secretaryToken", "tokenizer_secret",
            "clientKey", "session_key", "authkey", "masterKey", "sharedKey", "hmacKey", "sshKey", "webhook_key", "keySecret",
        ] {
            assert!(secret_field(name), "{name}");
        }
        for name in [
            "", "author", "authority", "authorId", "authorized", "keyboard", "monkey", "keyword", "keywords", "hotpink", "hot_pink", "primary_key", "tokenized_name", "tokenizer", "secretary", "secretariat", "key", "keys", "key_id", "sort_key", "primaryKey", "publicKey", "client_monkey",
            "api", "access", "accessible", "client", "private", "id", "hash", "status_code", "desktop", "option", "name", "value", "2",
        ] {
            assert!(!secret_field(name), "{name}");
        }
        for name in ["author", "monkey", "sort_key", "hotpink", "Pass-Word", "pass_word"] {
            assert!(secret_header(name), "a header or query field matches anywhere: {name}");
        }
        for name in ["accept", "content-type", "user-agent", "x-request-id", "host", "page"] {
            assert!(!secret_header(name), "{name}");
        }
    }

    #[test]
    fn whatever_0_3_0_masked_by_name_still_is_except_two_ordinary_words() {
        let then = |name: &str| ["password", "token", "secret", "authorization", "cookie", "session"].iter().any(|t| name.to_lowercase().contains(t));
        let parts = ["", "x", "my_", "Is", "data", "info", "Id", "_2", "array", "issuer", "izmir", "password", "Token", "secret", "SESSION", "session", "cookie", "authorization"];
        for a in parts {
            for b in parts {
                for c in parts {
                    let name = [a, b, c].concat();
                    // `tokenizmir`: read as `tokenized` and the like.
                    assert!(!then(&name) || secret_field(&name) || name.to_lowercase().contains("tokeniz"), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_name_splits_at_marks_and_capitals() {
        let split = |name: &str| words(name).into_iter().filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
        for (name, want) in [("authToken", "auth token"), ("APIKey", "api key"), ("API_KEY", "api key"), ("x-api.key id", "x api key id"), ("OAuth2Token", "o auth2 token"), ("sessionID", "session id"), ("_Key_", "key")] {
            assert_eq!(split(name), want, "{name}");
        }
    }
}
