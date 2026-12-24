//! The rules document (docs/spec/01-rules.md; schema/rules.schema.json): types, parsing, and the checks serde
//! alone can't express.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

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

impl Document {
    /// What its `allow_writes` gives leave for, in words. A file may be somebody else's.
    pub fn lets_through(&self) -> Option<String> {
        let one = |a: &WriteAllowance| {
            let method = match &a.method {
                Methods::One(m) => m.clone(),
                Methods::Many(all) => all.join(", "),
            };
            format!("{method} {}{}", a.host.as_deref().unwrap_or("any host it reads"), a.path)
        };
        const SHOWN: usize = 5;
        let first: Vec<String> = self.allow_writes.iter().take(SHOWN).map(one).collect();
        let more = self.allow_writes.len().saturating_sub(SHOWN);
        let more = if more > 0 { format!(", and {more} more") } else { String::new() };
        (!first.is_empty()).then(|| crate::log::tame(&format!("lets these writes reach the real API (allow_writes): {}{more}", first.join("; "))))
    }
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
#[serde(untagged, deny_unknown_fields, expecting = "a query value is a text, {present: true} or {absent: true}")]
pub enum QueryMatch {
    Equals(String),
    Present { present: bool },
    Absent { absent: bool },
}

#[derive(schemars::JsonSchema, Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields, expecting = "a header value is a text or {regex: ...}")]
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
    /// An object, whatever is in it. Not in the format: only a changed answer asks for it, beside `exists`.
    #[serde(skip)]
    pub object: bool,
}

/// A value that was given, if only `null`.
pub(crate) fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

/// Equal as JSON, with numbers compared by `same`.
pub(crate) fn alike(a: &Value, b: &Value, same: &impl Fn(&Number, &Number) -> bool) -> bool {
    match (a, b) {
        (Value::Number(a), Value::Number(b)) => same(a, b),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(a, b)| alike(a, b, same)),
        (Value::Object(a), Value::Object(b)) => a.len() == b.len() && a.iter().all(|(k, a)| b.get(k).is_some_and(|b| alike(a, b, same))),
        _ => a == b,
    }
}

/// 10 is 10.0. Two whole numbers are compared exactly: a long id past 2^53 is not the next one.
fn same_number(a: &Number, b: &Number) -> bool {
    a == b || (a.is_f64() || b.is_f64()) && a.as_f64() == b.as_f64()
}

impl BodyCheck {
    pub fn holds(&self, body: Option<&Value>) -> bool {
        let found = body.and_then(|b| b.pointer(&self.pointer));
        self.exists.is_none_or(|e| found.is_some() == e)
            && self.equals.as_ref().is_none_or(|want| found.is_some_and(|found| alike(found, want, &same_number)))
            && self.fields.is_none_or(|n| found.and_then(Value::as_object).is_some_and(|o| o.len() == n))
            && (!self.object || found.is_some_and(Value::is_object))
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
    /// Send it to this address: `http://localhost:3000`. Scheme, host and port only.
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
    Cut, // only for a WebSocket: it opens, and is cut `after_ms` later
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
    /// For `cut`: this long after the WebSocket opened. Absent: at once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_ms: Option<u64>,
    /// For `cut`: close it properly, with this code. Absent: it breaks off, as when a network is lost.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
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
#[serde(untagged, deny_unknown_fields, expecting = "count is a number or {min: 1, max: 3}")]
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

/// What typing a rule would drop without a word: a second action, any key a rule doesn't have, and an empty key in its `match`. `at` names the rule
/// when it has no id.
pub fn raw_problems(rule: &Value, at: &str) -> Vec<String> {
    let at = rule.get("id").and_then(Value::as_str).unwrap_or(at);
    let actions: Vec<&str> = ACTIONS.iter().copied().filter(|a| rule.get(*a).is_some()).collect();
    let mut out: Vec<String> = (actions.len() > 1).then(|| format!("{at}: one action per rule, found {}", actions.join(" and "))).into_iter().collect();
    let known: Vec<&str> = ["id", "description", "match", "limits"].into_iter().chain(ACTIONS).collect();
    for key in rule.as_object().into_iter().flat_map(|r| r.keys()).filter(|k| !known.contains(&k.as_str())) {
        out.push(format!("{at}: unknown key {key:?}{}", meant(key, &known, "a rule has")));
    }
    // Its keys come in two parts, so the types can't say which there are.
    const ANSWER: [&str; 7] = ["status", "headers", "body", "body_text", "body_file", "delay_ms", "sequence"];
    for key in rule.get("respond").and_then(Value::as_object).into_iter().flat_map(|r| r.keys()).filter(|k| !ANSWER.contains(&k.as_str())) {
        out.push(format!("{at}.respond: unknown key {key:?}{}", meant(key, &ANSWER, "an answer has")));
    }
    // Read as "not given", which matches everything.
    let matcher = rule.get("match").unwrap_or(&Value::Null);
    out.extend(empty_keys(matcher, &["host", "method", "path", "path_regex"]).map(|key| format!("{at}.match: {key} is empty: write it, or leave the line out to match any")));
    // Gone in 0.5.0.
    let fail = rule.get("fail").unwrap_or(&Value::Null);
    if let Some(kind) = fail.get("kind").and_then(Value::as_str).filter(|k| ["tls_alert", "h2_rst_stream", "dns_fail"].contains(k)) {
        out.push(format!("{at}: fail.kind {kind} only ever closed the connection: write close"));
    }
    out.extend(["alert", "error_code", "dns_answer"].iter().filter(|key| fail.get(key).is_some()).map(|key| format!("{at}: fail.{key} never did anything: take it out")));
    // Read as "no limit": a fault meant for once would go on.
    let limits = rule.get("limits").unwrap_or(&Value::Null);
    out.extend(empty_keys(limits, &["times", "window_ms", "probability"]).map(|key| format!("{at}.limits: {key} is empty: write it, or leave it out for no such limit")));
    out
}

/// Those of `keys` that are written, but without a value.
fn empty_keys<'a>(of: &Value, keys: &[&'a str]) -> impl Iterator<Item = &'a str> {
    keys.iter().copied().filter(|key| of.get(key).is_some_and(Value::is_null)).collect::<Vec<_>>().into_iter()
}

/// `: did you mean "limits"?`, or all there is to choose from.
fn meant(typed: &str, known: &[&str], what: &str) -> String {
    match known.iter().map(|k| (edits(typed, k), k)).min() {
        Some((n, k)) if n <= 2 && n < k.len() - 1 => format!(": did you mean {k:?}?"),
        _ => format!(" ({what} {})", known.join(", ")),
    }
}

/// How many letters to change, add or remove to get from `a` to `b`.
fn edits(a: &str, b: &str) -> usize {
    let mut row: Vec<usize> = (0..=b.chars().count()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut corner = std::mem::replace(&mut row[0], i + 1);
        for (j, y) in b.chars().enumerate() {
            let changed = corner + usize::from(x != y);
            corner = row[j + 1];
            row[j + 1] = changed.min(corner + 1).min(row[j] + 1);
        }
    }
    row[row.len() - 1]
}

/// Parse a rules document (YAML, which includes JSON) and check what the types can't.
pub fn parse(text: &str) -> Result<Document, RulesError> {
    let raw: Value = crate::yaml::read(text).map_err(RulesError::Parse)?;
    let each = |list: &str| raw.get(list).and_then(Value::as_array).cloned().unwrap_or_default().into_iter().enumerate();
    let mut problems: Vec<String> = each("rules").flat_map(|(i, r)| raw_problems(&r, &format!("rules[{i}]"))).collect();
    for (i, entry) in each("allow_writes") {
        // Read as "no host given", which allows the write to every target.
        problems.extend(empty_keys(&entry, &["host"]).map(|_| format!("allow_writes[{i}]: host is empty: write the host, or leave the line out to allow every target")));
        problems.extend(empty_keys(&entry, &["method", "path"]).map(|key| format!("allow_writes[{i}]: {key} is empty: write it")));
    }
    for (i, entry) in each("expect") {
        let name = entry.get("name").and_then(Value::as_str).map_or(format!("[{i}]"), |name| format!(" {name}"));
        problems.extend(empty_keys(&entry, &["within_ms"]).map(|_| format!("expect{name}: within_ms is empty: write it, or leave it out for no time limit")));
    }
    match crate::yaml::read::<Document>(text) {
        Ok(doc) => {
            problems.extend(validate(&doc));
            if problems.is_empty() { Ok(doc) } else { Err(RulesError::Invalid(problems)) }
        }
        // A misspelt action leaves the rule without one: the spelling is the better thing to say.
        Err(e) => Err(if problems.is_empty() { RulesError::Parse(e) } else { RulesError::Invalid(problems) }),
    }
}

/// One rule as JSON, checked as in a document.
pub fn parse_rule(raw: Value) -> Result<Rule, RulesError> {
    let mut problems = raw_problems(&raw, "the rule");
    if !problems.is_empty() {
        return Err(RulesError::Invalid(problems));
    }
    let rule: Rule = serde_json::from_value(raw).map_err(|e| RulesError::Parse(format!("not a rule: {e}")))?;
    problems.extend(check_rule(&rule, "the rule"));
    if problems.is_empty() { Ok(rule) } else { Err(RulesError::Invalid(problems)) }
}

/// Checks beyond the types, mirroring the JSON Schema. Each problem names the rule it belongs to.
pub fn validate(doc: &Document) -> Vec<String> {
    let mut out = Vec::new();
    if doc.version != 1 {
        out.push(format!("version must be 1, found {}", doc.version));
    }
    for (i, host) in doc.targets.iter().enumerate() {
        out.extend(host_problem(host).map(|p| format!("targets[{i}]: {p}")));
    }
    for (i, rule) in doc.rules.iter().enumerate() {
        out.extend(check_rule(rule, &format!("rules[{i}]")));
        if let Some(id) = &rule.id
            && doc.rules[..i].iter().any(|r| r.id.as_ref() == Some(id))
        {
            out.push(format!("rules[{i}]: id {id} is used twice in this document"));
        }
    }
    for (i, a) in doc.allow_writes.iter().enumerate() {
        let host = a.host.as_deref().and_then(host_problem).map(|p| format!("allow_writes[{i}].host: {p}"));
        let rest = [method_problem(&a.method), PathPattern::parse(&a.path).err()].into_iter().flatten().map(|p| format!("allow_writes[{i}]: {p}"));
        out.extend(host.into_iter().chain(rest));
    }
    for (i, key) in doc.redact.iter().enumerate() {
        if key.is_empty() {
            out.push(format!("redact[{i}] is empty"));
        }
    }
    out.extend(check_expectations(&doc.expect));
    out
}

pub fn check_expectations(list: &[Expectation]) -> Vec<String> {
    let mut out = Vec::new();
    for e in list {
        out.extend(check_match(&e.matcher).into_iter().map(|p| format!("expect {}: {p}", e.name)));
        if matches!(e.count, Count::Range { min: None, max: None }) {
            out.push(format!("expect {}: count needs min or max", e.name));
        }
        if e.within_ms == Some(0) {
            out.push(format!("expect {}: within_ms must be at least 1", e.name));
        }
    }
    out
}

fn check_rule(rule: &Rule, place: &str) -> Vec<String> {
    let mut out = Vec::new();
    let at = rule.id.as_deref().unwrap_or(place);
    if let Some(id) = &rule.id
        && !valid_id(id)
    {
        out.push(format!("{place}: id {id:?}: 1-64 letters, digits, '.', '-' and '_', starting with a letter or digit"));
    }
    let mut say = |p: String| out.push(format!("{at}: {p}"));
    check_match(&rule.matcher).into_iter().for_each(&mut say);
    match &rule.action {
        Action::Respond(r) => {
            if r.answer.status.is_none() && r.sequence.is_empty() {
                say("respond needs a status or a sequence".into());
            }
            std::iter::once(&r.answer).chain(&r.sequence).flat_map(check_answer).for_each(&mut say);
        }
        Action::Fail(f) => {
            check_fail(f).into_iter().for_each(&mut say);
            if f.kind == FailKind::Cut && rule.matcher.method.as_ref().is_some_and(|ms| !crate::engine::methods(ms).iter().all(|m| m.eq_ignore_ascii_case(crate::engine::WEBSOCKET))) {
                say("cut takes only WebSockets: leave method out".into());
            }
        }
        Action::Forward(fw) => check_forward(fw).into_iter().for_each(&mut say),
        Action::Block(b) if b.status.is_some_and(|s| !(400..=599).contains(&s)) => say("block.status is 400 to 599".into()),
        Action::Pass(false) => say("pass must be true".into()),
        Action::Throttle(t) if t.down_kbps == Some(0) || t.up_kbps == Some(0) => say("throttle down_kbps and up_kbps must be at least 1".into()),
        Action::Throttle(t) if t.down_kbps.is_none() && t.up_kbps.is_none() && t.latency_ms == 0 => {
            say("throttle does nothing: set latency_ms (at least 1), up_kbps or down_kbps".into());
        }
        _ => {}
    }
    let l = &rule.limits;
    if l.probability.is_some_and(|p| !(p > 0.0 && p <= 1.0)) {
        say("limits.probability must be in (0, 1]".into());
    }
    if l.times == Some(0) {
        say("limits.times must be at least 1".into());
    }
    if l.window_ms == Some(0) {
        say("limits.window_ms must be at least 1".into());
    }
    out
}

/// The longest wait a rule can ask for: 10 minutes.
pub const MAX_WAIT_MS: u64 = 600_000;

/// The longest that a WebSocket is open before a rule cuts it.
const MAX_CUT_MS: u64 = 3_600_000;

fn check_fail(f: &Fail) -> Vec<String> {
    let mut out = Vec::new();
    if f.kind == FailKind::Truncate && f.after_bytes.is_none() {
        out.push("fail.kind truncate needs after_bytes".into());
    }
    if f.after_bytes.is_some_and(|n| n > MAX_TRUNCATE_AFTER) {
        out.push(format!("fail.after_bytes is at most {MAX_TRUNCATE_AFTER} (8 MB)"));
    }
    if f.kind == FailKind::SlowBody && f.bytes_per_sec.is_none() || f.bytes_per_sec == Some(0) {
        out.push("fail.kind slow_body needs bytes_per_sec > 0".into());
    }
    if f.for_ms.is_some_and(|ms| !(1..=MAX_WAIT_MS).contains(&ms)) {
        out.push(format!("fail.for_ms is 1 to {MAX_WAIT_MS} (10 minutes)"));
    }
    if f.after_ms.is_some_and(|ms| ms > MAX_CUT_MS) {
        out.push(format!("fail.after_ms is at most {MAX_CUT_MS} (an hour)"));
    }
    if let Some(code) = f.code.filter(|c| !matches!(c, 1000..=1003 | 1007..=1014 | 3000..=4999)) {
        out.push(format!("fail.code: no close can carry {code}. Leave code out: the connection then just breaks, which apps see as 1006"));
    }
    for (name, given, kind, word) in [
        ("after_bytes", f.after_bytes.is_some(), FailKind::Truncate, "truncate"),
        ("for_ms", f.for_ms.is_some(), FailKind::Hang, "hang"),
        ("bytes_per_sec", f.bytes_per_sec.is_some(), FailKind::SlowBody, "slow_body"),
        ("body_text", f.body_text.is_some(), FailKind::Malformed, "malformed"),
        ("after_ms", f.after_ms.is_some(), FailKind::Cut, "cut"),
        ("code", f.code.is_some(), FailKind::Cut, "cut"),
    ] {
        if given && f.kind != kind {
            out.push(format!("fail.{name} is only for kind {word}: take it out"));
        }
    }
    out
}

fn check_forward(fw: &Forward) -> Vec<String> {
    let mut out: Vec<String> = fw.to.as_deref().and_then(|to| destination(to).err()).into_iter().collect();
    for (name, ms) in [("delay_ms", fw.delay_ms), ("response_delay_ms", fw.response_delay_ms)] {
        if ms > MAX_WAIT_MS {
            out.push(format!("forward.{name} is at most {MAX_WAIT_MS} (10 minutes)"));
        }
    }
    let Some(rw) = &fw.rewrite else { return out };
    if rw.status.is_none() && rw.merge.is_none() && rw.set.is_empty() && rw.headers.is_empty() {
        out.push("rewrite does nothing: set status, merge, set or headers".into());
    }
    out.extend(rw.status.iter().chain(&rw.only_status).filter_map(|s| status_problem(*s)));
    out.extend(rw.set.iter().map(|s| s.pointer.as_str()).filter_map(pointer_problem));
    out.extend(check_body(&rw.only_if));
    // Framing belongs to the proxy: a rewritten length or encoding would no longer match the body sent.
    for h in rw.headers.keys().filter(|h| ["content-length", "transfer-encoding"].contains(&h.to_ascii_lowercase().as_str())) {
        out.push(format!("rewrite.headers can't set {h} (the proxy frames the body)"));
    }
    out
}

/// Why `text` can never equal the host of a request: it isn't a name, `*.` and a name, or an IP address. A target like
/// that would leave its host unread and its writes unblocked. The value itself is not echoed, as a URL can hold a password.
pub(crate) fn host_problem(text: &str) -> Option<String> {
    if is_host(text) {
        return None;
    }
    let rest = text.trim().split_once("://").map_or(text.trim(), |(_, rest)| rest);
    let rest = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let rest = rest.rsplit('@').next().unwrap_or_default();
    let bare = match (rest.strip_prefix('[').and_then(|r| r.split_once(']')), rest.split_once(':')) {
        (Some((v6, _)), _) => v6,
        (None, Some((name, port))) if !port.contains(':') => name,
        _ => rest,
    };
    let bare = bare.parse::<IpAddr>().map_or(bare.to_string(), |ip| ip.to_string());
    Some(if is_host(&bare) {
        format!("not a host name: write {bare}, without https:// or a port")
    } else {
        "not a host name: write one like api.example.com, *.example.com or 192.0.2.1 (a name with letters like \u{fc} in its xn-- form)".into()
    })
}

fn is_host(text: &str) -> bool {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return ip.to_string().eq_ignore_ascii_case(text); // hosts are compared as text
    }
    let name = text.strip_prefix("*.").unwrap_or(text);
    let name = name.strip_suffix('.').unwrap_or(name);
    let mark = |b: u8| b == b'_' || b.is_ascii_alphanumeric();
    name.len() <= 253
        && name.split('.').all(|l| l.len() <= 63 && l.bytes().all(|b| b == b'-' || mark(b)) && l.bytes().next().is_some_and(mark) && l.bytes().last().is_some_and(mark))
        // No top-level domain is a number: `10.0.0.256` is a mistyped address.
        && !name.rsplit('.').next().is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()))
}

/// The methods whose typing slips are refused. Any other word may be a real method: `PURGE`, `MKCALENDAR`, or an API's own.
const METHODS: [&str; 7] = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];

fn method_problem(m: &Methods) -> Option<String> {
    let list = match m {
        Methods::One(m) => std::slice::from_ref(m),
        Methods::Many(list) if list.is_empty() => return Some("method: an empty list matches nothing".into()),
        Methods::Many(list) => list,
    };
    list.iter().find_map(|m| {
        if !m.starts_with(|c: char| c.is_ascii_alphabetic()) || !m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return Some(format!("not a method: {m:?} (write one, as in GET, or a list)"));
        }
        let of = METHODS.iter().find(|of| is_slip(&m.to_ascii_uppercase(), of))?;
        Some(format!("no such method {m:?}: did you mean {of:?}?"))
    })
}

/// Whether `typed` is `word` with one letter doubled, missing, or swapped with the next. Any more, and `LINK`, `LIST` or `SET` is one.
fn is_slip(typed: &str, word: &str) -> bool {
    (0..word.len()).any(|i| {
        let (before, letter, after) = (&word[..i], &word[i..=i], &word[i + 1..]);
        let swapped = after.get(..1).is_some_and(|next| typed == [before, next, letter, &after[1..]].concat());
        swapped || typed == [before, after].concat() || typed == [before, letter, letter, after].concat()
    })
}

fn status_problem(s: u16) -> Option<String> {
    (!(100..=599).contains(&s)).then(|| format!("status {s} is not an HTTP status"))
}

fn pointer_problem(p: &str) -> Option<String> {
    let escaped = p.split('~').skip(1).all(|rest| rest.starts_with(['0', '1']));
    (!escaped || !(p.is_empty() || p.starts_with('/'))).then(|| format!("pointer {p:?}: a pointer starts with /, as in /items/0/id (~1 for a / in a name, ~0 for a ~)"))
}

fn check_body(checks: &[BodyCheck]) -> Vec<String> {
    let empty = |c: &&BodyCheck| c.equals.is_none() && c.exists.is_none() && c.fields.is_none();
    let nothing = checks.iter().filter(empty).map(|c| format!("the check of {:?} needs equals, exists or fields", c.pointer));
    checks.iter().filter_map(|c| pointer_problem(&c.pointer)).chain(nothing).collect()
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
    if !is_host(&to.host) && to.host.parse::<IpAddr>().is_err() {
        return Err(bad());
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

/// What is wrong with a `match`, beyond its types.
pub fn check_match(m: &Match) -> Vec<String> {
    let mut out: Vec<String> = m.host.as_deref().and_then(host_problem).map(|p| format!("host: {p}")).into_iter().collect();
    out.extend(m.method.as_ref().and_then(method_problem));
    out.extend(check_body(&m.body));
    if m.path.is_some() && m.path_regex.is_some() {
        out.push("use path or path_regex, not both".into());
    }
    if let Some(p) = &m.path
        && let Err(e) = PathPattern::parse(p)
    {
        out.push(e);
    }
    // The engine compiles these when it arms the rule; check them here so lint agrees with it.
    if m.path_regex.as_deref() == Some("") {
        out.push("path_regex is empty".into());
    }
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
    if a.delay_ms.is_some_and(|ms| ms > MAX_WAIT_MS) {
        out.push(format!("delay_ms is at most {MAX_WAIT_MS} (10 minutes)"));
    }
    if let Some(f) = &a.body_file
        && (f.starts_with('/') || f.split('/').any(|seg| seg == ".."))
    {
        out.push(format!("body_file must stay inside the rules folder: {f}"));
    }
    if a.body_file.as_deref() == Some("") {
        out.push("body_file is empty".into());
    }
    out.extend(a.status.and_then(status_problem));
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
        if pattern.contains(['?', '#']) {
            return Err(format!("path is without ? and #, which no request's path holds (a rule's `query` looks at what follows a ?): {pattern}"));
        }
        if pattern.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
            return Err(format!("a path holds no line break or other control character: {pattern:?}"));
        }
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
            } else if part.strip_prefix('{').and_then(|p| p.strip_suffix('}')).is_some_and(|name| !name.is_empty() && !name.contains(['{', '}'])) {
                segments.push(Segment::Any);
            } else if part.contains(['{', '}']) {
                return Err(format!("{{name}} stands for everything between two slashes: for a part of that, use path_regex, as in /items/[^/]+\\.json: {pattern}"));
            } else if as_sent(part) != *part {
                return Err(format!("no request has this path: write {}, as it is sent: {pattern}", parts.iter().map(|p| if p.starts_with('{') { p.to_string() } else { as_sent(p) }).fold(String::new(), |all, p| all + "/" + &p)));
            } else {
                segments.push(Segment::Exact((*part).to_string()));
            }
        }
        Ok(Self { segments, rest })
    }

    /// Could one path match both?
    pub fn overlaps(&self, other: &Self) -> bool {
        let fits = |a: &Self, b: &Self| a.segments.len() >= b.segments.len() || a.rest;
        fits(self, other) && fits(other, self) && self.segments.iter().zip(&other.segments).all(|(a, b)| *a == Segment::Any || *b == Segment::Any || a == b)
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

/// Text of a path as a request has it: whatever a client sends raw, HTTP reads as its `%` form.
fn as_sent(text: &str) -> String {
    let b = text.as_bytes();
    let escape = |i: usize| b.get(i + 1..i + 3).is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit));
    let plain = |i: usize| b[i].is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(&b[i]) || b[i] == b'%' && escape(i);
    (0..b.len()).map(|i| if plain(i) { char::from(b[i]).to_string() } else { format!("%{:02X}", b[i]) }).collect()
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
