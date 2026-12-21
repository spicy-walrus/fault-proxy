//! The rules document (docs/spec/01-rules.md; schema/rules.schema.json): types, parsing, and the checks serde
//! alone can't express.

use std::collections::BTreeMap;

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum QueryMatch {
    Equals(String),
    Present { present: bool },
    Absent { absent: bool },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum HeaderMatch {
    Equals(String),
    Regex { regex: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BodyCheck {
    pub pointer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exists: Option<bool>,
}

/// Exactly one action per rule; the key names it (`respond:`, `forward:`, …).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Respond(Respond),
    Forward(Forward),
    Fail(Fail),
    Throttle(Throttle),
    Block(Block),
    Pass(bool),
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Respond {
    #[serde(flatten)]
    pub answer: Answer,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sequence: Vec<Answer>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forward {
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub response_delay_ms: u64,
    #[serde(default)]
    pub on_error: OnError,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<Rewrite>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    #[default]
    Pass,
    Fail,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
}

fn only_200() -> Vec<u16> {
    vec![200]
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PointerSet {
    pub pointer: String,
    pub value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Throttle {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub down_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub up_kbps: Option<u64>,
    #[serde(default)]
    pub latency_ms: u64,
    /// Present at all (even `null`) means asked for; validate() refuses it.
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub loss_pct: Option<Option<f64>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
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

/// Parse a rules document (YAML, which includes JSON) and check what the types can't.
pub fn parse(text: &str) -> Result<Document, RulesError> {
    let doc: Document = serde_saphyr::from_str(text).map_err(|e| RulesError::Parse(e.to_string()))?;
    let problems = validate(&doc);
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
                if f.kind == FailKind::Truncate && f.after_bytes.is_none() {
                    out.push(format!("{at}: fail.kind truncate needs after_bytes"));
                }
                if f.kind == FailKind::SlowBody && f.bytes_per_sec.unwrap_or(0) == 0 {
                    out.push(format!("{at}: fail.kind slow_body needs bytes_per_sec > 0"));
                }
            }
            Action::Pass(false) => out.push(format!("{at}: pass must be true")),
            // Refused, not ignored: a proxy sees requests, not packets, so it can't drop a share of them.
            Action::Throttle(t) if t.loss_pct.is_some() => {
                out.push(format!("{at}: throttle.loss_pct is not implemented (packet loss needs packets); use fail with limits.probability"));
            }
            Action::Throttle(t) if t.down_kbps == Some(0) || t.up_kbps == Some(0) => {
                out.push(format!("{at}: throttle down_kbps and up_kbps must be at least 1"));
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

/// Milliseconds to move `len` bytes at `kbps` kilobits a second (1 kbps = 1 bit per millisecond).
pub fn transfer_ms(len: usize, kbps: u64) -> u64 {
    (len as u64).saturating_mul(8).div_ceil(kbps.max(1))
}

/// `kbps` kilobits a second as bytes a second.
pub fn kbps_to_bytes_per_sec(kbps: u64) -> u64 {
    kbps.saturating_mul(125) // 1000 bits / 8
}

/// A field that is present (even as `null`) deserializes to `Some`, so its presence can be refused.
fn present<'de, D: serde::Deserializer<'de>, T: serde::Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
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

/// `*.example.com` matches subdomains only; anything else matches exactly. Case-insensitive.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (pattern, host) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match pattern.strip_prefix("*.") {
        Some(base) => host.ends_with(&format!(".{base}")),
        None => pattern == host,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_present_loss_pct_keeps_its_value_and_null_is_still_present() {
        let t = |y: &str| serde_saphyr::from_str::<Throttle>(y).unwrap().loss_pct;
        assert_eq!(t("loss_pct: 5"), Some(Some(5.0)));
        assert_eq!(t("loss_pct: null"), Some(None));
        assert_eq!(t("latency_ms: 1"), None);
    }
}
