//! An armed rule as `GET .../rules` returns it: enough to show, copy and arm again. A rule can hold a credential in a
//! match or a customer's data in a fixture, and everyone with the control secret can read this (an AI agent's context
//! included), so what looks private, can't be checked or is large stays in the daemon, and `withheld` says where.

use serde::Serialize;
use serde_json::{Value, json};

use crate::capture::redact_value;
use crate::engine::RuleStatus;
use crate::rules::{Action, HeaderMatch, QueryMatch, Rule, secret_header};

/// The JSON a rule may return, bodies and rewrites together: a list of rules stays small enough to poll.
const CONTENT_MAX: usize = 16 * 1024;
const REDACTED: &str = "[redacted]";

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ArmedRule {
    #[serde(flatten)]
    pub status: RuleStatus,
    /// The rule as it was armed, except the values `withheld` points at. `body_file` is the path, never its contents.
    pub rule: Rule,
    /// JSON Pointers into `rule`: values replaced by a note, because they may be private, are text, or are too large.
    /// Arm the rule again only when this is empty.
    pub withheld: Vec<String>,
}

struct Shown<'a> {
    keys: &'a [String],
    budget: usize,
    withheld: Vec<String>,
}

impl Shown<'_> {
    fn private(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        secret_header(&name) || self.keys.iter().any(|k| name.contains(&k.to_ascii_lowercase()))
    }

    /// `at` ends in the header's or query field's own name.
    fn named<T>(&mut self, at: &str, name: &str, value: &mut T, redacted: T) {
        if self.private(name) {
            *value = redacted;
            self.withheld.push(format!("{at}/{}", name.replace('~', "~0").replace('/', "~1")));
        }
    }

    /// Text can't be checked for private values, as in body capture.
    fn text(&mut self, at: &str, text: &mut Option<String>) {
        if let Some(t) = text {
            *t = format!("[{} bytes of text, not returned]", t.len());
            self.withheld.push(at.into());
        }
    }

    fn json(&mut self, at: &str, value: &mut Value) {
        let size = value.to_string().len();
        if size > self.budget {
            *value = json!(format!("[{size} bytes of JSON, not returned]"));
            self.withheld.push(at.into());
            return;
        }
        self.budget -= size;
        let (safe, hit) = redact_value(value.take(), self.keys);
        *value = safe;
        if !hit.is_empty() {
            self.withheld.push(at.into());
        }
    }

    /// A value whose name is the JSON Pointer it is compared with, or written to.
    fn pointed(&mut self, at: &str, pointer: &str, value: &mut Value) {
        if self.private(pointer) {
            *value = json!(REDACTED);
            self.withheld.push(at.into());
        } else {
            self.json(at, value);
        }
    }
}

impl ArmedRule {
    /// `keys`: the session's redaction keys.
    pub fn new(status: RuleStatus, mut rule: Rule, keys: &[String]) -> Self {
        let mut s = Shown { keys, budget: CONTENT_MAX, withheld: Vec::new() };
        for (name, v) in &mut rule.matcher.headers {
            s.named("/match/headers", name, v, HeaderMatch::Equals(REDACTED.into()));
        }
        for (name, v) in &mut rule.matcher.query {
            if matches!(v, QueryMatch::Equals(_)) {
                s.named("/match/query", name, v, QueryMatch::Equals(REDACTED.into()));
            }
        }
        for (i, check) in rule.matcher.body.iter_mut().enumerate() {
            if let Some(v) = &mut check.equals {
                s.pointed(&format!("/match/body/{i}/equals"), &check.pointer, v);
            }
        }
        match &mut rule.action {
            Action::Respond(r) => {
                let answers = std::iter::once(("/respond".to_string(), &mut r.answer))
                    .chain(r.sequence.iter_mut().enumerate().map(|(i, a)| (format!("/respond/sequence/{i}"), a)));
                for (at, answer) in answers {
                    for (name, v) in &mut answer.headers {
                        s.named(&format!("{at}/headers"), name, v, REDACTED.into());
                    }
                    if let Some(v) = &mut answer.body {
                        s.json(&format!("{at}/body"), v);
                    }
                    s.text(&format!("{at}/body_text"), &mut answer.body_text);
                }
            }
            Action::Forward(f) => {
                if let Some(rw) = &mut f.rewrite {
                    for (name, v) in rw.headers.iter_mut().filter(|(_, v)| v.is_some()) {
                        s.named("/forward/rewrite/headers", name, v, Some(REDACTED.into()));
                    }
                    if let Some(v) = &mut rw.merge {
                        s.json("/forward/rewrite/merge", v);
                    }
                    for (i, set) in rw.set.iter_mut().enumerate() {
                        s.pointed(&format!("/forward/rewrite/set/{i}/value"), &set.pointer, &mut set.value);
                    }
                }
            }
            Action::Fail(f) => s.text("/fail/body_text", &mut f.body_text),
            Action::Throttle(_) | Action::Block(_) | Action::Pass(_) => {}
        }
        Self { status, rule, withheld: s.withheld }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn shown_with(rule: Value, keys: &[String]) -> Value {
        let status = RuleStatus { id: "r1".into(), arm: 1, matches: 0, hits: 0, remaining: None };
        json!(ArmedRule::new(status, serde_json::from_value(rule).unwrap(), keys))
    }

    fn shown(rule: Value) -> Value {
        shown_with(rule, &crate::capture::CaptureConfig::default().redact)
    }

    #[test]
    fn an_ordinary_rule_comes_back_whole_and_can_be_armed_again() {
        for rule in [
            json!({"id": "a", "description": "Bills fail once", "match": {"host": "api.example.test", "method": ["GET", "HEAD"], "path": "/bills/{id}", "query": {"page": "2", "token": {"present": true}}, "headers": {"accept": "application/json"}, "body": [{"pointer": "/n", "equals": 1}, {"pointer": "/password", "exists": true}]}, "respond": {"status": 503, "headers": {"retry-after": "1"}, "body": {"error": "down"}, "sequence": [{"status": 200, "body_file": "fixtures/bills.json"}]}, "limits": {"times": 1, "after": 0}}),
            json!({"match": {}, "forward": {"delay_ms": 5, "response_delay_ms": 0, "on_error": "fail", "rewrite": {"status": 500, "merge": {"a": null}, "set": [{"pointer": "/b", "value": []}], "headers": {"x-a": "1", "set-cookie": null}, "only_status": [200]}}, "limits": {"after": 0}}),
            json!({"match": {}, "fail": {"kind": "reset"}, "limits": {"after": 0}}),
        ] {
            let v = shown(rule.clone());
            assert_eq!((&v["rule"], &v["withheld"]), (&rule, &json!([])));
            assert_eq!(v["id"], "r1", "beside the counts, as before");
        }
    }

    #[test]
    fn what_may_be_private_stays_and_is_pointed_at() {
        let v = shown(json!({
            "match": {
                "headers": {"Authorization": "PRIVATE", "X-Api-Key": {"regex": "PRIVATE"}, "x-email": "PRIVATE", "a/b~token": "PRIVATE", "accept": "kept"},
                "query": {"access_token": "PRIVATE", "page": "kept"},
                "body": [{"pointer": "/user/email", "equals": "PRIVATE"}, {"pointer": "/user", "equals": {"phone": "PRIVATE", "name": "kept"}}]
            },
            "respond": {
                "headers": {"set-cookie": "PRIVATE", "x-a": "kept"}, "body": {"items": [{"email": "PRIVATE", "id": "kept"}]}, "body_text": "PRIVATE",
                "sequence": [{"headers": {"set-cookie": "PRIVATE"}}, {"body": {"secret": "PRIVATE"}}, {"body_text": "PRIVATE"}]
            }
        }));
        assert_eq!(v["withheld"], json!([
            "/match/headers/Authorization", "/match/headers/X-Api-Key", "/match/headers/a~1b~0token", "/match/headers/x-email", "/match/query/access_token",
            "/match/body/0/equals", "/match/body/1/equals", "/respond/headers/set-cookie", "/respond/body", "/respond/body_text",
            "/respond/sequence/0/headers/set-cookie", "/respond/sequence/1/body", "/respond/sequence/2/body_text"
        ]));
        for at in v["withheld"].as_array().unwrap() {
            assert!(v["rule"].pointer(at.as_str().unwrap()).is_some(), "{at} points at something");
        }
        assert!(!v.to_string().contains("PRIVATE"), "{v}");
        assert_eq!(v.to_string().matches("kept").count(), 5, "the rest is there: {v}");
        assert_eq!(v["rule"]["respond"]["body_text"], "[7 bytes of text, not returned]");

        let v = shown(json!({"match": {}, "forward": {"rewrite": {"headers": {"cookie": "PRIVATE"}, "merge": {"card": "PRIVATE"}, "set": [{"pointer": "/token", "value": "PRIVATE"}, {"pointer": "/a", "value": {"iban": "PRIVATE"}}]}}}));
        assert_eq!(v["withheld"], json!(["/forward/rewrite/headers/cookie", "/forward/rewrite/merge", "/forward/rewrite/set/0/value", "/forward/rewrite/set/1/value"]));
        assert!(!v.to_string().contains("PRIVATE"), "{v}");

        let v = shown(json!({"match": {}, "fail": {"kind": "malformed", "body_text": "PRIVATE"}}));
        assert_eq!(v["withheld"], json!(["/fail/body_text"]));
        assert!(!v.to_string().contains("PRIVATE"), "{v}");

        let v = shown_with(json!({"match": {"headers": {"x-meter": "PRIVATE"}}, "respond": {"body": {"meter_no": "PRIVATE"}}}), &["Meter".into()]);
        assert_eq!(v["withheld"], json!(["/match/headers/x-meter", "/respond/body"]), "the session's own keys");
        assert!(!v.to_string().contains("PRIVATE"), "{v}");
    }

    #[test]
    fn a_rules_json_is_returned_up_to_a_total() {
        let half = json!("x".repeat(CONTENT_MAX / 2 - 2)); // and its quotes
        let v = shown(json!({"match": {}, "respond": {"body": half, "sequence": [{"body": half}, {"body": 7}]}}));
        assert_eq!(v["withheld"], json!(["/respond/sequence/1/body"]), "two halves fit exactly, then nothing does");
        assert_eq!(v["rule"]["respond"]["sequence"][1]["body"], "[1 bytes of JSON, not returned]");
    }
}
