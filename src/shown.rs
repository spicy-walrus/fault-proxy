//! An armed rule as `GET .../rules` returns it: enough to show, copy and arm again. A rule can hold a credential in a
//! match or a customer's data in a fixture, and everyone with the control secret can read this, so what looks private
//! by its name, can't be checked or is large stays in the daemon, and `withheld` says where.

use serde::Serialize;
use serde_json::{Value, json};

use crate::capture::{REDACTED, redact_value};
use crate::engine::RuleStatus;
use crate::rules::{Action, HeaderMatch, QueryMatch, Rule, secret_field, secret_header};

/// The bytes of rules one reply holds, as JSON and all its rules together: it stays small enough to poll.
const REPLY_MAX: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ArmedRule {
    #[serde(flatten)]
    pub status: RuleStatus,
    /// The rule as it was armed, except the values `withheld` points at. `body_file` is the path, never its contents.
    /// Absent when it is too large for this reply (`withheld` is then `[""]`, the whole rule).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<Rule>,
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
    /// Whether `name` holds one of the session's redaction keys.
    fn chosen(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.keys.iter().any(|k| name.contains(&k.to_ascii_lowercase()))
    }

    /// `at` ends in the header's or query field's own name.
    fn named<T>(&mut self, at: &str, name: &str, value: &mut T, redacted: T) {
        if secret_header(name) || self.chosen(name) {
            *value = redacted;
            self.withheld.push(format!("{at}/{}", name.replace('~', "~0").replace('/', "~1")));
        }
    }

    /// Text can't be checked for private values, as in body capture.
    fn text(&mut self, at: &str, text: &mut String) {
        *text = format!("[{} bytes of text, not returned]", text.len());
        self.withheld.push(at.into());
    }

    fn json(&mut self, at: &str, value: &mut Value) {
        if let Value::String(text) = value {
            return self.text(at, text); // text, whichever field it was written in
        }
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
        if self.chosen(pointer) || pointer.split('/').any(secret_field) {
            *value = json!(REDACTED);
            self.withheld.push(at.into());
        } else {
            self.json(at, value);
        }
    }
}

/// The rules of one reply. `redact`: the session's redaction keys.
pub fn rules(rules: Vec<(RuleStatus, Rule)>, redact: &[String]) -> Vec<ArmedRule> {
    let mut left = REPLY_MAX;
    rules.into_iter().map(|(status, rule)| ArmedRule::new(status, rule, redact, &mut left)).collect()
}

impl ArmedRule {
    fn new(status: RuleStatus, mut rule: Rule, keys: &[String], left: &mut usize) -> Self {
        let mut s = Shown { keys, budget: *left, withheld: Vec::new() };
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
                    if let Some(t) = &mut answer.body_text {
                        s.text(&format!("{at}/body_text"), t);
                    }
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
                    for (i, check) in rw.only_if.iter_mut().enumerate() {
                        if let Some(v) = &mut check.equals {
                            s.pointed(&format!("/forward/rewrite/only_if/{i}/equals"), &check.pointer, v);
                        }
                    }
                    for (i, set) in rw.set.iter_mut().enumerate() {
                        s.pointed(&format!("/forward/rewrite/set/{i}/value"), &set.pointer, &mut set.value);
                    }
                }
            }
            Action::Fail(f) => {
                if let Some(t) = &mut f.body_text {
                    s.text("/fail/body_text", t);
                }
            }
            Action::Throttle(_) | Action::Block(_) | Action::Pass(_) => {}
        }
        // Everything else counts too: a header value, a description or a pattern can be as large as a body.
        let size = json!(rule).to_string().len();
        if size > *left {
            return Self { status, rule: None, withheld: vec![String::new()] };
        }
        *left -= size;
        Self { status, rule: Some(rule), withheld: s.withheld }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn listed(armed: Vec<Value>, redact: &[&str]) -> Vec<Value> {
        let status = |id: usize| RuleStatus { id: format!("r{id}"), arm: 1, matches: 0, hits: 0, remaining: None, says: String::new(), by: None, agent: false, spent: false, real_after: false, if_undone: None };
        let armed = armed.into_iter().enumerate().map(|(i, r)| (status(i + 1), serde_json::from_value(r).unwrap())).collect();
        let redact = crate::capture::redact_keys(&redact.iter().map(|k| k.to_string()).collect::<Vec<_>>());
        rules(armed, &redact).into_iter().map(|r| json!(r)).collect()
    }

    fn shown(rule: Value) -> Value {
        listed(vec![rule], &[]).remove(0)
    }

    /// Every place a rule can hold a value under a name: the pointer `withheld` gives for it, and the rule.
    fn places(name: &str, v: &str) -> Vec<(String, Value)> {
        let nested = json!({"data": [{name: v}]});
        let rewrite = |rw: Value| json!({"match": {}, "forward": {"rewrite": rw}});
        vec![
            (format!("/match/headers/{name}"), json!({"match": {"headers": {name: v}}, "block": {}})),
            (format!("/match/headers/{name}"), json!({"match": {"headers": {name: {"regex": v}}}, "block": {}})),
            (format!("/match/query/{name}"), json!({"match": {"query": {name: v}}, "block": {}})),
            ("/match/body/0/equals".into(), json!({"match": {"body": [{"pointer": format!("/{name}"), "equals": [v]}]}, "block": {}})),
            ("/match/body/0/equals".into(), json!({"match": {"body": [{"pointer": "/user", "equals": nested}]}, "block": {}})),
            (format!("/respond/headers/{name}"), json!({"match": {}, "respond": {"headers": {name: v}}})),
            ("/respond/body".into(), json!({"match": {}, "respond": {"body": nested}})),
            (format!("/respond/sequence/0/headers/{name}"), json!({"match": {}, "respond": {"sequence": [{"headers": {name: v}}]}})),
            ("/respond/sequence/0/body".into(), json!({"match": {}, "respond": {"sequence": [{"body": nested}]}})),
            (format!("/forward/rewrite/headers/{name}"), rewrite(json!({"headers": {name: v}}))),
            ("/forward/rewrite/merge".into(), rewrite(json!({"merge": nested}))),
            ("/forward/rewrite/only_if/0/equals".into(), rewrite(json!({"only_if": [{"pointer": "/user", "equals": nested}]}))),
            ("/forward/rewrite/set/0/value".into(), rewrite(json!({"set": [{"pointer": format!("/{name}"), "value": [v]}]}))),
            ("/forward/rewrite/set/0/value".into(), rewrite(json!({"set": [{"pointer": "/user", "value": nested}]}))),
        ]
    }

    #[test]
    fn a_secret_name_is_withheld_wherever_it_is_written() {
        for name in ["Authorization", "api_key", "apiKey", "private_key", "oauth", "accessToken", "client_secret", "password", "Pass-Word", "pass_word", "passWord", "passwd", "passcode", "pwd", "x-otp", "session_id", "Set-Cookie", "signature", "credentials", "jwt", "csrf", "bearer", "email", "Meter_No"] {
            for (at, rule) in places(name, "PRIVATE") {
                let v = listed(vec![rule], &["meter"]).remove(0);
                assert_eq!(v["withheld"], json!([at]), "{name}: {v}");
                assert!(!v.to_string().contains("PRIVATE"), "{name}: {v}");
                assert!(v["rule"].pointer(&at).is_some(), "{at} points at something: {v}");
            }
        }
        for (at, rule) in places("note", "kept") {
            let v = shown(rule);
            assert_eq!(v["withheld"], json!([]), "{at}: {v}");
            assert!(v.to_string().contains("kept"), "{at}: {v}");
        }
    }

    #[test]
    fn an_ordinary_json_name_that_holds_a_secret_word_is_returned() {
        for name in ["author", "authority", "keyboard", "monkey", "keyword", "keywords", "hotpink", "tokenized_name", "secretary", "key", "sort_key", "primary_key"] {
            for (at, rule) in places(name, "kept") {
                let v = shown(rule);
                // Headers and query fields keep the broad match: a harmless one masked costs little there.
                let broad = (at.contains("/headers/") || at.contains("/query/")).then_some(at);
                assert_eq!(v["withheld"], json!(broad.iter().collect::<Vec<_>>()), "{name}: {v}");
                assert_eq!(v.to_string().contains("kept"), broad.is_none(), "{name}: {v}");
            }
        }
    }

    #[test]
    fn text_is_withheld_whichever_field_it_is_in() {
        for text in ["token=PRIVATE", r#"{"password":"PRIVATE"}"#] {
            for (at, rule) in [
                ("/match/body/0/equals", json!({"match": {"body": [{"pointer": "", "equals": text}]}, "block": {}})),
                ("/respond/body", json!({"match": {}, "respond": {"body": text}})),
                ("/respond/body_text", json!({"match": {}, "respond": {"body_text": text}})),
                ("/respond/sequence/0/body", json!({"match": {}, "respond": {"sequence": [{"body": text}]}})),
                ("/respond/sequence/0/body_text", json!({"match": {}, "respond": {"sequence": [{"body_text": text}]}})),
                ("/forward/rewrite/merge", json!({"match": {}, "forward": {"rewrite": {"merge": text}}})),
                ("/forward/rewrite/set/0/value", json!({"match": {}, "forward": {"rewrite": {"set": [{"pointer": "", "value": text}]}}})),
                ("/fail/body_text", json!({"match": {}, "fail": {"kind": "malformed", "body_text": text}})),
            ] {
                let v = shown(rule);
                assert_eq!(v["withheld"], json!([at]), "{v}");
                assert_eq!(v["rule"].pointer(at).unwrap(), &json!(format!("[{} bytes of text, not returned]", text.len())));
                assert!(!v.to_string().contains("PRIVATE"), "{v}");
            }
        }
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
    fn several_values_in_one_rule_are_each_pointed_at() {
        let v = shown(json!({
            "match": {"headers": {"a/b~token": "PRIVATE", "accept": "kept"}, "query": {"access_token": "PRIVATE", "page": "kept"}},
            "respond": {"body": {"items": [{"email": "PRIVATE", "id": "kept"}]}, "sequence": [{"status": 200}, {"body_text": "PRIVATE"}]}
        }));
        assert_eq!(v["withheld"], json!(["/match/headers/a~1b~0token", "/match/query/access_token", "/respond/body", "/respond/sequence/1/body_text"]));
        assert!(!v.to_string().contains("PRIVATE"), "{v}");
        assert_eq!(v.to_string().matches("kept").count(), 3, "the rest is there: {v}");
    }

    #[test]
    fn one_reply_has_one_size_limit_and_everything_counts() {
        let size = |r: &Value| json!(serde_json::from_value::<Rule>(r.clone()).unwrap()).to_string().len();
        let filled = |make: &dyn Fn(String) -> Value, total: usize| make("x".repeat(total - size(&make(String::new()))));
        let wide = |s: String| json!({"match": {}, "respond": {"body": {"a": s}}});
        let half = filled(&wide, REPLY_MAX / 2);
        let v = listed(vec![half.clone(), half.clone(), json!({"match": {}, "block": {}})], &[]);
        assert_eq!((&v[0]["withheld"], &v[1]["withheld"]), (&json!([]), &json!([])), "two halves fit exactly");
        assert_eq!((v[2].get("rule"), &v[2]["withheld"], &v[2]["id"]), (None, &json!([""]), &json!("r3")), "then nothing does, and it is still listed");

        // A body too large alone leaves the rest of its rule, and room for the next one.
        let v = listed(vec![json!({"match": {"path": "/big"}, "respond": {"status": 503, "body": ["x".repeat(REPLY_MAX)]}}), half], &[]);
        assert_eq!((&v[0]["withheld"], &v[0]["rule"]["match"]["path"], &v[0]["rule"]["respond"]["status"]), (&json!(["/respond/body"]), &json!("/big"), &json!(503)));
        assert_eq!(v[0]["rule"]["respond"]["body"], format!("[{} bytes of JSON, not returned]", REPLY_MAX + 4));
        assert_eq!(v[1]["withheld"], json!([]));

        // Bodies of one rule share the room: the second doesn't fit, a small one after it does.
        let long = "x".repeat(REPLY_MAX * 6 / 10);
        let v = shown(json!({"match": {}, "respond": {"sequence": [{"body": [long]}, {"body": [long]}, {"body": [1]}]}}));
        assert_eq!((&v["withheld"], &v["rule"]["respond"]["sequence"][2]["body"]), (&json!(["/respond/sequence/1/body"]), &json!([1])));
        // A body of exactly the limit is not too large itself, but its rule then is.
        assert_eq!(shown(json!({"match": {}, "respond": {"body": ["x".repeat(REPLY_MAX - 4)]}}))["withheld"], json!([""]));
        assert_eq!(REPLY_MAX, 65_536, "64 KB, as documented");

        for (what, make) in [
            ("a description", &(|s| json!({"description": s, "match": {}, "block": {}})) as &dyn Fn(String) -> Value),
            ("a header value", &|s| json!({"match": {}, "respond": {"headers": {"x-a": s}}})),
            ("a pattern", &|s| json!({"match": {"path_regex": s}, "block": {}})),
        ] {
            assert_eq!(shown(filled(make, REPLY_MAX))["withheld"], json!([]), "{what} that just fits");
            let v = shown(filled(make, REPLY_MAX + 1));
            assert_eq!((v.get("rule"), &v["withheld"]), (None, &json!([""])), "{what} one byte over");
        }
    }
}
