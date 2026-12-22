//! "Change this answer": a rule that gives the app an edited version of an answer it already got, once.
//!
//! The edit is made on the copy body capture keeps, whose private values are masked. A read gets the next real answer
//! with only the edited places changed, so what was masked stays real. A write is answered here instead of being sent
//! again, and then the whole copy is served: nothing masked may be left in it.

use serde_json::{Map, Value, json};

use crate::capture::{Captured, REDACTED};
use crate::flows::Flow;
use crate::rules::{Action, Answer, Forward, Limits, Match, Methods, PointerSet, Respond, Rewrite, Rule};

/// The rule for `flow`, answering with `body` (an edited copy of `kept`) and `status` where given. `Err`: what the
/// person can do about it. `once`: for the next request of this kind only; otherwise a rule to keep.
pub fn rule(flow: &Flow, kept: Option<&Captured>, body: Option<Value>, status: Option<u16>, once: bool) -> Result<Rule, String> {
    let (Some(method), Some(path), Some(was)) = (&flow.method, &flow.path, flow.status) else {
        return Err("this flow has no answer to change: it was not decrypted, or nothing was answered".into());
    };
    let action = if crate::engine::is_write(method) {
        let body = body.or_else(|| kept.map(|k| k.body.clone()));
        no_mask(body.iter().map(|b| (String::new(), b)))?;
        Action::Respond(Respond { answer: Answer { status: Some(status.unwrap_or(was)), body, ..Default::default() }, sequence: Vec::new() })
    } else if !matches!(flow.outcome.as_str(), "forwarded" | "rerouted" | "throttled") {
        return Err(format!("the API didn't give this answer (it reads {}): change one that it did", flow.outcome));
    } else {
        let mut edit = Edit::default();
        if let (Some(new), Some(kept)) = (&body, kept) {
            edit.compare(&mut Vec::new(), &kept.body, new, true);
        }
        let status = status.filter(|s| *s != was);
        if edit.set.is_empty() && edit.merge.is_none() && status.is_none() {
            return Err("nothing was changed".into());
        }
        no_mask(edit.set.iter().map(|s| (s.pointer.clone(), &s.value)))?;
        let rewrite = Rewrite { status, merge: edit.merge, set: edit.set, headers: Default::default(), only_status: vec![was] };
        Action::Forward(Forward { to: flow.to.clone(), rewrite: Some(rewrite), ..Default::default() })
    };
    let path = if once { path.clone() } else { crate::har::share_path(path) };
    // `{x}` and `*` mean something in `path`: a real path that holds them is matched as a pattern that doesn't.
    let literal = once && path.contains(['{', '*']);
    let matcher = Match {
        host: Some(flow.host.clone()),
        method: Some(Methods::One(method.clone())),
        path: (!literal).then(|| path.clone()),
        path_regex: literal.then(|| regex::escape(&path)),
        ..Default::default()
    };
    let limits = Limits { times: once.then_some(1), ..Default::default() };
    Ok(Rule { id: Some(format!("change-flow-{}", flow.id)), description: None, matcher, action, limits })
}

/// An edit as a `rewrite`: the merge comes first, then the sets.
#[derive(Default)]
struct Edit {
    merge: Option<Value>,
    set: Vec<PointerSet>,
}

impl Edit {
    /// `mergeable`: only objects lead here, so a merge patch can add and remove keys. It can't reach into a list: an
    /// object there whose keys changed is set as a whole.
    fn compare(&mut self, at: &mut Vec<String>, old: &Value, new: &Value, mergeable: bool) {
        match (old, new) {
            _ if old == new => {}
            (Value::Object(o), Value::Object(n)) if mergeable || o.keys().eq(n.keys()) => {
                for key in o.keys().filter(|k| !n.contains_key(*k)) {
                    self.patch(at, key, Value::Null);
                }
                for (key, value) in n {
                    at.push(key.clone());
                    match o.get(key) {
                        Some(old) => self.compare(at, old, value, mergeable),
                        None => {
                            // Added by the merge, then given its value: a merge patch can't carry a null.
                            at.pop();
                            self.patch(at, key, json!(true));
                            at.push(key.clone());
                            self.set(at, value);
                        }
                    }
                    at.pop();
                }
            }
            (Value::Array(o), Value::Array(n)) if o.len() == n.len() => {
                for (i, (old, new)) in o.iter().zip(n).enumerate() {
                    at.push(i.to_string());
                    self.compare(at, old, new, false);
                    at.pop();
                }
            }
            _ => self.set(at, new),
        }
    }

    fn set(&mut self, at: &[String], value: &Value) {
        self.set.push(PointerSet { pointer: pointer(at), value: value.clone() });
    }

    fn patch(&mut self, at: &[String], key: &str, value: Value) {
        let mut node = self.merge.get_or_insert_with(|| Value::Object(Map::new()));
        for step in at {
            node = &mut node[step.as_str()];
            if node.is_null() {
                *node = Value::Object(Map::new());
            }
        }
        node[key] = value;
    }
}

fn pointer(at: &[String]) -> String {
    at.iter().map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1"))).collect()
}

/// Refuses values that still hold a mask: served, it would pass for the real thing.
fn no_mask<'a>(values: impl Iterator<Item = (String, &'a Value)>) -> Result<(), String> {
    let mut masked = Vec::new();
    for (at, value) in values {
        find_masks(&at, value, &mut masked);
    }
    if masked.is_empty() {
        return Ok(());
    }
    let more = if masked.len() > 5 { format!(" and {} more", masked.len() - 5) } else { String::new() };
    masked.truncate(5);
    Err(format!("the change would send hidden values to the app as if they were real: fill in {}{more}", masked.join(", ")))
}

fn find_masks(at: &str, value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(s) if s == REDACTED => out.push(if at.is_empty() { "/".into() } else { at.into() }),
        Value::Object(o) => o.iter().for_each(|(k, v)| find_masks(&format!("{at}{}", pointer(std::slice::from_ref(k))), v, out)),
        Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| find_masks(&format!("{at}/{i}"), v, out)),
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::capture::{redact_keys, redact_value};

    fn flow(method: &str, path: &str) -> Flow {
        let mut log = crate::flows::FlowLog::default();
        let id = log.record(crate::flows::NewFlow { host: "api.example.test".into(), method: Some(method.into()), path: Some(path.into()), status: Some(200), outcome: "forwarded".into(), ..Default::default() }, std::time::Instant::now());
        log.get(id).unwrap()
    }

    fn masked(real: &Value) -> Value {
        redact_value(real.clone(), &redact_keys(&[])).0
    }

    /// What the app gets when `edit` is made on the kept copy of `real` and the API answers `next`.
    fn next_answer(real: &Value, next: &Value, edit: impl Fn(&mut Value)) -> Result<Value, String> {
        let f = flow("GET", "/bills");
        let kept = Captured { flow: f.id, host: f.host.clone(), method: "GET".into(), path: "/bills".into(), status: 200, body: masked(real), redacted: vec![] };
        let mut body = kept.body.clone();
        edit(&mut body);
        let made = rule(&f, Some(&kept), Some(body), None, true)?;
        assert_eq!(crate::rules::validate(&crate::rules::Document { version: 1, rules: vec![made.clone()], ..Default::default() }), Vec::<String>::new());
        let Action::Forward(Forward { rewrite: Some(rw), .. }) = made.action else { panic!("a read is forwarded") };
        assert!(!serde_json::to_string(&rw).unwrap().contains(REDACTED), "{rw:?}");
        Ok(serde_json::from_slice(&crate::proxy::rewrite_body(next.to_string().as_bytes(), &rw).unwrap()).unwrap())
    }

    #[test]
    fn a_read_gets_the_edit_and_what_was_hidden_stays_real() {
        let real = json!({"user": {"email": "real@example.test", "name": "Sam", "a/b~c": 1}, "bills": [{"id": 1, "due": 10, "card": "4111"}, {"id": 2, "due": 20, "card": "4222"}], "note": "n", "odd": null});
        let after = |edit: &dyn Fn(&mut Value)| {
            let mut want = real.clone();
            edit(&mut want);
            assert_eq!(next_answer(&real, &real, edit).unwrap(), want);
        };
        after(&|v| v["user"]["name"] = json!("Alex"));
        after(&|v| v["user"]["a/b~c"] = json!({"deep": [1]}));
        after(&|v| v["user"]["email"] = json!("typed@example.test"));
        after(&|v| v["bills"][1]["due"] = json!(-1));
        after(&|v| v["bills"] = json!([]));
        after(&|v| v["note"] = Value::Null);
        after(&|v| v["odd"] = json!("now set"));
        after(&|v| drop(v.as_object_mut().unwrap().remove("bills")));
        after(&|v| drop(v["user"].as_object_mut().unwrap().remove("name")));
        after(&|v| v["user"]["extra"] = json!({"a": null, "b": [null]}));
        after(&|v| *v = json!([1]));
        after(&|v| { v["user"]["name"] = json!(7); v["bills"][0]["due"] = json!(0); v["new"] = Value::Null; v.as_object_mut().unwrap().remove("note"); });
        // The rest of the next answer is the API's, not the kept copy's.
        let next = json!({"user": {"email": "new@example.test", "name": "Kim"}, "bills": [], "note": "later"});
        assert_eq!(next_answer(&real, &next, |v| v["note"] = json!("edited")).unwrap(), json!({"user": {"email": "new@example.test", "name": "Kim"}, "bills": [], "note": "edited"}));
        assert_eq!(next_answer(&real, &real, |_| {}).unwrap_err(), "nothing was changed");
    }

    #[test]
    fn a_change_that_would_serve_a_mask_is_refused_and_says_where() {
        let real = json!({"bills": [{"id": 1, "card": "4111"}, {"id": 2, "card": "4222"}], "plain": [{"a": 1}, {"a": 2}]});
        let refused = next_answer(&real, &real, |v| drop(v["bills"].as_array_mut().unwrap().pop())).unwrap_err();
        assert!(refused.contains("fill in /bills/0/card"), "{refused}");
        let refused = next_answer(&real, &real, |v| drop(v["bills"][1].as_object_mut().unwrap().remove("id"))).unwrap_err();
        assert!(refused.contains("fill in /bills/1/card"), "{refused}");
        assert_eq!(next_answer(&real, &real, |v| drop(v["plain"].as_array_mut().unwrap().remove(0))).unwrap()["plain"], json!([{"a": 2}]), "nothing hidden in this one");
        assert_eq!(next_answer(&real, &real, |v| drop(v["plain"][0].as_object_mut().unwrap().remove("a"))).unwrap()["plain"], json!([{}, {"a": 2}]));
        let many = json!({"list": (0..7).map(|i| json!({"card": i})).collect::<Vec<_>>()});
        let refused = next_answer(&many, &many, |v| drop(v["list"].as_array_mut().unwrap().pop())).unwrap_err();
        assert!(refused.ends_with("/list/4/card and 1 more"), "{refused}");
    }

    #[test]
    fn a_write_is_answered_here_with_the_whole_copy() {
        let f = flow("POST", "/orders");
        let kept = |body| Captured { flow: f.id, host: f.host.clone(), method: "POST".into(), path: "/orders".into(), status: 200, body, redacted: vec![] };
        let answer = |r: Rule| match r.action {
            Action::Respond(r) => (r.answer.status, r.answer.body),
            other => panic!("a write must not be sent again: {other:?}"),
        };
        let plain = kept(json!({"ok": true}));
        assert_eq!(answer(rule(&f, Some(&plain), Some(json!({"ok": false})), None, true).unwrap()), (Some(200), Some(json!({"ok": false}))));
        assert_eq!(answer(rule(&f, Some(&plain), None, Some(500), true).unwrap()), (Some(500), Some(json!({"ok": true}))));
        assert_eq!(answer(rule(&f, None, None, Some(500), true).unwrap()), (Some(500), None), "without a copy, the status alone");
        let hidden = kept(json!({"card": REDACTED}));
        assert!(rule(&f, Some(&hidden), None, Some(500), true).unwrap_err().contains("fill in /card"));
        assert!(rule(&f, Some(&hidden), Some(json!(REDACTED)), None, true).unwrap_err().ends_with("fill in /"));
        assert!(rule(&f, Some(&hidden), Some(json!({"card": "typed"})), None, true).is_ok());
    }

    #[test]
    fn it_matches_that_request_once_or_its_kind_for_good() {
        let f = Flow { to: Some("http://localhost:3000".into()), ..flow("GET", "/accounts/123456/bills") };
        let once = rule(&f, None, None, Some(500), true).unwrap();
        assert_eq!((once.id.as_deref(), once.limits.times), (Some("change-flow-1"), Some(1)));
        assert_eq!(json!(once.matcher), json!({"host": "api.example.test", "method": "GET", "path": "/accounts/123456/bills"}));
        let Action::Forward(fw) = once.action else { panic!("a read") };
        assert_eq!(fw.to.as_deref(), Some("http://localhost:3000"), "where the answer came from");
        assert_eq!(fw.rewrite.map(|r| (r.status, r.only_status)), Some((Some(500), vec![200])));
        let kept = rule(&f, None, None, Some(500), false).unwrap();
        assert_eq!((kept.matcher.path.as_deref(), kept.limits.times), (Some("/accounts/{id}/bills"), None));

        let odd = rule(&flow("GET", "/a/{x}/*.json"), None, None, Some(500), true).unwrap();
        assert_eq!((odd.matcher.path, odd.matcher.path_regex.as_deref()), (None, Some(r"/a/\{x\}/\*\.json")), "taken literally");
        assert_eq!(rule(&f, None, None, Some(200), true).unwrap_err(), "nothing was changed");
        assert!(rule(&Flow { status: None, ..f.clone() }, None, None, Some(500), true).unwrap_err().contains("no answer to change"));
        for outcome in ["served", "rewritten", "upstream-error", "failed:truncate", "throttled-pending"] {
            assert!(rule(&Flow { outcome: outcome.into(), ..f.clone() }, None, None, Some(500), true).unwrap_err().contains(outcome));
        }
        assert!(rule(&Flow { outcome: "blocked".into(), ..flow("POST", "/orders") }, None, None, Some(201), true).is_ok(), "a write needs no real answer");
        assert!(rule(&Flow { method: None, ..f }, None, None, Some(500), true).is_err());
    }
}
