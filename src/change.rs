//! "Change this answer": a rule that gives the app an edited version of an answer it already got, once.
//!
//! The edit is made on the copy body capture keeps, whose private values are masked. A read gets the next real answer
//! with only the edited places changed, so what was masked stays real. A write is answered here instead of being sent
//! again, and then the whole copy is served: nothing masked may be left in it.

use std::collections::HashMap;

use serde_json::{Map, Number, Value, json};

use crate::capture::{Captured, REDACTED};
use crate::flows::Flow;
use crate::rules::{Action, Answer, BodyCheck, Forward, Limits, Match, Methods, PointerSet, Respond, Rewrite, Rule};

/// How the id of an armed change starts when its caller gave none.
pub const UNNAMED: &str = "change-flow-";

/// The rule for `flow`, answering with `body` (an edited copy of `kept`) and `status` where given. `Err`: what the
/// person can do about it. `armed`: for the next request like it; otherwise a rule to keep.
pub fn rule(flow: &Flow, kept: Option<&Captured>, body: Option<Value>, status: Option<u16>, armed: bool) -> Result<Rule, String> {
    let (Some(method), Some(path), Some(was)) = (&flow.method, &flow.path, flow.status) else {
        return Err("this flow has no answer to change: it was not decrypted, or nothing was answered".into());
    };
    let kept = kept.map(|k| k.body.value());
    let body = body.map(|b| match &kept {
        Some(k) => exact(b, Some(k), &large_numbers(k)),
        None => b,
    });
    let mut times = armed.then_some(1);
    let action = if crate::engine::is_write(method) {
        // Asked for an error alone: the answer of a success is none, and it may hide values.
        let body = body.or_else(|| if status.is_some_and(|s| s >= 400) { Some(json!({})) } else { kept });
        no_mask(body.iter().map(|b| (String::new(), b)))?;
        let status = status.unwrap_or(was);
        if status >= 400 {
            times = None; // an app may retry after an error, and that would be a real write
        }
        Action::Respond(Respond { answer: Answer { status: Some(status), body, ..Default::default() }, sequence: Vec::new() })
    } else if !matches!(flow.outcome.as_str(), "forwarded" | "rerouted" | "throttled") {
        return Err(format!("the API didn't give this answer (it reads {}): change one that it did", flow.outcome));
    } else {
        let mut edit = Edit::default();
        if let (Some(new), Some(kept)) = (&body, &kept) {
            edit.compare(&mut Vec::new(), kept, new, false)?;
        }
        let status = status.filter(|s| *s != was);
        if edit.set.is_empty() && edit.merge.is_none() && status.is_none() {
            return Err("nothing was changed".into());
        }
        no_mask(edit.set.iter().map(|s| (s.pointer.clone(), &s.value)))?;
        // A rule to keep is for other answers too: it goes by position.
        let only_if = if armed { edit.only_if } else { Vec::new() };
        let rewrite = Rewrite { status, merge: edit.merge, set: edit.set, headers: Default::default(), only_status: vec![was], only_if };
        Action::Forward(Forward { to: flow.to.clone(), rewrite: Some(rewrite), ..Default::default() })
    };
    // One to keep is for any id.
    let any_id = |segment: &str| !armed && crate::har::share_path(segment) != segment;
    let path_regex = literal(path, any_id);
    let matcher = Match {
        host: Some(flow.host.clone()),
        method: Some(Methods::One(method.clone())),
        path: path_regex.is_none().then(|| if armed { path.clone() } else { crate::har::share_path(path) }),
        path_regex,
        ..Default::default()
    };
    // Another id, so that both can be armed, and a kept rule never passes for a change.
    let id = if armed { UNNAMED } else { "from-flow-" };
    Ok(Rule { id: Some(format!("{id}{}", flow.id)), description: None, matcher, action, limits: Limits { times, ..Default::default() } })
}

/// The pattern for a real path that holds `{x}` or `*`, which mean something in a rule's `path`. A segment that is `any` matches
/// whatever is there.
pub fn literal(path: &str, any: impl Fn(&str) -> bool) -> Option<String> {
    let pattern = |segment: &str| if any(segment) { "[^/]+".into() } else { regex::escape(segment) };
    path.contains(['{', '*']).then(|| path.split('/').map(pattern).collect::<Vec<_>>().join("/"))
}

/// Equal, numbers by their value: an editor in JavaScript reads 10.0 as 10, and rounds an integer past 2^53.
fn alike(a: &Value, b: &Value) -> bool {
    crate::rules::alike(a, b, &|a, b| a == b || a.as_f64() == b.as_f64())
}

/// The integers in `v` that such an editor rounds, by what they are rounded to. None: two of them, so there's no telling.
fn large_numbers(v: &Value) -> HashMap<u64, Option<Number>> {
    fn walk(v: &Value, out: &mut HashMap<u64, Option<Number>>) {
        match v {
            Value::Number(n) if n.as_f64().is_some_and(|f| f.abs() >= 9_007_199_254_740_992.0) => {
                let same = out.entry(n.as_f64().unwrap_or_default().to_bits()).or_insert_with(|| Some(n.clone()));
                if same.as_ref() != Some(n) {
                    *same = None;
                }
            }
            Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            Value::Object(o) => o.values().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = HashMap::new();
    walk(v, &mut out);
    out
}

/// `new` with the numbers nobody edited as they were: at the same place in `old`, or moved with a list's items.
fn exact(new: Value, old: Option<&Value>, large: &HashMap<u64, Option<Number>>) -> Value {
    match new {
        Value::Number(n) => match old {
            Some(old) if alike(old, &Value::Number(n.clone())) => old.clone(),
            _ => Value::Number(n.as_f64().and_then(|f| large.get(&f.to_bits())?.clone()).unwrap_or(n)),
        },
        Value::Array(a) => a.into_iter().enumerate().map(|(i, v)| exact(v, old.and_then(|o| o.get(i)), large)).collect(),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, v)| { let was = old.and_then(|o| o.get(&k)); (k, exact(v, was, large)) }).collect()),
        other => other,
    }
}

/// An edit as a `rewrite`: the merge comes first, then the sets, and neither unless the answer is still like the copy.
#[derive(Default)]
struct Edit {
    merge: Option<Value>,
    set: Vec<PointerSet>,
    only_if: Vec<BodyCheck>,
}

impl Edit {
    /// `in_list`: a list leads here. A merge patch can't reach into one, so an object there whose keys changed is set as a
    /// whole, and its item is already checked.
    fn compare(&mut self, at: &mut Vec<String>, old: &Value, new: &Value, in_list: bool) -> Result<(), String> {
        match (old, new) {
            _ if alike(old, new) => {}
            (Value::Object(o), Value::Object(n)) if !in_list || o.len() == n.len() && o.keys().all(|k| n.contains_key(k)) => {
                for key in o.keys().filter(|k| !n.contains_key(*k)) {
                    self.exists(at, key, true);
                    self.patch(at, key, Value::Null);
                }
                for (key, value) in n {
                    match o.get(key) {
                        Some(old) => within(at, key, |at| self.compare(at, old, value, in_list))?,
                        None => {
                            // A merge patch would make a parent that is gone, or is no object any more.
                            self.check(at, |c| (c.exists, c.object) = (Some(true), true));
                            // Added by the merge, then given its value: a merge patch can't carry a null.
                            self.patch(at, key, json!(true));
                            within(at, key, |at| self.set(at, value));
                        }
                    }
                }
            }
            (Value::Array(o), Value::Array(n)) if o.len() == n.len() => {
                if !in_list {
                    self.length(at, o.len());
                }
                for (i, (was, now)) in o.iter().zip(n).enumerate().filter(|(_, (was, now))| !alike(was, now)) {
                    if masked(was) && moved(o, n, i) {
                        return Err(format!("rows with hidden values can't be reordered or copied ({}/{i}): each would show another one's. If you only edited them, change one row at a time", pointer(at)));
                    }
                    within(at, &i.to_string(), |at| {
                        if !in_list {
                            self.unchanged(at, was);
                        }
                        self.compare(at, was, now, true)
                    })?;
                }
            }
            (Value::Array(_), Value::Array(n)) if !in_list && !n.is_empty() => {
                self.unchanged(at, old);
                self.set(at, new);
            }
            _ => self.set(at, new),
        }
        Ok(())
    }

    /// Requires everything the copy shows of `old` to be the same in the answer, what was edited too, and nothing more to be
    /// there: it may be all that tells two rows apart.
    fn unchanged(&mut self, at: &mut Vec<String>, old: &Value) {
        match old {
            _ if !masked(old) => self.equals(at, old),
            Value::Object(o) => {
                self.check(at, |c| c.fields = Some(o.len()));
                o.iter().for_each(|(k, v)| within(at, k, |at| self.unchanged(at, v)));
            }
            Value::Array(a) => {
                self.length(at, a.len());
                a.iter().enumerate().for_each(|(i, v)| within(at, &i.to_string(), |at| self.unchanged(at, v)));
            }
            _ => self.check(at, |c| c.exists = Some(true)),
        }
    }

    fn set(&mut self, at: &[String], value: &Value) {
        self.set.push(PointerSet { pointer: pointer(at), value: value.clone() });
    }

    fn check(&mut self, at: &[String], what: impl FnOnce(&mut BodyCheck)) {
        let mut check = BodyCheck { pointer: pointer(at), ..Default::default() };
        what(&mut check);
        self.only_if.push(check);
    }

    fn equals(&mut self, at: &[String], value: &Value) {
        self.check(at, |c| c.equals = Some(value.clone()));
    }

    fn exists(&mut self, at: &mut Vec<String>, key: &str, exists: bool) {
        within(at, key, |at| self.check(at, |c| c.exists = Some(exists)));
    }

    fn length(&mut self, at: &mut Vec<String>, length: usize) {
        self.exists(at, &(length - 1).to_string(), true);
        self.exists(at, &length.to_string(), false);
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

fn within<T>(at: &mut Vec<String>, step: &str, f: impl FnOnce(&mut Vec<String>) -> T) -> T {
    at.push(step.into());
    let out = f(at);
    at.pop();
    out
}

fn pointer(at: &[String]) -> String {
    at.iter().map(|s| format!("/{}", s.replace('~', "~0").replace('/', "~1"))).collect()
}

/// Whether row `i`, which holds hidden values, now looks more like another row than like itself: they stay in their place,
/// so they would be shown with the other row's values. An edit may repeat a value of another row: that one must have
/// changed too, or nothing of this one be left, or this one be its copy.
fn moved(old: &[Value], new: &[Value], i: usize) -> bool {
    let (own, before, now) = (shared(&old[i], &new[i]), shared(&old[i], &old[i]), shared(&new[i], &new[i]));
    old.iter().zip(new).any(|(other, other_now)| {
        let same = shared(other, &new[i]);
        let copied = || before >= own + 2 && same == now;
        same > own && (own == 0 || !alike(other, other_now) || copied())
    })
}

/// How many values the copy shows are the same in both.
fn shared(a: &Value, b: &Value) -> usize {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => a.iter().filter_map(|(k, a)| Some(shared(a, b.get(k)?))).sum(),
        (Value::Array(a), Value::Array(b)) => a.iter().zip(b).map(|(a, b)| shared(a, b)).sum(),
        _ => usize::from(alike(a, b) && !masked(a)),
    }
}

fn masked(v: &Value) -> bool {
    let mut masks = Vec::new();
    find_masks("", v, &mut masks);
    !masks.is_empty()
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
        Value::String(s) if s.contains(REDACTED) => out.push(if at.is_empty() { "/".into() } else { at.into() }),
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
        let kept = Captured { flow: f.id, host: f.host.clone(), method: "GET".into(), path: "/bills".into(), status: 200, body: masked(real).into(), redacted: vec![] };
        let mut body = kept.body.value();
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
        after(&|v| drop(v.as_object_mut().unwrap().shift_remove("bills")));
        after(&|v| drop(v["user"].as_object_mut().unwrap().shift_remove("name")));
        after(&|v| v["user"]["extra"] = json!({"a": null, "b": [null]}));
        after(&|v| *v = json!([1]));
        after(&|v| { v["bills"][0]["due"] = json!(11); v["bills"][1]["due"] = json!(10); });
        after(&|v| v["bills"][0]["due"] = json!(20));
        after(&|v| { v["user"]["name"] = json!(7); v["bills"][0]["due"] = json!(0); v["new"] = Value::Null; v.as_object_mut().unwrap().shift_remove("note"); });
        // The rest of the next answer is the API's, not the kept copy's.
        let next = json!({"user": {"email": "new@example.test", "name": "Kim"}, "bills": [], "note": "later"});
        assert_eq!(next_answer(&real, &next, |v| v["note"] = json!("edited")).unwrap(), json!({"user": {"email": "new@example.test", "name": "Kim"}, "bills": [], "note": "edited"}));
        assert_eq!(next_answer(&real, &real, |_| {}).unwrap_err(), "nothing was changed");
    }

    #[test]
    fn a_new_field_needs_its_parent_and_none_of_its_neighbours() {
        let add = |real: Value, next: Value| {
            std::panic::catch_unwind(|| next_answer(&real, &next, |v| v["user"]["new"] = json!(true)).unwrap()["user"].clone()).ok()
        };
        for (was, now) in [(json!({"z": 1, "a": 2}), json!({"a": 2})), (json!({"a": 2, "z": 1}), json!({"a": 2})), (json!({"a": 2, "z": 1}), json!({"z": 1})), (json!({}), json!({"a": 1})), (json!({"a": 1}), json!({}))] {
            let mut want = now.clone();
            want["new"] = json!(true);
            assert_eq!(add(json!({"user": was}), json!({"user": now})), Some(want), "{was} then {now}");
        }
        // A merge patch would make an object of these.
        for next in [json!({}), json!({"user": null}), json!({"user": "gone"}), json!({"user": [1]})] {
            assert_eq!(add(json!({"user": {"a": 1}}), next.clone()), None, "{next}");
        }
    }

    #[test]
    fn a_change_that_would_serve_a_mask_is_refused_and_says_where() {
        let real = json!({"bills": [{"id": 1, "card": "4111"}, {"id": 2, "card": "4222"}], "plain": [{"a": 1}, {"a": 2}]});
        let refused = next_answer(&real, &real, |v| drop(v["bills"].as_array_mut().unwrap().pop())).unwrap_err();
        assert!(refused.contains("fill in /bills/0/card"), "{refused}");
        let refused = next_answer(&real, &real, |v| drop(v["bills"][1].as_object_mut().unwrap().shift_remove("id"))).unwrap_err();
        assert!(refused.contains("fill in /bills/1/card"), "{refused}");
        assert_eq!(next_answer(&real, &real, |v| drop(v["plain"].as_array_mut().unwrap().remove(0))).unwrap()["plain"], json!([{"a": 2}]), "nothing hidden in this one");
        assert_eq!(next_answer(&real, &real, |v| drop(v["plain"][0].as_object_mut().unwrap().shift_remove("a"))).unwrap()["plain"], json!([{}, {"a": 2}]));
        // The API's list has changed since: neither a new list nor an edited item goes over it.
        let grown = json!({"plain": [{"a": 0}, {"a": 1}, {"a": 2}]});
        let on_grown = |edit: &dyn Fn(&mut Value)| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| next_answer(&real, &grown, edit))).is_err();
        assert!(on_grown(&|v| drop(v["plain"].as_array_mut().unwrap().pop())) && on_grown(&|v| v["plain"][1]["a"] = json!(5)));
        assert_eq!(next_answer(&real, &grown, |v| v["plain"] = json!([])).unwrap()["plain"], json!([]), "an emptied list goes over any");
        // Hidden values stay in their row: the rest may not move without them, nor over them.
        let rows = json!({"rows": [{"id": 1, "n": "Ann", "x": 1, "email": "a"}, {"id": 2, "n": "Bob", "x": 1, "email": "b"}, {"id": 3, "n": "Cy", "x": 2, "email": "c"}]});
        for (edit, fine) in [
            ((|v| v.as_array_mut().unwrap().swap(0, 1)) as fn(&mut Value), false),
            (|v| { v.as_array_mut().unwrap().swap(0, 2); v[0]["x"] = json!(9); }, false),
            (|v| v[0] = v[2].clone(), false),
            (|v| v[0] = v[1].clone(), false), // the same x: something of its own is left
            (|v| v[0]["x"] = json!(2), true),
            (|v| { v[0]["n"] = json!("Cy"); v[0]["x"] = json!(2); }, true), // like the third row, but still its own id
            (|v| { v[0]["x"] = json!(5); v[1]["n"] = json!("Bo"); }, true),
            // Moved or copied, then edited further.
            (|v| { v.as_array_mut().unwrap().swap(0, 1); v[0]["n"] = json!("Zed"); }, false),
            (|v| { v[0] = v[2].clone(); v[0]["x"] = json!(9); }, false),
        ] {
            let got = next_answer(&rows, &rows, |v| edit(&mut v["rows"]));
            assert_eq!(got.as_ref().err().map(|e| e.contains("can't be reordered")), (!fine).then_some(true), "{got:?}");
        }
        // Three of five fields are the same in both.
        let alike = json!([{"a": 1, "b": 1, "c": 1, "n": "Ann", "id": 1, "email": "a"}, {"a": 1, "b": 1, "c": 1, "n": "Bob", "id": 2, "email": "b"}]);
        assert!(next_answer(&alike, &alike, |v| v[0] = v[1].clone()).is_err());
        // One field tells them apart: setting it is an edit like any other.
        let near = json!([{"n": "Ann", "x": 1, "email": "a"}, {"n": "Bob", "x": 1, "email": "b"}]);
        assert_eq!(next_answer(&near, &near, |v| v[0]["n"] = json!("Bob")).unwrap()[0], json!({"n": "Bob", "x": 1, "email": "a"}));
        let lists = json!([[1, "Ann", {"email": "a"}], [2, "Bob", {"email": "b"}]]);
        assert!(next_answer(&lists, &lists, |v| v.as_array_mut().unwrap().swap(0, 1)).is_err(), "rows that are lists");
        // Nothing hidden in the row: it may become any other.
        let open = json!([{"id": 1, "n": "Ann"}, {"id": 2, "n": "Bob"}, {"id": 3, "n": "Cy", "email": "c"}]);
        assert_eq!(next_answer(&open, &open, |v| v.as_array_mut().unwrap().swap(0, 1)).unwrap()[0], json!({"id": 2, "n": "Bob"}));
        assert!(next_answer(&open, &open, |v| { v[2]["id"] = json!(1); v[2]["n"] = json!("Ann"); }).is_err(), "Ann with Cy's email");
        let five = json!({"list": (0..6).map(|i| json!({"card": i})).collect::<Vec<_>>()});
        assert!(next_answer(&five, &five, |v| drop(v["list"].as_array_mut().unwrap().pop())).unwrap_err().ends_with("/list/4/card"), "five are named, and no more are left");
        let many = json!({"list": (0..7).map(|i| json!({"card": i})).collect::<Vec<_>>()});
        let refused = next_answer(&many, &many, |v| drop(v["list"].as_array_mut().unwrap().pop())).unwrap_err();
        assert!(refused.ends_with("/list/4/card and 1 more"), "{refused}");
    }

    #[test]
    fn an_items_checks_are_all_the_copy_shows_of_it() {
        let checks = |old: Value, new: Value| {
            let mut e = Edit::default();
            e.compare(&mut Vec::new(), &old, &new, false).unwrap();
            e.only_if.iter().map(|c| match (&c.equals, c.exists) {
                _ if c.fields.is_some() => format!("{} has {} fields", c.pointer, c.fields.unwrap()),
                (Some(v), _) => format!("{} = {v}", c.pointer),
                (_, Some(true)) => format!("{} is there", c.pointer),
                _ => format!("{} is not", c.pointer),
            }).collect::<Vec<_>>()
        };
        assert_eq!(checks(json!({"a": 1}), json!({"a": 2})), Vec::<String>::new(), "no list, nothing to mistake");
        assert_eq!(checks(json!([1, 2]), json!([1, 3])), ["/1 is there", "/2 is not", "/1 = 2"]);
        let sets = |old: Value, new: Value| {
            let mut e = Edit::default();
            e.compare(&mut Vec::new(), &old, &new, false).unwrap();
            e.set.into_iter().map(|s| s.pointer).collect::<Vec<_>>()
        };
        let row = json!([{"a": 1, "b": 2, "c": 3}]);
        assert_eq!(sets(row.clone(), json!([{"c": 3, "b": 5, "a": 1}])), ["/0/b"], "an editor may write its keys in another order");
        assert_eq!(sets(row.clone(), json!([{"a": 1, "b": 5}])), ["/0"]);
        assert_eq!(sets(row, json!([{"a": 1, "b": 5, "d": 3}])), ["/0"]);
        assert_eq!(checks(json!([{"x": 1.0}, [1.0], 1]), json!([{"x": 1}, [1], 2])), ["/2 is there", "/3 is not", "/2 = 1"], "only the edited one, however the others are written");
        assert_eq!(
            checks(json!([{"id": 7, "card": REDACTED, "none": null, "due": 1, "tags": ["a", REDACTED, "c"]}]), json!([{"id": 7, "card": REDACTED, "none": null, "due": 2, "tags": ["a", REDACTED, "x"]}])),
            ["/0 is there", "/1 is not", "/0 has 5 fields", "/0/id = 7", "/0/card is there", "/0/none = null", "/0/due = 1", "/0/tags/2 is there", "/0/tags/3 is not", "/0/tags/0 = \"a\"", "/0/tags/1 is there", "/0/tags/2 = \"c\""]
        );
    }

    #[test]
    fn an_edit_never_lands_on_a_row_with_other_fields() {
        // What the API sends next, and whether the edited row is still the same one.
        let real = json!([{"name": "c", "n": 1, "note": null, "card": "4111", "sub": {"a": 1, "mail": "x@example.test"}}]);
        let f = flow("GET", "/bills");
        let kept = Captured { flow: f.id, host: f.host.clone(), method: "GET".into(), path: "/bills".into(), status: 200, body: masked(&real).into(), redacted: vec![] };
        let mut edited = kept.body.value();
        edited[0]["n"] = json!(2);
        let Action::Forward(Forward { rewrite: Some(rw), .. }) = rule(&f, Some(&kept), Some(edited), None, true).unwrap().action else { panic!("a read is forwarded") };
        let lands = |edit: &dyn Fn(&mut Value)| {
            let mut next = real.clone();
            edit(&mut next[0]);
            crate::proxy::rewrite_body(next.to_string().as_bytes(), &rw).is_ok()
        };
        assert!(lands(&|_| {}));
        assert!(lands(&|row| row["card"] = json!("4222")), "a hidden value can't be compared");
        for (what, edit) in [
            ("one field more", (&|row: &mut Value| row["more"] = json!(1)) as &dyn Fn(&mut Value)),
            ("one more inside", &|row: &mut Value| row["sub"]["more"] = json!(1)),
            ("a hidden one gone", &|row: &mut Value| drop(row.as_object_mut().unwrap().shift_remove("card"))),
            ("a hidden one gone and another there", &|row: &mut Value| { row.as_object_mut().unwrap().shift_remove("card"); row["cards"] = json!("4111"); }),
            ("a null that has a value now", &|row: &mut Value| row["note"] = json!("late")),
        ] {
            assert!(!lands(edit), "{what}");
        }
    }

    #[test]
    fn large_numbers_come_through_an_editor_that_rounds_them() {
        let (a, b) = (json!(9007199254740993u64), json!(9007199254740995u64));
        let kept = json!({"id": a, "list": [{"id": b, "x": 1.0}, {"id": 3}], "near": 9007199254740991u64});
        let known = large_numbers(&kept);
        let rounded = json!({"id": 9007199254740992u64, "list": [{"id": 3}, {"id": 9007199254740996u64, "x": 1}], "near": 9007199254740991u64});
        assert_eq!(exact(rounded, Some(&kept), &known), json!({"id": a, "list": [{"id": 3}, {"id": b, "x": 1}], "near": 9007199254740991u64}), "moved with its item");
        let two = json!([9007199254740993u64, 9007199254740992u64]);
        assert_eq!(exact(json!([0, 0, 9007199254740992u64]), Some(&two), &large_numbers(&two)), json!([0, 0, 9007199254740992u64]), "either could be meant");
        assert_eq!(exact(json!([9007199254740992u64]), Some(&two), &large_numbers(&two)), json!([9007199254740993u64]), "but not at its own place");
    }

    #[test]
    fn a_write_is_answered_here_with_the_whole_copy() {
        let f = flow("POST", "/orders");
        let kept = |body| Captured { flow: f.id, host: f.host.clone(), method: "POST".into(), path: "/orders".into(), status: 200, body: Value::into(body), redacted: vec![] };
        let answer = |r: Rule| match r.action {
            Action::Respond(r) => (r.answer.status, r.answer.body),
            other => panic!("a write must not be sent again: {other:?}"),
        };
        let plain = kept(json!({"ok": true}));
        assert_eq!(answer(rule(&f, Some(&plain), Some(json!({"ok": false})), None, true).unwrap()), (Some(200), Some(json!({"ok": false}))));
        let hidden = kept(json!({"card": REDACTED}));
        for copy in [Some(&plain), Some(&hidden), None] {
            assert_eq!(answer(rule(&f, copy, None, Some(400), true).unwrap()), (Some(400), Some(json!({}))), "the answer of a success is no error's");
        }
        assert_eq!(answer(rule(&f, Some(&plain), None, Some(399), true).unwrap()), (Some(399), Some(json!({"ok": true}))));
        assert_eq!(answer(rule(&f, None, None, Some(201), true).unwrap()), (Some(201), None), "without a copy, the status alone");
        assert!(rule(&f, Some(&hidden), None, Some(399), true).unwrap_err().contains("fill in /card"));
        assert!(rule(&f, Some(&hidden), Some(json!({"card": REDACTED})), Some(500), true).unwrap_err().contains("fill in /card"), "a body that was sent is served");
        assert!(rule(&f, Some(&hidden), Some(json!(REDACTED)), None, true).unwrap_err().ends_with("fill in /"));
        assert!(rule(&f, Some(&hidden), Some(json!({"card": "typed"})), None, true).is_ok());
        let large = kept(json!({"id": 9007199254740993u64, "n": 1}));
        let rounded = json!({"id": 9007199254740992u64, "n": 2});
        assert_eq!(answer(rule(&f, Some(&large), Some(rounded), None, true).unwrap()).1, Some(json!({"id": 9007199254740993u64, "n": 2})), "as the API sent it");
        let times = |status| rule(&f, Some(&plain), None, Some(status), true).unwrap().limits.times;
        assert_eq!((times(399), times(400), times(503)), (Some(1), None, None), "an app may retry an error");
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
        assert_eq!((kept.id.as_deref(), kept.matcher.path.as_deref(), kept.limits.times), (Some("from-flow-1"), Some("/accounts/{id}/bills"), None));

        let odd = rule(&flow("GET", "/a/{x}/*.json"), None, None, Some(500), true).unwrap();
        assert_eq!((odd.matcher.path, odd.matcher.path_regex.as_deref()), (None, Some(r"/a/\{x\}/\*\.json")), "taken literally");
        let kept = rule(&flow("GET", "/a/{x}/*.json/123456"), None, None, Some(500), false).unwrap();
        assert_eq!((kept.matcher.path, kept.matcher.path_regex.as_deref()), (None, Some(r"/a/\{x\}/\*\.json/[^/]+")), "one to keep still leaves the id out");
        assert_eq!(rule(&f, None, None, Some(200), true).unwrap_err(), "nothing was changed");
        assert!(rule(&Flow { status: None, ..f.clone() }, None, None, Some(500), true).unwrap_err().contains("no answer to change"));
        for outcome in ["served", "rewritten", "upstream-error", "failed:truncate", "throttled-pending"] {
            assert!(rule(&Flow { outcome: outcome.into(), ..f.clone() }, None, None, Some(500), true).unwrap_err().contains(outcome));
        }
        assert!(rule(&Flow { outcome: "blocked".into(), ..flow("POST", "/orders") }, None, None, Some(201), true).is_ok(), "a write needs no real answer");
        assert!(rule(&Flow { method: None, ..f }, None, None, Some(500), true).is_err());
    }
}
