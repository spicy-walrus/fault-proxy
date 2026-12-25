//! "Change this answer": an answer the daemon kept, edited as text and given to the app instead of its next one.
//!
//! The text goes to the page and back as it is. It is compared here, because a page would round long numbers.

use fault_proxy::capture::REDACTED;
use fault_proxy::client::Client;
use serde_json::{Value, json};
use tauri::State;

use crate::journal::{Entry, Kept};
use crate::{Fault, Faults, OURS, Problem, Wanted, ask, client, now, send};

/// `Answer` in answer.ts.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum Answer {
    /// The copy, private values hidden, laid out to be edited.
    Kept { text: String },
    /// The session keeps its answers, but has none of this request.
    None,
    /// It keeps none at all.
    Off,
}

async fn answer_in(client: &Client, session: &str, flow: u64) -> Result<Answer, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    match ask(client, "GET", &format!("/v1/sessions/{session}/flows/{flow}/body"), None).await? {
        (200, kept) => return Ok(Answer::Kept { text: format!("{:#}", kept["body"]) }),
        (404, _) => {}
        _ => return Err(Problem::Unsure),
    }
    match ask(client, "GET", &format!("/v1/sessions/{session}"), None).await? {
        (200, session) => Ok(if session["capture_bodies"] == true { Answer::None } else { Answer::Off }),
        (404, _) => Err(Problem::Ended),
        _ => Err(Problem::Unsure),
    }
}

/// The kept copy of the answer to `flow`.
#[tauri::command]
pub async fn answer(session: String, flow: u64) -> Result<Answer, Problem> {
    answer_in(&client(), &session, flow).await
}

/// One edited place. None: it wasn't there, or isn't now.
#[derive(serde::Serialize, Debug, PartialEq)]
pub struct Edit {
    place: String,
    was: Option<String>,
    now: Option<String>,
}

#[derive(serde::Serialize, Debug, PartialEq)]
pub struct Compared {
    count: usize,
    /// The first of them.
    edits: Vec<Edit>,
    /// Where the edited text still has a hidden value.
    hidden: Vec<String>,
}

/// Where the text stops being JSON.
#[derive(serde::Serialize, Debug, PartialEq)]
pub struct NotJson {
    line: usize,
    column: usize,
}

/// More would not be read.
const SHOWN: usize = 20;

/// What was edited, for the person to check, or where the text is wrong.
#[tauri::command]
pub fn compare(kept: &str, edited: &str) -> Result<Compared, NotJson> {
    let read = |text| serde_json::from_str::<Value>(text).map_err(|e| NotJson { line: e.line(), column: e.column() });
    let (old, new) = (read(kept)?, read(edited)?);
    let mut edits = Vec::new();
    differ(&mut Vec::new(), Some(&old), Some(&new), &mut edits);
    let mut hidden = Vec::new();
    find_hidden(&mut Vec::new(), &new, &mut hidden);
    let count = edits.len();
    edits.truncate(SHOWN);
    Ok(Compared { count, edits, hidden })
}

/// Numbers by their value, as the daemon compares them: 10.0 is 10.
fn alike(a: &Value, b: &Value) -> bool {
    a == b || matches!((a, b), (Value::Number(a), Value::Number(b)) if a.as_f64() == b.as_f64())
}

fn differ(at: &mut Vec<String>, old: Option<&Value>, new: Option<&Value>, out: &mut Vec<Edit>) {
    let mut within = |step: String, old, new| {
        at.push(step);
        differ(at, old, new, out);
        at.pop();
    };
    match (old, new) {
        (Some(Value::Object(o)), Some(Value::Object(n))) => {
            for key in o.keys().chain(n.keys().filter(|k| !o.contains_key(*k))) {
                within(key.clone(), o.get(key), n.get(key));
            }
        }
        (Some(Value::Array(o)), Some(Value::Array(n))) if o.len() == n.len() => {
            for (i, (o, n)) in o.iter().zip(n).enumerate() {
                within((i + 1).to_string(), Some(o), Some(n));
            }
        }
        (Some(o), Some(n)) if alike(o, n) => {}
        _ => out.push(Edit { place: place(at), was: old.map(shown), now: new.map(shown) }),
    }
}

/// "bills › 2 › amount": items are counted from 1, as people do.
fn place(at: &[String]) -> String {
    if at.is_empty() { "the whole answer".into() } else { at.join(" › ") }
}

fn shown(v: &Value) -> String {
    let text = match v {
        Value::Array(a) => format!("{} item{}", a.len(), if a.len() == 1 { "" } else { "s" }),
        Value::Object(o) => format!("{{{} field{}}}", o.len(), if o.len() == 1 { "" } else { "s" }),
        other => other.to_string(),
    };
    if text.chars().count() > 60 { text.chars().take(59).chain(['…']).collect() } else { text }
}

fn find_hidden(at: &mut Vec<String>, v: &Value, out: &mut Vec<String>) {
    let mut within = |step: String, v| {
        at.push(step);
        find_hidden(at, v, out);
        at.pop();
    };
    match v {
        Value::Object(o) => o.iter().for_each(|(k, v)| within(k.clone(), v)),
        Value::Array(a) => a.iter().enumerate().for_each(|(i, v)| within((i + 1).to_string(), v)),
        Value::String(s) if s.contains(REDACTED) => out.push(place(at)),
        _ => {}
    }
}

/// What the page wants to give the app. `Change` in answer.ts.
#[derive(serde::Deserialize, Clone)]
pub struct Change {
    host: String,
    method: String,
    path: String,
    /// The status it had.
    was: u16,
    status: Option<u16>,
    /// None: only the status changes.
    text: Option<String>,
}

/// Why it wasn't armed.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "why", rename_all = "snake_case")]
pub enum NotChanged {
    Ended,
    /// The daemon has no copy to compare with any more.
    Gone,
    /// Another change waits for this request.
    Held { by: String },
    /// zesty would have to send these values itself, and they are hidden.
    Hidden { places: Vec<String> },
    /// Rows with hidden values were moved or copied.
    Rows,
    Refused,
    /// A phone on a bad line still has something under way.
    Busy,
    /// No clear answer: it may be armed.
    Unsure,
}

/// The daemon's words, for what the page can say about them in its own. None of them goes to the page as it is.
fn why(status: u16, detail: &str) -> NotChanged {
    let after = |mark: &str| detail.split_once(mark).map(|(_, rest)| rest);
    if let Some(places) = after("fill in ") {
        let words = |pointer: &str| {
            let step = |s: &str| s.parse::<usize>().map_or_else(|_| s.replace("~1", "/").replace("~0", "~"), |i| (i + 1).to_string());
            place(&pointer.split('/').skip(1).filter(|s| !s.is_empty()).map(step).collect::<Vec<_>>())
        };
        return NotChanged::Hidden { places: places.split(" and ").next().unwrap_or_default().split(", ").map(words).collect() };
    }
    if let Some(by) = after("already changed by ").and_then(|rest| rest.split_once(':')).map(|(id, _)| id).filter(|id| fault_proxy::rules::valid_id(id)) {
        return NotChanged::Held { by: by.into() };
    }
    match status {
        422 if detail.contains("can't be reordered") => NotChanged::Rows,
        409 if detail.contains("keep answers") || detail.contains("no answer is kept") => NotChanged::Gone,
        404 if detail.contains("no flow") => NotChanged::Gone,
        404 => NotChanged::Ended,
        409 if detail.contains("ended meanwhile") => NotChanged::Ended,
        _ => NotChanged::Refused,
    }
}

async fn change_in(client: &Client, faults: &Faults, session: &str, flow: u64, change: Change) -> Result<Entry, NotChanged> {
    fault_proxy::sessions::check_name(session).map_err(|_| NotChanged::Refused)?;
    let id = format!("{OURS}{}", now());
    let mut body = json!({ "id": id, "status": change.status });
    if let Some(text) = &change.text {
        body["body"] = serde_json::from_str(text).map_err(|_| NotChanged::Refused)?;
    }
    // A flow's number is another request's once the daemon has been started again, and the edit must not go there.
    match ask(client, "GET", &format!("/v1/sessions/{session}/flows/{flow}"), None).await {
        Ok((200, found)) if ["host", "method", "path"].map(|key| &found["flow"][key]) == [&change.host, &change.method, &change.path].map(|s| json!(s)).each_ref() => {}
        Ok((200, _)) => return Err(NotChanged::Gone),
        Ok((status, problem)) => return Err(why(status, problem["detail"].as_str().unwrap_or_default())),
        Err(_) => return Err(NotChanged::Refused),
    }
    let kept = answer_in(client, session, flow).await;
    let edits = match (&change.text, kept) {
        (Some(text), Ok(Answer::Kept { text: kept })) => compare(&kept, text).map_or(0, |c| c.count),
        _ => 0,
    };
    let instead = fault_proxy::engine::is_write(&change.method);
    // An app may try again after an error, and that would be a real one: the daemon keeps such a change until it is undone.
    let once = !(instead && change.status.unwrap_or(change.was) >= 400);
    let fault = Fault::Answer { edits, status: change.status, instead };
    // The list on disk gets the path with `{id}` in place of what looks like one: it only has to be recognised.
    let wanted = Wanted { host: change.host, method: change.method, path: fault_proxy::har::share_path(&change.path), fault, once };
    let armed = |arm| Entry { control: client.addr, session: session.into(), id, arm, flow, wanted };
    send(client, faults, armed, &format!("/v1/sessions/{session}/flows/{flow}/change"), &body.to_string()).await.map(|e| Entry { wanted: Wanted { path: change.path, ..e.wanted }, ..e }).map_err(|refused| match refused {
        Ok((status, detail)) => why(status, &detail),
        Err(Problem::Busy) => NotChanged::Busy,
        Err(_) => NotChanged::Unsure,
    })
}

/// Give the app this answer to its next request like `flow`.
#[tauri::command]
pub async fn change(session: String, flow: u64, change: Change, faults: State<'_, Faults>) -> Result<Entry, NotChanged> {
    change_in(&client(), &faults, &session, flow, change).await
}

async fn keep_in(client: &Client, faults: &Faults, session: &str) -> Result<(), Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    // Closing waits for this, as it does for a fault that is on its way.
    let _arming = faults.arming.lock().await;
    if faults.closing.load(std::sync::atomic::Ordering::Relaxed) {
        return Err(Problem::Refused);
    }
    let mut kept = Kept { control: client.addr, session: session.into(), turn: None };
    faults.journal().keeping(kept.clone());
    match ask(client, "POST", &format!("/v1/sessions/{session}/capture"), Some(r#"{"on":true}"#)).await? {
        (200, reply) => {
            kept.turn = reply["turn"].as_u64();
            faults.journal().keeping(kept);
            Ok(())
        }
        (404, _) => {
            faults.journal().not_keeping(kept);
            Err(Problem::Ended)
        }
        _ => Err(Problem::Unsure),
    }
}

/// Have the session keep its answers, until this copy of the app closes. The person was asked first.
#[tauri::command]
pub async fn keep(session: String, faults: State<'_, Faults>) -> Result<(), Problem> {
    keep_in(&client(), &faults, &session).await
}

/// This copy is done with the answers: the daemon keeps them for as long as somebody else still wants them. Without a turn to
/// give back, because the reply was lost, turning it off would take them from everyone, so they stay.
pub async fn stop_keeping(client: &Client, faults: &Faults) {
    let ours: Vec<Kept> = faults.journal().kept.iter().filter(|k| k.control == client.addr).cloned().collect();
    for kept in ours {
        let over = match kept.turn {
            Some(turn) => {
                let off = json!({ "on": false, "turn": turn }).to_string();
                matches!(ask(client, "POST", &format!("/v1/sessions/{}/capture", kept.session), Some(&off)).await, Ok((200 | 404, _)))
            }
            None => true,
        };
        if over {
            faults.journal().not_keeping(kept);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::*;
    use crate::tests::{SECRET, answered, asked};

    fn wanted(change: Value) -> Change {
        let mut all = json!({"host": "api.example.com", "method": "GET", "path": "/v1/bills", "was": 200, "status": null, "text": null});
        all.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
        serde_json::from_value(all).unwrap()
    }

    #[test]
    fn a_kept_answer_is_text_to_edit_and_its_absence_is_explained() {
        let session = |on: bool| (200, json!({"capture_bodies": on}));
        let none = || (404, json!({"detail": SECRET}));
        for (replies, found) in [
            (vec![(200, json!({"body": {"n": 10.0, "long": 9_007_199_254_740_993_u64}, "redacted": []}))], Ok(Answer::Kept { text: "{\n  \"n\": 10.0,\n  \"long\": 9007199254740993\n}".into() })),
            (vec![none(), session(true)], Ok(Answer::None)),
            (vec![none(), session(false)], Ok(Answer::Off)),
            (vec![none(), none()], Err(Problem::Ended)),
            (vec![none(), (500, json!({}))], Err(Problem::Unsure)),
            (vec![(500, json!({}))], Err(Problem::Unsure)),
        ] {
            let (got, requests) = answered(replies, async |c| answer_in(&c, "phone", 3).await);
            assert_eq!(got, found);
            assert_eq!(asked(&requests)[0], "GET /v1/sessions/phone/flows/3/body");
        }
        assert_eq!(answered(vec![], async |c| answer_in(&c, "a/b", 3).await).0, Err(Problem::Refused));
    }

    fn edits(kept: &str, edited: &str) -> Vec<(String, Option<String>, Option<String>)> {
        compare(kept, edited).unwrap().edits.into_iter().map(|e| (e.place, e.was, e.now)).collect()
    }

    #[test]
    fn each_edit_is_shown_where_it_is() {
        let kept = r#"{"bills": [{"id": 1, "amount": 131.45}, {"id": 2, "amount": 10.0}], "gone": null, "plan": "Everyday"}"#;
        let edited = r#"{"bills": [{"id": 1, "amount": 0.00}, {"id": 2, "amount": 10}], "new": [1], "plan": "Everyday"}"#;
        let some = |s: &str| Some(s.to_string());
        assert_eq!(edits(kept, edited), [("bills › 1 › amount".into(), some("131.45"), some("0.0")), ("gone".into(), some("null"), None), ("new".into(), None, some("1 item"))]);
        assert_eq!(edits(kept, kept), []);
        assert_eq!(edits(r#"{"a": [1, 2]}"#, r#"{"a": []}"#), [("a".into(), some("2 items"), some("0 items"))]);
        assert_eq!(edits(r#"{"a": 1}"#, "[]"), [("the whole answer".into(), some("{1 field}"), some("0 items"))]);
        assert_eq!(edits(r#"{"a": 1, "b": 2}"#, "7")[0].1, some("{2 fields}"));
        assert_eq!(edits(r#"[1, "1"]"#, r#"[1, "2"]"#), [("2".into(), some("\"1\""), some("\"2\""))]);
        // Long numbers as they are, long texts cut.
        assert_eq!(edits("[1]", "[9007199254740993]")[0].2, some("9007199254740993"));
        let long = |n: usize| edits("[0]", &json!(["é".repeat(n)]).to_string())[0].2.clone().unwrap();
        assert_eq!((long(58).chars().count(), long(58).ends_with('"')), (60, true));
        assert_eq!((long(59).chars().count(), long(59).ends_with('…')), (60, true));
    }

    #[test]
    fn many_edits_are_counted_and_the_first_are_shown() {
        let list = |n: usize| json!((0..n).map(|i| json!({ "n": i })).collect::<Vec<_>>()).to_string();
        let compared = compare(&list(50), &list(50).replace("\"n\"", "\"m\"")).unwrap();
        assert_eq!((compared.count, compared.edits.len()), (100, SHOWN));
    }

    #[test]
    fn what_is_still_hidden_is_named_and_text_that_is_no_json_says_where() {
        let text = r#"{"card": "[redacted]", "rows": [{"mail": "x [redacted]"}, "redacted"]}"#;
        assert_eq!(compare(text, text).unwrap().hidden, ["card", "rows › 1 › mail"]);
        assert_eq!(compare("{}", "{\n  \"a\": 1,\n}"), Err(NotJson { line: 3, column: 1 }));
        assert!(compare("{}", "").is_err());
    }

    #[test]
    fn a_change_sends_the_text_as_it_is_under_an_id_of_its_own() {
        let faults = Faults::default();
        let (made, requests) = answered(
            vec![flow("GET", "/v1/accounts/1234567/bills"), (200, json!({"body": {"n": 1, "long": 1}})), (201, json!({"arm": 7}))],
            async |c| change_in(&c, &faults, "phone", 3, wanted(json!({"text": r#"{"n": 10.0, "long": 9007199254740993}"#, "status": 201, "path": "/v1/accounts/1234567/bills"}))).await,
        );
        let made = made.unwrap();
        assert_eq!((made.arm, made.flow, made.wanted.once, &made.wanted.fault), (7, 3, true, &Fault::Answer { edits: 2, status: Some(201), instead: false }));
        assert_eq!(asked(&requests), ["GET /v1/sessions/phone/flows/3", "GET /v1/sessions/phone/flows/3/body", "POST /v1/sessions/phone/flows/3/change"]);
        let sent: Value = serde_json::from_str(requests[2].split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(sent, json!({"id": made.id, "status": 201, "body": {"n": 10.0, "long": 9_007_199_254_740_993_u64}}));
        // It is on the list like any fault, but nothing that was typed is, and no id of the path. The page keeps both.
        let listed = serde_json::to_string(&faults.journal().entries).unwrap();
        assert!(listed.contains(&made.id) && !listed.contains("9007199254740993") && listed.contains("/v1/accounts/{id}/bills") && !listed.contains("1234567"), "{listed}");
        assert_eq!(made.wanted.path, "/v1/accounts/1234567/bills");
    }

    /// The flow a change is for, as the daemon has it.
    fn flow(method: &str, path: &str) -> (u16, Value) {
        (200, json!({"flow": {"id": 3, "host": "api.example.com", "method": method, "path": path}, "curl": null}))
    }

    #[test]
    fn an_edit_never_goes_to_another_request_that_has_its_number_now() {
        // A new daemon counts from 1 again: flow 3 is somebody else's.
        for (host, method, path) in [("api.example.com", "GET", "/v1/customers/2002/plan"), ("api.example.com", "POST", "/v1/customers/1001/plan"), ("b.example.com", "GET", "/v1/customers/1001/plan")] {
            let faults = Faults::default();
            let now = (200, json!({"flow": {"id": 3, "host": host, "method": method, "path": path}}));
            let (made, requests) = answered(vec![now, (200, json!({"body": {"plan": "basic"}})), (201, json!({"arm": 7}))], async |c| {
                change_in(&c, &faults, "phone", 3, wanted(json!({"path": "/v1/customers/1001/plan", "text": r#"{"plan": "gold"}"#}))).await
            });
            assert_eq!((made, requests.len(), faults.journal().entries.len()), (Err(NotChanged::Gone), 1, 0), "{host} {method} {path}");
        }
        for (reply, reason) in [((404, json!({"detail": "no flow 3 in session phone"})), NotChanged::Gone), ((404, json!({"detail": "no session phone"})), NotChanged::Ended), ((500, json!({})), NotChanged::Refused)] {
            assert_eq!(answered(vec![reply], async |c| change_in(&c, &Faults::default(), "phone", 3, wanted(json!({"status": 500}))).await).0, Err(reason));
        }
    }

    #[test]
    fn a_status_alone_sends_no_answer_and_an_error_for_a_write_stays() {
        for (change, once, instead) in [
            (json!({"status": 500}), true, false),
            (json!({"method": "POST", "status": 399}), true, true),
            (json!({"method": "POST", "status": 400}), false, true),
            (json!({"method": "DELETE", "was": 403}), false, true),
            (json!({"method": "POST", "was": 403, "status": 200}), true, true),
        ] {
            let (made, requests) = answered(vec![flow(change["method"].as_str().unwrap_or("GET"), "/v1/bills"), (404, json!({})), (200, json!({"capture_bodies": false})), (201, json!({"arm": 7}))], async |c| change_in(&c, &Faults::default(), "phone", 3, wanted(change.clone())).await);
            let made = made.unwrap();
            assert_eq!((made.wanted.once, matches!(made.wanted.fault, Fault::Answer { edits: 0, instead: i, .. } if i == instead)), (once, true), "{change}");
            assert!(!requests[3].contains("\"body\""), "{}", requests[3]);
        }
    }

    #[test]
    fn neither_a_lost_reply_nor_a_refusal_makes_it_this_copys() {
        let faults = Faults::default();
        let kept = || (200, json!({"body": {}}));
        let (made, _) = answered(vec![flow("GET", "/v1/bills"), kept(), (500, json!({}))], async |c| change_in(&c, &faults, "phone", 3, wanted(json!({"status": 500}))).await);
        assert_eq!((made, faults.journal().entries.len()), (Err(NotChanged::Unsure), 0));
        let (made, _) = answered(vec![flow("GET", "/v1/bills"), kept(), (409, json!({"detail": "nothing was changed", "busy": 1}))], async |c| change_in(&c, &faults, "phone", 3, wanted(json!({"status": 500}))).await);
        assert_eq!(made, Err(NotChanged::Busy), "a phone on a bad line holds it up");
        let (made, requests) = answered(vec![flow("GET", "/v1/bills"), kept(), (422, json!({"detail": SECRET}))], async |c| change_in(&c, &faults, "phone", 3, wanted(json!({"status": 500}))).await);
        assert!(requests[2].contains(SECRET), "the stand-in never saw it, so this proves nothing");
        assert_eq!((made, faults.journal().entries.len()), (Err(NotChanged::Refused), 0));
        for (session, text) in [("a/b", "{}"), ("phone", "{ no")] {
            let (made, requests) = answered(vec![kept()], async |c| change_in(&c, &Faults::default(), session, 3, wanted(json!({ "text": text }))).await);
            assert_eq!((made, requests.len()), (Err(NotChanged::Refused), 0), "{session} {text}");
        }
    }

    /// The daemon's own words, so that a change to them fails here.
    #[test]
    fn the_daemons_refusals_are_understood() {
        use fault_proxy::{capture::{Captured, redact_json}, change::rule, engine::Engine, flows, rules::Document};
        let start = std::time::Instant::now();
        let mut log = flows::FlowLog::default();
        let mut flow = |method: &str| {
            let id = log.record(flows::NewFlow { host: "h".into(), method: Some(method.into()), path: Some("/p".into()), status: Some(200), outcome: "forwarded".into(), ..Default::default() }, start);
            log.get(id).unwrap()
        };
        let (get, post) = (flow("GET"), flow("POST"));
        // Kept as the daemon keeps it: only its masking makes such a body.
        let kept = |body: Value| Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/p".into(), status: 200, body: redact_json(body.to_string().as_bytes(), &[]).unwrap().0, redacted: vec![] };

        let body = json!({"a/b": ["x", {"card": "[redacted]"}], "mail": "[redacted]"});
        let refused = rule(&post, Some(&kept(body.clone())), Some(body), None, true).unwrap_err();
        assert_eq!(why(422, &refused), NotChanged::Hidden { places: vec!["a/b › 2 › card".into(), "mail".into()] }, "{refused}");
        let many: Value = (0..7).map(|i| (format!("k{i}"), json!("[redacted]"))).collect::<serde_json::Map<_, _>>().into();
        let refused = rule(&post, Some(&kept(many.clone())), Some(many), None, true).unwrap_err();
        assert!(matches!(why(422, &refused), NotChanged::Hidden { places } if places == ["k0", "k1", "k2", "k3", "k4"]), "{refused}");
        let rows = json!([{"n": 1, "m": 1, "card": "[redacted]"}, {"n": 2, "m": 2, "card": "[redacted]"}]);
        let swapped = json!([rows[1], rows[0]]);
        assert_eq!(why(422, &rule(&get, Some(&kept(rows)), Some(swapped), None, true).unwrap_err()), NotChanged::Rows);

        let mut engine = Engine::new(&Document { version: 1, ..Default::default() }, 1, start).unwrap();
        let mut arm = |id: &str| engine.arm_from_flow(fault_proxy::rules::Rule { id: Some(id.into()), ..rule(&get, None, None, Some(500), true).unwrap() }, start);
        arm("ann.1").unwrap();
        assert_eq!(why(409, &arm("studio-1").unwrap_err()), NotChanged::Held { by: "ann.1".into() });

        // These are written out in control.rs.
        for (status, detail, reason) in [
            (409, "session phone doesn't keep answers: turn it on (CLI: capture on), then make the app ask again", NotChanged::Gone),
            (409, "no answer is kept for flow 3, so only its status can be changed", NotChanged::Gone),
            (404, "no flow 3 in session phone (the newest 10000 are kept)", NotChanged::Gone),
            (404, "no session phone", NotChanged::Ended),
            (409, "session phone ended meanwhile", NotChanged::Ended),
            (409, "already changed by not an id: x", NotChanged::Refused),
            (422, "session phone doesn't target h", NotChanged::Refused),
            (0, "", NotChanged::Refused),
        ] {
            assert_eq!(why(status, detail), reason, "{detail}");
        }
    }

    #[test]
    fn asking_for_answers_to_be_kept_is_remembered_with_its_turn() {
        for (reply, kept, done) in [
            ((200, json!({"turn": 5})), Some(Some(5)), Ok(())),
            ((404, json!({})), None, Err(Problem::Ended)),
            // It may be on after all.
            ((500, json!({})), Some(None), Err(Problem::Unsure)),
        ] {
            let faults = Faults::default();
            let (got, requests) = answered(vec![reply], async |c| keep_in(&c, &faults, "phone").await);
            assert_eq!((got, faults.journal().kept.first().map(|k| k.turn)), (done, kept));
            assert!(requests[0].starts_with("POST /v1/sessions/phone/capture ") && requests[0].ends_with(r#"{"on":true}"#), "{}", requests[0]);
        }
        let faults = Faults::default();
        faults.closing.store(true, Ordering::Relaxed);
        assert_eq!(answered(vec![(200, json!({"turn": 5}))], async |c| (keep_in(&c, &faults, "phone").await, keep_in(&c, &faults, "a/b").await)).0, (Err(Problem::Refused), Err(Problem::Refused)));
    }

    #[test]
    fn closing_gives_back_this_copys_turn_and_nothing_else() {
        // 404: the session is gone.
        for (status, turn, sent, left) in [(200, Some(5), 1, 0), (404, Some(5), 1, 0), (500, Some(5), 1, 1), (200, None, 0, 0)] {
            let faults = Faults::default();
            let (kept, requests) = answered(vec![(status, json!({"capture_bodies": false}))], async |c| {
                faults.journal().keeping(Kept { control: c.addr, session: "phone".into(), turn });
                faults.journal().keeping(Kept { control: "127.0.0.1:1".parse().unwrap(), session: "phone".into(), turn: Some(4) });
                crate::undo_all(&c, &faults, Duration::from_secs(5), &Default::default()).await;
                faults.journal().kept.len() - 1 // another daemon's stays
            });
            assert_eq!((kept, requests.len()), (left, sent), "{status} {turn:?}");
            if let Some(request) = requests.first() {
                assert!(request.starts_with("POST /v1/sessions/phone/capture ") && request.ends_with(r#"{"on":false,"turn":5}"#), "{request}");
            }
        }
    }
}
