//! `fail`: one fault from a few words, for the command line, MCP, the npm client and the app alike. The rule and the sentence that
//! says what will happen are made here and nowhere else.
//!
//! A read fails once, then the real answer comes. A write that fails stays failed until undone: an app, a browser or a person
//! tries again, and that would be real.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::capture::Captured;
use crate::engine::{WEBSOCKET, is_write};
use crate::flows::Flow;
use crate::rules::{Action, Answer, Fail, FailKind, Forward, Limits, Match, Methods, PathPattern, PointerSet, Respond, Rewrite, Rule, Throttle};
use crate::sessions::Session;

/// The newest requests looked at to say how many would match.
const LOOKED_AT: usize = 40;
const LONGEST: f64 = 600.0;
/// For `cut`: an hour.
const LONGEST_CUT: f64 = 3600.0;

#[derive(schemars::JsonSchema, Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[schemars(rename = "Fault")]
pub enum What {
    /// `status` instead of an answer.
    Error,
    /// The real answer, `seconds` late.
    Slow,
    /// Cut off without an answer.
    NoConnection,
    /// A WebSocket, cut off `seconds` after it opens, or without them at once.
    Cut,
    /// A payment refused with a 402.
    Payment,
    /// Every request gets a 401, the one that would refresh the login too.
    Login,
    /// The real answer, with nothing in `list`.
    EmptyList,
}

#[derive(schemars::JsonSchema, Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[schemars(rename = "FailRequest")]
pub struct Ask {
    pub what: What,
    /// Absent: every method (`payment`: POST, `empty-list`: GET).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// As in a rule. Absent: the whole host, for `slow`, `no-connection`, `cut` and `login`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Needed when the session has more than one target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// For `error`: 400 to 599.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seconds: Option<f64>,
    /// Its name, or a JSON pointer (`""` when the answer itself is the list).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list: Option<String>,
    /// How often. Absent: once for a read that `path` names, else until undone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<u64>,
    #[serde(default)]
    pub until_undone: bool,
    /// With `times`, for a write the session lets through: yes, the one after that may be real.
    #[serde(default)]
    pub then_real: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Fill in what is missing from the newest requests. Only to look at (`arm: false`).
    #[serde(default)]
    pub guess: bool,
    /// `false`: say what would happen, and arm nothing.
    #[serde(default = "yes")]
    pub arm: bool,
}

fn yes() -> bool {
    true
}

#[derive(schemars::JsonSchema, Debug, Serialize)]
pub struct FailReply {
    /// What will happen, for the person.
    pub note: String,
    /// It holds until it is undone, not for a number of requests.
    pub until_undone: bool,
    /// The outcome a request it was served to reads: what to wait for.
    pub outcome: &'static str,
    /// What was filled in from the newest requests.
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub guessed: Map<String, Value>,
    pub matching: Matching,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub rule: Rule,
    /// Where it goes among the armed rules: behind those that answer a write it would let go on.
    #[serde(skip)]
    #[schemars(skip)]
    pub place: usize,
    /// To disarm it: `DELETE .../rules/{id}?arm=`. Absent when it was not armed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arm: Option<u64>,
}

/// Of the newest requests (at most 40), how many it would have been for.
#[derive(schemars::JsonSchema, Debug, PartialEq, Serialize)]
#[schemars(rename = "FailMatching")]
pub struct Matching {
    pub count: usize,
    pub of: usize,
}

/// What the words of the command line ask for: `GET /v1/bills 503`, `GET /v1/bills slow 3`, `payment /v1/payments`, `login`. Each
/// is known by its shape, so their order is free, but for the number right after `slow` and the list somewhere after `empty-list`.
pub fn words(words: &[String]) -> Result<Map<String, Value>, String> {
    let mut ask = Map::new();
    let mut after = "";
    for word in words {
        let (key, value) = match word.as_str() {
            "error" | "slow" | "no-connection" | "cut" | "payment" | "login" | "empty-list" => ("what", json!(word)),
            w if w.starts_with('/') => ("path", json!(w)),
            w if matches!(after, "slow" | "cut") && let Ok(n) = w.trim_end_matches('s').parse::<f64>() => ("seconds", json!(n)),
            w if ask.get("what").is_some_and(|w| w == "empty-list") && !is_method(w) => ("list", json!(w)),
            w if w.len() == 3 && let Ok(n) = w.parse::<u16>() => ("status", json!(n)),
            w if is_method(w) => ("method", json!(w)),
            w if w.contains("://") => return Err(format!("{w}: name the path only, such as /v1/bills; the host is the session's target, or --host")),
            w => return Err(format!("{w:?} is no method, path, status or fault. A fault is a status such as 503, slow SECONDS, no-connection, cut SECONDS (a WebSocket), payment, login or empty-list LIST")),
        };
        if ask.insert(key.into(), value).is_some() {
            return Err(format!("{word}: a second {}", if key == "what" { "fault" } else { key }));
        }
        after = word;
    }
    if !ask.contains_key("what") {
        if !ask.contains_key("status") {
            return Err("what should go wrong? A status such as 503, slow SECONDS, no-connection, cut SECONDS (a WebSocket), payment, login or empty-list LIST".into());
        }
        ask.insert("what".into(), json!("error"));
    }
    Ok(ask)
}

/// `GET`, in either case, or another word in capitals: a server may know more methods.
fn is_method(word: &str) -> bool {
    ["get", "head", "post", "put", "patch", "delete", "options"].contains(&word.to_ascii_lowercase().as_str()) || word.len() > 2 && word.bytes().all(|b| b.is_ascii_uppercase() || b == b'-')
}

/// The rule for `ask` in session `s`, and the words for it. `Err`: what is missing or can't work, and the way out.
pub fn plan(ask: &Ask, s: &Session) -> Result<FailReply, String> {
    fits(ask)?;
    missing(ask, s)?;
    let host = host(ask, s)?;
    let mut guessed = Map::new();
    // A path alone means a read, but not where the app's own request could be a write that is then real.
    let get = ask.method.is_none() && ask.path.is_some() && matches!(ask.what, What::Error | What::Slow);
    if get && s.engine.write_may_pass(&Match { host: Some(host.clone()), ..Default::default() }) {
        return Err("which method? This session lets some writes through, so a request that is no GET would be real".into());
    }
    let method = match (ask.what, &ask.method) {
        (What::Payment, Some(m)) if !is_write(m) => return Err(format!("a payment is a write, and {m} is not: name its method, such as POST")),
        (What::EmptyList, Some(m)) if !m.eq_ignore_ascii_case("GET") => return Err("only the answer to a GET can have its list emptied".into()),
        (What::Cut, Some(m)) if !m.eq_ignore_ascii_case(WEBSOCKET) => return Err(format!("only a WebSocket can be cut, not a {m}: leave the method out. For a request there is no-connection")),
        (What::Cut, _) => Some(WEBSOCKET.to_string()),
        (What::Payment, None) => Some("POST".to_string()),
        (What::EmptyList, None) => Some("GET".to_string()),
        (_, None) if get => Some("GET".to_string()),
        (_, m) => m.as_ref().map(|m| m.to_ascii_uppercase()),
    };
    let whole = ask.path.is_none() && matches!(ask.what, What::Slow | What::NoConnection | What::Cut | What::Login);
    let path = match &ask.path {
        Some(p) => p.clone(),
        None if whole => "/**".into(),
        None => {
            let seen = (ask.what == What::Payment).then(|| payment(s, &host)).flatten();
            match seen {
                Some((m, p)) if ask.guess && ask.method.as_ref().is_none_or(|own| own.eq_ignore_ascii_case(&m)) => {
                    guessed.insert("path".into(), json!(p));
                    p
                }
                Some((m, p)) => return Err(format!("which path? The newest request that looks like a payment is {m} {p}")),
                None => return Err(WHICH_PATH.into()),
            }
        }
    };
    let pattern = PathPattern::parse(&path)?;
    let matcher = Match { host: Some(host.clone()), method: method.clone().map(Methods::One), path: Some(path.clone()), ..Default::default() };
    // Whether a write is among what it matches, and whether the session would let such a one through.
    let writes = method.as_deref().is_none_or(is_write);
    let passes = writes && s.engine.write_may_pass(&matcher);
    let breaks = matches!(ask.what, What::Error | What::NoConnection | What::Payment | What::Login);

    if ask.what == What::Slow && writes && !passes && method.is_some() {
        return Err(format!("this session blocks {} {path}, so there is no answer to slow: fail it with an error, or create the session with allow_writes for it", method.unwrap_or_default()));
    }
    if ask.then_real && ask.times.is_none() {
        return Err("then_real goes with times".into());
    }
    if let Some(n) = ask.times
        && breaks
        && passes
        && !ask.then_real
    {
        return Err(format!("this session lets such a write through, so after {n} the app's next try would be real: leave times out, and undo it when you are done, or say then_real"));
    }
    let times = match (ask.times, ask.until_undone) {
        (Some(_), true) => return Err("give either times or until_undone".into()),
        (Some(0), _) => return Err("times must be at least 1".into()),
        (Some(n), _) => Some(n),
        (None, true) => None,
        (None, false) => match ask.what {
            What::Error if !writes => Some(1),
            What::Slow | What::Cut if !whole => Some(1),
            What::EmptyList => Some(1),
            _ => None,
        },
    };

    let kept = s.captures.newest(|c: &Captured| c.method == "GET" && crate::rules::host_matches(&host, &c.host) && pattern.matches(&c.path));
    let list = if ask.what == What::EmptyList { list(ask, kept.map(|c| c.body.value()).as_ref(), &mut guessed)? } else { String::new() };
    let refuse = |default: Option<u16>| -> Result<Action, String> {
        let status = ask.status.or(default).ok_or(WHICH_STATUS)?;
        if !(400..=599).contains(&status) {
            return Err(format!("{status} is no error: name a status from 400 to 599"));
        }
        let reason = rama::http::StatusCode::from_u16(status).ok().and_then(|s| s.canonical_reason()).unwrap_or("error");
        // A 401 has to say how to sign in (RFC 9110).
        let headers = (status == 401).then(|| ("WWW-Authenticate".to_string(), "Bearer".to_string())).into_iter().collect();
        let answer = Answer { status: Some(status), headers, body: Some(json!({"error": reason, "by": "fault-proxy"})), ..Default::default() };
        Ok(Action::Respond(Respond { answer, sequence: Vec::new() }))
    };
    let (more, outcome, action) = match ask.what {
        What::Error | What::Payment | What::Login => {
            let action = refuse(match ask.what {
                What::Payment => Some(402),
                What::Login => Some(401),
                _ => None,
            })?;
            (" The real API is not called.".to_string(), "served", action)
        }
        What::NoConnection => (" The real API is not called. A browser tries again by itself, so one tap can be several requests.".into(), "failed:reset", Action::Fail(Fail { kind: FailKind::Reset, after_bytes: None, for_ms: None, bytes_per_sec: None, body_text: None, after_ms: None, code: None })),
        What::Cut => {
            let seconds = ask.seconds.unwrap_or(0.0);
            if !(0.0..=LONGEST_CUT).contains(&seconds) {
                return Err(format!("seconds must be 0 to {LONGEST_CUT}"));
            }
            let fail = Fail { kind: FailKind::Cut, after_bytes: None, for_ms: None, bytes_per_sec: None, body_text: None, after_ms: Some((seconds * 1000.0).round() as u64).filter(|ms| *ms > 0), code: None };
            (" One that is open now isn't cut.".into(), "failed:cut", Action::Fail(fail))
        }
        What::Slow => {
            let seconds = ask.seconds.ok_or(HOW_LONG)?;
            if !(0.001..=LONGEST).contains(&seconds) {
                return Err(format!("seconds must be more than 0 and at most {LONGEST}"));
            }
            let real = if passes { " A write really happens there." } else { "" };
            let blocked = if writes && !passes { " A write gets a 403 at once: this session blocks it." } else { "" };
            (format!("{real}{blocked}"), "throttled", Action::Throttle(Throttle { latency_ms: (seconds * 1000.0).round() as u64, ..Default::default() }))
        }
        What::EmptyList => {
            let set = vec![PointerSet { pointer: list, value: json!([]) }];
            (" A total beside it stays as it is.".into(), "rewritten", Action::Forward(Forward { rewrite: Some(Rewrite { status: None, merge: None, set, headers: Default::default(), only_status: vec![200], only_if: Vec::new() }), ..Default::default() }))
        }
    };

    let (count, of) = matching(s, &host, method.as_deref(), &pattern);
    let now = std::time::Instant::now();
    let others = s.engine.another_rule_for(&matcher, now);
    // A delay lets a request go on, and a cut an opening: it goes behind other faults and the rules that answer a write or an opening
    // themselves, and says so. Any other fault goes first.
    let place = if matches!(ask.what, What::Slow | What::Cut) { s.engine.behind_answers(&matcher, true, now) } else { 0 };
    let (ahead, covered) = s.engine.ahead(&matcher, place, now);
    let next = if others { "is up to the other rules" } else if ask.what == What::Cut { "isn't cut" } else { "gets the real answer" };
    let then = match times {
        Some(_) if others => format!("The one after that {next}."),
        Some(_) if breaks && writes && passes => "The one after that is real.".into(),
        Some(_) if breaks && writes && method.is_none() => "After that, a read gets the real answer, and a write a 403: this session blocks it.".into(),
        Some(_) if breaks && writes => "The one after that gets a 403: this session blocks it.".into(),
        Some(_) => format!("The one after that {next}."),
        None if breaks && writes && s.engine.if_undone().is_some() => "This holds until you undo it. After that, a write may reach the real API.".into(),
        None if breaks && writes => "This holds until you undo it. After that, this session still blocks writes.".into(),
        None => "This holds until you undo it.".to_string(),
    };
    let rule = Rule { id: ask.id.clone(), description: None, matcher, action, limits: Limits { times, ..Default::default() } };
    let mut warnings = s.engine.rule_warnings(std::slice::from_ref(&rule));
    let whole_host = path == "/**";
    if breaks && passes && count == 0 && !whole_host {
        warnings.push(format!("no such request has been seen yet. If the app uses another path than {}, its request goes through for real: compare it with the app's own first", crate::says::path(&path)));
    } else if of > 0 && count == 0 {
        warnings.push(format!("none of the newest {of} requests is one of these: check the method and path"));
    }
    if covered {
        warnings.push("this is never served while that rule is armed".into());
    }
    if ask.what == What::EmptyList && kept.is_none() {
        warnings.push("no answer is kept to check the list's name against: wait for rewritten, not rewrite-skipped".into());
    }
    if ask.what == What::NoConnection && times.is_some() {
        warnings.push("a browser sends a request again by itself when a used connection breaks, so a page may not notice: leave times out for one".into());
    }
    if ask.arm && !guessed.is_empty() {
        return Err("a guess is only to look at: send it with arm: false, then arm it with every value named".into());
    }
    let (first, then) = if covered {
        // What it would do can't come true, so it isn't said. Nor to undo that rule: it may be what keeps a write from the real API.
        (format!("Nothing is {} as long as another rule takes it first.", if ask.what == What::Cut { "cut" } else { "slowed" }), Vec::new())
    } else {
        (format!("{}{more}", crate::says::says(&rule, crate::says::Now { left: times, ..Default::default() })), vec![then])
    };
    Ok(FailReply { note: crate::says::plain(&[&[first][..], &ahead, &then, &Vec::from_iter(get.then(|| ONLY_GET.to_string()))].concat().join(" ")), until_undone: times.is_none(), outcome, guessed, matching: Matching { count, of }, warnings, rule, place, id: None, arm: None })
}

const ONLY_GET: &str = "Only a GET: name the method if you mean another.";
const WHICH_PATH: &str = "which path? Name it, such as /v1/bills";
const WHICH_STATUS: &str = "which status? Name one from 400 to 599, such as 503";
const HOW_LONG: &str = "how many seconds? Name them, such as 3";

/// Everything that is missing or no host of this session, when that is more than one thing: asked one after another, each costs a try.
fn missing(ask: &Ask, s: &Session) -> Result<(), String> {
    let no_path = ask.path.is_none() && (ask.what == What::Error || ask.what == What::EmptyList || ask.what == What::Payment && !ask.guess);
    let asks: Vec<String> = [
        host(ask, s).err(),
        no_path.then(|| WHICH_PATH.into()),
        (ask.what == What::Error && ask.status.is_none()).then(|| WHICH_STATUS.into()),
        (ask.what == What::Slow && ask.seconds.is_none()).then(|| HOW_LONG.into()),
        (ask.what == What::EmptyList && ask.list.is_none() && ask.path.is_none()).then(|| "which list? Name it, such as bills".into()),
    ].into_iter().flatten().collect();
    if asks.len() > 1 { Err(asks.join(". And ")) } else { Ok(()) }
}

/// Refuses a value that doesn't go with the fault: ignored, it would arm something else than was meant.
fn fits(ask: &Ask) -> Result<(), String> {
    let what = json!(ask.what);
    let what = what.as_str().unwrap_or_default();
    for (name, given, goes) in [
        ("status", ask.status.is_some(), matches!(ask.what, What::Error | What::Payment | What::Login)),
        ("seconds", ask.seconds.is_some(), matches!(ask.what, What::Slow | What::Cut)),
        ("list", ask.list.is_some(), ask.what == What::EmptyList),
    ] {
        if given && !goes {
            return Err(format!("{name} doesn't go with {what}"));
        }
    }
    Ok(())
}

/// The target it is for. Only the session's own list counts: a host that a rule names is a target only while that rule is armed.
fn host(ask: &Ask, s: &Session) -> Result<String, String> {
    let targets = s.engine.targets();
    // What was asked for may come from anywhere: only a plain host goes into a command that a person is told to run.
    let plain = |h: &str| crate::rules::host_problem(h).is_none();
    let host = ask.host.as_deref().filter(|h| !h.starts_with('*') && plain(h)).unwrap_or("HOST");
    let read = format!("a person runs `zesty-fault-proxy --session={} read {host}`, an agent makes a session whose document lists it in targets", s.name);
    match (&ask.host, targets) {
        (_, []) => Err(format!("session {} has no targets, so nothing in it can fail. To name your API's host, {read}", s.name)),
        (Some(h), _) if s.engine.is_target(h) => Ok(h.to_ascii_lowercase()),
        (Some(h), _) => Err(format!("{} is no target of session {}: it has {}. To read it too, {read}", if plain(h) { h.clone() } else { crate::says::quoted(h) }, s.name, targets.join(", "))),
        (None, [one]) => Ok(one.clone()),
        (None, _) => Err(format!("which host? This session has {}", targets.join(", "))),
    }
}

/// The newest request that looks like a payment: its method, and its path with ids as `{id}`.
fn payment(s: &Session, host: &str) -> Option<(String, String)> {
    let like = |f: &&Flow| f.path.as_deref().is_some_and(|p| ["pay", "order", "checkout"].iter().any(|w| p.to_ascii_lowercase().contains(w)));
    let f = s.flows.iter().rev().filter(|f| crate::rules::host_matches(host, &f.host)).filter(|f| f.method.as_deref().is_some_and(is_write)).find(like)?;
    Some((f.method.clone()?, crate::har::share_path(f.path.as_deref()?)))
}

fn matching(s: &Session, host: &str, method: Option<&str>, path: &PathPattern) -> (usize, usize) {
    let newest: Vec<&Flow> = s.flows.iter().rev().filter(|f| f.path.is_some()).take(LOOKED_AT).collect();
    let fits = |f: &&&Flow| {
        crate::rules::host_matches(host, &f.host) && f.path.as_deref().is_some_and(|p| path.matches(p)) && method.is_none_or(|m| f.method.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(m)))
    };
    (newest.iter().filter(fits).count(), newest.len())
}

/// The list to empty, as a pointer: as named, checked against the newest answer kept for such a request.
fn list(ask: &Ask, kept: Option<&Value>, guessed: &mut Map<String, Value>) -> Result<String, String> {
    let mut lists = Vec::new();
    if let Some(kept) = kept {
        find_lists(kept, String::new(), &mut lists);
        if lists.is_empty() {
            return Err("the newest answer kept for it has no list".into());
        }
    }
    let there = || lists.iter().map(|(p, n)| format!("{} ({n} items)", if p.is_empty() { "\"\", the answer itself" } else { p.trim_start_matches('/') })).collect::<Vec<_>>().join(", ");
    match &ask.list {
        Some(named) => {
            let pointer = if named.is_empty() || named.starts_with('/') { named.clone() } else { format!("/{}", named.replace('~', "~0").replace('/', "~1")) };
            if kept.is_none() || lists.iter().any(|(p, _)| *p == pointer) {
                return Ok(pointer);
            }
            // By its name alone, deeper in.
            let mut deeper = lists.iter().filter(|(p, _)| p.ends_with(&pointer));
            match (deeper.next(), deeper.next()) {
                (Some((p, _)), None) => Ok(p.clone()),
                _ => Err(format!("the newest answer kept for it has no list {named}, or more than one: it has {}", there())),
            }
        }
        None => match lists.as_slice() {
            _ if kept.is_none() => Err("which list? Name it, such as bills. To see which there are, keep answers (capture on) and make the app ask".into()),
            [(only, _)] if ask.guess => {
                guessed.insert("list".into(), json!(only));
                Ok(only.clone())
            }
            _ => Err(format!("which list? The newest answer has {}", there())),
        },
    }
}

/// Every list in `v`, but not those inside a list.
fn find_lists(v: &Value, at: String, out: &mut Vec<(String, usize)>) {
    match v {
        Value::Array(a) => out.push((at, a.len())),
        Value::Object(o) => o.iter().for_each(|(k, v)| find_lists(v, format!("{at}/{}", k.replace('~', "~0").replace('/', "~1")), out)),
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::flows::NewFlow;
    use crate::sessions::Sessions;
    use std::time::Instant;

    const ONE: &str = "version: 1\ntargets: [api.example.com]\n";
    const PAYS: &str = "version: 1\ntargets: [api.example.com]\nallow_writes: [{ method: POST, path: /v1/payments }]\n";

    fn session(doc: &str, seen: &[(&str, &str)], kept: Option<(&str, Value)>) -> Sessions {
        let mut all = Sessions::new(&crate::rules::parse(doc).unwrap(), 1, Instant::now()).unwrap();
        for (method, path) in seen {
            all.record(0, NewFlow { host: "api.example.com".into(), method: Some((*method).into()), path: Some((*path).into()), outcome: "forwarded".into(), ..Default::default() }, Instant::now()).unwrap();
        }
        if let Some((path, body)) = kept {
            all.get_mut("default").unwrap().captures.push(Captured { flow: 1, host: "api.example.com".into(), method: "GET".into(), path: path.into(), status: 200, body: body.into(), redacted: vec![] });
        }
        all
    }

    fn ask(all: &Sessions, v: Value) -> Result<FailReply, String> {
        plan(&serde_json::from_value(v).unwrap(), all.get("default").unwrap())
    }

    #[test]
    fn a_websocket_is_cut_once_and_behind_the_rules_that_keep_it_from_the_real_server() {
        let seen = [("GET", "/live"), ("WEBSOCKET", "/live")];
        let all = session(ONE, &seen, None);
        let once = ask(&all, json!({"what": "cut", "path": "/live", "seconds": 1.5})).unwrap();
        assert_eq!(once.note, "The next WEBSOCKET /live on api.example.com is cut off 1.5 s after it opens. One that is open now isn't cut. The one after that isn't cut.");
        assert_eq!((once.outcome, once.until_undone, &once.matching, once.warnings.len()), ("failed:cut", false, &Matching { count: 1, of: 2 }, 0));
        let host = ask(&all, json!({"what": "cut"})).unwrap();
        assert_eq!(host.note, "Every WEBSOCKET to api.example.com is cut off as soon as it is open. One that is open now isn't cut. This holds until you undo it.");
        // The method may be said too, and at once is a rule without a time, not one of 0 ms.
        let named = ask(&all, json!({"what": "cut", "method": "websocket", "path": "/live", "seconds": 0})).unwrap();
        assert_eq!(serde_json::to_value(&named.rule).unwrap()["fail"], json!({"kind": "cut"}));
        for (v, why) in [(json!({"what": "cut", "method": "GET", "path": "/live"}), "only a WebSocket"), (json!({"what": "cut", "seconds": 3601}), "0 to 3600"), (json!({"what": "cut", "status": 503}), "status doesn't go with cut")] {
            assert!(ask(&all, v.clone()).unwrap_err().contains(why), "{v}");
        }
        // The answers of the others stand, and an opening that they keep from the real server stays kept.
        for (rules, place, said) in [
            ("{ id: mock, match: { path: /live }, respond: { status: 503 } }", 1, "Nothing is cut as long as another rule takes it first. mock still answers /live itself."),
            ("{ id: some, match: { path: /live, query: { a: '1' } }, respond: { status: 503 } }", 1, "is cut off as soon as it is open. One that is open now isn't cut. some still answers /live itself. The one after that is up to the other rules."),
            // The second never gets one.
            ("{ id: late, match: {}, throttle: { latency_ms: 5 } }, { id: mock, match: {}, block: {} }", 2, "takes it first. late still comes first for every request."),
            ("{ id: dev, match: { path: '/**' }, forward: { to: 'https://dev.example' } }", 1, "dev still sends every request to https://dev.example."),
            ("{ id: late, match: { path: '/**' }, throttle: { latency_ms: 5 } }", 0, ""),
            // These take no opening: one counts, and one means other requests.
            ("{ id: once, match: { path: '/**' }, respond: { status: 503 }, limits: { times: 1 } }", 0, ""),
            ("{ id: get, match: { method: GET }, respond: { status: 503 } }", 0, ""),
        ] {
            let plan = ask(&session(&format!("{ONE}rules: [{rules}]\n"), &seen, None), json!({"what": "cut", "path": "/live"})).unwrap();
            assert!(plan.place == place && plan.note.contains(said), "{rules}: {} {}", plan.place, plan.note);
        }
        // And what `fail` slows later goes behind the cut, whose words it would make false.
        let mut all = session(ONE, &seen, None);
        let s = all.get_mut("default").unwrap();
        s.engine.arm_at(once.rule, 0, true, Instant::now()).unwrap();
        assert_eq!(ask(&all, json!({"what": "slow", "seconds": 3})).unwrap().place, 1);
    }

    #[test]
    fn the_words_are_known_by_their_shape() {
        let read = |line: &str| words(&line.split(' ').map(str::to_string).collect::<Vec<_>>());
        for (line, ask) in [
            ("GET /v1/bills 503", json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 503})),
            ("503 get /v1/bills", json!({"what": "error", "method": "get", "path": "/v1/bills", "status": 503})),
            ("GET /v1/bills slow 3", json!({"what": "slow", "method": "GET", "path": "/v1/bills", "seconds": 3.0})),
            ("slow 120", json!({"what": "slow", "seconds": 120.0})),
            ("slow 0.5s /v1/x", json!({"what": "slow", "seconds": 0.5, "path": "/v1/x"})),
            ("cut", json!({"what": "cut"})),
            ("/live cut 3", json!({"what": "cut", "path": "/live", "seconds": 3.0})),
            ("GET /v1/bills no-connection", json!({"what": "no-connection", "method": "GET", "path": "/v1/bills"})),
            ("payment POST /v1/payments", json!({"what": "payment", "method": "POST", "path": "/v1/payments"})),
            ("payment /v1/payments 500", json!({"what": "payment", "path": "/v1/payments", "status": 500})),
            ("login", json!({"what": "login"})),
            ("empty-list /v1/bills bills", json!({"what": "empty-list", "path": "/v1/bills", "list": "bills"})),
            ("empty-list 503 /v1/bills", json!({"what": "empty-list", "path": "/v1/bills", "list": "503"})),
            ("empty-list /v1/bills", json!({"what": "empty-list", "path": "/v1/bills"})),
            ("GET /v1/bills empty-list bills", json!({"what": "empty-list", "method": "GET", "path": "/v1/bills", "list": "bills"})),
            ("PROPFIND /x 503", json!({"what": "error", "method": "PROPFIND", "path": "/x", "status": 503})),
        ] {
            assert_eq!(read(line).map(Value::Object), Ok(ask), "{line}");
        }
        for (line, says) in [
            ("GET /v1/bills", "what should go wrong?"), ("GET /v1/bills delay 3", "\"delay\" is no"), ("GET https://api.example.com/v1 503", "the path only"),
            ("GET /a /b 503", "/b: a second path"), ("login payment", "a second fault"), ("GET /a 503 500", "a second status"), ("get post /a 503", "a second method"), ("5030 /a", "\"5030\" is no"), ("GO /a 503", "\"GO\" is no"),
        ] {
            assert!(read(line).unwrap_err().contains(says), "{line}: {:?}", read(line));
        }
    }

    #[test]
    fn it_says_what_will_happen_and_how_long_it_holds() {
        let (reads, pays) = (session(ONE, &[], None), session(PAYS, &[], None));
        const REAL: &str = "The real API is not called.";
        const HELD: &str = "This holds until you undo it.";
        const AGAIN: &str = "A browser tries again by itself, so one tap can be several requests.";
        const GET: &str = "Only a GET: name the method if you mean another.";
        for (all, v, note, times) in [
            (&reads, json!({"what": "error", "method": "get", "path": "/v1/bills", "status": 503}), format!("The next GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. {REAL} The one after that gets the real answer."), Some(1)),
            (&reads, json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 503, "times": 3}), format!("Each of the next 3: GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. {REAL} The one after that gets the real answer."), Some(3)),
            (&reads, json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 503, "until_undone": true}), format!("Every GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. {REAL} {HELD}"), None),
            (&reads, json!({"what": "error", "path": "/v1/bills", "status": 500}), format!("The next GET /v1/bills on api.example.com gets a 500 from zesty-fault-proxy. {REAL} The one after that gets the real answer. {GET}"), Some(1)),
            // A write's error holds: after a single one the app's next try would be blocked, or real.
            (&reads, json!({"what": "error", "method": "POST", "path": "/v1/bills", "status": 503}), format!("Every POST /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. {REAL} {HELD} After that, this session still blocks writes."), None),
            (&pays, json!({"what": "error", "method": "POST", "path": "/v1/payments", "status": 503}), format!("Every POST /v1/payments on api.example.com gets a 503 from zesty-fault-proxy. {REAL} {HELD} After that, a write may reach the real API."), None),
            (&reads, json!({"what": "slow", "path": "/v1/bills", "seconds": 3}), format!("The next GET /v1/bills on api.example.com gets its real answer 3 s late. The one after that gets the real answer. {GET}"), Some(1)),
            (&reads, json!({"what": "no-connection", "path": "/v1/bills"}), format!("Every request for /v1/bills on api.example.com is cut off without an answer. {REAL} {AGAIN} {HELD} After that, this session still blocks writes."), None),
            (&reads, json!({"what": "payment", "path": "/v1/payments"}), format!("Every POST /v1/payments on api.example.com gets a 402 from zesty-fault-proxy. {REAL} {HELD} After that, this session still blocks writes."), None),
            (&pays, json!({"what": "payment", "path": "/v1/payments"}), format!("Every POST /v1/payments on api.example.com gets a 402 from zesty-fault-proxy. {REAL} {HELD} After that, a write may reach the real API."), None),
            (&pays, json!({"what": "payment", "path": "/v1/payments", "times": 1, "then_real": true}), format!("The next POST /v1/payments on api.example.com gets a 402 from zesty-fault-proxy. {REAL} The one after that is real."), Some(1)),
            (&reads, json!({"what": "payment", "path": "/v1/payments", "times": 1}), format!("The next POST /v1/payments on api.example.com gets a 402 from zesty-fault-proxy. {REAL} The one after that gets a 403: this session blocks it."), Some(1)),
            (&pays, json!({"what": "login"}), format!("Every request to api.example.com gets a 401 from zesty-fault-proxy. {REAL} {HELD} After that, a write may reach the real API."), None),
            (&reads, json!({"what": "login", "times": 1}), format!("The next request to api.example.com gets a 401 from zesty-fault-proxy. {REAL} After that, a read gets the real answer, and a write a 403: this session blocks it."), Some(1)),
            (&reads, json!({"what": "no-connection", "method": "GET", "path": "/v1/bills"}), format!("Every GET /v1/bills on api.example.com is cut off without an answer. {REAL} {AGAIN} {HELD}"), None),
            (&reads, json!({"what": "slow", "method": "GET", "path": "/v1/bills", "seconds": 3}), "The next GET /v1/bills on api.example.com gets its real answer 3 s late. The one after that gets the real answer.".into(), Some(1)),
            (&reads, json!({"what": "slow", "seconds": 0.5}), format!("Every request to api.example.com gets its real answer 0.5 s late. A write gets a 403 at once: this session blocks it. {HELD}"), None),
            (&pays, json!({"what": "slow", "method": "POST", "path": "/v1/payments", "seconds": 3}), "The next POST /v1/payments on api.example.com gets its real answer 3 s late. A write really happens there. The one after that gets the real answer.".into(), Some(1)),
            (&reads, json!({"what": "payment", "method": "put", "path": "/v1/payments"}), format!("Every PUT /v1/payments on api.example.com gets a 402 from zesty-fault-proxy. {REAL} {HELD} After that, this session still blocks writes."), None),
            (&reads, json!({"what": "empty-list", "method": "get", "path": "/v1/bills", "list": "bills"}), "The next GET /v1/bills on api.example.com gets the real answer with nothing in \"bills\", if that is a 200. A total beside it stays as it is. The one after that gets the real answer.".into(), Some(1)),
        ] {
            let p = ask(all, v.clone()).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!((p.note.as_str(), p.rule.limits.times, p.until_undone), (note.as_str(), times, times.is_none()), "{v}");
            crate::rules::parse_rule(json!(p.rule)).unwrap();
            assert_eq!(json!(p.rule)["throttle"]["latency_ms"].as_f64(), v["seconds"].as_f64().map(|s| s * 1000.0), "{v}");
        }
    }

    #[test]
    fn what_is_missing_or_cannot_work_is_refused_with_the_way_out() {
        let (none, one, pays) = (session("version: 1\n", &[], None), session(ONE, &[], None), session(PAYS, &[], None));
        let two = session("version: 1\ntargets: [api.example.com, b.example.com]\n", &[], None);
        for (all, v, says) in [
            (&none, json!({"what": "login"}), "has no targets"),
            (&none, json!({"what": "login", "host": "api.example.com"}), "has no targets"),
            (&one, json!({"what": "login", "host": "other.example"}), "no target of session default: it has api.example.com"),
            (&two, json!({"what": "login"}), "which host? This session has api.example.com, b.example.com"),
            (&one, json!({"what": "error", "method": "GET", "status": 503}), "which path?"),
            // Everything at once.
            (&two, json!({"what": "error"}), "which host? This session has api.example.com, b.example.com. And which path? Name it, such as /v1/bills. And which status? Name one from 400 to 599, such as 503"),
            (&two, json!({"what": "slow"}), "which host? This session has api.example.com, b.example.com. And how many seconds?"),
            (&two, json!({"what": "payment"}), "And which path?"),
            (&one, json!({"what": "empty-list"}), "And which list?"),
            (&one, json!({"what": "error", "host": "other.example", "status": 503}), "other.example is no target of session default: it has api.example.com. To read it too, a person runs `zesty-fault-proxy --session=default read other.example`, an agent makes a session whose document lists it in targets. And which path?"),
            // GET would leave the app's own request to go through for real.
            (&pays, json!({"what": "error", "path": "/v1/payments", "status": 503}), "which method? This session lets some writes through"),
            (&pays, json!({"what": "slow", "path": "/v1/paymets", "seconds": 3}), "which method?"),
            (&one, json!({"what": "error", "method": "GET", "path": "v1/bills", "status": 503}), "must start with /"),
            (&one, json!({"what": "payment", "path": "/v1/payments?a=1"}), "without ?"),
            (&one, json!({"what": "payment", "path": "/v1/payments#a"}), "without ?"),
            (&one, json!({"what": "error", "method": "GET", "path": "/v1/bills"}), "which status?"),
            (&one, json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 200}), "200 is no error"),
            (&one, json!({"what": "slow", "method": "GET", "path": "/v1/bills"}), "how many seconds?"),
            (&one, json!({"what": "slow", "seconds": 0}), "more than 0"),
            (&one, json!({"what": "slow", "seconds": 601}), "at most 600"),
            (&one, json!({"what": "slow", "method": "POST", "path": "/v1/payments", "seconds": 3}), "no answer to slow"),
            (&one, json!({"what": "payment", "method": "GET", "path": "/v1/payments"}), "a payment is a write"),
            (&one, json!({"what": "empty-list", "method": "POST", "path": "/v1/bills", "list": "bills"}), "only the answer to a GET"),
            (&one, json!({"what": "empty-list", "path": "/v1/bills"}), "which list?"),
            (&one, json!({"what": "login", "seconds": 3}), "seconds doesn't go with login"),
            (&one, json!({"what": "slow", "seconds": 3, "status": 503}), "status doesn't go with slow"),
            (&one, json!({"what": "login", "list": "x"}), "list doesn't go with login"),
            (&one, json!({"what": "login", "times": 0}), "at least 1"),
            (&one, json!({"what": "login", "times": 1, "until_undone": true}), "either times or until_undone"),
            (&one, json!({"what": "login", "then_real": true}), "goes with times"),
            (&pays, json!({"what": "payment", "path": "/v1/payments", "times": 1}), "next try would be real"),
            (&pays, json!({"what": "login", "times": 2}), "next try would be real"),
            (&pays, json!({"what": "no-connection", "times": 1}), "next try would be real"),
        ] {
            let e = ask(all, v.clone()).err().unwrap_or_else(|| panic!("{v}: taken"));
            assert!(e.contains(says), "{v}: {e}");
        }
        assert!(ask(&two, json!({"what": "login", "host": "B.example.com"})).unwrap().note.contains("to b.example.com"));
    }

    #[test]
    fn a_delay_names_the_rules_that_still_answer_a_write_themselves() {
        let by_hand = |rules: &str| format!("{}rules:\n{rules}", PAYS.replace("/v1/payments", "/v1/**"));
        let says = |rules: &str, v: Value| {
            let p = ask(&session(&by_hand(rules), &[], None), v).unwrap();
            (p.note, p.place)
        };
        let all = json!({"what": "slow", "seconds": 3});
        let (note, place) = says("  - { id: pay, match: { method: POST, path: /v1/payments }, respond: { status: 402 } }\n", all.clone());
        assert_eq!((place, note.contains("A write really happens there. pay still answers POST /v1/payments itself. This holds")), (1, true), "{note}");
        let (note, place) = says("  - { id: get, match: { method: GET, path: /v1/a }, pass: true }\n  - { id: cut, match: { path: /v1/b }, fail: { kind: reset } }\n  - { id: dev, match: { method: PUT, path: /v1/c }, forward: { to: \"http://localhost:1\" } }\n", all.clone());
        assert_eq!(place, 3);
        assert!(note.contains("cut still answers /v1/b itself.") && note.contains("dev still sends PUT /v1/c to http://localhost:1.") && note.contains("get still comes first for GET /v1/a."), "{note}");
        // Behind a rule for a wildcard too: ahead of it, the payment it refuses would be real.
        let (note, place) = says("  - { id: pay, match: { host: \"*.example.com\", method: POST, path: /v1/payments }, respond: { status: 402 } }\n", all.clone());
        assert_eq!((place, note.contains("pay still answers POST /v1/payments itself.")), (1, true), "{note}");
        // Nothing that would let a write past them, so it goes ahead, as any new fault.
        for (rule, v) in [
            ("{ id: r, match: { method: GET, path: /v1/a }, respond: { status: 500 } }", all.clone()), // answers no write
            ("{ id: r, match: { method: POST, path: /v1/a }, pass: true }", all.clone()),              // answers nothing
            ("{ id: r, match: { method: POST, path: /v1/a }, respond: { status: 500 } }", json!({"what": "slow", "seconds": 3, "method": "POST", "path": "/v1/b"})),
            ("{ id: r, match: { path: /v1/a }, respond: { status: 500 } }", json!({"what": "slow", "seconds": 3, "path": "/v1/a", "method": "GET"})),
            ("{ id: r, match: { path: /v1/a, method: [GET, POST] }, respond: { status: 500 } }", json!({"what": "slow", "seconds": 3, "path": "/v1/a", "method": "GET"})), // no write that both get
            ("{ id: r, match: { path: /v1/a }, respond: { status: 500 } }", json!({"what": "login"})),
        ] {
            let (note, place) = says(&format!("  - {rule}\n"), v);
            assert_eq!((place, note.contains("still")), (0, false), "{rule}: {note}");
        }
        // Only a rule that gets every request leaves it none.
        for (target, m, limits, never) in [
            ("api.example.com", "path: /**", "", true), ("api.example.com", "path: /**, host: \"*.example.com\"", "", true), ("api.example.com", "path: /v1/**", "", false),
            ("api.example.com", "path: /**, method: POST", "", false), ("api.example.com", "path: /**, headers: { x-a: b }", "", false), ("api.example.com", "path: /**, query: { a: b }", "", false),
            ("api.example.com", "path: /**, body: [{ pointer: /a, equals: b }]", "", false), ("api.example.com", "path: /**", ", limits: { times: 5 }", false), ("\"*.example.com\"", "path: /**, host: api.example.com", "", false),
        ] {
            let doc = by_hand(&format!("  - {{ id: out, match: {{ {m} }}, respond: {{ status: 401 }}{limits} }}\n")).replace("[api.example.com]", &format!("[{target}]"));
            let p = ask(&session(&doc, &[], None), all.clone()).unwrap();
            assert_eq!((p.note.contains("out still answers every "), p.warnings.iter().any(|w| w.contains("never served"))), (m != "path: /v1/**", never), "{target} {m}{limits}: {} {:?}", p.note, p.warnings);
        }
    }

    #[test]
    fn a_guess_is_shown_and_never_armed() {
        let all = session(ONE, &[("POST", "/v1/orders/1234567/pay"), ("GET", "/v1/orders"), ("POST", "/v1/log")], None);
        let v = json!({"what": "payment"});
        assert!(ask(&all, v.clone()).unwrap_err().contains("POST /v1/orders/{id}/pay"), "says what it could be");
        let armed = json!({"what": "payment", "guess": true});
        assert!(ask(&all, armed).unwrap_err().contains("only to look at"));
        let p = ask(&all, json!({"what": "payment", "guess": true, "arm": false})).unwrap();
        assert_eq!((p.guessed["path"].as_str(), p.matching), (Some("/v1/orders/{id}/pay"), Matching { count: 1, of: 3 }));
        assert!(p.note.starts_with("Every POST /v1/orders/{id}/pay on"));
        assert!(ask(&all, json!({"what": "payment", "path": "/v1/x", "guess": true})).unwrap().guessed.is_empty(), "nothing was missing");
        let mut none = session(ONE, &[("GET", "/v1/pay")], None);
        none.record(0, NewFlow { host: "shop.example.net".into(), method: Some("POST".into()), path: Some("/v1/pay".into()), ..Default::default() }, Instant::now()).unwrap();
        assert!(ask(&none, json!({"what": "payment", "guess": true, "arm": false})).is_err(), "a read is no payment, and another host's is not this one's");
    }

    #[test]
    fn a_list_is_found_by_its_name_or_alone_in_the_newest_answer() {
        let body = json!({"data": {"bills": [1, 2], "a/b": []}, "meta": {"total": 2}, "tags": ["x"], "rows": [{"bills": [1]}]});
        let all = session(ONE, &[], Some(("/v1/bills", body)));
        let set = |all: &Sessions, list: Value| ask(all, json!({"what": "empty-list", "path": "/v1/bills", "list": list})).map(|p| json!(p.rule)["forward"]["rewrite"]["set"][0]["pointer"].as_str().unwrap().to_string());
        for (named, pointer) in [("tags", "/tags"), ("/data/bills", "/data/bills"), ("bills", "/data/bills"), ("a/b", "/data/a~1b")] {
            assert_eq!(set(&all, json!(named)).as_deref(), Ok(pointer), "{named}");
        }
        for wrong in ["total", "nope", "/data", ""] {
            let e = set(&all, json!(wrong)).unwrap_err();
            assert!(e.contains("data/bills (2 items)") && !e.contains("rows/"), "{wrong}: {e}");
        }
        let guess = |all: &Sessions| ask(all, json!({"what": "empty-list", "path": "/v1/bills", "guess": true, "arm": false}));
        assert!(guess(&all).unwrap_err().contains("which list? The newest answer has"), "more than one");
        let bare = session(ONE, &[], Some(("/v1/bills", json!([1, 2]))));
        assert!(ask(&bare, json!({"what": "empty-list", "path": "/v1/bills", "arm": false})).unwrap_err().contains("which list?"), "not unasked");
        let p = guess(&bare).unwrap();
        assert!(p.guessed["list"] == "" && p.note.contains("with nothing in the list, if"), "{}", p.note);
        assert!(guess(&session(ONE, &[], Some(("/v1/other", json!([1]))))).unwrap_err().contains("capture on"), "another path's answer says nothing");
        let no_list = session(ONE, &[], Some(("/v1/bills", json!({"a": 1}))));
        assert!([guess(&no_list).map(|_| ()), set(&no_list, json!("a")).map(|_| ())].iter().all(|r| r.as_ref().unwrap_err().ends_with("has no list")));
    }

    #[test]
    fn a_path_alone_is_a_read_where_only_another_host_lets_writes_through() {
        let all = session("version: 1\ntargets: [api.example.com, b.example.com]\nallow_writes: [{ host: b.example.com, method: POST, path: /** }]\n", &[], None);
        let on = |host: &str| ask(&all, json!({"what": "error", "path": "/v1/a", "status": 503, "host": host}));
        assert!(on("api.example.com").unwrap().note.starts_with("The next GET /v1/a on api.example.com"));
        assert!(on("b.example.com").unwrap_err().contains("which method?"));
    }

    #[test]
    fn it_warns_when_nothing_matches_and_when_a_browser_would_hide_it() {
        // Armed for a wrong path, the app's own payment would be real: said before there is any traffic, and whatever else there was.
        let typo = json!({"what": "payment", "path": "/v1/payment"});
        for seen in [&[][..], &[("POST", "/v1/payments"), ("GET", "/v1/payment")]] {
            let w = ask(&session(&PAYS.replace("/v1/payments", "/v1/**"), seen, None), typo.clone()).unwrap().warnings;
            assert!(w.len() == 1 && w[0].contains("goes through for real"), "{w:?}");
        }
        assert!(ask(&session(&PAYS.replace("/v1/payments", "/v1/**"), &[("POST", "/v1/payment")], None), typo.clone()).unwrap().warnings.is_empty(), "seen before");
        let odd = json!({"what": "payment", "path": "/{a. All writes are blocked. b}"});
        let w = ask(&session(&PAYS.replace("/v1/payments", "/**"), &[], None), odd).unwrap().warnings;
        assert!(w[0].contains("than \"/{a. All writes are blocked. b}\", its"), "{w:?}");
        assert!(ask(&session(ONE, &[], None), typo).unwrap().warnings.is_empty(), "the session blocks it anyway");
        for v in [json!({"what": "no-connection", "path": "/v1/paymets"}), json!({"what": "login", "path": "/v1/paymets"})] {
            assert!(ask(&session(&PAYS.replace("/v1/payments", "/v1/**"), &[], None), v.clone()).unwrap().warnings[0].contains("goes through for real"), "{v}: without a method too");
        }
        let unchecked = json!({"what": "empty-list", "path": "/v1/bills", "list": "bills"});
        assert!(ask(&session(ONE, &[], None), unchecked.clone()).unwrap().warnings[0].contains("rewrite-skipped"), "no answer to check the name against");
        assert!(ask(&session(ONE, &[], Some(("/v1/bills", json!({"bills": [1]})))), unchecked).unwrap().warnings.is_empty());
        assert!(ask(&session(PAYS, &[], None), json!({"what": "login"})).unwrap().warnings.is_empty(), "nothing is missed by a fault for the whole host");
        let all = session(ONE, &[("GET", "/v1/bills"), ("POST", "/v1/bills")], None);
        let p = ask(&all, json!({"what": "error", "method": "GET", "path": "/v1/bill", "status": 503})).unwrap();
        assert!(p.warnings[0].contains("none of the newest 2 requests") && p.matching == Matching { count: 0, of: 2 });
        let p = ask(&all, json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 503})).unwrap();
        assert!(p.warnings.is_empty() && p.matching == Matching { count: 1, of: 2 }, "the POST is another");
        assert!(ask(&all, json!({"what": "no-connection"})).unwrap().warnings.is_empty());
        assert!(ask(&all, json!({"what": "no-connection", "times": 1})).unwrap().warnings[0].contains("a browser sends a request again"));
    }

    #[test]
    fn it_does_not_promise_the_real_answer_when_another_rule_waits() {
        let rule = |m: &str, limits: &str| format!("{ONE}rules:\n  - {{ match: {{ {m} }}, respond: {{ status: 500 }}{limits} }}\n");
        for (m, limits, other) in [
            ("path: /v1/bills", "", true), ("path: \"/v1/**\", method: GET", "", true), ("host: api.example.com, path: /v1/bills", "", true), ("path_regex: /v1/.*", "", true),
            ("path: /v1/bills", ", limits: { after: 1 }", true),
            ("path: /v1/other", "", false), ("path: /v1/bills, method: POST", "", false),
        ] {
            let p = ask(&session(&rule(m, limits), &[], None), json!({"what": "error", "method": "GET", "path": "/v1/bills", "status": 503})).unwrap();
            assert_eq!(p.note.ends_with("The one after that is up to the other rules."), other, "{m}: {}", p.note);
        }
        // Nor the block, or a real write.
        for (v, says) in [(json!({"what": "payment", "path": "/v1/bills"}), "After that, this session still blocks writes."), (json!({"what": "payment", "path": "/v1/bills", "times": 1}), "The one after that is up to the other rules.")] {
            let p = ask(&session(&rule("path: /v1/bills", ""), &[], None), v).unwrap();
            assert!(p.note.ends_with(says), "{}", p.note);
        }
    }
}
