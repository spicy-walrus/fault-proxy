//! Every sentence about a rule against what the engine then does, over many small sessions made at random (always the same ones).
//! The sentence is read as a person reads it: from its words alone.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use fault_proxy::engine::{Decision, Engine, Request, is_write};
use fault_proxy::rules::{self, Action, Document, FailKind, Forward, host_matches};
use fault_proxy::sessions::{Client, ClientMatch, Sessions};

const HOSTS: [&str; 4] = ["api.localhost", "other.localhost", "deep.api.localhost", "example.net"];
const METHODS: [&str; 3] = ["GET", "POST", "DELETE"];
const PATHS: [&str; 3] = ["/pay", "/a", "/a/b"];

/// Numbers that look random, the same in each run.
struct Dice(u64);

impl Dice {
    fn of<'a>(&mut self, faces: &[&'a str]) -> &'a str {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        faces[(self.0 >> 33) as usize % faces.len()]
    }
}

fn session(d: &mut Dice) -> String {
    let mut text = format!(
        "version: 1\ntargets: {}\nallow_writes: {}\nrules:\n",
        d.of(&["[]", "[api.localhost]", "['*.localhost']", "[api.localhost, example.net]"]),
        d.of(&["[]", "[]", "[{ method: POST, path: /pay }]", "[{ method: [POST, DELETE], path: '/**' }]", "[{ host: api.localhost, method: POST, path: '/**' }]", "[{ host: localhost, method: POST, path: '/**' }]", "[{ host: api.localhost, method: [POST, DELETE], path: '/**' }, { host: localhost, method: POST, path: '/**' }]"]),
    );
    for id in &["r1", "r2", "r3"][..d.of(&["1", "2", "3"]).parse::<usize>().unwrap()] {
        text += &format!(
            "  - {{ id: {id}, match: {{ {}{}path: {} }}, {}{} }}\n",
            d.of(&["", "host: api.localhost, ", "host: '*.localhost', ", "host: '*.api.localhost', ", "host: example.net, "]),
            d.of(&["", "method: GET, ", "method: POST, ", "method: [GET, DELETE], "]),
            d.of(&["/pay", "/a", "'/{x}'", "'/**'"]),
            d.of(&["respond: { status: 402 }", "block: {}", "pass: true", "throttle: { latency_ms: 5 }", "fail: { kind: reset }", "forward: { to: 'http://localhost:1' }", "forward: { to: 'https://api.localhost' }", "forward: { delay_ms: 5 }"]),
            d.of(&["", "", "", ", limits: { times: 1 }", ", limits: { after: 1 }", ", limits: { probability: 0.5 }"]),
        );
    }
    text
}

#[derive(Debug, Clone, PartialEq)]
enum Fate {
    /// The real API gets it: unread, or sent on.
    Real,
    /// The write block, or a rule's own server that may not have it.
    Refused,
    /// Answered here.
    Kept,
    /// Sent to an address that a rule names. Nobody here can know whose API is there.
    Sent,
}

/// Whether the request leaves for a server: the real API, or one that may be.
fn out(fate: &Fate) -> bool {
    matches!(fate, Fate::Real | Fate::Sent)
}

/// What becomes of a request, and which rule decided. `gone`: rules undone before.
fn fate(doc: &Document, gone: &[&str], req: &Request<'_>) -> (Fate, Option<String>) {
    let now = Instant::now();
    let mut e = Engine::new(doc, 1, now).unwrap();
    for id in gone {
        e.disarm(id);
    }
    if !e.is_target(req.host) {
        return (Fate::Real, None);
    }
    judged(&mut e, req, now)
}

fn judged(e: &mut Engine, req: &Request<'_>, now: Instant) -> (Fate, Option<String>) {
    match e.decide(req, now + Duration::from_millis(1)) {
        Decision::Forward => (Fate::Real, None),
        Decision::Blocked => (Fate::Refused, None),
        Decision::NotAllowedThere { rule_id, .. } => (Fate::Refused, Some(rule_id)),
        Decision::Question { .. } => unreachable!("no browser's question is asked here"),
        Decision::Rule { rule_id, action, .. } => {
            let fate = match &action {
                Action::Pass(_) | Action::Throttle(_) | Action::Forward(Forward { to: None, .. }) => Fate::Real,
                // The API's own address, or one that may be.
                Action::Forward(Forward { to: Some(to), .. }) => if HOSTS.iter().any(|h| to.ends_with(&format!("//{h}"))) { Fate::Real } else { Fate::Sent },
                Action::Fail(f) if matches!(f.kind, FailKind::Truncate | FailKind::SlowBody) => Fate::Real,
                _ => Fate::Kept,
            };
            (fate, Some(rule_id))
        }
    }
}

fn every_request() -> impl Iterator<Item = Request<'static>> {
    HOSTS.iter().flat_map(|host| METHODS.iter().flat_map(move |method| PATHS.iter().map(move |path| Request { host, method, path, ..Default::default() })))
}

#[test]
fn no_sentence_says_something_that_does_not_happen() {
    let words = regex::Regex::new(r"(?x)^(?:Does\ nothing:\ this\ session\ blocks\ )?(?i:every|the\ next|each\ of\ the\ next\ \d+:)\ (?P<method>[A-Z]+(?:\ or\ [A-Z]+)*|request|read)(?:\ for)?(?:\ (?P<path>/\S*))?(?:\ (?:on|to)\ (?P<hosts>\S+(?:,\ \S+)*(?:\ or\ \S+)?))?(?:\ (?P<does>(?:gets|goes|is)\ .*))?\.$").unwrap();
    let mut dice = Dice(1);
    let (mut claims, mut warned, mut told) = (0, 0, 0);
    for n in 0..600 {
        let text = session(&mut dice);
        let doc = rules::parse(&text).unwrap_or_else(|e| panic!("{text}{e}"));
        let e = Engine::new(&doc, 1, Instant::now()).unwrap();
        let ids: Vec<String> = doc.rules.iter().map(|r| r.id.clone().unwrap()).collect();
        let all: Vec<&str> = ids.iter().map(String::as_str).collect();
        let all_undone = e.now_all_undone();
        for r in e.rules() {
            let undone = e.now_undone(&r.id);
            let wrong = |what: &str, q: &Request<'_>| format!("session {n}, {what}: {} {}{}\n  {}: {}\n  {:?}\n{text}", q.method, q.host, q.path, r.id, r.says, r.if_undone);
            for q in every_request() {
                let (before, by) = fate(&doc, &[], &q);
                // What it says once undone, against a session without it.
                if let Some(said) = &undone {
                    assert!(r.if_undone.is_none(), "{}", wrong("a warning, and all is well", &q));
                    told += usize::from(holds_after(said, &q, &fate(&doc, &[&r.id], &q).0).unwrap_or_else(|| panic!("{}\n  undone: {said}", wrong("untrue once undone", &q))));
                } else {
                    assert!(r.if_undone.is_some(), "{}", wrong("undoing it says nothing", &q));
                }
                if let Some(said) = &all_undone {
                    told += usize::from(holds_after(said, &q, &fate(&doc, &all, &q).0).unwrap_or_else(|| panic!("{}\n  all undone: {said}", wrong("untrue once all are undone", &q))));
                }
                // Undoing it, or all: a write that is real then and wasn't before was warned of.
                if is_write(q.method) && !out(&before) {
                    if out(&fate(&doc, &[&r.id], &q).0) {
                        warned += 1;
                        assert!(r.if_undone.is_some(), "{}", wrong("undone without a warning", &q));
                    }
                    if out(&fate(&doc, &all, &q).0) {
                        assert!(e.if_all_undone().is_some(), "{}", wrong("all undone without a warning", &q));
                    }
                }
                let nothing = r.says.starts_with("Does nothing");
                if nothing {
                    assert_ne!(by.as_ref(), Some(&r.id), "{}", wrong("it does something", &q));
                }
                // What is left open can't be false: another rule first, a chance, one still to skip.
                // After "Unless a or b takes it first" the rest holds when neither did.
                let (first, says) = r.says.strip_prefix("Unless ").and_then(|s| s.split_once(" takes it first, ")).unwrap_or(("", &r.says));
                if by.as_ref().is_some_and(|by| first.replace(" or ", ", ").split(", ").any(|id| id == by)) || r.says.contains("by chance") || r.says.contains("After ") || nothing && !r.says.contains("blocks") {
                    continue;
                }
                let said = words.captures(says).unwrap_or_else(|| panic!("no sentence I can read: {}", r.says));
                let method = match &said["method"] {
                    "request" => true,
                    "read" => !is_write(q.method),
                    named => named.split(" or ").any(|m| m == q.method),
                };
                let path = said.name("path").is_none_or(|p| rules::PathPattern::parse(p.as_str()).unwrap().matches(q.path));
                let host = said.name("hosts").is_none_or(|h| h.as_str().replace(" or ", ", ").split(", ").any(|h| host_matches(h, q.host)));
                if !(method && path && host) {
                    continue;
                }
                let does = said.name("does").map_or("is blocked", |d| d.as_str());
                let holds = if nothing {
                    before != Fate::Real
                } else if does.contains("only if allow_writes") && is_write(q.method) || does.ends_with(", if allow_writes lets it") {
                    continue;
                } else if does.contains("but a write gets a 403") && is_write(q.method) || does.starts_with("gets a 403: no allow_writes") {
                    before == Fate::Refused
                } else if does.starts_with("goes to ") {
                    matches!(before, Fate::Real | Fate::Sent) && by.as_ref() == Some(&r.id) && !(before == Fate::Real && does.contains("not to the real API"))
                } else if does.starts_with("goes on to the real API") || does.starts_with("gets its real answer") || does.starts_with("gets the real answer") {
                    before == Fate::Real && by.as_ref() == Some(&r.id)
                } else {
                    before == Fate::Kept && by.as_ref() == Some(&r.id)
                };
                claims += 1;
                assert!(holds, "{}\n  it is {before:?}, by {by:?}", wrong("it says otherwise", &q));
            }
        }
    }
    assert!(claims > 2000 && warned > 500 && told > 5000, "too few to mean anything: {claims} claims, {warned} warnings needed, {told} told once undone");
}

/// Whether what is said once a rule is undone speaks of this request; None: it does, and it isn't so.
fn holds_after(said: &str, q: &Request<'_>, fate: &Fate) -> Option<bool> {
    static WORDS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^(?:Undone|All undone), every (?P<method>[A-Z]+(?: or [A-Z]+)*|request|read)(?: for)?(?: (?P<path>/\S*))?(?: (?:on|to) (?P<hosts>\S+(?:, \S+)*(?: or \S+)?))? (?P<does>(?:gets|goes|is) .*)\.$").unwrap());
    if said.contains("did nothing here") || said.contains("reads no host") {
        return Some(false);
    }
    let is = WORDS.captures(said).unwrap_or_else(|| panic!("no sentence I can read: {said}"));
    let write = is_write(q.method);
    let does = &is["does"];
    let both = does.contains("a write");
    let method = match &is["method"] {
        "request" => true,
        "read" => !write || both,
        named => named.split(" or ").any(|m| m == q.method),
    };
    let path = is.name("path").is_none_or(|p| rules::PathPattern::parse(p.as_str()).unwrap().matches(q.path));
    let host = is.name("hosts").is_none_or(|h| h.as_str().replace(" or ", ", ").split(", ").any(|h| host_matches(h, q.host)));
    if !(method && path && host) || does.contains("other rules") {
        return Some(false);
    }
    let so = match (write, does) {
        (true, d) if d.contains("if allow_writes lets it") => matches!(fate, Fate::Real | Fate::Refused),
        (true, d) if d.contains("a 403") => *fate == Fate::Refused,
        _ => *fate == Fate::Real,
    };
    so.then_some(true)
}

/// What becomes of a request of this client, with all the sessions there are: read when any of them reads the host, and judged by
/// the client's own.
fn fate_among(s: &mut Sessions, client: &Client, q: &Request<'_>) -> Fate {
    if !s.any_targets(q.host) {
        return Fate::Real;
    }
    let own = s.pick_instance(client, None);
    let e = &mut s.by_instance_mut(own).unwrap().engine;
    match e.is_target(q.host) {
        true => judged(e, q, Instant::now()).0,
        false if e.may_send(q) => Fate::Real,
        false => Fate::Refused,
    }
}

#[test]
fn no_session_ends_and_lets_a_write_out_unsaid() {
    let mut dice = Dice(2);
    let (mut let_out, mut quiet) = (0, 0);
    for n in 0..400 {
        // `default`, the phone's own session that ends, and another one beside them.
        let texts = [session(&mut dice), session(&mut dice), session(&mut dice)].map(|t| t.replace(", limits: { probability: 0.5 }", "").replace(", limits: { after: 1 }", ""));
        let docs = [0, 1, 2].map(|i| rules::parse(&texts[i]).unwrap());
        let phone = std::net::IpAddr::from([10, 0, 0, 2]);
        // Every other one has only a port: its app may go on by a connection still open.
        let port = (n % 2 == 1).then_some(8901);
        let make = || {
            let now = Instant::now();
            let mut s = Sessions::new(&docs[0], 1, now).unwrap();
            s.create("phone", ClientMatch { source: port.is_none().then_some(phone), port, ..Default::default() }, &docs[1], None, now).unwrap();
            s.create("other", ClientMatch { source: Some([10, 0, 0, 3].into()), ..Default::default() }, &docs[2], None, now).unwrap();
            s.get_mut("phone").unwrap().ttl = Some(Duration::from_secs(60));
            s
        };
        let client = Client { source: phone, port, wireguard_peer: None };
        let note = make().if_ended("phone").unwrap_or_default();
        let by_itself = make().expire(Instant::now() + Duration::from_secs(1_000_000));
        assert_eq!(by_itself, [("phone".to_string(), Some(note.clone()).filter(|n| !n.is_empty()))], "session {n}");
        let named = |host: &str| note.split([' ', ',']).any(|w| w.contains('.') && host_matches(w, host));
        quiet += usize::from(note.is_empty());
        for q in every_request().filter(|q| is_write(q.method)) {
            let before = fate_among(&mut make(), &client, &q);
            let mut after = make();
            after.end("phone").unwrap();
            if !out(&before) && out(&fate_among(&mut after, &client, &q)) {
                let_out += 1;
                assert!(named(q.host), "session {n}: {} {}{} is real once it has ended, and it says: {note:?}\ndefault: {}\nphone: {}\nother: {}", q.method, q.host, q.path, texts[0], texts[1], texts[2]);
            }
        }
    }
    assert!(let_out > 300 && quiet > 20, "too few to mean anything: {let_out} let out, {quiet} without a note");
}
