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
            d.of(&["", "", "", ", limits: { times: 1 }", ", limits: { after: 1 }", ", limits: { probability: 0.5 }", ", limits: { window_ms: 500 }"]),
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

/// What becomes of a request, and which rule decided. `gone`: rules undone before. `first`: one that came just before it.
fn fate(doc: &Document, gone: &[&str], first: Option<&Request<'_>>, req: &Request<'_>) -> (Fate, Option<String>) {
    let now = Instant::now();
    let mut e = Engine::new(doc, 1, now).unwrap();
    for id in gone {
        e.disarm(id);
    }
    if !e.is_target(req.host) {
        return (Fate::Real, None);
    }
    if let Some(first) = first {
        judged(&mut e, first, now);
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
    let (mut claims, mut needed, mut warned, mut to_spare) = (0, 0, 0, 0);
    for n in 0..600 {
        let text = session(&mut dice);
        let doc = rules::parse(&text).unwrap_or_else(|e| panic!("{text}{e}"));
        let e = Engine::new(&doc, 1, Instant::now()).unwrap();
        let ids: Vec<String> = doc.rules.iter().map(|r| r.id.clone().unwrap()).collect();
        let all: Vec<&str> = ids.iter().map(String::as_str).collect();
        // Looked at when the time of each `window_ms` is over. An upload that began before that is still judged as `fate` does.
        let later = Engine::new(&doc, 1, Instant::now() - Duration::from_secs(1)).unwrap();
        for (r, late) in e.rules().iter().zip(later.rules()) {
            let wrong = |what: &str, q: &Request<'_>| format!("session {n}, {what}: {} {}{}\n  {}: {}\n  {:?}\n{text}", q.method, q.host, q.path, r.id, r.says, r.if_undone);
            let before_needed = needed;
            for q in every_request() {
                let (before, by) = fate(&doc, &[], None, &q);
                // Undoing it, or all: a write that is real then and wasn't before was warned of. Also when a read came first, as that
                // can use up a rule that the write needs. A warning for nothing is allowed.
                for first in [None, Some(Request { method: "GET", ..q.clone() })].iter().filter(|_| is_write(q.method)) {
                    if out(&fate(&doc, &[], first.as_ref(), &q).0) {
                        continue;
                    }
                    if out(&fate(&doc, &[&r.id], first.as_ref(), &q).0) {
                        needed += 1;
                        assert!(r.if_undone.is_some() && late.if_undone.is_some(), "{}", wrong("undone without a warning", &q));
                    }
                    if out(&fate(&doc, &all, first.as_ref(), &q).0) {
                        assert!(e.if_all_undone().is_some() && later.if_all_undone().is_some(), "{}", wrong("all undone without a warning", &q));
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
                let does = said.name("does").map_or("is blocked", |d| d.as_str().split(", until ").next().unwrap());
                let holds = if nothing {
                    before != Fate::Real
                } else if does.contains("only if allow_writes") && is_write(q.method) || does.ends_with(", if allow_writes lets it") {
                    continue;
                } else if does.contains("but a write gets a 403") && is_write(q.method) || does.starts_with("gets a 403: no allow_writes") {
                    before == Fate::Refused
                } else if does.starts_with("goes to ") {
                    matches!(before, Fate::Real | Fate::Sent) && by.as_ref() == Some(&r.id)
                } else if does.starts_with("goes on to the real API") || does.starts_with("gets its real answer") || does.starts_with("gets the real answer") {
                    before == Fate::Real && by.as_ref() == Some(&r.id)
                } else {
                    before == Fate::Kept && by.as_ref() == Some(&r.id)
                };
                claims += 1;
                assert!(holds, "{}\n  it is {before:?}, by {by:?}", wrong("it says otherwise", &q));
            }
            warned += usize::from(r.if_undone.is_some());
            to_spare += usize::from(r.if_undone.is_some() && needed == before_needed);
        }
    }
    println!("undoing: {warned} warnings, {to_spare} of them for nothing");
    assert!(claims > 2000 && needed > 500, "too few to mean anything: {claims} claims, {needed} writes let out");
}

/// What becomes of a request of this client, with all the sessions there are: read when any of them reads the host, and judged by
/// the client's own.
fn fate_among(s: &mut Sessions, client: &Client, header: Option<&str>, q: &Request<'_>) -> Fate {
    if !s.any_targets(q.host) {
        return Fate::Real;
    }
    let own = s.pick_instance(client, header);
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
    let (mut let_out, mut warned, mut to_spare) = (0, 0, 0);
    let from = |last: u8| std::net::IpAddr::from([10, 0, 0, last]);
    for n in 0..600 {
        // `default`, the phone's own session that ends, and another one beside them.
        let texts = [session(&mut dice), session(&mut dice), session(&mut dice)].map(|t| t.replace(", limits: { probability: 0.5 }", "").replace(", limits: { after: 1 }", ""));
        let docs = [0, 1, 2].map(|i| rules::parse(&texts[i]).unwrap());
        // The one that ends is reached by its source, by its port, or only by the header.
        let own = [ClientMatch { source: Some(from(2)), ..Default::default() }, ClientMatch { port: Some(8901), ..Default::default() }, ClientMatch::default()][n % 3].clone();
        let make = || {
            let now = Instant::now();
            let mut s = Sessions::new(&docs[0], 1, now).unwrap();
            s.create("phone", own.clone(), &docs[1], None, now).unwrap();
            s.create("other", ClientMatch { source: Some(from(3)), ..Default::default() }, &docs[2], None, now).unwrap();
            s.get_mut("phone").unwrap().ttl = Some(Duration::from_secs(60));
            s
        };
        let note = make().if_ended("phone");
        assert_eq!(make().expire(Instant::now() + Duration::from_secs(1_000_000)), [("phone".to_string(), note.clone())], "session {n}");
        let before_let_out = let_out;
        // Its own client, one that names it in the header, from anywhere, and the others beside it.
        for (last, port, header) in [(2, own.port, None), (2, None, Some("phone")), (3, None, Some("phone")), (3, None, None), (4, None, None)] {
            let client = Client { source: from(last), port, wireguard_peer: None };
            for q in every_request().filter(|q| is_write(q.method)) {
                let mut after = make();
                after.end("phone").unwrap();
                if !out(&fate_among(&mut make(), &client, header, &q)) && out(&fate_among(&mut after, &client, header, &q)) {
                    let_out += 1;
                    assert!(note.is_some(), "session {n}: {} {}{} from {last}, {header:?}, is real once it has ended, unsaid\ndefault: {}\nphone: {}\nother: {}", q.method, q.host, q.path, texts[0], texts[1], texts[2]);
                }
            }
        }
        warned += usize::from(note.is_some());
        to_spare += usize::from(note.is_some() && let_out == before_let_out);
    }
    println!("ending: {warned} warnings, {to_spare} of them for nothing");
    assert!(let_out > 1000 && warned < 600, "too few to mean anything: {let_out} let out, {warned} warned");
}

/// Reading one host more blocks its writes, and can let out another's all the same: by a rule that is for any host.
#[test]
fn no_host_is_added_and_lets_a_write_out_unsaid() {
    let mut dice = Dice(3);
    let (mut let_out, mut warned) = (0, 0);
    let client = Client { source: std::net::IpAddr::from([10, 0, 0, 2]), port: None, wireguard_peer: None };
    let all = rules::parse("version: 1\ntargets: ['*.localhost', example.net]\n").unwrap();
    for n in 0..300 {
        let text = session(&mut dice).replace(", limits: { probability: 0.5 }", "");
        let doc = rules::parse(&text).unwrap();
        for host in HOSTS {
            // Another session reads every host already, so none is new to zesty.
            let make = |more: bool| {
                let now = Instant::now();
                let mut s = Sessions::new(&doc, 1, now).unwrap();
                s.create("other", ClientMatch { source: Some([10, 0, 0, 3].into()), ..Default::default() }, &all, None, now).unwrap();
                if more {
                    s.get_mut("default").unwrap().engine.add_target(host);
                }
                s
            };
            let before = make(false).get("default").unwrap().engine.hosts();
            let after = make(true).get("default").unwrap().engine.hosts();
            assert!(before.iter().all(|h| after.contains(h)) && after.iter().any(|h| host_matches(h, host)), "session {n}: {before:?} and {host} gave {after:?}\n{text}");
            let warns = make(false).get("default").unwrap().engine.grants_writes();
            warned += usize::from(warns);
            for q in every_request().filter(|q| is_write(q.method)) {
                for first in [None, Some(Request { host, method: "GET", path: q.path, ..Default::default() })] {
                    let fate = |more: bool| {
                        let mut s = make(more);
                        if let Some(f) = &first {
                            fate_among(&mut s, &client, None, f);
                        }
                        fate_among(&mut s, &client, None, &q)
                    };
                    if !out(&fate(false)) && out(&fate(true)) {
                        let_out += 1;
                        assert!(warns, "session {n}, {host} added: {} {}{} is real, unsaid\n{text}", q.method, q.host, q.path);
                    }
                }
            }
        }
    }
    println!("adding: {warned} warnings, {let_out} writes let out");
    assert!(let_out > 20 && warned < 1200, "too few to mean anything: {let_out} let out");
}
