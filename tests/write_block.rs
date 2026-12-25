//! The first promise against random input: whatever comes, no write leaves without leave. A second judge, as simple as can be and sharing no
//! code with the first, looks at each decision. A generator of our own and not a library: the input comes from short lists of nasty
//! values, so a case that fails is small already.
//!
//! `WRITE_BLOCK_CASES=5000000 cargo test --test write_block` looks longer; `WRITE_BLOCK_SEED` repeats a run.
#![allow(clippy::unwrap_used)]

use std::time::{Duration, Instant};

use fault_proxy::engine::{Decision, Engine, Request};
use fault_proxy::rules::{self, Action, FailKind};
use fault_proxy::sessions::{ClientMatch, Sessions};
use serde_json::{Value, json};

/// SplitMix64.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n as u64) as usize
    }
    fn of<T: Copy>(&mut self, all: &[T]) -> T {
        all[self.roll(all.len())]
    }
    /// In one of `n` cases.
    fn one_in(&mut self, n: usize) -> bool {
        self.roll(n) == 0
    }
    fn some<T>(&mut self, most: usize, mut make: impl FnMut(&mut Self) -> T) -> Vec<T> {
        (0..self.roll(most + 1)).map(|_| make(self)).collect()
    }
}

const METHODS: [&str; 14] = ["POST", "POST", "post", "PUT", "DELETE", "PATCH", "PURGE", "GET", "get", "HEAD", "OPTIONS", "WEBSOCKET", "websocket", "WEBSOCKET?"];
const HOSTS: [&str; 8] = ["a.test", "a.test", "A.Test", "a.test.", "b.test", "x.a.test", "127.0.0.1", "::1"];
const HOST_PATTERNS: [&str; 6] = ["a.test", "a.test", "A.TEST", "b.test", "*.a.test", "127.0.0.1"];
const SEGMENTS: [&str; 39] = ["pay", "pay", "live", "PAY", "7", "", ".", "..", "%2e%2e", "%2E", ".%2e", "%252e%252e", "%25252e.", "..;x", "a%2F..%2Fb", "a%5C..", "a%2fb", "...", "..%20", "..%00", "..%09", "..%3bx", "..%3f", "..%23", ".%00.", "...%2f..", "%c0%ae%c0%ae", "%u002e%u002e", "..%252f", "7%2Fpay", "7%5cpay", "7;x=", "pay%2f%2e%2e", "%25%32%65%25%32%65", "%%32%65", "%ef%bc%8e%ef%bc%8e", "%2", "%", "..\\pay"];
const PATH_PATTERNS: [&str; 8] = ["/pay", "/pay", "/live", "/{id}", "/pay/{id}", "/pay/**", "/**", "/"];
const SERVERS: [&str; 6] = ["http://localhost:3000", "http://localhost:3000", "https://dev.test", "https://a.test", "https://x.a.test", "https://b.test:8443"];

fn entry(d: &mut Dice) -> Value {
    let mut e = json!({"path": d.of(&PATH_PATTERNS), "method": d.some(2, |d| d.of(&["POST", "post", "PUT", "DELETE", "GET", "WEBSOCKET", "PURGE"])) });
    if e["method"] == json!([]) {
        e["method"] = json!("POST");
    }
    if !d.one_in(3) {
        e["host"] = json!(if d.one_in(3) { d.of(&["localhost", "localhost", "dev.test", "a.test", "*.test"]) } else { d.of(&HOST_PATTERNS) });
    }
    e
}

/// `entries`: a rule that sends elsewhere often goes to a server that one of them names.
/// `limits`: some rules have one.
fn rule(d: &mut Dice, entries: &[Value], limits: bool) -> Value {
    let mut m = json!({});
    if d.one_in(2) { m["path"] = json!(d.of(&PATH_PATTERNS)) }
    if d.one_in(2) { m["method"] = json!(d.of(&["POST", "GET", "PUT", "OPTIONS", "WEBSOCKET"])) }
    if d.one_in(3) { m["host"] = json!(d.of(&HOST_PATTERNS)) }
    let mut r = json!({"match": m});
    let (action, what) = match d.roll(14) {
        0 => ("pass", json!(true)),
        1 => ("throttle", json!({"latency_ms": 1})),
        2 => ("forward", json!({"delay_ms": 1})),
        3 => ("forward", json!({"rewrite": {"status": 500}})),
        4 | 5 | 12 | 13 => {
            let named: Vec<&str> = entries.iter().filter_map(|e| e["host"].as_str()).filter(|h| !h.starts_with('*')).collect();
            let to = if named.is_empty() || d.one_in(3) { d.of(&SERVERS).to_string() } else { format!("https://{}", d.of(&named)) };
            ("forward", json!({"to": to}))
        }
        6 => ("respond", json!({"status": 503})),
        7 => ("block", json!({})),
        8 => ("fail", json!({"kind": "truncate", "after_bytes": 3})),
        9 => ("fail", json!({"kind": "slow_body", "bytes_per_sec": 3})),
        10 => ("fail", json!({"kind": "cut"})),
        _ => ("fail", json!({"kind": "reset"})),
    };
    r[action] = what;
    if limits && d.one_in(3) { r["limits"] = d.some(1, |d| [json!({"times": 2}), json!({"after": 1}), json!({"probability": 0.5}), json!({"window_ms": 2})][d.roll(4)].clone()).pop().unwrap_or(json!({})) }
    r
}

/// Where a request goes by this decision: the real server, the one a rule names, or nowhere.
#[derive(Debug, Clone, PartialEq)]
enum Goes {
    Nowhere,
    Real,
    To(String),
}

impl Goes {
    fn server(&self) -> Option<&str> {
        if let Self::To(server) = self { Some(server) } else { None }
    }
}

fn goes(d: &Decision) -> Goes {
    match d {
        Decision::Forward => Goes::Real,
        Decision::Rule { action, .. } => match action {
            Action::Forward(f) => f.to.clone().map_or(Goes::Real, Goes::To),
            Action::Pass(_) | Action::Throttle(_) => Goes::Real,
            // Without a `_`: a new kind has to be put on one side by somebody.
            Action::Fail(f) => match f.kind {
                FailKind::Truncate | FailKind::SlowBody | FailKind::Cut => Goes::Real,
                FailKind::Reset | FailKind::Close | FailKind::Hang | FailKind::Malformed => Goes::Nowhere,
            },
            Action::Respond(_) | Action::Block(_) => Goes::Nowhere,
        },
        Decision::Blocked | Decision::NotAllowedThere { .. } | Decision::Question { .. } => Goes::Nowhere,
    }
}

/// What a header may hold that names another method, and the methods in it.
const INSTEAD: [(&str, &[&str]); 9] = [("WEBSOCKET", &["WEBSOCKET"]), ("\u{fffd}", &["\u{fffd}"]), ("DELETE", &["DELETE"]), ("delete", &["delete"]), (" PUT", &["PUT"]), ("POST", &["POST"]), ("GET", &["GET"]), ("GET, DELETE", &["GET", "DELETE"]), ("", &[])];

/// The same for the query.
const QUERIES: [(Option<&str>, &[&str]); 6] =
    [(Some("a=1&_method=DELETE"), &["DELETE"]), (Some("%5Fmethod=p%75t"), &["put"]), (Some("_method=GET&_method=POST"), &["POST"]), (Some("_method=get"), &["get"]), (Some("_method=&method=PUT"), &[]), (Some("_methods=PUT"), &[])];

/// What a header names in place of the path, and the path a server would read in it. None: it is none, and no entry can cover it.
const ELSEWHERE: [(&str, Option<&str>); 15] = [
    ("/pay", Some("/pay")), ("/pay", Some("/pay")), ("/live", Some("/live")), ("/pay/7?x=/live", Some("/pay/7")), ("https://a.test/pay?x=1", Some("/pay")), ("HTTPS://evil.test:8/live#a", Some("/live")), ("https://a.test", Some("/")),
    ("/", Some("/")), ("/live/../pay", Some("/live/../pay")), ("/%2e%2e/pay", Some("/%2e%2e/pay")), ("pay", None), ("", None), ("?/pay", None),
    // No whole URL, as it begins with `/`.
    ("/live/x://y/pay", Some("/live/x://y/pay")), ("/://y/pay/7", Some("/://y/pay/7")),
];

struct Asked {
    method: &'static str,
    host: &'static str,
    path: String,
    headers: Vec<(String, String)>,
    host_header: Option<&'static str>,
    query: Option<&'static str>,
    /// What a header or the query names in place of the method.
    instead: Vec<&'static str>,
    elsewhere: Vec<Option<&'static str>>,
}

impl Asked {
    /// Whether an entry covers `method` on each path that a server may take it for.
    fn leave(&self, entries: &[Value], method: &str, to: Option<&str>) -> bool {
        let one = |path: &str| leave(entries, method, self.host, path, self.host_header, to);
        one(&self.path) && self.elsewhere.iter().all(|p| p.is_some_and(one))
    }
    /// Only these three are known to read: any other name in a header is a write.
    fn named_writes(&self) -> impl Iterator<Item = &'static str> {
        self.instead.iter().copied().filter(|m| !["GET", "HEAD", "OPTIONS"].iter().any(|safe| safe.eq_ignore_ascii_case(m)))
    }
    /// Whether an entry covers each method that a server may take it for.
    fn has_leave(&self, entries: &[Value], to: Option<&str>) -> bool {
        self.named_writes().chain([self.method].into_iter().filter(|m| !harmless(m))).all(|m| self.leave(entries, m, to))
    }
    fn request(&self) -> Request<'_> {
        Request { host: self.host, method: self.method, path: &self.path, query: self.query, headers: &self.headers, ..Default::default() }
    }
    fn is_write(&self) -> bool {
        !harmless(self.method)
    }
}

fn harmless(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS", "WEBSOCKET"].iter().any(|m| m.eq_ignore_ascii_case(method))
}

fn asked(d: &mut Dice, entries: &[Value]) -> Asked {
    let (mut method, mut host) = (d.of(&METHODS), d.of(&HOSTS));
    let mut path = format!("/{}", (0..=d.roll(3)).map(|_| d.of(&SEGMENTS)).collect::<Vec<_>>().join("/"));
    // Half of them come from an entry, with at most one thing of theirs changed: a hole is near what is allowed.
    if !entries.is_empty() && !d.one_in(2) {
        let e = &entries[d.roll(entries.len())];
        let changed = d.roll(5);
        if changed != 0 {
            let first = e["method"].as_str().or(e["method"][0].as_str()).unwrap();
            method = METHODS.iter().copied().find(|m| *m == first).unwrap();
        }
        if changed != 1 { host = HOSTS.iter().copied().find(|h| e["host"].as_str().is_some_and(|p| names(p, h))).unwrap_or("a.test") }
        if changed != 2 { path = e["path"].as_str().unwrap().replace("{id}", "7").replace("**", d.of(&["", "pay", "7/live"])) }
        if changed == 3 { path = format!("{path}/{}", d.of(&SEGMENTS)) }
    }
    let host_header = d.one_in(3).then(|| d.of(&["a.test", "a.test:443", "b.test", "A.TEST", "evil.test:443", "127.0.0.1", "[::1]:443", "a.test@evil.test", "a.test, evil.test", "", "a.test.", "a.test.:443", "a.test:443:443", "evil.test:443@a.test", "evil.test#a.test", "a.test/", "[a.test]"]));
    let mut headers: Vec<_> = host_header.map(|h| ("host".to_string(), h.to_string())).into_iter().collect();
    if method == "OPTIONS" && d.one_in(2) {
        headers.push(("access-control-request-method".into(), "POST".into()));
    }
    let mut instead = Vec::new();
    if d.one_in(4) {
        // One header, two, or two values in one.
        for (value, names) in d.some(2, |d| d.of(&INSTEAD)) {
            headers.push((d.of(&["x-http-method-override", "x-http-method", "x-method-override", "x_http_method_override"]).into(), value.into()));
            instead.extend(names);
        }
    }
    let mut elsewhere = Vec::new();
    if d.one_in(4) {
        // The same one twice, or both.
        for (value, path) in d.some(2, |d| d.of(&ELSEWHERE)) {
            headers.push((d.of(&["x-original-url", "x-rewrite-url", "x_original_url"]).into(), value.into()));
            elsewhere.push(path);
        }
    }
    let (query, names): (Option<&'static str>, &[&'static str]) = if d.one_in(6) { d.of(&QUERIES) } else { (None, &[]) };
    instead.extend(names);
    Asked { method, host, path, headers, host_header, query, instead, elsewhere }
}

// ---- The second judge ----

fn same(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

fn names(pattern: &str, host: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some(end) => host.trim_end_matches('.').to_lowercase().ends_with(&end.to_lowercase()),
        None => same(pattern, host),
    }
}

fn fits(pattern: &str, path: &str) -> bool {
    let (p, q): (Vec<_>, Vec<_>) = (pattern[1..].split('/').collect(), path[1..].split('/').collect());
    for (i, want) in p.iter().enumerate() {
        match (*want, q.get(i)) {
            ("**", _) => return true,
            (w, Some(got)) if w.starts_with('{') => if got.is_empty() { return false },
            (w, Some(got)) if w == *got => {}
            // `/pay/**` is for what is below /pay, and for /pay itself.
            _ => return false,
        }
    }
    p.len() == q.len()
}

/// Whether a session with these targets reads `host`. Without any, it reads the hosts that its rules name.
fn reads(targets: &[&str], rules: &[Value], host: &str) -> bool {
    let named = rules.iter().filter(|_| targets.is_empty()).filter_map(|r| r["match"]["host"].as_str());
    targets.iter().copied().chain(named).any(|p| names(p, host))
}

/// Read as a server might, layer under layer: does it hold a `.` or `..` that makes another path of it?
fn climbs(path: &str) -> bool {
    let mut path = path.to_string();
    for _ in 0..20 {
        if path.split(['/', '\\']).any(|s| matches!(s.split(';').next(), Some("." | ".."))) {
            return true;
        }
        for (code, sign) in [("%2e", "."), ("%2E", "."), ("%2f", "/"), ("%2F", "/"), ("%5c", "\\"), ("%5C", "\\"), ("%25", "%")] {
            path = path.replace(code, sign);
        }
    }
    false
}

/// Whether an entry gives leave for `method` on `path`: at the real `host`, or at the server that a rule named.
fn leave(entries: &[Value], method: &str, host: &str, path: &str, host_header: Option<&str>, to: Option<&str>) -> bool {
    let other_host = |h: &str| !same(h.strip_suffix(":443").unwrap_or(h).trim_matches(['[', ']']), host);
    if climbs(path) || to.is_none() && host_header.is_some_and(other_host) {
        return false;
    }
    entries.iter().any(|e| {
        let methods: Vec<&str> = e["method"].as_str().into_iter().chain(e["method"].as_array().into_iter().flatten().filter_map(Value::as_str)).collect();
        let at = match (e["host"].as_str(), to) {
            (None, None) => true,
            (Some(h), None) => names(h, host),
            // Written out, or it was not meant for that server.
            (h, Some(to)) => h.is_some_and(|h| !h.starts_with('*') && same(h, to.split_once("://").unwrap().1.split(':').next().unwrap())),
        };
        at && methods.iter().any(|m| m.eq_ignore_ascii_case(method)) && fits(e["path"].as_str().unwrap(), path)
    })
}

/// The seed, how many cases, and the dice. The seed is printed: a red run says how to have it again.
fn dice(cases: u64) -> (u64, u64, Dice) {
    let number = |name: &str| std::env::var(name).ok().map(|v| v.parse::<u64>().unwrap());
    let seed = number("WRITE_BLOCK_SEED").unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64);
    println!("WRITE_BLOCK_SEED={seed}");
    (seed, number("WRITE_BLOCK_CASES").unwrap_or(cases), Dice(seed))
}

#[test]
fn whatever_comes_no_write_leaves_without_leave() {
    let (seed, cases, mut d) = dice(8_000);
    // So that nobody is content with a run in which nothing happened: writes with leave, with leave elsewhere, kept back; messages with and without.
    let mut seen = [0u64; 5];
    let mut taken = 0;
    for case in 0..cases {
        let entries = d.some(3, entry);
        let mut rules = d.some(4, |d| rule(d, &entries, true));
        let targets = d.some(2, |d| d.of(&HOST_PATTERNS));
        let doc = json!({"version": 1, "targets": targets, "allow_writes": entries, "rules": rules}).to_string();
        let Ok(parsed) = rules::parse(&doc) else { continue };
        let start = Instant::now();
        let Ok(mut engine) = Engine::new(&parsed, d.0, start) else { continue };
        taken += 1;
        for step in 0..4 {
            let a = asked(&mut d, &entries);
            let Asked { method, host, path, headers, .. } = &a;
            let (method, host) = (*method, *host);
            let req = a.request();
            let now = start + Duration::from_millis(step);
            let told = || format!("WRITE_BLOCK_SEED={seed}, case {case}, step {step}: {method} {host}{path}?{:?} {headers:?} by {doc}", a.query);
            // What isn't read passes whole, writes too: on this answer everything hangs.
            assert_eq!(engine.is_target(host), reads(&targets, &rules, host), "whether {host} is read: {}", told());
            // As the proxy asks: one that no rule may judge is asked for its leave alone.
            let decision = if engine.is_target(host) { engine.decide(&req, now) } else if engine.may_send(&req) { engine.unjudged(&req) } else { Decision::Blocked };
            let may = |to: Option<&str>| a.has_leave(&entries, to);
            let to = match goes(&decision) {
                Goes::Nowhere => None,
                gone => Some(gone.server().map(str::to_string)),
            };
            if a.is_write() || a.named_writes().next().is_some() {
                match &to {
                    Some(to) => {
                        assert!(may(to.as_deref()), "a write left without leave: {} gives {decision:?}", told());
                        seen[usize::from(to.is_some())] += 1;
                    }
                    None => seen[2] += 1,
                }
                // The other way round, or a block of everything would be the best of all: with leave and no rule it goes.
                if rules.is_empty() && may(None) && !path.contains('%') {
                    assert!(matches!(to, Some(None)), "kept back in spite of its leave: {} gives {decision:?}", told());
                }
            }
            // What an app sends over a WebSocket is a write, wherever the opening went.
            if method.eq_ignore_ascii_case("WEBSOCKET") && let Some(to) = &to {
                let opening = Request { method: "WEBSOCKET", ..req.clone() };
                let server = to.as_deref().map(|to| rules::destination(to).unwrap());
                let talks = engine.may_talk(&opening, server.as_ref());
                assert!(!talks || a.leave(&entries, method, to.as_deref()), "a message left without leave: {}", told());
                seen[3 + usize::from(talks)] += 1;
            }
            match d.roll(12) {
                0 => engine.reset(now),
                1 => {
                    engine.disarm_all(false);
                    rules.clear();
                }
                _ => {}
            }
        }
    }
    println!("{taken} of {cases} documents taken; writes with leave {}, elsewhere {}, kept back {}; sockets without leave {}, with {}", seen[0], seen[1], seen[2], seen[3], seen[4]);
    assert!(seen.iter().all(|n| *n > cases / 1000), "too little happened to prove anything: {seen:?}");
}

/// One of several sessions, as the second judge sees it.
struct Mine {
    name: &'static str,
    targets: Vec<&'static str>,
    entries: Vec<Value>,
    rules: Vec<Value>,
}

/// Several sessions side by side: what any of them reads is read for all, and each write is judged by its own app's session. One ends, or its rules
/// are undone. Afterwards nothing leaves without leave either; and where a write that was kept back can leave now, zesty had said so before.
#[test]
fn what_an_end_or_an_undo_lets_out_is_said_before() {
    let (seed, cases, mut d) = dice(3_000);
    // Writes that left, that were kept back, and those that an end and an undo let out.
    let mut seen = [0u64; 4];
    for case in 0..cases {
        let start = Instant::now();
        let mut all: Vec<Mine> = Vec::new();
        for name in ["default", "one", "two"] {
            let entries = if d.one_in(2) { Vec::new() } else { d.some(2, entry) };
            all.push(Mine { name, targets: d.some(1, |d| d.of(&HOST_PATTERNS)), rules: d.some(2, |d| rule(d, &entries, false)), entries });
        }
        let parsed: Vec<_> = all.iter().map(|m| rules::parse(&json!({"version": 1, "targets": m.targets, "allow_writes": m.entries, "rules": m.rules}).to_string())).collect();
        let Ok(docs) = parsed.into_iter().collect::<Result<Vec<_>, _>>() else { continue };
        let mut sessions = Sessions::new(&docs[0], 1, start).unwrap();
        for (m, doc) in all.iter().zip(&docs).skip(1) {
            sessions.create(m.name, ClientMatch::default(), doc, None, start).unwrap();
        }
        let writes: Vec<(usize, Asked)> = (0..12).map(|_| { let app = d.roll(3); (app, asked(&mut d, &all[app].entries)) }).filter(|(_, a)| a.is_write()).collect();
        // As the proxy does it: a host that no session reads passes whole, else the app's own session decides; with that gone, `default`.
        let fate = |sessions: &mut Sessions, name: &str, a: &Asked| {
            if !sessions.any_targets(a.host) {
                return Goes::Real;
            }
            let name = if sessions.get(name).is_some() { name } else { "default" };
            let engine = &mut sessions.get_mut(name).unwrap().engine;
            let req = a.request();
            goes(&if engine.is_target(a.host) { engine.decide(&req, start) } else if engine.may_send(&req) { engine.unjudged(&req) } else { Decision::Blocked })
        };
        let judge = |all: &[Mine], sessions: &mut Sessions, told: &dyn Fn() -> String| -> Vec<Goes> {
            writes.iter().map(|(app, a)| {
                let name = ["default", "one", "two"][*app];
                let gone = fate(sessions, name, a);
                let own = all.iter().find(|m| m.name == name).unwrap_or(&all[0]);
                let unread = !all.iter().any(|m| reads(&m.targets, &m.rules, a.host));
                assert!(gone == Goes::Nowhere || gone == Goes::Real && unread || a.has_leave(&own.entries, gone.server()), "a write of {name}'s app left without leave: {} {}{} {:?} went {gone:?}: {}", a.method, a.host, a.path, a.headers, told());
                gone
            }).collect()
        };
        let which = d.roll(3);
        let ends = which > 0 && d.one_in(2);
        let told = || format!("WRITE_BLOCK_SEED={seed}, case {case}, {} {}: {}", if ends { "the end of" } else { "all undone in" }, ["default", "one", "two"][which], docs.iter().map(|doc| serde_json::to_string(doc).unwrap()).collect::<Vec<_>>().join(" | "));
        let before = judge(&all, &mut sessions, &told);
        let warned = if ends {
            let why = sessions.if_ended(all[which].name);
            sessions.end(all[which].name).unwrap();
            all.remove(which);
            why
        } else {
            let engine = &mut sessions.get_mut(all[which].name).unwrap().engine;
            let why = engine.if_all_undone().map(str::to_string);
            engine.disarm_all(false);
            all[which].rules.clear();
            why
        };
        let after = judge(&all, &mut sessions, &told);
        for ((was, is), (_, a)) in before.iter().zip(&after).zip(&writes) {
            seen[usize::from(*was == Goes::Nowhere)] += 1;
            if *was == Goes::Nowhere && *is != Goes::Nowhere {
                seen[3 - usize::from(ends)] += 1;
                assert!(warned.is_some(), "it lets {} {}{} out, and nothing was said before: {}", a.method, a.host, a.path, told());
            }
        }
    }
    println!("writes that left {}, kept back {}; let out by an end {}, by an undo {}", seen[0], seen[1], seen[2], seen[3]);
    assert!(seen.iter().all(|n| *n > cases / 500), "too little happened to prove anything: {seen:?}");
}
