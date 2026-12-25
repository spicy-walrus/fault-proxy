//! The rule engine for one session: which rule (if any) handles a request, limits, sequences, the write block,
//! and expectations. No I/O: the proxy asks, the engine answers.

use std::collections::VecDeque;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

use crate::says::{Now, Spent, Writes, says};
use crate::rules::{
    Action, BodyCheck, Count, Destination, Document, Expectation, FailKind, Forward, HeaderMatch, Match, PathPattern, QueryMatch, Respond, Rule, WriteAllowance, climbs, host_matches,
};

/// What the proxy knows about a request when it asks the engine.
#[derive(Debug, Clone, Default)]
pub struct Request<'a> {
    pub host: &'a str,
    pub method: &'a str,
    /// Path without the query string.
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// Lower-case header names.
    pub headers: &'a [(String, String)],
    pub body: Option<&'a Value>,
    /// The raw body's length in bytes (what the history budget counts).
    pub body_len: usize,
}

impl Request<'_> {
    /// The method of the request a browser asks about first, if this is that question (a CORS preflight).
    fn asks_for(&self) -> Option<&str> {
        let header = |name: &str| self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
        header("access-control-request-method").filter(|_| self.method.eq_ignore_ascii_case("OPTIONS") && header("origin").is_some())
    }
}

/// Whether `m` is meant for `req`. A browser's question is not the app's own request: only what names OPTIONS means it.
fn meant_for(m: &Match, req: &Request<'_>) -> bool {
    req.asks_for().is_none() || m.method.as_ref().is_some_and(|ms| ms.contains("OPTIONS"))
}

/// Whether what counts by `m` counts `req`. An app opens a WebSocket again by itself, once a second if need be: only what names one means it.
fn counted_by(m: &Match, req: &Request<'_>) -> bool {
    meant_for(m, req) && (req.method != WEBSOCKET || m.method.as_ref().is_some_and(|ms| ms.contains(WEBSOCKET)))
}

/// The same for a rule. One that counts nothing takes an opening like any other request.
fn rule_for(r: &Rule, req: &Request<'_>) -> bool {
    let counts = r.limits.times.is_some() || r.limits.after > 0 || r.limits.probability.is_some() || matches!(&r.action, Action::Respond(a) if !a.sequence.is_empty());
    if counts { counted_by(&r.matcher, req) } else { meant_for(&r.matcher, req) }
}

/// The engine's answer.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // one per request, never stored in bulk
pub enum Decision {
    /// A rule handles it. A `respond` has only the answer to send, the next one of a `sequence`.
    /// `from_flow`: it was made from an answer, to change the next one.
    Rule { arm: u64, rule_id: String, action: Action, from_flow: bool },
    /// No rule: forward unchanged.
    Forward,
    /// A write that a rule would send to another server (`forward.to`), which no `allow_writes` entry names. It stops
    /// here: moving on to the next rule could send it to the real backend instead.
    NotAllowedThere { arm: u64, rule_id: String, host: String },
    /// A write (POST, PUT, PATCH, DELETE) to a target host that no rule answers and nothing allows.
    Blocked,
    /// A browser asks whether a page may send a request with this method, and that one would be answered here: so is this,
    /// with a yes. It is no request of the app's.
    Question { method: String },
}

/// Small, seedable, dependency-free PRNG (SplitMix64) so `probability` limits are reproducible.
#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_f64(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (z >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Debug, Clone)]
struct Compiled {
    path: Option<PathPattern>,
    path_regex: Option<Regex>,
    header_regex: Vec<(String, Regex)>,
}

impl Compiled {
    fn new(m: &Match) -> Result<Self, String> {
        let path = m.path.as_deref().map(PathPattern::parse).transpose()?;
        let path_regex = m
            .path_regex
            .as_deref()
            .map(|r| Regex::new(&format!("^(?:{r})$")).map_err(|e| format!("path_regex: {e}")))
            .transpose()?;
        let mut header_regex = Vec::new();
        for (name, h) in &m.headers {
            if let HeaderMatch::Regex { regex } = h {
                header_regex.push((name.clone(), Regex::new(regex).map_err(|e| format!("headers.{name}: {e}"))?));
            }
        }
        Ok(Self { path, path_regex, header_regex })
    }
}

#[derive(Debug, Clone)]
struct Armed {
    id: String,
    /// This arming, unique in the daemon's life: a rule re-armed under the same id is a different arm, so whoever
    /// armed the first can't remove the second by its id alone.
    arm: u64,
    rule: Rule,
    /// Made from a flow: its host and path are real traffic, not what the tester wrote.
    from_flow: bool,
    /// Made by `fail`, whose words say what will happen: nothing goes ahead of it unasked that would let its request through.
    by_fail: bool,
    /// Who armed it, as they say.
    by: Option<String>,
    /// An agent's tools did: other agents may undo it, and none may undo what has no such mark.
    agent: bool,
    compiled: Compiled,
    armed_at: Instant,
    matches: u64,
    hits: u64,
    /// For `cut`: open WebSockets that it will cut, unless they end before. It is used up by those it did cut.
    waiting: u64,
}

/// Why an armed rule passes over a request that matches it.
enum Skip {
    Expired,
    UsedUp,
    After,
}

impl Armed {
    /// Whether it can still act, and might be for a request that `m` matches.
    fn may_share(&self, m: &Match, now: Instant) -> bool {
        let o = &self.rule.matcher;
        let host = o.host.as_deref().zip(m.host.as_deref()).is_none_or(|(a, b)| host_matches(a, b) || host_matches(b, a));
        let method = o.method.as_ref().zip(m.method.as_ref()).is_none_or(|(a, b)| methods(a).iter().any(|x| b.contains(x)));
        let path = m.path.as_deref().and_then(|p| PathPattern::parse(p).ok());
        // Of WebSockets alone, one that counts takes none unless it names them.
        let only_openings = m.method.as_ref().is_some_and(|ms| methods(ms).iter().all(|x| x.eq_ignore_ascii_case(WEBSOCKET)));
        if only_openings && !rule_for(&self.rule, &Request { method: WEBSOCKET, ..Default::default() }) {
            return false;
        }
        matches!(self.skip(now), None | Some(Skip::After)) && host && method && self.compiled.path.as_ref().zip(path.as_ref()).is_none_or(|(a, b)| a.overlaps(b))
    }

    /// Whether it keeps a write, or a WebSocket's opening, from its real backend that both it and `m` match.
    fn keeps_a_write(&self, m: &Match) -> bool {
        let is_write = |x: &str| is_write(x) || x.eq_ignore_ascii_case(WEBSOCKET);
        let write = match (&self.rule.matcher.method, &m.method) {
            (None, None) => true,
            (Some(one), None) | (None, Some(one)) => methods(one).iter().any(|x| is_write(x)),
            (Some(a), Some(b)) => methods(a).iter().any(|x| is_write(x) && b.contains(x)),
        };
        write && !lets_go_on(&self.rule.action)
    }

    /// Whether `fail` made it, and it does more than wait: its words are false once another rule gets its requests.
    fn is_a_fault(&self) -> bool {
        self.by_fail && (!lets_go_on(&self.rule.action) || is_cut(&self.rule.action) || matches!(&self.rule.action, Action::Forward(f) if f.rewrite.is_some()))
    }

    /// "fail-1 still answers POST /v1/payments itself."
    fn stays(&self) -> String {
        let m = &self.rule.matcher;
        let method = m.method.as_ref().map(|m| methods(m).join(" or "));
        let path = m.path.as_deref().filter(|p| *p != "/**").map(crate::says::path).or(m.path_regex.as_deref().map(crate::says::quoted));
        let what = match (method, path) {
            (Some(method), Some(path)) => format!("{method} {path}"),
            (Some(method), None) => format!("every {method}"),
            (None, Some(path)) => path,
            (None, None) => "every request".into(),
        };
        match reroute(&self.rule.action) {
            Some(_) => format!("{} still sends {what} to {}.", self.id, if let Action::Forward(f) = &self.rule.action { f.to.as_deref().unwrap_or_default() } else { "" }),
            None if lets_go_on(&self.rule.action) => format!("{} still comes first for {what}.", self.id),
            None => format!("{} still answers {what} itself.", self.id),
        }
    }

    /// The limit that makes this rule pass over the next match, if any. `probability` is not one: it is a draw.
    fn skip(&self, now: Instant) -> Option<Skip> {
        let l = &self.rule.limits;
        if l.window_ms.is_some_and(|w| now.duration_since(self.armed_at) > Duration::from_millis(w)) {
            Some(Skip::Expired)
        } else if l.times.is_some_and(|t| self.hits >= t) {
            Some(Skip::UsedUp)
        } else {
            (self.matches < l.after).then_some(Skip::After)
        }
    }
}

/// One recorded request, for `wait`: what matchers read (headers and the JSON body included).
/// Kept in memory only, never returned by the API.
#[derive(Debug, Clone)]
struct ArmedExpectation {
    e: Expectation,
    compiled: Compiled,
    since: Instant,
    count: u64,
    /// As for a rule.
    agent: bool,
}

struct Seen {
    host: String,
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    /// The JSON body as text: parsed, it can take 40 times the memory.
    body: Option<Arc<[u8]>>,
    /// The body was too big to keep: a body check (for or against) can't be answered from this row.
    body_dropped: bool,
    at: Instant,
    /// Approximate bytes held, for the budget.
    size: usize,
}

impl Seen {
    /// The request without its body.
    fn request(&self) -> Request<'_> {
        Request { host: &self.host, method: &self.method, path: &self.path, query: self.query.as_deref(), headers: &self.headers, body: None, body_len: 0 }
    }
}

fn parsed(body: Option<&[u8]>) -> Option<Value> {
    body.and_then(|b| serde_json::from_slice(b).ok())
}

/// The newest requests, oldest first.
#[derive(Default)]
struct History {
    seen: VecDeque<Seen>,
    /// How many it was given, those dropped since included.
    recorded: u64,
    /// Bytes held (approximate).
    bytes: usize,
}

impl History {
    /// Keeps `new` and the newest before it: at most `most`, in about `budget` bytes.
    fn push(&mut self, new: Seen, most: usize, budget: usize) {
        while self.seen.len() >= most || (!self.seen.is_empty() && self.bytes + new.size > budget) {
            if let Some(old) = self.seen.pop_front() {
                self.bytes -= old.size;
            }
        }
        self.bytes += new.size;
        self.recorded += 1;
        self.seen.push_back(new);
    }

    /// Those given after the first `n`, as far as they are kept.
    fn after(&self, n: u64) -> impl Iterator<Item = &Seen> {
        let dropped = self.recorded - self.seen.len() as u64;
        self.seen.iter().skip(n.saturating_sub(dropped) as usize)
    }

    fn clear(&mut self) {
        self.seen.clear();
        self.bytes = 0;
    }
}

/// Counts the recorded requests that match, looking at each one once: `wait` asks again and again.
pub struct Counter {
    /// The match without its body checks, which come after.
    matcher: Match,
    compiled: Compiled,
    body: Vec<BodyCheck>,
    since: Instant,
    /// How many requests were looked at, and how many WebSockets' openings.
    looked: [u64; 2],
    /// Bodies still to check, of requests that match otherwise.
    unread: Vec<Option<Arc<[u8]>>>,
    matched: u64,
}

impl Counter {
    pub fn new(m: &Match, since: Instant) -> Result<Self, String> {
        if let Some(p) = crate::rules::history_match_problem(m) {
            return Err(p);
        }
        let mut matcher = m.clone();
        let body = std::mem::take(&mut matcher.body);
        Ok(Self { compiled: Compiled::new(&matcher)?, matcher, body, since, looked: [0; 2], unread: Vec::new(), matched: 0 })
    }

    /// Take in what `engine` has recorded since the last look. Quick: the engine is locked meanwhile.
    pub fn look(&mut self, engine: &Engine) {
        let new = engine.seen.after(self.looked[0]).chain(engine.openings.after(self.looked[1]));
        for s in new.filter(|s| s.at >= self.since && counted_by(&self.matcher, &s.request()) && matches(&self.matcher, &self.compiled, &s.request())) {
            if self.body.is_empty() {
                self.matched += 1;
            } else if !s.body_dropped {
                self.unread.push(s.body.clone());
            }
        }
        self.looked = [engine.seen.recorded, engine.openings.recorded];
    }

    /// How many match so far. Parses the bodies taken in, so not while the engine is locked.
    pub fn matched(&mut self) -> u64 {
        for body in self.unread.drain(..) {
            let body = parsed(body.as_deref());
            self.matched += u64::from(self.body.iter().all(|check| check.holds(body.as_ref())));
        }
        self.matched
    }
}

/// What the armed rules would do with a request. No header value or body is in it.
#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct Explained {
    /// Whether this session targets the host now.
    pub decrypted: bool,
    /// Whether the write block stops this request from reaching the API.
    pub write_blocked: bool,
    /// Every armed rule, in order.
    pub rules: Vec<RuleVerdict>,
    /// The outcome, including `blocked by ID` for a refused destination write. If the outcome depends on
    /// missing data it contains `can't tell`, possibly after a rule that fires by chance.
    pub result: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct RuleVerdict {
    pub id: String,
    pub verdict: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct ExpectationResult {
    pub name: String,
    pub count: u64,
    /// The `count` the expectation asks for.
    pub wanted: crate::rules::Count,
    pub passed: bool,
    /// An agent added it, over MCP.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
}

/// Whether these results are a pass. `None` without any: nothing was checked, which is no pass.
pub fn passed(results: &[ExpectationResult]) -> Option<bool> {
    (!results.is_empty()).then(|| results.iter().all(|r| r.passed))
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct RuleStatus {
    pub id: String,
    pub arm: u64,
    pub matches: u64,
    pub hits: u64,
    pub remaining: Option<u64>,
    /// What it still does, in one sentence, for a person. It names headers and query keys, never values.
    pub says: String,
    /// Who armed it, as they call themselves: only a label. Absent when unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// An agent armed it, over MCP. Agents undo only such.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub agent: bool,
    /// It does nothing any more: its `times` are used up, or its `window_ms` is over.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub spent: bool,
    /// Once it is disarmed, a write may reach the real API: ask before.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub real_after: bool,
    /// With `real_after`: a sentence to ask with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_undone: Option<String>,
}

/// A new arming token: unique for the daemon's life (across sessions), so it names one arming of one rule.
pub(crate) fn next_arm() -> u64 {
    // Seeded from the clock (microseconds), so a restarted daemon doesn't hand an old handle's token out again. Still
    // far below 2^53, so a JavaScript number holds it exactly.
    static NEXT: std::sync::LazyLock<std::sync::atomic::AtomicU64> = std::sync::LazyLock::new(|| {
        let us = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_micros());
        std::sync::atomic::AtomicU64::new(u64::try_from(us).unwrap_or(0).max(1))
    });
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub struct Engine {
    pub(crate) recording: Option<crate::runs::Recording>,
    rules: Vec<Armed>,
    targets: Vec<String>,
    allow_writes: Vec<(WriteAllowance, PathPattern)>,
    /// Each expectation with its count, kept as requests are decided (never recounted from the history, which
    /// drops old requests: a violation must not vanish because newer traffic pushed it out).
    expectations: Vec<ArmedExpectation>,
    seen: History,
    /// The openings of WebSockets, apart: one that comes back every second would push out all the others within hours.
    openings: History,
    seed: u64,
    rng: SplitMix64,
    pub write_block: bool,
    next_id: u64,
    fails: u64,
    /// When a rule was last armed, or the engine reset: `wait` counts requests from here by default.
    pub last_armed: Instant,
    /// How many times the session was reset: a wait that started before a reset belongs to the run before it.
    pub resets: u64,
    /// The number of the last change to its targets or to which rules are armed, or of its start: no other session has the same.
    pub targets_rev: u64,
    /// The number of the last change to its rules: armed, disarmed, matched, or their counts reset.
    pub rules_rev: u64,
    /// The last reset: a request that began before it is none of this run's.
    reset_at: Option<Instant>,
    /// Requests of this session's targets since it began or was last reset, and openings of WebSockets, which are not among them.
    came: [u64; 2],
    /// WebSockets over which the app sent something in this run: no expectation sees that.
    pub(crate) talked: u64,
}

/// Requests kept for `wait`.
/// shortcut: counts only see the newest SEEN_KEEP requests, within SEEN_BUDGET bytes; raise them if a test needs more.
const SEEN_KEEP: usize = 10_000;
/// And openings of WebSockets, within an eighth of the bytes.
const OPENINGS_KEEP: usize = 1_000;
/// The request history for wait and verify holds at most this many bytes per session (oldest dropped first).
pub const SEEN_BUDGET: usize = 8 * 1024 * 1024;
/// A request body bigger than this is kept in the history without its body (a wait on its fields won't match).
const SEEN_BODY_MAX: usize = 1024 * 1024;
/// What a secret header's value reads as in the history.
const NOT_KEPT: &str = "[not kept]";

/// A request's headers as the history keeps them: secret values replaced, names lower-cased.
fn kept_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| {
            let k = k.to_ascii_lowercase();
            // An empty value holds no secret, and must not pass for one.
            let v = if crate::rules::secret_header(&k) && !v.is_empty() { NOT_KEPT.to_string() } else { v.clone() };
            (k, v)
        })
        .collect()
}

/// Whether two patterns are for the very same hosts, in whatever spelling.
pub(crate) fn same_host(a: &str, b: &str) -> bool {
    host_matches(a, b) && host_matches(b, a)
}

/// These host patterns, each once, without those that another covers.
fn widest(mut hosts: Vec<&str>) -> Vec<&str> {
    hosts.sort_unstable();
    let mut kept: Vec<&str> = Vec::new();
    for h in hosts {
        if !kept.iter().any(|k| host_matches(k, h)) {
            kept.retain(|k| !host_matches(h, k));
            kept.push(h);
        }
    }
    kept
}

/// Whether one changed answer takes the place of another for the same request: it has its id, or neither has one of its own.
fn same_change(a: &str, b: &str) -> bool {
    let unnamed = |id: &str| id.starts_with(crate::change::UNNAMED);
    a == b || unnamed(a) && unnamed(b)
}

/// Whether two rules made from flows are for the same request. A trailing dot or capitals name the same host.
fn same_request(a: &Match, b: &Match) -> bool {
    let rest = |m: &Match| Match { host: None, ..m.clone() };
    a.host.as_deref().zip(b.host.as_deref()).is_some_and(|(a, b)| host_matches(a, b)) && rest(a) == rest(b)
}

/// The method of a WebSocket's opening. On the wire it is a `GET`, and it is judged as a read. What the app sends over the socket is a
/// write, and has a question of its own: `Engine::may_talk`, never `may_send`.
pub const WEBSOCKET: &str = "WEBSOCKET";

/// Methods that only read: everything else is a write, for the write block and the proxy's late-write checks.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Whether `method` writes (anything but GET, HEAD, OPTIONS and a WebSocket's opening, in any case).
pub fn is_write(method: &str) -> bool {
    !SAFE_METHODS.iter().chain(&[WEBSOCKET]).any(|m| m.eq_ignore_ascii_case(method))
}

/// Headers whose method many servers take in place of the request's own, some also with `_` for `-`.
const METHOD_HEADERS: [&str; 3] = ["x-http-method-override", "x-http-method", "x-method-override"];

/// The writes that `req` names beside its own method, each with the place: in such a header, or as `_method` in its query. Whatever isn't known
/// to only read is one.
pub fn writes_named(req: &Request<'_>) -> Vec<(String, String)> {
    let headers = req.headers.iter().filter(|(k, _)| METHOD_HEADERS.contains(&k.replace('_', "-").as_str()));
    let headers = headers.flat_map(|(k, v)| v.split(',').map(move |m| (format!("header {k}"), m.trim().to_string())));
    let text = |s: &str| crate::flows::percent_decode(s).unwrap_or_else(|_| s.into());
    let query = req.query.unwrap_or_default().split(['&', ';']).filter_map(|p| p.split_once('=')).filter(|(k, _)| text(k).eq_ignore_ascii_case("_method"));
    let query = query.map(|(_, m)| ("query (_method)".to_string(), text(m).trim().to_string()));
    headers.chain(query).filter(|(_, m)| !m.is_empty() && !SAFE_METHODS.iter().any(|safe| safe.eq_ignore_ascii_case(m))).collect()
}

/// Headers whose path some servers take in place of the request's own, some also with `_` for `-`. Only these two: of no other such header is a server
/// known that picks its route by it.
const PATH_HEADERS: [&str; 2] = ["x-original-url", "x-rewrite-url"];

/// Every path that `req` names in such a header, with its name, as it is sent: of a whole URL its path, and nothing from `?` or `#` on. What doesn't
/// begin with `/` is no path, and no entry covers it.
pub fn paths_named(req: &Request<'_>) -> Vec<(String, String)> {
    let headers = req.headers.iter().filter(|(k, _)| PATH_HEADERS.contains(&k.replace('_', "-").as_str()));
    let path = |v: &str| {
        let v = v.trim().split(['?', '#']).next().unwrap_or_default();
        match v.split_once("://") {
            Some((scheme, rest)) if !scheme.starts_with('/') => rest.find('/').map_or("/", |at| &rest[at..]).to_string(),
            _ => v.to_string(),
        }
    };
    headers.map(|(k, v)| (k.clone(), path(v))).collect()
}

/// Whether a server may take `req` for a write.
pub fn writes(req: &Request<'_>) -> bool {
    is_write(req.method) || !writes_named(req).is_empty()
}

/// Whether a `Host` header names a host other than the one the connection was made to: a server may route by it.
fn names_another_host(req: &Request<'_>) -> bool {
    req.headers.iter().filter(|(k, _)| k == "host").any(|(_, name)| {
        let bare = name.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(name.as_str(), |(h, _)| h);
        !host_matches(req.host, bare.trim_matches(['[', ']']))
    })
}

/// Whether an action sends the request to the real backend (and so must pass the write block).
fn contacts_backend(action: &Action) -> bool {
    match action {
        Action::Respond(_) | Action::Block(_) => false,
        Action::Fail(f) => matches!(f.kind, FailKind::Truncate | FailKind::SlowBody | FailKind::Cut),
        Action::Forward(_) | Action::Throttle(_) | Action::Pass(_) => true,
    }
}

fn is_cut(action: &Action) -> bool {
    matches!(action, Action::Fail(f) if f.kind == FailKind::Cut)
}

/// Whether a write it gets may reach its real backend.
pub fn lets_go_on(action: &Action) -> bool {
    contacts_backend(action) && reroute(action).is_none()
}

/// `POST /v1/login on api.example.com`
pub fn allowance(a: &crate::rules::WriteAllowance) -> String {
    format!("{} {} on {}", methods(&a.method).join(", "), a.path, a.host.as_deref().unwrap_or("every address it reads"))
}

pub(crate) fn methods(m: &crate::rules::Methods) -> &[String] {
    match m {
        crate::rules::Methods::One(m) => std::slice::from_ref(m),
        crate::rules::Methods::Many(m) => m,
    }
}

/// Whether an `allow_writes` host is that other server, written out.
fn names_server(host: Option<&str>, to: &Destination) -> bool {
    host.is_some_and(|h| !h.starts_with("*.") && host_matches(h, &to.host))
}

/// The other server a rule sends to, if it does.
fn reroute(action: &Action) -> Option<Destination> {
    let Action::Forward(fw) = action else { return None };
    fw.to.as_deref().and_then(|to| crate::rules::destination(to).ok())
}

/// The one warning before anything is taken away that may keep a write in.
pub const UNDONE: &str = "Undone, a write may reach the real API.";

impl Engine {
    /// A session engine from a document. Rules keep file order; ids are generated where missing.
    pub fn new(doc: &Document, seed: u64, now: Instant) -> Result<Self, String> {
        let mut engine = Engine {
            recording: None,
            rules: Vec::new(),
            targets: doc.targets.clone(),
            allow_writes: Vec::new(),
            expectations: Vec::new(),
            seen: History::default(),
            openings: History::default(),
            resets: 0,
            targets_rev: crate::flows::next_change(),
            rules_rev: crate::flows::next_change(),
            reset_at: None,
            came: [0; 2],
            talked: 0,
            seed,
            rng: SplitMix64(seed),
            write_block: true,
            next_id: 1,
            fails: 0,
            last_armed: now,
        };
        for a in &doc.allow_writes {
            engine.allow_writes.push((a.clone(), PathPattern::parse(&a.path)?));
        }
        engine.arm_all(doc.rules.clone(), doc.expect.clone(), now)?;
        Ok(engine)
    }

    /// Arm a rule: `first` puts it ahead of everything (a test step overriding a scenario). Returns its id.
    pub fn arm(&mut self, rule: Rule, first: bool, now: Instant) -> Result<String, String> {
        let id = self.arm_all(vec![rule], Vec::new(), now)?.remove(0);
        if first && let Some(armed) = self.rules.pop() {
            self.rules.insert(0, armed);
        }
        Ok(id)
    }

    /// Whether a rule for `host` would see its requests here. Without a list of targets, the rule makes it one.
    pub fn can_target(&self, host: &str) -> bool {
        self.targets.is_empty() || self.is_target(host)
    }

    /// The rule that holds a write back, and wouldn't any more once `rule`, made from a flow, is armed: it would be replaced. Or overtaken by one
    /// that lets the request go on: a write is always answered here, but not a WebSocket's opening that the server had refused.
    pub fn held_by(&self, rule: &Rule, now: Instant) -> Option<&str> {
        self.if_undone()?;
        let unnamed = |id: Option<&str>| id.is_some_and(|id| id.starts_with(crate::change::UNNAMED));
        let holds = |r: &&Armed| {
            let replaced = r.from_flow && same_request(&r.rule.matcher, &rule.matcher) && (rule.id.as_deref() == Some(&r.id) || unnamed(Some(&r.id)) && unnamed(rule.id.as_deref()));
            r.skip(now).is_none() && r.keeps_a_write(&rule.matcher) && (replaced || lets_go_on(&rule.action) && r.may_share(&rule.matcher, now))
        };
        self.rules.iter().find(holds).map(|r| r.id.as_str())
    }

    /// The change of an answer that waits and would make way for `rule`, if no agent armed it.
    pub fn replaces_no_agents(&self, rule: &Rule, now: Instant) -> Option<&str> {
        let id = rule.id.as_deref().unwrap_or_default();
        self.rules.iter().find(|r| r.from_flow && !r.agent && r.skip(now).is_none() && same_request(&r.rule.matcher, &rule.matcher) && same_change(&r.id, id)).map(|r| r.id.as_str())
    }

    /// The used-up one that goes when `rule` comes, if no agent armed it.
    pub fn clears_no_agents(&self, rule: &Rule, now: Instant) -> Option<&str> {
        self.rules.iter().find(|r| r.from_flow && !r.agent && r.skip(now).is_some() && (same_request(&r.rule.matcher, &rule.matcher) || Some(&r.id) == rule.id.as_ref())).map(|r| r.id.as_str())
    }

    /// Arm `rule`, made from a flow, ahead of everything. It takes the place of an earlier one for the same request that has
    /// its id, or if neither has an id of its own. Any other that still waits holds the request: an error, and nothing
    /// changes. One that is used up holds neither its request nor its id, and goes, or a reset would bring it back.
    /// Returns the id of one it replaced that still waited.
    pub fn arm_from_flow(&mut self, rule: Rule, now: Instant) -> Result<Option<String>, String> {
        let id = rule.id.clone().unwrap_or_default();
        let (mut gone, mut replaced) = (Vec::new(), None);
        for r in &self.rules {
            let same_request = r.from_flow && same_request(&r.rule.matcher, &rule.matcher);
            if r.from_flow && r.skip(now).is_some() && (same_request || r.id == id) {
                gone.push(r.id.clone());
            } else if same_request && same_change(&r.id, &id) {
                replaced = Some(r.id.clone());
            } else if same_request {
                return Err(format!("the next answer to this request is already changed by {}: undo that one first or, if it is yours, send its id to replace it", r.id));
            } else if r.id == id {
                return Err(format!("a rule with id {id} is already armed for something else"));
            }
        }
        for id in gone.iter().chain(&replaced) {
            self.disarm(id);
        }
        self.arm(rule, true, now)?;
        self.rules[0].from_flow = true;
        Ok(replaced)
    }

    /// Arm rules (after the ones already armed) and expectations, all or nothing. Returns the rule ids.
    pub fn arm_all(&mut self, rules: Vec<Rule>, expect: Vec<Expectation>, now: Instant) -> Result<Vec<String>, String> {
        let mut ids: Vec<String> = self.rules.iter().map(|r| r.id.clone()).collect();
        let mut next = self.next_id;
        let mut armed = Vec::new();
        for mut rule in rules {
            if is_cut(&rule.action) {
                rule.matcher.method = Some(crate::rules::Methods::One(WEBSOCKET.into())); // it takes no others, so it needs to name none
            }
            let compiled = Compiled::new(&rule.matcher)?;
            let id = match &rule.id {
                Some(id) if ids.contains(id) => return Err(format!("a rule with id {id} is already armed: disarm it first, or choose another id")),
                Some(id) => id.clone(),
                None => {
                    // The next free `rN`: numbers are never reused, even after a disarm, and skip ids a user chose. One of
                    // these ids.len() + 1 candidates is free.
                    let (n, id) = (next..=next + ids.len() as u64).map(|n| (n, format!("r{n}"))).find(|(_, id)| !ids.contains(id)).ok_or("no free rule id")?;
                    next = n + 1;
                    id
                }
            };
            ids.push(id.clone());
            armed.push(Armed { id, arm: next_arm(), rule, from_flow: false, by_fail: false, by: None, agent: false, compiled, armed_at: now, matches: 0, hits: 0, waiting: 0 });
        }
        let expect = expect.into_iter().map(|e| Compiled::new(&e.matcher).map(|compiled| ArmedExpectation { e, compiled, since: now, count: 0, agent: false })).collect::<Result<Vec<_>, _>>()?;
        // Everything checked: now change the engine.
        let new_ids = armed.iter().map(|a| a.id.clone()).collect();
        self.next_id = next;
        if !armed.is_empty() {
            self.list_changed();
        }
        self.rules.extend(armed);
        self.expectations.extend(expect);
        self.last_armed = now;
        Ok(new_ids)
    }

    pub(crate) fn snapshot_rules(&mut self, removing: bool, id: Option<&str>) {
        if let Some(recording) = &mut self.recording {
            for r in self.rules.iter().filter(|r| id.is_none_or(|id| r.id == id)) {
                let mut rule = r.rule.clone();
                if r.from_flow {
                    (rule.matcher.host, rule.matcher.path, rule.matcher.path_regex) = (None, None, None);
                }
                recording.rule(r.arm, &r.id, &rule, r.matches, r.hits, removing);
            }
        }
    }

    pub fn disarm(&mut self, id: &str) -> bool {
        self.snapshot_rules(true, Some(id));
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        let gone = self.rules.len() != before;
        if gone {
            self.list_changed();
        }
        gone
    }

    /// Disarm rule `id` only if it is still the arming `arm` (see `arm_of`): a rule re-armed since is left alone.
    pub fn disarm_arm(&mut self, id: &str, arm: u64) -> bool {
        self.arm_of(id) == Some(arm) && self.disarm(id)
    }

    /// A change got an answer of another status, to a request that `started` then: it waits for the next.
    pub fn give_back(&mut self, arm: u64, started: Instant) {
        if !self.before_reset(started) && let Some(r) = self.rules.iter_mut().find(|r| r.arm == arm) {
            r.hits = r.hits.saturating_sub(1);
            self.rules_rev = crate::flows::next_change();
        }
    }

    /// A WebSocket has opened that arming `arm` is to cut, or one of those is over.
    pub fn waits(&mut self, arm: u64, open: bool) {
        if let Some(r) = self.rules.iter_mut().find(|r| r.arm == arm) {
            r.waiting = if open { r.waiting + 1 } else { r.waiting.saturating_sub(1) };
            self.rules_rev = crate::flows::next_change();
        }
    }

    /// Whether arming `arm` cuts a WebSocket now: not if it was undone, or used up by another meanwhile.
    pub fn cuts(&mut self, arm: u64) -> bool {
        let Some(r) = self.rules.iter_mut().find(|r| r.arm == arm && r.rule.limits.times.is_none_or(|t| r.hits < t)) else { return false };
        r.hits += 1;
        self.rules_rev = crate::flows::next_change();
        true
    }

    /// The arming token of armed rule `id`.
    pub fn arm_of(&self, id: &str) -> Option<u64> {
        self.rules.iter().find(|r| r.id == id).map(|r| r.arm)
    }

    /// For an `agent` only what agents armed.
    pub fn disarm_all(&mut self, agent: bool) {
        if agent {
            let theirs: Vec<String> = self.rules.iter().filter(|r| r.agent).map(|r| r.id.clone()).collect();
            return theirs.iter().for_each(|id| { self.disarm(id); });
        }
        self.snapshot_rules(true, None);
        if !self.rules.is_empty() {
            self.list_changed();
        }
        self.rules.clear();
    }

    pub fn rules(&self) -> Vec<RuleStatus> {
        let (now, if_undone) = (Instant::now(), self.if_undone());
        let status = |(i, r): (usize, &Armed)| {
            let remaining = r.rule.limits.times.map(|t| t.saturating_sub(r.hits));
            let spent = match r.skip(now) {
                _ if remaining == Some(0) => Some(Spent::UsedUp),
                Some(Skip::Expired) if r.waiting == 0 => Some(Spent::Expired),
                _ => None,
            };
            let before = if spent.is_some() { Vec::new() } else { self.rules[..i].iter().filter(|o| o.may_share(&r.rule.matcher, now)).map(|o| if o.agent && !r.agent { format!("{} (an agent's)", o.id) } else { o.id.clone() }).collect() };
            RuleStatus {
                id: r.id.clone(),
                arm: r.arm,
                matches: r.matches,
                hits: r.hits,
                remaining,
                says: says(&r.rule, Now { left: remaining, hits: r.hits, spent, waiting: r.waiting, writes: self.writes(&r.rule), matches: r.matches, hosts: self.acts_on(&r.rule.matcher), before, unseen: self.unseen(&r.rule.matcher) }),
                by: r.by.clone(),
                agent: r.agent,
                spent: spent.is_some(),
                real_after: if_undone.is_some(),
                if_undone: if_undone.map(str::to_string),
            }
        };
        self.rules.iter().enumerate().map(status).collect()
    }

    /// What is certain about the writes that `rule` sends on.
    fn writes(&self, rule: &Rule) -> Writes {
        let m = &rule.matcher;
        if !contacts_backend(&rule.action) || m.method.as_ref().is_some_and(|ms| !methods(ms).iter().any(|m| is_write(m))) {
            Writes::Fine
        } else if self.write_may_go(m, reroute(&rule.action).as_ref()) {
            Writes::Perhaps
        } else {
            Writes::Blocked
        }
    }

    /// The hosts on which a rule for `m` can act: those it names, as far as this session reads them. Each as a pattern, once.
    fn acts_on<'a>(&'a self, m: &'a Match) -> Vec<&'a str> {
        let read: Vec<&str> = self.target_patterns().collect();
        widest(match m.host.as_deref() {
            Some(h) if read.iter().any(|t| host_matches(t, h)) => vec![h],
            Some(h) => read.into_iter().filter(|t| host_matches(h, t)).collect(),
            None => read,
        })
    }

    /// What a rules file on its own would warn of, for `lint`: with targets in it, or a session's own may fit.
    pub fn file_warnings(doc: &Document) -> Vec<String> {
        if doc.targets.is_empty() {
            return Vec::new();
        }
        Self::new(doc, 1, Instant::now()).map(|e| e.rule_warnings(&doc.rules)).unwrap_or_default()
    }

    /// Why no request ever gets to a rule for `m`.
    fn unseen(&self, m: &Match) -> Option<String> {
        match &m.host {
            Some(h) if !self.targets.is_empty() && !self.targets.iter().any(|t| host_matches(t, h) || host_matches(h, t)) => Some(format!("{h} is no target of this session")),
            None if self.targets.is_empty() && !self.rules.iter().any(|r| r.rule.matcher.host.is_some()) => Some("neither it nor its session names a host".into()),
            _ => None,
        }
    }

    /// What undoing any of its rules can let out. It rests on the session alone. Whatever is worked out from the rules has an
    /// exception: they share their counts among methods, and an upload is judged by the time it began.
    pub fn if_undone(&self) -> Option<&'static str> {
        (self.targets.is_empty() || self.grants_writes()).then_some(UNDONE)
    }

    /// The same for all at once, if there are any.
    pub fn if_all_undone(&self) -> Option<&'static str> {
        self.if_undone().filter(|_| !self.rules.is_empty())
    }

    /// Whether this session lets any write through, wherever to.
    pub fn grants_writes(&self) -> bool {
        !self.write_block || !self.allow_writes.is_empty()
    }

    /// Which writes it lets through, in words and in the document's order.
    pub fn allowed_writes(&self) -> Vec<String> {
        if !self.write_block {
            return vec!["every write".into()];
        }
        self.allow_writes.iter().map(|(a, _)| allowance(a)).collect()
    }

    /// Say who armed these, and the last `checks` expectations. `agent`: an agent's tools did.
    pub fn armed_by(&mut self, ids: &[String], checks: usize, by: Option<&str>, agent: bool) {
        for r in self.rules.iter_mut().filter(|r| ids.contains(&r.id)) {
            (r.by, r.agent) = (by.map(str::to_string), agent);
        }
        self.expectations.iter_mut().rev().take(checks).for_each(|x| x.agent = agent);
    }

    /// For the agent that has just armed `id`: which rules of a person's wait behind it now.
    pub fn ahead_of_a_persons(&self, id: &str, now: Instant) -> Option<String> {
        let at = self.rules.iter().position(|r| r.id == id).filter(|at| self.rules[*at].agent)?;
        let wait: Vec<&str> = self.rules[at + 1..].iter().filter(|r| !r.agent && r.skip(now).is_none() && self.rules[at].may_share(&r.rule.matcher, now)).map(|r| r.id.as_str()).collect();
        (!wait.is_empty()).then(|| format!("It goes ahead of {}, which no agent armed and which may not fire until this one is used up or undone: tell the person.", wait.join(", ")))
    }

    /// Whether an agent armed rule `id`, and who, as they say. None: there is none.
    pub fn whose(&self, id: &str) -> Option<(bool, Option<&str>)> {
        self.rules.iter().find(|r| r.id == id).map(|r| (r.agent, r.by.as_deref()))
    }

    /// The rules as armed, with where each stands.
    pub fn armed_rules(&self) -> Vec<(RuleStatus, Rule)> {
        self.rules().into_iter().zip(self.rules.iter().map(|r| r.rule.clone())).collect()
    }

    /// How many rules there are, used-up ones included. `rules` compares each with all before it: not for somebody who asks every second.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// How many rules can still handle a request.
    pub fn armed(&self, now: Instant) -> usize {
        self.rules.iter().filter(|r| matches!(r.skip(now), None | Some(Skip::After))).count()
    }

    /// What arming `doc` into this running session would not do, in words: the session keeps its own targets and
    /// write allowances (they are set when it is created), and a rule this session will never see is no fault.
    /// `name`: the session's.
    pub fn arm_warnings(&self, doc: &crate::rules::Document, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        let new_targets: Vec<&String> = doc.targets.iter().filter(|t| !self.targets.iter().any(|x| x.eq_ignore_ascii_case(t))).collect();
        if !new_targets.is_empty() {
            out.push(format!("targets not applied: {new_targets:?} (a running session keeps its own: add one with `zesty-fault-proxy --session={name} read HOST`)"));
        }
        if !doc.allow_writes.is_empty() {
            out.push("allow_writes not applied (a running session keeps its write allowances; create the session with this document to use them)".into());
        }
        out.extend(self.rule_warnings(&doc.rules));
        out
    }

    /// Which of `rules` will never be served in this session, and why.
    pub fn rule_warnings(&self, rules: &[Rule]) -> Vec<String> {
        let mut out = Vec::new();
        // With no targets, a host is decrypted when any rule names it: a path-only rule then sees those hosts.
        let some_host = self.rules.iter().any(|r| r.rule.matcher.host.is_some()) || rules.iter().any(|r| r.matcher.host.is_some());
        for (i, r) in rules.iter().enumerate() {
            let at = r.id.clone().unwrap_or_else(|| format!("rules[{i}]"));
            match &r.matcher.host {
                None if self.targets.is_empty() && !some_host => {
                    out.push(format!("{at}: names no host, and neither the session's targets nor any rule does, so it will never see a request (add match.host)"))
                }
                Some(h) if !self.targets.is_empty() && !self.targets.iter().any(|t| host_matches(t, h) || host_matches(h, t)) => {
                    out.push(format!("{at}: host {h} isn't one of this session's targets, so this rule never applies to it"))
                }
                Some(h) if !self.targets.is_empty() && !self.acts_on(&r.matcher).contains(&h.as_str()) => {
                    out.push(format!("{at}: host {h} is wider than what this session reads: it acts on {} only, and a write to any other goes to the real API unread (name it in targets)", self.acts_on(&r.matcher).join(", ")))
                }
                _ if !self.may_ever_send(r) => out.push(format!(
                    "{at}: it needs the backend, but matches only writes, and no allow_writes entry lets one through: the app gets a 403, never this fault. Answer here instead (respond, or fail with reset, close or hang), or create the session with allow_writes for it"
                )),
                _ => {}
            }
        }
        out
    }

    /// Whether some request that `r` matches could pass the write block, if its action needs that. Sure only when it says no.
    fn may_ever_send(&self, r: &Rule) -> bool {
        let reads = r.matcher.method.as_ref().is_none_or(|m| methods(m).iter().any(|m| !is_write(m)));
        reads || !contacts_backend(&r.action) || self.write_may_go(&r.matcher, reroute(&r.action).as_ref())
    }

    /// Whether the session might let a write that `m` matches through to its real backend. Sure only when it says no.
    pub fn write_may_pass(&self, m: &Match) -> bool {
        self.write_may_go(m, None)
    }

    fn write_may_go(&self, m: &Match, to: Option<&Destination>) -> bool {
        let host = |entry: Option<&str>| match (to, entry, &m.host) {
            (Some(to), entry, _) => names_server(entry, to),
            (None, Some(entry), Some(host)) => host_matches(entry, host) || host_matches(host, entry),
            _ => true,
        };
        let method = |entry: &crate::rules::Methods| m.method.as_ref().is_none_or(|m| methods(m).iter().any(|m| entry.contains(m)));
        let path = m.path.as_deref().and_then(|p| PathPattern::parse(p).ok());
        !self.write_block || self.allow_writes.iter().any(|(a, pattern)| host(a.host.as_deref()) && method(&a.method) && path.as_ref().is_none_or(|p| p.overlaps(pattern)))
    }

    /// Whether an armed rule that can still act might be for a request that `m` matches.
    pub fn another_rule_for(&self, m: &Match, now: Instant) -> bool {
        self.rules.iter().any(|r| r.may_share(m, now))
    }

    /// Where to arm a rule for `m` that lets a request go on: right behind the last fault that `fail` made for one, and, if
    /// `any`, behind any rule that keeps such a write from its real backend.
    pub fn behind_answers(&self, m: &Match, any: bool, now: Instant) -> usize {
        self.rules.iter().rposition(|r| (r.is_a_fault() || any && r.keeps_a_write(m)) && r.may_share(m, now)).map_or(0, |i| i + 1)
    }

    /// The rules before `place` that may get a request `m` matches, in words, and whether the last of them gets all that are left: whatever
    /// stands behind that one gets none.
    pub fn ahead(&self, m: &Match, place: usize, now: Instant) -> (Vec<String>, bool) {
        let reads = m.method.as_ref().is_some_and(|ms| methods(ms).iter().all(|x| !is_write(x)));
        let all = |r: &Armed| {
            let o = &r.rule.matcher;
            *o == Match { host: o.host.clone(), path: o.path.clone(), method: o.method.clone(), ..Default::default() }
                && r.rule.limits == Default::default()
                && (reads || !lets_go_on(&r.rule.action)) // else a write that the session blocks passes it by
                && o.path.as_deref().is_none_or(|p| p == "/**" || Some(p) == m.path.as_deref())
                && o.method.as_ref().is_none_or(|ours| m.method.as_ref().is_some_and(|ms| methods(ms).iter().all(|x| ours.contains(x))))
                && o.host.as_deref().is_none_or(|h| m.host.as_deref().is_some_and(|x| host_matches(h, x)))
        };
        let mut words = Vec::new();
        for r in self.rules[..place.min(self.rules.len())].iter().filter(|r| r.may_share(m, now)) {
            words.push(r.stays());
            if all(r) {
                return (words, true);
            }
        }
        (words, false)
    }

    /// Arm `rule` as the `place`th. `by_fail`: `fail` made it, and has said how long it holds.
    pub fn arm_at(&mut self, rule: Rule, place: usize, by_fail: bool, now: Instant) -> Result<String, String> {
        let id = self.arm_all(vec![rule], Vec::new(), now)?.remove(0);
        if let Some(mut armed) = self.rules.pop() {
            armed.by_fail = by_fail;
            self.rules.insert(place.min(self.rules.len()), armed);
        }
        Ok(id)
    }

    /// The session's own list of targets, not the hosts that rules name.
    pub fn targets(&self) -> &[String] {
        &self.targets
    }

    /// Whether `host` itself is a target, in whatever spelling.
    pub fn has_target(&self, host: &str) -> bool {
        self.targets.iter().any(|t| same_host(t, host))
    }

    /// Read `host` from now on. Gives what the list has gained. With the first target it takes in every host that a rule names, over or
    /// not: they were read for that alone, and with a list of its own a session reads no other.
    pub fn add_target(&mut self, host: &str) -> Vec<String> {
        if self.has_target(host) {
            return Vec::new();
        }
        let had = self.targets.len();
        if had == 0 {
            self.targets = self.hosts();
        }
        if !self.has_target(host) {
            self.targets.push(host.to_string());
        }
        self.list_changed();
        self.targets[had..].to_vec()
    }

    /// Take the target `host` away, in every spelling. Without any left, the hosts that its rules name are read again.
    pub fn remove_target(&mut self, host: &str) {
        self.targets.retain(|t| !same_host(t, host));
        self.list_changed();
    }

    /// Its targets, or which rules are armed: what adding or taking away a target does depends on both.
    fn list_changed(&mut self) {
        self.targets_rev = crate::flows::next_change();
        self.rules_rev = self.targets_rev;
    }

    /// Which of its own rules will never be served, and why.
    pub fn idle_rules(&self) -> Vec<String> {
        self.rule_warnings(&self.armed_rules().into_iter().map(|(at, rule)| Rule { id: Some(at.id), ..rule }).collect::<Vec<_>>())
    }

    /// An id for the next `fail`, never given before in this session.
    pub fn fail_id(&mut self) -> String {
        loop {
            self.fails += 1;
            let id = format!("fail-{}", self.fails);
            if !self.rules.iter().any(|r| r.id == id) {
                return id;
            }
        }
    }

    /// Whether the write block stops `req` from reaching the backend. The one place this is decided for a target
    /// (`decide` and `explain` both ask).
    fn write_blocked(&self, req: &Request<'_>) -> bool {
        self.is_target(req.host) && !self.may_send(req)
    }

    /// Whether `req` may go on to its real backend: anything but a write, or a write an `allow_writes` entry lets
    /// through. The host needn't be a target of this session: another one may have had it decrypted.
    pub fn may_send(&self, req: &Request<'_>) -> bool {
        !self.write_block || !writes(req) || self.each_granted(req, |host| host.is_none_or(|h| host_matches(h, req.host))) && !names_another_host(req)
    }

    /// Why no `allow_writes` entry covers `req`, whatever it names.
    pub fn never_granted(req: &Request<'_>) -> Option<&'static str> {
        if climbs(req.path) {
            Some("No entry covers a path with a . or .. segment, or one encoded several times.")
        } else if paths_named(req).iter().any(|(_, p)| !p.starts_with('/') || climbs(p)) {
            Some("No entry covers what its header x-original-url or x-rewrite-url names, which a server may take for the path.")
        } else {
            names_another_host(req).then_some("No entry covers a request whose Host header names another host.")
        }
    }

    /// The line of a rules file that lets `req` go to `host`, and nothing to a path that it doesn't name. `Err`: why there is none.
    pub fn to_allow(req: &Request<'_>, host: &str) -> Result<String, &'static str> {
        if let Some(why) = Self::never_granted(req) {
            return Err(why);
        }
        let mut paths = vec![req.path.to_string()];
        paths.extend(paths_named(req).into_iter().map(|(_, p)| p));
        let mut seen = std::collections::BTreeSet::new();
        paths.retain(|p| seen.insert(p.clone()));
        if paths.iter().any(|p| p.contains(['*', '{', '}'])) {
            return Err("No entry can name this path alone, as it holds a sign that stands for other paths there.");
        }
        let quoted = |text: &str| serde_json::Value::from(text).to_string(); // as YAML reads it too, whatever is in it
        let method = if req.method.bytes().all(|b| b.is_ascii_uppercase()) { req.method.into() } else { quoted(req.method) };
        let entries: Vec<String> = paths.iter().map(|p| format!("{{ host: {}, method: {method}, path: {} }}", quoted(host), quoted(p))).collect();
        Ok(format!("allow_writes: [{}]", entries.join(", ")))
    }

    /// Whether a rule may send `req` to `to` instead: a write needs an entry with that host written out. One for the real
    /// host, for any, or with a wildcard was not written with this server in mind, and a rule can be armed long after the entry.
    fn may_send_to(&self, req: &Request<'_>, to: &Destination) -> bool {
        !self.write_block || !writes(req) || self.each_granted(req, |host| names_server(host, to))
    }

    /// Whether an entry covers each write that a server may take `req` for.
    fn each_granted(&self, req: &Request<'_>, host: impl Fn(Option<&str>) -> bool) -> bool {
        let named = writes_named(req);
        let mut each = Some(req.method).filter(|m| is_write(m)).into_iter().chain(named.iter().map(|(_, m)| m.as_str()));
        each.all(|method| self.granted(&Request { method, ..req.clone() }, &host))
    }

    /// Whether the app may send over the WebSocket that `opening` opened. Always a write, so an entry must name `WEBSOCKET`. `to`: the
    /// server that a rule sent it to.
    pub fn may_talk(&self, opening: &Request<'_>, to: Option<&Destination>) -> bool {
        !self.write_block
            || match to {
                Some(to) => self.granted(opening, |host| names_server(host, to)),
                None => self.granted(opening, |host| host.is_none_or(|h| host_matches(h, opening.host))) && !names_another_host(opening),
            }
    }

    fn granted(&self, req: &Request<'_>, host: impl Fn(Option<&str>) -> bool) -> bool {
        // A path that climbs (`/pay/../admin`) could match an entry here and be another path to the server.
        let covers = |path: &str| !climbs(path) && self.allow_writes.iter().any(|(a, pattern)| host(a.host.as_deref()) && a.method.contains(req.method) && pattern.matches(path));
        covers(req.path) && paths_named(req).iter().all(|(_, p)| p.starts_with('/') && covers(p))
    }

    /// Is this host one we decrypt? With no targets listed, any host a rule names counts.
    pub fn is_target(&self, host: &str) -> bool {
        self.target_patterns().any(|t| host_matches(t, host))
    }

    /// The hosts we decrypt, as patterns for `host_matches`, each once.
    pub fn hosts(&self) -> Vec<String> {
        self.target_patterns().collect::<std::collections::BTreeSet<_>>().into_iter().map(str::to_string).collect()
    }

    pub(crate) fn target_patterns(&self) -> impl Iterator<Item = &str> {
        let named = self.rules.iter().filter(|_| self.targets.is_empty()).filter_map(|r| r.rule.matcher.host.as_deref());
        self.targets.iter().map(String::as_str).chain(named)
    }

    /// Whether a request that started then belongs to the run before the last reset. Arming a rule starts no new run.
    pub fn before_reset(&self, started: Instant) -> bool {
        self.reset_at.is_some_and(|reset| started < reset)
    }

    /// Record `req` for expectations and `wait`. `decide` does; on its own for a request no rule can judge.
    pub fn note(&mut self, req: &Request<'_>, now: Instant) {
        if self.before_reset(now) {
            return;
        }
        self.came[usize::from(req.method == WEBSOCKET)] += 1;
        for x in &mut self.expectations {
            // A request that started before the expectation was armed (or last reset) is not its to count, even if
            // its upload finished after: the same lower bound `wait` uses.
            let Some(after) = now.checked_duration_since(x.since) else { continue };
            let in_window = x.e.within_ms.is_none_or(|w| after <= Duration::from_millis(w));
            let has_keys = x.e.body_keys.is_empty() || req.body.and_then(Value::as_object).is_some_and(|o| x.e.body_keys.iter().all(|k| o.contains_key(k)));
            if in_window && has_keys && counted_by(&x.e.matcher, req) && matches(&x.e.matcher, &x.compiled, req) {
                x.count += 1;
            }
        }
        let headers = kept_headers(req.headers);
        let body: Option<Arc<[u8]>> = req.body.filter(|_| req.body_len <= SEEN_BODY_MAX).and_then(|b| serde_json::to_vec(b).ok()).map(Into::into);
        // An estimate of the memory held, not an exact measure.
        let size = req.host.len()
            + req.method.len()
            + req.path.len()
            + req.query.map_or(0, str::len)
            + headers.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            + body.as_ref().map_or(0, |b| b.len().max(req.body_len));
        let new = Seen {
            size,
            host: req.host.to_ascii_lowercase(),
            method: req.method.to_ascii_uppercase(),
            path: req.path.to_string(),
            query: req.query.map(str::to_string),
            headers,
            // Past what the proxy reads, nobody knows whether it was JSON.
            body_dropped: body.is_none() && (req.body.is_some() || req.body_len as u64 > crate::rules::MAX_TRUNCATE_AFTER),
            body,
            at: now,
        };
        if req.method == WEBSOCKET {
            self.openings.push(new, OPENINGS_KEEP, SEEN_BUDGET / 8);
        } else {
            self.seen.push(new, SEEN_KEEP, SEEN_BUDGET);
        }
    }

    /// Decide what happens to `req`, and record it.
    pub fn decide(&mut self, req: &Request<'_>, now: Instant) -> Decision {
        self.note(req, now);
        // The write block comes first: a rule that would send a write to the real backend applies only when
        // allow_writes lets that write through. Rules that answer locally still apply to writes.
        let write_blocked = self.write_blocked(req);
        for i in 0..self.rules.len() {
            let r = &self.rules[i];
            let to = reroute(&r.rule.action);
            if !rule_for(&r.rule, req) || !matches(&r.rule.matcher, &r.compiled, req) || (write_blocked && to.is_none() && contacts_backend(&r.rule.action)) {
                continue;
            }
            let probability = r.rule.limits.probability;
            match r.skip(now) {
                Some(Skip::Expired | Skip::UsedUp) => continue, // evaluation moves on
                after => {
                    self.rules[i].matches += 1;
                    self.rules_rev = crate::flows::next_change();
                    if after.is_some() {
                        continue;
                    }
                }
            }
            if let Some(p) = probability
                && self.rng.next_f64() >= p
            {
                continue;
            }
            if let Some(to) = to.filter(|to| !self.may_send_to(req, to)) {
                let r = &self.rules[i];
                return Decision::NotAllowedThere { arm: r.arm, rule_id: r.id.clone(), host: to.host };
            }
            let r = &mut self.rules[i];
            r.hits += u64::from(!is_cut(&r.rule.action)); // that counts when it cuts: `cuts`
            let action = match &r.rule.action {
                Action::Respond(resp) if !resp.sequence.is_empty() => {
                    let idx = (r.hits as usize - 1).min(resp.sequence.len() - 1); // the last entry repeats
                    Action::Respond(Respond { answer: resp.sequence[idx].clone(), sequence: Vec::new() })
                }
                action => action.clone(),
            };
            return Decision::Rule { arm: r.arm, rule_id: r.id.clone(), action, from_flow: r.from_flow };
        }
        // A browser's question before a write that its address names (`_method`) can still be answered here.
        match req.asks_for().map_or(Decision::Forward, |method| self.answer_question(req, method, now)) {
            Decision::Forward if write_blocked => Decision::Blocked,
            decision => decision,
        }
    }

    /// What happens to a request that this session's rules don't judge, as another session had its host decrypted.
    pub fn unjudged(&self, req: &Request<'_>) -> Decision {
        match req.asks_for() {
            Some(method) if !self.may_send(&Request { method, ..req.clone() }) => Decision::Question { method: method.into() },
            _ => Decision::Forward,
        }
    }

    /// Answers a browser's question where the request it asks about would be answered, and uses nothing up. The question
    /// doesn't show that request's headers and body, nor does anyone know a chance beforehand: unless it ends here either way,
    /// the server is asked.
    pub fn answer_question(&self, question: &Request<'_>, method: &str, now: Instant) -> Decision {
        let req = Request { method, ..question.clone() };
        let write_blocked = !self.may_send(&req);
        let (mut ends_here, mut may_go) = (false, false);
        for r in &self.rules {
            let mut seen = r.rule.matcher.clone();
            seen.headers.clear();
            seen.body.clear();
            let to = reroute(&r.rule.action);
            if !matches(&seen, &r.compiled, &req) || (write_blocked && to.is_none() && contacts_backend(&r.rule.action)) || r.skip(now).is_some() {
                continue;
            }
            let here = to.as_ref().map_or(!contacts_backend(&r.rule.action), |to| !self.may_send_to(&req, to));
            // One that can run out may be gone when the request comes, and that would then be real without the server's word.
            let limits = &r.rule.limits;
            let sure = seen == r.rule.matcher && limits.probability.is_none_or(|p| p >= 1.0) && limits.times.is_none() && limits.window_ms.is_none();
            if sure && !here && !ends_here && let Some(to) = to {
                let action = Action::Forward(Forward { to: Some(to.to_string()), ..Default::default() });
                return Decision::Rule { arm: r.arm, rule_id: r.id.clone(), action, from_flow: false };
            }
            (ends_here, may_go) = (ends_here || here, may_go || !here);
            if sure {
                return if may_go { Decision::Forward } else { Decision::Question { method: method.into() } };
            }
        }
        if write_blocked && !may_go { Decision::Question { method: method.into() } } else { Decision::Forward }
    }

    /// `explained` for a request that is known in full (`rules explain`).
    pub fn explain(&self, req: &Request<'_>, now: Instant) -> Value {
        json!(self.explained(req, false, now))
    }

    /// `explained` for the request behind flow `f` of this session, as the history kept it. Nothing is sent, counted
    /// or recorded.
    pub fn explain_flow(&self, f: &crate::flows::Flow, now: Instant) -> Result<Explained, String> {
        let (Some(method), Some(path)) = (&f.method, &f.path) else {
            let decrypted = self.is_target(&f.host);
            if decrypted && f.reason.is_none() {
                return Err(format!("flow {} was not decrypted, so its request was never read. {} is a target now: send the request again", f.id, f.host));
            }
            let unread = |r: &Armed| RuleVerdict { id: r.id.clone(), verdict: "can't tell: the request was not read".into() };
            return Ok(Explained {
                decrypted,
                write_blocked: false,
                rules: self.rules.iter().map(unread).collect(),
                result: f.reason.as_ref().map(|why| format!("not read: {why}")).unwrap_or_else(|| format!("not read: {} is not a target of this session, so no rule sees its requests. Create the session with that host in `targets`", f.host)),
            });
        };
        // The history and the flow row share the request's exact start.
        let mut kept = self.seen.after(0).chain(self.openings.after(0)).filter(|s| Some(s.at) == f.started && s.host.eq_ignore_ascii_case(&f.host) && s.method.eq_ignore_ascii_case(method) && s.path == *path);
        let (Some(s), None) = (kept.next(), kept.next()) else {
            return Err(format!("the request of flow {} is not kept: it is too old (the newest 10,000 or about 8 MB stay), or this session didn't target its host then", f.id));
        };
        let body = parsed(s.body.as_deref());
        Ok(self.explained(&Request { body: body.as_ref(), ..s.request() }, s.body_dropped, now))
    }

    /// What this engine would do with `req`, and why: whether its host is decrypted, whether the write block
    /// applies, each rule's verdict (which part of its `match` failed, or which limit makes it skip), and the
    /// result. Changes nothing. What the request no longer has (a secret header's value, or its body if
    /// `body_dropped`) is never guessed: a result that depends on it reads "can't tell".
    fn explained(&self, req: &Request<'_>, body_dropped: bool, now: Instant) -> Explained {
        let decrypted = self.is_target(req.host);
        let write_blocked = self.write_blocked(req);
        let mut chances = Vec::new();
        let mut result = None;
        let mut rules = Vec::new();
        for r in &self.rules {
            let (known, not_kept) = split_known(&r.rule.matcher, req, body_dropped);
            let mut failed = Vec::new();
            let _ = check_fields(&known, &r.compiled, req, |field| {
                failed.push(field);
                ControlFlow::Continue(())
            });
            failed.sort_unstable();
            let l = &r.rule.limits;
            let to = reroute(&r.rule.action);
            let verdict = if !meant_for(&r.rule.matcher, req) {
                "not asked: a browser's question meets only rules that name OPTIONS".into()
            } else if !rule_for(&r.rule, req) {
                format!("not asked: it counts, and only a rule that names method {WEBSOCKET} counts one")
            } else if !failed.is_empty() {
                format!("no match: {}", failed.iter().map(|field| mismatch(field, &r.rule.matcher, req)).collect::<Vec<_>>().join(", "))
            } else if write_blocked && to.is_none() && contacts_backend(&r.rule.action) {
                "matches, but would send a write to the backend that allow_writes doesn't allow: skipped".into()
            } else if let Some(skip) = r.skip(now) {
                match skip {
                    Skip::Expired => "passed over: its window_ms is over".into(),
                    Skip::UsedUp => format!("passed over: used up ({} of {})", r.hits, l.times.unwrap_or_default()),
                    Skip::After if let Some(to) = to.as_ref().filter(|to| !self.may_send_to(req, to)) =>
                        format!("matches (skips its first {} matches, {} so far): once it applies, a write is blocked here (403), as no allow_writes entry names {}", l.after, r.matches, to.host),
                    Skip::After => format!("passed over: skips its first {} matches ({} so far)", l.after, r.matches),
                }
            } else if !not_kept.is_empty() {
                let why = format!("can't tell: it matches on {}, which is not kept", not_kept.join(", "));
                result.get_or_insert_with(|| format!("can't tell: rule {} could handle it, but matches on {}, which is not kept", r.id, not_kept.join(", ")));
                why
            } else {
                let mut notes: Vec<String> = to.iter().map(|to| format!("sends it to {to}")).collect();
                let blocked = to.filter(|to| !self.may_send_to(req, to));
                let outcome = if blocked.is_some() { "blocked" } else { "handled" };
                match l.probability {
                    Some(p) if p < 1.0 => {
                        notes.push(format!("fires with probability {p} (seeded)"));
                        if result.is_none() {
                            chances.push(format!("{outcome} by {}", r.id));
                        }
                    }
                    _ => {
                        result.get_or_insert_with(|| format!("{outcome} by {}", r.id));
                    }
                }
                if let Some(t) = l.times {
                    notes.push(format!("at most {t} times"));
                }
                if let Some(to) = blocked {
                    notes.push(format!("no allow_writes entry names {} for this write, so the rule blocks it (403) if it fires", to.host));
                }
                if notes.is_empty() { "matches".into() } else { format!("matches ({})", notes.join("; ")) }
            };
            rules.push(RuleVerdict { id: r.id.clone(), verdict });
        }
        let result = if !decrypted {
            "tunnelled unread: the host is not a target, so no rule sees it (unless another session targets it: then it is forwarded, and a write needs this session's allow_writes)".to_string()
        } else {
            let sure = result.unwrap_or_else(|| {
                if write_blocked {
                    "blocked: a write to a target that no rule answers and allow_writes doesn't allow (403)".into()
                } else if let Some(asked) = req.asks_for() {
                    let answer = match self.answer_question(req, asked, now) {
                        Decision::Question { .. } => format!("answered here with a yes, as the {asked} itself would be answered here"),
                        _ => format!("it goes to the server the {asked} would go to"),
                    };
                    format!("a browser's question before a {asked}: {answer}")
                } else {
                    "forwarded unchanged: no rule handles it".into()
                }
            });
            if chances.is_empty() { sure } else { format!("may be {} (by chance); otherwise {sure}", chances.join(" or ")) }
        };
        Explained { decrypted, write_blocked, rules, result }
    }

    /// Every expectation, with its count since it was armed (or the last reset).
    pub(crate) fn checks(&self) -> impl Iterator<Item = (&Expectation, u64, bool)> {
        self.expectations.iter().map(|x| (&x.e, x.count, x.agent))
    }

    /// Take back the expectations with this name, or all: how many there were. An `agent` takes back only what agents added.
    pub fn drop_expectations(&mut self, name: Option<&str>, agent: bool) -> usize {
        let before = self.expectations.len();
        self.expectations.retain(|x| name.is_some_and(|n| x.e.name != n) || agent && !x.agent);
        before - self.expectations.len()
    }

    /// Every expectation's count, and whether it passes.
    pub fn verify(&self) -> Vec<ExpectationResult> {
        self.checks().map(|(e, count, agent)| ExpectationResult { name: e.name.clone(), count, wanted: e.count, passed: e.count.accepts(count), agent }).collect()
    }

    /// What the verdict rests on: how many requests came since the session began or was last reset. A WebSocket's opening counts only
    /// for an expectation that names one. With several expectations, the number for the one that has the fewest.
    pub fn requests(&self) -> u64 {
        let [requests, openings] = self.came;
        let could_count = |(e, ..): (&Expectation, _, _)| match &e.matcher.method {
            Some(ms) if ms.contains(WEBSOCKET) => openings + if methods(ms).len() > 1 { requests } else { 0 },
            _ => requests,
        };
        self.checks().map(could_count).min().unwrap_or(requests)
    }

    /// What a verdict says nothing of, though the app may have written something: a check for no payment passes all the same.
    pub fn unchecked(&self) -> Option<String> {
        (self.talked > 0).then(|| format!("The app sent messages over {} allowed WebSocket{}, and no expectation checks those.", self.talked, if self.talked == 1 { "" } else { "s" }))
    }

    /// How many recorded requests match `m` now.
    pub fn count_matching(&self, m: &Match, since: Instant) -> Result<u64, String> {
        let mut counter = Counter::new(m, since)?;
        counter.look(self);
        Ok(counter.matched())
    }

    /// Forget recorded requests and counters; keep the rules (control API `reset`).
    pub fn reset(&mut self, now: Instant) {
        self.resets += 1;
        self.reset_at = Some(now);
        self.rules_rev = crate::flows::next_change();
        self.came = [0; 2];
        self.talked = 0;
        self.rng = SplitMix64(self.seed);
        self.seen.clear();
        self.openings.clear();
        self.last_armed = now;
        for r in &mut self.rules {
            r.matches = 0;
            r.hits = 0;
            r.waiting = 0;
            r.armed_at = now;
        }
        for x in &mut self.expectations {
            x.count = 0;
            let since = &mut x.since;
            *since = now;
        }
    }
}

/// `Engine::explain` for a request given as text (the CLI's `rules explain` and the MCP tool): a fresh engine from
/// `doc`, `url` as `https://host[:port]/path[?query]`, headers as `Name: value`, an optional JSON body.
pub fn explain_request(doc: &crate::rules::Document, method: &str, url: &str, headers: &[String], body: Option<&str>) -> Result<Value, String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).ok_or("the URL starts with https:// or http://")?;
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r); // a fragment never reaches the server
    // The authority ends at the first '/', '?' (a query on the root) or the end.
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, target) = rest.split_at(cut);
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a); // never a user:password@ part
    // host, host:port, [v6] or [v6]:port: exactly one ':' before a port, nothing else after a bracket.
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (h, after) = v6.split_once(']').ok_or("an IPv6 host needs its closing ]")?;
            match after {
                "" => (h, ""),
                _ => (h, after.strip_prefix(':').ok_or(format!("not a host and port: {authority}"))?),
            }
        }
        None => authority.split_once(':').unwrap_or((authority, "")),
    };
    if host.is_empty() || !(port.is_empty() || port.parse::<u16>().is_ok_and(|p| p > 0)) {
        return Err(format!("not a host and port: {authority}"));
    }
    let host = host.to_ascii_lowercase();
    let target = if target.starts_with('/') { target.to_string() } else { format!("/{target}") };
    let (path, query) = target.split_once('?').map_or((target.as_str(), None), |(p, q)| (p, Some(q)));
    let headers: Vec<(String, String)> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| h.split_once(':').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).ok_or(format!("header {}: expected Name: value", i + 1)))
        .collect::<Result<_, _>>()?;
    let json = body.map(serde_json::from_str::<Value>).transpose().map_err(|e| format!("the body is not JSON: {e}"))?;
    let method = method.to_ascii_uppercase();
    let req = Request { host: &host, method: &method, path, query, headers: &headers, body: json.as_ref(), body_len: body.map_or(0, str::len) };
    let now = Instant::now();
    Ok(Engine::new(doc, 1, now)?.explain(&req, now))
}

/// `m` without the parts `req` can't answer any more, and the names of those parts.
fn split_known(m: &Match, req: &Request<'_>, body_dropped: bool) -> (Match, Vec<String>) {
    let (mut known, mut not_kept) = (m.clone(), Vec::new());
    known.headers.retain(|name, h| {
        let hidden = crate::rules::needs_value(name, h) && req.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && v == NOT_KEPT);
        if hidden {
            not_kept.push(format!("header {name}"));
        }
        !hidden
    });
    if body_dropped && !known.body.is_empty() {
        known.body.clear();
        not_kept.push("the body".into());
    }
    (known, not_kept)
}

fn matches(m: &Match, c: &Compiled, req: &Request<'_>) -> bool {
    check_fields(m, c, req, |_| ControlFlow::Break(())).is_continue()
}

/// A part of a match that failed, with both sides where they are no secret: a query, header or body is only named.
fn mismatch(field: &str, m: &Match, req: &Request<'_>) -> String {
    let (rule, request) = match field {
        "host" => (m.host.clone(), req.host),
        "path" => (m.path.clone(), req.path),
        "path_regex" => (m.path_regex.clone(), req.path),
        "method" => (m.method.as_ref().map(|ms| match ms {
            crate::rules::Methods::One(one) => one.clone(),
            crate::rules::Methods::Many(many) => many.join(" or "),
        }), req.method),
        _ => (None, ""),
    };
    rule.map_or_else(|| field.to_string(), |rule| format!("{field} (rule {rule}, request {request})"))
}

// Decisions stop at the first mismatch. Explanations collect all of them with the same compiled patterns.
fn check_fields(m: &Match, c: &Compiled, req: &Request<'_>, mut failed: impl FnMut(&'static str) -> ControlFlow<()>) -> ControlFlow<()> {
    if m.host.as_deref().is_some_and(|h| !host_matches(h, req.host)) {
        failed("host")?;
    }
    if m.method.as_ref().is_some_and(|ms| !ms.contains(req.method)) {
        failed("method")?;
    }
    if c.path.as_ref().is_some_and(|p| !p.matches(req.path)) {
        failed("path")?;
    }
    if c.path_regex.as_ref().is_some_and(|r| !r.is_match(req.path)) {
        failed("path_regex")?;
    }
    if !m.query.is_empty() {
        let pairs: Vec<(&str, &str)> = req
            .query
            .unwrap_or("")
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        // As the app meant it (`hello world` is sent as `hello%20world` or `hello+world`), or written just as it is sent.
        let is = |sent: &str, want: &str| sent == want || crate::flows::percent_decode(sent).is_ok_and(|sent| sent == want);
        let value = |name: &str| pairs.iter().find(|(k, _)| is(k, name)).map(|(_, v)| *v);
        for (name, q) in &m.query {
            let ok = match q {
                QueryMatch::Equals(want) => value(name).is_some_and(|v| is(v, want)),
                QueryMatch::Present { present } => value(name).is_some() == *present,
                QueryMatch::Absent { absent } => value(name).is_none() == *absent,
            };
            if !ok {
                failed("query")?;
                break;
            }
        }
    }
    for (name, h) in &m.headers {
        let got = req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
        let ok = match h {
            HeaderMatch::Equals(want) => got == Some(want.as_str()),
            HeaderMatch::Regex { .. } => {
                let re = c.header_regex.iter().find(|(n, _)| n == name).map(|(_, r)| r);
                got.zip(re).is_some_and(|(v, r)| r.is_match(v))
            }
        };
        if !ok {
            failed("headers")?;
            break;
        }
    }
    if m.body.iter().any(|check| !check.holds(req.body)) {
        failed("body")?;
    }
    ControlFlow::Continue(())
}

impl Count {
    pub fn describe(&self) -> String {
        match *self {
            Count::Exactly(n) => n.to_string(),
            Count::Range { min, max } => format!("{}..{}", min.map(|m| m.to_string()).unwrap_or_default(), max.map(|m| m.to_string()).unwrap_or_default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SplitMix64;

    #[test]
    fn splitmix64_matches_the_reference_sequence() {
        // Seed 0 yields 0xE220A8397B1DCDAF then 0x6E789E6AA1B965F4 (Vigna's reference); we keep the top 53 bits.
        let mut r = SplitMix64(0);
        let f = |x: u64| (x >> 11) as f64 / (1u64 << 53) as f64;
        assert_eq!(r.next_f64(), f(0xE220_A839_7B1D_CDAF));
        assert_eq!(r.next_f64(), f(0x6E78_9E6A_A1B9_65F4));
    }
}
