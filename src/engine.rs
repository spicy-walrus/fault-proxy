//! The rule engine for one session: which rule (if any) handles a request, limits, sequences, the write block,
//! and expectations. No I/O: the proxy asks, the engine answers.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

use crate::rules::{Destination, 
    Action, Answer, Count, Document, Expectation, HeaderMatch, Match, PathPattern, QueryMatch, Rule, WriteAllowance, climbs, host_matches,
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

/// The engine's answer.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // one per request, never stored in bulk
pub enum Decision {
    /// A rule handles it. For `respond`, `answer` is the one to send (sequences already advanced).
    Rule { arm: u64, rule_id: String, action: Action, answer: Option<Answer> },
    /// No rule: forward unchanged.
    Forward,
    /// A write that a rule would send to another server (`forward.to`), which no `allow_writes` entry names. It stops
    /// here: moving on to the next rule could send it to the real backend instead.
    NotAllowedThere { arm: u64, rule_id: String, host: String },
    /// A write (POST, PUT, PATCH, DELETE) to a target host that no rule answers and nothing allows.
    Blocked,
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
    compiled: Compiled,
    armed_at: Instant,
    matches: u64,
    hits: u64,
}

/// One recorded request, for `wait`: what matchers read (headers and the JSON body included).
/// Kept in memory only, never returned by the API.
#[derive(Debug, Clone)]
struct ArmedExpectation {
    e: Expectation,
    compiled: Compiled,
    since: Instant,
    count: u64,
}

struct Seen {
    host: String,
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<Value>,
    /// The body was too big to keep: a body check (for or against) can't be answered from this row.
    body_dropped: bool,
    at: Instant,
    /// Approximate bytes held, for the budget.
    size: usize,
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct ExpectationResult {
    pub name: String,
    pub count: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct RuleStatus {
    pub id: String,
    pub arm: u64,
    pub matches: u64,
    pub hits: u64,
    pub remaining: Option<u64>,
}

/// A new arming token: unique for the daemon's life (across sessions), so it names one arming of one rule.
fn next_arm() -> u64 {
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
    seen: VecDeque<Seen>,
    /// Bytes held by `seen` (approximate), kept under SEEN_BUDGET.
    seen_bytes: usize,
    rng: SplitMix64,
    pub write_block: bool,
    next_id: u64,
    /// When a rule was last armed, or the engine reset: `wait` counts requests from here by default.
    pub last_armed: Instant,
    /// How many times the session was reset: a wait that started before a reset belongs to the run before it.
    pub resets: u64,
}

/// Requests kept for `wait`.
/// shortcut: counts only see the newest SEEN_KEEP requests, within SEEN_BUDGET bytes; raise them if a test needs more.
const SEEN_KEEP: usize = 10_000;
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
            let v = if crate::rules::secret_header(&k) { NOT_KEPT.to_string() } else { v.clone() };
            (k, v)
        })
        .collect()
}

/// Methods that only read: everything else is a write, for the write block and the proxy's late-write checks.
pub const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Whether `method` writes (anything but GET, HEAD and OPTIONS, in any case).
pub fn is_write(method: &str) -> bool {
    !SAFE_METHODS.iter().any(|m| m.eq_ignore_ascii_case(method))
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
        Action::Fail(f) => matches!(f.kind, crate::rules::FailKind::Truncate | crate::rules::FailKind::SlowBody),
        Action::Forward(_) | Action::Throttle(_) | Action::Pass(_) => true,
    }
}

/// The other server a rule sends to, if it does.
fn reroute(action: &Action) -> Option<Destination> {
    let Action::Forward(fw) = action else { return None };
    fw.to.as_deref().and_then(|to| crate::rules::destination(to).ok())
}

impl Engine {
    /// A session engine from a document. Rules keep file order; ids are generated where missing.
    pub fn new(doc: &Document, seed: u64, now: Instant) -> Result<Self, String> {
        let mut engine = Engine {
            recording: None,
            rules: Vec::new(),
            targets: doc.targets.clone(),
            allow_writes: Vec::new(),
            expectations: Vec::new(),
            seen: VecDeque::new(),
            seen_bytes: 0,
            resets: 0,
            rng: SplitMix64(seed),
            write_block: true,
            next_id: 1,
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

    /// Arm rules (after the ones already armed) and expectations, all or nothing. Returns the rule ids.
    pub fn arm_all(&mut self, rules: Vec<Rule>, expect: Vec<Expectation>, now: Instant) -> Result<Vec<String>, String> {
        let mut ids: Vec<String> = self.rules.iter().map(|r| r.id.clone()).collect();
        let mut next = self.next_id;
        let mut armed = Vec::new();
        for rule in rules {
            let compiled = Compiled::new(&rule.matcher)?;
            let id = match &rule.id {
                Some(id) if ids.contains(id) => return Err(format!("a rule with id {id} is already armed")),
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
            armed.push(Armed { id, arm: next_arm(), rule, compiled, armed_at: now, matches: 0, hits: 0 });
        }
        let expect = expect.into_iter().map(|e| Compiled::new(&e.matcher).map(|compiled| ArmedExpectation { e, compiled, since: now, count: 0 })).collect::<Result<Vec<_>, _>>()?;
        // Everything checked: now change the engine.
        let new_ids = armed.iter().map(|a| a.id.clone()).collect();
        self.next_id = next;
        self.rules.extend(armed);
        self.expectations.extend(expect);
        self.last_armed = now;
        Ok(new_ids)
    }

    pub(crate) fn snapshot_rules(&mut self, removing: bool, id: Option<&str>) {
        if let Some(recording) = &mut self.recording {
            for r in self.rules.iter().filter(|r| id.is_none_or(|id| r.id == id)) {
                recording.rule(r.arm, &r.id, &r.rule, r.matches, r.hits, removing);
            }
        }
    }

    pub fn disarm(&mut self, id: &str) -> bool {
        self.snapshot_rules(true, Some(id));
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        self.rules.len() != before
    }

    /// Disarm rule `id` only if it is still the arming `arm` (see `arm_of`): a rule re-armed since is left alone.
    pub fn disarm_arm(&mut self, id: &str, arm: u64) -> bool {
        self.arm_of(id) == Some(arm) && self.disarm(id)
    }

    /// The arming token of armed rule `id`.
    pub fn arm_of(&self, id: &str) -> Option<u64> {
        self.rules.iter().find(|r| r.id == id).map(|r| r.arm)
    }

    pub fn disarm_all(&mut self) {
        self.snapshot_rules(true, None);
        self.rules.clear();
    }

    pub fn rules(&self) -> Vec<RuleStatus> {
        self.rules
            .iter()
            .map(|r| RuleStatus {
                id: r.id.clone(),
                arm: r.arm,
                matches: r.matches,
                hits: r.hits,
                remaining: r.rule.limits.times.map(|t| t.saturating_sub(r.hits)),
            })
            .collect()
    }

    /// What arming `doc` into this running session would not do, in words: the session keeps its own targets and
    /// write allowances (they are set when it is created), and a rule this session will never see is no fault.
    pub fn arm_warnings(&self, doc: &crate::rules::Document, capturing: bool) -> Vec<String> {
        let mut out = Vec::new();
        let new_targets: Vec<&String> = doc.targets.iter().filter(|t| !self.targets.iter().any(|x| x.eq_ignore_ascii_case(t))).collect();
        if !new_targets.is_empty() {
            out.push(format!("targets not applied: {new_targets:?} (a running session keeps its targets; create the session with this document to use them)"));
        }
        if !doc.allow_writes.is_empty() {
            out.push("allow_writes not applied (a running session keeps its write allowances; create the session with this document to use them)".into());
        }
        if !doc.redact.is_empty() && !capturing {
            out.push("redact has no effect: this session doesn't capture bodies".into());
        }
        // With no targets, a host is decrypted when any rule names it: a path-only rule then sees those hosts.
        let some_host = self.rules.iter().any(|r| r.rule.matcher.host.is_some()) || doc.rules.iter().any(|r| r.matcher.host.is_some());
        for (i, r) in doc.rules.iter().enumerate() {
            let at = r.id.clone().unwrap_or_else(|| format!("rules[{i}]"));
            match &r.matcher.host {
                None if self.targets.is_empty() && !some_host => {
                    out.push(format!("{at}: names no host, and neither the session's targets nor any rule does, so it will never see a request (add match.host)"))
                }
                Some(h) if !self.targets.is_empty() && !self.targets.iter().any(|t| host_matches(t, h) || host_matches(h, t)) => {
                    out.push(format!("{at}: host {h} isn't one of this session's targets, so this rule never applies to it"))
                }
                _ => {}
            }
        }
        out
    }

    /// Whether the write block stops `req` from reaching the backend. The one place this is decided for a target
    /// (`decide` and `explain` both ask).
    fn write_blocked(&self, req: &Request<'_>) -> bool {
        self.is_target(req.host) && !self.may_send(req)
    }

    /// Whether `req` may go on to its real backend: anything but a write, or a write an `allow_writes` entry lets
    /// through. The host needn't be a target of this session: another one may have had it decrypted.
    pub fn may_send(&self, req: &Request<'_>) -> bool {
        !self.write_block || !is_write(req.method) || self.granted(req, |host| host.is_none_or(|h| host_matches(h, req.host))) && !names_another_host(req)
    }

    /// Whether a rule may send `req` to `to` instead: a write needs an entry with that host written out. One for the real
    /// host, for any, or with a wildcard was not written with this server in mind, and a rule can be armed long after the entry.
    fn may_send_to(&self, req: &Request<'_>, to: &Destination) -> bool {
        !self.write_block || !is_write(req.method) || self.granted(req, |host| host.is_some_and(|h| !h.starts_with("*.") && host_matches(h, &to.host)))
    }

    fn granted(&self, req: &Request<'_>, host: impl Fn(Option<&str>) -> bool) -> bool {
        // A path that climbs (`/pay/../admin`) could match an entry here and be another path to the server.
        self.allow_writes.iter().any(|(a, pattern)| host(a.host.as_deref()) && a.method.contains(req.method) && pattern.matches(req.path)) && !climbs(req.path)
    }

    /// Is this host one we decrypt? With no targets listed, any host a rule names counts.
    pub fn is_target(&self, host: &str) -> bool {
        if self.targets.is_empty() {
            self.rules.iter().any(|r| r.rule.matcher.host.as_deref().is_some_and(|h| host_matches(h, host)))
        } else {
            self.targets.iter().any(|t| host_matches(t, host))
        }
    }

    /// Decide what happens to `req`, and record it for expectations.
    pub fn decide(&mut self, req: &Request<'_>, now: Instant) -> Decision {
        for x in &mut self.expectations {
            // A request that started before the expectation was armed (or last reset) is not its to count, even if
            // its upload finished after: the same lower bound `wait` uses.
            let Some(after) = now.checked_duration_since(x.since) else { continue };
            let in_window = x.e.within_ms.is_none_or(|w| after <= Duration::from_millis(w));
            let has_keys = x.e.body_keys.is_empty() || req.body.and_then(Value::as_object).is_some_and(|o| x.e.body_keys.iter().all(|k| o.contains_key(k)));
            if in_window && has_keys && matches(&x.e.matcher, &x.compiled, req) {
                x.count += 1;
            }
        }
        let headers = kept_headers(req.headers);
        let body = req.body.filter(|_| req.body_len <= SEEN_BODY_MAX);
        // Raw bytes (an estimate of the memory held, not an exact measure).
        let size = req.host.len()
            + req.method.len()
            + req.path.len()
            + req.query.map_or(0, str::len)
            + headers.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>()
            + body.map_or(0, |_| req.body_len);
        while self.seen.len() >= SEEN_KEEP || (!self.seen.is_empty() && self.seen_bytes + size > SEEN_BUDGET) {
            if let Some(old) = self.seen.pop_front() {
                self.seen_bytes -= old.size;
            }
        }
        self.seen_bytes += size;
        self.seen.push_back(Seen {
            size,
            host: req.host.to_ascii_lowercase(),
            method: req.method.to_ascii_uppercase(),
            path: req.path.to_string(),
            query: req.query.map(str::to_string),
            headers,
            body: body.cloned(),
            body_dropped: req.body.is_some() && body.is_none(),
            at: now,
        });
        // The write block comes first: a rule that would send a write to the real backend applies only when
        // allow_writes lets that write through. Rules that answer locally still apply to writes.
        let write_blocked = self.write_blocked(req);
        for i in 0..self.rules.len() {
            let r = &self.rules[i];
            let to = reroute(&r.rule.action);
            if !matches(&r.rule.matcher, &r.compiled, req) || (write_blocked && to.is_none() && contacts_backend(&r.rule.action)) {
                continue;
            }
            let limits = r.rule.limits.clone();
            if limits.window_ms.is_some_and(|w| now.duration_since(r.armed_at) > Duration::from_millis(w)) {
                continue;
            }
            if limits.times.is_some_and(|t| r.hits >= t) {
                continue; // exhausted: evaluation moves on
            }
            self.rules[i].matches += 1;
            if self.rules[i].matches <= limits.after {
                continue;
            }
            if let Some(p) = limits.probability
                && self.rng.next_f64() >= p
            {
                continue;
            }
            if let Some(to) = to.filter(|to| !self.may_send_to(req, to)) {
                let r = &self.rules[i];
                return Decision::NotAllowedThere { arm: r.arm, rule_id: r.id.clone(), host: to.host };
            }
            let r = &mut self.rules[i];
            r.hits += 1;
            let answer = match &r.rule.action {
                Action::Respond(resp) if !resp.sequence.is_empty() => {
                    let idx = (r.hits as usize - 1).min(resp.sequence.len() - 1); // the last entry repeats
                    Some(resp.sequence[idx].clone())
                }
                Action::Respond(resp) => Some(resp.answer.clone()),
                _ => None,
            };
            return Decision::Rule { arm: r.arm, rule_id: r.id.clone(), action: r.rule.action.clone(), answer };
        }
        if write_blocked {
            return Decision::Blocked;
        }
        Decision::Forward
    }

    /// What this engine would do with `req`, and why: whether its host is decrypted, whether the write block
    /// applies, each rule's verdict (which part of its `match` failed, or which limit makes it skip), and the
    /// result. For a fresh engine built from a file (`fault-proxy rules explain`): it runs the real decision, so
    /// counters move; never call it on a live session's engine.
    pub fn explain(&mut self, req: &Request<'_>, now: Instant) -> Value {
        let decrypted = self.is_target(req.host);
        let write_blocked = self.write_blocked(req);
        let rules: Vec<Value> = self
            .rules
            .iter()
            .map(|r| {
                let failed: Vec<String> = field_mismatches(&r.rule.matcher, req);
                let to = reroute(&r.rule.action);
                let verdict = if !failed.is_empty() {
                    format!("no match: {}", failed.join(", "))
                } else if write_blocked && to.is_none() && contacts_backend(&r.rule.action) {
                    "matches, but would send a write to the backend that allow_writes doesn't allow: skipped".into()
                } else {
                    let l = &r.rule.limits;
                    let mut notes: Vec<String> = to.iter().map(|to| format!("sends it to {to}")).collect();
                    if l.after > 0 {
                        notes.push(format!("skips its first {} matches", l.after));
                    }
                    if let Some(p) = l.probability {
                        notes.push(format!("fires with probability {p} (seeded)"));
                    }
                    if let Some(t) = l.times {
                        notes.push(format!("at most {t} times"));
                    }
                    match to.filter(|to| !self.may_send_to(req, to)) {
                        // Limits first, as in `decide`: a rule that skips this request does not stop it.
                        Some(to) if l.after > 0 || l.probability.is_some() => format!("matches ({}): once it applies, a write is blocked here (403), as no allow_writes entry names {}", notes.join("; "), to.host),
                        Some(to) => format!("matches, but no allow_writes entry names {} for this write: blocked here (403), later rules are not tried", to.host),
                        None if notes.is_empty() => "matches".into(),
                        None => format!("matches ({})", notes.join("; ")),
                    }
                };
                json!({"id": r.id, "verdict": verdict})
            })
            .collect();
        let result = if !decrypted {
            "tunnelled unread: the host is not a target, so no rule sees it (unless another session targets it: then it is forwarded, and a write needs this session's allow_writes)".to_string()
        } else {
            match self.decide(req, now) {
                Decision::Rule { rule_id, .. } => format!("handled by {rule_id}"),
                Decision::NotAllowedThere { rule_id, .. } => format!("blocked by {rule_id}: a write to a server that no allow_writes entry names (403)"),
                Decision::Blocked => "blocked: a write to a target that no rule answers and allow_writes doesn't allow (403)".into(),
                Decision::Forward => "forwarded unchanged: no rule handles it".into(),
            }
        };
        json!({"decrypted": decrypted, "write_blocked": write_blocked, "rules": rules, "result": result})
    }

    /// Every expectation, with its count since it was armed (or the last reset).
    pub(crate) fn checks(&self) -> impl Iterator<Item = (&Expectation, u64)> {
        self.expectations.iter().map(|x| (&x.e, x.count))
    }

    /// Every expectation's count, and whether it passes.
    pub fn verify(&self) -> Vec<ExpectationResult> {
        self.checks().map(|(e, count)| ExpectationResult { name: e.name.clone(), count, passed: e.count.accepts(count) }).collect()
    }

    /// How many recorded requests match `m` (for the control API's `wait`).
    pub fn count_matching(&self, m: &Match, since: Instant) -> Result<u64, String> {
        if let Some(p) = crate::rules::history_match_problem(m) {
            return Err(p);
        }
        let compiled = Compiled::new(m)?;
        Ok(self
            .seen
            .iter()
            .filter(|s| s.at >= since)
            .filter(|s| !(s.body_dropped && !m.body.is_empty()))
            .filter(|s| {
                let req = Request { host: &s.host, method: &s.method, path: &s.path, query: s.query.as_deref(), headers: &s.headers, body: s.body.as_ref(), body_len: 0 };
                matches(m, &compiled, &req)
            })
            .count() as u64)
    }

    /// Forget recorded requests and counters; keep the rules (control API `reset`).
    pub fn reset(&mut self, now: Instant) {
        self.resets += 1;
        self.seen.clear();
        self.seen_bytes = 0;
        self.last_armed = now;
        for r in &mut self.rules {
            r.matches = 0;
            r.hits = 0;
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

/// Which parts of `m` don't match `req` (`host`, `path`, ...): each part tested on its own, with the same matcher.
fn field_mismatches(m: &Match, req: &Request<'_>) -> Vec<String> {
    let Ok(Value::Object(fields)) = serde_json::to_value(m) else { return Vec::new() };
    fields
        .into_iter()
        .filter(|(key, value)| {
            let one: Option<Match> = serde_json::from_value(json!({ key.as_str(): value })).ok();
            one.and_then(|one| Compiled::new(&one).ok().map(|c| !matches(&one, &c, req))).unwrap_or(true)
        })
        .map(|(key, _)| key)
        .collect()
}

fn matches(m: &Match, c: &Compiled, req: &Request<'_>) -> bool {
    if m.host.as_deref().is_some_and(|h| !host_matches(h, req.host)) {
        return false;
    }
    if m.method.as_ref().is_some_and(|ms| !ms.contains(req.method)) {
        return false;
    }
    if c.path.as_ref().is_some_and(|p| !p.matches(req.path)) || c.path_regex.as_ref().is_some_and(|r| !r.is_match(req.path)) {
        return false;
    }
    if !m.query.is_empty() {
        let pairs: Vec<(&str, &str)> = req
            .query
            .unwrap_or("")
            .split('&')
            .filter(|p| !p.is_empty())
            .map(|p| p.split_once('=').unwrap_or((p, "")))
            .collect();
        let value = |name: &str| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| *v);
        for (name, q) in &m.query {
            let ok = match q {
                QueryMatch::Equals(want) => value(name) == Some(want.as_str()),
                QueryMatch::Present { present } => value(name).is_some() == *present,
                QueryMatch::Absent { absent } => value(name).is_none() == *absent,
            };
            if !ok {
                return false;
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
            return false;
        }
    }
    for check in &m.body {
        let found = req.body.and_then(|b| b.pointer(&check.pointer));
        if check.exists.is_some_and(|e| found.is_some() != e) || check.equals.as_ref().is_some_and(|want| found != Some(want)) {
            return false;
        }
    }
    true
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
