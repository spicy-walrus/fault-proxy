//! The rule engine for one session: which rule (if any) handles a request, limits, sequences, the write block,
//! and expectations. No I/O: the proxy asks, the engine answers.

use std::time::{Duration, Instant};

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::rules::{
    Action, Answer, Count, Document, Expectation, HeaderMatch, Match, PathPattern, QueryMatch, Rule, WriteAllowance, host_matches,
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
}

/// The engine's answer.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // one per request, never stored in bulk
pub enum Decision {
    /// A rule handles it. For `respond`, `answer` is the one to send (sequences already advanced).
    Rule { rule_id: String, action: Action, answer: Option<Answer> },
    /// No rule: forward unchanged.
    Forward,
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
    rule: Rule,
    compiled: Compiled,
    armed_at: Instant,
    matches: u64,
    hits: u64,
}

/// One recorded request, for expectations. Only what matching needs: no header values, no body values.
#[derive(Debug, Clone)]
struct Seen {
    host: String,
    method: String,
    path: String,
    query: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<Value>,
    at: Instant,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ExpectationResult {
    pub name: String,
    pub count: u64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RuleStatus {
    pub id: String,
    pub matches: u64,
    pub hits: u64,
    pub remaining: Option<u64>,
}

pub struct Engine {
    rules: Vec<Armed>,
    targets: Vec<String>,
    allow_writes: Vec<(WriteAllowance, PathPattern)>,
    expectations: Vec<(Expectation, Compiled, Instant)>,
    seen: Vec<Seen>,
    rng: SplitMix64,
    pub write_block: bool,
    next_id: u64,
}

const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

impl Engine {
    /// A session engine from a document. Rules keep file order; ids are generated where missing.
    pub fn new(doc: &Document, seed: u64, now: Instant) -> Result<Self, String> {
        let mut engine = Engine {
            rules: Vec::new(),
            targets: doc.targets.clone(),
            allow_writes: Vec::new(),
            expectations: Vec::new(),
            seen: Vec::new(),
            rng: SplitMix64(seed),
            write_block: true,
            next_id: 1,
        };
        for a in &doc.allow_writes {
            engine.allow_writes.push((a.clone(), PathPattern::parse(&a.path)?));
        }
        for rule in &doc.rules {
            engine.arm(rule.clone(), false, now)?;
        }
        for e in &doc.expect {
            engine.expect(e.clone(), now)?;
        }
        Ok(engine)
    }

    /// Arm a rule: `first` puts it ahead of everything (a test step overriding a scenario). Returns its id.
    pub fn arm(&mut self, rule: Rule, first: bool, now: Instant) -> Result<String, String> {
        let compiled = Compiled::new(&rule.matcher)?;
        let id = rule.id.clone().unwrap_or_else(|| {
            let id = format!("r{}", self.next_id);
            self.next_id += 1;
            id
        });
        if self.rules.iter().any(|r| r.id == id) {
            return Err(format!("a rule with id {id} is already armed"));
        }
        let armed = Armed { id: id.clone(), rule, compiled, armed_at: now, matches: 0, hits: 0 };
        if first { self.rules.insert(0, armed) } else { self.rules.push(armed) }
        Ok(id)
    }

    pub fn disarm(&mut self, id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        self.rules.len() != before
    }

    /// Untested on purpose: proves the PR mutants job fails on a missed mutant. Never merged.
    pub fn armed_count(&self) -> usize {
        self.rules.len()
    }

    pub fn disarm_all(&mut self) {
        self.rules.clear();
    }

    pub fn expect(&mut self, e: Expectation, now: Instant) -> Result<(), String> {
        let compiled = Compiled::new(&e.matcher)?;
        self.expectations.push((e, compiled, now));
        Ok(())
    }

    pub fn rules(&self) -> Vec<RuleStatus> {
        self.rules
            .iter()
            .map(|r| RuleStatus {
                id: r.id.clone(),
                matches: r.matches,
                hits: r.hits,
                remaining: r.rule.limits.times.map(|t| t.saturating_sub(r.hits)),
            })
            .collect()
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
        self.seen.push(Seen {
            host: req.host.to_ascii_lowercase(),
            method: req.method.to_ascii_uppercase(),
            path: req.path.to_string(),
            query: req.query.map(str::to_string),
            headers: req.headers.to_vec(),
            body: req.body.cloned(),
            at: now,
        });
        for i in 0..self.rules.len() {
            let r = &self.rules[i];
            if !matches(&r.rule.matcher, &r.compiled, req) {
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
            return Decision::Rule { rule_id: r.id.clone(), action: r.rule.action.clone(), answer };
        }
        if self.write_block && !SAFE_METHODS.iter().any(|m| m.eq_ignore_ascii_case(req.method)) && self.is_target(req.host) {
            let allowed = self.allow_writes.iter().any(|(a, pattern)| {
                a.host.as_deref().is_none_or(|h| host_matches(h, req.host)) && a.method.contains(req.method) && pattern.matches(req.path)
            });
            if !allowed {
                return Decision::Blocked;
            }
        }
        Decision::Forward
    }

    /// Check every expectation against what has been seen so far. Counts and pass/fail only.
    pub fn verify(&self) -> Vec<ExpectationResult> {
        self.expectations
            .iter()
            .map(|(e, compiled, since)| {
                let count = self
                    .seen
                    .iter()
                    .filter(|s| e.within_ms.is_none_or(|w| s.at.duration_since(*since) <= Duration::from_millis(w)))
                    .filter(|s| {
                        let req = Request {
                            host: &s.host,
                            method: &s.method,
                            path: &s.path,
                            query: s.query.as_deref(),
                            headers: &s.headers,
                            body: s.body.as_ref(),
                        };
                        matches(&e.matcher, compiled, &req)
                    })
                    .filter(|s| {
                        e.body_keys.is_empty()
                            || s.body.as_ref().and_then(Value::as_object).is_some_and(|o| e.body_keys.iter().all(|k| o.contains_key(k)))
                    })
                    .count() as u64;
                ExpectationResult { name: e.name.clone(), count, passed: e.count.accepts(count) }
            })
            .collect()
    }

    /// How many recorded requests match `m` (for the control API's `wait`).
    pub fn count_matching(&self, m: &Match, since: Instant) -> Result<u64, String> {
        let compiled = Compiled::new(m)?;
        Ok(self
            .seen
            .iter()
            .filter(|s| s.at >= since)
            .filter(|s| {
                let req = Request { host: &s.host, method: &s.method, path: &s.path, query: s.query.as_deref(), headers: &s.headers, body: s.body.as_ref() };
                matches(m, &compiled, &req)
            })
            .count() as u64)
    }

    /// Forget recorded requests and counters; keep the rules (control API `reset`).
    pub fn reset(&mut self, now: Instant) {
        self.seen.clear();
        for r in &mut self.rules {
            r.matches = 0;
            r.hits = 0;
            r.armed_at = now;
        }
        for (_, _, since) in &mut self.expectations {
            *since = now;
        }
    }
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
