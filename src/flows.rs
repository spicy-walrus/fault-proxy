//! What happened to each request and connection: enough for evidence and summaries, never bodies or header
//! values (spec 00, safety model §5).

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use serde::Serialize;

const KEEP: usize = 10_000;

#[derive(schemars::JsonSchema, Debug, Clone, Serialize, PartialEq)]
pub struct Flow {
    pub id: u64,
    /// Milliseconds since the proxy started.
    pub at_ms: u64,
    pub host: String,
    /// The port, when it isn't 443.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u16")]
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    /// `served`, `forwarded`, `rewritten`, `rewrite-skipped`, `failed:<kind>`, `blocked`, `tunnelled`, `refused`,
    /// `upstream-error`, `throttled`; a paced body reads `throttled-pending` until it ends (re-read it by id).
    pub outcome: String,
    pub rule: Option<String>,
    pub duration_ms: u64,
    /// When the request started, exactly (not shown): which run a flow belongs to is decided on this, never on
    /// the rounded `at_ms`.
    #[serde(skip)]
    pub started: Option<Instant>,
    /// For a streamed body: the milliseconds spent sending it, after the headers (the rest of `duration_ms`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schemars(with = "u64")]
    pub receive_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct Summary {
    pub total: u64,
    pub by_outcome: BTreeMap<String, u64>,
    pub by_rule: BTreeMap<String, u64>,
}

#[derive(Debug)]
pub struct FlowLog {
    started: Instant,
    /// The same moment as `started`, as milliseconds since the Unix epoch (for HAR timestamps).
    started_unix_ms: u64,
    next_id: u64,
    /// Flows below this id were cleared by a reset: a late update for one is dropped (ids are never reused).
    cleared_below: u64,
    flows: VecDeque<Flow>,
    summary: Summary,
}

impl Default for FlowLog {
    fn default() -> Self {
        epoch();
        let started_unix_ms =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        Self { started: Instant::now(), started_unix_ms, next_id: 1, cleared_below: 1, flows: VecDeque::new(), summary: Summary::default() }
    }
}

/// A flow being built: fill in what's known, then `record` it.
#[derive(Debug, Clone, Default)]
pub struct NewFlow {
    pub host: String,
    /// The port, when it isn't 443.
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub outcome: String,
    pub rule: Option<String>,
}

/// The daemon's time origin for marks: set when the first flow log is made (before any flow can be recorded), so
/// every request start is after it.
fn epoch() -> &'static Instant {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now)
}

impl FlowLog {
    pub fn record(&mut self, f: NewFlow, started: Instant) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.summary.total += 1;
        *self.summary.by_outcome.entry(f.outcome.clone()).or_default() += 1;
        if let Some(r) = &f.rule {
            *self.summary.by_rule.entry(r.clone()).or_default() += 1;
        }
        self.flows.push_back(Flow {
            id,
            at_ms: started.duration_since(self.started).as_millis() as u64,
            host: f.host,
            port: f.port,
            method: f.method,
            path: f.path,
            status: f.status,
            outcome: f.outcome,
            rule: f.rule,
            duration_ms: started.elapsed().as_millis() as u64,
            started: Some(started),
            receive_ms: None,
        });
        if self.flows.len() > KEEP {
            self.flows.pop_front();
        }
        id
    }

    pub fn list(&self) -> Vec<Flow> {
        self.flows.iter().cloned().collect()
    }

    pub fn summary(&self) -> Summary {
        self.summary.clone()
    }

    pub fn started_unix_ms(&self) -> u64 {
        self.started_unix_ms
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.summary = Summary::default();
        self.cleared_below = self.next_id;
    }

    /// Whether flow `id` is still the one this log knows about: recorded here and not cleared by a reset since.
    pub fn live(&self, id: u64) -> bool {
        (self.cleared_below..self.next_id).contains(&id)
    }

    /// A flow whose body was still streaming when it was recorded has finished after `ms`, its outcome going `from`
    /// -> `to`. The summary moves even when the row itself has been dropped from the log (it counts every flow); the
    /// row, if still kept, gets the new outcome and its receive time. A flow cleared by a reset is left alone.
    pub fn finish(&mut self, id: u64, ms: u64, from: &str, to: &str) {
        if !self.live(id) {
            return;
        }
        if from != to {
            if let Some(n) = self.summary.by_outcome.get_mut(from) {
                *n -= 1;
                if *n == 0 {
                    self.summary.by_outcome.remove(from);
                }
            }
            *self.summary.by_outcome.entry(to.to_string()).or_default() += 1;
        }
        if let Some(f) = self.flows.iter_mut().rev().find(|f| f.id == id) {
            f.receive_ms = Some(ms.saturating_sub(f.duration_ms));
            f.duration_ms = ms;
            f.outcome = to.to_string();
        }
    }

    /// A point in the daemon's time (nanoseconds from one start for the whole process, so a mark means the same in
    /// every session, a recreated one included): `mark(now)` before an action, then only flows whose request started
    /// at or after it (`started_after`). A request already in flight at the mark is not, however late it finishes.
    pub fn mark(&self, t: Instant) -> u64 {
        u64::try_from(t.saturating_duration_since(*epoch()).as_nanos()).unwrap_or(u64::MAX)
    }

    /// Whether `f`'s request started at or after `mark` (see `mark`).
    pub fn started_after(&self, f: &Flow, mark: u64) -> bool {
        mark == 0 || f.started.is_some_and(|t| t >= *epoch() + std::time::Duration::from_nanos(mark))
    }

    /// The flows, oldest first, without copying them.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Flow> {
        self.flows.iter()
    }

    /// One flow by id, without copying the log.
    pub fn get(&self, id: u64) -> Option<Flow> {
        self.flows.iter().rev().find(|f| f.id == id).cloned()
    }
}

impl Flow {
    /// A cURL command that repeats this request's method and URL. Headers and bodies are not kept (safety
    /// model §5), so add any the API needs; None for a connection-only flow.
    pub fn curl(&self) -> Option<String> {
        let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
        // -g: brackets and braces in a path are literal, not curl ranges.
        Some(format!("curl -g -X {} {}", quote(self.method.as_deref()?), quote(&self.url()?)))
    }

    /// The request's URL (HTTPS, with the port when it isn't 443), without the query string, which flows never
    /// keep; None for a connection-only flow.
    pub fn url(&self) -> Option<String> {
        let path = self.path.as_deref()?;
        Some(match self.port {
            Some(port) => format!("https://{}:{port}{path}", self.host),
            None => format!("https://{}{path}", self.host),
        })
    }
}

/// Which flows a listing returns. Every field that is set must match; `since` is a flow id (exclusive), so a
/// caller can poll for what is new since the last id it saw.
#[derive(Debug, Default)]
pub struct FlowFilter {
    pub host: Option<String>,
    pub outcome: Option<String>,
    pub path: Option<crate::rules::PathPattern>,
    pub method: Option<String>,
    pub status: Option<u16>,
    pub rule: Option<String>,
    pub since: Option<u64>,
    /// Most flows returned (default 100, at most 1000).
    pub limit: Option<usize>,
}

impl FlowFilter {
    /// The matching flows from `log` (oldest first), newest first. With `since`, the page is the OLDEST `limit`
    /// matches after it, so a caller that polls with the newest id it saw never skips a flow.
    /// `log` is oldest first; only the flows on the page are copied.
    pub fn pick<'a>(&self, log: impl DoubleEndedIterator<Item = &'a Flow>) -> Vec<Flow> {
        let limit = self.limit.unwrap_or(100).min(1000);
        let mut matched = log.filter(|f| self.matches(f));
        if self.since.is_some() {
            let mut page: Vec<Flow> = matched.by_ref().take(limit).cloned().collect();
            page.reverse();
            page
        } else {
            matched.rev().take(limit).cloned().collect()
        }
    }

    /// From a query string (`host`, `outcome`, `path`, `method`, `status`, `rule`, `since`; values
    /// percent-decoded). `path` takes the rules' path syntax: `{name}` for one segment, `**` for the rest.
    pub fn from_query(query: &str) -> Result<Self, String> {
        Self::from_query_with(query, &[])
    }

    /// As `from_query`, where `also` names the other keys the route reads itself. Any other key is an error: a
    /// misspelled filter (`rul=`) must not quietly match everything.
    pub fn from_query_with(query: &str, also: &[&str]) -> Result<Self, String> {
        let mut f = Self::default();
        for pair in query.split('&').filter(|p| !p.is_empty()) {
            let (key, raw) = pair.split_once('=').unwrap_or((pair, ""));
            if also.contains(&key) {
                continue;
            }
            if !pair.contains('=') {
                return Err(format!("filter {key:?} needs a value ({key}=...)"));
            }
            let value = percent_decode(raw)?;
            match key {
                "host" => f.host = Some(value),
                "outcome" => f.outcome = Some(value),
                "path" => f.path = Some(crate::rules::PathPattern::parse(&value)?),
                "method" => f.method = Some(value.to_ascii_uppercase()),
                "status" => f.status = Some(value.parse().map_err(|_| format!("status must be a number, got {value}"))?),
                "rule" => f.rule = Some(value),
                "since" => f.since = Some(value.parse().map_err(|_| format!("since must be a flow id, got {value}"))?),
                "limit" => f.limit = Some(value.parse().map_err(|_| format!("limit must be a number, got {value}"))?),
                other => return Err(format!("unknown filter {other:?} (host, outcome, path, method, status, rule, since, limit)")),
            }
        }
        Ok(f)
    }

    pub fn matches(&self, flow: &Flow) -> bool {
        self.host.as_deref().is_none_or(|h| flow.host == h)
            && self.outcome.as_deref().is_none_or(|o| flow.outcome == o)
            && self.path.as_ref().is_none_or(|p| flow.path.as_deref().is_some_and(|fp| p.matches(fp)))
            && self.method.as_deref().is_none_or(|m| flow.method.as_deref().is_some_and(|fm| fm.eq_ignore_ascii_case(m)))
            && self.status.is_none_or(|s| flow.status == Some(s))
            && self.rule.as_deref().is_none_or(|r| flow.rule.as_deref() == Some(r))
            && self.since.is_none_or(|id| flow.id > id)
    }
}

/// Decode `%XX` escapes and `+` as a space (form encoding, as URLSearchParams sends); a literal plus is `%2B`.
fn percent_decode(s: &str) -> Result<String, String> {
    let bad = || format!("bad escape in {s}");
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        if b == b'%' {
            let (hex, after) = tail.split_at_checked(2).ok_or_else(bad)?;
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return Err(bad());
            }
            let hex = std::str::from_utf8(hex).map_err(|_| bad())?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| bad())?);
            rest = after;
        } else {
            out.push(if b == b'+' { b' ' } else { b }); // form encoding: a literal plus comes as %2B
            rest = tail;
        }
    }
    String::from_utf8(out).map_err(|_| format!("not UTF-8 after decoding: {s}"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn ids_count_up_the_log_keeps_the_newest_and_clear_resets() {
        let mut log = FlowLog::default();
        let flow = || NewFlow { host: "h".into(), outcome: "served".into(), rule: Some("r".into()), ..Default::default() };
        assert_eq!((log.record(flow(), Instant::now()), log.record(flow(), Instant::now())), (1, 2));
        for _ in 0..KEEP {
            log.record(flow(), Instant::now());
        }
        let list = log.list();
        assert_eq!(list.len(), KEEP);
        assert_eq!(list[0].id, 3, "the oldest two dropped");
        assert_eq!(log.summary().total, KEEP as u64 + 2, "the summary counts everything ever seen");
        assert_eq!(log.summary().by_rule["r"], KEEP as u64 + 2);
        log.clear();
        assert!(log.list().is_empty());
        assert_eq!(log.summary(), Summary::default());
    }

    #[test]
    fn curl_repeats_method_and_url_quoted_and_skips_connection_only_flows() {
        assert_eq!(sample().curl().unwrap(), "curl -g -X 'POST' 'https://api.example.com/v1/bills/42'");
        let quoted = Flow { path: Some("/a'b".into()), method: Some("X'Y".into()), ..sample() };
        assert_eq!(quoted.curl().unwrap(), r"curl -g -X 'X'\''Y' 'https://api.example.com/a'\''b'");
        assert_eq!(Flow { method: None, ..sample() }.curl(), None);
        assert_eq!(Flow { path: None, ..sample() }.curl(), None);
        assert_eq!(Flow { port: Some(8443), ..sample() }.url().unwrap(), "https://api.example.com:8443/v1/bills/42");
    }

    #[test]
    fn finish_moves_the_row_and_the_summary_even_after_the_row_is_gone() {
        let mut log = FlowLog::default();
        let flow = || NewFlow { host: "h".into(), outcome: "throttled-pending".into(), ..Default::default() };
        let (a, b) = (log.record(flow(), Instant::now()), log.record(flow(), Instant::now()));
        log.finish(a, 1234, "throttled-pending", "throttled");
        log.finish(b, 5, "throttled-pending", "throttled-incomplete");
        log.finish(999, 7, "throttled-pending", "x");
        let list = log.list();
        assert_eq!((list[0].id, list[0].duration_ms, list[0].outcome.as_str()), (a, 1234, "throttled"));
        assert!(list[0].receive_ms.is_some_and(|r| (1230..=1234).contains(&r)), "the time after the headers: {:?}", list[0].receive_ms);
        assert_eq!((list[1].id, list[1].duration_ms, list[1].outcome.as_str()), (b, 5, "throttled-incomplete"));
        let s = log.summary();
        assert_eq!((s.by_outcome.get("throttled"), s.by_outcome.get("throttled-incomplete"), s.by_outcome.get("throttled-pending")), (Some(&1), Some(&1), None));
        assert_eq!(s.by_outcome.get("x"), None, "an id never recorded changes nothing");
        // Evicted from the kept rows, then finished: the summary still moves.
        let c = log.record(flow(), Instant::now());
        for _ in 0..KEEP {
            log.record(NewFlow { host: "h".into(), outcome: "served".into(), ..Default::default() }, Instant::now());
        }
        assert!(log.get(c).is_none());
        log.finish(c, 9, "throttled-pending", "throttled-incomplete");
        let s = log.summary();
        assert_eq!((s.by_outcome.get("throttled-pending"), s.by_outcome.get("throttled-incomplete")), (None, Some(&2)));
        // Cleared by a reset: a late finish changes nothing, and the ids carry on.
        let d = log.record(flow(), Instant::now());
        log.clear();
        log.finish(d, 9, "throttled-pending", "throttled-incomplete");
        assert!(log.summary().by_outcome.is_empty());
        assert!(!log.live(d) && log.record(flow(), Instant::now()) > d, "ids are never reused");
    }

    #[test]
    fn a_mark_is_on_one_clock_for_every_log_and_zero_means_no_limit() {
        let a = FlowLog::default();
        std::thread::sleep(std::time::Duration::from_millis(50)); // a per-log clock would now be 50 ms off
        let mut b = FlowLog::default();
        let base = Instant::now();
        let ms = std::time::Duration::from_millis;
        let f = |log: &mut FlowLog, at: Instant| {
            let id = log.record(NewFlow { host: "h".into(), outcome: "served".into(), ..Default::default() }, at);
            log.get(id).unwrap().clone()
        };
        let early = f(&mut b, base);
        let mark = a.mark(base + ms(10)); // taken on one log...
        let late = f(&mut b, base + ms(20)); // ...read on another (a session recreated meanwhile)
        assert!(b.started_after(&late, mark) && !b.started_after(&early, mark), "the same clock in both");
        assert!(b.started_after(&early, 0), "no mark, no limit");
    }

    #[test]
    fn the_log_remembers_its_wall_clock_start() {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let started = FlowLog::default().started_unix_ms();
        assert!(started.abs_diff(now) < 5_000, "{started} vs {now}");
    }

    fn sample() -> Flow {
        Flow {
            id: 7,
            at_ms: 0,
            host: "api.example.com".into(),
            port: None,
            method: Some("POST".into()),
            path: Some("/v1/bills/42".into()),
            status: Some(503),
            outcome: "served".into(),
            rule: Some("bills-down".into()),
            duration_ms: 1,
            started: None,
            receive_ms: None,
        }
    }

    #[test]
    fn a_filter_matches_only_when_every_set_field_matches() {
        let f = |q: &str| FlowFilter::from_query(q).unwrap().matches(&sample());
        assert!(f(""), "no filter matches everything");
        assert!(f("host=api.example.com&outcome=served&method=post&status=503&rule=bills-down&since=6"));
        assert!(f("path=%2Fv1%2Fbills%2F%7Bid%7D") && f("path=/v1/**"));
        for miss in ["host=other", "outcome=forwarded", "path=/v1/accounts/{id}", "method=GET", "status=200", "rule=other", "since=7"] {
            assert!(!f(miss), "{miss} should not match");
        }
        let bare = Flow { method: None, path: None, status: None, rule: None, ..sample() };
        for q in ["method=GET", "path=/**", "status=503", "rule=bills-down"] {
            assert!(!FlowFilter::from_query(q).unwrap().matches(&bare), "{q} needs the field to be present");
        }
    }

    #[test]
    fn a_page_after_since_is_the_oldest_matches_so_polling_skips_nothing() {
        let log: Vec<Flow> = (1..=70).map(|id| Flow { id, ..sample() }).collect();
        let ids = |q: &str| FlowFilter::from_query(q).unwrap().pick(log.iter()).iter().map(|f| f.id).collect::<Vec<_>>();
        assert_eq!(ids("limit=3"), [70, 69, 68], "no since: the newest, newest first");
        assert_eq!(ids("since=10&limit=3"), [13, 12, 11], "since: the oldest after it, still newest first");
        assert_eq!(ids("since=68&limit=50"), [70, 69]);
        assert_eq!(ids("since=70"), Vec::<u64>::new());
        assert_eq!(ids("").len(), 70, "default limit 100");
        assert_eq!(ids("limit=5000").len(), 70, "capped, never an error for a large limit");
        let long: Vec<Flow> = (1..=1500).map(|id| Flow { id, ..sample() }).collect();
        assert_eq!(FlowFilter::from_query("limit=5000").unwrap().pick(long.iter()).len(), 1000, "at most 1000");
        let many: Vec<Flow> = (1..=101).map(|id| Flow { id, ..sample() }).collect();
        let page = FlowFilter::from_query("").unwrap().pick(many.iter());
        assert_eq!((page.len(), page[0].id, page[99].id), (100, 101, 2), "default 100, newest first");
        let odd: Vec<Flow> = (1..=10).map(|id| Flow { id, status: Some(if id % 2 == 0 { 200 } else { 503 }), ..sample() }).collect();
        let pick = |q: &str| FlowFilter::from_query(q).unwrap().pick(odd.iter()).iter().map(|f| f.id).collect::<Vec<_>>();
        assert_eq!(pick("status=503&since=2&limit=2"), [5, 3], "the oldest matching after since, newest first");
        assert_eq!(pick("status=503&since=5&limit=2"), [9, 7], "the next page");
    }

    #[test]
    fn filter_values_are_percent_decoded_and_checked() {
        assert_eq!(percent_decode("a%20b%2Fc+d%2Be").unwrap(), "a b/c d+e");
        for bad in ["status=abc", "since=-1", "path=%zz", "path=%2", "path=%+1", "path=no-slash", "host=%FF", "limit=abc", "limit=-1"] {
            assert!(FlowFilter::from_query(bad).is_err(), "{bad} should be refused");
        }
        assert!(FlowFilter::from_query("rul=x").unwrap_err().contains("unknown filter"), "a misspelled filter is refused, not ignored");
        assert!(FlowFilter::from_query("rule").is_err(), "a key with no value too");
        assert!(FlowFilter::from_query_with("rule=r&count=2", &["count"]).is_ok_and(|f| f.rule.as_deref() == Some("r")), "keys the route reads itself are passed over");
        assert_eq!(FlowFilter::from_query("limit=%31").unwrap().limit, Some(1), "limit is decoded like the rest");
    }
}
