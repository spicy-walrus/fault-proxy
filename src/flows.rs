//! What happened to each request and connection: enough for evidence and summaries, never bodies or header
//! values (spec 00, safety model §5).

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::Serialize;

use crate::network::Kind;
use crate::ws::{By, Counts};

const KEEP: usize = 10_000;

#[derive(schemars::JsonSchema, Debug, Clone, Serialize, serde::Deserialize, PartialEq)]
pub struct Flow {
    #[serde(skip)]
    pub arm: Option<u64>,
    pub id: u64,
    /// When the request started, in milliseconds since the session did (its `started_ms`).
    pub at_ms: u64,
    pub host: String,
    /// The port, when it isn't 443.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    /// `served`, `forwarded` (to the real host), `rerouted` (to `to`), `rewritten`, `rewrite-skipped`, `failed:<kind>`,
    /// `blocked`, `tunnelled`, `refused`, `upstream-error` or `throttled`. A body still being sent slowly reads `throttled-pending` or `failed:slow_body-pending`.
    /// A tunnel closed because a session targeted its host changes to `tunnelled-closed` on the same row.
    /// `abandoned`: the app left before it had an answer (its own time-out, or it cancelled), `duration_ms` after it asked.
    /// `dropped`: a fault on another request closed the connection the two shared.
    pub outcome: String,
    /// Why it went as it did, where the outcome alone doesn't say: a rewrite skipped, an answer that can't be made, a connection refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub rule: Option<String>,
    /// The server a rule sent this to instead of `host` (`forward.to`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    /// For `abandoned` and `dropped`: how far the request had got.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reached: Option<Reached>,
    pub duration_ms: u64,
    /// For a WebSocket that is over: what went through it, and who ended it. Never what was said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub websocket: Option<Talk>,
    /// For a write or a WebSocket that was blocked: the line of a rules file that lets the app send there, for a new session. Absent when none can.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_allow: Option<String>,
    /// The phone's line was bad on purpose, or ending, at some moment while this went on. Not that it was slowed by it: nobody can tell that.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Kind>,
    /// It came from the session's own phone (`Shared::own_phone`).
    #[serde(skip)]
    pub phone: bool,
    /// When the request started, exactly (not shown): which run a flow belongs to is decided on this, never on
    /// the rounded `at_ms`.
    #[serde(skip)]
    pub started: Option<Instant>,
    /// For a streamed body: the milliseconds spent sending it, after the headers (the rest of `duration_ms`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receive_ms: Option<u64>,
    /// The number of this row's last change (recorded, or finished): what a flow stream's cursor counts.
    #[serde(skip)]
    pub change: u64,
}

/// What is known of a WebSocket that is over.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, serde::Deserialize, schemars::JsonSchema)]
#[schemars(rename = "WebSocketTalk")]
pub struct Talk {
    /// Messages of the app that were sent on to the server.
    pub up: u64,
    /// Messages of the server that were sent on to the app.
    pub down: u64,
    pub closed_by: crate::ws::By,
    /// The code it was closed with. Absent when it broke off, or was closed without one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<u16>,
    /// How often the app opened it and was blocked, when that was more than once. The rest of the row is of the latest.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tries: Option<u64>,
}

/// How far a request with no answer got.
#[derive(schemars::JsonSchema, Debug, Clone, Copy, Serialize, serde::Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Reached {
    /// It was sent to no server.
    NotSent,
    /// It was handed to a connection to the server, which may or may not have received it and acted on it.
    Sent,
    /// The server had answered: it did receive it. The app never saw that answer.
    Answered,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default, schemars::JsonSchema)]
pub struct Summary {
    pub total: u64,
    pub by_outcome: BTreeMap<String, u64>,
    pub by_rule: BTreeMap<String, u64>,
    /// The requests of `total` that have a `network`: the phone's line was bad on purpose meanwhile.
    pub on_bad_line: u64,
}

/// A bad line that the session's phone had.
#[derive(Debug)]
struct Bad {
    kind: Kind,
    from: Instant,
    /// None: it is on, or ending.
    until: Option<Instant>,
}
/// How many of them are kept.
const LINES: usize = 100;

#[derive(Debug)]
pub struct FlowLog {
    started: Instant,
    /// The same moment as `started`, as milliseconds since the Unix epoch (for HAR timestamps).
    started_unix_ms: u64,
    next_id: u64,
    /// Flows below this id were cleared by a reset: a late update for one is dropped (ids are never reused).
    cleared_below: u64,
    kept: Kept,
    summary: Summary,
    faults_served: u64,
    /// Connections of which no request was read. Counted as they come: a row may be gone when somebody asks.
    unread: u64,
    /// Requests of this run without an answer, by when they started, until they are recorded.
    waiting: Vec<(Instant, Waiting)>,
    /// The WebSockets that are open.
    live: Vec<Live>,
    /// Rows whose WebSocket was blocked again, which the streams haven't heard of yet: `tell`.
    untold: std::collections::BTreeSet<u64>,
    /// Oldest first. A reset leaves them.
    lines: VecDeque<Bad>,
    /// When the session began or was last reset.
    run_from: Instant,
    /// Wakes the streams reading this log. Holds nothing until the session ends, then the rows as they were, so a
    /// stream can still send what was recorded just before the end.
    changed: tokio::sync::watch::Sender<Option<Arc<Kept>>>,
}

/// A WebSocket that is open.
#[derive(Debug)]
struct Live {
    /// Two can open in the same moment, as the clock sees it.
    key: u64,
    started: Instant,
    /// `Err`: it has none yet.
    row: Result<u64, NewFlow>,
    counts: Arc<Counts>,
}

/// The rows still kept, oldest first, and which changes they cover.
#[derive(Debug, Clone)]
pub struct Kept {
    rows: VecDeque<Flow>,
    /// Taken when the log began or was last reset: a cursor below it counted other rows.
    first: u64,
    last: u64,
    /// The newest change that can't be read any more, its row having been dropped to make room.
    lost: u64,
    /// How many times that happened, resets included. A reader told of one loss knows by this that there was another,
    /// which `lost` can't show: a row dropped later may have changed earlier.
    losses: u64,
}

/// What a stream reads next.
pub struct Changes {
    /// The cursor was not from this log since its last reset, so the reader's rows are not these.
    pub reset: bool,
    /// Changes the reader has not seen were dropped: how many losses the log has had. More than last time is a new one.
    pub lost: Option<u64>,
    /// Changed rows, oldest change first.
    pub flows: Vec<Flow>,
    pub cursor: u64,
}

impl Kept {
    fn new() -> Self {
        let first = next_change();
        Self { rows: VecDeque::new(), first, last: first, lost: 0, losses: 0 }
    }

    /// The changes after `cursor` (None: from the start), at most `limit` of them.
    pub fn changes(&self, cursor: Option<u64>, limit: usize) -> Changes {
        let known = cursor.filter(|c| (self.first..=self.last).contains(c));
        let after = known.unwrap_or(self.first);
        let mut new: Vec<&Flow> = self.rows.iter().filter(|f| f.change > after).collect();
        new.sort_unstable_by_key(|f| f.change); // a finished row changed after rows with higher ids
        let more = new.len() > limit;
        new.truncate(limit);
        let cursor_now = new.last().filter(|_| more).map_or(self.last, |f| f.change);
        Changes {
            reset: cursor.is_some() && known.is_none(),
            lost: (self.lost > after).then_some(self.losses),
            flows: new.into_iter().cloned().collect(),
            cursor: cursor_now,
        }
    }
}

/// Numbers every change in the daemon, to flows or to rules, whatever its session, so a log made later (after a reset, or for a new session of
/// the same name) starts above every cursor handed out before it. It starts from the clock (microseconds, well under
/// 2^53), so a restarted daemon does too. Two sessions live at once share the range: a cursor says nothing of whose it is.
pub(crate) fn next_change() -> u64 {
    static LAST: std::sync::LazyLock<AtomicU64> = std::sync::LazyLock::new(|| {
        AtomicU64::new(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_micros() as u64))
    });
    LAST.fetch_add(1, Ordering::Relaxed)
}

impl Default for FlowLog {
    fn default() -> Self {
        epoch();
        let started_unix_ms =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        Self { started: Instant::now(), started_unix_ms, next_id: 1, cleared_below: 1, kept: Kept::new(), summary: Summary::default(), faults_served: 0, unread: 0, waiting: Vec::new(), live: Vec::new(), untold: Default::default(), lines: VecDeque::new(), run_from: Instant::now(), changed: tokio::sync::watch::Sender::new(None) }
    }
}

/// A request that has no answer yet, and so no row.
#[derive(schemars::JsonSchema, Debug, Clone, Serialize, PartialEq)]
pub struct Waiting {
    pub method: String,
    pub host: String,
    pub path: String,
    /// The rule it met, which may be holding it back. Absent: the API has not answered yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
    /// For how long it has been waiting.
    pub waiting_ms: u64,
}

/// A flow being built: fill in what's known, then `record` it.
#[derive(Debug, Clone, Default)]
pub struct NewFlow {
    pub arm: Option<u64>,
    pub host: String,
    /// The port, when it isn't 443.
    pub port: Option<u16>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub outcome: String,
    pub rule: Option<String>,
    pub to: Option<String>,
    pub reached: Option<Reached>,
    /// A missing destination grant can name a rule without that rule serving a fault.
    pub write_refused: bool,
    /// A rule held this request back.
    pub delayed: bool,
    /// It came from the session's own phone (`Shared::own_phone`).
    pub phone: bool,
    pub reason: Option<String>,
    pub to_allow: Option<String>,
}

/// The daemon's time origin for marks: set when the first flow log is made (before any flow can be recorded), so
/// every request start is after it.
fn epoch() -> &'static Instant {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now)
}

impl FlowLog {
    /// A request was read, and its answer is still to come: `record` or `forget` ends that.
    pub fn begin(&mut self, w: Waiting, started: Instant) {
        self.waiting.push((started, w));
    }

    pub fn forget(&mut self, started: Instant) {
        if let Some(i) = self.waiting.iter().position(|(t, _)| *t == started) {
            self.waiting.remove(i);
        }
    }

    /// The requests without an answer, oldest first, 100 at most.
    pub fn waiting(&self) -> Vec<Waiting> {
        let mut all = self.waiting_since(|_| true);
        all.truncate(100);
        all
    }

    /// Those of them that started when `meant` says.
    pub fn waiting_since(&self, meant: impl Fn(Instant) -> bool) -> Vec<Waiting> {
        self.waiting.iter().filter(|(t, _)| meant(*t)).map(|(t, w)| Waiting { waiting_ms: t.elapsed().as_millis() as u64, ..w.clone() }).collect()
    }

    /// The phone's line is bad from now on.
    pub fn line_on(&mut self, kind: Kind, now: Instant) {
        if self.lines.len() == LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(Bad { kind, from: now, until: None });
        // What is open is read while it is open.
        for id in self.live.iter().filter_map(|l| l.row.as_ref().ok().copied()).collect::<Vec<_>>() {
            if self.note_line(id, now) {
                self.touch(id);
            }
        }
    }

    /// It is good again, and all that the phone had begun is judged.
    pub fn line_over(&mut self, now: Instant) {
        if let Some(l) = self.lines.back_mut() {
            l.until.get_or_insert(now);
        }
    }

    /// Which bad line the phone had between these two moments. Of several the one that lasted longest there.
    fn network(&self, from: Instant, to: Instant) -> Option<Kind> {
        let meanwhile = self.lines.iter().filter(|l| l.from <= to && l.until.is_none_or(|u| u >= from));
        meanwhile.max_by_key(|l| l.until.unwrap_or(to).min(to).saturating_duration_since(l.from.max(from))).map(|l| l.kind)
    }

    /// For how many seconds of this run the line was bad, a part of one counted whole. None: never.
    pub fn bad_line_secs(&self) -> Option<u64> {
        let now = Instant::now();
        let bad = self.lines.iter().filter(|l| l.until.is_none_or(|u| u > self.run_from)).map(|l| l.until.unwrap_or(now).saturating_duration_since(l.from.max(self.run_from)));
        bad.reduce(|a, b| a + b).map(|d| (d.as_secs_f64().ceil() as u64).max(1))
    }

    /// What stands beside every verdict on a run in which the line was bad. It hangs on the line and not on the requests: an app that gave up
    /// before its first packet came has none, and "no payment was sent" may only be the line.
    pub fn bad_line(&self) -> Option<String> {
        let (secs, requests) = (self.bad_line_secs()?, self.summary.total - self.unread);
        let still = if self.lines.back().is_some_and(|l| l.until.is_none()) { crate::network::STILL } else { "" };
        Some(format!("This phone's line was bad on purpose for {secs} s of this run: {} of {requests} request{} met it.{still}", self.summary.on_bad_line, if requests == 1 { "" } else { "s" }))
    }

    /// Row `id` went on until `to`: whether the phone's line was bad meanwhile.
    fn note_line(&mut self, id: u64, to: Instant) -> bool {
        let Some(i) = self.kept.rows.iter().rposition(|f| f.id == id && f.phone) else { return false };
        let Some(network) = self.kept.rows[i].started.and_then(|from| self.network(from, to)) else { return false };
        let f = &mut self.kept.rows[i];
        self.summary.on_bad_line += u64::from(f.network.replace(network).is_none() && f.method.is_some());
        true
    }

    pub fn record(&mut self, f: NewFlow, started: Instant) -> u64 {
        self.forget(started);
        let took = started.elapsed();
        let network = if f.phone { self.network(started, started + took) } else { None };
        self.summary.on_bad_line += u64::from(network.is_some() && f.method.is_some());
        let id = self.next_id;
        self.next_id += 1;
        self.summary.total += 1;
        self.unread += u64::from(f.method.is_none());
        *self.summary.by_outcome.entry(f.outcome.clone()).or_default() += 1;
        if let Some(r) = &f.rule {
            *self.summary.by_rule.entry(r.clone()).or_default() += 1;
        }
        // A rule that only passed the request on, or whose backend failed by itself, served no fault.
        let unchanged = matches!(f.outcome.as_str(), "forwarded" | "rerouted" | "rewrite-skipped" | "answer-failed" | "upstream-error" | "abandoned" | "dropped" | crate::carry::OPEN);
        self.faults_served += u64::from(f.rule.is_some() && !f.write_refused && (f.delayed || !unchanged));
        self.kept.last = next_change();
        self.kept.rows.push_back(Flow {
            arm: f.arm,
            id,
            at_ms: self.at_ms(started),
            host: f.host,
            port: f.port,
            method: f.method,
            path: f.path,
            status: f.status,
            outcome: f.outcome,
            rule: f.rule,
            to: f.to,
            reason: f.reason,
            reached: f.reached,
            duration_ms: took.as_millis() as u64,
            network,
            phone: f.phone,
            started: Some(started),
            websocket: None,
            to_allow: f.to_allow,
            receive_ms: None,
            change: self.kept.last,
        });
        if self.kept.rows.len() > KEEP
            && let Some(dropped) = self.kept.rows.pop_front()
        {
            self.kept.lost = self.kept.lost.max(dropped.change);
            self.kept.losses += 1;
        }
        self.changed.send_replace(None);
        id
    }

    pub fn list(&self) -> Vec<Flow> {
        self.kept.rows.iter().cloned().collect()
    }

    pub fn summary(&self) -> Summary {
        self.summary.clone()
    }

    /// Requests a rule answered, changed, slowed or failed since the session was created or last reset.
    pub fn faults_served(&self) -> u64 {
        self.faults_served
    }

    /// Those of the summary's `total` that nothing was read of.
    pub fn unread(&self) -> u64 {
        self.unread
    }

    /// `t` on the clock of a flow's `at_ms`: milliseconds since the session started.
    pub fn at_ms(&self, t: Instant) -> u64 {
        t.duration_since(self.started).as_millis() as u64
    }

    /// The number of the last change: a row recorded or finished, or a reset.
    pub fn rev(&self) -> u64 {
        self.kept.last
    }

    pub fn started_unix_ms(&self) -> u64 {
        self.started_unix_ms
    }

    pub fn clear(&mut self) {
        self.kept = Kept { losses: self.kept.losses, ..Kept::new() };
        self.summary = Summary::default();
        self.faults_served = 0;
        self.unread = 0;
        self.waiting.clear();
        self.live.clear();
        self.untold.clear();
        self.run_from = Instant::now();
        self.cleared_below = self.next_id;
        self.changed.send_replace(None);
    }

    pub fn changes(&self, cursor: Option<u64>, limit: usize) -> Changes {
        self.kept.changes(cursor, limit)
    }

    /// Wakes when something changes. Subscribe, then read: a change in between is then not missed.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<Option<Arc<Kept>>> {
        self.changed.subscribe()
    }

    /// How many streams are reading this log.
    pub fn streams(&self) -> usize {
        self.changed.receiver_count()
    }

    /// The session ended: leave its rows to the streams still reading them.
    pub fn close(&mut self) {
        self.line_over(Instant::now()); // nobody can look again later
        // Whoever ends the session closes them, and nobody comes to say so afterwards. A message on its way just now isn't counted.
        while let Some(Live { key, counts, .. }) = self.live.first() {
            let talk = Talk { up: counts.up.load(Ordering::Relaxed), down: counts.down.load(Ordering::Relaxed), closed_by: By::Session, code: Some(1001), tries: None };
            self.close_socket(*key, None, None, talk);
        }
        for id in self.untold.clone() {
            self.tell(id);
        }
        if !self.changed.is_closed() {
            self.changed.send_replace(Some(Arc::new(self.kept.clone())));
        }
    }

    /// Whether flow `id` is still the one this log knows about: recorded here and not cleared by a reset since.
    pub fn live(&self, id: u64) -> bool {
        (self.cleared_below..self.next_id).contains(&id)
    }

    /// The WebSocket `key` is over.
    pub fn close_socket(&mut self, key: u64, reason: Option<String>, to_allow: Option<String>, talk: Talk) {
        let Some(id) = self.show(key) else { return }; // reset meanwhile
        let Some(i) = self.live.iter().position(|l| l.key == key) else { return };
        let started = self.live.remove(i).started;
        let outcome = match talk.closed_by {
            By::Block => "blocked",
            By::Rule | By::Hand => crate::carry::CUT,
            _ => crate::carry::CLOSED,
        };
        self.faults_served += u64::from(talk.closed_by == By::Rule);
        self.finish(id, started.elapsed().as_millis() as u64, crate::carry::OPEN, outcome);
        if let Some(f) = self.kept.rows.iter_mut().rev().find(|f| f.id == id) {
            (f.receive_ms, f.websocket, f.to_allow) = (None, Some(talk), to_allow);
            f.reason = match (f.reason.take(), reason) {
                (Some(before), Some(now)) => Some(format!("{before}. {now}")),
                (before, now) => now.or(before),
            };
        }
    }

    /// The newest row of a WebSocket like `f`, if that one was blocked. If anything else became of it since, such as a cut, its coming back
    /// is news.
    fn blocked_like(&self, f: &NewFlow) -> Option<usize> {
        let like = |r: &Flow| r.method.as_deref() == Some(crate::engine::WEBSOCKET) && (&r.host, r.port, &r.path, &r.to) == (&f.host, f.port, &f.path, &f.to);
        let i = self.kept.rows.iter().rposition(like)?;
        self.kept.rows.get(i).filter(|r| r.outcome == "blocked" && r.websocket.is_some() && r.arm == f.arm).map(|_| i)
    }

    /// Whether a WebSocket like `f` was blocked the last time.
    pub fn was_blocked(&self, f: &NewFlow) -> bool {
        self.blocked_like(f).is_some()
    }

    /// A WebSocket like one that was blocked has come back, and is blocked again: one row says so, however often it does. Gives that row, and
    /// whether somebody has to `tell` of it; until then only who asks sees the new count. None: no such row is kept.
    pub fn blocked_again(&mut self, key: u64, talk: Talk) -> Option<(u64, bool)> {
        let live = self.live.iter().position(|l| l.key == key)?;
        let started = self.live[live].started;
        let at_ms = self.at_ms(started);
        let i = self.blocked_like(self.live[live].row.as_ref().err()?)?;
        self.live.remove(live);
        let r = self.kept.rows.get_mut(i)?;
        let tries = r.websocket.and_then(|w| w.tries).unwrap_or(1) + 1;
        r.websocket = Some(Talk { tries: Some(tries), ..talk });
        r.duration_ms = started.elapsed().as_millis() as u64;
        (r.at_ms, r.started) = (r.at_ms.max(at_ms), r.started.max(Some(started)));
        let id = r.id;
        self.note_line(id, Instant::now());
        Some((id, self.untold.insert(id)))
    }

    /// A WebSocket has opened. `Err`: one like it was blocked before, so it gets its row by `show`, or none by `blocked_again`.
    /// Gives the key that is its own.
    pub fn opened(&mut self, row: Result<u64, NewFlow>, started: Instant, counts: Arc<Counts>) -> u64 {
        self.forget(started);
        let key = next_change();
        self.live.push(Live { key, started, row, counts });
        key
    }

    /// The key of the WebSocket whose row is `id`, if it is open.
    pub fn socket(&self, id: u64) -> Option<u64> {
        self.live.iter().find(|l| l.row.as_ref().is_ok_and(|row| *row == id)).map(|l| l.key)
    }

    /// The row of the WebSocket `key`, made now if it isn't there. None: it is over.
    pub fn show(&mut self, key: u64) -> Option<u64> {
        let i = self.live.iter().position(|l| l.key == key)?;
        if let Err(f) = &self.live[i].row {
            let id = self.record(f.clone(), self.live[i].started);
            self.live[i].row = Ok(id);
        }
        self.live[i].row.as_ref().ok().copied()
    }

    /// Lets the streams hear that a WebSocket was blocked again.
    pub fn tell(&mut self, id: u64) {
        if self.untold.remove(&id) {
            self.touch(id);
        }
    }

    /// Row `id` has changed. None: it isn't kept any more.
    fn touch(&mut self, id: u64) -> Option<&mut Flow> {
        self.kept.last = next_change();
        self.changed.send_replace(None);
        let Some(i) = self.kept.rows.iter().rposition(|f| f.id == id) else {
            self.kept.lost = self.kept.last; // a stream may have sent this row before
            self.kept.losses += 1;
            return None;
        };
        let f = self.kept.rows.get_mut(i)?;
        f.change = self.kept.last;
        Some(f)
    }

    /// Finish a paced body or a tunnel after `ms`. Update the summary even for an evicted row.
    /// A reset clears the flow and its counts, so a late finish has no effect.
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
        if let Some(started) = self.get(id).and_then(|f| f.started) {
            self.note_line(id, started + std::time::Duration::from_millis(ms));
        }
        if let Some(f) = self.touch(id) {
            f.receive_ms = (from != "tunnelled").then_some(ms.saturating_sub(f.duration_ms));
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
        mark == 0 || f.started.is_some_and(|t| self.is_after(t, mark))
    }

    /// The same for a request without a row.
    pub fn is_after(&self, started: Instant, mark: u64) -> bool {
        mark == 0 || started >= *epoch() + std::time::Duration::from_nanos(mark)
    }

    /// The flows, oldest first, without copying them.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Flow> {
        self.kept.rows.iter()
    }

    /// One flow by id, without copying the log.
    pub fn get(&self, id: u64) -> Option<Flow> {
        self.kept.rows.iter().rev().find(|f| f.id == id).cloned()
    }
}

/// One argument of a command that somebody will paste, whatever is in it.
pub fn for_shell(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

impl Flow {
    /// A cURL command that repeats this request's method and URL. Headers and bodies are not kept (safety
    /// model §5), so add any the API needs; None for a connection-only flow.
    pub fn curl(&self) -> Option<String> {
        // -g: brackets and braces in a path are literal, not curl ranges.
        if self.method.as_deref() == Some(crate::engine::WEBSOCKET) {
            return None; // cURL opens none like this
        }
        Some(format!("curl -g -X {} {}", for_shell(self.method.as_deref()?), for_shell(&self.url()?)))
    }

    /// The request's URL (HTTPS, with the port when it isn't 443), without the query string, which flows never
    /// keep; None for a connection-only flow.
    pub fn url(&self) -> Option<String> {
        let path = self.path.as_deref()?;
        let server = crate::rules::Destination { https: true, host: self.host.clone(), port: self.port.unwrap_or(443) };
        Some(format!("{server}{path}"))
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
        self.host.as_deref().is_none_or(|h| crate::rules::host_matches(h, &flow.host))
            && self.outcome.as_deref().is_none_or(|o| flow.outcome == o)
            && self.path.as_ref().is_none_or(|p| flow.path.as_deref().is_some_and(|fp| p.matches(fp)))
            && self.method.as_deref().is_none_or(|m| flow.method.as_deref().is_some_and(|fm| fm.eq_ignore_ascii_case(m)))
            && self.status.is_none_or(|s| flow.status == Some(s))
            && self.rule.as_deref().is_none_or(|r| flow.rule.as_deref() == Some(r))
            && self.since.is_none_or(|id| flow.id > id)
    }
}

/// Decode `%XX` escapes and `+` as a space (form encoding, as URLSearchParams sends); a literal plus is `%2B`.
pub(crate) fn percent_decode(s: &str) -> Result<String, String> {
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
    fn the_newest_of_many_waiting_are_not_cut_off() {
        let (mut log, t0) = (FlowLog::default(), Instant::now());
        for n in 0..130 {
            log.begin(Waiting { method: "GET".into(), host: "h".into(), path: format!("/n{n}"), rule: None, waiting_ms: 0 }, t0 + std::time::Duration::from_millis(n));
        }
        assert_eq!(log.waiting_since(|_| true).last().unwrap().path, "/n129");
        assert_eq!((log.waiting().len(), log.waiting()[0].path.as_str()), (100, "/n0"), "a listing stays short");
    }

    #[test]
    fn a_request_without_an_answer_says_how_long_it_has_waited() {
        let (mut log, now) = (FlowLog::default(), Instant::now());
        let started = now.checked_sub(std::time::Duration::from_millis(1500)).unwrap();
        log.begin(Waiting { method: "GET".into(), host: "h".into(), path: "/a".into(), rule: None, waiting_ms: 0 }, started);
        assert!((1500..60_000).contains(&log.waiting()[0].waiting_ms), "{:?}", log.waiting());
        log.forget(started);
        assert!(log.waiting().is_empty());
    }

    /// Seconds after the log began. Negative ones don't exist: a request is as old as the log at most.
    fn at(log: &FlowLog, secs: f64) -> Instant {
        log.started + std::time::Duration::from_secs_f64(secs)
    }

    /// Which line a request met, by when it began and ended.
    #[test]
    fn a_request_has_the_line_that_it_met_longest() {
        let mut log = FlowLog::default();
        assert_eq!(log.network(at(&log, 0.0), at(&log, 99.0)), None);
        for (kind, from, until) in [(Kind::Slow, 2.0, 5.0), (Kind::Lift, 10.5, 11.0)] {
            log.line_on(kind, at(&log, from));
            log.line_over(at(&log, until));
            log.line_over(at(&log, until + 50.0)); // said twice, the first counts
        }
        log.line_on(Kind::Slow, at(&log, 20.0));
        for (from, to, network) in [
            (0.0, 1.9, None),
            (0.0, 10.0, Some(Kind::Slow)), // over, and the next one not on yet
            (4.9, 10.0, Some(Kind::Slow)),
            (5.1, 10.4, None),
            (0.0, 12.0, Some(Kind::Slow)), // both, and three seconds of this one
            (4.9, 12.0, Some(Kind::Lift)),
            (11.1, 19.9, None),
            (11.1, 20.0, Some(Kind::Slow)), // that one is still on
            (99.0, 99.5, Some(Kind::Slow)),
        ] {
            assert_eq!(log.network(at(&log, from), at(&log, to)), network, "{from} to {to}");
        }
        log.clear();
        assert_eq!(log.network(at(&log, 2.0), at(&log, 3.0)), Some(Kind::Slow), "a reset forgets no line");
        for n in 0..200 {
            log.line_on(Kind::Lift, at(&log, 100.0 + f64::from(n)));
        }
        assert_eq!(log.lines.len(), LINES);
    }

    /// It was blocked on a good line, and comes back on a bad one: one row, and that says so.
    #[test]
    fn a_websocket_that_comes_back_on_a_bad_line_says_so() {
        let mut log = FlowLog::default();
        let flow = || NewFlow { host: "h".into(), method: Some(crate::engine::WEBSOCKET.into()), path: Some("/live".into()), outcome: crate::carry::OPEN.into(), phone: true, ..Default::default() };
        let talk = Talk { up: 0, down: 0, closed_by: By::Block, code: Some(1008), tries: None };
        let id = log.record(flow(), Instant::now());
        let key = log.opened(Ok(id), Instant::now(), Arc::default());
        log.close_socket(key, None, None, talk);
        log.line_on(Kind::Slow, Instant::now());
        assert_eq!((log.get(id).unwrap().network, log.summary().on_bad_line), (None, 0));
        let key = log.opened(Err(flow()), Instant::now(), Arc::default());
        assert_eq!(log.blocked_again(key, talk).unwrap().0, id);
        assert_eq!((log.get(id).unwrap().network, log.summary().on_bad_line), (Some(Kind::Slow), 1));
    }

    #[test]
    fn a_row_and_the_count_say_that_the_line_was_bad() {
        let mut log = FlowLog::default();
        let new = |phone, method: Option<&str>| NewFlow { outcome: "forwarded".into(), method: method.map(str::to_string), phone, ..Default::default() };
        let before = log.record(new(true, Some("GET")), Instant::now());
        let paced = log.record(new(true, Some("GET")), Instant::now());
        let open = log.record(NewFlow { outcome: crate::carry::OPEN.into(), ..new(true, Some("WEBSOCKET")) }, Instant::now());
        log.opened(Ok(open), Instant::now(), Arc::default());
        let seen = |log: &FlowLog, id| log.get(id).unwrap().network;
        let cursor = log.rev();
        std::thread::sleep(std::time::Duration::from_millis(5)); // the first rows are over before the line goes on
        log.line_on(Kind::Slow, Instant::now());
        assert_eq!((seen(&log, before), seen(&log, open), log.summary().on_bad_line), (None, Some(Kind::Slow), 1));
        assert_eq!(log.changes(Some(cursor), 9).flows.iter().map(|f| f.id).collect::<Vec<_>>(), [open], "a stream hears of it");
        let during = log.record(new(true, Some("GET")), Instant::now());
        let other = log.record(new(false, Some("GET")), Instant::now());
        let unread = log.record(new(true, None), Instant::now());
        assert_eq!((seen(&log, during), seen(&log, other), seen(&log, unread)), (Some(Kind::Slow), None, Some(Kind::Slow)));
        assert_eq!(log.summary().on_bad_line, 2, "requests that were read, and of this phone");
        // Its body went on into the line.
        log.finish(paced, 60_000, "forwarded", "throttled");
        log.finish(during, 60_000, "forwarded", "throttled");
        log.finish(other, 60_000, "forwarded", "throttled");
        assert_eq!((seen(&log, paced), log.summary().on_bad_line), (Some(Kind::Slow), 3), "each counts once");
        assert_eq!(seen(&log, other), None);
        log.line_over(Instant::now());
        std::thread::sleep(std::time::Duration::from_millis(5));
        let after = log.record(new(true, Some("GET")), Instant::now());
        assert_eq!(seen(&log, after), None);
        assert_eq!(serde_json::to_value(log.get(open).unwrap()).unwrap()["network"], "slow");
        assert!(serde_json::to_value(log.get(after).unwrap()).unwrap().get("network").is_none());
        log.clear();
        assert_eq!(log.summary().on_bad_line, 0);
    }

    #[test]
    fn a_run_says_for_how_long_its_line_was_bad() {
        let mut log = FlowLog::default();
        assert_eq!((log.bad_line_secs(), log.bad_line()), (None, None));
        let now = Instant::now();
        let ago = |secs: f64| now.checked_sub(std::time::Duration::from_secs_f64(secs)).unwrap();
        log.run_from = ago(100.0);
        for (from, until) in [(130.0, 120.0), (105.0, 98.5), (50.0, 40.0)] {
            log.line_on(Kind::Lift, ago(from));
            log.line_over(ago(until));
        }
        assert_eq!(log.bad_line_secs(), Some(12), "1.5 and 10: what was before the run doesn't count");
        assert_eq!(log.bad_line().unwrap(), "This phone's line was bad on purpose for 12 s of this run: 0 of 0 requests met it.", "also when nothing came");
        log.record(NewFlow { method: Some("GET".into()), ..Default::default() }, now);
        log.record(NewFlow { phone: true, ..Default::default() }, now);
        assert!(log.bad_line().unwrap().ends_with("0 of 1 request met it."), "what passed unread is no request");
        log.clear();
        assert_eq!(log.bad_line(), None, "all of them were over before this run");
        log.line_on(Kind::Slow, Instant::now());
        log.clear();
        assert_eq!(log.bad_line_secs(), Some(1), "that one goes on in the new run");
        assert!(log.bad_line().unwrap().ends_with("met it. This phone's line is bad now, so a request may still wait in it. Look again when `network` says off."));
        log.close();
        assert!(log.bad_line().unwrap().ends_with("0 of 0 requests met it."), "the session is over, and so is that");
    }

    #[test]
    fn a_fault_is_a_request_a_rule_changed_not_one_it_let_through() {
        let mut log = FlowLog::default();
        let mut record = |outcome: &str, rule: Option<&str>, delayed| {
            log.record(NewFlow { outcome: outcome.into(), rule: rule.map(str::to_string), delayed, ..Default::default() }, Instant::now());
            log.faults_served()
        };
        for (outcome, rule, delayed) in [("forwarded", None, false), ("blocked", None, false), ("tunnelled", None, false), ("forwarded", Some("pass"), false), ("rewrite-skipped", Some("r"), false), ("answer-failed", Some("r"), false), ("upstream-error", Some("r"), false), ("abandoned", Some("r"), false), ("dropped", Some("r"), false)] {
            assert_eq!(record(outcome, rule, delayed), 0, "{outcome} {rule:?}");
        }
        for (i, outcome) in ["served", "rewritten", "rewrite-failed", "throttled-pending", "failed:reset", "blocked"].into_iter().enumerate() {
            assert_eq!(record(outcome, Some("r"), false), i as u64 + 1, "{outcome}");
        }
        assert_eq!(record("forwarded", Some("slow"), true), 7, "held back, then forwarded");
        assert_eq!(record("rerouted", Some("dev"), false), 7);
        assert_eq!(record("rerouted", Some("slow"), true), 8);
        log.clear();
        assert_eq!(log.faults_served(), 0, "a reset starts again");
    }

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
        assert_eq!(Flow { host: "2001:db8::1".into(), ..sample() }.url().unwrap(), "https://[2001:db8::1]/v1/bills/42");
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
    fn changes_page_in_order_and_a_finish_is_a_change() {
        let mut log = FlowLog::default();
        let flow = |outcome: &str| NewFlow { host: "h".into(), outcome: outcome.into(), ..Default::default() };
        let a = log.record(flow("throttled-pending"), Instant::now());
        let b = log.record(flow("served"), Instant::now());
        let c = log.record(flow("served"), Instant::now());
        let ids = |c: &Changes| c.flows.iter().map(|f| f.id).collect::<Vec<_>>();
        let one = log.changes(None, 2);
        assert_eq!((ids(&one), one.reset, one.lost), (vec![a, b], false, None));
        log.finish(a, 5, "throttled-pending", "throttled");
        let two = log.changes(Some(one.cursor), 2);
        assert_eq!(ids(&two), vec![c, a], "the page starts where the last one ended, and the finished row comes again, last");
        assert_eq!(two.flows[1].outcome, "throttled");
        assert!(ids(&log.changes(Some(two.cursor), 2)).is_empty());
    }

    #[test]
    fn a_websocket_that_is_blocked_again_is_a_try_in_the_row_of_the_first() {
        let (mut log, t0) = (FlowLog::default(), Instant::now());
        let at = |s| t0 + std::time::Duration::from_secs(s);
        let flow = || NewFlow { host: "h".into(), method: Some(crate::engine::WEBSOCKET.into()), path: Some("/live".into()), outcome: crate::carry::OPEN.into(), ..Default::default() };
        let talk = |down| Talk { up: 0, down, closed_by: crate::ws::By::Block, code: Some(1008), tries: None };
        let again = |log: &mut FlowLog, s, n| {
            let key = log.opened(Err(flow()), at(s), Arc::default());
            log.blocked_again(key, talk(n)).ok_or(key)
        };
        let t0_key = again(&mut log, 0, 0).expect_err("nothing is there");
        let shown = log.show(t0_key).unwrap();
        assert_eq!(log.socket(shown), Some(t0_key));
        assert_eq!((log.show(t0_key), log.list().len(), log.get(shown).unwrap().outcome.as_str()), (Some(shown), 1, crate::carry::OPEN));
        // Two that opened in one moment are two.
        let twin = log.opened(Err(flow()), t0, Arc::default());
        log.close_socket(t0_key, None, None, Talk { closed_by: By::App, ..talk(0) });
        assert_eq!((log.show(t0_key), log.socket(shown)), (None, None), "it is over");
        let twin_row = log.show(twin).unwrap();
        log.close_socket(twin, None, None, Talk { closed_by: By::App, ..talk(5) });
        assert_eq!([shown, twin_row].map(|id| log.get(id).unwrap().websocket.unwrap().down), [0, 5]);
        // A 403 is none, nor one that closed otherwise.
        log.record(NewFlow { outcome: "blocked".into(), ..flow() }, t0);
        let opens = |log: &mut FlowLog, ms, talk, reason: Option<&str>| {
            let t = t0 + std::time::Duration::from_millis(ms);
            let id = log.record(flow(), t);
            let key = log.opened(Ok(id), t, Arc::default());
            log.close_socket(key, reason.map(Into::into), reason.map(|_| "line".into()), talk);
            id
        };
        opens(&mut log, 1, Talk { closed_by: By::App, ..talk(0) }, None);
        assert!(!log.was_blocked(&flow()));
        let id = opens(&mut log, 2, talk(1), Some("why"));
        let other = log.record(NewFlow { method: Some("GET".into()), outcome: "served".into(), ..flow() }, t0);
        for unlike in [NewFlow { host: "x".into(), ..flow() }, NewFlow { port: Some(1), ..flow() }, NewFlow { path: Some("/x".into()), ..flow() }, NewFlow { to: Some("x".into()), ..flow() }, NewFlow { arm: Some(1), ..flow() }] {
            assert!(!log.was_blocked(&unlike), "{unlike:?}");
        }
        let (seen, mark, total) = (log.changes(None, 10).cursor, log.mark(at(1)), log.summary().total);
        assert_eq!(again(&mut log, 2, 2), Ok((id, true)));
        assert_eq!(again(&mut log, 3, 3), Ok((id, false)), "somebody will tell of it already");
        let row = log.get(id).unwrap();
        assert_eq!((row.websocket, row.outcome.as_str(), row.reason.as_deref()), (Some(Talk { tries: Some(3), ..talk(3) }), "blocked", Some("why")));
        assert_eq!(row.to_allow.as_deref(), Some("line"));
        assert!(row.at_ms >= 3000 && log.started_after(&row, mark), "it has the time of the latest");
        assert_eq!((log.list().last().unwrap().id, log.summary().total), (other, total), "no row more, and in its place");
        // Cut in between, it has come back: that is a row of its own, behind the cut.
        let mut after = FlowLog::default();
        opens(&mut after, 1, talk(1), Some("why"));
        opens(&mut after, 2, Talk { closed_by: By::Hand, ..talk(1) }, None);
        assert!(!after.was_blocked(&flow()) && again(&mut after, 3, 3).is_err());
        // The streams hear of all that at once, and once.
        assert!(log.changes(Some(seen), 10).flows.is_empty());
        log.tell(id);
        let told = log.changes(Some(seen), 10);
        assert_eq!(told.flows.iter().map(|f| f.websocket.unwrap().tries).collect::<Vec<_>>(), [Some(3)]);
        log.tell(id);
        assert!(log.changes(Some(told.cursor), 10).flows.is_empty());
        // A session that ends tells the rest.
        again(&mut log, 4, 4).unwrap();
        let counts = Arc::new(Counts { up: 2.into(), down: 7.into() });
        log.opened(Err(flow()), at(5), counts);
        let stream = log.subscribe();
        log.close();
        let rest = stream.borrow().as_ref().unwrap().changes(Some(told.cursor), 10).flows;
        let is = |outcome: &str, talk| rest.iter().any(|f| f.outcome == outcome && f.websocket == Some(talk));
        let ended = Talk { up: 2, down: 7, closed_by: By::Session, code: Some(1001), tries: None };
        assert!(rest.len() == 2 && is("blocked", Talk { tries: Some(4), ..talk(4) }) && is(crate::carry::CLOSED, ended), "one that was open, too: {rest:?}");
    }

    #[test]
    fn a_page_exactly_full_leaves_nothing_behind_it() {
        let mut log = FlowLog::default();
        for _ in 0..=KEEP {
            log.record(NewFlow { outcome: "throttled-pending".into(), ..Default::default() }, Instant::now());
        }
        log.finish(1, 5, "throttled-pending", "throttled"); // its row has gone, so the newest change has none
        let page = log.changes(None, KEEP);
        assert_eq!((page.flows.len(), page.cursor), (KEEP, log.kept.last));
        assert_eq!(log.changes(Some(page.cursor), KEEP).lost, None, "already told");
        assert_eq!(log.changes(None, KEEP - 1).cursor, log.kept.rows[KEEP - 2].change, "one row left to read");
    }

    #[test]
    fn a_dropped_row_is_reported_lost_only_to_a_reader_who_had_not_seen_its_last_change() {
        let mut log = FlowLog::default();
        let flow = |outcome: &str| NewFlow { host: "h".into(), outcome: outcome.into(), ..Default::default() };
        let a = log.record(flow("throttled-pending"), Instant::now());
        let start = log.changes(None, 1).cursor;
        log.record(flow("served"), Instant::now());
        let two = log.changes(None, 10).cursor;
        for _ in 0..KEEP {
            log.record(flow("served"), Instant::now()); // drops rows 1 and 2
        }
        assert!(log.changes(Some(start), 10).lost.is_some(), "row 2 went unseen");
        assert!(log.changes(Some(two), 10).lost.is_none(), "both were seen");
        let now = log.changes(Some(two), 2 * KEEP).cursor;
        log.finish(a, 5, "throttled-pending", "throttled");
        let after = log.changes(Some(now), 10);
        assert!(after.lost.is_some() && after.flows.is_empty(), "its row is gone, so the finish can only be reported lost");
        assert!(after.cursor > now && log.changes(Some(after.cursor), 10).lost.is_none(), "once");
        // Another row dropped before the reader gets past that finish is a loss of its own.
        let pending = [(); 2].map(|_| log.record(flow("throttled-pending"), Instant::now()));
        for _ in 0..KEEP {
            log.record(flow("served"), Instant::now());
        }
        log.finish(pending[0], 5, "throttled-pending", "throttled");
        let told = log.changes(Some(after.cursor), 10);
        log.record(flow("served"), Instant::now());
        let again = log.changes(Some(told.cursor), 10);
        assert!(again.lost > told.lost);
        // So is another such finish, with no row dropped.
        log.finish(pending[1], 5, "throttled-pending", "throttled");
        assert!(log.changes(Some(again.cursor), 10).lost > again.lost);
        // Losses are counted on across a reset, so a reader told of many before it still hears of the first after it.
        log.clear();
        let reset = log.changes(None, 10).cursor;
        for _ in 0..KEEP + 1 {
            log.record(flow("served"), Instant::now());
        }
        assert!(log.changes(Some(reset), 10).lost > told.lost);
    }

    #[test]
    fn a_cursor_from_before_a_reset_from_another_log_or_from_nowhere_is_not_this_logs() {
        let flow = || NewFlow { host: "h".into(), outcome: "served".into(), ..Default::default() };
        let mut old = FlowLog::default();
        old.record(flow(), Instant::now());
        let seen = old.changes(None, 10).cursor;
        let mut log = FlowLog::default();
        assert!(log.changes(Some(seen), 10).reset, "made after the old log's last change");
        log.record(flow(), Instant::now());
        let read = log.changes(Some(seen), 10);
        assert!(read.reset && read.flows.len() == 1, "and it starts from the beginning");
        assert!(!log.changes(Some(read.cursor), 10).reset);
        assert!(log.changes(Some(read.cursor + 1_000_000_000), 10).reset, "a number not handed out yet");
        assert!(log.changes(Some(1), 10).reset, "a flow id, say");
        log.clear();
        let cleared = log.changes(Some(read.cursor), 10);
        assert!(cleared.reset && cleared.flows.is_empty());
        assert!(!log.changes(Some(cleared.cursor), 10).reset, "said once");
        assert!(cleared.cursor < 1 << 53, "a JavaScript client reads it exactly");
        assert!(cleared.cursor > 1_700_000_000_000_000, "counted from the clock, so past any earlier daemon's");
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
            to: None,
            reached: None,
            duration_ms: 1,
            arm: None,
            reason: None,
            started: None,
            network: None,
            phone: false,
            websocket: None,
            to_allow: None,
            receive_ms: None,
            change: 0,
        }
    }

    #[test]
    fn a_filter_matches_only_when_every_set_field_matches() {
        let f = |q: &str| FlowFilter::from_query(q).unwrap().matches(&sample());
        assert!(f(""), "no filter matches everything");
        assert!(f("host=api.example.com&outcome=served&method=post&status=503&rule=bills-down&since=6"));
        assert!(f("path=%2Fv1%2Fbills%2F%7Bid%7D") && f("path=/v1/**"));
        assert!(f("host=API.Example.com") && f("host=*.example.com"), "a host is written as in rules");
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
