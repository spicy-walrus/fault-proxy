//! Sessions: one per device or test, each with its own engine (rules, counters, expectations) and flow log.
//! A connection is routed by its own proxy port or WireGuard peer. Without a session for those, an `X-Fault-Session` header
//! (browsers) picks one per request, then the source address. Everything else lands in `default`, which always exists.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::engine::Engine;
use crate::flows::{FlowLog, NewFlow};
use crate::rules::Document;

pub const DEFAULT: &str = "default";
pub const HEADER: &str = "x-fault-session";
/// A session with no traffic and no API calls for this long is ended (its port closes). `default` never expires. Nor does
/// one whose traffic would then go on in `default`, past this one's write block: only a port of its own closes with it.
pub const DEFAULT_TTL: Duration = Duration::from_secs(30 * 60);

/// Who a connection came from.
#[derive(Debug, Clone, PartialEq)]
pub struct Client {
    pub source: IpAddr,
    pub wireguard_peer: Option<String>,
    /// The proxy port the connection arrived on (None over WireGuard).
    pub port: Option<u16>,
}

/// Which clients a session claims. Empty: only reachable by name (the header) or as `default`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wireguard_peer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<IpAddr>,
    /// A proxy port of its own: tells apart devices behind one address (emulators, cloud-farm tunnels).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

pub struct Session {
    pub name: String,
    pub client: ClientMatch,
    pub engine: Engine,
    pub flows: FlowLog,
    /// The session's own proxy listener, stopped when the session ends.
    pub listener: Option<tokio::task::AbortHandle>,
    /// Ended after this long without traffic or API calls; None = never.
    pub ttl: Option<Duration>,
    pub last_active: Instant,
    /// The last traffic, or API call that wasn't only a read (creating the session included); None = never used.
    /// Unlike `last_active`, a viewer polling this session doesn't move it.
    pub last_used: Option<Instant>,
    /// Opt-in body capture for fixtures (off by default).
    /// A number for each time it was asked for and not given back: it goes on until everyone who asked is done.
    pub capture_turns: Vec<u64>,
    /// Keys whose values are masked in captured bodies, and in a rule read back, capturing or not.
    pub redact: Vec<String>,
    pub captures: crate::capture::Captures,
    /// Strip cache validators from requests to its targets and make their responses uncacheable.
    pub no_cache: bool,
    /// Unique for the daemon's life: a session made again under the same name is a different instance, so late
    /// updates meant for the old one are dropped.
    pub instance: u64,
}

pub struct Sessions {
    map: BTreeMap<String, Session>,
    seed: u64,
    next_instance: u64,
    /// Flows whose session ended (or was replaced) while they were in flight: recorded nowhere, only counted.
    pub orphaned: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, schemars::JsonSchema)]
pub struct SessionInfo {
    pub name: String,
    pub client: ClientMatch,
    /// Every rule in the session, used-up ones included.
    pub rules: usize,
    /// The rules that can still handle a request: neither their `times` nor their `window_ms` has run out.
    pub armed: usize,
    pub flows: u64,
    /// Requests a rule answered, changed, slowed or failed since the session was created or last reset.
    pub faults_served: u64,
    /// The hosts it reads, `*.example.com` for all below one: its targets, or without any those that its rules name.
    pub hosts: Vec<String>,
    /// Another number than before: its rules or their counts have changed. Not for one whose `window_ms` runs out.
    pub rules_rev: u64,
    /// Another number than before: a flow was recorded or finished, or the session reset. Not for a request without an answer yet.
    pub flows_rev: u64,
    /// When the session started, in milliseconds since the Unix epoch. A flow's or mark's `at_ms` counts from here.
    pub started_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    /// The run being recorded: ending the session needs it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

impl Session {
    pub fn capturing(&self) -> bool {
        !self.capture_turns.is_empty()
    }

    /// Keep answers for one more who asks. Gives the turn to give back.
    pub fn capture_on(&mut self) -> u64 {
        let turn = crate::engine::next_arm();
        self.capture_turns.push(turn);
        turn
    }

    /// One is done, or without a turn everyone is. What was kept goes when nobody is left.
    pub fn capture_off(&mut self, turn: Option<u64>) {
        self.capture_turns.retain(|t| turn.is_some_and(|turn| turn != *t));
        if !self.capturing() {
            self.captures.clear();
        }
    }
}

impl Sessions {
    pub fn new(default_doc: &Document, seed: u64, now: Instant) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let engine = Engine::new(default_doc, seed, now)?;
        map.insert(DEFAULT.into(), Session { name: DEFAULT.into(), client: ClientMatch::default(), engine, flows: FlowLog::default(), listener: None, ttl: None, last_active: now, last_used: None, capture_turns: Vec::new(), redact: crate::capture::redact_keys(&default_doc.redact), captures: Default::default(), no_cache: false, instance: 0 });
        Ok(Self { map, seed, next_instance: 1, orphaned: 0 })
    }

    pub fn create(&mut self, name: &str, client: ClientMatch, doc: &Document, seed: Option<u64>, now: Instant) -> Result<(), String> {
        check_name(name)?;
        if self.map.contains_key(name) {
            return Err(format!("session {name} already exists"));
        }
        if let Some(other) = self.map.values().find(|s| claims_same(&s.client, &client)) {
            return Err(format!("session {} already claims that client", other.name));
        }
        let engine = Engine::new(doc, seed.unwrap_or(self.seed), now)?;
        let ttl = (client.port.is_some() && client.wireguard_peer.is_none() && client.source.is_none()).then_some(DEFAULT_TTL);
        self.map.insert(name.into(), Session { name: name.into(), client, engine, flows: FlowLog::default(), listener: None, ttl, last_active: now, last_used: Some(now), capture_turns: Vec::new(), redact: crate::capture::redact_keys(&doc.redact), captures: Default::default(), no_cache: false, instance: self.next_instance });
        self.next_instance += 1;
        Ok(())
    }

    /// What ending `name` can let out: writes to its hosts that no other session reads, and writes that its app's next session
    /// lets through, to any host that is still read: while it was there, it kept in those too.
    pub fn if_ended(&self, name: &str) -> Option<String> {
        let ending = self.map.get(name)?;
        let others = || self.map.values().filter(|s| s.name != name);
        let read = crate::engine::widest(others().flat_map(|s| s.engine.target_patterns()).collect());
        let gone: Vec<&str> = crate::engine::widest(ending.engine.target_patterns().collect()).into_iter().filter(|h| !read.iter().any(|r| crate::engine::covers(r, h))).collect();
        // As `pick` has it: by source address, if another session has it, or in `default`. A port of its own closes, but a
        // connection still open goes on, and so does an app that named the session in the header.
        let c = &ending.client;
        let only_a_port = c.port.is_some() && c.wireguard_peer.is_none() && c.source.is_none();
        let goes = if only_a_port { "may go on" } else { "goes on" };
        let next = others().filter(|s| s.name == DEFAULT || c.source.is_none() && s.client.source.is_some());
        let goes_on = next.filter_map(|s| {
            let open: Vec<&str> = read.iter().copied().filter(|h| s.engine.lets_writes_to(h)).collect();
            (!open.is_empty()).then(|| format!("its app {goes} in session {}, which can let writes to {} through", s.name, open.join(" and ")))
        });
        goes_on.fold(crate::engine::unread("Ended", &gone), |said, more| Some(said.map_or_else(|| format!("Ended, {more}."), |s| format!("{s} And {more}."))))
    }

    /// End a session (not `default`), returning its final flow summary and expectation results.
    pub fn end(&mut self, name: &str) -> Result<Session, String> {
        if name == DEFAULT {
            return Err("the default session can't be ended: disarm its rules instead (`fault-proxy disarm --all`)".into());
        }
        let s = self.map.remove(name).ok_or_else(|| format!("no session {name}"))?;
        if let Some(l) = &s.listener {
            l.abort();
        }
        s.flows.close();
        Ok(s)
    }

    pub fn get(&self, name: &str) -> Option<&Session> {
        self.map.get(name)
    }

    pub fn get_mut(&mut self, name: &str) -> Option<&mut Session> {
        self.map.get_mut(name)
    }

    pub fn list(&self, now: Instant) -> Vec<SessionInfo> {
        self.map
            .values()
            .map(|s| SessionInfo { name: s.name.clone(), client: s.client.clone(), rules: s.engine.rules().len(), armed: s.engine.armed(now), flows: s.flows.summary().total, faults_served: s.flows.faults_served(), hosts: s.engine.hosts(), rules_rev: s.engine.rules_rev, flows_rev: s.flows.rev(), started_ms: s.flows.started_unix_ms(), ttl_secs: s.ttl.map(|t| t.as_secs()), run_id: s.engine.recording.as_ref().map(|r| r.id.clone()) })
            .collect()
    }

    /// The sessions last used within their ttl (`default`, which has none, gets `DEFAULT_TTL`; a session created to
    /// never expire counts until it is ended).
    pub fn active(&self, now: Instant) -> Vec<String> {
        self.map
            .values()
            .filter(|s| {
                let window = if s.name == DEFAULT { Some(DEFAULT_TTL) } else { s.ttl };
                s.last_used.is_some_and(|t| window.is_none_or(|w| now.saturating_duration_since(t) <= w))
            })
            .map(|s| s.name.clone())
            .collect()
    }

    /// The session made for the proxy port or the WireGuard peer a client comes by.
    fn own(&self, client: &Client) -> Option<&Session> {
        let by_port = || client.port.and_then(|p| self.map.values().find(|s| s.client.port == Some(p)));
        let by_peer = || client.wireguard_peer.as_deref().and_then(|p| self.map.values().find(|s| s.client.wireguard_peer.as_deref() == Some(p)));
        by_port().or_else(by_peer)
    }

    /// The session for a connection: by its own proxy port or WireGuard peer; else by a header naming an existing session (for
    /// browsers sharing one proxy), then by its source address, else `default`.
    pub fn pick(&self, client: &Client, header: Option<&str>) -> String {
        let by_header = || header.and_then(|h| self.map.get(h));
        let by_source = || self.map.values().find(|s| s.client.source == Some(client.source));
        self.own(client).or_else(by_header).or_else(by_source).map_or_else(|| DEFAULT.to_string(), |s| s.name.clone())
    }

    /// Why a request is refused whose header names another session than the client's own: that one may allow what its own does
    /// not. Ignored, a slip in the name would let a test pass under the wrong rules.
    pub fn barred(&self, client: &Client, header: Option<&str>) -> Option<String> {
        let (own, other) = (self.own(client)?, self.map.get(header?)?);
        (own.name != other.name).then(|| format!("the header X-Fault-Session names session {}, but this port or phone belongs to session {}, and can't use another: leave the header out, or go by the main proxy port. It was not sent on", other.name, own.name))
    }

    /// Decrypt this host? Yes if any session targets it.
    pub fn any_targets(&self, host: &str) -> bool {
        self.map.values().any(|s| s.engine.is_target(host))
    }

    /// The instance of the session a client's traffic belongs to (`pick`), fixed for the request's whole life.
    pub fn pick_instance(&self, client: &Client, header: Option<&str>) -> u64 {
        self.map.get(&self.pick(client, header)).map_or(0, |s| s.instance)
    }

    /// The session with this instance, if it still exists (ended or replaced: None).
    pub fn by_instance_mut(&mut self, instance: u64) -> Option<&mut Session> {
        self.map.values_mut().find(|s| s.instance == instance)
    }

    /// Record a flow in the session instance it arrived under. Gone: recorded nowhere and counted as orphaned
    /// (never into default, and never into a new session of the same name).
    pub fn record(&mut self, instance: u64, flow: NewFlow, started: Instant) -> Option<u64> {
        match self.by_instance_mut(instance) {
            Some(s) if s.engine.before_reset(started) => None,
            Some(s) => {
                s.last_active = started.max(s.last_active);
                s.last_used = s.last_used.max(Some(started));
                Some(s.flows.record(flow, started))
            }
            None => {
                self.orphaned += 1;
                None
            }
        }
    }

    /// A streamed flow finished, its outcome going `from` -> `to`, in the exact session instance it was recorded in.
    /// Gone (ended, or the name reused): the update is dropped and counted as orphaned, like a late flow.
    pub fn finish(&mut self, instance: u64, id: u64, started: Instant, from: &str, to: &str) {
        let ms = started.elapsed().as_millis() as u64;
        match self.by_instance_mut(instance) {
            Some(s) => s.flows.finish(id, ms, from, to),
            None => self.orphaned += 1,
        }
    }

    /// API activity keeps a session alive too.
    pub fn touch(&mut self, name: &str, now: Instant) {
        if let Some(s) = self.map.get_mut(name) {
            s.last_active = now.max(s.last_active);
        }
    }

    /// End sessions idle past their ttl (a crashed runner's sessions and ports don't linger). Returns their names, each with what that lets out. A
    /// session someone is streaming is in use: its idle time starts when the last stream closes.
    pub fn expire(&mut self, now: Instant) -> Vec<(String, Option<String>)> {
        for s in self.map.values_mut().filter(|s| s.flows.streams() > 0) {
            s.last_active = now.max(s.last_active);
        }
        let idle: Vec<String> = self
            .map
            .values()
            .filter(|s| s.ttl.is_some_and(|ttl| now.saturating_duration_since(s.last_active) > ttl))
            .map(|s| s.name.clone())
            .collect();
        idle.into_iter().filter_map(|n| { let note = self.if_ended(&n); self.end(&n).is_ok().then_some((n, note)) }).collect()
    }
}

/// Session names go into URLs (`/v1/sessions/NAME/…`), so they are letters, digits, - and _ only.
pub fn check_name(name: &str) -> Result<(), String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(format!("session names use letters, digits, - and _: {name:?}"));
    }
    Ok(())
}

fn claims_same(a: &ClientMatch, b: &ClientMatch) -> bool {
    (a.wireguard_peer.is_some() && a.wireguard_peer == b.wireguard_peer)
        || (a.source.is_some() && a.source == b.source)
        || (a.port.is_some() && a.port == b.port)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn doc() -> Document {
        crate::rules::parse("version: 1\n").unwrap()
    }

    #[test]
    fn picks_by_peer_then_source_then_header_else_default() {
        let now = Instant::now();
        let mut s = Sessions::new(&doc(), 1, now).unwrap();
        s.create("iphone", ClientMatch { wireguard_peer: Some("iphone".into()), ..Default::default() }, &doc(), None, now).unwrap();
        s.create("emu", ClientMatch { source: Some("10.0.2.15".parse().unwrap()), ..Default::default() }, &doc(), None, now).unwrap();
        s.create("web", ClientMatch::default(), &doc(), None, now).unwrap();
        let wg = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("iphone".into()), port: None };
        let emu = Client { source: "10.0.2.15".parse().unwrap(), wireguard_peer: None, port: None };
        let other = Client { source: "127.0.0.1".parse().unwrap(), wireguard_peer: None, port: None };
        assert_eq!(s.pick(&wg, None), "iphone");
        assert_eq!(s.pick(&emu, None), "emu");
        assert_eq!(s.pick(&other, None), DEFAULT);
        assert_eq!(s.pick(&other, Some("web")), "web");
        assert_eq!(s.pick(&other, Some("missing")), DEFAULT, "an unknown header name falls through");
        assert_eq!((s.pick(&wg, Some("web")), s.pick(&emu, Some("web"))), ("iphone".into(), "web".into()), "a phone stays in its own; an address may be shared by browsers");
        // Two emulators behind one address, each on its own port; the port beats the shared source address.
        s.create("emu-a", ClientMatch { port: Some(8901), ..Default::default() }, &doc(), None, now).unwrap();
        assert_eq!(s.pick(&Client { port: Some(8901), ..emu.clone() }, None), "emu-a");
        assert_eq!(s.pick(&Client { port: Some(8901), ..emu.clone() }, Some("web")), "emu-a", "nor does the header take a port's away");
        assert_eq!(s.pick(&Client { port: Some(8899), ..emu }, None), "emu");
    }

    #[test]
    fn one_claim_per_client_and_default_is_permanent() {
        let now = Instant::now();
        let mut s = Sessions::new(&doc(), 1, now).unwrap();
        let peer = ClientMatch { wireguard_peer: Some("p".into()), ..Default::default() };
        s.create("a", peer.clone(), &doc(), None, now).unwrap();
        assert!(s.create("b", peer, &doc(), None, now).unwrap_err().contains("already claims"));
        assert!(s.create("a", ClientMatch::default(), &doc(), None, now).unwrap_err().contains("exists"));
        assert!(s.create("bad name", ClientMatch::default(), &doc(), None, now).is_err());
        for bad in ["a/rules", "x\r\nHost: y", "", "a?b"] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
        assert!(check_name("emu-a_2").is_ok());
        assert!(s.end(DEFAULT).is_err());
        s.end("a").unwrap();
        assert_eq!(s.list(now).len(), 1);
    }

    #[test]
    fn idle_sessions_expire_unless_touched_and_default_never_does() {
        let t0 = Instant::now();
        let mut s = Sessions::new(&doc(), 1, t0).unwrap();
        let port = |p| ClientMatch { port: Some(p), ..Default::default() };
        s.create("idle", port(1), &doc(), None, t0).unwrap();
        s.create("busy", port(2), &doc(), None, t0).unwrap();
        s.create("forever", port(3), &doc(), None, t0).unwrap();
        s.get_mut("forever").unwrap().ttl = None;
        s.create("header", ClientMatch::default(), &doc(), None, t0).unwrap(); // reached by X-Fault-Session
        s.create("peer", ClientMatch { wireguard_peer: Some("p".into()), port: Some(4), ..Default::default() }, &doc(), None, t0).unwrap();
        s.create("source", ClientMatch { source: Some("10.0.2.15".parse().unwrap()), ..Default::default() }, &doc(), None, t0).unwrap();
        let later = t0 + DEFAULT_TTL + Duration::from_secs(1);
        s.touch("busy", t0 + DEFAULT_TTL);
        assert_eq!(s.expire(later), [("idle".to_string(), None)]);
        let names: Vec<String> = s.list(later).into_iter().map(|i| i.name).collect();
        assert_eq!(names, vec!["busy", "default", "forever", "header", "peer", "source"]);
        assert!(s.expire(later + DEFAULT_TTL * 2).contains(&("busy".to_string(), None)));
        assert!(s.get(DEFAULT).is_some(), "default never expires");
    }

    #[test]
    fn active_means_used_within_the_ttl_and_reads_do_not_count() {
        let t0 = Instant::now();
        let mut s = Sessions::new(&doc(), 1, t0).unwrap();
        assert!(s.active(t0).is_empty(), "a fresh daemon is idle");
        s.create("short", ClientMatch::default(), &doc(), None, t0).unwrap();
        s.get_mut("short").unwrap().ttl = Some(Duration::from_secs(60));
        s.create("forever", ClientMatch::default(), &doc(), None, t0).unwrap();
        s.get_mut("forever").unwrap().ttl = None;
        s.record(0, NewFlow::default(), t0);
        assert_eq!(s.active(t0 + Duration::from_secs(60)), vec!["default", "forever", "short"]);
        s.touch("short", t0 + Duration::from_secs(60));
        assert_eq!(s.active(t0 + Duration::from_secs(61)), vec!["default", "forever"], "a read keeps short alive, not in use");
        assert_eq!(s.active(t0 + DEFAULT_TTL), vec!["default", "forever"]);
        let later = t0 + DEFAULT_TTL + Duration::from_secs(1);
        assert_eq!(s.active(later), vec!["forever"]);
    }

    #[test]
    fn an_open_stream_keeps_a_session_and_its_idle_time_starts_when_the_stream_closes() {
        let t0 = Instant::now();
        let mut s = Sessions::new(&Document { version: 1, ..Default::default() }, 1, t0).unwrap();
        s.create("watched", ClientMatch { port: Some(1), ..Default::default() }, &Document { version: 1, ..Default::default() }, None, t0).unwrap();
        let stream = s.get("watched").unwrap().flows.subscribe();
        let later = t0 + DEFAULT_TTL * 3;
        assert!(s.expire(later).is_empty(), "watched");
        drop(stream);
        assert!(s.expire(later + DEFAULT_TTL).is_empty(), "idle since the stream closed, not since the last request");
        assert_eq!(s.expire(later + DEFAULT_TTL * 2), [("watched".to_string(), None)]);
    }

    #[test]
    fn expiry_is_strictly_after_the_ttl_and_claims_overlap_on_any_key() {
        assert_eq!(DEFAULT_TTL, Duration::from_secs(1800));
        let t0 = Instant::now();
        let mut s = Sessions::new(&doc(), 1, t0).unwrap();
        s.create("edge", ClientMatch::default(), &doc(), None, t0).unwrap();
        assert!(s.expire(t0 + DEFAULT_TTL).is_empty(), "idle for exactly the ttl is still alive");
        let peer = |p: &str| ClientMatch { wireguard_peer: Some(p.into()), ..Default::default() };
        let src = |a: &str| ClientMatch { source: Some(a.parse().unwrap()), ..Default::default() };
        assert!(claims_same(&peer("a"), &peer("a")));
        assert!(!claims_same(&peer("a"), &peer("b")));
        assert!(claims_same(&src("10.0.2.15"), &src("10.0.2.15")));
        assert!(!claims_same(&src("10.0.2.15"), &src("10.0.2.16")));
        let port = |n: u16| ClientMatch { port: Some(n), ..Default::default() };
        assert!(claims_same(&port(8901), &port(8901)));
        assert!(!claims_same(&port(8901), &port(8902)));
        assert!(!claims_same(&ClientMatch::default(), &ClientMatch::default()), "two header-only sessions don't clash");
    }

    #[test]
    fn a_late_flow_or_finish_reaches_only_the_instance_it_arrived_under() {
        let doc = Document { version: 1, ..Default::default() };
        let now = Instant::now();
        let mut s = Sessions::new(&doc, 1, now).unwrap();
        s.create("a", ClientMatch::default(), &doc, None, now).unwrap();
        let flow = || NewFlow { host: "h".into(), outcome: "throttled-pending".into(), ..Default::default() };
        let inst = s.get("a").unwrap().instance;
        let id = s.record(inst, flow(), now).unwrap();
        assert_eq!(s.record(0, flow(), now), Some(id), "default (instance 0) has its own log: ids alone can't tell them apart");
        s.end("a").unwrap();
        s.create("a", ClientMatch::default(), &doc, None, now).unwrap();
        let new_inst = s.get("a").unwrap().instance;
        assert_ne!(new_inst, inst, "the same name, a new instance");
        assert_eq!(s.record(inst, flow(), now), None, "a flow for the ended instance goes nowhere");
        assert_eq!(s.orphaned, 1);
        assert!(s.get("a").unwrap().flows.list().is_empty(), "not into the new session of that name");
        assert_eq!(s.get(DEFAULT).unwrap().flows.list().len(), 1, "nor into default");
        let new_id = s.record(new_inst, flow(), now).unwrap();
        s.finish(inst, id, now, "throttled-pending", "throttled-incomplete");
        assert_eq!(s.orphaned, 2, "a finish for the ended instance is orphaned too");
        assert_eq!(s.get(DEFAULT).unwrap().flows.list()[0].outcome, "throttled-pending", "default untouched");
        assert_eq!(s.get("a").unwrap().flows.list()[0].outcome, "throttled-pending", "the replacement untouched");
        s.finish(new_inst, new_id, now, "throttled-pending", "throttled-incomplete");
        assert_eq!(s.get("a").unwrap().flows.list()[0].outcome, "throttled-incomplete", "its own instance is updated");
    }


    #[test]
    fn two_spellings_of_a_host_are_one() {
        let now = Instant::now();
        let of = |yaml: &str| crate::rules::parse(&format!("version: 1\n{yaml}\n")).unwrap();
        const GONE: &str = "Ended, localhost is no longer read, so its writes can reach the real API.";
        for both in ["localhost, localhost.", "localhost., localhost", "LOCALHOST., localhost, localhost."] {
            let mut s = Sessions::new(&doc(), 1, now).unwrap();
            s.create("a", ClientMatch::default(), &of(&format!("targets: [{both}]")), None, now).unwrap();
            assert_eq!(s.if_ended("a").map(|n| n.to_ascii_lowercase().replace("localhost.", "localhost")), Some(GONE.to_ascii_lowercase()), "{both}");
            // Another session has both: it is still read, and that one's app goes on in it.
            s.create("b", ClientMatch::default(), &of(&format!("targets: [{both}]")), None, now).unwrap();
            assert_eq!(s.if_ended("a"), None, "{both}");
            *s.get_mut(DEFAULT).unwrap() = Sessions::new(&of(&format!("targets: [{both}]\nallow_writes: [{{ method: POST, path: /pay }}]")), 1, now).unwrap().map.remove(DEFAULT).unwrap();
            let note = s.if_ended("a").unwrap_or_default();
            assert!(note.to_ascii_lowercase().starts_with("ended, its app goes on in session default, which can let writes to localhost") && !note.contains(" and "), "{both}: {note}");
        }
        let wild = crate::engine::widest(vec!["*.example.com.", "*.EXAMPLE.com", "*.a.example.com", "a.example.com", "example.com"]);
        assert_eq!(wild.len(), 2, "{wild:?}");
        assert_eq!(crate::engine::widest(vec!["*.example.com", "*.a.example.com"]), ["*.example.com"], "the narrower one comes first in the alphabet");
    }

    #[test]
    fn an_ending_names_the_hosts_that_nothing_reads_any_more() {
        let now = Instant::now();
        let of = |yaml: &str| crate::rules::parse(&format!("version: 1\n{yaml}\n")).unwrap();
        let mut s = Sessions::new(&doc(), 1, now).unwrap();
        s.create("a", ClientMatch::default(), &of("targets: [api.example.com, b.example]"), None, now).unwrap();
        s.get_mut("a").unwrap().ttl = Some(Duration::from_secs(1));
        s.create("b", ClientMatch::default(), &of("rules: [{ match: { host: '*.example.com' }, block: {} }]"), None, now).unwrap();
        s.create("c", ClientMatch::default(), &of("targets: [API.example.com]"), None, now).unwrap();
        for name in ["b", "c"] {
            s.get_mut(name).unwrap().ttl = None;
        }
        assert_eq!(s.if_ended("c"), None, "two others read it");
        assert_eq!(s.if_ended("b").as_deref(), Some("Ended, *.example.com is no longer read, so its writes can reach the real API."), "the others read only one of them");
        assert_eq!(s.if_ended(DEFAULT), None);
        // The app goes on in `default`: what that lets through is told. With only a port of its own it may, on a connection still
        // open or by the header.
        *s.get_mut(DEFAULT).unwrap() = {
            let mut one = Sessions::new(&of("targets: [b.example]\nallow_writes: [{ method: POST, path: /pay }]"), 1, now).unwrap();
            one.map.remove(DEFAULT).unwrap()
        };
        const ON: &str = "its app goes on in session default, which can let writes to *.example.com and b.example through.";
        assert_eq!(s.if_ended("a"), Some(format!("Ended, {ON}")));
        s.get_mut("a").unwrap().client.port = Some(1);
        assert_eq!(s.if_ended("a"), Some(format!("Ended, {}", ON.replace("goes on", "may go on"))));
        *s.get_mut(DEFAULT).unwrap() = Sessions::new(&doc(), 1, now).unwrap().map.remove(DEFAULT).unwrap();
        assert_eq!(s.expire(now + Duration::from_secs(2)), [("a".to_string(), Some("Ended, b.example is no longer read, so its writes can reach the real API.".to_string()))]);
        assert_eq!(s.if_ended("c"), None, "one that reads all its subdomains still does");
    }
}
