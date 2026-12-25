//! A session's bad line: switching it on and off, and the door where every change waits while a line is on. A write that a line
//! holds has to be judged by the rules it was sent under, so the line ends first and the change comes after.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rama::http::Method;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};
use tokio::time::Instant;

use crate::agents::May;
use crate::line::{Line, State};
use crate::proxy::Shared;

/// The longest that a line stays slow, and how long it does unasked.
pub const LONGEST: u64 = 600;
/// How long nothing passes in a `lift`.
const LIFT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "BadLine")]
pub enum Kind {
    /// 1.6 Mbit/s down, 0.75 up, 150 ms there and back.
    Slow,
    /// Nothing passes for 10 seconds, then all of it.
    Lift,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Switch {
    line: Kind,
    /// For `slow`: 1 to 600 seconds, 600 without it.
    for_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Now {
    Off,
    Slow,
    Lift,
    /// It is off, and not all that the phone had begun is judged yet. Until then a change waits as if it were on.
    Ending,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct NetworkReply {
    pub line: Now,
    /// The number of the line that is on or ending: with it, whoever switched it on ends no other (`DELETE ...?id=`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub left_secs: Option<u64>,
    /// Who switched it on, as they call themselves: a label, no proof. Absent: nobody said, or it is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The last `lift`, or a line that an agent had made bad, was over before its time: after how long, and by whom.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ended_early: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// What a person has to know who switches a line on, the most urgent first. The same words everywhere, true before it is on and while it is.
pub const HEED: [&str; 3] = [
    "Leave WireGuard on, even if the phone seems broken: without it nothing is blocked.",
    "Keep mobile data off while this lasts: a phone that changes over to it loses zesty-fault-proxy.",
    "The whole phone has this line. Don't pay or send anything with its other apps meanwhile: what an app sends again can arrive twice.",
];
/// For an agent, who sees requests and no phone: small ones took these for lost.
pub const LIFT_IN_FLOWS: &str = "A request that waits in the lift arrives when it is over: it has `network`: `lift`, and so has one that comes within 5 seconds after. Neither was lost, and `duration_ms` doesn't count the wait.";
/// What a lift shows, and what it doesn't.
pub const LIFT_SHOWS: &str = "Nothing passes for 10 seconds, then all of it. That shows how the app bears those 10 seconds, not how slowly a transfer gets going after a real lift: nothing is lost here.";

const GRANTED: &str = "This session lets some writes through, and the line can make more of them real than you mean. A rule that answers one here can run out while the line holds it, by its time or by another request. And an app that gives up on one and sends it again may do it twice.";

/// What is asked for a caller who isn't a person, when its turn has come and before anything goes on.
#[derive(Debug, Default)]
pub struct Beforehand {
    /// An agent asks. Refused unless a person lets agents do that, and over as soon as they no longer do.
    pub agent: bool,
    /// Refused where the session lets writes through.
    pub if_safe: bool,
    /// Only for the very session with this number.
    pub instance: Option<String>,
}
pub const NOT_ALLOWED: &str = "Agents may not make a phone's line bad until a person allows it.";
pub const LEAVE: &str = "This session lets some writes through, and a bad line can make one real that isn't meant to be, or one arrive twice.";

/// Why a line can't be switched on.
pub enum No {
    /// As asked it never can.
    Never(String),
    /// Not as things are.
    NotNow(String),
}

struct On {
    id: u64,
    session: u64,
    peer: String,
    line: Arc<Line>,
    kind: Kind,
    by: Option<String>,
    agent: bool,
    began: Instant,
    until: Instant,
    ending: bool,
}

#[derive(Default)]
pub struct Lines {
    on: Mutex<Vec<On>>,
    /// By session: the number of its last `lift` that ended early, and how.
    early: Mutex<BTreeMap<u64, (u64, String)>>,
    /// Changes go side by side while no line is on. With one on they go one at a time, and so does switching on.
    turn: Arc<RwLock<()>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Whether a call can change what becomes of a request that is under way. One that isn't known does: a new one belongs behind the door
/// until somebody has thought about it.
pub fn changes(method: &Method, segments: &[&str], body: &[u8]) -> bool {
    if method == Method::GET {
        return false;
    }
    match segments {
        ["v1", "lint" | "show" | "simulator" | "agents" | "stop"] | ["v1", "runs", _] => false,
        ["v1", "sessions", _, "mark" | "verify" | "wait" | "capture" | "expect" | "network"] | ["v1", "sessions", _, "flows", "wait"] | ["v1", "sessions", _, "flows", _, "cut"] => false,
        ["v1", "sessions", _, "fail"] | ["v1", "sessions", _, "flows", _, "change"] => serde_json::from_slice::<Value>(body).ok().and_then(|b| b.get("arm")?.as_bool()) != Some(false),
        _ => true,
    }
}

/// Whether a DELETE takes back what somebody switched on. With a line on it waits for up to 15 seconds, and is finished also when whoever asked has
/// gone: an app that quits, or Ctrl+C.
pub fn undoes(segments: &[&str]) -> bool {
    matches!(segments, ["v1", "sessions", _, "rules"] | ["v1", "sessions", _, "rules", _] | ["v1", "sessions", _, "network"])
}

/// What a call does, for whoever finds their `lift` ended by it.
fn named(method: &Method, segments: &[&str]) -> String {
    let what = match (method == Method::DELETE, segments) {
        (false, ["v1", "sessions"]) => return "a new session".into(),
        (true, ["v1", "sessions", s]) => return format!("the end of session {s}"),
        (false, ["v1", "sessions", _, "reset"]) => "a reset",
        (_, ["v1", "sessions", _, "targets", ..]) => "a change of the hosts to read",
        (true, _) => "an undo",
        _ => "a new rule",
    };
    segments.get(2).map_or_else(|| what.into(), |s| format!("{what} in session {s}"))
}

enum Turn {
    Beside(#[allow(dead_code)] OwnedRwLockReadGuard<()>),
    Alone(#[allow(dead_code)] OwnedRwLockWriteGuard<()>),
    /// Alone too, but the lines stay as they are.
    Aside(#[allow(dead_code)] OwnedRwLockWriteGuard<()>),
}

/// Held by a change while it is made. After it, the lines that were slow are slow again, but not where the session or the phone is gone.
pub struct Settled {
    shared: Arc<Shared>,
    _turn: Turn,
    /// The sessions whose `lift` it ended early.
    pub ended: Vec<u64>,
}

impl Drop for Settled {
    fn drop(&mut self) {
        if !matches!(self._turn, Turn::Alone(_)) {
            return;
        }
        let mut on = lock(&self.shared.lines.on);
        take_out(&self.shared, &mut on, |o| !here(&self.shared, o));
        on.iter().filter(|o| !o.ending).for_each(|o| o.line.set(State::Slow));
    }
}

/// These lines are over. What the phone does from now on goes by a good one, and its session's rows know that.
fn take_out(shared: &Shared, on: &mut Vec<On>, over: impl Fn(&On) -> bool) {
    on.retain(|o| {
        let over = over(o);
        if over && let Ok(mut s) = shared.sessions.lock() && let Some(s) = s.by_instance_mut(o.session) {
            s.flows.line_over(std::time::Instant::now());
            crate::log::out(format!("  session {}: its phone's line is good again", s.name));
        }
        !over
    });
}

/// Phones may have come or gone: the line of one that is gone is over, before another of the same name comes.
pub fn phones_changed(shared: &Shared) {
    take_out(shared, &mut lock(&shared.lines.on), |o| !here(shared, o));
}

/// Its session and its phone are still there.
fn here(shared: &Shared, on: &On) -> bool {
    let session = shared.sessions.lock().is_ok_and(|mut s| s.by_instance_mut(on.session).is_some());
    let phone = shared.devices.wireguard.get().and_then(|w| w.line(&on.peer)).is_some_and(|l| Arc::ptr_eq(&l, &on.line));
    session && phone
}

/// The door. Every line goes off, and all that its phone had begun is judged before this returns. Err: so many connections still have
/// something under way, and nothing may be changed.
pub async fn settled(shared: &Arc<Shared>, method: &Method, segments: &[&str], by: Option<&str>) -> Result<Settled, usize> {
    settled_for(shared, || format!("{}, by {}", named(method, segments), by.unwrap_or("somebody")), || elsewhere(shared, segments)).await
}

/// Whether a call changes only the rules of a session that no phone on a bad line has. Those never judge its requests. But a session that
/// names no targets reads the hosts of its rules, for everybody: there a rule less can let a held write out unread.
fn elsewhere(shared: &Shared, segments: &[&str]) -> bool {
    let ["v1", "sessions", name, "rules" | "scenarios" | "fail" | "reset" | "flows", ..] = segments else { return false };
    let bad = bad(shared);
    shared.sessions.lock().is_ok_and(|s| s.get(name).is_some_and(|s| !s.engine.targets().is_empty() && !bad.contains(&s.instance)))
}

/// `aside`: whether the change concerns no phone on a bad line. It is asked when nobody else changes anything.
pub async fn settled_for(shared: &Arc<Shared>, who: impl Fn() -> String, aside: impl FnOnce() -> bool) -> Result<Settled, usize> {
    let turn = &shared.lines.turn;
    let beside = turn.clone().read_owned().await;
    if lock(&shared.lines.on).is_empty() {
        return Ok(Settled { shared: shared.clone(), _turn: Turn::Beside(beside), ended: Vec::new() });
    }
    drop(beside);
    let alone = turn.clone().write_owned().await;
    if aside() {
        return Ok(Settled { shared: shared.clone(), _turn: Turn::Aside(alone), ended: Vec::new() });
    }
    // From here on a caller who gives up drops this too, and what was slow is slow again.
    let mut settled = Settled { shared: shared.clone(), _turn: Turn::Alone(alone), ended: Vec::new() };
    let lines: Vec<Arc<Line>> = {
        let mut on = lock(&shared.lines.on);
        for o in on.iter_mut().filter(|o| o.kind == Kind::Lift && !o.ending) {
            // Begun anew, it would last longer than it says.
            o.ending = true;
            settled.ended.push(o.session);
            lock(&shared.lines.early).insert(o.session, (o.id, format!("ended early after {} s: {}", o.began.elapsed().as_secs(), who())));
        }
        on.iter().map(|o| o.line.clone()).collect()
    };
    let left: usize = futures_util::future::join_all(lines.iter().map(|l| l.over())).await.into_iter().filter_map(Result::err).sum();
    if left > 0 {
        return Err(left);
    }
    take_out(shared, &mut lock(&shared.lines.on), |o| o.ending);
    Ok(settled)
}

/// For whoever ended a `lift` by a change: the phone may be somebody else's.
pub fn cut_short(shared: &Shared, session: u64) -> String {
    let name = shared.sessions.lock().ok().and_then(|mut s| s.by_instance_mut(session).map(|s| s.name.clone()));
    format!("This ended the lift of {} before its time: nothing changes while a line holds something back.", name.map_or_else(|| "a session that is gone now".into(), |n| format!("session {n}")))
}

/// What a verdict says too while a line is on or ending: it can't know what is still on the way.
pub const STILL: &str = " This phone's line is bad now, so a request may still wait in it. Look again when `network` says off.";

/// The sessions whose line is on or ending. To be asked before the sessions are locked: whoever has the lines may want them next.
pub fn bad(shared: &Shared) -> Vec<u64> {
    lock(&shared.lines.on).iter().map(|o| o.session).collect()
}

/// The phones whose line is on or ending, by name, with how it is. To be asked before the sessions are locked, as `bad`.
pub fn phones(shared: &Shared) -> BTreeMap<String, NetworkReply> {
    lock(&shared.lines.on).iter().map(|o| (o.peer.clone(), NetworkReply::of(Some(o)))).collect()
}

/// What a refused change says.
pub fn busy(left: usize) -> String {
    format!("nothing was changed: {left} connection{} of a phone on a bad line still {} something under way. Try again, or switch that line off: what hasn't come 15 seconds later is closed then", if left == 1 { "" } else { "s" }, if left == 1 { "has" } else { "have" })
}

pub async fn switch_on(shared: &Arc<Shared>, name: &str, switch: Switch, by: Option<&str>, asked: Beforehand) -> Result<NetworkReply, No> {
    let lasts = match (switch.line, switch.for_secs) {
        (Kind::Lift, None) => LIFT,
        (Kind::Lift, Some(_)) => return Err(No::Never("a lift lasts 10 seconds: leave for_secs out".into())),
        (Kind::Slow, secs) => match secs.unwrap_or(LONGEST) {
            s @ 1..=LONGEST => Duration::from_secs(s),
            s => return Err(No::Never(format!("for_secs is 1 to {LONGEST}, got {s}"))),
        },
    };
    let _alone = shared.lines.turn.clone().write_owned().await;
    let (session, peer, granted) = {
        let sessions = shared.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(s) = sessions.get(name) else { return Err(No::NotNow(sessions.missing(name))) };
        if asked.instance.is_some_and(|n| n != s.number()) {
            return Err(No::NotNow(format!("session {name} isn't that one any more: it was ended, and another of that name was made since")));
        }
        let Some(peer) = s.client.wireguard_peer.clone() else {
            return Err(No::Never(format!("session {name} has no phone of its own over WireGuard, and only such a one can have a bad line: make a session with `wireguard_peer`. For a device on a proxy port a rule can `throttle`")));
        };
        if asked.agent && !s.agent {
            return Err(No::Never(format!("session {name} isn't an agent's, and its phone is somebody's whole phone: make a session of your own with `wireguard_peer`, for the phone that you test with")));
        }
        (s.instance, peer, s.engine.grants_writes())
    };
    let Some(line) = shared.devices.wireguard.get().and_then(|w| w.line(&peer)) else {
        return Err(No::NotNow(format!("no phone named {peer} is served over WireGuard now")));
    };
    let may = |shared: &Shared| May::SlowPhones.is_on(&shared.config.config_dir).unwrap_or(false);
    // Last, as nobody is to be asked for a permission that wouldn't help, and all that is missing at once.
    let missing = [(asked.agent && !may(shared), NOT_ALLOWED), (asked.if_safe && granted, LEAVE)];
    let missing: Vec<&str> = missing.into_iter().filter(|(is, _)| *is).map(|(_, why)| why).collect();
    if !missing.is_empty() {
        return Err(No::NotNow(missing.join(" ")));
    }
    let mut on = lock(&shared.lines.on);
    take_out(shared, &mut on, |o| !here(shared, o));
    if on.iter().any(|o| o.session == session) {
        return Err(No::NotNow(format!("session {name} has a bad line already: switch it off first")));
    }
    lock(&shared.lines.early).remove(&session);
    let (id, began) = (crate::engine::next_arm(), Instant::now());
    if let Ok(mut s) = shared.sessions.lock() && let Some(s) = s.by_instance_mut(session) {
        s.flows.line_on(switch.line, std::time::Instant::now()); // before it is: no row may miss it
    }
    let how = if switch.line == Kind::Slow { "slow" } else { "stopped, as in a lift," };
    crate::log::out(format!("  session {name}: its phone's line is {how} for {} s{}", lasts.as_secs(), by.map(|b| format!(", by {b}")).unwrap_or_default()));
    line.set(if switch.line == Kind::Slow { State::Slow } else { State::Stopped });
    on.push(On { id, session, peer, line, kind: switch.line, by: by.map(Into::into), agent: asked.agent, began, until: began + lasts, ending: false });
    let shared = shared.clone();
    tokio::spawn(async move {
        let taken_back = async {
            // The switch is a file, which the command changes without a word to us.
            while !asked.agent || may(&shared) {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        if tokio::time::timeout(lasts, taken_back).await.is_ok() && lock(&shared.lines.on).iter().any(|o| o.id == id && !o.ending) {
            lock(&shared.lines.early).insert(session, (id, format!("ended early after {} s: agents may not do that any more", began.elapsed().as_secs())));
        }
        while !finish(&shared, |o| o.id == id).await {}
    });
    Ok(NetworkReply { warnings: granted.then(|| GRANTED.to_string()).into_iter().collect(), ..NetworkReply::of(on.last()) })
}

/// Ends the lines that `which` picks, for good. False: they are off, but not all is judged.
async fn finish(shared: &Arc<Shared>, which: impl Fn(&On) -> bool) -> bool {
    let _alone = shared.lines.turn.clone().write_owned().await;
    let lines: Vec<Arc<Line>> = lock(&shared.lines.on).iter_mut().filter(|o| which(o)).map(|o| { o.ending = true; o.line.clone() }).collect();
    let done = futures_util::future::join_all(lines.iter().map(|l| l.end())).await.iter().all(Result::is_ok);
    if done {
        take_out(shared, &mut lock(&shared.lines.on), which);
    }
    done
}

/// Whether the line that switching off would end isn't an agent's, and whose it is, as they say.
pub fn not_an_agents(shared: &Shared, session: u64, id: Option<u64>) -> Option<Option<String>> {
    lock(&shared.lines.on).iter().find(|o| o.session == session && !o.agent && id.is_none_or(|id| o.id == id)).map(|o| o.by.clone())
}

/// `id`: only the line with this number. Another one goes on, as it is somebody else's. An `agent` ends only an agent's.
pub async fn switch_off(shared: &Arc<Shared>, session: u64, id: Option<u64>, agent: bool) -> NetworkReply {
    let meant = move |o: &On| o.session == session && id.is_none_or(|id| o.id == id) && (o.agent || !agent);
    // Whoever has a number had an answer, so theirs is on or over, and nobody waits for one that is over. Without a number it may still be waiting
    // for its turn, and this comes behind it.
    if (id.is_none() || lock(&shared.lines.on).iter().any(meant)) && !finish(shared, meant).await {
        let shared = shared.clone();
        tokio::spawn(async move { while !finish(&shared, |o| meant(o) && o.ending).await {} });
    }
    look(shared, session, id)
}

/// How it is now. With `id`, `ended_early` only if it was that one.
pub fn look(shared: &Shared, session: u64, id: Option<u64>) -> NetworkReply {
    let early = lock(&shared.lines.early).get(&session).filter(|(which, _)| id.is_none_or(|id| id == *which)).map(|(_, how)| how.clone());
    let on = lock(&shared.lines.on);
    NetworkReply { ended_early: early, ..NetworkReply::of(on.iter().find(|o| o.session == session && here(shared, o))) }
}

impl NetworkReply {
    fn of(on: Option<&On>) -> Self {
        let line = match on {
            None => Now::Off,
            Some(o) if o.ending => Now::Ending,
            Some(o) if o.kind == Kind::Slow => Now::Slow,
            Some(_) => Now::Lift,
        };
        let left = on.filter(|o| !o.ending).map(|o| o.until.saturating_duration_since(Instant::now()).as_secs_f64().ceil() as u64);
        Self { line, id: on.map(|o| o.id), left_secs: left, by: on.and_then(|o| o.by.clone()), ended_early: None, warnings: Vec::new() }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::begun::Open;
    use crate::sessions::ClientMatch;
    use crate::wireguard::{PeerFile, WgCore};
    use boringtun::x25519::{PublicKey, StaticSecret};

    const ARM: (Method, &[&str]) = (Method::POST, &["v1", "sessions", "b", "rules"]);

    fn key(n: u8) -> StaticSecret {
        StaticSecret::from([n; 32])
    }

    fn peers() -> [PeerFile; 2] {
        use base64::Engine as _;
        let text = |k: &[u8]| base64::engine::general_purpose::STANDARD.encode(k);
        [("a", 2), ("b", 3)].map(|(name, n)| PeerFile { name: name.into(), address: [10, 66, 0, n].into(), private_key: text(key(n).to_bytes().as_ref()), public_key: text(PublicKey::from(&key(n)).as_bytes()) })
    }

    /// Two phones, each with a session of its own, `a` and `b`.
    fn shared() -> Arc<Shared> {
        shared_with(Default::default())
    }

    fn shared_with(config: crate::proxy::ProxyConfig) -> Arc<Shared> {
        let doc = crate::rules::parse("version: 1\n").unwrap();
        let mut sessions = crate::sessions::Sessions::new(&doc, 1, std::time::Instant::now()).unwrap();
        for p in &peers() {
            sessions.create(&p.name, ClientMatch { wireguard_peer: Some(p.name.clone()), ..Default::default() }, &doc, None, std::time::Instant::now()).unwrap();
        }
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("door CA").unwrap()).unwrap());
        let shared = Arc::new(Shared::new(sessions, ca, config, rama::graceful::Scope::new().clone_weak()));
        let _ = shared.devices.wireguard.set(Arc::new(WgCore::new(key(1), &peers()).unwrap()));
        shared
    }

    fn line(shared: &Shared, name: &str) -> Arc<Line> {
        shared.devices.wireguard.get().unwrap().line(name).unwrap()
    }

    fn state(shared: &Shared, name: &str) -> State {
        line(shared, name).state()
    }

    fn seen(shared: &Shared, name: &str) -> NetworkReply {
        let session = shared.sessions.lock().unwrap().get(name).unwrap().instance;
        look(shared, session, None)
    }

    async fn on(shared: &Arc<Shared>, name: &str, line: Kind, for_secs: Option<u64>) -> NetworkReply {
        switch_on(shared, name, Switch { line, for_secs }, None, Beforehand::default()).await.unwrap_or_else(|_| panic!("{name}"))
    }

    /// A request of this phone that isn't judged before the result is dropped.
    fn under_way(shared: &Shared, name: &str) -> (Arc<Open>, crate::begun::Asked) {
        let open = line(shared, name).opened((1, "192.0.2.1:443".parse().unwrap()), 1);
        let asked = open.asks();
        (open, asked)
    }

    async fn change(shared: &Arc<Shared>) -> Result<Settled, usize> {
        settled(shared, &ARM.0, ARM.1, Some("codex")).await
    }

    /// Lets it be judged after so many seconds, on a connection that then waits for more.
    async fn judged_after(secs: u64, (open, asked): (Arc<Open>, crate::begun::Asked)) {
        open.dry();
        crate::begun::stepped(open.clone(), async { tokio::time::sleep(Duration::from_secs(secs)).await; drop(asked); std::future::pending::<()>().await }).await;
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_line_changes_go_side_by_side_and_at_once() {
        let shared = shared();
        let _held = under_way(&shared, "a");
        let start = Instant::now();
        let (_one, _two) = (change(&shared).await.unwrap(), change(&shared).await.unwrap());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_comes_after_what_any_phone_had_begun_and_then_the_line_goes_on() {
        let shared = shared();
        assert_eq!(on(&shared, "a", Kind::Slow, Some(60)).await.left_secs, Some(60));
        let start = Instant::now();
        let work = tokio::spawn(judged_after(7, under_way(&shared, "a")));
        tokio::task::yield_now().await;
        let settled = change(&shared).await.unwrap();
        assert_eq!((start.elapsed().as_secs(), state(&shared, "a")), (7, State::Off), "off while the change is made");
        // Another change, and switching on, wait for this one.
        assert!(tokio::time::timeout(Duration::from_secs(1), change(&shared)).await.is_err());
        assert!(tokio::time::timeout(Duration::from_secs(1), switch_on(&shared, "b", Switch { line: Kind::Slow, for_secs: None }, None, Beforehand::default())).await.is_err());
        drop(settled);
        assert_eq!((state(&shared, "a"), seen(&shared, "a").line, state(&shared, "b")), (State::Slow, Now::Slow, State::Off));
        work.abort();
    }

    /// For the list of devices and `doctor`: whose line it is, and who did that.
    #[tokio::test(start_paused = true)]
    async fn who_switched_a_line_on_is_said_until_it_is_over() {
        let shared = shared();
        assert!(phones(&shared).is_empty());
        let on = switch_on(&shared, "a", Switch { line: Kind::Slow, for_secs: Some(60) }, Some("codex"), Beforehand::default()).await.unwrap_or_else(|_| panic!());
        assert_eq!(on.by.as_deref(), Some("codex"));
        tokio::time::sleep(Duration::from_secs(20)).await;
        let all = phones(&shared);
        assert_eq!(all.keys().collect::<Vec<_>>(), ["a"], "by the phone's name");
        assert_eq!((all["a"].line, all["a"].left_secs, all["a"].by.as_deref()), (Now::Slow, Some(40), Some("codex")));
        switch_off(&shared, instance(&shared, "a"), None, false).await;
        assert!(phones(&shared).is_empty() && seen(&shared, "a").by.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn switching_off_also_ends_a_line_that_still_waited_to_go_on() {
        let shared = shared();
        on(&shared, "b", Kind::Slow, None).await;
        let held = change(&shared).await.unwrap();
        let (a, one, two) = (instance(&shared, "a"), shared.clone(), shared.clone());
        let goes_on = tokio::spawn(async move { on(&one, "a", Kind::Slow, None).await.line });
        tokio::task::yield_now().await;
        let off = tokio::spawn(async move { switch_off(&two, a, None, false).await.line });
        tokio::task::yield_now().await;
        drop(held);
        assert_eq!((goes_on.await.unwrap(), off.await.unwrap(), state(&shared, "a")), (Now::Slow, Now::Off, State::Off));
        // With a number nobody waits, if that line is over.
        let _held = change(&shared).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), switch_off(&shared, a, Some(1), false)).await.is_ok());
    }

    /// A test tidies up in a session that others use too: its own line may have run out, and somebody else's be on.
    #[tokio::test(start_paused = true)]
    async fn with_its_number_only_that_line_is_ended() {
        let shared = shared();
        let a = instance(&shared, "a");
        let mine = on(&shared, "a", Kind::Lift, None).await.id.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
        drop(change(&shared).await.unwrap());
        assert!(switch_off(&shared, a, Some(mine), false).await.ended_early.unwrap().starts_with("ended early after 2 s"));
        let theirs = on(&shared, "a", Kind::Slow, Some(60)).await.id.unwrap();
        let now = switch_off(&shared, a, Some(mine), false).await;
        assert_eq!((now.line, now.id, now.ended_early, state(&shared, "a")), (Now::Slow, Some(theirs), None, State::Slow), "it goes on, and says whose it is");
        assert_eq!(switch_off(&shared, a, Some(theirs), false).await.line, Now::Off);
        // What ended somebody else's lift early is no word about mine.
        on(&shared, "a", Kind::Lift, None).await;
        drop(change(&shared).await.unwrap());
        assert_eq!((switch_off(&shared, a, Some(mine), false).await.ended_early, switch_off(&shared, a, None, false).await.ended_early.is_some()), (None, true));
    }

    #[tokio::test(start_paused = true)]
    async fn when_not_all_is_judged_in_time_nothing_may_change() {
        let shared = shared();
        on(&shared, "a", Kind::Slow, None).await;
        let held = under_way(&shared, "a");
        let start = Instant::now();
        assert_eq!((change(&shared).await.err(), start.elapsed().as_secs(), state(&shared, "a")), (Some(1), 15, State::Slow));
        assert!(busy(1).contains("1 connection of a phone on a bad line still has something under way") && busy(2).contains("2 connections of a phone on a bad line still have"));
        // Whoever gives up in the middle leaves the line as it was.
        assert!(tokio::time::timeout(Duration::from_secs(3), change(&shared)).await.is_err());
        assert_eq!(state(&shared, "a"), State::Slow);
        drop(held);
        assert!(change(&shared).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_lift_that_a_change_ends_stays_over_and_says_by_whom() {
        let shared = shared();
        assert_eq!(on(&shared, "a", Kind::Lift, None).await.left_secs, Some(10));
        assert_eq!(state(&shared, "a"), State::Stopped);
        tokio::time::sleep(Duration::from_secs(4)).await;
        drop(change(&shared).await.unwrap());
        let now = seen(&shared, "a");
        assert_eq!((state(&shared, "a"), now.line, now.left_secs, now.ended_early.as_deref()), (State::Off, Now::Off, None, Some("ended early after 4 s: a new rule in session b, by codex")));
        // The next one has its whole time, and the first one's clock doesn't end it.
        on(&shared, "a", Kind::Lift, None).await;
        assert_eq!(seen(&shared, "a").ended_early, None);
        tokio::time::sleep(Duration::from_secs(9)).await;
        assert_eq!(state(&shared, "a"), State::Stopped);
        tokio::time::sleep(Duration::from_secs(2)).await;
        let now = seen(&shared, "a");
        assert_eq!((state(&shared, "a"), now.line, now.ended_early), (State::Off, Now::Off, None), "by its time");
    }

    /// Taking a fault back goes on when the caller has left. Ending a session, or deleting what it holds, stays with whoever asked.
    #[test]
    fn only_what_takes_a_fault_back_goes_on_by_itself() {
        for (call, goes_on) in [(&["rules"][..], true), (&["rules", "r1"], true), (&["network"], true), (&[], false), (&["expect"], false), (&["targets", "a.example"], false)] {
            assert_eq!(undoes(&[&["v1", "sessions", "b"], call].concat()), goes_on, "{call:?}");
        }
        assert!(!undoes(&["v1", "runs", "1"]));
    }

    #[test]
    fn whoever_finds_their_lift_ended_reads_by_what() {
        let (post, delete) = (Method::POST, Method::DELETE);
        for (method, call, says) in [
            (&post, &["v1", "sessions"][..], "a new session"), (&delete, &["v1", "sessions", "b"], "the end of session b"),
            (&post, &["v1", "sessions", "b", "reset"], "a reset in session b"), (&post, &["v1", "sessions", "b", "targets"], "a change of the hosts to read in session b"),
            (&delete, &["v1", "sessions", "b", "rules", "r1"], "an undo in session b"), (&post, &["v1", "sessions", "b", "rules"], "a new rule in session b"),
        ] {
            assert_eq!(named(method, call), says);
        }
    }

    /// A person takes the permission back when the agent's line is over already: that didn't end it, whatever else is on.
    #[tokio::test(start_paused = true)]
    async fn a_line_that_was_over_before_is_not_called_ended_early() {
        let home = tempfile::tempdir().unwrap();
        let shared = shared_with(crate::proxy::ProxyConfig { config_dir: home.path().into(), ..Default::default() });
        May::SlowPhones.set(home.path(), true).unwrap();
        let a = instance(&shared, "a");
        shared.sessions.lock().unwrap().by_instance_mut(a).unwrap().agent = true;
        let asked = Beforehand { agent: true, ..Default::default() };
        assert!(switch_on(&shared, "a", Switch { line: Kind::Slow, for_secs: None }, None, asked).await.is_ok());
        on(&shared, "b", Kind::Slow, None).await;
        assert_eq!(switch_off(&shared, a, None, true).await.line, Now::Off);
        May::SlowPhones.set(home.path(), false).unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!((seen(&shared, "a").ended_early, seen(&shared, "b").line), (None, Now::Slow));
    }

    /// The API of a daemon with these sessions.
    async fn served(shared: &Arc<Shared>) -> crate::client::Client {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(crate::control::serve(listener, Arc::new(crate::control::Control { shared: shared.clone(), secret: "s".into(), proxy_addr: addr, control_addr: addr, #[cfg(windows)] stop: Arc::default() })));
        crate::client::Client::new(addr, "s".into())
    }

    /// A call that has passed the door and isn't done: no line may be on again before it is. Whoever let go of the door at once would hold the
    /// next write under rules that are being changed. This one compares an answer on the one thread there is for slow work, and that is taken.
    #[test]
    fn the_door_stays_shut_until_the_call_is_done() {
        let one = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(1).enable_all().build().unwrap();
        one.block_on(async {
            let shared = shared();
            let client = served(&shared).await;
            client.ok("POST", "/v1/sessions/a/targets", Some(r#"{"host": "api.example.test"}"#)).await.unwrap();
            let flow = crate::flows::NewFlow { host: "api.example.test".into(), method: Some("GET".into()), path: Some("/a".into()), status: Some(200), outcome: "forwarded".into(), ..Default::default() };
            let a = instance(&shared, "a");
            let id = shared.sessions.lock().unwrap().record(a, flow, std::time::Instant::now()).unwrap();
            on(&shared, "a", Kind::Slow, None).await;
            let (go, gone) = std::sync::mpsc::channel::<()>();
            let taken = tokio::task::spawn_blocking(move || gone.recv());
            let call = tokio::spawn(async move { client.ok("POST", &format!("/v1/sessions/a/flows/{id}/change"), Some(r#"{"status": 503, "arm": true}"#)).await.unwrap() });
            let shut = async { while state(&shared, "a") != State::Off { tokio::task::yield_now().await } };
            tokio::time::timeout(Duration::from_secs(10), shut).await.expect("the line goes off");
            tokio::time::sleep(Duration::from_millis(200)).await; // for a door that opens too early
            assert_eq!((state(&shared, "a"), call.is_finished()), (State::Off, false));
            go.send(()).unwrap();
            taken.await.unwrap().unwrap();
            assert!(call.await.unwrap()["id"].is_string());
            assert_eq!(state(&shared, "a"), State::Slow);
        });
    }

    /// Windows has no signal for it, so `stop` asks by the API. It changes no rule, and ends the daemon also while a phone has something under way.
    #[cfg(windows)]
    #[tokio::test]
    async fn being_told_to_end_waits_for_no_line() {
        let shared = shared_with(crate::proxy::ProxyConfig { started_by: crate::start::LABEL.into(), ..Default::default() });
        let client = served(&shared).await;
        on(&shared, "a", Kind::Slow, None).await;
        let _held = under_way(&shared, "a");
        let told = tokio::time::timeout(Duration::from_secs(5), client.call("POST", "/v1/stop", None)).await.expect("at once").unwrap();
        assert_eq!((told.0, state(&shared, "a")), (202, State::Slow), "{}", told.1);
    }

    /// Ending a session that is recorded goes on for a while after the session is gone, here as another holds the saved runs. The door stays
    /// shut all that time too.
    #[cfg(not(windows))] // no saved runs there yet
    #[tokio::test(flavor = "multi_thread")]
    async fn the_door_stays_shut_while_a_run_is_saved() {
        let home = tempfile::tempdir().unwrap();
        let shared = shared_with(crate::proxy::ProxyConfig { runs: crate::runs::Place::of_folder(home.path().canonicalize().unwrap()), ..Default::default() });
        let client = served(&shared).await;
        let run = client.ok("POST", "/v1/sessions", Some(r#"{"name": "c", "save_run": true}"#)).await.unwrap()["run_id"].as_str().unwrap().to_string();
        on(&shared, "a", Kind::Slow, None).await;
        let held = std::fs::File::open(home.path().join("runs")).unwrap();
        held.lock().unwrap();
        let ends = tokio::spawn(async move { client.ok("DELETE", &format!("/v1/sessions/c?run_id={run}"), None).await.unwrap() });
        let gone = async { while shared.sessions.lock().unwrap().get("c").is_some() { tokio::task::yield_now().await } };
        tokio::time::timeout(Duration::from_secs(10), gone).await.expect("it ends");
        assert_eq!((state(&shared, "a"), ends.is_finished()), (State::Off, false));
        drop(held);
        assert_eq!(ends.await.unwrap()["run"]["state"], "saved");
        assert_eq!(state(&shared, "a"), State::Slow);
    }

    /// Whoever ends somebody's lift is told so, and a verdict says that something may still be on its way.
    #[tokio::test(start_paused = true)]
    async fn who_ends_a_lift_and_who_looks_at_a_verdict_is_told() {
        let shared = shared();
        assert!(bad(&shared).is_empty());
        on(&shared, "a", Kind::Lift, None).await;
        let (a, b) = (instance(&shared, "a"), instance(&shared, "b"));
        assert_eq!(bad(&shared), [a], "not {b}: only the phone's own");
        let settled = change(&shared).await.unwrap();
        assert_eq!(settled.ended, [a]);
        assert!(cut_short(&shared, a).contains("the lift of session a before its time"));
        drop(settled);
        assert_eq!((bad(&shared).len(), change(&shared).await.unwrap().ended.len()), (0, 0));
    }

    fn instance(shared: &Shared, name: &str) -> u64 {
        shared.sessions.lock().unwrap().get(name).unwrap().instance
    }

    /// Off, and the end of the session right behind it: that would be the way around the door.
    #[tokio::test(start_paused = true)]
    async fn a_line_that_was_switched_off_is_over_only_when_all_is_judged() {
        let shared = shared();
        on(&shared, "a", Kind::Slow, None).await;
        let session = shared.sessions.lock().unwrap().get("a").unwrap().instance;
        let start = Instant::now();
        let (open, asked) = under_way(&shared, "a");
        let answer = open.passes(); // it has reached the server, so it is not closed
        let work = tokio::spawn(async move { judged_after(20, (open, asked)).await });
        tokio::task::yield_now().await;
        let now = switch_off(&shared, session, None, false).await;
        assert_eq!((now.line, now.left_secs, state(&shared, "a"), start.elapsed().as_secs()), (Now::Ending, None, State::Off, 15));
        drop(change(&shared).await.unwrap());
        assert_eq!((start.elapsed().as_secs(), seen(&shared, "a").line, state(&shared, "a")), (20, Now::Off, State::Off));
        drop(answer);
        work.abort();
    }

    /// And nobody has to do anything for it: it is over once all is judged, not only when its five minutes are.
    #[tokio::test(start_paused = true)]
    async fn a_line_that_was_switched_off_goes_on_ending_by_itself() {
        let shared = shared();
        on(&shared, "a", Kind::Slow, None).await;
        let (open, asked) = under_way(&shared, "a");
        let answer = open.passes();
        let work = tokio::spawn(judged_after(20, (open, asked)));
        tokio::task::yield_now().await;
        let start = Instant::now();
        assert_eq!(switch_off(&shared, instance(&shared, "a"), None, false).await.line, Now::Ending);
        tokio::time::sleep_until(start + Duration::from_secs(19)).await;
        assert_eq!(seen(&shared, "a").line, Now::Ending);
        tokio::time::sleep_until(start + Duration::from_secs(21)).await;
        assert_eq!(seen(&shared, "a").line, Now::Off);
        drop(answer);
        work.abort();
    }

    /// Somebody's change finished it first, and the phone has a new one by then: that isn't the one that was to end.
    #[tokio::test(start_paused = true)]
    async fn what_goes_on_ending_does_not_end_the_next_line() {
        let shared = shared();
        on(&shared, "a", Kind::Slow, None).await;
        let (open, asked) = under_way(&shared, "a");
        let answer = open.passes();
        let work = tokio::spawn(judged_after(50, (open, asked)));
        tokio::task::yield_now().await;
        let start = Instant::now();
        assert_eq!(switch_off(&shared, instance(&shared, "a"), None, false).await.line, Now::Ending);
        // It tries again every 15 s, and whoever wants something stands in between: first the change, then the next line, then its fourth try.
        let (one, two) = (shared.clone(), shared.clone());
        let changes = tokio::spawn(async move { drop(change(&one).await.unwrap()) });
        tokio::time::sleep_until(start + Duration::from_secs(35)).await;
        let next = tokio::spawn(async move { on(&two, "a", Kind::Slow, None).await });
        changes.await.unwrap();
        next.await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 50, "by the change");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(seen(&shared, "a").line, Now::Slow);
        drop(answer);
        work.abort();
    }

    /// A phone that is asleep sends the rest of its request never. Whoever has another session goes on, and there is a way out for all.
    #[tokio::test(start_paused = true)]
    async fn a_phone_that_fell_asleep_keeps_nobody_for_long() {
        let shared = shared();
        let doc = crate::rules::parse("version: 1\ntargets: [api.example.test]\n").unwrap();
        {
            let mut s = shared.sessions.lock().unwrap();
            s.create("c", ClientMatch::default(), &doc, None, std::time::Instant::now()).unwrap();
            // The phone's own names its hosts too: its rules judge the phone all the same.
            s.end("a").unwrap();
            s.create("a", ClientMatch { wireguard_peer: Some("a".into()), ..Default::default() }, &doc, None, std::time::Instant::now()).unwrap();
        }
        on(&shared, "a", Kind::Lift, None).await;
        drop(settled(&shared, &Method::POST, &["v1", "sessions", "c", "rules"], None).await.unwrap());
        assert_eq!((state(&shared, "a"), seen(&shared, "a").ended_early), (State::Stopped, None), "a stop goes on");
        switch_off(&shared, instance(&shared, "a"), None, false).await;
        on(&shared, "a", Kind::Slow, None).await;
        let work = tokio::spawn(judged_after(9999, under_way(&shared, "a")));
        tokio::task::yield_now().await;
        let start = Instant::now();
        let ask = async |segments: &[&str]| { let s = settled(&shared, &Method::POST, segments, None).await; (s.is_ok(), start.elapsed().as_secs(), state(&shared, "a")) };
        for own in [&["v1", "sessions", "c", "rules"][..], &["v1", "sessions", "c", "rules", "r"], &["v1", "sessions", "c", "scenarios"], &["v1", "sessions", "c", "fail"], &["v1", "sessions", "c", "reset"], &["v1", "sessions", "c", "flows", "7", "change"]] {
            assert_eq!(ask(own).await, (true, 0, State::Slow), "{own:?}: at once, and the line stays as it is");
        }
        // What decides for all sessions, what is the phone's own, and a session whose rules name the hosts.
        for (n, waits) in [&["v1", "sessions", "c", "targets"][..], &["v1", "sessions", "c"], &["v1", "sessions"], &["v1", "sessions", "a", "rules"], &["v1", "sessions", "b", "rules"], &["v1", "sessions", "gone", "rules"]].into_iter().enumerate() {
            assert_eq!(ask(waits).await, (false, 15 * (n as u64 + 1), State::Slow), "{waits:?}");
        }
        let session = instance(&shared, "a");
        let start = Instant::now();
        assert_eq!((switch_off(&shared, session, None, false).await.line, start.elapsed().as_secs(), work.await.is_ok()), (Now::Off, 15, true));
        assert!(change(&shared).await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_line_goes_with_its_session_and_with_its_phone() {
        let shared = shared();
        on(&shared, "a", Kind::Slow, None).await;
        on(&shared, "b", Kind::Slow, None).await;
        let settled = change(&shared).await.unwrap();
        let (a, b) = (line(&shared, "a"), line(&shared, "b"));
        shared.sessions.lock().unwrap().end("a").unwrap();
        shared.devices.wireguard.get().unwrap().set_peers(&peers()[..1]).unwrap(); // the phone of `b` is gone, and that of `a` stays
        drop(settled);
        assert_eq!((a.state(), b.state(), seen(&shared, "b").line), (State::Off, State::Off, Now::Off));
        assert!(matches!(switch_on(&shared, "b", Switch { line: Kind::Slow, for_secs: None }, None, Beforehand::default()).await, Err(No::NotNow(why)) if why.contains("no phone named b")));
    }

    /// Whether the session's rows would say now that the line is bad.
    fn noted(shared: &Shared, name: &str) -> Option<Kind> {
        let mut s = shared.sessions.lock().unwrap();
        let flows = &mut s.get_mut(name).unwrap().flows;
        let id = flows.record(crate::flows::NewFlow { phone: true, ..Default::default() }, std::time::Instant::now());
        flows.get(id).unwrap().network
    }

    /// Each way that a line ends: its time, a hand, a change for a lift, and a phone that is gone. While a change holds a slow one off it goes on.
    #[tokio::test(start_paused = true)]
    async fn the_rows_know_a_line_from_its_beginning_to_its_end() {
        let shared = shared();
        assert_eq!(noted(&shared, "a"), None);
        on(&shared, "a", Kind::Slow, Some(5)).await;
        assert_eq!((noted(&shared, "a"), noted(&shared, "b")), (Some(Kind::Slow), None));
        let held = change(&shared).await.unwrap();
        assert_eq!(noted(&shared, "a"), Some(Kind::Slow));
        drop(held);
        assert_eq!(noted(&shared, "a"), Some(Kind::Slow));
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(noted(&shared, "a"), None, "by its time");
        on(&shared, "a", Kind::Lift, None).await;
        assert_eq!(noted(&shared, "a"), Some(Kind::Lift));
        drop(change(&shared).await.unwrap());
        assert_eq!(noted(&shared, "a"), None, "by a change");
        on(&shared, "a", Kind::Slow, None).await;
        switch_off(&shared, instance(&shared, "a"), None, false).await;
        assert_eq!(noted(&shared, "a"), None, "by hand");
        on(&shared, "b", Kind::Slow, None).await;
        let held = change(&shared).await.unwrap();
        shared.devices.wireguard.get().unwrap().set_peers(&peers()[..1]).unwrap();
        drop(held);
        assert_eq!(noted(&shared, "b"), None, "its phone is gone");
    }

    #[tokio::test(start_paused = true)]
    async fn what_cannot_be_is_refused_with_the_way_out() {
        let shared = shared();
        let refused = async |name: &str, line, for_secs| match switch_on(&shared, name, Switch { line, for_secs }, None, Beforehand::default()).await {
            Err(No::Never(why)) => (422, why),
            Err(No::NotNow(why)) => (409, why),
            Ok(_) => (200, String::new()),
        };
        for (name, kind, secs, status, says) in [("default", Kind::Slow, None, 422, "`wireguard_peer`"), ("a", Kind::Slow, Some(0), 422, "1 to 600"), ("a", Kind::Slow, Some(601), 422, "1 to 600"), ("a", Kind::Lift, Some(5), 422, "10 seconds"), ("a", Kind::Slow, Some(1), 200, ""), ("a", Kind::Lift, None, 409, "already")] {
            let (got, why) = refused(name, kind, secs).await;
            assert!(got == status && why.contains(says), "{name} {kind:?} {secs:?}: {got} {why}");
        }
        assert!(seen(&shared, "a").warnings.is_empty());
        let grants = crate::rules::parse("version: 1\nallow_writes: [{ method: POST, path: /pay }]\n").unwrap();
        {
            let mut s = shared.sessions.lock().unwrap();
            s.end("b").unwrap();
            s.create("b", ClientMatch { wireguard_peer: Some("b".into()), ..Default::default() }, &grants, None, std::time::Instant::now()).unwrap();
        }
        assert_eq!(on(&shared, "b", Kind::Slow, None).await.warnings, [GRANTED]);
    }

    /// Every route of the spec that isn't a GET is in one of the two lists: a new one has to be thought about.
    #[test]
    fn each_route_waits_or_is_known_to_change_nothing() {
        const WAIT: [&str; 11] = [
            "POST /v1/sessions", "DELETE /v1/sessions/{id}", "POST /v1/sessions/{id}/targets", "DELETE /v1/sessions/{id}/targets/{host}", "POST /v1/sessions/{id}/reset", "POST /v1/sessions/{id}/rules",
            "DELETE /v1/sessions/{id}/rules", "DELETE /v1/sessions/{id}/rules/{rule}", "POST /v1/sessions/{id}/scenarios", "POST /v1/sessions/{id}/fail", "POST /v1/sessions/{id}/flows/{flow}/change",
        ];
        const DONT: [&str; 17] = [
            "POST /v1/stop",
            "POST /v1/sessions/{id}/flows/{flow}/cut",
            "POST /v1/simulator",
            "DELETE /v1/simulator",
            "POST /v1/show",
            "POST /v1/agents",
            "POST /v1/sessions/{id}/network",
            "DELETE /v1/sessions/{id}/network",
            "DELETE /v1/runs/{run_id}",
            "POST /v1/lint",
            "POST /v1/sessions/{id}/capture",
            "POST /v1/sessions/{id}/mark",
            "POST /v1/sessions/{id}/flows/wait",
            "POST /v1/sessions/{id}/wait",
            "POST /v1/sessions/{id}/expect",
            "DELETE /v1/sessions/{id}/expect",
            "POST /v1/sessions/{id}/verify",
        ];
        let spec = include_str!("../docs/spec/02-control-api.md");
        let mut all = Vec::new();
        for row in spec.lines() {
            let mut cells = row.split('|').map(str::trim).skip(1);
            let (Some(method @ ("POST" | "DELETE" | "PUT" | "PATCH")), Some(path)) = (cells.next(), cells.next()) else { continue };
            let path = path.split('`').nth(1).unwrap().split('?').next().unwrap();
            let segments: Vec<&str> = path[1..].split('/').collect();
            let waits = changes(&Method::from_bytes(method.as_bytes()).unwrap(), &segments, b"");
            all.push((format!("{method} {path}"), waits));
        }
        for (route, waits) in &all {
            assert!(WAIT.contains(&route.as_str()) == *waits && (*waits || DONT.contains(&route.as_str())), "{route}: does it change what becomes of a request that is under way? Put it in a list. Now it waits: {waits}");
        }
        for route in WAIT.iter().chain(&DONT) {
            assert!(all.iter().any(|(r, _)| r == route), "{route} is in no table");
        }
        // One that nobody has thought about waits. To be told what would happen changes nothing.
        assert!(changes(&Method::POST, &["v1", "sessions", "s", "new"], b""));
        for segments in [&["v1", "sessions", "s", "fail"][..], &["v1", "sessions", "s", "flows", "7", "change"]] {
            assert_eq!([&b"{\"arm\": false}"[..], b"{\"arm\": true}", b"{}", b"no json"].map(|b| changes(&Method::POST, segments, b)), [false, true, true, true]);
        }
    }
}
