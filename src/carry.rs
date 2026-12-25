//! One WebSocket of a session, between the proxy that opened it and the relay that carries it (`ws`): whether the app may send, what
//! the row says, and when it has to end.

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rama::http::io::upgrade::Upgraded;

use crate::engine::{Engine, Request, WEBSOCKET};
use crate::flows::{NewFlow, Talk};
use crate::proxy::{Shared, silent};
use crate::rules::Destination;
use crate::sessions::Sessions;
use crate::ws::{By, Closed, Counts, Keeper, Leave, Stop};

/// What a row reads while its WebSocket is open, and once it has closed without a fault or a block.
pub const OPEN: &str = "websocket-open";
pub const CLOSED: &str = "websocket-closed";
pub const CUT: &str = "failed:cut";
/// Before the line that lets through what a blocked WebSocket sends. MCP takes both out again for an agent that may not.
pub const TO_ALLOW: &str = "To allow all it sends there, start the session with: ";
/// An app that was blocked comes back about once a second. For so long nothing is said of it: neither that a socket is open which will be
/// blocked at its first message, nor to a stream that it was.
const SOON: Duration = Duration::from_secs(5);

/// What a rule does to it, unless it is undone before.
pub struct Cut {
    pub arm: u64,
    /// How long after the opening.
    pub after: Duration,
    /// Closed with this code, or without it broken off.
    pub code: Option<u16>,
}

/// An opening that the server has said yes to.
pub struct Opening {
    pub shared: Arc<Shared>,
    pub session: u64,
    pub started: Instant,
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    /// The server it goes to, for as long as it is open.
    pub to: Destination,
    /// A rule sent it there: then only an entry that names that server lets the app send.
    pub rerouted: bool,
    pub cut: Option<Cut>,
}

pub struct Socket {
    opening: Opening,
    /// By which the log knows it.
    key: u64,
    counts: Arc<Counts>,
    moved: Mutex<tokio::time::Instant>,
    told: AtomicBool,
    /// The app has sent something that was let through.
    talked: AtomicBool,
    /// Ends when the session does, or its run. Holds the keys of those that somebody wants cut now.
    over: tokio::sync::watch::Receiver<std::collections::BTreeSet<u64>>,
    /// It counts as an open connection.
    _open: Arc<()>,
}

impl Opening {
    /// Makes the row, or lets it wait. None: its session has ended meanwhile, or was reset, so nothing may open.
    pub fn open(self, flow: NewFlow) -> Option<Socket> {
        let counts = Arc::<Counts>::default();
        let (key, over) = {
            let mut sessions = self.shared.sessions.lock().ok()?;
            let back = sessions.by_instance_mut(self.session).filter(|s| !s.engine.before_reset(self.started) && s.flows.was_blocked(&flow) && !self.may_talk(&s.engine));
            let row = if let Some(s) = back {
                s.used(self.started);
                Err(flow)
            } else {
                Ok(sessions.record(self.session, flow, self.started)?)
            };
            let s = sessions.by_instance_mut(self.session)?;
            let key = s.flows.opened(row, self.started, counts.clone());
            if let Some(cut) = &self.cut {
                s.engine.waits(cut.arm, true);
            }
            (key, s.sockets.subscribe())
        };
        let open = self.shared.hold();
        Some(Socket { opening: self, key, counts, moved: Mutex::new(tokio::time::Instant::now()), told: AtomicBool::new(false), talked: AtomicBool::new(false), over, _open: open })
    }

    fn may_talk(&self, engine: &Engine) -> bool {
        let asked = Request { host: &self.host, method: WEBSOCKET, path: &self.path, headers: &self.headers, ..Default::default() };
        engine.may_talk(&asked, self.rerouted.then_some(&self.to))
    }

    /// The line that gives leave for all that the app sends there, and for no other path. `Err`: why there is none.
    fn to_allow(&self) -> Result<String, &'static str> {
        let host = if self.rerouted { &self.to.host } else { &self.host };
        // Where a rule sent it, the entry names the server, and the app's `Host` header doesn't matter.
        let headers: Vec<_> = self.headers.iter().filter(|(k, _)| !self.rerouted || k != "host").cloned().collect();
        Engine::to_allow(&Request { host: &self.host, method: WEBSOCKET, path: &self.path, headers: &headers, ..Default::default() }, host)
    }
}

impl Socket {
    /// Carries it to its end. `down` and `up` become the two connections once the answer to the opening is through.
    pub async fn carry<D, U, E, F>(self, down: D, up: U)
    where
        D: Future<Output = Result<Upgraded, E>>,
        U: Future<Output = Result<Upgraded, F>>,
    {
        let (app, server) = match tokio::join!(down, up) {
            (Ok(app), Ok(server)) => (app, server),
            (Err(_), _) => return self.closed(&Closed { up: 0, down: 0, by: By::App, code: None }),
            (_, Err(_)) => return self.closed(&Closed { up: 0, down: 0, by: By::Server, code: None }),
        };
        let mut over = self.over.clone();
        let cut = async {
            let Some(cut) = &self.opening.cut else { return std::future::pending().await };
            tokio::time::sleep(cut.after).await;
            if !self.cuts(cut.arm) {
                std::future::pending::<()>().await;
            }
            Stop::Rule(cut.code)
        };
        let ended = async {
            while over.changed().await.is_ok() {
                if over.borrow().contains(&self.key) {
                    return Stop::Hand;
                }
            }
            Stop::Session
        };
        let stop = async {
            tokio::select! {
                stop = cut => stop,
                stop = ended => stop,
                () = silent(&self.moved, self.opening.shared.config.silence) => Stop::Silence,
            }
        };
        let listens = async {
            tokio::time::sleep_until((self.opening.started + SOON).into()).await;
            if let Ok(mut sessions) = self.opening.shared.sessions.lock()
                && let Some(s) = sessions.by_instance_mut(self.opening.session)
            {
                s.flows.show(self.key); // it never sends, it seems, so it is no try
            }
            std::future::pending().await
        };
        tokio::select! {
            () = crate::ws::relay(app, server, self.opening.to.clone(), &self, stop) => {}
            () = listens => {}
        }
    }

    /// Whether arming `arm` still wants to cut it. That counts for the rule.
    fn cuts(&self, arm: u64) -> bool {
        let o = &self.opening;
        o.shared.sessions.lock().is_ok_and(|mut sessions| sessions.by_instance_mut(o.session).filter(|s| !s.engine.before_reset(o.started)).is_some_and(|s| s.engine.cuts(arm)))
    }

    /// It was blocked, as one like it was before: that one's row says so.
    fn again(&self, sessions: &mut Sessions, talk: Talk) -> bool {
        let o = &self.opening;
        let Some((id, tell)) = sessions.by_instance_mut(o.session).and_then(|s| s.flows.blocked_again(self.key, talk)) else { return false };
        if tell {
            let (shared, session) = (o.shared.clone(), o.session);
            tokio::spawn(async move {
                tokio::time::sleep(SOON).await;
                if let Ok(mut sessions) = shared.sessions.lock()
                    && let Some(s) = sessions.by_instance_mut(session)
                {
                    s.flows.tell(id);
                }
            });
        }
        true
    }
}

impl Keeper for Socket {
    fn may_send(&self, _: &Destination) -> Leave {
        let o = &self.opening;
        let Ok(mut sessions) = o.shared.sessions.lock() else { return Leave::Over };
        let Some(s) = sessions.by_instance_mut(o.session).filter(|s| !s.engine.before_reset(o.started)) else { return Leave::Over };
        if o.may_talk(&s.engine) {
            // Once it is over, only its closing words are asked for.
            s.engine.talked += u64::from(!self.told.load(Relaxed) && !self.talked.swap(true, Relaxed));
            Leave::Yes
        } else {
            Leave::No(format!("zesty blocks what an app sends. To allow it: allow_writes, method {WEBSOCKET}, path {}", o.path))
        }
    }

    fn used(&self) {
        *self.moved.lock().unwrap_or_else(PoisonError::into_inner) = tokio::time::Instant::now();
    }

    fn counts(&self) -> &Counts {
        &self.counts
    }

    fn closed(&self, how: &Closed) {
        if self.told.swap(true, Relaxed) {
            return;
        }
        let o = &self.opening;
        let blocked = how.by == By::Block;
        let to_allow = blocked.then(|| o.to_allow());
        let allow = to_allow.as_ref().map(|line| line.as_ref().map_or_else(|why| why.to_string(), |line| format!("{TO_ALLOW}{line}")));
        let reason = allow.map(|allow| format!("The app's message was not sent anywhere. It is a write, and no allow_writes entry covers what it sends over this WebSocket. The opening did reach the server, and the socket was closed. {allow}"));
        let talk = Talk { up: how.up, down: how.down, closed_by: how.by, code: how.code, tries: None };
        let Ok(mut sessions) = o.shared.sessions.lock() else { return };
        if let Some(cut) = &o.cut
            && let Some(s) = sessions.by_instance_mut(o.session).filter(|s| !s.engine.before_reset(o.started))
        {
            s.engine.waits(cut.arm, false);
        }
        if blocked && self.again(&mut sessions, talk) {
            return;
        }
        if let Some(s) = sessions.by_instance_mut(o.session) {
            s.flows.close_socket(self.key, reason, to_allow.and_then(Result::ok), talk);
        }
    }
}

/// A socket that nobody carried to its end, or not at all: its row must not stay open.
impl Drop for Socket {
    fn drop(&mut self) {
        self.closed(&Closed { up: 0, down: 0, by: By::Daemon, code: None });
    }
}
