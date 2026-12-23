//! What an agent shows a person in zesty Studio. The daemon only passes it on, to the windows that listen now: a window whose
//! person said no doesn't listen. Nothing is kept for later, and nobody learns from here that somebody looked.

use std::convert::Infallible;
use std::time::{Duration, Instant};

use rama::http::Body;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// A person can't follow faster than this.
const APART: Duration = Duration::from_secs(3);
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const SEARCH: usize = 100;

/// A session, and in it one request or a search.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Show {
    pub session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flow: Option<u64>,
    /// Words to find in a path, method, status or outcome.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
}

impl Show {
    pub fn check(&self) -> Result<(), String> {
        match (&self.flow, &self.search) {
            (Some(_), Some(_)) => Err("show a flow or a search, not both".into()),
            (_, Some(s)) if s.trim().is_empty() || s.chars().count() > SEARCH || s.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) => Err(format!("search is 1 to {SEARCH} characters on one line")),
            _ => Ok(()),
        }
    }
}

/// The `show` event of `/v1/show/stream`.
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct ShowEvent {
    #[serde(flatten)]
    pub show: Show,
    /// When that session started, as its own `started_ms`: one made later under the same name counts its flows from 1 again.
    pub started_ms: u64,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct ShowReply {
    /// How many listened to the stream and were sent it.
    pub listening: usize,
    /// What that means, in words.
    pub note: String,
}

/// The newest thing shown, and those who listen.
#[derive(Default)]
pub struct Shown(watch::Sender<Option<(Instant, ShowEvent)>>);

impl Shown {
    /// Pass `show` on. None: too soon after the last one.
    pub fn send(&self, show: ShowEvent, now: Instant) -> Option<ShowReply> {
        let listening = self.0.receiver_count();
        if listening == 0 {
            return Some(ShowReply { listening, note: "nothing was shown: no zesty Studio window listens. Ask the person to open zesty Studio, or to tick \"Agents may show things here\" at its foot, or say it in your own words".into() });
        }
        let sent = self.0.send_if_modified(|last| {
            let soon = last.as_ref().is_some_and(|(at, _)| now.saturating_duration_since(*at) < APART);
            if !soon {
                *last = Some((now, show));
            }
            !soon
        });
        sent.then(|| ShowReply { listening, note: "sent. A window that is in use only offers it, so this doesn't mean that anybody saw it: tell the person too".into() })
    }

    /// Everything shown from now on, as events. Dropping the body (a window that closed) ends it.
    pub fn events(&self) -> Body {
        Body::from_stream(futures_util::stream::unfold(self.0.subscribe(), |mut shown| async move {
            let text = match tokio::time::timeout(KEEP_ALIVE, shown.changed()).await {
                Ok(Ok(())) => format!("event: show\ndata: {}\n\n", serde_json::json!(shown.borrow_and_update().as_ref().map(|(_, s)| s))),
                Ok(Err(_)) => return None,
                Err(_) => ": keep-alive\n\n".into(),
            };
            Some((Ok::<_, Infallible>(text), shown))
        }))
    }
}
