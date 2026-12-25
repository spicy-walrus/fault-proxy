//! "Is that zesty?": the last request that zesty answered, changed, slowed or stopped, or an app that hung up on it, for the menu bar.

use std::collections::BTreeMap;
use std::time::Duration;

use fault_proxy::client::Client;
use fault_proxy::har::share_path;
use serde_json::Value;

/// The newest requests of a session that are looked at.
const PAGE: usize = 100;

#[derive(Clone, Debug, PartialEq)]
#[cfg_attr(test, derive(serde::Deserialize))]
pub struct Did {
    /// In milliseconds since 1970.
    pub at: u64,
    pub session: String,
    pub started: u64,
    pub flow: u64,
    /// "GET /v1/bills got a 503 from zesty"
    what: String,
}

/// zesty's doing, as the window's filter "zesty did it" has it (`byZesty` in list.ts).
fn by_zesty(outcome: &str) -> bool {
    ["served", "answer-failed", "rewritten", "rewrite-failed", "rerouted", "throttled", "blocked", "refused", "failed:"].iter().any(|o| outcome.starts_with(o))
}

fn did(flow: &Value) -> Option<String> {
    let (method, path, outcome) = (flow["method"].as_str()?, flow["path"].as_str()?, flow["outcome"].as_str()?);
    let what = match (outcome, flow["status"].as_u64()) {
        ("blocked", _) => "was blocked by zesty".into(),
        ("rewritten", _) => "got an answer that zesty changed".into(),
        ("rerouted", _) => "was sent elsewhere by zesty".into(),
        (o, _) if o.starts_with("throttled") => "was slowed by zesty".into(),
        // A status here is the server's: the answer had begun when a rule cut it.
        (o, _) if o.starts_with("failed:") => "was broken off by zesty".into(),
        (o, None) if by_zesty(o) => "got no answer, by zesty".into(),
        (o, Some(status)) if by_zesty(o) => format!("got a {status} from zesty"),
        _ => return None,
    };
    let path = share_path(path);
    let short = if path.chars().count() > 40 { format!("{}…", path.chars().take(39).collect::<String>()) } else { path };
    Some(format!("{method} {short} {what}"))
}

/// What was found in one session, as of these counts.
struct Page {
    key: String,
    did: Option<Did>,
    /// When zesty last served something in it, and last blocked something.
    newest: [u64; 2],
    looked_at: usize,
}

/// The newest of each session. One is asked only when its requests have moved: they have just kept it from expiring anyway.
#[derive(Default)]
pub struct Last(BTreeMap<String, Page>);

impl Last {
    /// When zesty last served something in any session, and last blocked something.
    pub fn newest(&self) -> [u64; 2] {
        [0, 1].map(|n| self.0.values().map(|p| p.newest[n]).max().unwrap_or(0))
    }

    /// The newest of all, and how many requests were looked at. None: a session didn't answer, so nobody can say.
    pub async fn look(&mut self, client: &Client, sessions: &[Value], limit: Duration) -> Option<(Option<Did>, usize)> {
        let (mut now, mut known, mut asks) = (BTreeMap::new(), true, Vec::new());
        for s in sessions {
            let (Some(name), Some(started)) = (s["name"].as_str(), s["started_ms"].as_u64()) else { continue };
            if s["flows"].as_u64().unwrap_or(0) == 0 {
                continue;
            }
            let key = format!("{} {} {started}", s["flows"], s["flows_rev"]);
            if let Some(page) = self.0.remove(name).filter(|p| p.key == key) {
                now.insert(name.to_string(), page);
                continue;
            }
            let (client, path) = (client.clone(), format!("/v1/sessions/{name}/flows?limit={PAGE}"));
            asks.push(((name.to_string(), key, started), async move { crate::ask(&client, "GET", &path, None).await }));
        }
        for ((name, key, started), got) in crate::icon::each(limit, asks).await {
            match got {
                Ok((200, list)) => {
                    let read: Vec<&Value> = list["flows"].as_array().into_iter().flatten().filter(|f| f["path"].is_string()).collect();
                    let did = read.iter().filter_map(|f| Some(Did { at: started + f["at_ms"].as_u64()?, session: name.clone(), started, flow: f["id"].as_u64()?, what: did(f)? })).max_by_key(|d| (d.at, d.flow)); // not the first: a row that goes on keeps its place and gets a new time
                    now.insert(name, Page { key, did, newest: [false, true].map(|blocked| read.iter().filter(|f| f["outcome"].as_str().is_some_and(|o| by_zesty(o) && (o == "blocked") == blocked)).filter_map(|f| f["at_ms"].as_u64()).max().map_or(0, |at| started + at)), looked_at: read.len() });
                }
                Ok((404, _)) => {}
                _ => known = false,
            }
        }
        self.0 = now;
        known.then(|| (self.0.values().filter_map(|p| p.did.clone()).max_by_key(|d| d.at), self.0.values().map(|p| p.looked_at).sum()))
    }
}

/// An app that connected and left before zesty could read anything: `handshake_failed` of the devices, the newest one.
#[derive(Clone, Debug, PartialEq)]
pub struct HungUp {
    pub at: u64,
    host: String,
}

/// From the devices as the page gets them (`place`): `hung` is there only if nothing was read since.
pub fn hung_up(places: &[Value], now: u64) -> Option<HungUp> {
    places.iter().filter_map(|p| Some(HungUp { at: now.saturating_sub(p["hung"]["ms"].as_u64()?), host: p["hung"]["host"].as_str()?.into() })).max_by_key(|h| h.at)
}

/// How long ago, roughly: a line in a menu needn't change each second.
fn ago(at: u64, now: u64) -> String {
    let minutes = now.saturating_sub(at) / 60_000;
    match minutes {
        0 => "just now".into(),
        1..60 => format!("{minutes} min ago"),
        60..1440 => format!("{} h ago", minutes / 60),
        1440..2880 => "yesterday".into(),
        _ => format!("{} days ago", minutes / 1440),
    }
}

/// The lines for the menu: what happened, with the request to open if there is one. `device`: what the session is called.
pub fn say(last: Option<&(Option<Did>, usize)>, hung: Option<&HungUp>, now: u64, device: impl Fn(&str) -> String) -> Vec<(String, Option<Did>)> {
    let Some((did, looked_at)) = last else { return vec![("zesty didn’t say what it did last".into(), None)] };
    let mut lines = Vec::new();
    if let Some(h) = hung.filter(|h| did.as_ref().is_none_or(|d| h.at > d.at)) {
        lines.push((format!("An app hung up on zesty: {}, {}", h.host, ago(h.at, now)), None));
    }
    match did {
        Some(d) => lines.push((format!("{}: {}, {}", device(&d.session), d.what, ago(d.at, now)), Some(d.clone()))),
        // Only what is counted: an app that doesn't trust the certificate, plain http and QUIC leave no such request.
        // And only where it looked: an older one of a busy session may be newer than all of a quiet one.
        None if *looked_at > 0 => lines.push((format!("No answer from zesty and no block in the {looked_at} {} looked at, at most {PAGE} of each session", if *looked_at == 1 { "request" } else { "requests" }), None)),
        None => {}
    }
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{answered, asked};

    const MIN: u64 = 60_000;

    fn flow(id: u64, at: u64, outcome: &str, status: Option<u64>) -> Value {
        json!({"id": id, "at_ms": at, "method": "GET", "path": "/customers/483920/bills", "outcome": outcome, "status": status})
    }

    #[test]
    fn it_says_what_zesty_did_and_leaves_ids_out() {
        for (outcome, status, says) in [
            ("served", Some(503), Some("got a 503 from zesty")),
            ("blocked", Some(403), Some("was blocked by zesty")),
            ("rewritten", Some(200), Some("got an answer that zesty changed")),
            ("throttled-pending", None, Some("was slowed by zesty")),
            ("failed:reset", None, Some("was broken off by zesty")),
            ("failed:truncate", Some(200), Some("was broken off by zesty")),
            ("rerouted", Some(200), Some("was sent elsewhere by zesty")),
            ("forwarded", Some(500), None),
            ("upstream-error", Some(502), None),
            ("abandoned", None, None),
        ] {
            assert_eq!(did(&flow(1, 0, outcome, status)), says.map(|s| format!("GET /customers/{{id}}/bills {s}")), "{outcome}");
        }
        assert_eq!(did(&json!({"outcome": "blocked"})), None, "a connection that was never read");
        let long = did(&json!({"method": "GET", "path": format!("/{}", "word".repeat(30)), "outcome": "blocked"})).unwrap();
        assert_eq!(long, format!("GET /{}wo… was blocked by zesty", "word".repeat(9)), "40 characters of it");
    }

    #[test]
    fn a_session_is_asked_only_when_its_requests_have_moved() {
        // The older row has the newer time: an app that was blocked and came back stays one row.
        let a = vec![flow(3, 15, "served", Some(503)), flow(2, 30, "forwarded", Some(200)), flow(1, 20, "blocked", Some(403))];
        let replies = vec![(200, json!({"flows": a})), (200, json!({"flows": [flow(3, 40, "served", Some(503)), flow(2, 30, "forwarded", Some(200)), flow(1, 20, "blocked", Some(403))]})), (200, json!({"flows": [flow(9, 5, "blocked", Some(403))]})), (500, json!({}))];
        let ((), requests) = answered(replies, async |client| {
            let (mut last, mut newest) = (Last::default(), Vec::new());
            let mut look = async |sessions: &[(&str, u64, u64, u64)]| {
                let list: Vec<Value> = sessions.iter().map(|(name, started, flows, rev)| json!({"name": name, "started_ms": started, "flows": flows, "flows_rev": rev})).collect();
                let got = last.look(&client, &list, Duration::from_secs(5)).await.map(|(did, n)| (did.map(|d| (d.session, d.at, d.flow)), n));
                newest.push(last.newest());
                got
            };
            let first = Some((Some(("a".into(), 120, 1)), 3));
            assert_eq!(look(&[("a", 100, 3, 1), ("idle", 100, 0, 1)]).await, first, "the newest that zesty did, by the clock of the day and not by its row");
            assert_eq!(look(&[("a", 100, 3, 1)]).await, first, "not asked again");
            assert_eq!(look(&[("a", 100, 3, 2)]).await, Some((Some(("a".into(), 140, 3)), 3)), "no request more, but one of them is newer");
            assert_eq!(look(&[("a", 100, 3, 2), ("b", 200, 1, 1)]).await, Some((Some(("b".into(), 205, 9)), 4)), "the newest of all sessions");
            assert_eq!(look(&[("a", 100, 4, 3), ("b", 200, 1, 1)]).await, None, "one didn't answer: nobody can say which is the last");
            assert_eq!(newest, [[115, 120], [115, 120], [140, 120], [140, 205], [0, 205]], "when it last served, and last blocked");
        });
        assert_eq!(asked(&requests), ["a", "a", "b", "a"].map(|s| format!("GET /v1/sessions/{s}/flows?limit=100")));
    }

    #[test]
    fn without_such_a_request_it_says_only_what_is_counted() {
        let texts = |last, hung: Option<&HungUp>| say(last, hung, 100 * MIN, |s| s.to_uppercase()).into_iter().map(|(t, _)| t).collect::<Vec<_>>();
        assert_eq!(texts(Some(&(None, 214)), None), ["No answer from zesty and no block in the 214 requests looked at, at most 100 of each session"]);
        assert!(texts(Some(&(None, 0)), None).is_empty());
        assert_eq!(texts(None, None), ["zesty didn’t say what it did last"]);
        let did = Did { at: 98 * MIN, session: "phone".into(), started: 1, flow: 7, what: "GET /a was blocked by zesty".into() };
        let known = (Some(did), 3);
        assert_eq!(texts(Some(&known), Some(&HungUp { at: 97 * MIN, host: "a.test".into() })), ["PHONE: GET /a was blocked by zesty, 2 min ago"], "an older one is no news");
        assert_eq!(texts(Some(&known), Some(&HungUp { at: 99 * MIN, host: "a.test".into() })), ["An app hung up on zesty: a.test, 1 min ago", "PHONE: GET /a was blocked by zesty, 2 min ago"]);
    }

    #[test]
    fn the_newest_app_that_hung_up() {
        let places = [json!({"hung": {"host": "old.test", "ms": 9000}}), json!({"hung": null}), json!({"hung": {"host": "new.test", "ms": 1000}})];
        assert_eq!(hung_up(&places, 10_000), Some(HungUp { at: 9000, host: "new.test".into() }));
        assert_eq!(hung_up(&places[1..2], 10_000), None);
    }

    #[test]
    fn how_long_ago() {
        for (minutes, says) in [(0, "just now"), (59, "59 min ago"), (60, "1 h ago"), (1439, "23 h ago"), (1440, "yesterday"), (2880, "2 days ago")] {
            assert_eq!(ago(1, minutes * MIN + 2), says);
        }
        assert_eq!(ago(5, 1), "just now", "a clock that was set back");
    }
}
