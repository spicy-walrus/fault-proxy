//! A session's flows as they happen: reads `flows/stream`, connects again when it breaks, and prints for `flows --follow`.

use std::io::{ErrorKind, Write};
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde::Deserialize as _;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

use crate::client::Client;
use crate::flows::{Flow, FlowFilter};
use crate::network::Kind;

/// The daemon sends a comment every 15 seconds, so this much silence is a lost connection.
pub const SILENCE: Duration = Duration::from_secs(40);
pub const RETRY: Duration = Duration::from_secs(1);

/// The daemon's own events (`flows`, `reset`, `gap`, `end`), and `open`, `lost` (trying again), `missing` (no such
/// session) and `refused` (another secret), which have no data.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct Event {
    pub event: String,
    pub data: Value,
}

/// The path of a session's stream.
pub fn flows(session: &str) -> String {
    format!("/v1/sessions/{session}/flows/stream")
}

/// Pass the events of the stream at `path` on until it ends, its session is gone or nobody listens (`send` says no). A lost
/// connection is opened again after `retry`, from the last event received, and so is a refused one: `client` is asked each
/// time, as the secret may be another by then.
pub async fn relay(client: impl Fn() -> Client, path: &str, mut send: impl FnMut(Event) -> bool, silence: Duration, retry: Duration) {
    let own = |event: &str| Event { event: event.into(), data: Value::Null };
    let mut last = None;
    loop {
        match tokio::time::timeout(silence, client().stream(path, last)).await {
            Ok(Ok((404, body))) => {
                // Only in zesty's own words: another program may have its address by now. An older one has no such route.
                let mut said = String::new();
                let _ = tokio::time::timeout(silence, body.take(4096).read_to_string(&mut said)).await;
                if ["no session ", "no route "].iter().any(|own| said.contains(own)) {
                    send(own("missing"));
                    return;
                }
            }
            Ok(Ok((401, _))) => {
                if !send(own("refused")) {
                    return;
                }
            }
            Ok(Ok((200, mut body))) => {
                if !send(own("open")) {
                    return;
                }
                let (mut line, mut id, mut event, mut data) = (String::new(), None, String::new(), Value::Null);
                // A line cut short has no line break: its event never got here whole, and is sent again.
                while let Ok(Ok(_)) = tokio::time::timeout(silence, body.read_line(&mut line)).await
                    && let Some(text) = line.strip_suffix('\n')
                {
                    match text.split_once(": ") {
                        Some(("event", v)) => event = v.into(),
                        Some(("id", v)) => id = v.parse().ok(),
                        Some(("data", v)) => data = serde_json::from_str(v).unwrap_or_default(),
                        None if text.is_empty() && !event.is_empty() => {
                            let ended = event == "end";
                            if !send(Event { event: std::mem::take(&mut event), data: data.take() }) || ended {
                                return;
                            }
                            last = id.take().or(last);
                        }
                        _ => {}
                    }
                    line.clear();
                }
            }
            _ => {}
        }
        if !send(own("lost")) {
            return;
        }
        tokio::time::sleep(retry).await;
    }
}

/// Print the matching flows on `out`, one line each, until the session ends or nobody reads `out`. What else happened goes
/// to `notes`, or with `json` onto a line of its own between the flows.
pub async fn print(client: &Client, session: &str, filter: FlowFilter, json: bool, out: impl Write, notes: impl Write) -> Result<()> {
    let mut printer = Printer { session, filter, json, out, notes, opened: false, lost: false };
    let mut result = Ok(());
    let send = |e: Event| {
        result = printer.event(&e);
        result.is_ok()
    };
    relay(|| client.clone(), &flows(session), send, SILENCE, RETRY).await;
    match result {
        Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == ErrorKind::BrokenPipe) => Ok(()),
        other => other,
    }
}

struct Printer<'a, O, N> {
    session: &'a str,
    filter: FlowFilter,
    json: bool,
    out: O,
    notes: N,
    opened: bool,
    /// The connection is lost, and that was said.
    lost: bool,
}

impl<O: Write, N: Write> Printer<'_, O, N> {
    fn event(&mut self, e: &Event) -> Result<()> {
        match e.event.as_str() {
            "flows" => {
                for row in e.data["flows"].as_array().into_iter().flatten() {
                    let flow = Flow::deserialize(row).map_err(|e| anyhow!("the daemon sent a flow this version can't read ({e})"))?;
                    if self.filter.matches(&flow) {
                        if self.json { writeln!(self.out, "{row}")? } else { writeln!(self.out, "{}", line(&flow))? }
                    }
                }
            }
            "reset" => {
                self.filter.since = None; // an id of the rows that are gone: a new session counts from 1
                self.between("reset", "the session was reset or replaced: what follows is a new run")?;
            }
            "gap" => self.between("gap", "some requests are missing here: they were dropped before they could be read")?,
            "end" => self.between("end", "the session ended")?,
            "missing" if self.opened => return Err(anyhow!("session {} is gone: it ended, or the daemon restarted, while the connection was lost", self.session)),
            "missing" => return Err(anyhow!("no session {}", self.session)),
            "refused" => return Err(anyhow!("the daemon no longer accepts this secret")),
            "lost" if !self.lost => {
                self.lost = true;
                self.note("lost the connection to the daemon, trying again");
            }
            "open" => {
                self.opened = true;
                if std::mem::take(&mut self.lost) {
                    self.note("connected again");
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn between(&mut self, event: &str, text: &str) -> std::io::Result<()> {
        if self.json {
            return writeln!(self.out, "{}", json!({"event": event}));
        }
        self.note(text);
        Ok(())
    }

    fn note(&mut self, text: &str) {
        let _ = writeln!(self.notes, "({text})"); // nobody reads the notes: the flows still count
    }
}

/// Id, outcome, method, status, time taken, address, and whether the phone's line was bad on purpose. That word is seldom there, so it has
/// no place of its own.
pub fn line(f: &Flow) -> String {
    let status = f.status.map_or("-".into(), |s| s.to_string());
    let port = f.port.map(|p| format!(":{p}")).unwrap_or_default();
    let bad = match f.network {
        None => "",
        Some(Kind::Slow) => "  (slow line)",
        Some(Kind::Lift) => "  (line stopped, as in a lift)",
    };
    let text = format!("{:>5}  {:<20} {:<7} {status:>3} {:>7} ms  {}{port}{}{bad}", f.id, f.outcome, f.method.as_deref().unwrap_or("-"), f.duration_ms, f.host, f.path.as_deref().unwrap_or_default());
    // What an app sent must not steer the terminal.
    crate::log::tame(&text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use tokio::io::AsyncWriteExt as _;

    use super::*;

    /// Stand-in streams, one per connection; then what was passed on, and each request's Last-Event-ID.
    async fn relayed(replies: Vec<&'static str>, wanted: usize) -> (Vec<String>, Vec<Option<String>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = Client::new(listener.local_addr().unwrap(), "x".into());
        let server = tokio::spawn(async move {
            let mut asked = Vec::new();
            for reply in replies {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut request = [0; 1024];
                let n = sock.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..n]).into_owned();
                assert!(request.starts_with("GET /v1/sessions/phone/flows/stream HTTP/1.0\r\n"), "{request}");
                asked.push(request.lines().find_map(|l| l.strip_prefix("Last-Event-ID: ").map(str::to_string)));
                sock.write_all(reply.as_bytes()).await.unwrap();
                if reply.ends_with(": silent\n\n") {
                    let _ = sock.read(&mut [0; 1]).await; // until the reader gives up on it
                }
            }
            asked
        });
        let mut told = Vec::new();
        let send = |e: Event| {
            told.push(if e.data.is_null() { e.event } else { format!("{} {}", e.event, e.data) });
            told.len() < wanted
        };
        tokio::time::timeout(Duration::from_secs(5), relay(|| client.clone(), &flows("phone"), send, Duration::from_millis(300), Duration::from_millis(10))).await.expect("it stops");
        (told, tokio::time::timeout(Duration::from_secs(5), server).await.expect("it asks for every reply").unwrap())
    }

    #[tokio::test]
    async fn events_are_passed_on_until_the_session_ends() {
        let (told, asked) = relayed(vec!["HTTP/1.0 200 OK\r\n\r\nevent: gap\ndata: {}\n\n: still here\n\nevent: flows\nid: 7\ndata: {\"flows\":[1]}\n\nevent: end\ndata: {}\n\nevent: gap\ndata: {}\n\n"], 99).await;
        assert_eq!(told, ["open", "gap {}", r#"flows {"flows":[1]}"#, "end {}"]);
        assert_eq!(asked, [None]);
    }

    #[tokio::test]
    async fn a_lost_stream_resumes_after_the_last_whole_event() {
        let (told, asked) = relayed(
            vec![
                "HTTP/1.0 200 OK\r\n\r\nevent: flows\nid: 7\ndata: 1\n\nevent: gap\ndata: {}\n\nevent: flows\nid: 8\ndata: 2",
                "HTTP/1.0 503 Busy\r\n\r\n",
                "HTTP/1.0 200 OK\r\n\r\n: silent\n\n",
                "HTTP/1.0 404 Not Found\r\n\r\n{\"detail\":\"no session phone\"}",
            ],
            99,
        )
        .await;
        assert_eq!(told, ["open", "flows 1", "gap {}", "lost", "lost", "open", "lost", "missing"]);
        assert_eq!(asked, [None, Some("7".into()), Some("7".into()), Some("7".into())]);
    }

    #[tokio::test]
    async fn whoever_reads_decides_whether_a_refused_secret_is_the_end() {
        let (told, asked) = relayed(vec!["HTTP/1.0 200 OK\r\n\r\nevent: gap\ndata: {}\n\n", "HTTP/1.0 401 Unauthorized\r\n\r\n"], 4).await;
        assert_eq!((told, asked.len()), (vec!["open".into(), "gap {}".into(), "lost".into(), "refused".into()], 2));
        let (told, _) = relayed(vec!["HTTP/1.0 401 Unauthorized\r\n\r\n", "HTTP/1.0 404 Not Found\r\n\r\nsomebody else's", "HTTP/1.0 404 Not Found\r\n\r\n{\"detail\":\"no session phone\"}"], 99).await;
        assert_eq!(told, ["refused", "lost", "lost", "missing"]);
    }

    #[tokio::test]
    async fn it_stops_when_nobody_listens() {
        let stream = "HTTP/1.0 200 OK\r\n\r\nevent: gap\ndata: {}\n\nevent: gap\ndata: {}\n\n";
        assert_eq!(relayed(vec![stream], 1).await.0, ["open"]);
        assert_eq!(relayed(vec![stream], 2).await.0, ["open", "gap {}"]);
        assert_eq!(relayed(vec!["HTTP/1.0 503 Busy\r\n\r\n"], 1).await.0, ["lost"]);
    }

    /// What is printed (flows, notes) for these events, and the error that ended it.
    fn printed(filter: &str, json: bool, events: &[(&str, Value)]) -> (String, String, Option<String>) {
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        let mut p = Printer { session: "phone", filter: FlowFilter::from_query(filter).unwrap(), json, out: &mut out, notes: &mut notes, opened: false, lost: false };
        let failed = events.iter().find_map(|(event, data)| p.event(&Event { event: (*event).into(), data: data.clone() }).err());
        (String::from_utf8(out).unwrap(), String::from_utf8(notes).unwrap(), failed.map(|e| e.to_string()))
    }

    fn row(id: u64, status: u16) -> Value {
        json!({"id": id, "at_ms": 5, "host": "api.example.com", "method": "GET", "path": "/v1/bills", "status": status, "outcome": "served", "rule": "r", "duration_ms": 12, "from_a_newer_daemon": 1})
    }

    #[test]
    fn a_line_has_straight_columns_and_cannot_steer_the_terminal() {
        let tunnel = json!({"id": 12345, "at_ms": 5, "host": "h\u{1b}[2J", "port": 8443, "method": null, "path": null, "status": null, "outcome": "failed:reset", "rule": null, "duration_ms": 61000});
        let other = json!({"id": 8, "at_ms": 5, "host": "h", "method": "GET", "path": "/caf\u{e9}\u{9b}2J\n", "status": 200, "outcome": "forwarded", "rule": null, "duration_ms": 3});
        assert_eq!(
            printed("", false, &[("flows", json!({"flows": [row(7, 503), tunnel, other]}))]).0,
            "    7  served               GET     503      12 ms  api.example.com/v1/bills\n\
             12345  failed:reset         -         -   61000 ms  h\\u{1b}[2J:8443\n    \
             8  forwarded            GET     200       3 ms  h/caf\u{e9}\\u{9b}2J\\u{a}\n"
        );
    }

    #[test]
    fn a_bad_line_is_a_word_at_the_end() {
        let on = |line: &str| { let mut r = row(7, 200); r["network"] = json!(line); r };
        let (out, ..) = printed("", false, &[("flows", json!({"flows": [row(6, 200), on("slow"), on("lift")]}))]);
        assert_eq!(out.lines().map(|l| l.split("/v1/bills").nth(1).unwrap()).collect::<Vec<_>>(), ["", "  (slow line)", "  (line stopped, as in a lift)"]);
    }

    #[test]
    fn json_lines_are_the_flows_as_sent_with_the_rest_between_them() {
        let events = [("open", Value::Null), ("gap", json!({})), ("flows", json!({"flows": [row(1, 200), row(2, 503)]})), ("reset", json!({})), ("lost", Value::Null), ("open", Value::Null), ("end", json!({}))];
        let (out, notes, failed) = printed("status=503", true, &events);
        assert_eq!(out, format!("{{\"event\":\"gap\"}}\n{}\n{{\"event\":\"reset\"}}\n{{\"event\":\"end\"}}\n", row(2, 503)));
        assert_eq!((notes.as_str(), failed), ("(lost the connection to the daemon, trying again)\n(connected again)\n", None));
        let (out, notes, _) = printed("status=503", false, &events);
        assert_eq!(out.lines().count(), 1, "{out}");
        assert_eq!(notes.lines().count(), 5, "{notes}");
        assert!(notes.starts_with("(some requests are missing here") && notes.ends_with("(the session ended)\n"), "{notes}");
    }

    #[test]
    fn since_counts_only_until_the_ids_start_again() {
        let flows = |id| ("flows", json!({"flows": [row(id, 200)]}));
        let ids = |events: &[(&str, Value)]| printed("since=5", true, events).0.lines().filter_map(|l| serde_json::from_str::<Value>(l).unwrap()["id"].as_u64()).collect::<Vec<_>>();
        assert_eq!(ids(&[flows(5), flows(6), ("reset", json!({})), flows(1)]), [6, 1]);
    }

    #[test]
    fn a_lost_connection_is_said_once_and_a_session_gone_is_an_error() {
        let own = |event| (event, Value::Null);
        assert_eq!(printed("", false, &[own("open"), own("lost"), own("lost"), own("open"), own("lost")]).1.matches("(lost").count(), 2);
        assert_eq!(printed("", false, &[own("missing")]).2.unwrap(), "no session phone");
        assert!(printed("", false, &[own("open"), own("lost"), own("missing")]).2.unwrap().contains("phone is gone"));
        assert_eq!(printed("", false, &[own("open"), own("lost"), own("refused")]).2.unwrap(), "the daemon no longer accepts this secret");
        assert!(printed("", false, &[("flows", json!({"flows": [{"id": "x"}]}))]).2.unwrap().contains("can't read"));
    }
}
