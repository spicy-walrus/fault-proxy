//! zesty Studio: a window that finds the fault-proxy daemon and shows one session's flows as they happen. The control
//! secret stays on this side: the page gets a `Daemon` and the stream's events, never an error as the daemon wrote it.

use std::sync::Mutex;
use std::time::Duration;

use fault_proxy::client::{Client, DEFAULT_CONTROL, config_dir};
use serde_json::Value;
use tauri::ipc::Channel;
use tokio::io::AsyncBufReadExt as _;

/// What the page shows. App.svelte has the same type.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Daemon {
    Connected { address: String, version: String, proxy: String, sessions: Vec<String> },
    /// Nothing listens there.
    Missing { address: String },
    /// Something listens, but it refused our secret or (`secret: false`) gave no answer a daemon would.
    Refused { address: String, secret: bool },
    /// It can't stream flows, which the app is built on.
    Old { address: String, version: String },
}

fn client() -> Client {
    // Without a secret to read, ask anyway: whether a daemon is there is what the window has to say.
    Client::from_env(&config_dir()).unwrap_or_else(|_| Client::new(DEFAULT_CONTROL.parse().expect("a valid address"), String::new()))
}

#[tauri::command]
async fn daemon() -> Daemon {
    find(&client(), Duration::from_secs(5)).await
}

/// What the page is told about the session it watches: the daemon's own events (`flows`, `reset`, `gap`, `end`), and
/// `open`, `lost` (trying again) and `missing` (no such session), which have no data.
#[derive(serde::Serialize, Clone, Debug, PartialEq)]
struct Event {
    event: String,
    data: Value,
}

/// The one stream there is. An open one keeps its session from expiring, so a new one ends the last.
#[derive(Default)]
struct Watching(Mutex<Option<tauri::async_runtime::JoinHandle<()>>>);

#[tauri::command]
fn watch(session: String, to: Channel<Event>, watching: tauri::State<'_, Watching>) -> Result<(), String> {
    fault_proxy::sessions::check_name(&session)?;
    let mut current = watching.0.lock().map_err(|e| e.to_string())?;
    if let Some(last) = current.take() {
        last.abort();
    }
    // The daemon sends a comment every 15 seconds, so 40 of silence is a lost connection.
    *current = Some(tauri::async_runtime::spawn(async move { relay(&client(), &session, |e| to.send(e).is_ok(), Duration::from_secs(40), Duration::from_secs(1)).await }));
    Ok(())
}

/// Pass a session's events on until it ends, the session is gone or nobody listens (`send` says no). A lost
/// connection is opened again after `retry`, from the last event received.
async fn relay(client: &Client, session: &str, send: impl Fn(Event) -> bool, silence: Duration, retry: Duration) {
    let path = format!("/v1/sessions/{session}/flows/stream");
    let own = |event: &str| send(Event { event: event.into(), data: Value::Null });
    let mut last = None;
    loop {
        match tokio::time::timeout(silence, client.stream(&path, last)).await {
            Ok(Ok((404, _))) => {
                own("missing");
                return;
            }
            Ok(Ok((200, mut body))) => {
                if !own("open") {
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
        if !own("lost") {
            return;
        }
        tokio::time::sleep(retry).await;
    }
}

async fn find(client: &Client, limit: Duration) -> Daemon {
    let address = client.addr.to_string();
    let (status, health) = match tokio::time::timeout(limit, client.call("GET", "/v1/health", None)).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(e)) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) => return Daemon::Missing { address },
        _ => return Daemon::Refused { address, secret: false },
    };
    let text = |key: &str| health[key].as_str().map(str::to_string);
    let list = |key: &str| health[key].as_array().map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>());
    match (status, text("version"), text("proxy"), list("sessions")) {
        (401, ..) => Daemon::Refused { address, secret: true },
        (200, Some(version), Some(proxy), Some(sessions)) => {
            if list("features").is_some_and(|f| f.iter().any(|f| f == "flow_stream")) {
                Daemon::Connected { address, version, proxy, sessions }
            } else {
                Daemon::Old { address, version }
            }
        }
        _ => Daemon::Refused { address, secret: false },
    }
}

fn main() {
    tauri::Builder::default().manage(Watching::default()).invoke_handler(tauri::generate_handler![daemon, watch]).run(tauri::generate_context!()).expect("zesty Studio could not start");
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{SocketAddr, TcpListener};

    use super::*;

    const SECRET: &str = "the-control-secret";

    /// A stand-in daemon that gives one reply (none: it reads the request and stays silent), then what `find` made of it.
    fn found(reply: Option<(u16, Value)>) -> (Daemon, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            let n = sock.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..n]).into_owned();
            match reply {
                Some((status, body)) => {
                    let body = body.to_string();
                    write!(sock, "HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
                }
                None => drop(sock.read(&mut [0; 1])), // until the app gives up
            }
            request
        });
        let daemon = ask(addr);
        (daemon, server.join().unwrap())
    }

    fn ask(addr: SocketAddr) -> Daemon {
        tauri::async_runtime::block_on(find(&Client::new(addr, SECRET.into()), Duration::from_millis(500)))
    }

    /// A health reply that also repeats the secret, as nothing should.
    fn health(features: &[&str]) -> Value {
        serde_json::json!({"version": "9.9.9", "proxy": "127.0.0.1:8899", "sessions": ["default", "phone"], "features": features, "echo": SECRET})
    }

    #[test]
    fn a_daemon_that_streams_flows_is_connected() {
        let (daemon, request) = found(Some((200, health(&["har_share", "flow_stream"]))));
        assert!(matches!(&daemon, Daemon::Connected { version, proxy, sessions, .. } if version == "9.9.9" && proxy == "127.0.0.1:8899" && sessions == &["default", "phone"]), "{daemon:?}");
        assert!(request.starts_with("GET /v1/health ") && request.contains(SECRET), "{request}");
    }

    #[test]
    fn one_that_cannot_is_old() {
        assert!(matches!(found(Some((200, health(&["har_share"])))).0, Daemon::Old { version, .. } if version == "9.9.9"));
        let mut before_features = health(&[]);
        before_features.as_object_mut().unwrap().remove("features");
        assert!(matches!(found(Some((200, before_features))).0, Daemon::Old { .. }));
    }

    #[test]
    fn nothing_listening_is_missing() {
        let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap(); // closed again
        assert_eq!(ask(addr), Daemon::Missing { address: addr.to_string() });
    }

    #[test]
    fn a_wrong_secret_is_told_apart_from_another_program() {
        assert!(matches!(found(Some((401, Value::Null))).0, Daemon::Refused { secret: true, .. }));
        for other in [Some((404, health(&["flow_stream"]))), Some((200, serde_json::json!("hello"))), None] {
            assert!(matches!(found(other).0, Daemon::Refused { secret: false, .. }));
        }
    }

    #[test]
    fn a_program_that_hangs_up_is_not_taken_for_no_daemon() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || drop(listener.accept().unwrap()));
        assert_eq!(ask(addr), Daemon::Refused { address: addr.to_string(), secret: false });
        server.join().unwrap();
    }

    #[test]
    fn the_page_never_gets_the_secret() {
        for reply in [(200, health(&["flow_stream"])), (200, health(&[])), (401, serde_json::json!({"detail": SECRET})), (500, serde_json::json!({"detail": SECRET}))] {
            let (daemon, request) = found(Some(reply));
            assert!(request.contains(SECRET), "the stand-in never saw it, so this proves nothing");
            let page = serde_json::to_string(&daemon).unwrap();
            assert!(!page.contains(SECRET), "{page}");
        }
    }

    /// Stand-in streams, one per connection; then what the page was told, and each request's Last-Event-ID.
    fn relayed(replies: Vec<&'static str>, wanted: usize) -> (Vec<String>, Vec<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for reply in replies {
                let (mut sock, _) = listener.accept().unwrap();
                let mut request = [0; 1024];
                let n = sock.read(&mut request).unwrap();
                asked.push(String::from_utf8_lossy(&request[..n]).lines().find_map(|l| l.strip_prefix("Last-Event-ID: ").map(str::to_string)));
                sock.write_all(reply.as_bytes()).unwrap();
                if reply.ends_with(": silent\n\n") {
                    drop(sock.read(&mut [0; 1])); // until the app gives up on it
                }
            }
            asked
        });
        let told = Mutex::new(Vec::new());
        let send = |e: Event| {
            let mut told = told.lock().unwrap();
            told.push(if e.data.is_null() { e.event } else { format!("{} {}", e.event, e.data) });
            told.len() < wanted
        };
        let client = Client::new(addr, SECRET.into());
        tauri::async_runtime::block_on(async {
            tokio::time::timeout(Duration::from_secs(5), relay(&client, "phone", send, Duration::from_millis(300), Duration::from_millis(10))).await.expect("it stops")
        });
        (told.into_inner().unwrap(), server.join().unwrap())
    }

    #[test]
    fn events_are_passed_on_until_the_session_ends() {
        let (told, asked) = relayed(vec!["HTTP/1.0 200 OK\r\n\r\nevent: gap\ndata: {}\n\n: still here\n\nevent: flows\nid: 7\ndata: {\"flows\":[1]}\n\nevent: end\ndata: {}\n\nevent: gap\ndata: {}\n\n"], 99);
        assert_eq!(told, ["open", "gap {}", r#"flows {"flows":[1]}"#, "end {}"]);
        assert_eq!(asked, [None]);
    }

    #[test]
    fn a_lost_stream_resumes_after_the_last_whole_event() {
        let (told, asked) = relayed(
            vec![
                "HTTP/1.0 200 OK\r\n\r\nevent: flows\nid: 7\ndata: 1\n\nevent: gap\ndata: {}\n\nevent: flows\nid: 8\ndata: 2",
                "HTTP/1.0 503 Busy\r\n\r\n",
                "HTTP/1.0 200 OK\r\n\r\n: silent\n\n",
                "HTTP/1.0 404 Not Found\r\n\r\n",
            ],
            99,
        );
        assert_eq!(told, ["open", "flows 1", "gap {}", "lost", "lost", "open", "lost", "missing"]);
        assert_eq!(asked, [None, Some("7".into()), Some("7".into()), Some("7".into())]);
    }

    #[test]
    fn it_stops_when_nobody_listens() {
        let stream = "HTTP/1.0 200 OK\r\n\r\nevent: gap\ndata: {}\n\nevent: gap\ndata: {}\n\n";
        assert_eq!(relayed(vec![stream], 1).0, ["open"]);
        assert_eq!(relayed(vec![stream], 2).0, ["open", "gap {}"]);
        assert_eq!(relayed(vec!["HTTP/1.0 503 Busy\r\n\r\n"], 1).0, ["lost"]);
    }
}
