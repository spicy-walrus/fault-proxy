//! zesty Studio: a window that finds the fault-proxy daemon, shows one session's flows as they happen and can make one
//! request fail. The control secret stays on this side: the page gets typed replies, never an error as the daemon wrote it.

use std::sync::Mutex;
use std::time::Duration;

use fault_proxy::client::{Client, DEFAULT_CONTROL, config_dir};
use serde_json::{Value, json};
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

/// The faults the page can ask for. It can't send a rule of its own.
#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Fault {
    Error { status: u16 },
    Slow { ms: u64 },
    NoConnection,
}

/// What the page wants to fail. FailNext.svelte sends the same names.
#[derive(serde::Deserialize)]
struct Wanted {
    host: String,
    method: String,
    path: String,
    fault: Fault,
    once: bool,
}

/// How the ids of the rules armed here start. A number follows, so no two are the same.
const OURS: &str = "studio-";

fn rule(id: &str, wanted: &Wanted) -> Option<Value> {
    let (action, how) = match wanted.fault {
        Fault::Error { status } if (400..600).contains(&status) => ("respond", json!({ "status": status })),
        Fault::Slow { ms } if (1..=60_000).contains(&ms) => ("throttle", json!({ "latency_ms": ms })),
        Fault::NoConnection => ("fail", json!({ "kind": "reset" })),
        _ => return None,
    };
    let limits = if wanted.once { json!({ "times": 1 }) } else { json!({}) };
    Some(json!({ "id": id, "match": { "host": wanted.host, "method": wanted.method, "path": wanted.path }, action: how, "limits": limits }))
}

/// Why something wasn't done.
#[derive(serde::Serialize, Debug, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Problem {
    /// There is no such session any more.
    Ended,
    /// The daemon won't have this rule.
    Refused,
    /// No clear answer, so nobody knows whether it was done.
    Unsure,
}

/// Ask the daemon one thing. No answer within 5 seconds is no answer.
async fn ask(client: &Client, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value), Problem> {
    tokio::time::timeout(Duration::from_secs(5), client.call(method, path, body)).await.map_err(|_| Problem::Unsure)?.map_err(|_| Problem::Unsure)
}

/// One arming of one rule: `arm` tells it from another under the same id.
#[derive(serde::Serialize, Debug, PartialEq)]
struct Armed {
    id: String,
    arm: u64,
}

async fn arm_in(client: &Client, session: &str, wanted: &Wanted) -> Result<Armed, Problem> {
    fault_proxy::sessions::check_name(session).map_err(|_| Problem::Refused)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_micros();
    let id = format!("{OURS}{now}");
    let rule = rule(&id, wanted).ok_or(Problem::Refused)?.to_string();
    match ask(client, "POST", &format!("/v1/sessions/{session}/rules"), Some(&rule)).await? {
        (201, reply) => Ok(Armed { id, arm: reply["arm"].as_u64().ok_or(Problem::Unsure)? }),
        (404, _) => Err(Problem::Ended),
        (400..500, _) => Err(Problem::Refused),
        _ => Err(Problem::Unsure),
    }
}

/// Make the next request like this one fail, ahead of every rule there is now.
#[tauri::command]
async fn arm(session: String, wanted: Wanted) -> Result<Armed, Problem> {
    arm_in(&client(), &session, &wanted).await
}

/// Whether the page may name this rule: one that was armed here.
fn ours(id: &str) -> bool {
    id.strip_prefix(OURS).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

async fn undo_in(client: &Client, session: &str, id: &str, arm: u64) -> Result<(), Problem> {
    if !ours(id) || fault_proxy::sessions::check_name(session).is_err() {
        return Err(Problem::Refused);
    }
    match ask(client, "DELETE", &format!("/v1/sessions/{session}/rules/{id}?arm={arm}"), None).await?.0 {
        200 | 404 => Ok(()), // gone already is as good
        _ => Err(Problem::Unsure),
    }
}

/// Take back a rule that was armed here.
#[tauri::command]
async fn undo(session: String, id: String, arm: u64) -> Result<(), Problem> {
    undo_in(&client(), &session, &id, arm).await
}

/// How a fault stands, or would. `Check` in fault.ts.
#[derive(serde::Serialize, Debug, Default, PartialEq)]
struct Check {
    /// What the rules armed now would do with the request (`FlowExplained`). None: the daemon no longer has it.
    explained: Option<Value>,
    /// The rule asked about (`RuleStatus`). None: it isn't armed any more.
    rule: Option<Value>,
    /// The newest request it handled (`Flow`).
    served: Option<Value>,
}

async fn check_in(client: &Client, session: &str, flow: u64, id: Option<&str>) -> Result<Check, Problem> {
    if fault_proxy::sessions::check_name(session).is_err() || id.is_some_and(|id| !ours(id)) {
        return Err(Problem::Refused);
    }
    let base = format!("/v1/sessions/{session}");
    let mut found = match ask(client, "GET", &base, None).await? {
        (200, found) => found,
        (404, _) => return Err(Problem::Ended),
        _ => return Err(Problem::Unsure),
    };
    let mut check = Check::default();
    if let Some(id) = id {
        check.rule = found["rules"].as_array_mut().and_then(|rules| rules.iter_mut().find(|r| r["id"] == id)).map(Value::take);
        if let (200, mut page) = ask(client, "GET", &format!("{base}/flows?limit=1&rule={id}"), None).await? {
            check.served = page["flows"].get_mut(0).map(Value::take);
        }
    }
    if let (200, explained) = ask(client, "GET", &format!("{base}/flows/{flow}/explain"), None).await? {
        check.explained = Some(explained);
    }
    Ok(check)
}

/// What the rules would do with a request seen before, and how a rule armed here stands. It changes nothing.
#[tauri::command]
async fn check(session: String, flow: u64, id: Option<String>) -> Result<Check, Problem> {
    check_in(&client(), &session, flow, id.as_deref()).await
}

fn main() {
    tauri::Builder::default().manage(Watching::default()).invoke_handler(tauri::generate_handler![daemon, watch, check, arm, undo]).run(tauri::generate_context!()).expect("zesty Studio could not start");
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
        let daemon = found_at(addr);
        (daemon, server.join().unwrap())
    }

    fn found_at(addr: SocketAddr) -> Daemon {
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
        assert_eq!(found_at(addr), Daemon::Missing { address: addr.to_string() });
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
        assert_eq!(found_at(addr), Daemon::Refused { address: addr.to_string(), secret: false });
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

    /// Stand-in replies, one per connection; then what `act` made of them, and each request as it came in.
    fn answered<T>(replies: Vec<(u16, Value)>, act: impl AsyncFnOnce(Client) -> T) -> (T, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = Client::new(listener.local_addr().unwrap(), SECRET.into());
        let requests = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let out = tauri::async_runtime::block_on(async move {
            let server = tokio::spawn(async move {
                use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                for (status, body) in replies {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut request = [0; 4096];
                    let n = sock.read(&mut request).await.unwrap();
                    seen.lock().unwrap().push(String::from_utf8_lossy(&request[..n]).into_owned());
                    let body = body.to_string();
                    sock.write_all(format!("HTTP/1.1 {status} x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
                }
            });
            let out = act(client).await;
            server.abort();
            out
        });
        let requests = requests.lock().unwrap().clone();
        (out, requests)
    }

    fn wanted(fault: Value, once: bool) -> Wanted {
        serde_json::from_value(json!({"host": "api.example.com", "method": "GET", "path": "/v1/accounts/{id}", "fault": fault, "once": once})).unwrap()
    }

    #[test]
    fn each_fault_is_an_ordinary_rule_the_daemon_accepts() {
        for (fault, once, action) in [
            (json!({"kind": "error", "status": 503}), true, json!({"respond": {"status": 503}})),
            (json!({"kind": "slow", "ms": 5000}), true, json!({"throttle": {"latency_ms": 5000}})),
            (json!({"kind": "no_connection"}), false, json!({"fail": {"kind": "reset"}})),
        ] {
            let mut expected = json!({"id": "studio-1", "match": {"host": "api.example.com", "method": "GET", "path": "/v1/accounts/{id}"}, "limits": if once { json!({"times": 1}) } else { json!({}) }});
            expected.as_object_mut().unwrap().extend(action.as_object().unwrap().clone());
            let made = rule("studio-1", &wanted(fault, once)).unwrap();
            assert_eq!(made, expected);
            let document = fault_proxy::rules::Document { version: 1, rules: vec![serde_json::from_value(made).unwrap()], ..Default::default() };
            assert_eq!(fault_proxy::rules::validate(&document), Vec::<String>::new());
        }
    }

    #[test]
    fn a_fault_outside_the_sheets_choices_is_never_sent() {
        for (fault, sent) in [
            (json!({"kind": "error", "status": 399}), false),
            (json!({"kind": "error", "status": 400}), true),
            (json!({"kind": "error", "status": 599}), true),
            (json!({"kind": "error", "status": 600}), false),
            (json!({"kind": "slow", "ms": 0}), false),
            (json!({"kind": "slow", "ms": 1}), true),
            (json!({"kind": "slow", "ms": 60_000}), true),
            (json!({"kind": "slow", "ms": 60_001}), false),
        ] {
            assert_eq!(rule("studio-1", &wanted(fault.clone(), true)).is_some(), sent, "{fault}");
        }
        assert!(serde_json::from_value::<Fault>(json!({"kind": "pass"})).is_err());
    }

    #[test]
    fn arming_sends_the_rule_and_gives_back_its_token() {
        let (armed, requests) = answered(vec![(201, json!({"id": "x", "arm": 7}))], async |c| arm_in(&c, "phone", &wanted(json!({"kind": "error", "status": 503}), true)).await);
        let armed = armed.unwrap();
        assert!(ours(&armed.id) && armed.arm == 7, "{armed:?}");
        assert!(requests[0].starts_with("POST /v1/sessions/phone/rules HTTP") && requests[0].contains(&format!(r#""id":"{}""#, armed.id)), "{}", requests[0]);
    }

    #[test]
    fn a_rule_that_was_not_armed_says_why_and_never_in_the_daemons_words() {
        for (status, body, why) in [
            (404, json!({"detail": SECRET}), Problem::Ended),
            (422, json!({"detail": SECRET}), Problem::Refused),
            (500, json!({"detail": SECRET}), Problem::Unsure),
            (201, json!({"detail": SECRET}), Problem::Unsure),
        ] {
            let (armed, requests) = answered(vec![(status, body)], async |c| arm_in(&c, "phone", &wanted(json!({"kind": "no_connection"}), true)).await);
            assert!(requests[0].contains(SECRET), "the stand-in never saw it, so this proves nothing");
            assert_eq!(armed, Err(why));
            assert!(!serde_json::to_string(&armed.unwrap_err()).unwrap().contains(SECRET));
        }
        assert_eq!(answered(vec![], async |c| arm_in(&c, "../default", &wanted(json!({"kind": "no_connection"}), true)).await).0, Err(Problem::Refused));
        // Nobody answers at all.
        let nobody = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let armed = tauri::async_runtime::block_on(arm_in(&Client::new(nobody, SECRET.into()), "phone", &wanted(json!({"kind": "no_connection"}), true)));
        assert_eq!(armed, Err(Problem::Unsure));
    }

    #[test]
    fn only_a_rule_armed_here_can_be_undone_and_only_that_arming() {
        for (status, undone) in [(200, Ok(())), (404, Ok(())), (500, Err(Problem::Unsure))] {
            let (done, requests) = answered(vec![(status, json!({}))], async |c| undo_in(&c, "phone", "studio-12", 7).await);
            assert_eq!(done, undone);
            assert!(requests[0].starts_with("DELETE /v1/sessions/phone/rules/studio-12?arm=7 HTTP"), "{}", requests[0]);
        }
        for (session, id) in [("phone", "bills-down"), ("phone", "studio-"), ("phone", "studio-1/../../x"), ("a/b", "studio-1")] {
            let (done, requests) = answered(vec![(200, json!({}))], async |c| undo_in(&c, session, id, 7).await);
            assert_eq!((done, requests.len()), (Err(Problem::Refused), 0), "{session} {id}");
        }
    }

    /// The commands as the page calls them. Each of these is refused before anything is sent.
    #[test]
    fn the_commands_themselves_refuse_what_the_page_may_not_name() {
        tauri::async_runtime::block_on(async {
            assert_eq!(arm("a/b".into(), wanted(json!({"kind": "no_connection"}), true)).await, Err(Problem::Refused));
            assert_eq!(undo("phone".into(), "bills-down".into(), 7).await, Err(Problem::Refused));
            assert_eq!(check("phone".into(), 3, Some("bills-down".into())).await, Err(Problem::Refused));
        });
    }

    #[test]
    fn a_check_gives_the_rule_what_it_served_and_what_would_happen() {
        let session = || (200, json!({"rules": [{"id": "other", "hits": 9}, {"id": "studio-1", "hits": 1}]}));
        let (check, requests) = answered(vec![session(), (200, json!({"flows": [{"id": 5}]})), (200, json!({"result": "r"}))], async |c| check_in(&c, "phone", 3, Some("studio-1")).await);
        assert_eq!(check, Ok(Check { explained: Some(json!({"result": "r"})), rule: Some(json!({"id": "studio-1", "hits": 1})), served: Some(json!({"id": 5})) }));
        let asked: Vec<&str> = requests.iter().map(|r| r.split(" HTTP").next().unwrap()).collect();
        assert_eq!(asked, ["GET /v1/sessions/phone", "GET /v1/sessions/phone/flows?limit=1&rule=studio-1", "GET /v1/sessions/phone/flows/3/explain"]);

        // Before arming there is no rule to ask about, and a request the daemon dropped can't be explained.
        assert_eq!(answered(vec![session(), (404, json!({}))], async |c| check_in(&c, "phone", 3, None).await).0, Ok(Check::default()));
        assert_eq!(answered(vec![(200, json!({"rules": []})), (200, json!({"flows": []})), (404, json!({}))], async |c| check_in(&c, "phone", 3, Some("studio-1")).await).0, Ok(Check::default()));
        assert_eq!(answered(vec![(404, json!({}))], async |c| check_in(&c, "phone", 3, None).await).0, Err(Problem::Ended));
        assert_eq!(answered(vec![(500, json!({}))], async |c| check_in(&c, "phone", 3, None).await).0, Err(Problem::Unsure));
        for (session, id) in [("a/b", None), ("phone", Some("other"))] {
            let (check, requests) = answered(vec![(200, json!({}))], async |c| check_in(&c, session, 3, id).await);
            assert_eq!((check, requests.len()), (Err(Problem::Refused), 0));
        }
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
