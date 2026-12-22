//! zesty Studio: a window that says which fault-proxy daemon it found. The control secret stays on this side: the page
//! gets a `Daemon`, never a reply or an error as the daemon wrote it.

use std::time::Duration;

use fault_proxy::client::{Client, DEFAULT_CONTROL, config_dir};
use serde_json::Value;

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

#[tauri::command]
async fn daemon() -> Daemon {
    // Without a secret to read, ask anyway: whether a daemon is there is what the window has to say.
    let client = Client::from_env(&config_dir()).unwrap_or_else(|_| Client::new(DEFAULT_CONTROL.parse().expect("a valid address"), String::new()));
    find(&client, Duration::from_secs(5)).await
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
    tauri::Builder::default().invoke_handler(tauri::generate_handler![daemon]).run(tauri::generate_context!()).expect("zesty Studio could not start");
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
    fn the_page_never_gets_the_secret() {
        for reply in [(200, health(&["flow_stream"])), (200, health(&[])), (401, serde_json::json!({"detail": SECRET})), (500, serde_json::json!({"detail": SECRET}))] {
            let (daemon, request) = found(Some(reply));
            assert!(request.contains(SECRET), "the stand-in never saw it, so this proves nothing");
            let page = serde_json::to_string(&daemon).unwrap();
            assert!(!page.contains(SECRET), "{page}");
        }
    }
}
