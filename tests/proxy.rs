#![allow(clippy::unwrap_used)] // tests panic on purpose
//! Contract cases for explicit-proxy mode (docs/spec/06, numbers in brackets), end to end on loopback:
//! client → CONNECT → zesty-fault-proxy → (local HTTPS upstream).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fault_proxy::ca::{self, Ca};
use fault_proxy::client::Client;
use fault_proxy::control::{self, Control};
use fault_proxy::devices::{Device, DeviceKind};
use fault_proxy::proxy::{PrefixedIo, ProxyConfig, Shared};
use fault_proxy::rules;
use fault_proxy::sessions::Sessions;
use rama::Layer;
use rama::Service;
use rama::http::body::util::BodyExt as _;
use rama::http::server::HttpServer;
use rama::http::{Body, Request, Response};
use rama::service::service_fn;
use rama::tls::rustls::server::{RustlsServerConfigExt, TlsAcceptorLayer};
use rama::tls::server::TlsServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::{self, pki_types::ServerName};

mod common;

/// A port on which nobody listens: only root could.
const NOBODY: u16 = 1;

struct Harness {
    proxy: SocketAddr,
    control: Client,
    control_addr: SocketAddr,
    upstream_port: u16,
    upstream_hits: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    proxy_ca: Vec<u8>,
    upstream_ca: Vec<u8>,
    shared: Arc<Shared>,
    /// The home saved runs go to: never the real one.
    home: tempfile::TempDir,
    _scope: rama::graceful::Scope,
}

/// `coded_plain`, compressed four ways.
const CODED: [(&str, &str); 4] = [
    ("gzip", "1f8b08000000000002ffab564a492c4954b2aa564a4acc49cc4b4e55b232afd551cacb2f01b2942a860950aa05001b384dbde8000000"),
    ("deflate", "789cab564a492c4954b2aa564a4acc49cc4b4e55b232afd551cacb2f01b2942a860950aa0500ad4267e8"),
    ("br", "1be700201c077673d6c722489e75b68352e466af58f04aa70f1c72c07ac9db0123d4c071c87427facaf5e20cc1ca27f48051"),
    ("zstd", "28b52ffd20e84d010014027b2264617461223a7b2262616c616e6365223a377d2c226e6f7465223a2278227d01001329e004"),
];

fn coded_plain() -> Vec<u8> {
    format!(r#"{{"data":{{"balance":7}},"note":"{}"}}"#, "x".repeat(200)).into_bytes()
}

/// What the echo server on a port answers to everything, once a test has set it.
fn scripted() -> &'static std::sync::Mutex<std::collections::HashMap<u16, String>> {
    static ANSWERS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u16, String>>> = std::sync::OnceLock::new();
    ANSWERS.get_or_init(Default::default)
}

/// Lets the echo server on `port` send the second frame of `/stream`, once for each permit added. Until then it is not sent, however long it takes.
fn second_frame(port: u16) -> Arc<tokio::sync::Semaphore> {
    static WORDS: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<u16, Arc<tokio::sync::Semaphore>>>> = std::sync::OnceLock::new();
    WORDS.get_or_init(Default::default).lock().unwrap().entry(port).or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(0))).clone()
}

/// `what` within half a minute, or the test ends: it hangs only when the thing it tests is broken.
async fn soon<T>(what: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(30), what).await.expect("it waits for something that never comes")
}

/// An HTTPS echo server on localhost with a certificate from its own CA: `{"path": ..., "method": ...}`.
async fn upstream(scope: &rama::graceful::Scope, connections: Arc<AtomicUsize>, h2: bool) -> (u16, Arc<AtomicUsize>, Vec<u8>) {
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("upstream test CA").unwrap()).unwrap());
    let der = ca.cert_der().to_vec();
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    scripted().lock().unwrap().remove(&port); // left by an earlier test whose port this was
    let weak = scope.clone_weak();
    let counter = hits.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            connections.fetch_add(1, Ordering::SeqCst);
            let live = connections.clone();
            let (ca, weak, counter) = (ca.clone(), weak.clone(), counter.clone());
            tokio::spawn(async move {
                let tls = TlsServerConfig::new();
                let tls = if h2 { tls.with_alpn_http_auto() } else { tls };
                let tls = tls.with_modify_rustls_config(move |mut c| {
                    // As a real server: a certificate also for a client that names no server.
                    c.cert_resolver = Arc::new(fault_proxy::devices::Hello { ca: ca.clone(), host: "localhost".into(), came: Arc::default() });
                    Ok(c)
                });
                let lost = Arc::new(tokio::sync::Notify::new());
                let close = lost.clone();
                let echo = service_fn(move |req: Request| {
                    let counter = counter.clone();
                    let lost = lost.clone();
                    async move {
                        let before = counter.fetch_add(1, Ordering::SeqCst);
                        if req.uri().request_target().starts_with("/never") {
                            std::future::pending::<()>().await; // it has the request, and no answer comes
                        }
                        if req.uri().request_target() == "/lost" {
                            req.into_body().collect().await.unwrap();
                            lost.notify_one();
                            return std::future::pending().await;
                        }
                        if req.uri().request_target().starts_with("/ws") {
                            let mut resp = Response::new(Body::empty());
                            *resp.status_mut() = rama::http::StatusCode::SWITCHING_PROTOCOLS;
                            resp.headers_mut().insert("connection", "Upgrade".parse().unwrap());
                            resp.headers_mut().insert("upgrade", req.headers()["upgrade"].clone());
                            return Ok::<_, Infallible>(resp);
                        }
                        if req.uri().request_target() == "/huge" {
                            // About 9 MB of JSON: over the 8 MB a body rewrite reads.
                            let chunks = std::iter::once(rama::bytes::Bytes::from_static(b"{\"blob\": \""))
                                .chain(std::iter::repeat_n(rama::bytes::Bytes::from(vec![b'x'; 1024 * 1024]), 9))
                                .chain(std::iter::once(rama::bytes::Bytes::from_static(b"\"}")))
                                .map(Ok::<_, Infallible>);
                            return Ok::<_, Infallible>(Response::new(Body::from_stream(futures_util::stream::iter(chunks))));
                        }
                        if let Some((forced, coding)) = req.uri().request_target().strip_prefix("/coded/").and_then(|t| t.split_once('/')) {
                            // Compresses when asked, as most APIs do, or whatever was asked.
                            let asked = req.headers().get("accept-encoding").map(|v| v.to_str().unwrap().to_string());
                            let body = CODED.iter().find(|(c, _)| *c == coding && (forced == "always" || asked.as_deref().unwrap_or_default().contains(c)));
                            let bytes = body.map_or_else(coded_plain, |(_, hex)| hex::decode(hex).unwrap());
                            let mut resp = Response::new(Body::from(bytes));
                            for (name, value) in [("content-type", "application/json"), ("vary", "Accept-Encoding"), ("etag", "\"v1\""), ("x-asked", asked.as_deref().unwrap_or("nothing"))] {
                                resp.headers_mut().insert(name, value.parse().unwrap());
                            }
                            if let Some((coding, _)) = body {
                                resp.headers_mut().insert("content-encoding", coding.parse().unwrap());
                            }
                            if forced == "picky" && asked.as_deref() == Some("identity") {
                                *resp.status_mut() = rama::http::StatusCode::NOT_ACCEPTABLE;
                            }
                            if coding == "odd" {
                                *resp.body_mut() = Body::from("not json");
                                resp.headers_mut().insert("content-encoding", "CANARY-user-7".parse().unwrap());
                            }
                            return Ok::<_, Infallible>(resp);
                        }
                        if req.uri().request_target() == "/big" {
                            // About 300 KB of JSON in chunks, with no Content-Length: over the capture cap.
                            let chunks = std::iter::once(rama::bytes::Bytes::from_static(b"{\"blob\": \""))
                                .chain(std::iter::repeat_n(rama::bytes::Bytes::from(vec![b'x'; 30 * 1024]), 10))
                                .chain(std::iter::once(rama::bytes::Bytes::from_static(b"\"}")))
                                .map(Ok::<_, Infallible>);
                            return Ok::<_, Infallible>(Response::new(Body::from_stream(futures_util::stream::iter(chunks))));
                        }
                        if req.uri().request_target() == "/broken" {
                            // The first frame, then the upstream fails mid-body.
                            let frames = futures_util::stream::unfold(0u8, |n| async move {
                                match n {
                                    0 => Some((Ok(rama::bytes::Bytes::from_static(b"first-frame\n")), 1)),
                                    1 => {
                                        tokio::time::sleep(Duration::from_millis(150)).await;
                                        Some((Err(std::io::Error::other("upstream died")), 2))
                                    }
                                    _ => None,
                                }
                            });
                            return Ok::<_, Infallible>(Response::new(Body::from_stream(frames)));
                        }
                        if req.uri().request_target() == "/json-stream" {
                            // Valid JSON split over two frames, the second 600 ms later: room to reset in between.
                            let frames = futures_util::stream::unfold(0u8, |n| async move {
                                match n {
                                    0 => Some((Ok::<_, Infallible>(rama::bytes::Bytes::from_static(b"{\"part\": ")), 1)),
                                    1 => {
                                        tokio::time::sleep(Duration::from_millis(600)).await;
                                        Some((Ok(rama::bytes::Bytes::from_static(b"\"two\"}")), 2))
                                    }
                                    _ => None,
                                }
                            });
                            let mut resp = Response::new(Body::from_stream(frames));
                            resp.headers_mut().insert("content-type", rama::http::HeaderValue::from_static("application/json"));
                            return Ok::<_, Infallible>(resp);
                        }
                        if req.uri().request_target() == "/stream" {
                            // The first frame now, the second when the test says so.
                            let frames = futures_util::stream::unfold(0u8, move |n| async move {
                                match n {
                                    0 => Some((Ok::<_, Infallible>(rama::bytes::Bytes::from_static(b"first-frame\n")), 1)),
                                    1 => {
                                        second_frame(port).acquire().await.unwrap().forget();
                                        Some((Ok(rama::bytes::Bytes::from_static(b"second-frame\n")), 2))
                                    }
                                    _ => None,
                                }
                            });
                            return Ok::<_, Infallible>(Response::new(Body::from_stream(frames)));
                        }
                        let answer = scripted().lock().unwrap().get(&port).cloned();
                        if let Some(answer) = answer {
                            // What a test says the API answers now ("never": not at all), and a 304 to an app that revalidates.
                            if answer == "never" {
                                std::future::pending::<()>().await;
                            }
                            let asked = |name: &str| req.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("none").to_string();
                            let fresh = req.headers().contains_key("if-none-match") || req.headers().contains_key("if-modified-since");
                            let mut resp = Response::new(Body::from(if fresh { String::new() } else { answer }));
                            if fresh {
                                *resp.status_mut() = rama::http::StatusCode::NOT_MODIFIED;
                            }
                            resp.headers_mut().insert("content-type", "application/json".parse().unwrap());
                            resp.headers_mut().insert("x-asked", asked("accept-encoding").parse().unwrap());
                            return Ok::<_, Infallible>(resp);
                        }
                        let leaked = req.headers().contains_key("x-fault-session");
                        let conditional = req.headers().contains_key("if-none-match");
                        let if_none_match = req.headers().get("if-none-match").and_then(|v| v.to_str().ok()).map(str::to_string);
                        let body = serde_json::json!({"path": req.uri().request_target(), "method": req.method().as_str(), "items": [1, 2, 3], "leaked": leaked, "conditional": conditional, "if_none_match": if_none_match, "customerEmail": "someone@example.com", "apiKey": "KEY-IN-REPLY", "author": "Kim"});
                        let mut resp = Response::new(Body::from(body.to_string()));
                        resp.headers_mut().insert("x-version", format!("{:?}", req.version()).parse().unwrap());
                        if let Some(value) = req.headers().get("upgrade") {
                            resp.headers_mut().insert("x-upgrade", value.clone());
                        }
                        if req.uri().request_target() == "/flaky" && before == 1 {
                            *resp.status_mut() = rama::http::StatusCode::UNAUTHORIZED;
                        }
                        if req.uri().request_target() == "/close" {
                            resp.headers_mut().insert("connection", "close".parse().unwrap());
                        }
                        resp.headers_mut().insert("alt-svc", rama::http::HeaderValue::from_static("h3=\":443\"; ma=86400"));
                        resp.headers_mut().insert("etag", rama::http::HeaderValue::from_static("\"v1\""));
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _live = live;
                let server = TlsAcceptorLayer::new(tls).into_layer(HttpServer::auto(weak).service(echo));
                tokio::select! {
                    _ = server.serve(PrefixedIo::new(sock, Vec::new())) => (),
                    _ = close.notified() => (),
                }
            });
        }
    });
    (port, hits, der)
}

async fn harness(yaml: &str, allow_private_tunnels: bool) -> Harness {
    harness_via(yaml, allow_private_tunnels, None).await
}

async fn harness_via(yaml: &str, allow_private_tunnels: bool, upstream_proxy: Option<String>) -> Harness {
    harness_full(yaml, allow_private_tunnels, upstream_proxy, Verify::Off).await
}

/// How zesty-fault-proxy checks the test upstream's certificate (signed by its own test CA).
#[derive(Clone, Copy)]
enum Verify {
    Off,
    /// The system roots only: the test CA is unknown, so the upstream is refused.
    Roots,
    /// The system roots plus the test upstream's CA as `upstream_ca` (what --upstream-ca does).
    UpstreamCa,
    /// An `upstream_ca` that is some other CA: still refused.
    WrongCa,
}

async fn harness_full(yaml: &str, allow_private_tunnels: bool, upstream_proxy: Option<String>, verify: Verify) -> Harness {
    harness_with(yaml, ProxyConfig { allow_private_tunnels, upstream_proxy, ..Default::default() }, verify).await
}

async fn harness_with(yaml: &str, config: ProxyConfig, verify: Verify) -> Harness {
    let scope = rama::graceful::Scope::new();
    let connections = Arc::new(AtomicUsize::new(0));
    let (upstream_port, upstream_hits, upstream_ca) = upstream(&scope, connections.clone(), true).await;
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("zesty-fault-proxy test CA").unwrap()).unwrap());
    let proxy_ca = ca.cert_der().to_vec();
    let doc = rules::parse(yaml).unwrap();
    let home = tempfile::tempdir().unwrap();
    // Of a person who lets agents do both; what they can't do without is in the tests named so.
    let settings = home.path().join("settings");
    for may in [fault_proxy::agents::May::AllowWrites, fault_proxy::agents::May::ReadAnswers] {
        may.set(&settings, true).unwrap();
    }
    let config = ProxyConfig {
        config_dir: settings,
        runs: fault_proxy::runs::Place::usual(home.path().canonicalize().unwrap()),
        rules_dir: "examples".into(),
        verify_upstream: !matches!(verify, Verify::Off),
        upstream_ca: match verify {
            Verify::UpstreamCa => Some(upstream_ca.clone()),
            Verify::WrongCa => Some(Ca::from_pem(&ca::generate_pem("some other CA").unwrap()).unwrap().cert_der().to_vec()),
            _ => None,
        },
        ..config
    };
    let shared = Arc::new(Shared::new(Sessions::new(&doc, 1, Instant::now()).unwrap(), ca, config, scope.clone_weak()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(fault_proxy::proxy::serve(listener, shared.clone()));
    let control_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control_listener.local_addr().unwrap();
    let secret = "test-secret".to_string();
    tokio::spawn(control::serve(control_listener, Arc::new(Control { shared: shared.clone(), secret: secret.clone(), proxy_addr: proxy, control_addr, #[cfg(windows)] stop: Arc::default() })));
    Harness { proxy, control: Client::new(control_addr, secret), control_addr, upstream_port, upstream_hits, connections, proxy_ca, upstream_ca, shared, home, _scope: scope }
}

/// CONNECT through the proxy, then TLS trusting `root`, then send `request`; returns what came back (or the error).
async fn https(h: &Harness, root: &[u8], request: &str) -> Result<String, String> {
    https_via(h, h.proxy, root, request).await
}

async fn https_via(h: &Harness, proxy: SocketAddr, root: &[u8], request: &str) -> Result<String, String> {
    https_to(proxy, h.upstream_port, root, request).await
}

/// Like `https_via`, to any port on localhost (a closed one plays a backend that is down).
async fn https_to(proxy: SocketAddr, port: u16, root: &[u8], request: &str) -> Result<String, String> {
    let mut tls = tls_via(proxy, port, root).await?;
    tls.write_all(request.as_bytes()).await.map_err(|e| format!("write: {e}"))?;
    let mut out = Vec::new();
    let res = tls.read_to_end(&mut out).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    match res {
        Ok(_) if !text.is_empty() => Ok(text),
        Ok(_) => Err("connection closed without a response".into()),
        Err(e) if text.is_empty() => Err(format!("read: {e}")),
        Err(e) => Err(format!("partial response then {e}: {text}")),
    }
}

/// CONNECT through `proxy` to localhost:`port`, then a TLS session trusting `root`.
async fn tls_via(proxy: SocketAddr, port: u16, root: &[u8]) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    tls_on(tunnel_via(proxy, &format!("localhost:{port}")).await?, root).await
}

/// How many bytes come until the other side closes.
async fn soon_ends(sock: &mut TcpStream) -> usize {
    tokio::time::timeout(Duration::from_secs(10), sock.read_to_end(&mut Vec::new())).await.expect("closed").unwrap()
}

async fn tunnel_via(proxy: SocketAddr, to: &str) -> Result<TcpStream, String> {
    let mut sock = TcpStream::connect(proxy).await.unwrap();
    sock.set_nodelay(true).unwrap(); // as real clients do: on Linux the request would else wait 40 ms for an acknowledgement
    sock.write_all(format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes()).await.unwrap();
    let mut reply = [0u8; 39];
    sock.read_exact(&mut reply).await.map_err(|e| format!("connect reply: {e}"))?;
    assert!(reply.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&reply));
    Ok(sock)
}

async fn tls_on(sock: TcpStream, root: &[u8]) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    tls_to(sock, root, "localhost").await
}

/// With an IP address as its `name`, a client names no server in its hello.
async fn tls_to(sock: TcpStream, root: &[u8], name: &'static str) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root.to_vec().into()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from(name).unwrap(), sock)
        .await
        .map_err(|e| format!("handshake: {e}"))
}

fn default_summary(h: &Harness) -> fault_proxy::flows::Summary {
    h.shared.sessions.lock().unwrap().get(fault_proxy::sessions::DEFAULT).unwrap().flows.summary()
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
}

const TARGET: &str = "version: 1\ntargets: [localhost]\n";

#[tokio::test]
async fn target_is_decrypted_with_a_leaf_from_our_ca_and_rules_answer_locally() {
    // [1] the handshake only succeeds if the leaf chains to the proxy's CA; [6] the rule answers, upstream untouched.
    let h = harness(&format!("{TARGET}rules:\n  - id: down\n    match: {{ path: /v1/status }}\n    respond: {{ status: 503, body: {{ error: maintenance }} }}\n"), false).await;
    let resp = https(&h, &h.proxy_ca, &get("/v1/status")).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 503"), "{resp}");
    assert!(resp.contains(r#"{"error":"maintenance"}"#), "{resp}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    let summary = default_summary(&h);
    assert_eq!(summary.by_rule.get("down"), Some(&1));
    assert_eq!(summary.by_outcome.get("served"), Some(&1));
}

#[tokio::test]
async fn unmatched_requests_are_forwarded_upstream() {
    let h = harness(TARGET, false).await;
    let resp = https(&h, &h.proxy_ca, &get("/v1/bills?page=2")).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.contains(r#""path":"/v1/bills?page=2""#), "{resp}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn writes_to_targets_are_blocked_by_default() {
    // [14]
    let h = harness(TARGET, false).await;
    let resp = https(&h, &h.proxy_ca, "POST /v1/payments HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    assert!(resp.contains("blocked-by-fault-proxy"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_method_that_a_header_names_needs_leave_too() {
    let h = harness(&format!("{TARGET}allow_writes:\n  - {{ method: POST, path: /both }}\n  - {{ method: DELETE, path: /both }}\n  - {{ method: POST, path: /one }}\n"), false).await;
    let send = async |method: &str, path: &str, header: &str| https(&h, &h.proxy_ca, &get(path).replacen("GET", method, 1).replace("\r\n\r\n", &format!("\r\n{header}\r\n\r\n"))).await.unwrap();
    for (method, path, header) in [("GET", "/one", "X-HTTP-Method-Override: DELETE"), ("POST", "/one", "x-http-method: delete"), ("HEAD", "/none", "X-Method-Override: GET, PUT"), ("GET", "/one", "X_HTTP_Method_Override: DELETE"), ("GET", "/none", "X-Method-Override: PURGE"), ("GET", "/none", "X-Method-Override: \u{fc}"), ("OPTIONS", "/one", "X-HTTP-Method-Override: GET\r\nX-HTTP-Method-Override: DELETE")] {
        assert!(send(method, path, header).await.starts_with("HTTP/1.1 403"), "{method} {path} {header}");
    }
    let why = send("GET", "/one", "X-HTTP-Method-Override: DELETE").await;
    assert!(why.contains("Its header x-http-method-override names DELETE, which a server may do instead of the GET: that needs an entry with method: DELETE too."), "{why}");
    for (method, path) in [("GET", "/one?a=1&_method=DELETE"), ("POST", "/one?_method=delete"), ("GET", "/one?%5Fmethod=D%45LETE&_method=GET"), ("HEAD", "/none?_method=PURGE"), ("GET", "/one?a=1;_method=DELETE"), ("GET", "/one?_METHOD=DELETE")] {
        assert!(send(method, path, "X-A: 1").await.starts_with("HTTP/1.1 403"), "{method} {path}");
    }
    let why = send("GET", "/one?_method=DELETE", "X-A: 1").await;
    assert!(why.contains("Its query (_method) names DELETE, which a server may do instead of the GET"), "{why}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    for (method, path, header) in [("GET", "/both", "X-HTTP-Method-Override: DELETE"), ("POST", "/both", "X-HTTP-Method-Override: DELETE"), ("GET", "/none", "X-HTTP-Method-Override: GET"), ("GET", "/none", "X-HTTP-Method-Override:"), ("GET", "/both?_method=DELETE", "X-A: 1"), ("GET", "/none?_method=get&the_method=PUT&method=PUT&_method", "X-A: 1")] {
        assert!(send(method, path, header).await.starts_with("HTTP/1.1 200"), "{method} {path} {header}");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 6);
}

#[tokio::test]
async fn a_path_that_a_header_names_needs_leave_too() {
    let h = harness(&format!("{TARGET}allow_writes:\n  - {{ method: [POST, WEBSOCKET], path: /login }}\n  - {{ method: POST, path: \"/api/{{id}}\" }}\n  - {{ method: PUT, path: /pay }}\n"), false).await;
    let send = async |method: &str, headers: &str| https(&h, &h.proxy_ca, &get("/login").replacen("GET", method, 1).replace("\r\n\r\n", &format!("\r\n{headers}\r\n\r\n"))).await.unwrap();
    for headers in ["X-Original-URL: /pay", "X-Rewrite-URL: /pay", "X_Original_URL: /pay", "X-Original-URL: https://localhost/pay?a=/login", "X-Original-URL: /login\r\nX-Original-URL: /pay", "X-Original-URL: /api/7\r\nX-Rewrite-URL: /pay", "X-Original-URL: /api/7/../pay", "X-Original-URL: /pay/x://y/login", "X-Original-URL: login", "X-Original-URL:"] {
        assert!(send("POST", headers).await.starts_with("HTTP/1.1 403"), "{headers}");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    // It says why, and the line to copy is good for both.
    let why = send("POST", "X-Original-URL: /pay?card=1").await;
    assert!(why.contains("Its header x-original-url names /pay, which a server may take instead: that needs an entry with path: /pay too.") && !why.contains("card"), "{why}");
    let why = send("DELETE", "X-Original-URL: /login").await;
    assert!(why.starts_with("HTTP/1.1 403") && !why.contains("Its header"), "the same path asks for nothing more: {why}");
    send("POST", "X-Original-URL: /pay?card=1").await;
    let line = async || h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0]["to_allow"].clone();
    let copied = line().await.as_str().unwrap().to_string();
    assert_eq!(copied, r#"allow_writes: [{ host: "localhost", method: POST, path: "/login" }, { host: "localhost", method: POST, path: "/pay" }]"#);
    send("POST", "X-Original-URL: login").await;
    assert!(line().await.is_null(), "no entry can name that");
    // The path is its own, a gateway's that has leave too, or it only reads.
    for (method, headers) in [("POST", "X-Original-URL: /login"), ("POST", "X-Original-URL: /api/login?a=1"), ("POST", "X-Rewrite-URL: https://shop.example/api/login"), ("GET", "X-Original-URL: /pay"), ("POST", "X-Original-Uri: /pay")] {
        assert!(send(method, headers).await.starts_with("HTTP/1.1 200"), "{method} {headers}");
    }
    let h = harness(&format!("{TARGET}{copied}\n"), false).await;
    assert!(https(&h, &h.proxy_ca, "POST /login HTTP/1.1\r\nHost: localhost\r\nX-Original-URL: /pay\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap().starts_with("HTTP/1.1 200"));
}

#[tokio::test]
async fn connection_faults() {
    // [12]
    let h = harness(
        &format!(
            "{TARGET}rules:\n  - match: {{ path: /close }}\n    fail: {{ kind: close }}\n  - match: {{ path: /hang }}\n    fail: {{ kind: hang, for_ms: 10 }}\n  - match: {{ path: /pace }}\n    throttle: {{ latency_ms: 1 }}\n  - id: drop\n    match: {{ path: /reset }}\n    fail: {{ kind: reset }}\n  - id: cut\n    match: {{ path: /cut }}\n    fail: {{ kind: truncate, after_bytes: 10 }}\n  - id: junk\n    match: {{ path: /junk }}\n    fail: {{ kind: malformed }}\n  - id: drip\n    match: {{ path: /drip }}\n    fail: {{ kind: slow_body, bytes_per_sec: 200 }}\n"
        ),
        false,
    )
    .await;
    assert!(https(&h, &h.proxy_ca, &get("/clean")).await.unwrap().contains("/clean"));
    let reset = https(&h, &h.proxy_ca, &get("/reset")).await;
    assert!(reset.is_err(), "reset must not deliver a response: {reset:?}");

    // A reset is one on the wire too, which apps treat differently from a connection that just ends.
    let ends = async |path: &str| {
        let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
        tls.write_all(get(path).as_bytes()).await.unwrap();
        tls.read_to_end(&mut Vec::new()).await.unwrap_err().kind()
    };
    assert_eq!(ends("/reset").await, std::io::ErrorKind::ConnectionReset);
    assert_eq!(ends("/close").await, std::io::ErrorKind::UnexpectedEof, "closed, not reset");
    assert!(https(&h, &h.proxy_ca, &get("/hang")).await.is_err());
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);
    let cut = https(&h, &h.proxy_ca, &get("/cut")).await;
    let text = match &cut {
        Ok(t) => t.clone(),
        Err(e) => e.clone(),
    };
    let body = text.split("\r\n\r\n").nth(1).unwrap_or_default();
    assert!(body.len() <= 10, "truncate sends at most after_bytes of the body, got {body:?} ({cut:?})");
    assert!(text.contains("content-length: ") && !text.contains(r#""items":[1,2,3]}"#), "promised more than it sent: {text}");

    let junk = https(&h, &h.proxy_ca, &get("/junk")).await.unwrap();
    let junk_body = junk.split("\r\n\r\n").nth(1).unwrap();
    assert!(serde_json::from_str::<serde_json::Value>(junk_body).is_err(), "malformed must not parse: {junk_body}");

    let t = Instant::now();
    let drip = https(&h, &h.proxy_ca, &get("/drip")).await.unwrap();
    assert!(drip.contains(r#""items":[1,2,3]"#), "slow_body still delivers everything: {drip}");
    assert!(t.elapsed() >= Duration::from_millis(250), "a ~60-byte body at 200 B/s takes a few hundred ms, took {:?}", t.elapsed());
    for path in ["/pace", "/clean"] {
        assert!(https(&h, &h.proxy_ca, &get(path)).await.unwrap().contains(path));
    }
    assert_eq!(h.connections.load(Ordering::SeqCst), 4, "clean, truncate, slow body and throttle");
}

#[tokio::test]
async fn rewrite_merges_into_the_real_response() {
    let h = harness(&format!("{TARGET}rules:\n  - id: empty\n    match: {{ path: /v1/items }}\n    forward:\n      rewrite:\n        merge: {{ items: [], extra: true }}\n"), false).await;
    let resp = https(&h, &h.proxy_ca, &get("/v1/items")).await.unwrap();
    let body: serde_json::Value = serde_json::from_str(resp.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["items"], serde_json::json!([]));
    assert_eq!(body["extra"], serde_json::json!(true));
    assert_eq!(body["path"], serde_json::json!("/v1/items"), "untouched fields stay");
}

#[tokio::test]
async fn non_targets_tunnel_unread_but_never_to_private_addresses_by_default() {
    // [2] with private tunnels allowed (test only), the client sees the upstream's own certificate.
    let h = harness("version: 1\ntargets: [api.example.com]\n", true).await;
    let resp = https(&h, &h.upstream_ca, &get("/hello")).await.unwrap();
    assert!(resp.contains(r#""path":"/hello""#), "{resp}");
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(flows["flows"][0]["port"].as_u64(), Some(h.upstream_port as u64), "a tunnel to a non-443 port records it: {flows}");
    // [3] by default, localhost resolves to loopback and the tunnel is refused.
    let h = harness("version: 1\ntargets: [api.example.com]\n", false).await;
    assert!(https(&h, &h.upstream_ca, &get("/hello")).await.is_err());
    // A name that nobody has, such as a mistyped one.
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(b"CONNECT api.exmaple.invalid:443 HTTP/1.1\r\n\r\n").await.unwrap();
    sock.read_to_end(&mut Vec::new()).await.unwrap();
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    let why = |at: usize| (flows["flows"][at]["outcome"].as_str().unwrap(), flows["flows"][at]["reason"].as_str().unwrap_or_default());
    assert!(matches!(why(1), ("refused", w) if w.contains("private")), "{flows}");
    assert!(matches!(why(0), ("refused", w) if w.contains("no address is known")), "{flows}");
}

/// A plain CONNECT-only upstream proxy (Proxyman's role): logs each request line, then relays.
async fn connect_proxy() -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    connect_proxy_on("127.0.0.1:0".parse().unwrap()).await
}

async fn connect_proxy_on(addr: SocketAddr) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind(addr).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && sock.read_exact(&mut b).await.is_ok() {
                    head.push(b[0]);
                }
                let line = String::from_utf8_lossy(&head).lines().next().unwrap_or_default().to_string();
                seen.lock().unwrap().push(line.clone());
                // The one name it knows: a server that isn't on this machine, as far as zesty-fault-proxy can tell.
                let target = line.split(' ').nth(1).unwrap_or_default().replace("dev.example:", "127.0.0.1:");
                let Ok(mut up) = TcpStream::connect(target).await else { return };
                sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut up).await;
            });
        }
    });
    (addr, log)
}

#[tokio::test]
async fn an_upstream_proxy_carries_forwarded_requests_and_tunnels() {
    let (up, log) = connect_proxy().await;
    // A decrypted target: the faulting still happens here, the forwarded request goes on through the upstream.
    let h = harness_via("version: 1\ntargets: [localhost]\nrules:\n  - match: { path: /down }\n    respond: { status: 503 }\n", true, Some(up.to_string())).await;
    assert!(https(&h, &h.proxy_ca, &get("/down")).await.unwrap().starts_with("HTTP/1.1 503"), "rules still answer locally");
    assert!(log.lock().unwrap().is_empty(), "a served response never reaches the upstream");
    let resp = https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert!(resp.contains(r#""path":"/hello""#), "{resp}");
    assert!(https(&h, &h.proxy_ca, &get("/again")).await.unwrap().contains("/again"));
    assert_eq!(*log.lock().unwrap(), [format!("CONNECT localhost:{} HTTP/1.1", h.upstream_port)]);
    // A non-target host is tunnelled through the upstream too, to the address zesty-fault-proxy checked.
    log.lock().unwrap().clear();
    let h = harness_via("version: 1\ntargets: [api.example.com]\n", true, Some(up.to_string())).await;
    let resp = https(&h, &h.upstream_ca, &get("/hello")).await.unwrap();
    assert!(resp.contains(r#""path":"/hello""#), "{resp}");
    let lines = log.lock().unwrap().clone();
    // localhost resolves to ::1 and 127.0.0.1; each try names a checked address, never the host name.
    assert!(!lines.is_empty() && lines.iter().all(|l| !l.contains("localhost") && l.ends_with(&format!(":{} HTTP/1.1", h.upstream_port))), "{lines:?}");
    assert_eq!(lines.last().unwrap(), &format!("CONNECT 127.0.0.1:{} HTTP/1.1", h.upstream_port));
    // An upstream that is down is an upstream error, never a silent direct connection.
    let h = harness_via("version: 1\ntargets: [api.example.com]\n", true, Some("127.0.0.1:1".into())).await;
    assert!(https(&h, &h.upstream_ca, &get("/hello")).await.is_err());
    assert_eq!(default_summary(&h).by_outcome.get("upstream-error"), Some(&1));
}

#[tokio::test]
async fn an_upstream_proxy_that_comes_back_is_used_at_once() {
    let gone = SocketAddr::from(([127, 0, 0, 1], common::free_port()));
    let h = harness_via("version: 1\ntargets: [localhost]\n", true, Some(gone.to_string())).await;
    assert!(https(&h, &h.proxy_ca, &get("/a")).await.unwrap().starts_with("HTTP/1.1 502"));
    connect_proxy_on(gone).await;
    let resp = https(&h, &h.proxy_ca, &get("/b")).await.unwrap();
    assert!(resp.contains(r#""path":"/b""#), "the next request, not one in a minute: {resp}");
}

#[tokio::test]
async fn a_phone_left_alone_keeps_its_session_and_its_write_block() {
    let h = harness("version: 1\n", true).await;
    let lane = |more: &str| format!(r#"{{"name": "phone", "client": {{"source": "127.0.0.1"}}, "document": "version: 1\ntargets: [localhost]\n"{more}}}"#);
    let pay = "POST /v1/pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let days = Instant::now() + Duration::from_secs(3 * 24 * 60 * 60);
    h.control.ok("POST", "/v1/sessions", Some(&lane(""))).await.unwrap();
    assert!(h.shared.sessions.lock().unwrap().expire(days).is_empty(), "nothing takes its traffic when it ends");
    assert!(https(&h, &h.proxy_ca, pay).await.unwrap().starts_with("HTTP/1.1 403"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    h.control.ok("DELETE", "/v1/sessions/phone", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions", Some(&lane(r#", "ttl_secs": 60"#))).await.unwrap();
    assert_eq!(h.shared.sessions.lock().unwrap().expire(days)[0].0, "phone", "an idle limit that was asked for is kept");
}

/// Whoever begins and then falls silent, in the TLS handshake or in an upload, is let go. An upload that moves may take its time.
#[tokio::test]
async fn half_a_handshake_and_half_an_upload_are_not_held_for_ever() {
    const WAIT: Duration = Duration::from_millis(1500);
    let yaml = "version: 1\ntargets: [localhost]\nrules:\n  - match: { path: /x }\n    respond: { status: 200 }\n";
    let h = harness_with(yaml, ProxyConfig { head_wait: WAIT, upload_wait: WAIT, ..Default::default() }, Verify::Off).await;
    let ends = async |sock: &mut (dyn tokio::io::AsyncRead + Unpin + Send)| {
        let start = Instant::now();
        let closed = tokio::time::timeout(WAIT * 3, sock.read(&mut [0; 100])).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "still open after {:?}", start.elapsed());
        assert!(start.elapsed() > WAIT / 2, "closed too soon, after {:?}", start.elapsed());
    };
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(format!("CONNECT localhost:{0} HTTP/1.1\r\nHost: localhost:{0}\r\n\r\n", h.upstream_port).as_bytes()).await.unwrap();
    sock.read_exact(&mut [0; 39]).await.unwrap();
    sock.write_all(&[22, 3, 1, 0, 200, 1]).await.unwrap(); // the start of a hello
    ends(&mut sock).await;

    let head = "POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\n";
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(format!("{head}ab").as_bytes()).await.unwrap();
    ends(&mut tls).await;
    let flow = h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0].clone();
    assert!(flow["outcome"] == "abandoned" && flow["reached"] == "not_sent" && flow["method"] == "POST", "{flow}");

    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(head.as_bytes()).await.unwrap();
    for byte in b"abcde" {
        tokio::time::sleep(WAIT / 2).await;
        tls.write_all(&[*byte]).await.unwrap();
    }
    let mut reply = [0; 12];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"HTTP/1.1 200", "slow, but it moved");
}

/// A line that stops for a few seconds must not cost a request, wherever it stops; and a client that is gone is let go.
#[tokio::test]
async fn a_request_may_pause_anywhere_but_not_for_ever() {
    const WAIT: Duration = Duration::from_millis(1500);
    let yaml = "version: 1\ntargets: [localhost]\nrules:\n  - match: { path: /x }\n    respond: { status: 200 }\n";
    let h = harness_with(yaml, ProxyConfig { head_wait: WAIT, ..Default::default() }, Verify::Off).await;
    let request = get("/x").replace("Connection: close\r\n", "");
    let request = request.as_bytes();
    let one = async |before: usize, cut_record: bool, pause: Duration, asked_before: bool| {
        let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
        let mut reply = [0; 12];
        if asked_before {
            tls.write_all(request).await.unwrap();
            tls.read_exact(&mut reply).await.unwrap();
            while tokio::time::timeout(Duration::from_millis(100), tls.read(&mut [0; 1024])).await.is_ok() {}
        }
        // The rest is written below TLS, so that it can stop inside a record.
        let (sock, conn) = tls.get_mut();
        let mut cipher = Vec::new();
        for part in [&request[..before], &request[before..]] {
            std::io::Write::write_all(&mut conn.writer(), part).unwrap();
            while conn.wants_write() {
                conn.write_tls(&mut cipher).unwrap();
            }
            if part.len() == before && !cut_record {
                sock.write_all(&std::mem::take(&mut cipher)).await.unwrap();
                tokio::time::sleep(pause).await;
            }
        }
        if cut_record {
            sock.write_all(&cipher[..20]).await.unwrap();
            tokio::time::sleep(pause).await;
            cipher.drain(..20);
        }
        let _ = sock.write_all(&cipher).await;
        matches!(tokio::time::timeout(Duration::from_secs(5), tls.read_exact(&mut reply)).await, Ok(Ok(_)))
    };
    // Side by side: they wait for real.
    let first = futures_util::future::join_all([("before the request", 0, false), ("in its head", 9, false), ("in its first TLS record", 0, true)].map(async |(what, before, cut_record)| {
        let (short, long) = tokio::join!(one(before, cut_record, WAIT / 2, false), one(before, cut_record, WAIT * 2, false));
        assert!(short, "a pause {what}");
        assert!(!long, "{what}: it is let go");
    }));
    let (_, rested) = tokio::join!(first, one(0, false, WAIT * 2, true));
    assert!(rested, "between two requests a connection may rest longer");
}

#[tokio::test]
async fn an_upgrade_that_does_not_come_about_says_why() {
    let h = harness("version: 1\ntargets: [localhost]\nrules:\n  - match: { query: { ruled: '1' } }\n    forward: {}\n", true).await;
    let down = NOBODY;
    // A server that says yes and is gone; none at all; and an upgrade that nobody here carries.
    for (path, kind, port, status, reason) in [("/ws", "websocket", h.upstream_port, 101, None), ("/ws", "websocket", down, 502, Some("over HTTP/1.1 only")), ("/ws", "chat", 0, 101, Some("other than a WebSocket")), ("/ws?ruled=1", "chat", 0, 101, Some("other than a WebSocket"))] {
        let port = if port == 0 { upstream(&h._scope, Arc::default(), false).await.0 } else { port };
        let ask = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: {kind}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n");
        let mut tls = tls_via(h.proxy, port, &h.proxy_ca).await.unwrap();
        tls.write_all(ask.as_bytes()).await.unwrap();
        let mut head = [0; 12];
        tls.read_exact(&mut head).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&head), format!("HTTP/1.1 {status}"), "{kind} {path}");
        if status == 101 { // after a 502 the connection is an ordinary one, and may be used again
            let mut rest = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut rest)).await.unwrap_or_else(|_| panic!("stays open: {kind} {path}"));
        }
        let flow = row_of(&h, "default").await;
        assert!(flow["status"] == status && flow["reason"].as_str().is_some_and(|r| r.contains(reason.unwrap_or("-"))) == reason.is_some(), "{flow}");
    }
    https(&h, &h.proxy_ca, &get("/plain")).await.unwrap();
    assert!(row_of(&h, "default").await["reason"].is_null());
}

/// [146] `WEBSOCKET` is our word for an opening, which is a read. A request that has it for its method is none, and no read.
#[tokio::test]
async fn a_request_whose_method_is_our_word_for_a_websocket_does_not_pass_for_one() {
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: '/**' }]\n", false).await;
    for (method, more) in [("WEBSOCKET", ""), ("websocket", ""), ("WEBSOCKET", "Upgrade: websocket\r\n")] {
        let ask = format!("{method} /pay HTTP/1.1\r\nHost: localhost\r\n{more}Content-Length: 2\r\nConnection: close\r\n\r\n{{}}");
        let answer = https(&h, &h.proxy_ca, &ask).await.unwrap();
        assert!(answer.starts_with("HTTP/1.1 403"), "{method}: {answer}");
        assert_eq!(row_of(&h, "default").await["outcome"], "blocked");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_upstream_ca_is_what_lets_a_verified_forward_through_and_only_with_an_upstream_proxy() {
    let (up, log) = connect_proxy().await;
    // Control: verification on, system roots only. The test upstream's CA is unknown, so forwarding fails.
    let h = harness_full(TARGET, true, Some(up.to_string()), Verify::Roots).await;
    let refused = https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert!(refused.starts_with("HTTP/1.1 502"), "without the anchor: {refused}");
    // The wrong anchor: an --upstream-ca that did not sign the upstream's certificate is still refused.
    let h = harness_full(TARGET, true, Some(up.to_string()), Verify::WrongCa).await;
    let wrong = https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert!(wrong.starts_with("HTTP/1.1 502"), "with the wrong anchor: {wrong}");
    // The same, with --upstream-ca: forwarded through the upstream proxy and verified.
    log.lock().unwrap().clear();
    let h = harness_full(TARGET, true, Some(up.to_string()), Verify::UpstreamCa).await;
    let resp = https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200") && resp.contains(r#""path":"/hello""#), "with the anchor: {resp}");
    assert!(!log.lock().unwrap().is_empty(), "this request went through the upstream proxy");
    // The anchor is ignored without an upstream proxy in front.
    let h = harness_full(TARGET, true, None, Verify::UpstreamCa).await;
    let direct = https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert!(direct.starts_with("HTTP/1.1 502"), "no upstream proxy, no extra trust: {direct}");
}

/// An upstream proxy whose CONNECT reply head is exactly `size` bytes, ending the head.
async fn connect_reply_of(size: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut b = [0u8; 512];
        let _ = sock.read(&mut b).await;
        let mut reply = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        reply.resize(size - 4, b'a');
        reply.extend_from_slice(b"\r\n\r\n");
        let _ = sock.write_all(&reply).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });
    proxy
}

#[tokio::test]
async fn a_connect_reply_head_of_8192_bytes_is_read_and_8193_is_refused() {
    let at_limit = fault_proxy::upstream::dial(Some(&connect_reply_of(8192).await), "93.184.216.34:443".parse().unwrap()).await;
    assert!(at_limit.is_ok(), "8192 bytes fits: {:?}", at_limit.err());
    let over = fault_proxy::upstream::dial(Some(&connect_reply_of(8193).await), "93.184.216.34:443".parse().unwrap()).await.err().map(|e| format!("{e:#}"));
    assert!(over.as_deref().is_some_and(|e| e.contains("too long")), "{over:?}");
}

#[tokio::test]
async fn an_upstream_proxy_dripping_its_reply_is_cut_off_by_one_overall_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut b = [0u8; 512];
        let _ = sock.read(&mut b).await;
        // A byte every 300 ms, never ending the head: each byte is in time, the whole never is.
        for byte in b"HTTP/1.1 200 OK\r\nX: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".iter().cycle().take(100) {
            if sock.write_all(&[*byte]).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let t = Instant::now();
    let r = fault_proxy::upstream::dial(Some(&proxy), "93.184.216.34:443".parse().unwrap()).await;
    assert!(r.is_err(), "refused");
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(4500) && took < Duration::from_millis(7000), "one 5 s deadline for the whole head, not per byte: {took:?}");
}

#[tokio::test]
async fn an_upstream_proxy_reply_head_over_8_kb_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut b = [0u8; 512];
        let _ = sock.read(&mut b).await;
        // A status line then header bytes that never end the head: 8193 bytes in all.
        let mut reply = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        reply.resize(8193, b'a');
        let _ = sock.write_all(&reply).await;
        tokio::time::sleep(Duration::from_secs(10)).await; // held open: only the size check can end the read early
    });
    let refused = fault_proxy::upstream::dial(Some(&proxy), "93.184.216.34:443".parse().unwrap()).await.err().map(|e| format!("{e:#}"));
    assert!(refused.as_deref().is_some_and(|e| e.contains("too long")), "refused for its size, not a timeout or EOF: {refused:?}");
}

#[tokio::test]
async fn a_connect_reply_that_arrives_with_the_tunnels_first_bytes_keeps_them() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && sock.read_exact(&mut b).await.is_ok() {
            head.push(b[0]);
        }
        // The reply and a server greeting in one write, binary included.
        sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n\x00\xffGREETING").await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    });
    let mut tunnel = fault_proxy::upstream::dial(Some(&proxy), "93.184.216.34:443".parse().unwrap()).await.unwrap();
    let mut greeting = [0u8; 10];
    tunnel.read_exact(&mut greeting).await.unwrap();
    assert_eq!(&greeting, b"\x00\xffGREETING");
}

#[tokio::test]
async fn plain_http_that_is_not_connect_gets_400() {
    // [4]
    let h = harness(TARGET, false).await;
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(b"GET http://localhost/ HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
    let mut out = String::new();
    sock.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 400"), "{out}");
    // Except the CA page: a device with this proxy set browses to http://fault-proxy.test/ to install the CA.
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(b"GET http://fault-proxy.test/ HTTP/1.1\r\nHost: fault-proxy.test\r\n\r\n").await.unwrap();
    let mut bytes = Vec::new();
    sock.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200 OK"), "{}", String::from_utf8_lossy(&bytes));
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(&bytes[split..], &h.proxy_ca[..], "the body is exactly this proxy's CA certificate");
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(b"HEAD http://fault-proxy.test/ HTTP/1.1\r\nHost: fault-proxy.test\r\n\r\n").await.unwrap();
    let mut bytes = Vec::new();
    sock.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.starts_with(b"HTTP/1.1 200 OK") && bytes.ends_with(b"\r\n\r\n"), "HEAD: headers only");
}

#[test]
fn public_address_check() {
    use fault_proxy::proxy::is_public;
    for private in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.1.1", "100.64.0.1", "::1", "fc00::1", "fe80::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2002:c0a8:101::1", "::10.0.0.1"] {
        assert!(!is_public(private.parse().unwrap()), "{private}");
    }
    for public in ["1.1.1.1", "104.18.8.84", "2606:4700::1111", "64:ff9b::101:101", "2002:101:101::1"] {
        assert!(is_public(public.parse().unwrap()), "{public}");
    }
}

#[tokio::test]
async fn body_is_collected_for_matching() {
    let h = harness(&format!("{TARGET}rules:\n  - id: big\n    match: {{ method: POST, path: /r, body: [{{ pointer: /reading, exists: true }}] }}\n    respond: {{ status: 422 }}\n"), false).await;
    let body = r#"{"reading": 5}"#;
    let resp = https(&h, &h.proxy_ca, &format!("POST /r HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 422"), "{resp}");
    // Keep BodyExt in use for the echo server's body (compile-time check that the import path is right).
    let _ = Body::from("x").collect().await.unwrap();
}

// ---- control API [17, 19–21] ----

#[tokio::test]
async fn control_api_needs_the_secret() {
    // [17]
    let h = harness(TARGET, false).await;
    let wrong = Client::new(h.control.addr, "nope".into());
    let (status, body) = wrong.call("GET", "/v1/health", None).await.unwrap();
    assert_eq!(status, 401, "{body}");
    let health = h.control.ok("GET", "/v1/health", None).await.unwrap();
    assert_eq!(health["ca_sha256"].as_str().unwrap().len(), 95, "SHA-256 as AB:CD:… is 32×3−1 chars");
}

#[tokio::test]
async fn a_misspelt_option_is_refused_and_nothing_is_done() {
    let h = harness(TARGET, false).await;
    let sessions = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"].as_array().unwrap().len();
    let rules = async || h.control.ok("GET", "/v1/sessions/default", None).await.unwrap()["rules"].clone();
    let rule = r#"{"id":"new","match":{"path":"/x"},"respond":{"status":500}}"#;
    // One that is there already: without it, first and last are the same place.
    h.control.ok("POST", "/v1/sessions/default/rules", Some(&rule.replace("new", "middle"))).await.unwrap();
    let before = rules().await;
    for (path, body, named) in [
        // Read as "no document", this session would protect nothing.
        ("/v1/sessions", r#"{"name":"lane","doc":"version: 1"}"#, "doc"),
        ("/v1/sessions", r#"{"name":"lane","client":{"prot":0}}"#, "prot"),
        ("/v1/simulator", r#"{"session":"default","replaec":true}"#, "replaec"),
        // Read as "first", it would override every other rule.
        ("/v1/sessions/default/rules?position=lsat", rule, "lsat"),
        ("/v1/sessions/default/rules?position=", rule, "position"),
        ("/v1/sessions/default/rules?postion=last", rule, "postion"),
        ("/v1/sessions/default/scenarios", r#"{"version":1,"rule":[]}"#, "rule"),
        ("/v1/sessions/default/expect", r#"[{"name":"e","match":{"path":"/x"},"count":1,"within":5}]"#, "within"),
        ("/v1/sessions/default/capture", r#"{"on":true,"trun":1}"#, "trun"),
        ("/v1/sessions/default/wait", r#"{"match":{"path":"/x"},"timeout":1}"#, "timeout"),
        ("/v1/sessions/default/flows/1/change", r#"{"stauts":500}"#, "stauts"),
    ] {
        let (status, reply) = h.control.call("POST", path, Some(body)).await.unwrap();
        assert!((400..500).contains(&status) && reply["detail"].as_str().unwrap().contains(named), "{path} {body}: {status} {reply}");
    }
    assert_eq!((sessions().await, rules().await), (1, before));
    for position in ["last", "first"] {
        let rule = rule.replace("new", position);
        h.control.ok("POST", &format!("/v1/sessions/default/rules?position={position}"), Some(&rule)).await.unwrap();
        let now = rules().await;
        let ids: Vec<_> = now.as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids.iter().position(|id| *id == position), Some(if position == "first" { 0 } else { ids.len() - 1 }), "{ids:?}");
    }
}

#[tokio::test]
async fn health_names_the_sessions_in_use_and_looking_is_not_use() {
    let h = harness(TARGET, true).await;
    let active = async || h.control.ok("GET", "/v1/health", None).await.unwrap()["active_sessions"].clone();
    let unuse = |name: &str| h.shared.sessions.lock().unwrap().get_mut(name).unwrap().last_used = None;

    for path in ["/v1/health", "/v1/sessions", "/v1/sessions/default/flows", "/v1/sessions/default/summary"] {
        h.control.ok("GET", path, None).await.unwrap();
    }
    assert_eq!(active().await, serde_json::json!([]), "only looked at: idle");

    h.control.ok("POST", "/v1/sessions", Some(r#"{"name":"lane"}"#)).await.unwrap();
    let last_active = || h.shared.sessions.lock().unwrap().get("lane").unwrap().last_active;
    let before = last_active();
    assert_eq!(active().await, serde_json::json!(["lane"]), "someone made a session");
    assert_eq!(last_active(), before, "health keeps no session alive");
    unuse("lane");

    h.control.ok("POST", "/v1/sessions/default/mark", None).await.unwrap();
    assert_eq!(active().await, serde_json::json!(["default"]), "an API call that isn't a read");
    unuse("default");
    https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap();
    // A connection is counted until the daemon sees it close, a moment after the client does.
    let closed = async || {
        for _ in 0..100 {
            if h.shared.open_connections() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the closed connection is still counted");
    };
    closed().await;
    assert_eq!(active().await, serde_json::json!(["default"]), "proxied traffic");

    unuse("default");
    assert_eq!(active().await, serde_json::json!([]));
}

#[tokio::test]
async fn the_session_list_counts_armed_rules_and_faults_and_keeps_nothing_alive() {
    let h = harness(TARGET, true).await;
    let before = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let doc = format!("{TARGET}rules:
  - {{ id: once, match: {{ path: /once }}, respond: {{ status: 503 }}, limits: {{ times: 1 }} }}
  - {{ id: early, match: {{ path: /early }}, respond: {{ status: 503 }}, limits: {{ window_ms: 1 }} }}
  - {{ id: slow, match: {{ path: /slow }}, forward: {{ delay_ms: 1 }} }}
  - {{ id: late, match: {{ path: /late }}, forward: {{ response_delay_ms: 1 }} }}
  - {{ id: through, match: {{ path: /through }}, forward: {{}} }}
  - {{ id: waiting, match: {{ path: /waiting }}, respond: {{ status: 503 }}, limits: {{ after: 1 }} }}
");
    let lane = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": doc}).to_string();
    let port = h.control.ok("POST", "/v1/sessions", Some(&lane)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let listed = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"][1].clone();
    let send = async |path: &str| https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get(path)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;

    let s = listed().await;
    assert_eq!((&s["name"], &s["rules"], &s["armed"], &s["faults_served"]), (&"lane".into(), &6.into(), &5.into(), &0.into()), "one ran out of time, waiting is still armed: {s}");
    let started = s["started_ms"].as_u64().unwrap();
    assert!((before..before + 5_000).contains(&started), "{started} is now, not {before}");
    assert_eq!(h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["started_ms"], started);

    for path in ["/once", "/once", "/slow", "/late", "/through"] {
        send(path).await;
    }
    let last_active = || h.shared.sessions.lock().unwrap().get("lane").unwrap().last_active;
    let was = last_active();
    let s = listed().await;
    assert_eq!((&s["rules"], &s["armed"], &s["flows"], &s["faults_served"]), (&6.into(), &4.into(), &5.into(), &3.into()), "once is used up: {s}");
    assert_eq!(last_active(), was, "a menu bar polling the list keeps no session alive");

    h.control.ok("POST", "/v1/sessions/lane/reset", None).await.unwrap();
    let s = listed().await;
    assert_eq!((&s["faults_served"], &s["started_ms"]), (&0.into(), &started.into()), "a reset clears the count, and moves no clock: {s}");
}

#[tokio::test]
async fn a_mark_and_the_flows_around_it_share_the_sessions_clock() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{}}, respond: {{ status: 503 }} }}\n"), false).await;
    let pause = || tokio::time::sleep(Duration::from_millis(20));
    pause().await; // so the session's clock is not at 0
    https(&h, &h.proxy_ca, &get("/before")).await.unwrap();
    pause().await;
    let marked = h.control.ok("POST", "/v1/sessions/default/mark", None).await.unwrap();
    pause().await;
    https(&h, &h.proxy_ca, &get("/after")).await.unwrap();
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    let at = |i: usize| flows["flows"][i]["at_ms"].as_u64().unwrap();
    let mark = marked["at_ms"].as_u64().unwrap();
    assert!(20 <= at(1) && at(1) < mark && mark < at(0), "{} < {mark} < {}", at(1), at(0));
    let after = h.control.ok("POST", &format!("/v1/sessions/default/flows/wait?after={}", marked["mark"]), None).await.unwrap();
    assert_eq!(after["flows"], serde_json::json!([2]), "the mark itself still works as it did");
}

#[tokio::test]
async fn an_answer_that_is_not_kept_says_why() {
    let h = harness("version: 1\ntargets: [localhost]\n", true).await;
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    for (on, why) in [(false, "keeps no answers: turn capture on"), (true, "no captured body for flow 1")] {
        h.control.ok("POST", "/v1/sessions/default/capture", Some(&serde_json::json!({"on": on}).to_string())).await.unwrap();
        let (status, no) = h.control.call("GET", "/v1/sessions/default/flows/1/body", None).await.unwrap();
        assert!(status == 404 && no["detail"].as_str().unwrap().contains(why), "{on}: {no}");
    }
}

#[tokio::test]
async fn an_allow_writes_entry_with_an_empty_host_makes_no_session() {
    let h = harness("version: 1\n", true).await;
    let make = async |document: &str| h.control.call("POST", "/v1/sessions", Some(&serde_json::json!({"name": "lane", "client": {"port": 0}, "document": document}).to_string())).await.unwrap();
    let yaml = |host: &str| format!("version: 1\ntargets: [localhost, b.test]\nallow_writes:\n  - {host}method: POST\n    path: /v1/pay\n");
    for empty in [yaml("host:\n    "), yaml("host: null\n    "), r#"{"version": 1, "targets": ["localhost"], "allow_writes": [{"host": null, "method": "POST", "path": "/v1/pay"}]}"#.into()] {
        let (status, why) = make(&empty).await;
        assert!(status == 422 && why["detail"].as_str().unwrap().contains("allow_writes[0]: host is empty"), "{empty}: {why}");
    }
    let (status, no) = h.control.call("POST", "/v1/sessions/default/rules", Some(r#"{"match": {"host": null, "path": "/x"}, "respond": {"status": 500}}"#)).await.unwrap();
    assert!(status == 422 && no["detail"].as_str().unwrap().contains("host is empty"), "{no}");
    assert_eq!(make(&yaml("")).await.0, 201, "left out, it still means every target");
}

#[tokio::test]
async fn a_sessions_own_redact_keys_mask_its_rules_whether_or_not_it_captures() {
    let rule = "rules:\n  - { id: r, match: { path: /a, headers: { x-meter: SECRET } }, respond: { status: 200, body: { meter: SECRET, note: kept } } }\n";
    let with_keys = format!("{TARGET}redact: [meter]\n{rule}");
    let h = harness(&with_keys, false).await; // as `serve --rules` starts the default session
    let new = async |body: serde_json::Value| h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap();
    new(serde_json::json!({"name": "doc", "document": with_keys})).await;
    new(serde_json::json!({"name": "capturing", "document": with_keys, "capture_bodies": true})).await;
    new(serde_json::json!({"name": "asked", "document": format!("{TARGET}{rule}"), "redact": ["meter"]})).await;
    new(serde_json::json!({"name": "later"})).await;
    let armed = h.control.ok("POST", "/v1/sessions/later/scenarios", Some(&with_keys)).await.unwrap();
    assert!(!armed["warnings"].to_string().contains("redact"), "the keys do have an effect: {armed}");
    for name in ["default", "doc", "capturing", "asked", "later"] {
        let v = h.control.ok("GET", &format!("/v1/sessions/{name}/rules"), None).await.unwrap();
        assert_eq!(v["rules"][0]["withheld"], serde_json::json!(["/match/headers/x-meter", "/respond/body"]), "{name}: {v}");
        assert!(!v.to_string().contains("SECRET") && v.to_string().contains("kept"), "{name}: {v}");
    }
    // Control: without the key the same rule comes back whole, so it is the key that masks it.
    new(serde_json::json!({"name": "none", "document": format!("{TARGET}{rule}")})).await;
    let v = h.control.ok("GET", "/v1/sessions/none/rules", None).await.unwrap();
    assert_eq!(v["rules"][0]["withheld"], serde_json::json!([]), "{v}");
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_rule_is_returned_to_look_at_and_reaches_no_run_or_har() {
    let h = harness("version: 1\n", false).await;
    let doc = format!("{TARGET}redact: [meter]
rules:
  - id: down
    match: {{ path: /bills, headers: {{ authorization: {{ regex: 'Bearer SECRET' }} }} }}
    respond: {{ status: 503, body: {{ note: FIXTURE, meter: SECRET }} }}
");
    let create = serde_json::json!({"name": "lane", "document": doc, "save_run": true, "capture_bodies": true}).to_string();
    let id = h.control.ok("POST", "/v1/sessions", Some(&create)).await.unwrap()["run_id"].as_str().unwrap().to_string();
    let rules = h.control.ok("GET", "/v1/sessions/lane/rules", None).await.unwrap();
    let r = &rules["rules"][0];
    assert_eq!((&r["id"], &r["hits"], &r["remaining"]), (&"down".into(), &0.into(), &serde_json::Value::Null), "as before: {r}");
    assert_eq!(r["rule"]["respond"], serde_json::json!({"status": 503, "body": {"note": "FIXTURE", "meter": "[redacted]"}}));
    assert_eq!(r["withheld"], serde_json::json!(["/match/headers/authorization", "/respond/body"]), "with the session's own keys");
    assert!(!rules.to_string().contains("SECRET"));

    for path in ["/v1/sessions", "/v1/sessions/lane", "/v1/sessions/lane/summary", "/v1/sessions/lane/har?share=1"] {
        let v = h.control.ok("GET", path, None).await.unwrap().to_string();
        assert!(!v.contains("FIXTURE") && !v.contains("withheld"), "{path}: {v}");
    }
    let ended = h.control.ok("DELETE", &format!("/v1/sessions/lane?run_id={id}&har=1&share=1"), None).await.unwrap();
    assert_eq!(ended["run"]["state"], "saved");
    let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
    for v in [ended, run] {
        assert!(!v.to_string().contains("FIXTURE") && !v.to_string().contains("faults_served"), "{v}");
    }
}

#[tokio::test]
async fn health_counts_every_open_connection_even_after_its_session_ends() {
    let h = harness(TARGET, true).await;
    let open = async || h.control.ok("GET", "/v1/health", None).await.unwrap()["open_connections"].as_u64().unwrap();
    let becomes = async |n: u64| {
        for _ in 0..100 {
            if open().await == n {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("open_connections is {}, not {n}", open().await);
    };
    assert_eq!(open().await, 0);

    let unfinished = TcpStream::connect(h.proxy).await.unwrap();
    becomes(1).await; // connected, nothing sent yet
    drop(unfinished);
    becomes(0).await;

    let lane = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": TARGET}).to_string();
    let port = h.control.ok("POST", "/v1/sessions", Some(&lane)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let mut tls = tls_via(([127, 0, 0, 1], port).into(), h.upstream_port, &h.proxy_ca).await.unwrap();
    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    assert_eq!(open().await, 1, "its session has ended, its connection hasn't");
    tls.write_all(get("/v1/bills").as_bytes()).await.unwrap();
    let mut first = [0; 12];
    tls.read_exact(&mut first).await.unwrap();
    assert_eq!(&first, b"HTTP/1.1 200", "still served");
    drop(tls);
    becomes(0).await;
}

#[tokio::test]
async fn arm_over_the_api_then_see_it_in_flows_summary_and_wait() {
    // [19, 21] a test step arms a rule, drives the app, waits for the call and checks the evidence
    let h = harness(TARGET, false).await;
    let armed = h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id":"bills-down","match":{"path":"/v1/bills"},"respond":{"status":503},"limits":{"times":1}}"#)).await.unwrap();
    assert_eq!(armed["id"], "bills-down");

    let waiter = {
        let c = h.control.clone();
        tokio::spawn(async move { c.call("POST", "/v1/sessions/default/wait", Some(r#"{"match":{"path":"/v1/bills"},"count":2,"timeout_ms":5000}"#)).await.unwrap() })
    };
    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 200"), "times: 1, then forward");
    let (status, waited) = waiter.await.unwrap();
    assert_eq!((status, waited["matched"].as_u64()), (200, Some(2)), "{waited}");

    let summary = h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
    assert_eq!(summary["flows"]["by_rule"]["bills-down"], 1);
    assert_eq!(summary["flows"]["by_outcome"]["served"], 1);
    assert_eq!(summary["flows"]["by_outcome"]["forwarded"], 1);
    let flows = h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap();
    assert_eq!(flows["flows"].as_array().unwrap().len(), 1);
    assert_eq!(flows["flows"][0]["outcome"], "forwarded", "newest first");
    let served = h.control.ok("GET", "/v1/sessions/default/flows?rule=bills-down&status=503&method=get&path=%2Fv1%2F**", None).await.unwrap();
    assert_eq!(served["flows"].as_array().unwrap().len(), 1, "{served}");
    let first = served["flows"][0]["id"].as_u64().unwrap();
    let ids = |v: &serde_json::Value| v["flows"].as_array().unwrap().iter().map(|f| f["id"].as_u64().unwrap()).collect::<Vec<_>>();
    let all = ids(&h.control.ok("GET", "/v1/sessions/default/flows?limit=1000", None).await.unwrap());
    let newer = ids(&h.control.ok("GET", &format!("/v1/sessions/default/flows?since={first}"), None).await.unwrap());
    assert!(!newer.is_empty(), "there are flows after it");
    assert_eq!(newer, all.iter().copied().filter(|id| *id > first).collect::<Vec<_>>(), "exactly the flows after it, newest first");
    let (bad, _) = h.control.call("GET", "/v1/sessions/default/flows?status=abc", None).await.unwrap();
    assert_eq!(bad, 400);
    let har = h.control.ok("GET", "/v1/sessions/default/har", None).await.unwrap();
    let entries = har["log"]["entries"].as_array().unwrap();
    let statuses: Vec<_> = entries.iter().map(|e| e["response"]["status"].as_u64().unwrap()).collect();
    assert_eq!(statuses, [503, 200], "oldest first: the served 503, then the forwarded 200");
    assert!(entries[0]["request"]["url"].as_str().unwrap().ends_with("/v1/bills"), "{}", entries[0]["request"]["url"]);
    assert_eq!(entries[0]["_rule"], "bills-down");
    let one = h.control.ok("GET", &format!("/v1/sessions/default/flows/{first}"), None).await.unwrap();
    assert_eq!(one["flow"]["id"].as_u64(), Some(first));
    assert!(one["curl"].as_str().unwrap().starts_with("curl -g -X 'GET' 'https://localhost:"), "{one}");
    let (missing, _) = h.control.call("GET", "/v1/sessions/default/flows/999999", None).await.unwrap();
    assert_eq!(missing, 404);

    let (timeout_status, _) = h.control.call("POST", "/v1/sessions/default/wait", Some(r#"{"match":{"path":"/never"},"timeout_ms":200}"#)).await.unwrap();
    assert_eq!(timeout_status, 408);
}

#[tokio::test]
async fn scenarios_expectations_and_verify() {
    // [20]
    let h = harness(TARGET, false).await;
    let scenario = "version: 1\nrules:\n  - id: ok\n    match: { method: POST, path: /v1/readings }\n    respond: { status: 200 }\nexpect:\n  - name: one submit with the right keys\n    match: { method: POST, path: /v1/readings }\n    count: 1\n    body_keys: [reading]\n";
    h.control.ok("POST", "/v1/sessions/default/scenarios", Some(scenario)).await.unwrap();
    let before = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!(before["passed"], false);
    let body = r#"{"reading": 7}"#;
    https(&h, &h.proxy_ca, &format!("POST /v1/readings HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len())).await.unwrap();
    let after = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!(after["passed"], true, "{after}");
    assert!(!after.to_string().contains('7'), "results never carry values: {after}");
}

#[tokio::test]
async fn bad_rules_are_refused_with_the_reason() {
    let h = harness(TARGET, false).await;
    let (status, body) = h.control.call("POST", "/v1/sessions/default/rules", Some(r#"{"match":{"path":"/a/**/b"},"respond":{"status":503}}"#)).await.unwrap();
    assert_eq!(status, 422, "{body}");
    assert!(body["detail"].as_str().unwrap().contains("** is only allowed at the end"), "{body}");
    let lint = h.control.ok("POST", "/v1/lint", Some("version: 1\nrules:\n  - match: { path: /x }\n    fail: { kind: truncate }\n")).await.unwrap();
    assert_eq!(lint["valid"], false);
    // Whatever the daemon would refuse, lint refuses too.
    for doc in [
        "version: 1\nrules:\n  - match: { path_regex: \"(\" }\n    respond: { status: 503 }\n",
        "version: 1\nrules:\n  - match: { path: /x, headers: { x-a: { regex: \"[\" } } }\n    respond: { status: 503 }\n",
        "version: 1\nallow_writes:\n  - { method: POST, path: bills }\n",
        "version: 1\nexpect:\n  - { name: e, match: { path_regex: \"(\" }, count: 1 }\n",
    ] {
        let lint = h.control.ok("POST", "/v1/lint", Some(doc)).await.unwrap();
        assert_eq!(lint["valid"], false, "{doc}");
        assert!(rules::parse(doc).is_err(), "{doc}");
    }
    let (status, _) = h.control.call("GET", "/v1/sessions/other/rules", None).await.unwrap();
    assert_eq!(status, 404);
}

// ---- MCP server, as an agent sees it [23, 24] ----

#[tokio::test]
async fn mcp_lists_annotated_tools_and_a_shortcut_arms_exactly_what_it_returns() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    let h = harness(TARGET, false).await;
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
        .arg("mcp")
        .env("FAULT_PROXY_CONTROL", h.control.addr.to_string())
        .env("FAULT_PROXY_SECRET", "test-secret")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut send = async |msg: serde_json::Value| {
        stdin.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
    };
    async fn reply(lines: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>, id: u64) -> serde_json::Value {
        loop {
            let line = tokio::time::timeout(Duration::from_secs(10), lines.next_line()).await.unwrap().unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["id"] == id {
                return v;
            }
        }
    }

    send(serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}})).await;
    let init = reply(&mut lines, 1).await;
    assert!(init["result"]["instructions"].as_str().unwrap().contains("wait_for_flow"), "{init}");
    send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await;

    send(serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await;
    let tools = reply(&mut lines, 2).await["result"]["tools"].as_array().unwrap().clone();
    let tool = |name: &str| tools.iter().find(|t| t["name"] == name).unwrap_or_else(|| panic!("no tool {name}")).clone();
    assert!(tools.len() >= 20, "{} tools", tools.len());
    assert_eq!(tool("flows_list")["annotations"]["readOnlyHint"], true);
    assert_eq!(tool("rule_disarm_all")["annotations"]["destructiveHint"], true);
    assert!(tool("mock_response")["inputSchema"]["properties"]["status"].is_object());

    send(serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mock_response","arguments":{"path":"/v1/bills","status":503,"times":1}}})).await;
    let armed = reply(&mut lines, 3).await["result"]["structuredContent"].clone();
    assert_eq!(armed["armed"], serde_json::json!({"match": {"path": "/v1/bills"}, "action": "respond", "status": 503, "limits": {"times": 1}}), "what was armed, as a summary: {armed}");
    let id = armed["id"].as_str().unwrap().to_string();

    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 200"));

    send(serde_json::json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"status","arguments":{}}})).await;
    let summary = reply(&mut lines, 4).await["result"]["structuredContent"]["summary"].clone();
    assert_eq!(summary["flows"]["by_rule"][&id], 1, "{summary}");

    send(serde_json::json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"rule_arm","arguments":{"rule":{"match":{"path":"/a/**/b"},"respond":{"status":503}}}}})).await;
    let bad = reply(&mut lines, 5).await;
    assert_eq!(bad["result"]["isError"], true, "a bad rule comes back as a tool error with the reason: {bad}");

    // session_create switches this connection: the next shortcut arms in the new session, not `default`.
    send(serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"session_create","arguments":{"name":"agent-1"}}})).await;
    assert_ne!(reply(&mut lines, 6).await["result"]["isError"], true);
    send(serde_json::json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"mock_response","arguments":{"path":"/only-here","status":500}}})).await;
    reply(&mut lines, 7).await;
    let rules_in = |s: &'static str| {
        let c = h.control.clone();
        async move { c.ok("GET", &format!("/v1/sessions/{s}/rules"), None).await.unwrap()["rules"].as_array().unwrap().len() }
    };
    assert_eq!(rules_in("agent-1").await, 1);
    assert_eq!(rules_in("default").await, 1, "default keeps only the earlier /v1/bills rule");
    send(serde_json::json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"session_list","arguments":{}}})).await;
    assert_eq!(reply(&mut lines, 8).await["result"]["structuredContent"]["current"], "agent-1");
}

#[tokio::test]
async fn what_began_before_a_reset_leaves_nothing_in_the_new_run() {
    let doc = format!(
        "{TARGET}allow_writes: [{{ method: POST, path: \"/up\" }}]\nrules:\n  - {{ id: once, match: {{ path: /up }}, limits: {{ times: 1 }}, respond: {{ status: 503 }} }}\n  - {{ id: late, match: {{ path: /late }}, respond: {{ status: 500, delay_ms: 600 }} }}\nexpect:\n  - {{ name: one upload, match: {{ path: /up }}, count: 1 }}\n"
    );
    let h = harness(&doc, false).await;
    let summary = async || h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
    let post = "POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";

    // Half an upload, and a fault that is still to be answered.
    let mut upload = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    upload.write_all(format!("{post}ab").as_bytes()).await.unwrap();
    let (proxy, port, ca) = (h.proxy, h.upstream_port, h.proxy_ca.clone());
    let late = tokio::spawn(async move { https_to(proxy, port, &ca, &get("/late")).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while summary().await["rules"][1]["hits"] != 1 {
        assert!(Instant::now() < deadline, "the read arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();

    // The upload's end takes no fault from the new run, and isn't sent either.
    upload.write_all(b"cd").await.unwrap();
    let mut reply = String::new();
    upload.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403") && reply.contains("\"reason\":\"It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. The session was reset while it waited."), "{reply}");
    assert!(late.await.unwrap().unwrap().starts_with("HTTP/1.1 500"), "its fault was decided before");
    let s = summary().await;
    assert_eq!((&s["flows"]["total"], &s["rules"][0]["hits"], &s["rules"][1]["hits"]), (&0.into(), &0.into(), &0.into()), "{s}");
    let sessions = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
    assert_eq!(sessions["sessions"][0]["faults_served"], 0);

    // The new run's own write gets its fault, and is the only one counted.
    assert!(https(&h, &h.proxy_ca, &format!("{post}abcd")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "nothing was real");
    let v = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!((&v["requests"], &v["expectations"][0]["count"]), (&1.into(), &1.into()), "{v}");
    assert_eq!(summary().await["flows"]["total"], 1);

    // Arming a rule is no reset: what is on its way still counts.
    let (proxy, port, ca) = (h.proxy, h.upstream_port, h.proxy_ca.clone());
    let late = tokio::spawn(async move { https_to(proxy, port, &ca, &get("/late")).await });
    while summary().await["rules"][1]["hits"] != 1 {
        assert!(Instant::now() < deadline + Duration::from_secs(5), "the read arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"match":{"path":"/other"},"respond":{"status":500}}"#)).await.unwrap();
    late.await.unwrap().unwrap();
    assert_eq!(summary().await["flows"]["total"], 2);
}

#[tokio::test]
async fn a_fail_outlives_a_reset_and_what_began_before_it_neither_uses_it_up_nor_counts() {
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: /pay }}]\n"), false).await;
    for ask in [r#"{"what":"payment","path":"/pay","times":1,"then_real":true}"#, r#"{"what":"slow","method":"GET","path":"/r","seconds":0.6}"#] {
        h.control.ok("POST", "/v1/sessions/default/fail", Some(ask)).await.unwrap();
    }
    let session = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"][0].clone();
    let hits = async |id: &str| h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap()["rules"].as_array().unwrap().iter().find(|r| r["id"] == id).unwrap()["hits"].clone();
    let post = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nConnection: close\r\n\r\n";
    // Half a payment, and a read that is being held back.
    let mut upload = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    upload.write_all(format!("{post}ab").as_bytes()).await.unwrap();
    let (proxy, port, ca) = (h.proxy, h.upstream_port, h.proxy_ca.clone());
    let late = tokio::spawn(async move { https_to(proxy, port, &ca, &get("/r")).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while hits("fail-2").await != 1 {
        assert!(Instant::now() < deadline, "the read arrived");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
    upload.write_all(b"cd").await.unwrap();
    let mut reply = String::new();
    upload.read_to_string(&mut reply).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403"), "{reply}");
    assert!(late.await.unwrap().unwrap().starts_with("HTTP/1.1 200"));
    let s = session().await;
    assert_eq!((&s["faults_served"], &s["flows"], hits("fail-1").await, hits("fail-2").await), (&0.into(), &0.into(), 0.into(), 0.into()), "{s}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1, "the read, and no payment");
    // The new run's own payment is refused, as `fail` said.
    assert!(https(&h, &h.proxy_ca, &format!("{post}abcd")).await.unwrap().starts_with("HTTP/1.1 402"));
    assert_eq!((h.upstream_hits.load(Ordering::SeqCst), &session().await["faults_served"]), (1, &1.into()));
}

#[tokio::test]
async fn a_failed_payment_never_reaches_the_api_until_it_is_undone_and_one_word_ends_a_login() {
    use serde_json::json;
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: \"/**\" }}]\n"), false).await;
    let fail = async |v: serde_json::Value| h.control.call("POST", "/v1/sessions/default/fail", Some(&v.to_string())).await.unwrap();
    let post = |path: &str| format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
    let hits = || h.upstream_hits.load(Ordering::SeqCst);

    let (status, seen) = fail(json!({"what": "payment", "path": "/v1/pay", "arm": false})).await;
    assert!(status == 200 && seen.get("id").is_none() && seen.get("arm").is_none(), "{seen}");
    assert!(https(&h, &h.proxy_ca, &post("/v1/pay")).await.unwrap().starts_with("HTTP/1.1 200"), "only looked at");
    // Ahead of a rule that was there.
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "older", "match": {"path": "/v1/pay"}, "pass": true}"#)).await.unwrap();
    let before = hits();
    let (status, made) = fail(json!({"what": "payment", "path": "/v1/pay"})).await;
    assert_eq!((status, &made["id"], &made["until_undone"], &made["outcome"]), (201, &json!("fail-1"), &json!(true), &json!("served")), "{made}");
    for _ in 0..3 {
        let refused = https(&h, &h.proxy_ca, &post("/v1/pay")).await.unwrap();
        assert!(refused.starts_with("HTTP/1.1 402") && refused.contains(r#""error":"Payment Required""#), "{refused}");
    }
    assert_eq!(hits(), before, "none was real");
    h.control.ok("DELETE", &format!("/v1/sessions/default/rules/fail-1?arm={}", made["arm"]), None).await.unwrap();
    assert!(https(&h, &h.proxy_ca, &post("/v1/pay")).await.unwrap().starts_with("HTTP/1.1 200"), "undone");

    // Every method, so the refresh is refused too, with the header a 401 must have.
    let before = hits();
    let (_, made) = fail(json!({"what": "login"})).await;
    assert_eq!(made["id"], "fail-2", "an id is not used again");
    for request in [get("/v1/me"), post("/v1/refresh")] {
        let refused = https(&h, &h.proxy_ca, &request).await.unwrap().to_ascii_lowercase();
        assert!(refused.starts_with("http/1.1 401") && refused.contains("www-authenticate: bearer"), "{refused}");
    }
    h.control.ok("DELETE", "/v1/sessions/default/rules/fail-2", None).await.unwrap();
    let (_, made) = fail(json!({"what": "no-connection"})).await;
    for request in [get("/v1/me"), post("/v1/pay")] {
        assert!(https(&h, &h.proxy_ca, &request).await.is_err());
    }
    assert_eq!(hits(), before);
    let flows = h.control.ok("GET", "/v1/sessions/default/flows?rule=fail-3", None).await.unwrap();
    assert!(flows["flows"].as_array().unwrap().iter().all(|f| f["outcome"] == made["outcome"]) && flows["flows"].as_array().unwrap().len() == 2, "{flows}");
    h.control.ok("DELETE", "/v1/sessions/default/rules/fail-3", None).await.unwrap();

    // The two that need the real answer, and what the reply says to wait for.
    h.control.ok("POST", "/v1/sessions/default/capture", Some(r#"{"on": true}"#)).await.unwrap();
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let (_, made) = fail(json!({"what": "empty-list", "path": "/v1/json", "list": "items", "id": "mine"})).await;
    assert_eq!(made["id"], "mine", "{made}");
    assert!(https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap().contains(r#""items":[]"#));
    assert!(https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap().contains(r#""items":[1,2,3]"#), "once");
    let (_, slow) = fail(json!({"what": "slow", "method": "GET", "path": "/v1/json", "seconds": 0.4})).await;
    let from = std::time::Instant::now();
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    assert!(from.elapsed() >= Duration::from_millis(400));
    for (id, reply) in [("mine", &made), (slow["id"].as_str().unwrap(), &slow)] {
        let flows = h.control.ok("GET", &format!("/v1/sessions/default/flows?rule={id}"), None).await.unwrap();
        assert_eq!(flows["flows"][0]["outcome"], reply["outcome"], "{flows}");
    }

    for (v, status) in [(json!({"what": "nothing"}), 400), (json!({"what": "login", "path2": "/x"}), 400), (json!({"what": "payment"}), 422), (json!({"what": "login", "id": "a b"}), 422), (json!({"what": "login", "id": "mine"}), 409), (json!({"what": "error", "method": "GTE", "path": "/x", "status": 500}), 422)] {
        let (got, why) = fail(v.clone()).await;
        assert_eq!(got, status, "{v}: {why}");
    }
}

#[tokio::test]
async fn what_a_fail_says_holds_whatever_is_armed_after_or_before_it() {
    use serde_json::{Value, json};
    const PAY: &str = "/v1/payments";
    let allowed = format!("{TARGET}allow_writes: [{{ method: POST, path: \"/v1/**\" }}]\n");
    let post = |path: &str| format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
    let payment = || json!({"fail": {"what": "payment", "path": PAY}});
    let slow = |v: Value| { let mut ask = json!({"what": "slow", "seconds": 0.02}); ask.as_object_mut().unwrap().extend(v.as_object().unwrap().clone()); json!({"fail": ask}) };
    let by_hand = |rule: Value| json!({"rule": rule});
    // What is armed in order, then what the app sends and gets; `real`: how many writes the API may get.
    type Case<'a> = (&'a str, Vec<Value>, Vec<(String, &'a str)>, usize);
    let cases: Vec<Case> = vec![
        ("slow after a payment", vec![payment(), slow(json!({}))], vec![(post(PAY), "402"), (post(PAY), "402"), (get("/v1/me"), "200")], 0),
        ("slow for that very path", vec![payment(), slow(json!({"method": "POST", "path": PAY}))], vec![(post(PAY), "402"), (post(PAY), "402")], 0),
        ("the other way round", vec![slow(json!({})), payment()], vec![(post(PAY), "402"), (post(PAY), "402"), (get("/v1/me"), "200")], 0),
        ("slow after an ended login", vec![json!({"fail": {"what": "login"}}), slow(json!({}))], vec![(post(PAY), "401"), (get("/v1/me"), "401")], 0),
        ("slow after no connection", vec![json!({"fail": {"what": "no-connection", "path": PAY}}), slow(json!({}))], vec![(post(PAY), ""), (post(PAY), "")], 0),
        ("slow after a rule by hand", vec![by_hand(json!({"match": {"path": PAY, "method": "POST"}, "respond": {"status": 500}})), slow(json!({}))], vec![(post(PAY), "500"), (post(PAY), "500")], 0),
        ("a rule by hand after a payment", vec![payment(), by_hand(json!({"match": {"path": "/v1/**"}, "forward": {"delay_ms": 1}}))], vec![(post(PAY), "402"), (post(PAY), "402"), (get("/v1/me"), "200")], 0),
        ("slow after a read that fails until undone", vec![json!({"fail": {"what": "error", "method": "GET", "path": "/r", "status": 503, "until_undone": true}}), slow(json!({}))], vec![(get("/r"), "503"), (get("/r"), "503"), (get("/v1/me"), "200")], 0),
        ("slow after a read that fails once", vec![json!({"fail": {"what": "error", "method": "GET", "path": "/r", "status": 503}}), slow(json!({}))], vec![(get("/r"), "503"), (get("/r"), "200")], 0),
        ("a slow read after an ended login", vec![json!({"fail": {"what": "login"}}), slow(json!({"method": "GET", "path": "/r"}))], vec![(get("/r"), "401"), (get("/r"), "401")], 0),
        ("a rule by hand after a read that fails", vec![json!({"fail": {"what": "error", "method": "GET", "path": "/r", "status": 503, "until_undone": true}}), by_hand(json!({"match": {"path": "/r", "method": "GET"}, "pass": true}))], vec![(get("/r"), "503"), (get("/r"), "503")], 0),
        ("two payments", vec![payment(), payment()], vec![(post(PAY), "402"), (post(PAY), "402")], 0),
        ("an error once on top", vec![payment(), json!({"fail": {"what": "error", "path": PAY, "method": "POST", "status": 503, "times": 1, "then_real": true}})], vec![(post(PAY), "503"), (post(PAY), "402")], 0),
        ("spellings", vec![payment()], vec![(post("/v1/payments?a=1"), "402"), (post(PAY).replace("localhost", "LOCALHOST"), "402")], 0),
        ("slow alone, a write that is allowed", vec![slow(json!({}))], vec![(post(PAY), "200")], 1),
        ("a rule put first on purpose", vec![payment(), json!({"rule": {"match": {"path": PAY}, "pass": true}, "first": true})], vec![(post(PAY), "200")], 1),
    ];
    for (name, armed, asked, real) in cases {
        let h = harness(&allowed, false).await;
        for a in &armed {
            let (path, body) = match a.get("fail") {
                Some(ask) => ("fail".to_string(), ask),
                None => (format!("rules{}", if a["first"] == true { "?position=first" } else { "" }), &a["rule"]),
            };
            let (status, why) = h.control.call("POST", &format!("/v1/sessions/default/{path}"), Some(&body.to_string())).await.unwrap();
            assert_eq!(status, 201, "{name}: {why}");
        }
        h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap(); // changes nothing of this
        for (request, gets) in &asked {
            let got = https(&h, &h.proxy_ca, request).await.unwrap_or_default();
            assert!(if gets.is_empty() { got.is_empty() } else { got.starts_with(&format!("HTTP/1.1 {gets}")) }, "{name}: {gets:?} {got}");
        }
        let reads = asked.iter().filter(|(r, s)| r.starts_with("GET") && *s == "200").count();
        assert_eq!(h.upstream_hits.load(Ordering::SeqCst) - reads, real, "{name}: writes that were real");
    }
}

#[tokio::test]
async fn a_rule_by_hand_says_when_it_goes_behind_or_ahead_of_a_fail() {
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: \"/v1/**\" }}]\n"), false).await;
    h.control.ok("POST", "/v1/sessions/default/fail", Some(r#"{"what":"payment","path":"/v1/payments","id":"pay"}"#)).await.unwrap();
    for (query, rule, says, order) in [
        ("", r#"{"match":{"path":"/v1/**"},"pass":true}"#, "armed behind a rule that is still on: pay still answers POST /v1/payments itself.", "pay r1"),
        ("?position=first", r#"{"match":{"path":"/v1/**"},"pass":true}"#, "armed first, as asked, so a request gets past a fault", "r2 pay r1"),
        ("?position=last", r#"{"match":{"path":"/v1/**"},"pass":true}"#, "", "r2 pay r1 r3"),
        ("", r#"{"match":{"path":"/v1/me"},"pass":true}"#, "", "r4 r2 pay r1 r3"),
        ("", r#"{"match":{"path":"/v1/**"},"respond":{"status":500}}"#, "", "r5 r4 r2 pay r1 r3"),
    ] {
        let (status, v) = h.control.call("POST", &format!("/v1/sessions/default/rules{query}"), Some(rule)).await.unwrap();
        assert_eq!(status, 201, "{v}");
        let warnings = v["warnings"].to_string();
        let v = h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
        let ids: Vec<&str> = v["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
        assert_eq!(ids.join(" "), order, "{query} {rule}");
        assert!(if says.is_empty() { !warnings.contains("armed ") } else { warnings.contains(says) }, "{query} {rule}: {warnings}");
    }
    let (status, v) = h.control.call("POST", "/v1/sessions/default/rules?position=lst", Some(r#"{"match":{"path":"/v1/**"},"pass":true}"#)).await.unwrap();
    assert!(status == 400 && v["detail"].as_str().unwrap().contains("first or last"), "{status} {v}");

    // An emptied list goes on to the API, and still stays ahead of a delay, which names it. A newer delay goes ahead of an older one.
    let h = harness(TARGET, false).await;
    let mut notes = Vec::new();
    for ask in [r#"{"what":"slow","seconds":1}"#, r#"{"what":"empty-list","path":"/r","list":"rows"}"#, r#"{"what":"slow","seconds":2}"#] {
        notes.push(h.control.ok("POST", "/v1/sessions/default/fail", Some(ask)).await.unwrap()["note"].to_string());
    }
    let v = h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
    let ids: Vec<&str> = v["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["fail-2", "fail-3", "fail-1"]);
    assert!(notes[2].contains("fail-2 still comes first for GET /r."), "{}", notes[2]);

    // A change made from a failed payment answers the next one itself.
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: \"/v1/**\" }}]\n"), false).await;
    h.control.ok("POST", "/v1/sessions/default/fail", Some(r#"{"what":"payment","path":"/v1/payments"}"#)).await.unwrap();
    let pay = "POST /v1/payments HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert!(https(&h, &h.proxy_ca, pay).await.unwrap().starts_with("HTTP/1.1 402"));
    h.control.ok("POST", "/v1/sessions/default/flows/1/change", Some(r#"{"status":500}"#)).await.unwrap();
    assert!(https(&h, &h.proxy_ca, pay).await.unwrap().starts_with("HTTP/1.1 500"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);

    // Only a `fail` has said that it holds: a rule by hand goes ahead of another, as ever.
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: \"/v1/**\" }}]\n"), false).await;
    for rule in [r#"{"id":"mine","match":{"path":"/v1/payments"},"respond":{"status":500}}"#, r#"{"id":"next","match":{"path":"/v1/**"},"pass":true}"#] {
        h.control.ok("POST", "/v1/sessions/default/rules", Some(rule)).await.unwrap();
    }
    let v = h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
    assert_eq!((v["rules"][0]["id"].as_str(), v["rules"][1]["id"].as_str()), (Some("next"), Some("mine")));
}

#[tokio::test]
async fn a_change_waits_for_an_answer_it_can_change() {
    let h = harness(TARGET, false).await;
    h.control.ok("POST", "/v1/sessions/default/capture", Some(r#"{"on":true}"#)).await.unwrap();
    let ask = async |path: &str| https(&h, &h.proxy_ca, &get(path)).await.unwrap();
    let newest = async || h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0].clone();
    ask("/flaky").await; // a 200, then a 401, then 200s
    let r = h.control.ok("POST", "/v1/sessions/default/flows/1/change", Some(r#"{"status":503}"#)).await.unwrap();
    assert!(r["note"].as_str().unwrap().contains("whatever its query"), "{r}");
    assert!(ask("/flaky").await.starts_with("HTTP/1.1 401"), "not an answer like the one that was changed");
    let f = newest().await;
    assert_eq!((&f["outcome"], &f["reason"]), (&"forwarded".into(), &"the answer's status is 401, and the rule changes only 200: passed on as it came".into()), "{f}");
    assert!(ask("/flaky").await.starts_with("HTTP/1.1 503"), "still there for the next");
    assert!(ask("/flaky").await.starts_with("HTTP/1.1 200"), "and used up by it");

    // A rule written by hand counts every request it handles, as before.
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: r, match: {{ path: /flaky }}, limits: {{ times: 1 }}, forward: {{ rewrite: {{ status: 503, only_status: [401] }} }} }}\n"), false).await;
    let ask = async |path: &str| https(&h, &h.proxy_ca, &get(path)).await.unwrap();
    ask("/flaky").await;
    assert!(ask("/flaky").await.starts_with("HTTP/1.1 401"));
}

/// An agent's connection to `zesty-fault-proxy mcp`.
struct Agent {
    _child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
    id: u64,
    /// What the server said about itself.
    info: serde_json::Value,
}

impl Agent {
    async fn new(h: &Harness) -> Self {
        Self::with(h, &[("FAULT_PROXY_SECRET", "test-secret")]).await
    }

    async fn with(h: &Harness, env: &[(&str, &str)]) -> Self {
        use tokio::io::AsyncBufReadExt as _;
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
            .arg("mcp")
            .env("FAULT_PROXY_CONTROL", h.control.addr.to_string())
            .env_remove("FAULT_PROXY_SECRET")
            .envs(env.iter().copied())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (stdin, stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let mut agent = Self { _child: child, stdin, lines: tokio::io::BufReader::new(stdout).lines(), id: 0, info: serde_json::Value::Null };
        agent.info = agent.ask("initialize", serde_json::json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}})).await["result"].take();
        agent.stdin.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
        agent
    }

    async fn ask(&mut self, method: &str, params: serde_json::Value) -> serde_json::Value {
        self.id += 1;
        let msg = serde_json::json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params});
        self.stdin.write_all(format!("{msg}\n").as_bytes()).await.unwrap();
        loop {
            let line = tokio::time::timeout(Duration::from_secs(10), self.lines.next_line()).await.unwrap().unwrap().unwrap();
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["id"] == self.id {
                return v;
            }
        }
    }

    /// A tool's answer, or what it said was wrong.
    async fn call(&mut self, tool: &str, args: serde_json::Value) -> Result<serde_json::Value, String> {
        let v = self.ask("tools/call", serde_json::json!({"name": tool, "arguments": args})).await;
        if v["result"]["isError"] == false { Ok(v["result"]["structuredContent"].clone()) } else { Err(v.to_string()) }
    }
}

#[tokio::test]
async fn an_agent_keeps_an_answer_reads_it_and_changes_the_next_one() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let id = agent.call("flows_list", json!({"path": "/v1/json"})).await.unwrap()["flows"][0]["id"].clone();
    assert_eq!(agent.call("flow_get", json!({"flow": id})).await.unwrap().get("answer"), None, "not asked for");
    let none = agent.call("flow_get", json!({"flow": id, "include_body": true})).await.unwrap();
    assert!(none["flow"]["id"] == id && none["answer"].is_null() && none["no_answer"].as_str().unwrap().contains("capture"), "the flow all the same, and why: {none}");

    assert_eq!(agent.call("capture_set", json!({"on": true})).await.unwrap()["capture_bodies"], true);
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let id = agent.call("flows_list", json!({"path": "/v1/json"})).await.unwrap()["flows"][0]["id"].clone();
    let flow = agent.call("flow_get", json!({"flow": id, "include_body": true})).await.unwrap();
    assert_eq!(flow["answer"]["status"], 200, "{flow}");
    let mut body = flow["answer"]["body"].clone();
    assert!(body["leaked"].is_boolean(), "{flow}");
    let text = agent.ask("tools/call", json!({"name": "flow_get", "arguments": {"flow": id, "include_body": true}})).await["result"]["content"][0]["text"].take();
    assert!(text.as_str().unwrap().contains("outcome: forwarded") && !text.as_str().unwrap().contains("leaked"), "never the body: {text}");
    body["leaked"] = json!("CHANGED");

    // One to keep: the rule itself, and nothing armed.
    let kept = agent.call("change_answer", json!({"flow": id, "body": body, "arm": false})).await.unwrap();
    assert!(kept["rule"]["match"].is_object() && kept.get("id").is_none(), "{kept}");
    let changed = agent.call("change_answer", json!({"flow": id, "body": body})).await.unwrap();
    assert!(!changed.to_string().contains("CHANGED"), "what the agent sent isn't sent back: {changed}");
    assert_eq!((&changed["how"], &changed["until_undone"], &changed["armed"]["action"]), (&json!("next_answer"), &json!(false), &json!("forward")));
    let says = agent.call("rules_explain", json!({"flow": id})).await.unwrap();
    assert!(says["result"].as_str().unwrap().contains(changed["id"].as_str().unwrap()), "{says}");
    assert!(https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap().contains("CHANGED"));
    assert!(!https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap().contains("CHANGED"), "only the next one");

    assert!(agent.call("change_answer", json!({"flow": id})).await.is_err(), "nothing to change");
    assert_eq!(agent.call("change_answer", json!({"flow": id, "status": 500, "id": "mine"})).await.unwrap()["id"], "mine");
    assert!(agent.call("change_answer", json!({"flow": id, "status": 404})).await.unwrap_err().contains("mine"), "nobody else's takes its place");
    agent.call("rule_disarm", json!({"id": "mine"})).await.unwrap();
    for unclear in [json!({}), json!({"document": TARGET}), json!({"flow": id, "document": TARGET, "method": "GET", "url": "https://localhost/"})] {
        let no = agent.call("rules_explain", unclear).await.unwrap_err();
        assert!(no.contains("either"), "{no}");
    }
    assert!(agent.call("rules_explain", json!({"document": TARGET, "method": "GET", "url": "https://localhost/"})).await.is_ok());

    // Somebody else asked too: giving one's own turn back leaves theirs.
    let turn = |v: &serde_json::Value| v["turn"].as_u64().unwrap();
    let mine = turn(&agent.call("capture_set", json!({"on": true})).await.unwrap());
    let off = agent.call("capture_set", json!({"on": false, "turn": mine})).await.unwrap();
    assert_eq!(off["capture_bodies"], true, "{off}");
    assert_eq!(agent.call("capture_set", json!({"on": false})).await.unwrap()["capture_bodies"], false);
    let made = agent.call("session_create", json!({"name": "kept", "capture_bodies": true, "use": false})).await.unwrap();
    assert!(made["capture_turn"].is_u64(), "{made}");
    assert!(agent.call("flow_get", json!({"flow": id, "include_body": true})).await.unwrap()["answer"].is_null(), "dropped");
}

async fn agents_may(h: &Harness, writes: bool, answers: bool) {
    h.control.ok("POST", "/v1/agents", Some(&serde_json::json!({"allow_writes": writes}).to_string())).await.unwrap();
    let now = h.control.ok("POST", "/v1/agents", Some(&serde_json::json!({"read_answers": answers}).to_string())).await.unwrap();
    assert_eq!(now, serde_json::json!({"allow_writes": writes, "read_answers": answers, "slow_phones": false}));
}

const LEAVE: &str = "version: 1\ntargets: [localhost]\nallow_writes: [{ method: [POST, PUT], path: /ok }]\nrules:\n  - { id: hold, match: { method: POST, path: /ok }, respond: { status: 418 } }\n";
const WRITE: &str = "POST /ok HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn an_agent_lets_no_write_out_until_a_person_allows_it() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    agents_may(&h, false, false).await;
    let mut agent = Agent::new(&h).await;
    // It gives no leave, however the document is written, and is told what to say to the person.
    let as_json = json!({"version": 1, "targets": ["localhost"], "allow_writes": [{"method": "POST", "path": "/ok"}]}).to_string();
    for document in [LEAVE, &as_json, "version: 1\ntargets: [localhost]\n\"allow\\u005fwrites\": [{ method: POST, path: /ok }]\n"] {
        let no = agent.call("session_create", json!({"name": "mine", "port": 0, "document": document})).await.unwrap_err();
        assert!(no.contains("no session was made") && no.contains("/ok on every address it reads") && no.contains("session new mine --port 0 --rules FILE"), "{no}");
    }
    assert_eq!(agent.call("session_list", json!({})).await.unwrap()["sessions"].as_array().unwrap().len(), 1);
    // Where a person had let another agent, this one doesn't let out what a rule holds back.
    let named = |name: &str| h.control.ok("POST", "/v1/sessions?agent=1", Some(json!({"name": name, "client": {"source": "127.0.0.1"}, "document": LEAVE}).to_string().leak()));
    named("lane").await.unwrap();
    agent.call("session_use", json!({"name": "lane"})).await.unwrap();
    let write = async || https(&h, &h.proxy_ca, WRITE).await.unwrap().split(' ').nth(1).unwrap().to_string();
    for (tool, args) in [("rule_disarm", json!({"id": "hold"})), ("rule_disarm_all", json!({}))] {
        let no = agent.call(tool, args).await.unwrap_err();
        let command = "`zesty-fault-proxy --session lane disarm hold --anyway`";
        assert!(no.contains("nothing was undone: POST, PUT /ok on every address it reads could reach the real API then") && no.contains(command) && no.contains("Agents may let writes through") && no.contains("don't run or switch anything"), "{tool}: {no}");
        assert_eq!(write().await, "418", "{tool}");
    }
    for (position, says) in [(json!("first"), "armed behind a rule"), (json!("last"), "\"id\""), (json!(null), "armed behind a rule")] {
        let made = agent.call("rule_arm", json!({"rule": {"match": {"path": "/**"}, "pass": true}, "position": position})).await.unwrap();
        assert!(made.to_string().contains(says), "{position}: {made}");
        assert_eq!(write().await, "418", "{position}: not in front of the rule that holds it");
        agent.call("rule_disarm", json!({"id": made["id"]})).await.unwrap(); // its own: all is as before
    }
    for (tool, args) in [("fail", json!({"what": "error", "status": 500, "method": "POST", "path": "/ok", "id": "own"})), ("scenario_arm", json!({"document": "version: 1\nrules: [{ id: own, match: { path: /own }, block: {} }]\n"})), ("mock_response", json!({"path": "/own"}))] {
        let made = agent.call(tool, args).await.unwrap();
        let id = made.get("id").or_else(|| made["armed"].get(0)).unwrap().clone();
        agent.call("rule_disarm", json!({"id": id})).await.unwrap();
    }
    // One that a person has put in its place isn't its own.
    agent.call("mock_response", json!({"path": "/own"})).await.unwrap();
    let id = agent.call("rule_list", json!({})).await.unwrap()["rules"][0]["id"].as_str().unwrap().to_string();
    h.control.ok("DELETE", &format!("/v1/sessions/lane/rules/{id}"), None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/lane/rules?agent=1", Some(&json!({"id": id, "match": {"method": "POST", "path": "/ok"}, "block": {}}).to_string())).await.unwrap();
    for _ in 0..2 {
        let no = agent.call("rule_disarm", json!({"id": id})).await.unwrap_err();
        assert!(no.contains("re-armed since") && no.contains("Nothing was undone"), "never by the id alone, however often: {no}");
    }
    let theirs = agent.call("rule_list", json!({})).await.unwrap()["rules"].as_array().unwrap().iter().find(|r| r["id"] == *id).unwrap()["arm"].clone();
    assert!(agent.call("rule_disarm", json!({"id": id, "arm": theirs})).await.unwrap_err().contains("for the person to decide"));
    h.control.ok("DELETE", &format!("/v1/sessions/lane/rules/{id}"), None).await.unwrap();
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "nothing got out");
    // That the person said yes is nothing an agent can say: nobody would know.
    for (tool, args) in [("rule_disarm", json!({"id": "hold", "anyway": true})), ("rule_disarm_all", json!({"anyway": true})), ("session_end", json!({"name": "lane", "anyway": true})), ("session_create", json!({"name": "mine", "document": LEAVE, "anyway": true}))] {
        let no = agent.call(tool, args).await.unwrap_err();
        assert!(no.contains("has no argument `anyway`, so nothing was done"), "{tool}: {no}");
        assert_eq!(write().await, "418", "{tool}");
    }
    h.control.ok("DELETE", "/v1/sessions/lane/rules/hold", None).await.unwrap(); // the person does it
    assert_eq!(write().await, "200");
    agent.call("session_end", json!({"name": "lane"})).await.unwrap(); // `default` reads the host too, and blocks: nothing gets out
    assert_eq!(write().await, "403");
    // Its own: no question. Another agent's is asked for, also one with nothing but a port: while it reads a host, that holds for every app.
    h.control.ok("POST", "/v1/sessions?agent=1", Some(r#"{"name": "port", "client": {"port": 0}, "document": "version: 1\ntargets: [other.example]\n"}"#)).await.unwrap();
    assert!(agent.call("session_end", json!({"name": "port"})).await.unwrap_err().contains("for the person to decide"));
    h.control.ok("DELETE", "/v1/sessions/port", None).await.unwrap();
    agent.call("session_create", json!({"name": "own", "port": 0, "document": "version: 1\ntargets: [localhost]\nrules: [{ id: a, match: { path: /a }, block: {} }]\n"})).await.unwrap();
    agent.call("rule_disarm_all", json!({})).await.unwrap();
    agent.call("session_end", json!({"name": "own"})).await.unwrap();
    // One of its own that has a device: ended, the device goes where it went before. Not one of that name that a person made since.
    let taken = json!({"name": "again", "source": "127.0.0.1", "document": "version: 1\ntargets: [other.example]\n"});
    agent.call("session_create", taken.clone()).await.unwrap();
    agent.call("session_end", json!({"name": "again"})).await.unwrap();
    agent.call("session_create", taken).await.unwrap();
    h.control.ok("DELETE", "/v1/sessions/again", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "again", "client": {"source": "127.0.0.1"}, "document": "version: 1\ntargets: [other.example]\n"}"#)).await.unwrap();
    assert!(agent.call("session_end", json!({"name": "again"})).await.unwrap_err().contains("another of that name was made since"));
    assert!(agent.call("session_end", json!({"name": "again"})).await.unwrap_err().contains("isn't an agent's"));
    h.control.ok("DELETE", "/v1/sessions/again", None).await.unwrap();
    // And one that reads nothing says so.
    let bare = agent.call("session_create", json!({"name": "bare", "port": 0})).await.unwrap();
    assert!(bare["warnings"].to_string().contains("reads no host"), "{bare}");
    agent.call("session_end", json!({"name": "bare"})).await.unwrap();
    // Allowed once and for all, it does all of it, and the list says who.
    agents_may(&h, true, false).await;
    let through = json!(["POST, PUT /ok on every address it reads"]);
    assert_eq!(agent.call("session_create", json!({"name": "mine", "source": "127.0.0.1", "document": LEAVE})).await.unwrap()["lets_through"], through);
    let front = agent.call("rule_arm", json!({"rule": {"id": "front", "match": {"path": "/**"}, "pass": true}})).await.unwrap();
    assert_eq!((write().await, &front["lets_through"]), ("200".into(), &through), "in front of the one that held it, and it says so");
    agent.call("rule_disarm", json!({"id": "front"})).await.unwrap();
    let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"].clone();
    let of = |name: &str| list.as_array().unwrap().iter().find(|s| s["name"] == name).unwrap().clone();
    assert_eq!((&of("mine")["allow_writes"], &of("mine")["allowed_by"]), (&json!(["POST, PUT /ok on every address it reads"]), &json!("test")));
    assert_eq!((&of("default")["allow_writes"], of("default").get("allowed_by")), (&json!([]), None));
    h.control.ok("POST", "/v1/sessions/mine/rules?agent=1", Some(r#"{"id": "theirs", "match": {"method": "POST"}, "block": {}}"#)).await.unwrap();
    agent.call("rule_disarm", json!({"id": "hold"})).await.unwrap();
    assert_eq!(write().await, "403");
    assert_eq!(agent.call("rule_disarm", json!({"id": "theirs"})).await.unwrap()["lets_through"], through, "without a second question");
    assert_eq!(write().await, "200");
    agent.call("session_end", json!({"name": "mine"})).await.unwrap();
}

#[tokio::test]
async fn an_agents_changed_answer_doesnt_take_the_place_of_one_that_holds_a_write_back() {
    use serde_json::json;
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /ok }]\n", false).await;
    h.control.ok("POST", "/v1/sessions/default/capture", Some(r#"{"on": true}"#)).await.unwrap();
    agents_may(&h, false, true).await;
    let mut agent = Agent::new(&h).await;
    let write = async || https(&h, &h.proxy_ca, WRITE).await.unwrap().split(' ').nth(1).unwrap().to_string();
    assert_eq!(write().await, "200", "a person let it through");
    let newest = async |c: &Client| c.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0]["id"].as_u64().unwrap();
    let first = newest(&h.control).await;
    // A person changes the answer to an error, as Studio does: until it is undone.
    let theirs = h.control.ok("POST", &format!("/v1/sessions/default/flows/{first}/change?agent=1"), Some(r#"{"status": 500}"#)).await.unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!((write().await, write().await), ("500".into(), "500".into()));
    let later = newest(&h.control).await;
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    // In its place, for one request: the one after that would be real.
    for args in [json!({"flow": later, "status": 201}), json!({"flow": first, "status": 201, "body": {"mine": true}, "id": theirs}), json!({"flow": first, "body": {"mine": true}})] {
        let no = agent.call("change_answer", args.clone()).await.unwrap_err();
        assert!(no.contains("nothing was changed") && no.contains(&format!("disarm {theirs} --anyway")) && no.contains("for the person to decide"), "{args}: {no}");
        assert_eq!((write().await, write().await), ("500".into(), "500".into()), "{args}");
    }
    assert!(agent.call("change_answer", json!({"flow": first, "status": 201, "body": {"mine": true}, "id": "beside"})).await.unwrap_err().contains("already changed by"));
    // Ahead of a rule that isn't a change it may stand: a write is answered here, once, and then the person's rule holds it again.
    h.control.ok("DELETE", &format!("/v1/sessions/default/rules/{theirs}"), None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "hold", "match": {"method": "POST"}, "respond": {"status": 418}}"#)).await.unwrap();
    for (args, once) in [(json!({"flow": first, "body": {"mine": true}}), "200"), (json!({"flow": first, "status": 201, "body": {"mine": true}}), "201")] {
        agent.call("change_answer", args).await.unwrap();
        assert_eq!((write().await, write().await), (once.to_string(), "418".into()));
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "nothing got out");
    // A read holds nothing back, so nothing is asked; and with the setting on neither.
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let read = newest(&h.control).await;
    for _ in 0..2 {
        agent.call("change_answer", json!({"flow": read, "status": 500})).await.unwrap();
    }
    agents_may(&h, true, true).await;
    h.control.ok("DELETE", "/v1/sessions/default/rules", None).await.unwrap();
    h.control.ok("POST", &format!("/v1/sessions/default/flows/{first}/change?agent=1"), Some(r#"{"status": 500}"#)).await.unwrap();
    agent.call("change_answer", json!({"flow": first, "status": 201, "body": {"mine": true}})).await.unwrap();
    assert_eq!((write().await, write().await), ("201".into(), "200".into()), "without a question, and real after it");
}

/// Each tool that passes flows on, so that one which begins to is found here: with leave it has the line, without it none of it.
#[tokio::test]
async fn an_agent_gets_the_line_that_lets_a_write_through_only_when_a_person_lets_agents_do_that() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let server = live().await;
    let mut agent = Agent::new(&h).await;
    https(&h, &h.proxy_ca, "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
    app.send(Message::text("one")).await.unwrap();
    while app.next().await.is_some() {}
    let flows = agent.call("flows_list", json!({})).await.unwrap()["flows"].as_array().unwrap().iter().map(|f| f["id"].clone()).collect::<Vec<_>>();
    assert_eq!(flows.len(), 2);
    let each = [
        ("flows_list", json!({})),
        ("wait_for_flow", json!({"path": "/pay", "timeout_ms": 100})),
        ("wait_for_flow", json!({"path": "/live", "timeout_ms": 100})),
        ("status", json!({})),
        ("flow_get", json!({"flow": flows[0]})),
        ("flow_get", json!({"flow": flows[1]})),
    ];
    for may in [true, false] {
        agents_may(&h, may, false).await;
        for (tool, args) in &each {
            let said = agent.call(tool, args.clone()).await.unwrap();
            let all = said.to_string();
            assert_eq!(all.contains("allow_writes: [{"), may, "{tool} {args}: {all}");
            assert_eq!(said["to_allow"].as_str().is_some_and(|s| s.contains("for the person to decide")), !may, "{tool} {args}: {all}");
            assert!(!all.contains("start the session with") || may, "{tool} {args}: {all}");
            assert!(all.contains("blocked"), "it still says so: {all}");
        }
    }
    let instead = agent.call("wait_for_flow", json!({"outcome": "served", "timeout_ms": 100})).await.unwrap_err();
    assert!(instead.contains("blocked") && !instead.contains("allow_writes: [{"), "{instead}");
    // Every other tool that only looks.
    let tools = agent.ask("tools/list", json!({})).await["result"]["tools"].take();
    for tool in tools.as_array().unwrap().iter().filter(|t| t["annotations"]["readOnlyHint"] == true) {
        let name = tool["name"].as_str().unwrap();
        let all = agent.ask("tools/call", json!({"name": name, "arguments": if name == "rules_explain" { json!({"flow": flows[0]}) } else { json!({}) }})).await.to_string();
        assert!(!all.contains("allow_writes: [{"), "{name}: {all}");
    }
}

#[tokio::test]
async fn what_agents_may_do_is_said_as_it_is_and_kept() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let set = async |body: &str| h.control.call("POST", "/v1/agents", Some(body)).await.unwrap();
    let health = async || { let v = h.control.ok("GET", "/v1/health", None).await.unwrap(); (v["agents_allow_writes"].clone(), v["agents_read_answers"].clone()) };
    agents_may(&h, false, false).await;
    // The other one is damaged: off, and no reason to say that this one didn't change.
    let other = h.home.path().join("settings/agents-may-read-answers");
    std::fs::write(&other, "perhaps").unwrap();
    assert_eq!(set(r#"{"allow_writes": true}"#).await, (200, json!({"allow_writes": true, "read_answers": false, "slow_phones": false})));
    assert_eq!(health().await, (json!(true), json!(false)));
    for slip in [r#"{"allow_write": true}"#, r#"{"allow_writes": "on"}"#, "{", "{}", r#"{"allow_writes": null}"#, r#"{"allow_writes": false, "read_answers": true}"#, r#"{"slow_phones": true, "allow_writes": true}"#] {
        assert_eq!(set(slip).await.0, 400, "{slip}");
    }
    std::fs::remove_file(&other).unwrap();
    std::fs::create_dir(&other).unwrap(); // it can't be kept
    let (status, no) = set(r#"{"read_answers": true}"#).await;
    assert!(status == 500 && no["detail"].as_str().unwrap().starts_with("not changed: "), "{no}");
    assert_eq!(health().await, (json!(true), json!(false)));
}

/// No leave for writes anywhere, so nothing but whose it is stands in an agent's way. What a person made is made as the command line does it.
#[tokio::test]
async fn an_agent_changes_and_ends_only_what_agents_made() {
    use serde_json::{Value, json};
    let h = harness(TARGET, false).await; // `default` reads the host too, so ending `lane` lets nothing out
    let person = async |method: &str, path: &str, body: Value| h.control.ok(method, &format!("/v1/sessions/lane{path}"), Some(&body.to_string())).await.unwrap();
    let rule = |id: &str| json!({"id": id, "match": {"method": "GET", "path": "/v1/json"}, "respond": {"status": 418}});
    let check = |name: &str| json!([{"name": name, "match": {"path": "/v1/json"}, "count": {"min": 1}}]);
    h.control.ok("POST", "/v1/sessions", Some(&json!({"name": "lane", "client": {"port": 0}, "document": TARGET}).to_string())).await.unwrap();
    person("POST", "/rules", rule("mine")).await;
    person("POST", "/expect", check("theirs")).await;
    person("POST", "/capture", json!({"on": true})).await;
    let state = async || {
        let s = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap();
        let ids = |list: &str, key: &str| s[list].as_array().unwrap().iter().map(|x| x[key].as_str().unwrap().to_string()).collect::<Vec<_>>();
        (ids("rules", "id"), ids("expectations", "name"), person("POST", "/capture", json!({"on": false, "turn": 1})).await["capture_bodies"].clone())
    };
    let before = state().await;
    assert_eq!(before, (vec!["mine".to_string()], vec!["theirs".to_string()], json!(true)));

    let mut agent = Agent::new(&h).await;
    agent.call("session_use", json!({"name": "lane"})).await.unwrap();
    for (tool, args, command) in [
        ("rule_disarm", json!({"id": "mine"}), "disarm mine`"),
        ("rule_disarm", json!({"check": "theirs"}), "disarm --check 'theirs'`"),
        ("session_reset", json!({}), "flow_mark"),
        ("session_end", json!({"name": "lane"}), "session end lane`"),
    ] {
        let no = agent.call(tool, args).await.expect_err(tool);
        assert!(no.contains("isn't an agent's") && no.contains(command), "{tool}: {no}");
        assert_eq!(no.contains("Undo in zesty Studio"), command == "disarm mine`", "the app undoes rules, and nothing else of these: {no}");
        assert_eq!(state().await, before, "{tool}");
    }
    let off = agent.call("capture_set", json!({"on": false})).await.unwrap();
    assert!(off["capture_bodies"] == true && off["note"].as_str().unwrap().contains("somebody else"), "{off}");
    let no = agent.call("rule_arm", json!({"rule": rule("mine")})).await.unwrap_err();
    assert!(no.contains("choose another id"), "{no}");
    let all = agent.call("rule_disarm_all", json!({"checks": true})).await.unwrap();
    assert_eq!((&all["count"], &all["stay"], &all["checks"], state().await), (&json!(0), &json!(["mine"]), &json!(1), before.clone()));

    // It may add, in front too. It is told, and the person sees at their own rule what that waits for.
    let elsewhere = agent.call("mock_response", json!({"path": "/other", "status": 200})).await.unwrap();
    assert_eq!(elsewhere.get("warnings"), None);
    agent.call("rule_disarm", json!({"id": elsewhere["id"]})).await.unwrap();
    for (tool, args) in [("fail", json!({"what": "error", "status": 500, "path": "/v1/json", "method": "GET", "id": "r9"})), ("mock_response", json!({"path": "/v1/json", "status": 200}))] {
        agent.call("rule_disarm_all", json!({})).await.unwrap();
        let made = agent.call(tool, args).await.unwrap();
        assert!(made["warnings"][0].as_str().unwrap().contains("ahead of mine, which no agent armed"), "{tool}: {made}");
    }
    agent.call("expect_add", json!({"expectations": check("agents")})).await.unwrap();
    let now = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap();
    let ours = now["rules"][0]["id"].as_str().unwrap().to_string();
    assert_eq!((&now["rules"][0]["agent"], now["rules"][1].get("agent")), (&json!(true), None));
    assert!(now["rules"][1]["says"].as_str().unwrap().contains(&format!("Unless {ours} (an agent's) takes it first")), "{now}");
    assert_eq!((now["expectations"][0].get("agent"), &now["expectations"][1]["agent"]), (None, &json!(true)));
    // Its program is started again and knows of nothing: zesty does.
    let mut next = Agent::new(&h).await;
    next.call("session_use", json!({"name": "lane"})).await.unwrap();
    next.call("rule_disarm", json!({"id": ours})).await.unwrap();
    agent.call("mock_response", json!({"path": "/v1/json", "status": 200})).await.unwrap();
    let all = next.call("rule_disarm_all", json!({"checks": true})).await.unwrap();
    assert_eq!((&all["count"], &all["stay"], state().await), (&json!(1), &json!(["mine"]), before.clone()));

    // An answer that a person changed waits for the next request.
    person("DELETE", "/rules/mine", json!(null)).await;
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let flow = h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0]["id"].clone();
    h.control.ok("POST", &format!("/v1/sessions/default/flows/{flow}/change"), Some(r#"{"status": 503, "arm": true}"#)).await.unwrap();
    next.call("session_use", json!({"name": "default"})).await.unwrap();
    let no = next.call("change_answer", json!({"flow": flow, "status": 404})).await.unwrap_err();
    assert!(no.contains("isn't an agent's"), "{no}");

    // Used up, it makes way, and the agent is told whose it was.
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let changed = next.call("change_answer", json!({"flow": flow, "status": 404})).await.unwrap();
    assert!(changed["note"].as_str().unwrap().contains("which no agent made and which is used up"), "{changed}");

    // A session that an agent made is any agent's, with all that is in it.
    agent.call("session_create", json!({"name": "own", "port": 0, "document": TARGET})).await.unwrap();
    h.control.ok("POST", "/v1/sessions/own/rules", Some(&rule("mine").to_string())).await.unwrap();
    assert_eq!(h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"].as_array().unwrap().iter().filter(|s| s["agent"] == true).count(), 1);
    next.call("session_use", json!({"name": "own"})).await.unwrap();
    next.call("session_reset", json!({})).await.unwrap();
    next.call("expect_add", json!({"expectations": check("agents")})).await.unwrap();
    assert_eq!(next.call("session_end", json!({"name": "own"})).await.unwrap()["expectations"][0]["agent"], true);

    // What nobody has thought about is refused, and nothing is changed by it.
    for (method, path, body) in [("POST", "/v1/agents", r#"{"allow_writes": true}"#), ("POST", "/v1/sessions/lane/targets", r#"{"host": "b.example.test"}"#), ("DELETE", "/v1/sessions/lane/targets/localhost", "")] {
        let (status, no) = h.control.call(method, &format!("{path}?agent=1"), Some(body)).await.unwrap();
        assert!(status == 400 && no["detail"].as_str().unwrap().contains("agent"), "{method} {path}: {no}");
    }
}

/// A person's rule holds a write back, and the agent's own one is harmless. Whatever the person is told to run must not take away more than that one.
#[tokio::test]
async fn an_agent_that_undoes_all_sends_the_person_to_no_command_that_undoes_theirs() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    agents_may(&h, false, false).await;
    h.control.ok("POST", "/v1/sessions", Some(&json!({"name": "lane", "client": {"source": "127.0.0.1"}, "document": LEAVE}).to_string())).await.unwrap();
    let write = async || https(&h, &h.proxy_ca, WRITE).await.unwrap().split(' ').nth(1).unwrap().to_string();
    let (mut agent, mut other) = (Agent::new(&h).await, Agent::new(&h).await);
    for a in [&mut agent, &mut other] {
        a.call("session_use", json!({"name": "lane"})).await.unwrap();
        // Nothing of an agent's is there: nothing to refuse, and nobody to ask.
        assert_eq!(a.call("rule_disarm_all", json!({})).await.unwrap()["stay"], json!(["hold"]));
    }
    for id in ["r1", "two"] {
        agent.call("rule_arm", json!({"rule": {"id": id, "match": {"path": format!("/{id}")}, "respond": {"status": 200}}})).await.unwrap();
    }
    let no = other.call("rule_disarm_all", json!({})).await.unwrap_err();
    assert!(!no.contains("--all"), "{no}");
    assert!(no.contains("`zesty-fault-proxy --session lane disarm r1 --anyway`") && no.contains("`zesty-fault-proxy --session lane disarm two --anyway`"), "{no}");
    for id in ["r1", "two"] {
        h.control.ok("DELETE", &format!("/v1/sessions/lane/rules/{id}"), None).await.unwrap(); // as those commands do
    }
    assert_eq!(write().await, "418", "the person's still holds it");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    // Theirs: whoever is given a command hears what it lets out, as that command may not ask.
    for (tool, args, says) in [("session_end", json!({"name": "other"}), "Ended, a write may reach the real API."), ("rule_disarm", json!({"id": "hold"}), "Undone, a write may reach the real API.")] {
        h.control.call("POST", "/v1/sessions", Some(r#"{"name": "other", "client": {"port": 0}, "document": "version: 1\ntargets: [other.example]\n"}"#)).await.unwrap();
        let no = other.call(tool, args).await.unwrap_err();
        assert!(no.contains("isn't an agent's") && no.contains(says), "{tool}: {no}");
    }
    // And no word of it where nothing gets out.
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "calm", "client": {"port": 0}, "document": "version: 1\ntargets: [localhost]\nrules: [{ id: a, match: { path: /a }, block: {} }]\n"}"#)).await.unwrap();
    other.call("session_use", json!({"name": "calm"})).await.unwrap();
    let no = other.call("rule_disarm", json!({"id": "a"})).await.unwrap_err();
    assert!(no.contains("isn't an agent's") && !no.contains("real API"), "{no}");
}

/// After an update the old zesty runs on until a person restarts it. It knows no mark: with one it would refuse even to arm.
#[tokio::test]
async fn an_older_zesty_is_asked_to_add_but_not_to_take_away_what_may_be_a_persons() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let old = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = old.local_addr().unwrap().to_string();
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = old.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            log.lock().unwrap().push(String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or_default().to_string());
            let body = r#"{"version":"0.6.0","features":["disarm_if_safe"],"agents_allow_writes":false,"agents_read_answers":false,"id":"r1","arm":7,"capture_bodies":true,"disarmed":"r1","now":"Undone, this session still lets no write to its targets through."}"#;
            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await;
        }
    });
    let mut agent = Agent::with(&h, &[("FAULT_PROXY_SECRET", "x"), ("FAULT_PROXY_CONTROL", &addr)]).await;
    agent.call("mock_response", json!({"path": "/v1/json", "status": 200})).await.unwrap();
    agent.call("rule_disarm", json!({"id": "r1"})).await.unwrap(); // its own, by the number that arming gave
    for (tool, args) in [("rule_disarm", json!({"id": "mine"})), ("rule_disarm", json!({"check": "c"})), ("rule_disarm_all", json!({})), ("session_reset", json!({})), ("session_end", json!({"name": "lane"})), ("capture_set", json!({"on": false}))] {
        let no = agent.call(tool, args).await.expect_err(tool);
        assert!(no.contains("older than these tools"), "{tool}: {no}");
    }
    let changes: Vec<String> = seen.lock().unwrap().iter().filter(|l| !l.starts_with("GET ")).cloned().collect();
    assert!(changes.len() == 2 && changes[0].starts_with("POST /v1/sessions/default/rules?") && changes[1].starts_with("DELETE /v1/sessions/default/rules/r1?arm=7 "), "{changes:?}");
    assert!(changes.iter().all(|l| !l.contains("agent=1")), "{changes:?}");
}

/// With a phone that zesty serves; none has to be connected.
#[tokio::test]
async fn an_agent_makes_a_phones_line_bad_only_while_a_person_allows_it() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    agents_may(&h, false, false).await;
    let dir = h.home.path().join("wg");
    let peer = fault_proxy::wireguard::add_peer(&dir, "pixel").unwrap();
    let core = fault_proxy::wireguard::WgCore::new(fault_proxy::wireguard::server_secret(&dir).unwrap(), &[peer]).unwrap();
    assert!(h.shared.devices.wireguard.set(Arc::new(core)).is_ok());
    let allow = async |what: &str, on: bool| { h.control.ok("POST", "/v1/agents", Some(&json!({what: on}).to_string())).await.unwrap(); };
    let line = async || h.control.ok("GET", "/v1/sessions/lane/network", None).await.unwrap();
    let mut agent = Agent::new(&h).await;
    agent.call("session_create", json!({"name": "lane", "wireguard_peer": "pixel", "document": TARGET})).await.unwrap();
    // Neither of the other two brings it along.
    allow("allow_writes", true).await;
    allow("read_answers", true).await;
    let no = agent.call("network", json!({"line": "lift"})).await.unwrap_err();
    assert!(no.contains("for the person to decide") && no.contains("Agents may make a phone's line bad") && no.contains("`zesty-fault-proxy --session lane network lift`"), "{no}");
    // zesty itself refuses too, should a tool forget to ask.
    let (status, no) = h.control.call("POST", "/v1/sessions/lane/network?agent=1", Some(r#"{"line": "lift"}"#)).await.unwrap();
    assert!(status == 409 && no["detail"] == fault_proxy::network::NOT_ALLOWED, "{no}");
    assert_eq!(line().await["line"], "off");
    // Nobody is asked for a permission that wouldn't help: this session has no phone.
    agent.call("session_create", json!({"name": "browser", "port": 0, "document": LEAVE})).await.unwrap();
    let no = agent.call("network", json!({"line": "slow"})).await.unwrap_err();
    assert!(no.contains("has no phone of its own") && !no.contains("for the person to decide"), "{no}");
    agent.call("session_end", json!({"name": "browser"})).await.unwrap();
    agent.call("session_use", json!({"name": "lane"})).await.unwrap();

    allow("slow_phones", true).await;
    allow("allow_writes", false).await;
    let on = agent.call("network", json!({"line": "slow"})).await.unwrap();
    assert!(on["left_secs"] == 60 && on["tell_the_person_now"].as_str().unwrap().contains("can arrive twice") && on.get("in_flows").is_none(), "{on}");
    assert_eq!(agent.call("status", json!({})).await.unwrap()["agents_may_slow_phones"], true);
    let mut other = Agent::new(&h).await;
    other.call("session_use", json!({"name": "lane"})).await.unwrap();
    assert_eq!(other.call("network", json!({"line": "off"})).await.unwrap()["line"], "off", "any agent makes the phone well again");
    // Once its own is over it holds no number any more, and ends another agent's as anybody does.
    assert_eq!(agent.call("network", json!({"line": "off"})).await.unwrap()["line"], "off");
    h.control.ok("POST", "/v1/sessions/lane/network?agent=1", Some(r#"{"line": "slow"}"#)).await.unwrap();
    assert_eq!(agent.call("network", json!({"line": "off"})).await.unwrap()["line"], "off");
    // Taken back: the agent's ends by itself, and it learns why. The one that a person makes then goes on.
    agent.call("network", json!({"line": "slow"})).await.unwrap();
    allow("slow_phones", false).await;
    let over = async { while line().await["line"] != "off" { tokio::time::sleep(Duration::from_millis(50)).await } };
    tokio::time::timeout(Duration::from_secs(4), over).await.expect("over within a second or two");
    assert!(agent.call("network", json!({})).await.unwrap()["ended_early"].as_str().unwrap().ends_with("agents may not do that any more"));
    let theirs = h.control.ok("POST", "/v1/sessions/lane/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    assert_eq!(agent.call("network", json!({"line": "off"})).await.unwrap()["id"], theirs["id"], "its own is over, and this one isn't its own");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(line().await["line"], "slow");
    h.control.ok("DELETE", "/v1/sessions/lane/network", None).await.unwrap();

    // A session of that name that somebody has made since isn't the agent's.
    allow("slow_phones", true).await;
    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    let new = |doc: &str| json!({"name": "lane", "client": {"wireguard_peer": "pixel"}, "document": doc}).to_string();
    h.control.ok("POST", "/v1/sessions", Some(&new(TARGET))).await.unwrap();
    let no = agent.call("network", json!({"line": "lift"})).await.unwrap_err();
    assert!(no.contains("isn't that one any more") && line().await["line"] == "off", "{no}");
    let (status, no) = h.control.call("POST", "/v1/sessions/lane/network?agent=1", Some(r#"{"line": "lift"}"#)).await.unwrap();
    assert!(status == 422 && no["detail"].as_str().unwrap().contains("isn't an agent's"), "{no}");
    h.control.ok("POST", "/v1/sessions/lane/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    let mut other = Agent::new(&h).await;
    other.call("session_use", json!({"name": "lane"})).await.unwrap();
    assert!(other.call("network", json!({"line": "off"})).await.unwrap_err().contains("--session lane network off`"));
    assert_eq!(line().await["line"], "slow");
    h.control.ok("DELETE", "/v1/sessions/lane/network", None).await.unwrap();
    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();

    // In a session with leave for writes only with that switch on too. This one was made while it was.
    allow("allow_writes", true).await;
    agent.call("session_create", json!({"name": "lane", "wireguard_peer": "pixel", "document": LEAVE})).await.unwrap();
    allow("allow_writes", false).await;
    let no = agent.call("network", json!({"line": "lift"})).await.unwrap_err();
    assert!(no.contains("one arrive twice") && no.contains("Agents may let writes through") && line().await["line"] == "off", "{no}");
    assert!(!no.contains("Agents may make a phone's line bad"), "that one is on: {no}");
    // The person is asked once, for all that is missing.
    allow("slow_phones", false).await;
    let no = agent.call("network", json!({"line": "lift"})).await.unwrap_err();
    assert!(no.contains("Agents may make a phone's line bad") && no.contains("Agents may let writes through"), "{no}");
    allow("slow_phones", true).await;
    allow("allow_writes", true).await;
    let on = agent.call("network", json!({"line": "lift"})).await.unwrap();
    assert!(on["warnings"][0].as_str().unwrap().contains("may do it twice") && on["in_flows"].is_string(), "{on}");
    // Its session ends with its line.
    let ended = agent.call("session_end", json!({"name": "lane"})).await.unwrap();
    assert!(ended["unchecked"].as_str().unwrap().contains("bad on purpose"), "{ended}");
}

#[tokio::test]
async fn an_agent_sees_no_value_of_an_answer_until_a_person_allows_it() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    agents_may(&h, true, false).await;
    let mut agent = Agent::new(&h).await;
    agent.call("capture_set", json!({"on": true})).await.unwrap();
    let flow = |c: &fault_proxy::client::Client| { let c = c.clone(); async move { c.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0]["id"].clone() } };
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let id = flow(&h.control).await;
    let seen = agent.call("flow_get", json!({"flow": id, "include_body": true})).await.unwrap();
    assert!(seen["answer"].get("body").is_none() && seen["answer"]["fields"]["leaked"] == "true or false" && seen["answer"]["note"].as_str().unwrap().contains("for the person to decide"), "{seen}");
    let dir = tempfile::tempdir().unwrap();
    let har = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    for (tool, args) in [("change_answer", json!({"flow": id, "status": 500, "arm": false})), ("fixture_from_flow", json!({"flow": id})), ("har_export", json!({"path": har("a")})), ("session_end", json!({"name": "default", "har_path": har("b")}))] {
        let no = agent.call(tool, args).await.unwrap_err();
        assert!(no.contains("not done") && no.contains("may not read"), "{tool}: {no}");
    }
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    agent.call("har_export", json!({"path": har("c"), "share": true})).await.unwrap();
    assert!(!std::fs::read_to_string(har("c")).unwrap().contains("leaked"));
    let changed = agent.call("change_answer", json!({"flow": id, "status": 500, "id": "mine"})).await.unwrap();
    assert!(!changed.to_string().contains("leaked"), "{changed}");
    agent.call("rule_disarm", json!({"id": "mine"})).await.unwrap();
    // Nor in a rule that a person made of one.
    h.control.ok("POST", &format!("/v1/sessions/default/flows/{id}/change"), Some(r#"{"body": {"name": "PRIVATE-ANN"}, "id": "theirs"}"#)).await.unwrap();
    for tool in ["rule_list", "status"] {
        let said = agent.call(tool, json!({})).await.unwrap().to_string();
        assert!(said.contains("theirs") && !said.contains("PRIVATE-ANN"), "{tool}: {said}");
    }
}

#[tokio::test]
async fn status_says_at_one_look_what_is_going_on_and_what_it_doesnt_know() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    agents_may(&h, false, false).await;
    for n in 0..14 {
        let (doc, client) = if n == 12 { (LEAVE, json!({"port": 0})) } else { ("version: 1\ntargets: [localhost]\n", json!({"port": 0})) };
        h.control.ok("POST", "/v1/sessions", Some(&json!({"name": format!("s{n:02}"), "client": client, "document": doc}).to_string())).await.unwrap();
    }
    for _ in 0..7 {
        https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    }
    let used = || h.shared.sessions.lock().unwrap().get("s12").unwrap().last_active;
    let before = used();
    let mut agent = Agent::new(&h).await;
    agent.call("mock_response", json!({"path": "/x", "status": 503})).await.unwrap();
    let now = agent.call("status", json!({})).await.unwrap();
    let names: Vec<&str> = now["sessions"].as_array().unwrap().iter().filter_map(|s| s["name"].as_str()).collect();
    assert!(names.len() == 10 && now["sessions"].as_array().unwrap().len() == 10 && names.contains(&"default") && names.contains(&"s12"), "those that matter are never left out: {names:?}");
    assert!(now["sessions_left_out"].as_str().unwrap().starts_with("5 more, none of them with anything armed"), "{now}");
    let text = agent.ask("tools/call", json!({"name": "status", "arguments": {}})).await["result"]["content"][0]["text"].take();
    assert!(text.as_str().unwrap().contains("sessions: 10") && text.as_str().unwrap().contains("sessions_left_out: 5 more"), "{text}");
    assert_eq!((now["flows"].as_array().unwrap().len(), now["rules"].as_array().unwrap().len(), &now["session"]), (5, 1, &json!("default")));
    assert_eq!((&now["agents_may_let_writes_through"], &now["agents_may_read_answers"], now.get("not_known")), (&json!(false), &json!(false), None));
    assert_eq!(now["devices"][0]["is"].as_str().unwrap().split(':').next(), Some("whatever uses this proxy port"), "{}", now["devices"]);
    assert!(now["devices"][0].get("ca_placed").is_none());
    assert_eq!(used(), before, "looking keeps no other session alive");
}

#[tokio::test]
async fn an_agents_server_comes_up_before_zesty_and_works_once_it_runs() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let dir = tempfile::tempdir().unwrap();
    let mut agent = Agent::with(&h, &[("FAULT_PROXY_HOME", dir.path().to_str().unwrap())]).await;
    let no = agent.call("status", json!({})).await.unwrap_err();
    assert!(no.contains("secret"), "it has none yet: {no}");
    std::fs::write(dir.path().join("control-secret"), "test-secret").unwrap();
    assert_eq!(agent.call("status", json!({})).await.unwrap()["session"], "default");
}

#[tokio::test]
async fn a_schema_is_short_and_a_null_that_it_doesnt_name_is_still_taken() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    let tools = agent.ask("tools/list", json!({})).await["result"]["tools"].take();
    let text = tools.to_string();
    for noise in ["$schema", "uint64", "\"null\"", "\"minimum\":0"] {
        assert!(!text.contains(noise), "{noise}");
    }
    assert!(text.len() < 26_000, "each agent reads all of it: {} bytes", text.len());
    // An argument that isn't needed is left out, says the schema. Some clients send null for it all the same.
    let null = json!({"path": "/x", "status": 503, "times": null, "host": null, "method": null});
    agent.call("mock_response", null).await.unwrap();
    assert!(agent.call("session_create", json!({"name": "a", "doc": TARGET})).await.unwrap_err().contains("doc"), "a slip is still refused");
    assert!(agent.call("mock_response", json!({"path": "/x", "status": -1})).await.is_err());
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn an_undo_by_number_leaves_what_somebody_put_in_its_place_and_all_takes_the_checks_along() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    let made = agent.call("rule_arm", json!({"rule": {"id": "a", "match": {"path": "/a"}, "block": {}}})).await.unwrap();
    h.control.ok("DELETE", "/v1/sessions/default/rules/a", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "a", "match": {"path": "/b"}, "block": {}}"#)).await.unwrap();
    assert!(agent.call("rule_disarm", json!({"id": "a", "arm": made["arm"]})).await.unwrap_err().contains("re-armed since"));
    agent.call("expect_add", json!({"expectations": [{"name": "one, two", "match": {"path": "/a"}, "count": 1}, {"name": "three", "match": {"path": "/b"}, "count": 1}]})).await.unwrap();
    assert_eq!(agent.call("rule_disarm_all", json!({})).await.unwrap()["checks"], 2, "they stay unless asked");
    assert_eq!(agent.call("rule_disarm_all", json!({"checks": true})).await.unwrap()["checks"], 0);
    assert_eq!(agent.call("verify", json!({})).await.unwrap()["expectations"], json!([]));
    // A saved run keeps its checks: then nothing goes, not only the half.
    let kept = json!({"name": "kept", "save_run": true, "document": "version: 1\ntargets: [localhost]\nrules: [{ id: r, match: { path: /a }, block: {} }]\nexpect: [{ name: n, match: { path: /a }, count: 1 }]\n"});
    agent.call("session_create", kept).await.unwrap();
    assert!(agent.call("rule_disarm_all", json!({"checks": true})).await.unwrap_err().contains("nothing was undone"));
    let now = agent.call("status", json!({})).await.unwrap();
    assert_eq!((now["rules"].as_array().unwrap().len(), now["summary"]["expectations"].as_array().unwrap().len()), (1, 1), "{now}");
}

#[tokio::test]
async fn an_answer_is_of_one_session_also_when_the_agent_turns_to_another_meanwhile() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    for name in ["a", "b"] {
        let document = format!("version: 1\ntargets: [localhost]\nrules: [{{ id: of-{name}, match: {{ path: /{name} }}, block: {{}} }}]\n");
        agent.call("session_create", json!({"name": name, "port": 0, "document": document})).await.unwrap();
    }
    for n in 0..20 {
        let (from, to) = if n % 2 == 0 { ("b", "a") } else { ("a", "b") };
        // Both sent at once.
        let ids = [agent.id + 1, agent.id + 2];
        agent.id += 2;
        let call = |id: u64, tool: &str, args: serde_json::Value| format!("{}\n", json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}}));
        agent.stdin.write_all((call(ids[0], "status", json!({})) + &call(ids[1], "session_use", json!({"name": to}))).as_bytes()).await.unwrap();
        for _ in 0..2 {
            let v: serde_json::Value = serde_json::from_str(&agent.lines.next_line().await.unwrap().unwrap()).unwrap();
            if v["id"] == ids[0] {
                let s = &v["result"]["structuredContent"];
                assert_eq!((&s["summary"]["session"], &s["rules"][0]["id"]), (&s["session"], &json!(format!("of-{}", s["session"].as_str().unwrap()))), "round {n} from {from}: {s}");
            }
        }
    }
}

#[tokio::test]
async fn an_agent_is_told_when_a_fault_can_never_fire_and_when_an_argument_means_nothing() {
    use serde_json::json;
    let h = harness("version: 1\n", false).await;
    let mut agent = Agent::new(&h).await;
    assert_eq!(agent.info["serverInfo"]["name"], "zesty-fault-proxy");
    agent.call("session_create", json!({"name": "a"})).await.unwrap();
    let lost = agent.call("mock_response", json!({"path": "/x", "status": 503})).await.unwrap();
    assert!(lost["warnings"][0].as_str().unwrap().contains("never see a request") && lost["session"] == "a", "{lost}");
    let raw = agent.ask("tools/call", json!({"name": "mock_response", "arguments": {"path": "/x", "status": 503}})).await;
    assert!(raw["result"]["content"][0]["text"].as_str().unwrap().contains("never see a request"), "in the text as well: {raw}");
    let named = agent.call("mock_response", json!({"path": "/x", "status": 503, "host": "localhost"})).await.unwrap();
    assert!(named.get("warnings").is_none(), "nothing to say: {named}");
    agent.call("session_create", json!({"name": "b", "document": TARGET})).await.unwrap();
    let elsewhere = agent.call("mock_response", json!({"path": "/x", "status": 503, "host": "other.example"})).await.unwrap();
    assert!(elsewhere["warnings"][0].as_str().unwrap().contains("never applies") && elsewhere["session"] == "b", "{elsewhere}");
    assert_eq!(agent.call("scenario_arm", json!({"document": TARGET})).await.unwrap()["session"], "b");

    // What a new session's document can't do is said at once, and only that.
    let made = agent.call("session_create", json!({"name": "c", "use": false, "document": "version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /ok }]\nrules:\n  - { id: lost, match: { host: other.example, path: /x }, respond: { status: 503 } }\n  - { id: fine, match: { method: POST, path: /ok }, throttle: { latency_ms: 1 } }\n"})).await.unwrap();
    let said = made["warnings"].as_array().unwrap();
    assert!(said.len() == 1 && said[0].as_str().unwrap().starts_with("lost: "), "{made}");
    assert!(agent.call("session_create", json!({"name": "d", "use": false, "document": TARGET})).await.unwrap().get("warnings").is_none());
    let unnamed = agent.call("session_create", json!({"name": "e", "use": false, "document": "version: 1\ntargets: [localhost]\nrules:\n  - { match: { path: /x }, respond: { status: 503 } }\n  - { match: { host: other.example, path: /x }, respond: { status: 503 } }\n"})).await.unwrap();
    assert!(unnamed["warnings"][0].as_str().unwrap().starts_with("r2: "), "by the id it got: {unnamed}");
    let late = agent.call("rule_arm", json!({"rule": {"match": {"path": "/pay", "method": "POST"}, "forward": {"delay_ms": 10}}})).await.unwrap();
    assert!(late["warnings"][0].as_str().unwrap().starts_with(&format!("{}: ", late["id"].as_str().unwrap())), "by the id it got: {late}");

    // Meant for another session, or a fault that would never stop: nothing is armed.
    let armed = async |s: &str| h.control.ok("GET", &format!("/v1/sessions/{s}/rules"), None).await.unwrap()["rules"].as_array().unwrap().len();
    let before = (armed("a").await, armed("b").await);
    let no = agent.call("mock_response", json!({"path": "/x", "status": 503, "session": "a"})).await.unwrap_err();
    assert!(no.contains("session_use"), "{no}");
    let no = agent.call("mock_response", json!({"path": "/x", "status": 503, "time": 1})).await.unwrap_err();
    assert!(no.contains("`time`") && no.contains("times"), "what it does take: {no}");
    assert_eq!((armed("a").await, armed("b").await), before);
    assert!(agent.call("verify", json!({"session": "a"})).await.unwrap_err().contains("It takes: nothing."), "also a tool that takes nothing");
    assert!(agent.call("verify", json!({"random_string": "x"})).await.is_ok(), "what some clients send to a tool that takes nothing");
    assert!(agent.call("flows_list", json!({"random_string": "x"})).await.is_err());

    // Nor does a value that means nothing, or two that exclude each other.
    let before = armed("b").await;
    for (tool, args, says) in [
        ("rule_arm", json!({"rule": {"match": {"path": "/x"}, "block": {}}, "position": "lats"}), "last"),
        ("mock_response", json!({"path": "/x", "status": 200, "sequence": [{"status": 500}]}), "sequence"),
        ("mock_response", json!({"path": "/x", "body": {}, "sequence": [{"status": 500}]}), "sequence"),
        ("fault_flaky", json!({"path": "/x", "probability": 0.5, "status": 500, "kind": "reset"}), "kind"),
        ("rules_explain", json!({"flow": 1, "headers": ["a: b"]}), "either"),
        ("rules_explain", json!({"flow": 1, "body": "{}"}), "either"),
    ] {
        let no = agent.call(tool, args.clone()).await.unwrap_err();
        assert!(no.contains(says), "{tool} {args}: {no}");
    }
    assert_eq!(armed("b").await, before);
}

#[tokio::test]
async fn an_agent_gets_each_reply_once_and_every_error_in_one_shape() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    for _ in 0..25 {
        https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    }
    let raw = agent.ask("tools/call", json!({"name": "flows_list", "arguments": {}})).await["result"].take();
    let flows = raw["structuredContent"]["flows"].as_array().unwrap();
    assert_eq!((flows.len(), raw["content"].as_array().unwrap().len(), raw["content"][0]["text"].as_str()), (20, 1, Some("flows: 20")));
    assert!(flows.iter().all(|f| f.as_object().unwrap().values().all(|v| !v.is_null()) && f["path"] == "/v1/json"), "{}", flows[0]);
    let checked = agent.ask("tools/call", json!({"name": "verify", "arguments": {}})).await["result"].take();
    assert!(checked["structuredContent"]["passed"].is_null() && checked["content"][0]["text"].as_str().unwrap().contains("passed: null"), "nothing was checked: {checked}");
    let status = agent.ask("tools/call", json!({"name": "status", "arguments": {}})).await["result"]["content"][0]["text"].take();
    assert!(status.as_str().unwrap().contains("version: ") && status.as_str().unwrap().contains("summary: ("), "{status}");
    let ca = agent.call("ca_info", json!({})).await.unwrap();
    assert_eq!(ca.as_object().unwrap().keys().collect::<Vec<_>>(), ["sha256"]);

    for (tool, args) in [
        ("flow_get", json!({"flow": 999})),
        ("rule_arm", json!({"rule": {"match": {"path": "/a"}, "respond": {"status": 1}}})),
        ("rule_arm", json!({"rule": "x"})),
        ("rule_disarm", json!({"id": "no-such"})),
        ("rule_disarm", json!({"id": "a b"})),
        ("run_get", json!({"id": "0".repeat(32)})),
        ("wait_for", json!({})),
        ("session_summary", json!({})),
        ("rules_lint", json!({})),
        ("mock_response", json!({"path": "/x", "status": 503, "time": 1})),
        ("session_end", json!({"name": "lane", "har_share": true})),
        ("har_export", json!({"path": "/no/such/folder/x.har"})),
    ] {
        let raw = agent.ask("tools/call", json!({"name": tool, "arguments": args})).await;
        let error = &raw["result"]["structuredContent"];
        assert!(raw["result"]["isError"] == true && error["detail"].is_string(), "{tool} {args}: {raw}");
        assert_eq!(raw["result"]["content"][0]["text"], error["detail"], "the reason, as text too");
        assert!(error.as_object().unwrap().keys().all(|k| ["detail", "status"].contains(&k.as_str())), "{tool}: {error}");
    }
}

#[tokio::test]
async fn an_agent_waits_for_an_arrival_and_sees_the_counts_with_the_tools_that_are_left() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    let tools = agent.ask("tools/list", json!({})).await["result"]["tools"].as_array().unwrap().clone();
    assert!(tools.iter().all(|t| !["wait_for", "session_summary"].contains(&t["name"].as_str().unwrap())));

    for (gone, now) in [("wait_for", "wait_for_flow"), ("session_summary", "status"), ("fault_status", "fail"), ("fault_delay", "fail"), ("fault_connection", "fail")] {
        let no = agent.call(gone, json!({"match": {"path": "/x"}})).await.unwrap_err();
        assert!(no.contains(&format!("{gone} is gone")) && no.contains(&format!("use {now}")) && no.contains("structuredContent"), "{no}");
    }
    assert!(agent.call("no_such", json!({})).await.unwrap_err().contains("no tool no_such"));

    // A request that is still held has arrived, told from others by its header, and has no outcome yet.
    let held = agent.call("rule_arm", json!({"rule": {"match": {"path": "/v1/json"}, "forward": {"delay_ms": 3000}}})).await.unwrap()["id"].clone();
    let request = get("/v1/json").replace("Connection:", "X-Try: 2\r\nConnection:");
    let (here, _) = tokio::join!(
        async {
            let here = agent.call("wait_for_flow", json!({"match": {"path": "/v1/json", "headers": {"x-try": "2"}}, "timeout_ms": 2000})).await;
            let done = agent.call("wait_for_flow", json!({"path": "/v1/json", "timeout_ms": 100})).await;
            let other = agent.call("wait_for_flow", json!({"match": {"path": "/v1/json", "headers": {"x-try": "3"}}, "timeout_ms": 100})).await;
            let twice = agent.call("wait_for_flow", json!({"match": {"path": "/v1/json"}, "count": 2, "timeout_ms": 100})).await;
            assert!(done.is_err() && other.is_err() && twice.is_err(), "{done:?} {other:?} {twice:?}");
            here
        },
        https(&h, &h.proxy_ca, &request),
    );
    assert_eq!(here.unwrap()["matched"], 1);
    assert_eq!(agent.call("wait_for_flow", json!({"rule": held, "status": 200})).await.unwrap()["matched"], 1);
    for also in [json!({"rule": "x"}), json!({"host": "x"}), json!({"status": 200}), json!({"outcome": "served"}), json!({"path": "/x"}), json!({"method": "GET"}), json!({"since": 1}), json!({"after": 1})] {
        let mut args = json!({"match": {"path": "/v1/json"}, "timeout_ms": 100});
        args.as_object_mut().unwrap().extend(also.as_object().unwrap().clone());
        assert!(agent.call("wait_for_flow", args).await.unwrap_err().contains("`match`"), "{also}");
    }

    agent.call("expect_add", json!({"expectations": [{"name": "asked", "match": {"path": "/v1/json"}, "count": 1}]})).await.unwrap();
    let summary = agent.call("status", json!({})).await.unwrap()["summary"].clone();
    assert_eq!((&summary["flows"]["by_rule"][held.as_str().unwrap()], &summary["expectations"][0]["name"]), (&json!(1), &json!("asked")), "{summary}");

    // The session is gone: said as the daemon says it.
    agent.call("session_create", json!({"name": "gone"})).await.unwrap();
    h.control.ok("DELETE", "/v1/sessions/gone", None).await.unwrap();
    let no = agent.ask("tools/call", json!({"name": "status", "arguments": {}})).await["result"].take();
    assert_eq!((&no["isError"], &no["structuredContent"]["status"]), (&json!(true), &json!(404)), "{no}");
}

#[tokio::test]
async fn an_agents_fixture_can_be_armed_whatever_the_path_holds_and_answers_that_path_only() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    agent.call("capture_set", json!({"on": true})).await.unwrap();
    for (path, other, field) in [("/v1/json", "/v1/jsonx", "path"), ("/v1/{x}/a.b", "/v1/7/a.b", "path"), ("/v1/a*/b", "/v1/aa/b", "path_regex"), ("/v1/**", "/v1/z", "path_regex")] {
        https(&h, &h.proxy_ca, &get(path)).await.unwrap();
        let flow = agent.call("flows_list", json!({"limit": 1})).await.unwrap()["flows"][0].clone();
        assert_eq!(flow["path"], path.replace('{', "%7B").replace('}', "%7D"), "a brace is kept encoded, and means itself");
        let mut rule = agent.call("fixture_from_flow", json!({"flow": flow["id"]})).await.unwrap()["rule"].clone();
        assert!(rule["match"][field].is_string() && rule["match"].as_object().unwrap().len() == 3, "{rule}");
        rule["respond"]["body"] = json!("FIXTURE");
        let id = agent.call("rule_arm", json!({"rule": rule})).await.unwrap()["id"].clone();
        assert!(https(&h, &h.proxy_ca, &get(path)).await.unwrap().contains("FIXTURE"), "{path}");
        assert!(!https(&h, &h.proxy_ca, &get(other)).await.unwrap().contains("FIXTURE"), "{other} is another");
        agent.call("rule_disarm", json!({"id": id})).await.unwrap();
    }
}

#[tokio::test]
async fn an_agent_makes_a_payment_fail_and_says_so_in_the_daemons_words() {
    use serde_json::json;
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: POST, path: \"/**\" }}]\n"), false).await;
    let mut agent = Agent::new(&h).await;
    let pay = "POST /v1/pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    https(&h, &h.proxy_ca, pay).await.unwrap();
    let hits = h.upstream_hits.load(Ordering::SeqCst);

    let why = agent.call("fail", json!({"what": "payment"})).await.unwrap_err();
    assert!(why.contains("POST /v1/pay"), "names what it could be: {why}");
    let seen = agent.call("fail", json!({"what": "payment", "guess": true, "arm": false})).await.unwrap();
    assert!(seen["guessed"]["path"] == "/v1/pay" && seen["rule"]["respond"]["status"] == 402 && seen.get("id").is_none(), "{seen}");
    assert!(agent.call("rule_list", json!({})).await.unwrap()["rules"].as_array().unwrap().is_empty(), "only looked at");

    let raw = agent.ask("tools/call", json!({"name": "fail", "arguments": {"what": "payment", "path": "/v1/pay"}})).await["result"].take();
    let made = &raw["structuredContent"];
    assert!(raw["content"][0]["text"].as_str().unwrap().contains(made["note"].as_str().unwrap()), "the sentence whole, in the text as well: {raw}");
    assert!(made.get("rule").is_none() && made["armed"]["status"] == 402 && made["session"] == "default" && made["until_undone"] == true, "{made}");
    for _ in 0..2 {
        assert!(https(&h, &h.proxy_ca, pay).await.unwrap().starts_with("HTTP/1.1 402"));
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "none was real");
    let served = agent.call("wait_for_flow", json!({"rule": made["id"], "outcome": made["outcome"], "count": 2, "timeout_ms": 2000})).await.unwrap();
    assert_eq!(served["matched"], 2);
    let no = agent.call("fail", json!({"what": "payment", "path": "/v1/pay", "times": 1})).await.unwrap_err();
    assert!(no.contains("would be real"), "{no}");
    assert!(agent.call("fail", json!({"what": "login", "time": 1})).await.unwrap_err().contains("no argument `time`"));
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn an_agent_saves_a_run_and_reads_it_back_without_its_flows() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    let made = agent.call("session_create", json!({"name": "lane", "document": TARGET, "save_run": true, "label": "build 42"})).await.unwrap();
    let run = made["run_id"].clone();
    for _ in 0..2 {
        https(&h, &h.proxy_ca, &get("/x").replace("Connection:", "X-Fault-Session: lane\r\nConnection:")).await.unwrap();
    }
    let no = agent.call("session_end", json!({"name": "lane"})).await.unwrap_err();
    assert!(no.contains(run.as_str().unwrap()), "which run it records: {no}");
    assert_eq!(agent.call("session_list", json!({})).await.unwrap()["current"], "lane", "not ended");
    let ended = agent.call("session_end", json!({"name": "lane", "run_id": run})).await.unwrap();
    assert_eq!((&ended["run"]["state"], &ended["run"]["id"]), (&json!("saved"), &run), "{ended}");

    agent.call("session_create", json!({"name": "second", "save_run": true})).await.unwrap();
    let id = agent.call("session_list", json!({})).await.unwrap()["sessions"].as_array().unwrap().iter().find(|s| s["name"] == "second").unwrap()["run_id"].clone();
    agent.call("session_end", json!({"name": "second", "run_id": id})).await.unwrap();
    let all = agent.call("runs_list", json!({})).await.unwrap();
    assert_eq!((all["runs"].as_array().unwrap().len(), &all["left_out"]), (2, &json!(0)), "{all}");
    let one = agent.call("runs_list", json!({"limit": 1})).await.unwrap();
    assert_eq!((&one["runs"][0]["id"], one["runs"].as_array().unwrap().len(), &one["left_out"]), (&id, 1, &json!(1)), "the newest: {one}");

    let saved = agent.call("run_get", json!({"id": run})).await.unwrap();
    assert_eq!((&saved["header"]["label"], &saved["header"]["total"]), (&json!("build 42"), &json!(2)));
    assert_eq!((saved["flows"].as_array().unwrap().len(), &saved["flows_left_out"]), (0, &json!(2)), "{saved}");
    let saved = agent.call("run_get", json!({"id": run, "flows": 1})).await.unwrap();
    assert_eq!((&saved["flows"][0]["id"], &saved["flows_left_out"]), (&json!(2), &json!(1)), "the newest: {saved}");
    for bad in ["", "../default", "0 HTTP/1.1\r\nX: y"] {
        assert!(agent.call("run_get", json!({"id": bad})).await.unwrap_err().contains("runs_list"), "{bad}: not sent on");
    }
    assert!(agent.call("devices_list", json!({})).await.unwrap()["devices"].is_array());
}

#[tokio::test]
async fn sessions_keep_rules_and_flows_apart_and_the_header_never_leaks() {
    // Session "b" targets localhost with a 503; `default` targets nothing. The host is decrypted for everyone because
    // one session targets it, but only requests routed to "b" see its rule.
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - id: down\n    match: { path: /x }\n    respond: { status: 503 }\n";
    let (status, _) = h.control.call("POST", "/v1/sessions", Some(&serde_json::json!({"name": "b", "document": doc}).to_string())).await.unwrap();
    assert_eq!(status, 201);

    let plain = https(&h, &h.proxy_ca, &get("/x")).await.unwrap();
    assert!(plain.starts_with("HTTP/1.1 200"), "{plain}");
    // A fault where the app isn't: said, but not of a session with an address of its own, which waits for that one.
    let own = serde_json::json!({"name": "own", "client": {"source": "10.0.2.15"}, "document": doc});
    assert_eq!(h.control.call("POST", "/v1/sessions", Some(&own.to_string())).await.unwrap().0, 201);
    let warned = async |session: &str| {
        let ask = serde_json::json!({"what": "error", "status": 500, "method": "GET", "path": "/z", "arm": false});
        h.control.ok("POST", &format!("/v1/sessions/{session}/fail"), Some(&ask.to_string())).await.unwrap()["warnings"].to_string().contains("that of default has some")
    };
    assert!(warned("b").await && !warned("own").await);
    let routed = https(&h, &h.proxy_ca, "GET /x HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: b\r\nConnection: close\r\n\r\n").await.unwrap();
    assert!(routed.starts_with("HTTP/1.1 503"), "{routed}");
    let forwarded = https(&h, &h.proxy_ca, "GET /y HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: b\r\nConnection: close\r\n\r\n").await.unwrap();
    assert!(forwarded.contains(r#""leaked":false"#), "the session header reached the backend: {forwarded}");
    assert!(!warned("b").await, "it comes here too");

    assert_eq!(h.connections.load(Ordering::SeqCst), 2, "separate sessions");
    assert_eq!(default_summary(&h).by_outcome.get("forwarded"), Some(&1));
    let b = h.control.ok("GET", "/v1/sessions/b/summary", None).await.unwrap();
    assert_eq!(b["flows"]["by_rule"]["down"], 1);
    assert_eq!(b["flows"]["by_outcome"]["forwarded"], 1);

    // Ending returns the final summary; the name is then free and `default` can't be ended.
    let ended = h.control.ok("DELETE", "/v1/sessions/b", None).await.unwrap();
    assert_eq!(ended["flows"]["total"], 2);
    assert_eq!(h.control.call("GET", "/v1/sessions/b/rules", None).await.unwrap().0, 404);
    assert_eq!(h.control.call("DELETE", "/v1/sessions/default", None).await.unwrap().0, 409);
}

#[tokio::test]
async fn a_write_to_a_host_another_session_targets_is_blocked_until_its_own_session_allows_it() {
    let h = harness("version: 1\n", false).await; // `default` targets nothing
    let send = |method: &str, session: &str| format!("{method} /v1/pay HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: {session}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
    let create = async |body: serde_json::Value| h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap();
    create(serde_json::json!({"name": "lane", "document": TARGET})).await;
    create(serde_json::json!({"name": "payer", "document": "version: 1\nallow_writes: [{ method: [POST], path: /v1/pay }]\n"})).await;
    let hits = || h.upstream_hits.load(Ordering::SeqCst);

    for session in ["lane", "default", "payer"] {
        for (method, status, reaches) in [("POST", if session == "payer" { "200" } else { "403" }, usize::from(session == "payer")), ("GET", "200", 1)] {
            let before = hits();
            let out = https(&h, &h.proxy_ca, &send(method, session)).await.unwrap();
            assert!(out.starts_with(&format!("HTTP/1.1 {status}")), "{method} in {session}: {out}");
            assert_eq!(hits() - before, reaches, "{method} in {session}");
        }
    }
    assert!(https(&h, &h.proxy_ca, &send("PUT", "payer")).await.unwrap().starts_with("HTTP/1.1 403"), "only what payer allows");
    let before = hits();
    for name in ["other.example", "other.example:443", "localhost\r\nHost: other.example"] {
        let out = https(&h, &h.proxy_ca, &send("POST", "payer").replace("Host: localhost", &format!("Host: {name}"))).await.unwrap_or_default();
        assert!(!out.starts_with("HTTP/1.1 200"), "{name}: {out}");
    }
    assert_eq!(hits(), before, "a write allowed for one host doesn't carry another's name");
    assert!(https(&h, &h.proxy_ca, &send("POST", "payer").replace("Host: localhost", &format!("Host: LOCALHOST:{}", h.upstream_port))).await.unwrap().starts_with("HTTP/1.1 200"), "its own name, with a port");
    for (session, says) in [("lane", "answer it with a rule"), ("default", "another one did")] {
        let out = https(&h, &h.proxy_ca, &send("PUT", session)).await.unwrap();
        assert!(out.contains(&format!("session \\\"{session}\\\" doesn't allow this write")) && out.contains(says), "{out}");
    }
    assert_eq!(default_summary(&h).by_outcome.get("blocked"), Some(&2), "recorded where it arrived");

    // The device's own session ends mid-connection: it lands in `default`, and its write still stays here.
    let port = create(serde_json::json!({"name": "phone", "client": {"port": 0}, "document": TARGET})).await["port"].as_u64().unwrap() as u16;
    let mut open = tls_via(([127, 0, 0, 1], port).into(), h.upstream_port, &h.proxy_ca).await.unwrap();
    for name in ["phone", "lane"] {
        h.control.ok("DELETE", &format!("/v1/sessions/{name}"), None).await.unwrap();
    }
    let before = hits();
    open.write_all(send("POST", "gone").as_bytes()).await.unwrap();
    let mut first = [0; 12];
    open.read_exact(&mut first).await.unwrap();
    assert_eq!((&first, hits() - before), (b"HTTP/1.1 403", 0), "even with no session left that targets the host");
}

#[tokio::test]
async fn a_connection_open_before_its_host_is_a_target_is_closed_when_a_session_targets_it() {
    let h = harness("version: 1\n", true).await;
    let post = "POST /v1/pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}";
    let create = |name: &str, doc: &str| serde_json::json!({"name": name, "document": format!("version: 1\n{doc}")}).to_string();
    let hits = || h.upstream_hits.load(Ordering::SeqCst);
    let rule = r#"{"match": {"host": "localhost", "path": "/x"}, "respond": {"status": 503}}"#;
    // Each way a session can come to target a host, after one that names another host and must close nothing.
    for (path, other, ours) in [
        ("/v1/sessions", create("a", "targets: [other.test]"), create("b", "targets: [localhost]")),
        ("/v1/sessions/bare/rules", rule.replace("localhost", "other.test"), rule.into()),
        ("/v1/sessions/bare/scenarios", format!("version: 1\nrules: [{}]", rule.replace("localhost", "other.test")), format!("version: 1\nrules: [{rule}]")),
    ] {
        h.control.ok("POST", "/v1/sessions", Some(&create("bare", ""))).await.unwrap();
        let mut open = tls_via(h.proxy, h.upstream_port, &h.upstream_ca).await.expect("tunnelled: the upstream's own certificate");
        let mut buf = [0; 4096];
        h.control.ok("POST", path, Some(&other)).await.unwrap();
        for _ in 0..2 {
            let before = hits();
            open.write_all(post.as_bytes()).await.unwrap();
            assert!(open.read(&mut buf).await.unwrap() > 0 && hits() == before + 1, "{path}: still open, unread");
        }
        h.control.ok("POST", path, Some(&ours)).await.unwrap();
        let before = hits();
        let closed = async { open.write_all(post.as_bytes()).await.is_err() || matches!(open.read(&mut buf).await, Ok(0) | Err(_)) };
        assert!(tokio::time::timeout(Duration::from_secs(5), closed).await.expect("closed, not left hanging"), "{path}");
        assert_eq!(hits(), before, "{path}: its last write went nowhere");
        assert!(tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.is_ok(), "{path}: the next connection is decrypted");
        for name in ["a", "b", "bare"] {
            let _ = h.control.call("DELETE", &format!("/v1/sessions/{name}"), None).await;
        }
    }
}

#[tokio::test]
async fn a_tunnel_to_an_address_is_read_when_its_hello_names_a_target() {
    let h = harness("version: 1\n", true).await;
    let to = format!("127.0.0.1:{}", h.upstream_port);
    let tunnel = async |root: &[u8]| tls_on(tunnel_via(h.proxy, &to).await.unwrap(), root).await;
    let post = b"POST /v1/pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    // Nobody reads that name: it goes where the CONNECT says, unread.
    let mut open = tunnel(&h.upstream_ca).await.expect("the upstream's own certificate");
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "a", "document": "version: 1\ntargets: [localhost]\n"}"#)).await.unwrap();
    // It is a target now: the open one is closed, and the next one is read.
    let mut rest = Vec::new();
    let closed = async { open.write_all(post).await.is_err() || open.read_to_end(&mut rest).await.map_or(true, |n| n == 0) };
    assert!(tokio::time::timeout(Duration::from_secs(5), closed).await.expect("closed, not left hanging"));
    let mut tls = tunnel(&h.proxy_ca).await.expect("decrypted: our certificate");
    tls.write_all(post).await.unwrap();
    let mut answer = String::new();
    let _ = tls.read_to_string(&mut answer).await;
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

fn hello_for(name: &'static str) -> Vec<u8> {
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap();
    let config = config.with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
    let mut hello = Vec::new();
    rustls::ClientConnection::new(Arc::new(config), ServerName::try_from(name).unwrap()).unwrap().write_tls(&mut hello).unwrap();
    hello
}

/// A name in the hello that nobody reads changes nothing: the server that the CONNECT names gets every byte, not the one of that name.
#[tokio::test]
async fn an_unread_tunnel_goes_where_its_connect_says_whatever_its_hello_names() {
    let h = harness("version: 1\ntargets: [api.example.com]\n", true).await;
    let sock = tunnel_via(h.proxy, &format!("127.0.0.1:{}", h.upstream_port)).await.unwrap();
    let mut tls = tls_to(sock, &h.upstream_ca, "other.invalid").await.expect("the server's own certificate");
    tls.write_all(get("/a").as_bytes()).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(5), head_of(&mut tls)).await.unwrap().starts_with("HTTP/1.1 200"));
    // And when it is known before anything was dialled, as it came with the CONNECT.
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (to, hello) = (server.local_addr().unwrap(), hello_for("other.invalid"));
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(&[format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").as_bytes(), &hello].concat()).await.unwrap();
    let (mut arrived, _) = tokio::time::timeout(Duration::from_secs(5), server.accept()).await.expect("it arrives there").unwrap();
    let mut got = vec![0; hello.len()];
    tokio::time::timeout(Duration::from_secs(5), arrived.read_exact(&mut got)).await.unwrap().unwrap();
    assert_eq!(got, hello);
}

/// Half a hello says nothing yet of where the rest is to go, so none of it goes on.
#[tokio::test]
async fn a_tunnel_that_ends_within_its_hello_is_refused() {
    let h = harness(TARGET, true).await;
    let mut sock = tunnel_via(h.proxy, &format!("127.0.0.1:{}", h.upstream_port)).await.unwrap();
    sock.write_all(&[0x16, 3, 1, 2, 0, 1, 0, 1, 0xfc, 3, 3]).await.unwrap(); // the start of a hello of 508 bytes
    sock.shutdown().await.unwrap();
    assert_eq!(soon_ends(&mut sock).await, 0);
    let seen = default_summary(&h).by_outcome;
    assert_eq!((seen.get("refused"), seen.get("tunnelled")), (Some(&1), None));
}

/// Read for the name in its hello, a tunnel still goes where its CONNECT says: that may be a staging server, and never the real one instead.
#[tokio::test]
async fn a_tunnel_that_is_read_for_its_hello_goes_where_its_connect_says() {
    const DOC: &str = "version: 1\ntargets: [real.invalid]\nallow_writes: [{ method: POST, path: /pay }]\n";
    let sent = |method: &str, path: &str| format!("{method} {path} HTTP/1.1\r\nHost: real.invalid\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    // Its certificate is checked for the name, and a proxy behind this one is asked for the address.
    let (up, log) = connect_proxy().await;
    let h = harness_full(DOC, true, Some(up.to_string()), Verify::UpstreamCa).await;
    let ask = async |h: &Harness, to: &str, req: &str| {
        let mut tls = tls_to(tunnel_via(h.proxy, to).await.unwrap(), &h.proxy_ca, "real.invalid").await.expect("read: our certificate");
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut answer = String::new();
        let _ = tls.read_to_string(&mut answer).await;
        answer
    };
    for (n, to) in ["127.0.0.1", "localhost"].into_iter().enumerate() {
        let to = format!("{to}:{}", h.upstream_port);
        for req in [sent("GET", "/a"), sent("GET", "/a"), sent("POST", "/pay")] {
            assert!(ask(&h, &to, &req).await.starts_with("HTTP/1.1 200"), "{to}: {req}");
        }
        assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 3 * (n + 1));
    }
    assert!(ask(&h, &format!("127.0.0.1:{}", h.upstream_port), &sent("POST", "/not")).await.starts_with("HTTP/1.1 403"));
    // By the name itself, the name is asked.
    assert!(ask(&h, &format!("real.invalid:{}", h.upstream_port), &sent("GET", "/a")).await.starts_with("HTTP/1.1 502"), "no kept connection of the address's is used for it");
    let asked = std::mem::take(&mut *log.lock().unwrap());
    let (named, rest): (Vec<_>, Vec<_>) = asked.iter().partition(|l| l.contains("real.invalid"));
    assert_eq!(named, [&format!("CONNECT real.invalid:{} HTTP/1.1", h.upstream_port)], "only the one that was meant so");
    assert!(rest.iter().all(|l| l.ends_with(&format!(":{} HTTP/1.1", h.upstream_port))), "{rest:?}");

    // Where a rule names another server, that one is asked.
    let h = harness(DOC, true).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    arm_to(&h, &format!("http://127.0.0.1:{}", dev.port), serde_json::json!({})).await;
    assert!(ask(&h, &format!("127.0.0.1:{}", h.upstream_port), &sent("GET", "/v2/a")).await.starts_with("HTTP/1.1 200"));
    assert!(dev.log().pop().unwrap().starts_with("GET /v2/a ") && h.upstream_hits.load(Ordering::SeqCst) == 0);

    // Without a proxy behind this one; and an address that a tunnel may not reach is none for this either.
    let h = harness(DOC, true).await;
    assert!(ask(&h, &format!("127.0.0.1:{}", h.upstream_port), &sent("POST", "/pay")).await.starts_with("HTTP/1.1 200"));
    let h = harness(DOC, false).await;
    assert!(tls_to(tunnel_via(h.proxy, &format!("127.0.0.1:{}", h.upstream_port)).await.unwrap(), &h.proxy_ca, "real.invalid").await.is_err());
    assert_eq!((h.upstream_hits.load(Ordering::SeqCst), default_summary(&h).by_outcome.get("refused")), (0, Some(&1)));
    // Unless a person names that too. It is still the name in the hello that the certificate and the leave are for.
    let h = harness(&DOC.replace("[real.invalid]", "[real.invalid, 127.0.0.1]").replace("{ method: POST, path: /pay }", "{ host: real.invalid, method: POST, path: /pay }"), false).await;
    assert!(ask(&h, &format!("127.0.0.1:{}", h.upstream_port), &sent("POST", "/pay")).await.starts_with("HTTP/1.1 200"));
    // Our own control port is no way in: it speaks no TLS.
    assert!(ask(&h, &h.control_addr.to_string(), &sent("GET", "/v1/health")).await.starts_with("HTTP/1.1 502"));
}

/// One name in the hello, three places to go: none gets a request over a connection that was kept for another.
#[tokio::test]
async fn a_kept_connection_is_used_again_only_for_the_place_it_goes_to() {
    // The proxy behind this one has a server of its own for each place that it is asked for.
    let up = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h = harness_full("version: 1\ntargets: [real.invalid]\n", true, Some(up.local_addr().unwrap().to_string()), Verify::Off).await;
    let mut servers = Vec::new();
    for place in ["127.0.0.1", "localhost", "[::1]", "real.invalid"] {
        let (port, hits, _) = upstream(&h._scope, Arc::default(), true).await;
        servers.push((place, port, hits));
    }
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (seen, ports) = (asked.clone(), servers.iter().map(|(place, port, _)| (format!("CONNECT {place}:443 HTTP/1.1"), *port)).collect::<Vec<_>>());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = up.accept().await {
            let (seen, ports) = (seen.clone(), ports.clone());
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(sock.read_u8().await.unwrap());
                }
                let line = String::from_utf8_lossy(&head).lines().next().unwrap().to_string();
                let port = ports.iter().find(|(l, _)| *l == line).unwrap_or_else(|| panic!("asked for {line}")).1;
                sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                // One that was opened while the hello wasn't there yet is let go again, with nothing sent.
                let Ok(first) = sock.read_u8().await else { return };
                seen.lock().unwrap().push(line);
                let mut server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                server.write_all(&[first]).await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut server).await;
            });
        }
    });
    for round in 1..=2 {
        for (place, _, hits) in &servers {
            let mut tls = tls_to(tunnel_via(h.proxy, &format!("{place}:443")).await.unwrap(), &h.proxy_ca, "real.invalid").await.unwrap();
            tls.write_all(b"GET /a HTTP/1.1\r\nHost: real.invalid\r\nConnection: close\r\n\r\n").await.unwrap();
            let mut answer = String::new();
            let _ = tls.read_to_string(&mut answer).await;
            assert!(answer.starts_with("HTTP/1.1 200") && hits.load(Ordering::SeqCst) == round, "{place}, round {round}: {answer}");
        }
    }
    let asked = asked.lock().unwrap().clone();
    assert_eq!(asked.len(), servers.len(), "the second round goes over the connections kept from the first: {asked:?}");
}

/// A hello that comes in two parts, and one that comes together with its CONNECT.
#[tokio::test]
async fn a_hello_in_parts_is_read_whole_before_any_of_it_goes_on() {
    let h = harness(TARGET, true).await;
    let to = format!("127.0.0.1:{}", h.upstream_port);
    let hello = hello_for("localhost");
    let connect = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n\r\n").into_bytes();
    for with_connect in [0, 40, hello.len()] {
        let mut sock = TcpStream::connect(h.proxy).await.unwrap();
        sock.set_nodelay(true).unwrap();
        sock.write_all(&[&connect[..], &hello[..with_connect]].concat()).await.unwrap();
        sock.read_exact(&mut [0u8; 39]).await.unwrap();
        for part in hello[with_connect..].chunks(hello.len() / 3) {
            sock.write_all(part).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await; // so that each comes by itself
        }
        tokio::time::timeout(Duration::from_secs(5), sock.read_u8()).await.expect("an answer").unwrap();
        assert_eq!(default_summary(&h).by_outcome.get("tunnelled"), None, "{with_connect} bytes came with the CONNECT");
    }
}

#[tokio::test]
async fn a_seed_past_the_exact_json_integers_is_refused() {
    let h = harness("version: 1\n", false).await;
    let create = |name: &str, seed: u64| serde_json::json!({"name": name, "seed": seed}).to_string();
    let (status, _) = h.control.call("POST", "/v1/sessions", Some(&create("largest", (1 << 53) - 1))).await.unwrap();
    assert_eq!(status, 201);
    let (status, body) = h.control.call("POST", "/v1/sessions", Some(&create("too-large", 1 << 53))).await.unwrap();
    assert_eq!(status, 400, "{body}");
    assert!(body.to_string().contains("9007199254740991"), "{body}");
}

#[tokio::test]
async fn a_session_port_separates_clients_on_the_same_address_and_closes_when_it_ends() {
    // Two "emulators" on 127.0.0.1: one uses the main port (default), one its session's own port.
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - id: down\n    match: { path: /x }\n    respond: { status: 503 }\n";
    let created = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "emu-a", "client": {"port": 0}, "document": doc}).to_string())).await.unwrap();
    let port = created["port"].as_u64().unwrap() as u16;
    let own: SocketAddr = ([127, 0, 0, 1], port).into();

    assert!(https_via(&h, own, &h.proxy_ca, &get("/x")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert!(https(&h, &h.proxy_ca, &get("/x")).await.unwrap().starts_with("HTTP/1.1 200"));

    let taken = h.control.call("POST", "/v1/sessions", Some(&serde_json::json!({"name": "emu-b", "client": {"port": port}}).to_string())).await.unwrap();
    assert_eq!(taken.0, 409, "a port belongs to one session: {:?}", taken.1);

    h.control.ok("DELETE", "/v1/sessions/emu-a", None).await.unwrap();
    // It closes with the session, but perhaps a moment after the reply.
    let closed = async { while TcpStream::connect(own).await.is_ok() { tokio::task::yield_now().await } };
    tokio::time::timeout(Duration::from_secs(10), closed).await.expect("the session's port closes");
}

#[tokio::test]
async fn a_no_cache_session_strips_validators_and_makes_every_answer_uncacheable() {
    let h = harness("version: 1\n", false).await;
    let conditional = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"v1\"\r\nConnection: close\r\n\r\n");
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - match: { path: /down }\n    respond: { status: 503 }\n";
    let fresh = serde_json::json!({"name": "fresh", "client": {"port": 0}, "document": doc, "no_cache": true}).to_string();
    let port = h.control.ok("POST", "/v1/sessions", Some(&fresh)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let via: SocketAddr = ([127, 0, 0, 1], port).into();
    let fwd = https_via(&h, via, &h.proxy_ca, &conditional("/bills")).await.unwrap().to_ascii_lowercase();
    assert!(fwd.contains(r#""conditional":false"#), "the validator never reaches the server: {fwd}");
    assert!(fwd.contains("cache-control: no-store") && !fwd.contains("etag:"), "{fwd}");
    let served = https_via(&h, via, &h.proxy_ca, &get("/down")).await.unwrap().to_ascii_lowercase();
    assert!(served.starts_with("http/1.1 503") && served.contains("cache-control: no-store"), "a rule's answer too: {served}");
    // And the proxy's own 502 when the server can't be reached.
    let closed = NOBODY;
    let mut tls = tls_via(via, closed, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/bills").as_bytes()).await.unwrap();
    let mut down = String::new();
    let _ = tls.read_to_string(&mut down).await;
    let down = down.to_ascii_lowercase();
    assert!(down.starts_with("http/1.1 502") && down.contains("cache-control: no-store"), "an upstream error too: {down}");
    // A write keeps its precondition even with no_cache: If-None-Match on an allowed PUT reaches the server.
    let writes = "version: 1\ntargets: [localhost]\nallow_writes:\n  - { method: PUT, path: /put }\n";
    let put_session = serde_json::json!({"name": "fresh-put", "client": {"port": 0}, "document": writes, "no_cache": true}).to_string();
    let put_port = h.control.ok("POST", "/v1/sessions", Some(&put_session)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let put = "PUT /put HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: *\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    let kept = https_via(&h, ([127, 0, 0, 1], put_port).into(), &h.proxy_ca, put).await.unwrap();
    assert!(kept.contains(r#""if_none_match":"*""#), "the exact precondition: {kept}");
    // Off by default (the option left out): the same request keeps its validator and the server's ETag.
    let plain = serde_json::json!({"name": "plain", "client": {"port": 0}, "document": doc}).to_string();
    let port = h.control.ok("POST", "/v1/sessions", Some(&plain)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let plain = https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &conditional("/bills")).await.unwrap().to_ascii_lowercase();
    assert!(plain.contains(r#""if_none_match":"\"v1\"""#) && plain.contains("etag:"), "the exact validator: {plain}");
}

#[tokio::test]
async fn ending_a_session_can_return_its_har_in_the_same_step() {
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - match: { path: /down }\n    respond: { status: 503 }\n";
    let body = serde_json::json!({"name": "ending", "client": {"port": 0}, "document": doc});
    let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
    https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/down")).await.unwrap();
    https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/up")).await.unwrap();
    let ended = h.control.ok("DELETE", "/v1/sessions/ending?har=1", None).await.unwrap();
    let entries = ended["har"]["log"]["entries"].as_array().unwrap();
    assert_eq!(entries.len() as u64, ended["flows"]["total"].as_u64().unwrap(), "the HAR holds exactly the flows the summary counts");
    assert_eq!(entries.len(), 2);
    let plain = serde_json::json!({"name": "plain", "client": {"port": 0}, "document": doc});
    h.control.ok("POST", "/v1/sessions", Some(&plain.to_string())).await.unwrap();
    assert!(h.control.ok("DELETE", "/v1/sessions/plain", None).await.unwrap().get("har").is_none(), "only when asked");
}

#[tokio::test]
async fn captured_bodies_are_redacted_copies_and_only_when_asked() {
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\nredact: [method]\n"; // the document's keys are redacted too
    let body = serde_json::json!({"name": "cap", "client": {"port": 0}, "document": doc, "capture_bodies": true, "redact": ["items"]});
    let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
    let resp = https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/v2/bills")).await.unwrap();
    assert!(resp.contains(r#""items":[1,2,3]"#), "the client still gets the real body: {resp}");

    let flows = h.control.ok("GET", "/v1/sessions/cap/flows", None).await.unwrap();
    let id = flows["flows"][0]["id"].as_u64().unwrap();
    let cap = h.control.ok("GET", &format!("/v1/sessions/cap/flows/{id}/body"), None).await.unwrap();
    assert_eq!(cap["path"], "/v2/bills");
    assert_eq!(cap["status"], 200);
    assert_eq!(cap["body"]["items"], "[redacted]", "the stored copy is redacted: {cap}");
    assert_eq!(cap["body"]["method"], "[redacted]", "the rules document's redact list applies: {cap}");
    assert_eq!(cap["body"]["path"], "/v2/bills", "other keys stay");
    assert_eq!((&cap["body"]["apiKey"], &cap["body"]["author"]), (&"[redacted]".into(), &"Kim".into()), "a credential by name, not a word that starts like one: {cap}");
    assert_eq!(cap["body"]["customerEmail"], "[redacted]", "an API redact list adds to the defaults, never replaces them: {cap}");
    // A scenario armed later adds its own keys to what the session captures from then on.
    h.control.ok("POST", "/v1/sessions/cap/scenarios", Some("version: 1\nredact: [conditional]\n")).await.unwrap();
    https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/v2/later")).await.unwrap();
    let flows = h.control.ok("GET", "/v1/sessions/cap/flows?limit=1", None).await.unwrap();
    let later = flows["flows"][0]["id"].as_u64().unwrap();
    let cap = h.control.ok("GET", &format!("/v1/sessions/cap/flows/{later}/body"), None).await.unwrap();
    assert_eq!(cap["body"]["conditional"], "[redacted]", "{cap}");
    assert_eq!(cap["redacted"], serde_json::json!(["apiKey", "conditional", "customerEmail", "items", "method"]));
    // The older capture, read again now, gets today's keys too: in the body endpoint, the HAR and the end's HAR.
    let older = h.control.ok("GET", &format!("/v1/sessions/cap/flows/{id}/body"), None).await.unwrap();
    assert_eq!(older["body"]["conditional"], "[redacted]", "{older}");
    let in_har = |har: &serde_json::Value| -> String {
        let e = har["log"]["entries"].as_array().unwrap().iter().find(|e| e["request"]["url"].as_str().unwrap().ends_with("/v2/bills")).unwrap().clone();
        e["response"]["content"]["text"].as_str().unwrap().to_string()
    };
    let har = h.control.ok("GET", "/v1/sessions/cap/har", None).await.unwrap();
    assert!(in_har(&har).contains(r#""conditional":"[redacted]""#), "{har}");
    assert!(!har.to_string().contains("KEY-IN-REPLY") && in_har(&har).contains(r#""author":"Kim""#), "{har}");
    let ended = h.control.ok("DELETE", "/v1/sessions/cap?har=1", None).await.unwrap();
    assert!(in_har(&ended["har"]).contains(r#""conditional":"[redacted]""#), "{ended}");

    // A session that didn't ask keeps nothing.
    let (status, _) = h.control.call("GET", &format!("/v1/sessions/default/flows/{id}/body"), None).await.unwrap();
    assert_eq!(status, 404);
}

#[tokio::test]
async fn respond_can_wait_before_answering() {
    let h = harness(&format!("{TARGET}rules:\n  - id: slow\n    match: {{ path: /slow }}\n    respond: {{ status: 200, body: {{ ok: true }}, delay_ms: 300 }}\n"), false).await;
    let t = Instant::now();
    let resp = https(&h, &h.proxy_ca, &get("/slow")).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(t.elapsed() >= Duration::from_millis(300), "answered after {:?}", t.elapsed());
    assert!(rules::parse("version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { delay_ms: 600001 }\n").is_err(), "capped at 10 minutes");
}

#[tokio::test]
async fn throttle_down_kbps_slows_the_whole_response_body_in_proportion_to_the_rate() {
    // The echo body is about 140 bytes. At 1 kbps (125 bytes a second, 13-byte chunks 100 ms apart) it takes about a
    // second; at 8 kbps (100-byte chunks) one gap. A fixed delay or a rate that is ignored fails one of the two.
    let h = harness(&format!("{TARGET}rules:\n  - id: slow\n    match: {{ path: /slow }}\n    throttle: {{ down_kbps: 1 }}\n  - id: fast\n    match: {{ path: /fast }}\n    throttle: {{ down_kbps: 8 }}\n"), false).await;
    let time = |path: &'static str| {
        let h = &h;
        async move {
            let t = Instant::now();
            let resp = https(h, &h.proxy_ca, &get(path)).await.unwrap();
            assert!(resp.contains(r#""items":[1,2,3]"#) && resp.trim_end().ends_with('}'), "throttled, not cut: {resp}");
            t.elapsed()
        }
    };
    let (slow, fast) = (time("/slow").await, time("/fast").await);
    assert!(slow >= Duration::from_millis(800), "1 kbps took {slow:?}");
    assert!(fast < Duration::from_millis(500), "8 kbps took {fast:?}");
    assert_eq!(default_summary(&h).by_outcome.get("throttled"), Some(&2));
    // The flow's time covers the paced body, not just the headers.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let flows = h.control.ok("GET", "/v1/sessions/default/flows?rule=slow", None).await.unwrap();
    assert!(flows["flows"][0]["duration_ms"].as_u64().unwrap() >= 700, "{flows}");
}

#[tokio::test]
async fn a_throttled_stream_the_client_abandons_is_recorded_as_incomplete() {
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /stream }}\n    throttle: {{ down_kbps: 64 }}\n"), false).await;
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/stream").as_bytes()).await.unwrap();
    let mut buf = [0u8; 512];
    let n = tls.read(&mut buf).await.unwrap();
    assert!(n > 0);
    drop(tls); // gone before the second frame
    tokio::time::sleep(Duration::from_millis(300)).await;
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(flows["flows"][0]["outcome"], "throttled-incomplete", "{flows}");
}

#[tokio::test]
async fn a_write_whose_session_ends_while_it_uploads_never_reaches_the_server() {
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\nallow_writes:\n  - { method: PUT, path: /put }\n";
    let body = serde_json::json!({"name": "brief", "client": {"port": 0}, "document": doc});
    let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
    let mut tls = tls_via(([127, 0, 0, 1], port).into(), h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(b"PUT /put HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\nhalf").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    h.control.ok("DELETE", "/v1/sessions/brief", None).await.unwrap();
    // The name comes back with no targets: its rules must not judge the old request either.
    h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "brief", "document": "version: 1\n"}).to_string())).await.unwrap();
    tls.write_all(b"-rest").await.unwrap();
    let mut out = String::new();
    let _ = tls.read_to_string(&mut out).await;
    assert!(out.starts_with("HTTP/1.1 403"), "blocked, not forwarded under no policy or another session's: {out}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
    let health = h.control.ok("GET", "/v1/health", None).await.unwrap();
    assert_eq!(health["orphaned_flows"], 1, "recorded nowhere, only counted: {health}");
    assert!(h.control.ok("GET", "/v1/sessions/brief/flows", None).await.unwrap()["flows"].as_array().unwrap().is_empty(), "not in the new session");
}

#[tokio::test]
async fn rewrites_that_cannot_read_the_body_whole_still_answer() {
    let h = harness(
        &format!("{TARGET}rules:\n  - match: {{ path: /stream }}\n    forward: {{ rewrite: {{ status: 203 }} }}\n  - match: {{ path: /huge }}\n    forward: {{ rewrite: {{ merge: {{ x: 1 }} }} }}\n"),
        false,
    )
    .await;
    // Status only: the stream is not read whole, so its first frame comes though the second never does.
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/stream").as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let mut got = String::new();
    while !got.contains("first-frame") {
        let n = soon(tls.read(&mut buf)).await.unwrap();
        assert!(n > 0, "closed early: {got}");
        got.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(got.starts_with("HTTP/1.1 203"), "{got}");
    // A body rewrite of more than 8 MB: passed on unchanged and whole, recorded as skipped.
    let huge = https(&h, &h.proxy_ca, &get("/huge")).await.unwrap();
    assert!(huge.starts_with("HTTP/1.1 200") && huge.matches('x').count() == 9 * 1024 * 1024, "whole: {} bytes", huge.len());
    let flows = h.control.ok("GET", "/v1/sessions/default/flows?path=/huge", None).await.unwrap();
    assert_eq!(flows["flows"][0]["outcome"], "rewrite-skipped", "{flows}");
}

#[tokio::test]
async fn a_wait_ends_when_its_session_ends_and_never_counts_a_replacement() {
    let h = harness("version: 1\n", false).await;
    let doc = "version: 1\ntargets: [localhost]\n";
    let make = || serde_json::json!({"name": "w", "client": {"port": 0}, "document": doc}).to_string();
    h.control.ok("POST", "/v1/sessions", Some(&make())).await.unwrap();
    let waiting = {
        let c = h.control.clone();
        tokio::spawn(async move { c.call("POST", "/v1/sessions/w/wait", Some(r#"{"match": {"path": "/hello"}, "timeout_ms": 5000}"#)).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.control.ok("DELETE", "/v1/sessions/w", None).await.unwrap();
    // A new session of the same name, and the request the old wait was waiting for, into the new one.
    let port = h.control.ok("POST", "/v1/sessions", Some(&make())).await.unwrap()["port"].as_u64().unwrap() as u16;
    https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/hello")).await.unwrap();
    let (status, body) = waiting.await.unwrap();
    assert_eq!(status, 409, "ended with its session, not satisfied by the replacement: {body}");
}

#[tokio::test]
async fn wait_for_flow_sees_the_served_fault_and_then_the_forwarded_retry() {
    let h = harness(&format!("{TARGET}rules:\n  - id: once\n    match: {{ path: /hello }}\n    respond: {{ status: 503 }}\n    limits: {{ times: 1 }}\n"), false).await;
    let waiting = {
        let c = h.control.clone();
        tokio::spawn(async move { c.call("POST", "/v1/sessions/default/flows/wait?rule=once&status=503&outcome=served&timeout_ms=5000", None).await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    let (status, body) = waiting.await.unwrap();
    assert_eq!((status, body["matched"].as_u64()), (200, Some(1)), "{body}");
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    let retry = h.control.ok("POST", "/v1/sessions/default/flows/wait?path=/hello&outcome=forwarded&status=200&timeout_ms=2000", None).await.unwrap();
    assert_eq!(retry["matched"], 1, "the retry was forwarded: {retry}");
    // A baseline (the newest id) right before a "retry" that never comes: the earlier success doesn't stand in.
    let mark = h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0]["id"].as_u64().unwrap();
    let (no_retry, _) = h.control.call("POST", &format!("/v1/sessions/default/flows/wait?since={mark}&path=/hello&outcome=forwarded&status=200&timeout_ms=200"), None).await.unwrap();
    assert_eq!(no_retry, 408, "nothing after the mark");
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    let retry = h.control.ok("POST", &format!("/v1/sessions/default/flows/wait?since={mark}&path=/hello&outcome=forwarded&status=200&timeout_ms=2000"), None).await.unwrap();
    assert_eq!(retry["flows"][0].as_u64(), Some(mark + 1), "the retry after the mark: {retry}");
    let (late, _) = h.control.call("POST", "/v1/sessions/default/flows/wait?rule=once&count=2&timeout_ms=200", None).await.unwrap();
    assert_eq!(late, 408, "only one 503 was served");
    // After a reset, the earlier flows are not this run's.
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
    let (fresh, _) = h.control.call("POST", "/v1/sessions/default/flows/wait?path=/hello&timeout_ms=200", None).await.unwrap();
    assert_eq!(fresh, 408);
    // Bad input is refused, not read as "match anything" or "pass at once".
    for q in ["rul=once", "count=0", "count=two", "timeout_ms=-1", "rule=once&bogus"] {
        let (status, body) = h.control.call("POST", &format!("/v1/sessions/default/flows/wait?{q}&timeout_ms=100"), None).await.unwrap();
        assert_eq!(status, 400, "{q}: {body}");
    }
}

#[tokio::test]
async fn a_request_in_flight_at_the_mark_is_not_the_actions_however_late_it_finishes() {
    let h = harness(&format!("{TARGET}rules:\n  - id: slow\n    match: {{ path: /hello }}\n    forward: {{ delay_ms: 400 }}\n"), false).await;
    // A background request starts, and is held by the rule...
    let background = {
        let (ca, proxy) = (h.proxy_ca.clone(), h.proxy);
        let up = h.upstream_port;
        tokio::spawn(async move {
            let mut tls = tls_via(proxy, up, &ca).await.unwrap();
            tls.write_all(get("/hello").as_bytes()).await.unwrap();
            let mut out = String::new();
            let _ = tls.read_to_string(&mut out).await;
            out
        })
    };
    // In flight for sure: the rule has fired, and nothing is recorded yet (it is held in the rule's delay).
    let mut held = false;
    for _ in 0..30 {
        let hits = h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap()["rules"][0]["hits"].as_u64();
        let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"].as_array().unwrap().len();
        if hits == Some(1) && flows == 0 {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(held, "the request is held in flight before the mark (else this proves nothing)");
    // ...the mark is taken while it is in flight, then it finishes (recorded after the mark, with a later id).
    let mark = h.control.ok("POST", "/v1/sessions/default/mark", None).await.unwrap()["mark"].as_u64().unwrap();
    let recorded = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"].as_array().unwrap().len();
    assert_eq!(recorded, 0, "still in flight after the mark (else this proves nothing)");
    assert!(background.await.unwrap().starts_with("HTTP/1.1 200"));
    let (status, _) = h.control.call("POST", &format!("/v1/sessions/default/flows/wait?after={mark}&path=/hello&status=200&timeout_ms=200"), None).await.unwrap();
    assert_eq!(status, 408, "started before the mark: not the action's");
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    let after = h.control.ok("POST", &format!("/v1/sessions/default/flows/wait?after={mark}&path=/hello&status=200&timeout_ms=2000"), None).await.unwrap();
    assert_eq!(after["matched"], 1, "a request started after the mark counts: {after}");
}

#[tokio::test]
async fn a_flow_wait_counts_only_this_run() {
    let doc = format!("{TARGET}rules:\n  - id: r\n    match: {{ path: /hello }}\n    respond: {{ status: 503 }}\n");
    let h = harness(&doc, false).await;
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    // Rearmed straight away (likely within the same millisecond): the earlier flow is not the new run's.
    h.control.ok("DELETE", "/v1/sessions/default/rules/r", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "r", "match": {"path": "/hello"}, "respond": {"status": 503}}"#)).await.unwrap();
    let (status, _) = h.control.call("POST", "/v1/sessions/default/flows/wait?rule=r&timeout_ms=150", None).await.unwrap();
    assert_eq!(status, 408, "the flow before the rearm doesn't count");
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    let ok = h.control.ok("POST", "/v1/sessions/default/flows/wait?rule=r&timeout_ms=1000", None).await.unwrap();
    let all = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(ok["flows"], serde_json::json!([all["flows"][0]["id"]]), "exactly the new flow: {ok}");
    // A reset while a wait is pending ends it: the next run's traffic is not its answer.
    for route in ["/v1/sessions/default/flows/wait?rule=r&count=5&timeout_ms=3000", "/v1/sessions/default/wait"] {
        let waiting = {
            let c = h.control.clone();
            let route = route.to_string();
            tokio::spawn(async move { c.call("POST", &route, Some(r#"{"match": {"path": "/nothing"}, "timeout_ms": 3000}"#)).await.unwrap() })
        };
        tokio::time::sleep(Duration::from_millis(150)).await;
        h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
        let (status, body) = waiting.await.unwrap();
        assert_eq!(status, 409, "{route}: {body}");
    }
}

#[tokio::test]
async fn every_route_refuses_a_query_key_it_does_not_read_before_doing_anything() {
    let h = harness(TARGET, false).await;
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "q"}"#)).await.unwrap();
    for (method, path) in [
        ("GET", "/v1/sessions/q/har?shar=1"),
        ("DELETE", "/v1/sessions/q?ha=1"),
        ("GET", "/v1/sessions/q/flows?rul=x"),
        ("POST", "/v1/sessions/q/flows/wait?count"),
        ("POST", "/v1/sessions/q/flows/wait?count=2&count=3"),
        ("GET", "/v1/sessions/q/summary?verbose=1"),
        ("GET", "/v1/sessions/q/har?share=true"),
        ("DELETE", "/v1/sessions/q?har=true"),
        ("DELETE", "/v1/sessions/q?share=1"),
        ("DELETE", "/v1/sessions/default/rules/r?if_safe=true"),
    ] {
        let (status, body) = h.control.call(method, path, if method == "POST" { Some("{}") } else { None }).await.unwrap();
        assert_eq!(status, 400, "{method} {path}: {body}");
    }
    assert!(h.control.ok("GET", "/v1/sessions", None).await.unwrap().to_string().contains("\"q\""), "the misspelled DELETE ended nothing");
}

#[tokio::test]
async fn disarming_by_arming_token_leaves_a_rule_re_armed_since() {
    let h = harness(TARGET, false).await;
    let rule = r#"{"id": "r", "match": {"path": "/x"}, "block": {}}"#;
    let first = h.control.ok("POST", "/v1/sessions/default/rules", Some(rule)).await.unwrap()["arm"].as_u64().unwrap();
    h.control.ok("DELETE", "/v1/sessions/default/rules/r", None).await.unwrap();
    let second = h.control.ok("POST", "/v1/sessions/default/rules", Some(rule)).await.unwrap()["arm"].as_u64().unwrap();
    assert_ne!(first, second, "a new arming, a new token");
    let (stale, _) = h.control.call("DELETE", &format!("/v1/sessions/default/rules/r?arm={first}"), None).await.unwrap();
    assert_eq!(stale, 404, "the first arming is gone");
    assert_eq!(h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap()["rules"][0]["arm"], second, "the re-armed rule stays");
    h.control.ok("DELETE", &format!("/v1/sessions/default/rules/r?arm={second}"), None).await.unwrap();
    // A document's rules come with their tokens, in the same order.
    let doc = "version: 1\nrules:\n  - id: a\n    match: { path: /a }\n    block: {}\n  - id: b\n    match: { path: /b }\n    block: {}\n";
    let armed = h.control.ok("POST", "/v1/sessions/default/scenarios", Some(doc)).await.unwrap();
    assert_eq!(armed["armed"], serde_json::json!(["a", "b"]));
    let b_arm = armed["arms"][1].as_u64().unwrap();
    h.control.ok("DELETE", &format!("/v1/sessions/default/rules/b?arm={b_arm}"), None).await.unwrap();
    let left = h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap();
    assert_eq!(left["rules"].as_array().unwrap().iter().map(|r| r["id"].clone()).collect::<Vec<_>>(), [serde_json::json!("a")]);
}

#[tokio::test]
async fn a_rule_with_two_actions_is_refused_not_half_armed() {
    let h = harness(TARGET, false).await;
    let (status, body) = h.control.call("POST", "/v1/sessions/default/rules", Some(r#"{"match": {"path": "/x"}, "respond": {"status": 503}, "fail": {"kind": "reset"}}"#)).await.unwrap();
    assert_eq!(status, 422, "{body}");
    assert!(h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap()["rules"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_rule_path_with_an_empty_id_never_reaches_the_list_or_the_session() {
    let h = harness(&format!("{TARGET}rules:\n  - id: a\n    match: {{ path: /a }}\n    block: {{}}\n  - id: b\n    match: {{ path: /b }}\n    block: {{}}\n"), false).await;
    for path in ["/v1/sessions/default/rules/", "/v1/sessions/default//rules", "/v1/sessions/default/"] {
        let (status, _) = h.control.call("DELETE", path, None).await.unwrap();
        assert_eq!(status, 404, "{path}");
    }
    let rules = h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 2, "both rules still armed: {rules}");
}

#[tokio::test]
async fn truncate_cuts_a_stream_without_waiting_for_its_end() {
    let exact = harness(&format!("{TARGET}rules:\n  - match: {{ path: /stream }}\n    fail: {{ kind: truncate, after_bytes: 12 }}\n"), false).await;
    let cut = soon(https(&exact, &exact.proxy_ca, &get("/stream"))).await.unwrap_or_else(|e| e); // exactly the cut, and nothing after it ever comes
    assert!(cut.ends_with("\r\n\r\nfirst-frame\n"), "{cut:?}");
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /stream }}\n    fail: {{ kind: truncate, after_bytes: 5 }}\n"), false).await;
    let cut = soon(https(&h, &h.proxy_ca, &get("/stream"))).await.unwrap_or_else(|e| e);
    assert!(cut.contains("content-length: 6") || cut.contains("Content-Length: 6"), "promises one byte past the cut: {cut}");
    assert!(cut.ends_with("\r\n\r\nfirst"), "sends the first 5 bytes: {cut:?}");
}

#[tokio::test]
async fn a_write_checks_its_original_session_after_upstream_tls() {
    check_write_after_tls(false).await;
}

#[tokio::test]
async fn a_rerouted_write_checks_its_original_session_after_upstream_tls() {
    check_write_after_tls(true).await;
}

async fn check_write_after_tls(reroute: bool) {
    for h2 in [false, true] {
        let h = harness("version: 1\n", false).await;
        let (port, hits, _) = upstream(&h._scope, h.connections.clone(), h2).await;
        let gate = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let via = gate.local_addr().unwrap().port();
        let mut doc = "version: 1\ntargets: [localhost]\nallow_writes: [{ host: localhost, method: POST, path: /check }]\n".to_string();
        if reroute {
            doc.push_str(&format!("rules:\n  - {{ id: dev, match: {{}}, forward: {{ to: 'https://localhost:{via}' }} }}\n"));
        }
        let session = serde_json::json!({"name":"lane", "document":doc}).to_string();
        let create = async || h.control.ok("POST", "/v1/sessions", Some(&session)).await.unwrap();
        create().await;
        let post = "POST /check HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: lane\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        for (round, over) in ["live", "replaced", "reset"].into_iter().enumerate() {
            let send = https_to(h.proxy, if reroute { h.upstream_port } else { via }, &h.proxy_ca, post);
            let relay = async {
                let (mut front, _) = gate.accept().await.unwrap();
                // Hold the ClientHello until the old session's grant is gone.
                let mut first = [0];
                front.peek(&mut first).await.unwrap();
                assert_eq!(first[0], 0x16);
                if over == "replaced" {
                    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
                    create().await;
                } else if over == "reset" {
                    h.control.ok("POST", "/v1/sessions/lane/reset", None).await.unwrap();
                }
                let mut back = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                tokio::spawn(async move { tokio::io::copy_bidirectional(&mut front, &mut back).await });
            };
            let (reply, ()) = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(send, relay) }).await.unwrap();
            let reply = reply.unwrap();
            if over != "live" {
                assert!(reply.starts_with("HTTP/1.1 403") && reply.contains("\"reason\":\"It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. The session ended or was reset while it waited."), "{over}: {reply}");
                assert_eq!(h.control.ok("GET", "/v1/sessions/lane/flows", None).await.unwrap()["flows"], serde_json::json!([]));
                assert_eq!(h.control.ok("GET", "/v1/health", None).await.unwrap()["orphaned_flows"], round);
            } else {
                assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
                assert!(!reply.to_ascii_lowercase().contains("alt-svc"));
                assert!(reply.contains(if h2 { "x-version: HTTP/2.0" } else { "x-version: HTTP/1.1" }));
            }
            assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "no fallback to the original server");
            assert_eq!(hits.load(Ordering::SeqCst), 1, "only the live write reached the API");
        }
    }
}

#[tokio::test]
async fn a_write_held_by_a_rules_delay_is_not_sent_once_its_session_ends_or_is_reset() {
    for (action, reset) in [("forward: { delay_ms: 400 }", false), ("throttle: { latency_ms: 400 }", false), ("forward: { delay_ms: 400 }", true), ("throttle: { latency_ms: 400 }", true)] {
        let h = harness("version: 1\n", false).await;
        let doc = format!("version: 1\ntargets: [localhost]\nallow_writes:\n  - {{ method: PUT, path: /put }}\nrules:\n  - id: slow\n    match: {{ method: PUT, path: /put }}\n    {action}\n");
        let body = serde_json::json!({"name": "held", "client": {"port": 0}, "document": doc});
        let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
        let put = "PUT /put HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        let (h_ca, via) = (h.proxy_ca.clone(), SocketAddr::from(([127, 0, 0, 1], port)));
        let send = || {
            let (up, h_ca) = (h.upstream_port, h_ca.clone());
            async move {
                let mut tls = tls_via(via, up, &h_ca).await.unwrap();
                tls.write_all(put.as_bytes()).await.unwrap();
                let mut out = String::new();
                let _ = tls.read_to_string(&mut out).await;
                out
            }
        };
        let sent = tokio::spawn(send());
        // The rule has been used (the request is in its delay), then the session ends or is reset.
        let mut hit = false;
        for _ in 0..50 {
            let rules = h.control.ok("GET", "/v1/sessions/held/rules", None).await.unwrap();
            if rules["rules"][0]["hits"] == 1 {
                hit = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(hit, "{action}: the rule was used before the session was over (else this proves nothing)");
        if reset { h.control.ok("POST", "/v1/sessions/held/reset", None).await.unwrap() } else { h.control.ok("DELETE", "/v1/sessions/held", None).await.unwrap() };
        let out = sent.await.unwrap();
        assert!(out.starts_with("HTTP/1.1 403") && out.contains("\"reason\":\"It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. The session ended or was reset while it waited."), "{action}, reset {reset}: {out}");
        assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "{action}: never reached the server");
        assert_eq!(h.connections.load(Ordering::SeqCst), 0, "{action}: not even a connection");
        assert_eq!(h.control.ok("GET", "/v1/health", None).await.unwrap()["orphaned_flows"], 1, "{action}");
        if reset {
            // The new run's own write is as allowed as ever, and the only one in its results.
            assert!(send().await.starts_with("HTTP/1.1 200"), "{action}");
            assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1, "{action}");
            assert_eq!(h.control.ok("GET", "/v1/sessions/held/summary", None).await.unwrap()["flows"]["total"], 1, "{action}");
        }
    }
}

#[tokio::test]
async fn a_throttled_body_the_upstream_breaks_is_recorded_as_incomplete_in_the_row_and_the_summary() {
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /broken }}\n    throttle: {{ down_kbps: 64 }}\n"), false).await;
    let _ = https(&h, &h.proxy_ca, &get("/broken")).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(flows["flows"][0]["outcome"], "throttled-incomplete", "{flows}");
    let s = default_summary(&h);
    assert_eq!((s.by_outcome.get("throttled-incomplete"), s.by_outcome.get("throttled")), (Some(&1), None), "{s:?}");
}

#[tokio::test]
async fn a_capture_whose_session_is_reset_mid_body_is_not_stored() {
    let h = harness("version: 1\n", false).await;
    let body = serde_json::json!({"name": "cap-reset", "client": {"port": 0}, "document": "version: 1\ntargets: [localhost]\n", "capture_bodies": true});
    let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
    let run = |reset: bool| {
        let (ca, control, up) = (h.proxy_ca.clone(), h.control.clone(), h.upstream_port);
        async move {
            let mut tls = tls_via(([127, 0, 0, 1], port).into(), up, &ca).await.unwrap();
            tls.write_all(get("/json-stream").as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut got = String::new();
            while !got.contains("{\"part\": ") {
                let n = tls.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
            assert!(!got.contains("two"), "the first frame streams through before the body ends");
            let id = control.ok("GET", "/v1/sessions/cap-reset/flows?limit=1", None).await.unwrap()["flows"][0]["id"].as_u64().unwrap();
            if reset {
                control.ok("POST", "/v1/sessions/cap-reset/reset", None).await.unwrap();
            }
            let mut rest = String::new();
            let _ = tls.read_to_string(&mut rest).await;
            assert!(rest.contains("\"two\"}"), "the client gets the whole body");
            tokio::time::sleep(Duration::from_millis(50)).await;
            control.call("GET", &format!("/v1/sessions/cap-reset/flows/{id}/body"), None).await.unwrap()
        }
    };
    let (kept, body) = run(false).await;
    assert_eq!(kept, 200, "without a reset the JSON body is kept (the control): {body}");
    assert_eq!(body["body"]["part"], "two");
    let (dropped, _) = run(true).await;
    assert_eq!(dropped, 404, "a reset mid-body: the old run's body is not kept for the next one");
}

#[tokio::test]
async fn a_capture_too_big_to_keep_still_streams_whole_and_stores_nothing() {
    let h = harness("version: 1\n", false).await;
    let body = serde_json::json!({"name": "cap-big", "client": {"port": 0}, "document": "version: 1\ntargets: [localhost]\n", "capture_bodies": true});
    let port = h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap()["port"].as_u64().unwrap() as u16;
    let resp = https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/big")).await.unwrap();
    assert!(resp.matches('x').count() == 300 * 1024 && resp.contains("\"}"), "the client gets all of it ({} bytes)", resp.len());
    let flows = h.control.ok("GET", "/v1/sessions/cap-big/flows", None).await.unwrap();
    let id = flows["flows"][0]["id"].as_u64().unwrap();
    let (status, _) = h.control.call("GET", &format!("/v1/sessions/cap-big/flows/{id}/body"), None).await.unwrap();
    assert_eq!(status, 404, "over 256 KB: not kept");
}

#[tokio::test]
async fn throttle_paces_a_stream_as_it_arrives_instead_of_waiting_for_the_end() {
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /stream }}\n    throttle: {{ down_kbps: 64 }}\n"), false).await;
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/stream").as_bytes()).await.unwrap();
    let mut seen = Vec::new();
    let mut buf = [0u8; 512];
    while !String::from_utf8_lossy(&seen).contains("first-frame") {
        let n = soon(tls.read(&mut buf)).await.unwrap(); // the stream doesn't end, so it can't be waiting for that
        assert!(n > 0, "closed before the first frame");
        seen.extend_from_slice(&buf[..n]);
    }
    assert!(!String::from_utf8_lossy(&seen).contains("second-frame"));
}

#[tokio::test]
async fn wait_counts_only_requests_since_the_last_arm() {
    let h = harness(TARGET, false).await;
    // The app's launch call, before the test arms anything.
    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 200"));
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"match":{"path":"/v1/bills"},"respond":{"status":503}}"#)).await.unwrap();
    let wait = r#"{"match":{"path":"/v1/bills"},"timeout_ms":300}"#;
    let (status, body) = h.control.call("POST", "/v1/sessions/default/wait", Some(wait)).await.unwrap();
    assert_eq!(status, 408, "the call before the arm doesn't count: {body}");
    assert!(https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert_eq!(h.control.ok("POST", "/v1/sessions/default/wait", Some(wait)).await.unwrap()["matched"], 1);
    // ?since= still reaches further back.
    let all = h.control.ok("POST", "/v1/sessions/default/wait?since=60000", Some(wait)).await.unwrap();
    assert_eq!(all["matched"], 2);
}

#[tokio::test]
async fn a_backend_that_is_down_under_a_rule_is_a_502_and_a_flow() {
    let h = harness(
        &format!("{TARGET}rules:\n  - id: slow\n    match: {{ path: /slow }}\n    forward: {{ delay_ms: 1 }}\n  - id: choke\n    match: {{ path: /choke }}\n    throttle: {{ latency_ms: 1 }}\n  - id: cut\n    match: {{ path: /cut }}\n    fail: {{ kind: truncate, after_bytes: 1 }}\n"),
        false,
    )
    .await;
    let closed = NOBODY;
    for path in ["/slow", "/choke", "/cut"] {
        let resp = https_to(h.proxy, closed, &h.proxy_ca, &get(path)).await;
        assert!(resp.as_deref().is_ok_and(|r| r.starts_with("HTTP/1.1 502")), "{path}: {resp:?}");
    }
    let s = default_summary(&h);
    assert_eq!(s.by_outcome.get("upstream-error"), Some(&3), "{s:?}");
    assert_eq!(s.by_rule.len(), 3, "each flow names its rule: {s:?}");
}

#[tokio::test]
async fn a_document_that_conflicts_arms_nothing() {
    let h = harness(TARGET, false).await;
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id":"a","match":{"path":"/a"},"respond":{"status":503}}"#)).await.unwrap();
    let doc = "version: 1\nrules:\n  - id: b\n    match: { path: /b }\n    respond: { status: 500 }\n  - id: a\n    match: { path: /a }\n    respond: { status: 500 }\n";
    let (status, body) = h.control.call("POST", "/v1/sessions/default/scenarios", Some(doc)).await.unwrap();
    assert_eq!(status, 409, "{body}");
    let rules = h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 1, "b was not armed: {rules}");
}

/// A `flows/stream` reader. HTTP/1.0, so the body comes as it is, with no chunk sizes to strip.
struct Stream {
    sock: TcpStream,
    text: String,
}

impl Stream {
    async fn open(h: &Harness, session: &str, query: &str, headers: &str) -> Self {
        Self::open_on(TcpStream::connect(h.control_addr).await.unwrap(), session, query, headers).await
    }

    async fn open_on(mut sock: TcpStream, session: &str, query: &str, headers: &str) -> Self {
        let head = format!("GET /v1/sessions/{session}/flows/stream{query} HTTP/1.0\r\nAuthorization: Bearer test-secret\r\n{headers}\r\n");
        sock.write_all(head.as_bytes()).await.unwrap();
        let mut s = Self { sock, text: String::new() };
        let head = s.until("\r\n\r\n").await;
        assert!(head.starts_with("HTTP/1.") && head.contains(" 200 ") && head.contains("text/event-stream"), "{head}");
        s
    }

    async fn until(&mut self, end: &str) -> String {
        loop {
            if let Some(at) = self.text.find(end) {
                let rest = self.text.split_off(at + end.len());
                return std::mem::replace(&mut self.text, rest);
            }
            let mut buf = [0u8; 16 * 1024];
            let n = tokio::time::timeout(Duration::from_secs(5), self.sock.read(&mut buf)).await.expect("an event within 5 s").unwrap();
            assert!(n > 0, "the stream closed; left over: {:?}", self.text);
            self.text += std::str::from_utf8(&buf[..n]).unwrap();
        }
    }

    /// The next event: its name, its id ("" when it has none) and its data.
    async fn event(&mut self) -> (String, String, serde_json::Value) {
        let text = self.until("\n\n").await;
        let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).unwrap_or_default().trim().to_string();
        (field("event:"), field("id:"), serde_json::from_str(&field("data:")).unwrap_or_default())
    }

    /// Reads `flows` events until `count` rows have come: (id, outcome) in the order sent, and the last event id.
    async fn flows(&mut self, count: usize) -> (Vec<(u64, String)>, String) {
        let (mut rows, mut last) = (Vec::new(), String::new());
        while rows.len() < count {
            let (event, id, data) = self.event().await;
            assert_eq!(event, "flows");
            rows.extend(data["flows"].as_array().unwrap().iter().map(|f| (f["id"].as_u64().unwrap(), f["outcome"].as_str().unwrap().to_string())));
            last = id;
        }
        (rows, last)
    }

    async fn closed(mut self) -> bool {
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), self.sock.read_to_end(&mut rest)).await.expect("closed within 5 s").is_ok() && rest.is_empty() && self.text.is_empty()
    }
}

/// Records `count` flows in a session, as the proxy does; returns their ids.
fn record(h: &Harness, session: &str, count: usize, outcome: &str) -> Vec<u64> {
    let mut g = h.shared.sessions.lock().unwrap();
    let instance = g.get(session).unwrap().instance;
    let flow = || fault_proxy::flows::NewFlow { host: "api.example.com".into(), outcome: outcome.into(), ..Default::default() };
    (0..count).map(|_| g.record(instance, flow(), Instant::now()).unwrap()).collect()
}

fn finish(h: &Harness, session: &str, id: u64) {
    let mut g = h.shared.sessions.lock().unwrap();
    let instance = g.get(session).unwrap().instance;
    g.finish(instance, id, Instant::now(), "throttled-pending", "throttled");
}

fn ids(rows: &[(u64, String)]) -> Vec<u64> {
    rows.iter().map(|(id, _)| *id).collect()
}

async fn new_session(h: &Harness, name: &str) {
    h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": name}).to_string())).await.unwrap();
}

#[tokio::test]
async fn a_flow_stream_shows_a_throttled_request_start_and_finish() {
    // [26]
    let h = harness(&format!("{TARGET}rules:\n  - id: slow\n    match: {{ path: /slow }}\n    throttle: {{ down_kbps: 4 }}\n"), false).await;
    let mut stream = Stream::open(&h, "default", "", "").await;
    let request = get("/slow");
    let (resp, (rows, _)) = tokio::join!(https(&h, &h.proxy_ca, &request), stream.flows(2));
    assert!(resp.unwrap().starts_with("HTTP/1.1 200"));
    assert_eq!(rows.iter().map(|(id, o)| (*id, o.as_str())).collect::<Vec<_>>(), [(1, "throttled-pending"), (1, "throttled")]);
}

#[tokio::test]
async fn a_flow_stream_resumes_with_nothing_missed_or_doubled() {
    // [27] More than one page before, during and after the break; a finish in the break comes too.
    let h = harness(TARGET, false).await;
    let pending = record(&h, "default", 1, "throttled-pending")[0];
    let mut sent = vec![pending];
    sent.extend(record(&h, "default", 1500, "served"));
    let mut stream = Stream::open(&h, "default", "", "").await;
    let (before, last) = stream.flows(1501).await;
    drop(stream);
    assert_eq!(ids(&before), sent);
    let missed = record(&h, "default", 1200, "served");
    finish(&h, "default", pending);
    // The header wins over the URL's cursor: a browser reconnects to the URL it first opened.
    let mut stream = Stream::open(&h, "default", "?since=0", &format!("Last-Event-ID: {last}\r\n")).await;
    let (after, last) = stream.flows(1201).await;
    assert_eq!(ids(&after[..1200]), missed);
    assert_eq!(after[1200], (pending, "throttled".into()));
    // `since` resumes the same way.
    let mut stream = Stream::open(&h, "default", &format!("?since={last}&batch_ms=0"), "").await;
    let next = record(&h, "default", 1, "served");
    assert_eq!(ids(&stream.flows(1).await.0), next, "only what came after");
}

#[tokio::test]
async fn a_flow_stream_says_when_rows_were_dropped_before_it_could_send_them() {
    // [28]
    let h = harness(TARGET, false).await;
    let pending = record(&h, "default", 2, "throttled-pending")[0];
    let mut stream = Stream::open(&h, "default", "", "").await;
    let (_, last) = stream.flows(2).await;
    drop(stream);
    record(&h, "default", 10_001, "served"); // 10,000 are kept: one new row is dropped unseen
    finish(&h, "default", pending); // and so is this finish, newer than every page below
    let mut stream = Stream::open(&h, "default", "", &format!("Last-Event-ID: {last}\r\n")).await;
    assert_eq!(stream.event().await.0, "gap");
    let (rows, _) = stream.flows(10_000).await; // fails on a second gap: it is said once, not per page
    assert_eq!((rows.len(), rows[0].0), (10_000, 4));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flow_stream_says_gap_again_when_a_stalled_client_loses_more_rows() {
    // [28] A finish whose row is gone is the newest loss there is; the rows dropped after it must still be reported.
    let h = harness(TARGET, false).await;
    let pending = record(&h, "default", 1, "throttled-pending")[0];
    let mut stream = Stream::open(&h, "default", "", "").await;
    let (_, last) = stream.flows(1).await;
    drop(stream);
    // Long rows, so that a page is more than the sockets hold and a client that stops reading stops the daemon too.
    let long = |count: usize| {
        let mut g = h.shared.sessions.lock().unwrap();
        for _ in 0..count {
            g.record(0, fault_proxy::flows::NewFlow { host: "h".repeat(1500), outcome: "served".into(), ..Default::default() }, Instant::now());
        }
    };
    long(10_001);
    finish(&h, "default", pending);
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_recv_buffer_size(4096).unwrap();
    let mut stream = Stream::open_on(sock.connect(h.control_addr).await.unwrap(), "default", "", &format!("Last-Event-ID: {last}\r\n")).await;
    tokio::time::sleep(Duration::from_millis(500)).await; // reading nothing
    long(9_000);
    let (mut previous, mut gap, mut jumps) = (1, false, 0);
    while previous < 19_002 {
        let (event, _, data) = stream.event().await;
        if event == "gap" {
            gap = true;
            continue;
        }
        for id in data["flows"].as_array().unwrap().iter().map(|f| f["id"].as_u64().unwrap()) {
            if id != previous + 1 {
                assert!(gap, "rows {} to {} were dropped without a gap", previous + 1, id - 1);
                jumps += 1;
            }
            (previous, gap) = (id, false);
        }
    }
    assert_eq!(jumps, 2, "before the first page, and while stalled");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flow_stream_gathers_steady_traffic_into_one_event_per_batch() {
    // [33]
    let h = harness(TARGET, false).await;
    let mut stream = Stream::open(&h, "default", "?batch_ms=200", "").await;
    let shared = h.shared.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = stop.clone();
    // Thousands a second, so that some arrive while an event is being sent; a gentler rate passes without any batching.
    let traffic = std::thread::spawn(move || {
        while !stopped.load(Ordering::SeqCst) {
            let flow = fault_proxy::flows::NewFlow { host: "h".into(), outcome: "served".into(), ..Default::default() };
            shared.sessions.lock().unwrap().record(0, flow, Instant::now());
            std::thread::sleep(Duration::from_micros(200));
        }
    });
    let (start, mut events) = (Instant::now(), 0);
    while start.elapsed() < Duration::from_secs(2) {
        assert_eq!(stream.event().await.0, "flows");
        events += 1;
    }
    stop.store(true, Ordering::SeqCst);
    traffic.join().unwrap();
    let most = start.elapsed().as_millis() / 200 + 1; // one at once, then one per batch
    assert!((2..=most).contains(&events), "{events} events, at most {most} expected");
}

#[tokio::test]
async fn a_flow_stream_says_reset_and_goes_on() {
    // [29]
    let h = harness(TARGET, false).await;
    new_session(&h, "s").await;
    let mut open = Stream::open(&h, "s", "", "").await;
    record(&h, "s", 1, "served");
    let (_, last) = open.flows(1).await;
    h.control.ok("POST", "/v1/sessions/s/reset", None).await.unwrap();
    let next = record(&h, "s", 1, "served");
    let mut away = Stream::open(&h, "s", "", &format!("Last-Event-ID: {last}\r\n")).await;
    for stream in [&mut open, &mut away] {
        assert_eq!(stream.event().await.0, "reset");
        let (event, id, data) = stream.event().await;
        assert_eq!((event.as_str(), id.is_empty()), ("flows", false), "a new cursor, even with no rows yet");
        if data["flows"].as_array().unwrap().is_empty() {
            assert_eq!(ids(&stream.flows(1).await.0), next);
        } else {
            assert_eq!(data["flows"][0]["id"], next[0]);
        }
    }
}

#[tokio::test]
async fn a_flow_stream_sends_the_last_rows_then_end_and_never_follows_a_new_session_of_that_name() {
    // [30] [31]
    let h = harness(TARGET, false).await;
    new_session(&h, "s").await;
    let mut stream = Stream::open(&h, "s", "?batch_ms=300", "").await;
    let first = record(&h, "s", 1, "served");
    let (rows, last) = stream.flows(1).await;
    assert_eq!(ids(&rows), first);
    // More than a page, recorded, and the session ended and made again, all inside one batch.
    let end = record(&h, "s", 1500, "served");
    h.control.ok("DELETE", "/v1/sessions/s", None).await.unwrap();
    new_session(&h, "s").await;
    let other = record(&h, "s", 2, "forwarded");
    let (rows, _) = stream.flows(1500).await;
    assert_eq!(ids(&rows), end);
    assert!(rows.iter().all(|(_, outcome)| outcome == "served"), "none of the new session's");
    assert_eq!(stream.event().await.0, "end");
    assert!(stream.closed().await);
    // Resuming with the old session's cursor: the new one says it is not a continuation.
    let mut stream = Stream::open(&h, "s", "", &format!("Last-Event-ID: {last}\r\n")).await;
    assert_eq!(stream.event().await.0, "reset");
    assert_eq!(ids(&stream.flows(2).await.0), other);
}

#[tokio::test]
async fn a_flow_stream_whose_client_leaves_is_dropped_and_counts_as_activity_until_then() {
    // [32]
    let h = harness(TARGET, false).await;
    new_session(&h, "s").await;
    let watch = || {
        let g = h.shared.sessions.lock().unwrap();
        let s = g.get("s").unwrap();
        (s.flows.streams(), s.last_active)
    };
    let stream = Stream::open(&h, "s", "", "").await; // idle: nothing was ever sent on it
    let (streams, opened) = watch();
    assert_eq!(streams, 1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(stream);
    let gone = Instant::now() + Duration::from_secs(5);
    while watch().0 > 0 {
        assert!(Instant::now() < gone, "still running 5 s after its client left");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(watch().1 >= opened + Duration::from_millis(50), "idle from when it closed");
}

#[tokio::test]
async fn an_open_flow_stream_is_not_use() {
    // [32] An app that watches its own daemon must not make it look busy.
    let h = harness(TARGET, false).await;
    let used = async || {
        let health = h.control.ok("GET", "/v1/health", None).await.unwrap();
        (health["open_connections"].clone(), health["active_sessions"].clone())
    };
    let idle = (serde_json::json!(0), serde_json::json!([]));
    assert_eq!(used().await, idle);
    let stream = Stream::open(&h, "default", "", "").await;
    let streams = || h.shared.sessions.lock().unwrap().get("default").unwrap().flows.streams();
    assert_eq!((streams(), used().await), (1, idle.clone()), "open");
    drop(stream);
    for _ in 0..100 {
        if streams() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!((streams(), used().await), (0, idle), "closed");
}

#[tokio::test]
async fn a_flow_stream_needs_the_secret_and_refuses_what_it_does_not_know() {
    // [17]
    let h = harness(TARGET, false).await;
    let status = async |path: &str, headers: &str| {
        let mut sock = TcpStream::connect(h.control_addr).await.unwrap();
        sock.write_all(format!("GET {path} HTTP/1.0\r\n{headers}\r\n").as_bytes()).await.unwrap();
        let mut head = [0u8; 12];
        sock.read_exact(&mut head).await.unwrap();
        String::from_utf8_lossy(&head[9..]).into_owned()
    };
    let (stream, auth) = ("/v1/sessions/default/flows/stream", "Authorization: Bearer test-secret\r\n");
    assert_eq!(status(stream, auth).await, "200");
    assert_eq!(status(stream, "").await, "401");
    assert_eq!(status(stream, "Authorization: Bearer wrong\r\n").await, "401");
    assert_eq!(status("/v1/sessions/nope/flows/stream", auth).await, "404");
    assert_eq!(status(&format!("{stream}?batch_ms=1000"), auth).await, "200");
    for query in ["batch_ms=1001", "batch_ms=soon", "since=-1", "since=1&since=2", "host=api.example.com"] {
        assert_eq!(status(&format!("{stream}?{query}"), auth).await, "400", "{query}");
    }
    assert_eq!(status(stream, &format!("{auth}Last-Event-ID: abc\r\n")).await, "400");
    assert_eq!(status(stream, &format!("{auth}Last-Event-ID: \r\n")).await, "200", "empty: no event seen yet");
    let health = h.control.ok("GET", "/v1/health", None).await.unwrap();
    assert!(health["features"].as_array().unwrap().contains(&"flow_stream".into()), "{health}");
}

// ---- what an agent shows in zesty Studio ----

/// A window that lets agents show things: it listens from when this returns.
async fn window(h: &Harness) -> tokio::io::BufReader<TcpStream> {
    use tokio::io::AsyncBufReadExt as _;
    let mut sock = TcpStream::connect(h.control_addr).await.unwrap();
    sock.write_all(b"GET /v1/show/stream HTTP/1.0\r\nAuthorization: Bearer test-secret\r\n\r\n").await.unwrap();
    let mut reader = tokio::io::BufReader::new(sock);
    let mut line = String::new();
    while line != "\r\n" {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
    }
    reader
}

#[tokio::test]
async fn what_an_agent_shows_reaches_the_windows_that_listen_and_the_agent_hears_how_many() {
    use serde_json::json;
    use tokio::io::AsyncBufReadExt as _;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let id = agent.call("flows_list", json!({"path": "/v1/json"})).await.unwrap()["flows"][0]["id"].clone();
    let nobody = agent.call("show", json!({"flow": id})).await.unwrap();
    assert!(nobody["listening"] == 0 && nobody["note"].as_str().unwrap().starts_with("nothing was shown") && nobody["note"].as_str().unwrap().contains("tick \"Agents may show things here\""), "{nobody}");

    // A window that opens later hears nothing of it, and nobody's show doesn't make the next one wait.
    let mut first = window(&h).await;
    let second = window(&h).await;
    let sent = agent.call("show", json!({"flow": id})).await.unwrap();
    assert!(sent["listening"] == 2 && sent["note"].as_str().unwrap().contains("doesn't mean that anybody saw it"), "{sent}");
    let (mut event, mut data) = (String::new(), String::new());
    first.read_line(&mut event).await.unwrap();
    first.read_line(&mut data).await.unwrap();
    let started = h.control.ok("GET", "/v1/sessions/default", None).await.unwrap()["started_ms"].clone();
    assert!(started.is_u64());
    assert_eq!((event.trim(), serde_json::from_str::<serde_json::Value>(data.strip_prefix("data: ").unwrap()).unwrap()), ("event: show", json!({"session": "default", "started_ms": started, "flow": id})));

    let soon = agent.call("show", json!({"search": "json"})).await.unwrap_err();
    assert!(soon.contains("less than 3 seconds ago"), "{soon}");
    drop(second);
    tokio::time::sleep(Duration::from_millis(3100)).await;
    assert_eq!(agent.call("show", json!({"search": "json"})).await.unwrap()["listening"], 1, "a window that closed doesn't count");

    for (args, why) in [(json!({"flow": 999}), "no flow 999"), (json!({"flow": id, "search": "x"}), "not both"), (json!({"search": " "}), "1 to 100"), (json!({"search": "a\nb"}), "one line"), (json!({"search": "a\u{2028}b"}), "one line"), (json!({"search": "a\u{2029}b"}), "one line"), (json!({"search": "x".repeat(101)}), "1 to 100"), (json!({"text": "<b>"}), "has no argument `text`")] {
        let no = agent.call("show", args.clone()).await.unwrap_err();
        assert!(no.contains(why), "{args}: {no}");
    }
    let gone = h.control.call("POST", "/v1/show", Some(r#"{"session":"nope"}"#)).await.unwrap();
    assert_eq!(gone.0, 404);
    let stranger = Client::new(h.control_addr, "wrong".into());
    assert_eq!(stranger.call("POST", "/v1/show", Some(r#"{"session":"default"}"#)).await.unwrap().0, 401);
    assert_eq!(stranger.call("GET", "/v1/show/stream", None).await.unwrap().0, 401);
}

// ---- saved runs [34-38] ----

#[cfg(not(windows))]
const SAVED: &str = "version: 1
targets: [localhost]
rules:
  - id: slow-bills
    match: { host: localhost, path: '/bills/{id}', method: GET, query: { hidden: hidden } }
    respond: { status: 503, body: { hidden: hidden } }
    limits: { times: 1 }
  - id: by-header
    match: { path_regex: '^/orders', method: [GET, HEAD], headers: { hidden: hidden } }
    block: { status: 418 }
expect:
  - { name: bills twice, match: { path: '/bills/{id}' }, count: 2 }
  - { name: no writes, match: { path: /writes, body: [{ pointer: /hidden, equals: hidden }] }, count: { max: 0 }, within_ms: 60000 }
  - { name: keys, match: { path: /none }, count: 0, body_keys: [hidden] }
";

/// Where this home's runs are.
#[cfg(not(windows))]
fn runs_dir(h: &Harness) -> std::path::PathBuf {
    h.home.path().canonicalize().unwrap().join(if cfg!(target_os = "macos") { "Library/Application Support" } else { ".local/share" }).join("zesty/runs")
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_saved_run_from_creation_to_deletion() {
    // [34] [35]
    let h = harness("version: 1\n", false).await;
    let call = async |method: &str, path: &str, body: Option<&str>| h.control.call(method, path, body).await.unwrap();
    assert_eq!(call("GET", "/v1/runs", None).await, (200, serde_json::json!({"runs": [], "skipped": 0})));
    assert!(!runs_dir(&h).exists(), "looking makes no folder");

    let create = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": SAVED, "save_run": true, "label": "Retry build 42"}).to_string();
    let (status, made) = call("POST", "/v1/sessions", Some(&create)).await;
    assert_eq!(status, 201, "{made}");
    let id = made["run_id"].as_str().unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    assert_eq!(call("GET", "/v1/sessions/lane", None).await.1["run_id"], id, "a lost reply can be recovered");
    assert_eq!(call("POST", "/v1/sessions/lane/reset", None).await.0, 409);

    let send = async |request: &str| https_via(&h, port, &h.proxy_ca, request).await.unwrap();
    assert!(send(&get("/bills/hidden-7?hidden=hidden")).await.starts_with("HTTP/1.1 503"));
    // The same id armed again, on top: earlier flows still belong to the first arming.
    call("DELETE", "/v1/sessions/lane/rules/slow-bills", None).await;
    call("POST", "/v1/sessions/lane/rules", Some(r#"{"id":"slow-bills","match":{"path":"/bills/{id}"},"respond":{"status":200}}"#)).await;
    assert!(send(&get("/bills/hidden-7")).await.starts_with("HTTP/1.1 200"));
    assert!(send("HIDDEN /hidden HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.starts_with("HTTP/1.1 "));

    let end = "/v1/sessions/lane";
    let other = format!("{end}?run_id={}", "0".repeat(32));
    for wrong in [end, other.as_str()] {
        let (status, body) = call("DELETE", wrong, None).await;
        assert!(status == 409 && body["detail"].as_str().unwrap().contains(id), "says which id ends it: {body}");
    }
    let (_, list) = call("GET", "/v1/sessions", None).await;
    let recording: Vec<_> = list["sessions"].as_array().unwrap().iter().map(|s| (s["name"].as_str().unwrap(), s.get("run_id").cloned())).collect();
    assert_eq!(recording, [("default", None), ("lane", Some(id.into()))]);
    let (status, ended) = call("DELETE", &format!("{end}?run_id={id}"), None).await;
    assert_eq!((status, &ended["run"]), (200, &serde_json::json!({"id": id, "state": "saved", "verdict": "pass"})), "{ended}");
    assert_eq!(call("DELETE", &format!("{end}?run_id={id}"), None).await.0, 404, "ended already");

    let path = format!("/v1/runs/{id}");
    let (_, run) = call("GET", &path, None).await;
    let text = std::fs::read_to_string(runs_dir(&h).join(format!("{id}.json"))).unwrap();
    assert_eq!(serde_json::from_str::<serde_json::Value>(&text).unwrap(), run);
    assert!(!text.to_lowercase().contains("hidden"), "only what the tester named, with real traffic behind aliases: {text}");
    let header = &run["header"];
    assert_eq!((header["label"].as_str(), header["total"].as_u64(), header["unread"].as_u64(), header["ordinal"].as_u64()), (Some("Retry build 42"), Some(3), Some(0), Some(1)));
    assert!(header["started_ms"].as_u64().unwrap() > 1_700_000_000_000 && header["saved_ms"].as_u64() >= header["started_ms"].as_u64());
    let matcher = |host: Option<&str>, path: Option<&str>, regex: Option<&str>, methods: &[&str], headers: bool, query: bool, body: bool| {
        serde_json::json!({"host": host, "path": path, "path_regex": regex, "methods": methods, "headers": headers, "query": query, "body": body})
    };
    let rules: Vec<_> = run["rules"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap(), r["action"].as_str().unwrap(), r["status"].as_u64(), r["hits"].as_u64(), r["disarmed"].as_bool().unwrap())).collect();
    assert_eq!(rules, [("slow-bills", "respond", Some(200), Some(1), false), ("by-header", "block", Some(418), Some(0), false), ("slow-bills", "respond", Some(503), Some(1), true)], "in the order they applied, disarmed ones last");
    assert_eq!(run["rules"][1]["match"], matcher(None, None, Some("^/orders"), &["GET", "HEAD"], true, false, false));
    assert_eq!(run["rules"][2]["match"], matcher(Some("localhost"), Some("/bills/{id}"), None, &["GET"], false, true, false));
    let flows: Vec<_> = run["flows"].as_array().unwrap().iter().map(|f| (f["host"].as_str().unwrap(), f["method"].as_str().unwrap(), f["path"].as_str().unwrap(), f["rule"].as_u64())).collect();
    assert_eq!(flows, [("h1.invalid", "GET", "/p1", Some(3)), ("h1.invalid", "GET", "/p1", Some(1)), ("h1.invalid", "OTHER", "/p2", None)]);
    let checks: Vec<_> = run["checks"].as_array().unwrap().iter().map(|c| (c["name"].as_str().unwrap(), c["expected"].clone(), c["count"].as_u64(), c["match"]["body"].as_bool().unwrap(), c["within_ms"].as_u64())).collect();
    assert_eq!(checks, [("bills twice", serde_json::json!(2), Some(2), false, None), ("no writes", serde_json::json!({"min": null, "max": 0}), Some(0), true, Some(60000)), ("keys", serde_json::json!(0), Some(0), true, None)]);

    assert_eq!(call("GET", "/v1/runs", None).await.1, serde_json::json!({"runs": [header], "skipped": 0}));
    assert_eq!(call("GET", "/v1/runs/..%2fx", None).await.0, 400);
    assert_eq!(call("DELETE", &path, None).await, (200, serde_json::json!({"deleted": id})));
    for method in ["GET", "DELETE"] {
        assert_eq!(call(method, &path, None).await.0, 404);
    }
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_saved_run_tells_unread_connections_from_requests_and_a_row_of_answers_from_one() {
    let document = "version: 1\nrules:\n  - { id: row, match: { path: /a }, respond: { status: 418, sequence: [{ status: 503 }, { status: 200 }] } }\n  - { id: one, match: { path: /b }, respond: { status: 503 } }\n";
    // No session reads localhost: such a connection passes by, or is refused, and nothing of it is read.
    for passes in [true, false] {
        let h = harness("version: 1\n", passes).await;
        let create = serde_json::json!({"name": "s", "client": {"port": 0}, "document": document, "save_run": true}).to_string();
        let made = h.control.ok("POST", "/v1/sessions", Some(&create)).await.unwrap();
        let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
        assert_eq!(https_via(&h, port, &h.upstream_ca, &get("/a")).await.is_ok(), passes);
        let id = made["run_id"].as_str().unwrap();
        h.control.ok("DELETE", &format!("/v1/sessions/s?run_id={id}"), None).await.unwrap();
        let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
        assert_eq!((run["header"]["total"].as_u64(), run["header"]["unread"].as_u64()), (Some(1), Some(1)), "{run}");
        assert_eq!((&run["rules"][0]["status"], &run["rules"][1]["status"]), (&serde_json::Value::Null, &503.into()), "a row has no one status");
    }
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn saving_is_asked_for_and_the_verdict_comes_from_the_expectations_alone() {
    // [36]
    let h = harness("version: 1\n", false).await;
    let create = async |body: serde_json::Value| h.control.call("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap();
    assert_eq!(create(serde_json::json!({"name": "default", "save_run": true})).await.0, 409);
    let long = |n: usize| "\u{e9}".repeat(n);
    for label in [long(81), String::new(), "  ".into(), "two\nlines".into()] {
        assert_eq!(create(serde_json::json!({"name": "s", "save_run": true, "label": label})).await.0, 400, "{label:?}");
    }
    assert_eq!(create(serde_json::json!({"name": "s", "label": "x"})).await.0, 400, "a label is for a saved run");
    let (_, plain) = create(serde_json::json!({"name": "s"})).await;
    assert_eq!(plain, serde_json::json!({"name": "s", "port": null, "instance": plain["instance"]}));
    let (status, body) = h.control.call("DELETE", &format!("/v1/sessions/s?run_id={}", "0".repeat(32)), None).await.unwrap();
    assert!(status == 409 && body["detail"].as_str().unwrap().contains("not recording"), "{body}");
    assert!(h.control.ok("DELETE", "/v1/sessions/s", None).await.unwrap().get("run").is_none());

    for (expect, verdict) in [("", serde_json::Value::Null), ("expect:\n  - { name: a, match: {}, count: 0 }\n  - { name: b, match: {}, count: 1 }\n", "fail".into())] {
        let (_, made) = create(serde_json::json!({"name": "s", "save_run": true, "label": long(80), "document": format!("version: 1\n{expect}")})).await;
        let ended = h.control.ok("DELETE", &format!("/v1/sessions/s?run_id={}", made["run_id"].as_str().unwrap()), None).await.unwrap();
        assert_eq!((&ended["run"]["state"], &ended["run"]["verdict"]), (&"saved".into(), &verdict));
    }
}

#[cfg(unix)] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn an_unusable_store_says_why_and_never_hides_the_end_of_a_session() {
    // [37] [38]
    use std::os::unix::fs::PermissionsExt as _;
    let h = harness("version: 1\n", false).await;
    let new = async |name: &str| h.control.call("POST", "/v1/sessions", Some(&serde_json::json!({"name": name, "save_run": true}).to_string())).await.unwrap();
    let run_id = new("s").await.1["run_id"].as_str().unwrap().to_string();
    let dir = runs_dir(&h);
    let refused = async |why: &str| {
        for (status, body) in [h.control.call("GET", "/v1/runs", None).await.unwrap(), new("t").await] {
            assert_eq!(status, 503);
            assert!(body["detail"].as_str().unwrap().contains(why), "{body}");
        }
        assert_eq!(h.control.call("GET", "/v1/sessions/t", None).await.unwrap().0, 404, "nothing half-made");
    };
    let held = std::fs::File::open(&dir).unwrap();
    held.lock().unwrap();
    refused("busy").await;
    drop(held);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    refused("permissions").await;
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let ended = h.control.ok("DELETE", &format!("/v1/sessions/s?run_id={run_id}"), None).await.unwrap();
    assert_eq!((&ended["ended"], &ended["run"]["state"]), (&"s".into(), &"failed".into()));
    std::fs::remove_dir(&dir).unwrap();
    std::fs::write(&dir, "").unwrap();
    refused("real directories").await;
}

#[tokio::test]
#[ignore = "local TLS measurement over 128 separate clients"]
async fn forwards_reuse_upstream_tls() {
    let h = harness(TARGET, true).await;
    let mut timings = Vec::new();
    let mut errors = 0;
    for _ in 0..128 {
        let start = Instant::now();
        let response = https(&h, &h.proxy_ca, &get("/reuse")).await.unwrap();
        timings.push(start.elapsed().as_micros());
        errors += usize::from(response.starts_with("HTTP/1.1 502"));
    }
    timings.sort_unstable();
    eprintln!("connections={} 502s={errors} p50_us={} p95_us={}", h.connections.load(Ordering::SeqCst), timings[63], timings[121]);
    assert_eq!(errors, 0);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 128);
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn forwards_to_a_loopback_target_without_enabling_private_tunnels() {
    let h = harness(TARGET, false).await;
    for _ in 0..2 {
        assert!(https(&h, &h.proxy_ca, &get("/private")).await.unwrap().contains("/private"));
    }
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reuse_keeps_writes_dedicated_and_honors_close() {
    let h = harness(&format!("{TARGET}allow_writes:\n  - {{ method: POST, path: /pay }}\n  - {{ method: POST, path: /lost }}\n"), true).await;
    let (port, hits, _) = upstream(&h._scope, h.connections.clone(), false).await;
    let send = async |request: &str| https_to(h.proxy, port, &h.proxy_ca, request).await.unwrap();
    assert!(send(&get("/warm")).await.contains("x-version: HTTP/1.1"));
    assert!(send(&get("/warm2")).await.contains("/warm2"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
    let post = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    assert!(send(post).await.contains("/pay"));
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
    assert!(send(&post.replace("/pay", "/lost")).await.starts_with("HTTP/1.1 502"));
    assert_eq!(hits.load(Ordering::SeqCst), 4, "never replay a write after losing its reply");
    assert_eq!(h.connections.load(Ordering::SeqCst), 3);
    assert!(send(&get("/close")).await.contains("/close"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 3);
    assert!(send(&get("/next")).await.contains("/next"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn reuse_isolates_upgrade_handshakes() {
    let h = harness(TARGET, true).await;
    let (port, _, _) = upstream(&h._scope, h.connections.clone(), false).await;
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/warm")).await.unwrap().contains("/warm"));
    let mut tls = tls_via(h.proxy, port, &h.proxy_ca).await.unwrap();
    tls.write_all(b"GET /upgrade HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tls.read_u8().await.unwrap());
    }
    assert!(String::from_utf8_lossy(&head).contains("x-upgrade: websocket"));
    drop(tls);
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/clean")).await.unwrap().contains("/clean"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn reuse_streams_and_releases_idle_connections() {
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /clean }}\n    forward: {{}}\n"), true).await;
    assert!(https(&h, &h.proxy_ca, &get("/warm")).await.unwrap().contains("x-version: HTTP/2.0"));
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/stream").as_bytes()).await.unwrap();
    let mut frame = Vec::new();
    while !frame.ends_with(b"first-frame\n") {
        frame.push(tls.read_u8().await.unwrap());
    }
    drop(tls);
    assert!(https(&h, &h.proxy_ca, &get("/huge")).await.unwrap().len() > 9 * 1024 * 1024);
    assert!(https(&h, &h.proxy_ca, &get("/clean")).await.unwrap().contains("/clean"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    wait_for_open(&h.connections, 0).await;
}

// The test and the listener each hold one reference, plus one per live TLS connection.
async fn wait_for_open(connections: &Arc<AtomicUsize>, expected: usize) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while Arc::strong_count(connections) != 2 + expected {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("expected {expected}, live {}", Arc::strong_count(connections) - 2));
}

#[tokio::test]
async fn reuse_bounds_idle_sockets_and_releases_them_on_exit() {
    let h = harness(TARGET, true).await;
    let scope = rama::graceful::Scope::new();
    let connections = Arc::new(AtomicUsize::new(0));
    let (port, _, _) = upstream(&scope, connections.clone(), true).await;
    for i in 0..33 {
        let name = format!("client-{i}");
        new_session(&h, &name).await;
        let request = get("/clean").replace("Host:", &format!("X-Fault-Session: {name}\r\nHost:"));
        assert!(https_to(h.proxy, port, &h.proxy_ca, &request).await.unwrap().contains("/clean"));
    }
    assert_eq!(connections.load(Ordering::SeqCst), 33);
    wait_for_open(&connections, 32).await;
    h._scope.cancel(rama::graceful::Cause::Owner);
    wait_for_open(&connections, 0).await;
}

// A one-reply server. Make the close race deterministic by waiting for the next request
// before dropping the socket. Some paths also send a prefix of the next reply.
async fn one_reply(h: &Harness) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ca = h.shared.ca.clone();
    let accepts = h.connections.clone();
    let hits = h.upstream_hits.clone();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            accepts.fetch_add(1, Ordering::SeqCst);
            let ca = ca.clone();
            let hits = hits.clone();
            let tls = TlsServerConfig::new().with_modify_rustls_config(move |mut c| {
                c.cert_resolver = ca.clone();
                Ok(c)
            });
            let serve = service_fn(move |mut io: rama::tls::rustls::server::TlsStream<PrefixedIo<TcpStream>>| {
                let hits = hits.clone();
                async move {
                    for first in [true, false] {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(io.read_u8().await?);
                        }
                        hits.fetch_add(1, Ordering::SeqCst);
                        let line = String::from_utf8_lossy(&head);
                        if line.contains("/die ") {
                            break;
                        }
                        if line.contains("/always408 ") || !first && line.contains("/timeout ") {
                            io.write_all(b"HTTP/1.1 408 Request Timeout\r\nConnection: Close\r\nContent-Length: 0\r\n\r\n").await?;
                        } else if line.contains("/keep408 ") {
                            io.write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n").await?;
                        } else if !first && line.contains("/silent ") {
                            return std::future::pending().await;
                        } else if first {
                            io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await?;
                        } else if line.contains("/partial ") {
                            io.write_all(b"HTTP/1.1 20").await?;
                        } else if line.contains("/short ") {
                            io.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\ncut").await?;
                        }
                        io.flush().await?;
                        if line.contains("/fin ") {
                            break;
                        }
                    }
                    Ok::<_, std::io::Error>(())
                }
            });
            tokio::spawn(async move {
                let _ = TlsAcceptorLayer::new(tls).into_layer(serve).serve(PrefixedIo::new(sock, Vec::new())).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn stale_socket_retries_bodyless_reads_once_on_fresh_tls() {
    let h = harness(TARGET, false).await;
    let port = one_reply(&h).await;
    // How often the server got it: once on a new connection; twice if the first try went to a used one, which then closes. Either way it cost
    // one new connection, its own or that of its one retry.
    let sent = async |method: &str, path: &str, status: u16| {
        let count = || (h.connections.load(Ordering::SeqCst), h.upstream_hits.load(Ordering::SeqCst));
        let before = count();
        let reply = https_to(h.proxy, port, &h.proxy_ca, &get(path).replace("GET", method)).await.unwrap();
        let (connections, hits) = (count().0 - before.0, count().1 - before.1);
        assert!(reply.starts_with(&format!("HTTP/1.1 {status}")) && connections == 1 && [1, 2].contains(&hits), "{method} {path}: {connections} new connections, {hits} requests, {reply}");
        hits
    };
    // Until it met a used one: that may be back in the pool only a moment after the app has its answer.
    for method in std::iter::repeat_n("GET", 200).chain(["HEAD", "OPTIONS"]) {
        let mut tries = 1;
        while sent(method, "/next", 204).await != 2 {
            tries += 1;
            assert!(tries <= 10, "{method} never met a used connection");
        }
    }
    sent("GET", "/warm", 204).await;
    let mut dies = vec![];
    while !dies.ends_with(&[2, 1]) {
        assert!(dies.len() < 10, "one retry after a used connection, none after a new one: {dies:?}");
        dies.push(sent("GET", "/die", 502).await);
    }
    // Also exercise real EOF immediately after the reply, without synchronizing the close.
    for _ in 0..200 {
        assert_eq!(sent("GET", "/fin", 204).await, 1);
    }
}

#[tokio::test]
async fn a_get_that_may_be_a_write_to_the_server_gets_a_connection_of_its_own() {
    let h = harness(&format!("{TARGET}allow_writes: [{{ method: DELETE, path: /next }}]\n"), false).await;
    let port = one_reply(&h).await;
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/warm")).await.unwrap().starts_with("HTTP/1.1 204"));
    let req = get("/next").replace("\r\n\r\n", "\r\nX-HTTP-Method-Override: DELETE\r\n\r\n");
    assert!(https_to(h.proxy, port, &h.proxy_ca, &req).await.unwrap().starts_with("HTTP/1.1 204"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 2, "never sent twice");
}

#[tokio::test]
async fn stale_socket_never_replays_a_body_or_a_partial_response() {
    let h = harness(TARGET, false).await;
    let port = one_reply(&h).await;
    for path in ["/body", "/partial", "/short"] {
        assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/warm")).await.unwrap().starts_with("HTTP/1.1 204"));
        let before = h.upstream_hits.load(Ordering::SeqCst);
        let req = if path == "/body" { get(path).replace("\r\n\r\n", "\r\nContent-Length: 1\r\n\r\nx") } else { get(path) };
        let result = https_to(h.proxy, port, &h.proxy_ca, &req).await;
        if path == "/short" {
            // Headers already went downstream. A client expecting ten bytes gets a truncated body.
            let reply = result.unwrap_or_else(|e| e);
            assert!(reply.to_lowercase().contains("content-length: 10") && reply.ends_with("\r\n\r\ncut"), "{reply:?}");
        } else {
            assert!(result.unwrap().starts_with("HTTP/1.1 502"), "{path}");
        }
        assert_eq!(h.upstream_hits.load(Ordering::SeqCst), before + 1, "{path}");
    }
}

#[tokio::test]
async fn a_refused_fresh_connection_makes_one_connect_attempt() {
    let (proxy, log) = connect_proxy().await;
    let h = harness_via(TARGET, false, Some(proxy.to_string())).await;
    let port = NOBODY;
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/refused")).await.unwrap().starts_with("HTTP/1.1 502"));
    assert_eq!(*log.lock().unwrap(), [format!("CONNECT localhost:{port} HTTP/1.1")]);
}

#[tokio::test]
async fn a_fresh_tls_refusal_is_not_redialed() {
    let h = harness(TARGET, false).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepts = h.connections.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            accepts.fetch_add(1, Ordering::SeqCst);
            drop(sock);
        }
    });
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/refused")).await.unwrap().starts_with("HTTP/1.1 502"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_modified_forward_is_dedicated_and_never_retried() {
    let h = harness(&format!("{TARGET}rules:\n  - match: {{ path: /die }}\n    forward: {{ delay_ms: 1 }}\n"), false).await;
    let port = one_reply(&h).await;
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/warm")).await.unwrap().starts_with("HTTP/1.1 204"));
    assert!(https_to(h.proxy, port, &h.proxy_ca, &get("/die")).await.unwrap().starts_with("HTTP/1.1 502"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 2);
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pool_timeout_retries_only_a_reused_bodyless_read_with_close() {
    let h = harness(TARGET, false).await;
    let port = one_reply(&h).await;
    let send = async |req: String| https_to(h.proxy, port, &h.proxy_ca, &req).await.unwrap();
    for (path, body, status, attempts) in [
        ("/timeout", false, 204, 2),
        ("/always408", false, 408, 2),
        ("/keep408", false, 408, 1),
        ("/timeout", true, 408, 1),
    ] {
        assert!(send(get("/warm")).await.starts_with("HTTP/1.1 204"));
        let before = h.upstream_hits.load(Ordering::SeqCst);
        let req = if body { get(path).replace("\r\n\r\n", "\r\nContent-Length: 1\r\n\r\nx") } else { get(path) };
        assert!(send(req).await.starts_with(&format!("HTTP/1.1 {status}")), "{path}");
        assert_eq!(h.upstream_hits.load(Ordering::SeqCst) - before, attempts);
    }
    assert_eq!(default_summary(&h).total, 8, "one flow per request, including retries");
}

#[tokio::test]
async fn pool_avoids_a_silent_socket_after_idle_timeout() {
    let h = harness(TARGET, false).await;
    let port = one_reply(&h).await;
    let send = async |path: &str| https_to(h.proxy, port, &h.proxy_ca, &get(path)).await.unwrap();
    assert!(send("/warm").await.starts_with("HTTP/1.1 204"));
    tokio::time::sleep(Duration::from_millis(5100)).await;
    let reply = tokio::time::timeout(Duration::from_secs(2), send("/silent")).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 204"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn pool_paused_download_does_not_share_its_http2_window() {
    let h = harness(TARGET, false).await;
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(get("/huge").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tls.read_u8().await.unwrap());
    }
    assert!(String::from_utf8_lossy(&head).contains("200"));
    let req = get("/other");
    let reply = tokio::time::timeout(Duration::from_secs(2), https(&h, &h.proxy_ca, &req)).await.unwrap().unwrap();
    assert!(reply.contains("x-version: HTTP/2.0") && reply.contains("/other"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
    drop(tls);
}

#[tokio::test]
async fn pool_http2_connection_loss_spares_waiting_downloads() {
    let h = harness(TARGET, false).await;
    let mut waiting = Vec::new();
    for _ in 0..2 {
        let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
        tls.write_all(get("/stream").as_bytes()).await.unwrap();
        let mut frame = Vec::new();
        while !frame.ends_with(b"first-frame\n") {
            frame.push(tls.read_u8().await.unwrap());
        }
        waiting.push(tls);
    }
    assert!(https(&h, &h.proxy_ca, &get("/lost")).await.unwrap().starts_with("HTTP/1.1 502"));
    second_frame(h.upstream_port).add_permits(2);
    for mut tls in waiting {
        let mut rest = String::new();
        tls.read_to_string(&mut rest).await.unwrap();
        assert!(rest.contains("second-frame"));
    }
    assert_eq!(h.connections.load(Ordering::SeqCst), 3);
}

// Hold the server's shutdown frame until the next HEADERS arrives. This forces a
// checkout racing GOAWAY without relying on a scheduler to hit the idle boundary.
async fn h2_goaway_after(h: &Harness, limit: usize, idle: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(h.shared.ca.clone());
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let connections = h.connections.clone();
    let hits = h.upstream_hits.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            connections.fetch_add(1, Ordering::SeqCst);
            let mut io = acceptor.accept(sock).await.unwrap();
            let mut preface = [0; 24];
            io.read_exact(&mut preface).await.unwrap();
            assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            io.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await.unwrap(); // SETTINGS
            let mut last = 0;
            let mut served = 0;
            loop {
                let mut frame = [0; 9];
                if io.read_exact(&mut frame).await.is_err() { break; }
                let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
                io.read_exact(&mut vec![0; len]).await.unwrap();
                if frame[3] == 4 && frame[4] == 0 {
                    io.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await.unwrap(); // SETTINGS ACK
                }
                if frame[3] != 1 { continue; }
                if served == limit {
                    io.write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, last, 0, 0, 0, 0]).await.unwrap();
                    io.shutdown().await.unwrap();
                    break;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                served += 1;
                last = frame[8]; // only the first few streams
                io.write_all(&[0, 0, 1, 1, 5, 0, 0, 0, last, 0x89]).await.unwrap(); // END_STREAM, indexed :status 204
                io.flush().await.unwrap();
                if idle { tokio::time::sleep(Duration::from_millis(50)).await; }
            }
        }
    });
    port
}

async fn check_goaway(limit: usize, idle: bool) {
    let h = harness(TARGET, false).await;
    let port = h2_goaway_after(&h, limit, idle).await;
    for i in 0..=limit {
        if idle && i > 0 { tokio::time::sleep(Duration::from_millis(75)).await; }
        let req = get("/ok");
        let reply = tokio::time::timeout(Duration::from_secs(3), https_to(h.proxy, port, &h.proxy_ca, &req)).await.unwrap().unwrap();
        assert!(reply.starts_with("HTTP/1.1 204"), "request {i}: {reply}");
    }
    assert_eq!(h.connections.load(Ordering::SeqCst), 2);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), limit + 1);
}

#[tokio::test]
async fn pool_http2_idle_close() {
    check_goaway(1, true).await;
}

#[tokio::test]
async fn pool_http2_request_limit() {
    check_goaway(3, false).await;
}

#[tokio::test]
async fn pool_fresh_timeout_is_final() {
    let h = harness(TARGET, false).await;
    let port = one_reply(&h).await;
    let reply = https_to(h.proxy, port, &h.proxy_ca, &get("/always408")).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 408"));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn pool_http2_fresh_refusal_is_final() {
    let h = harness(TARGET, false).await;
    let port = h2_goaway_after(&h, 0, false).await;
    let reply = https_to(h.proxy, port, &h.proxy_ca, &get("/ok")).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 502"));
    assert_eq!(h.connections.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retarget_finishes_the_tunnel_in_place_and_keeps_it_out_of_har() {
    let h = harness("version: 1\n", true).await;
    let mut stream = Stream::open(&h, "default", "", "").await;
    let mut open = tls_via(h.proxy, h.upstream_port, &h.upstream_ca).await.unwrap();
    let (before, cursor) = stream.flows(1).await;
    assert_eq!(before, [(1, "tunnelled".into())]);
    tokio::time::sleep(Duration::from_millis(40)).await;
    h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name":"lane","document":TARGET}).to_string())).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(3), open.read_u8()).await.unwrap();
    assert!(closed.is_err());
    let summary = default_summary(&h);
    assert_eq!(summary.total, 1);
    assert_eq!(summary.by_outcome.get("tunnelled-closed"), Some(&1));
    assert!(!summary.by_outcome.contains_key("tunnelled"));
    let (event, next, data) = stream.event().await;
    assert_eq!(event, "flows");
    assert_ne!(next, cursor);
    let row = &data["flows"][0];
    assert_eq!(row["id"], 1);
    assert_eq!(row["outcome"], "tunnelled-closed");
    assert!(row["duration_ms"].as_u64().unwrap() >= 40);
    assert!(row.get("receive_ms").is_none(), "a tunnel has no response body");
    for suffix in ["", "?share=1"] {
        let har = h.control.ok("GET", &format!("/v1/sessions/default/har{suffix}"), None).await.unwrap();
        assert_eq!(har["log"]["entries"], serde_json::json!([]));
    }
}

#[tokio::test]
async fn retarget_during_connect_decrypts_the_first_request() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h = harness_via("version: 1\n", true, Some(listener.local_addr().unwrap().to_string())).await;
    let hold = async {
        let (mut upstream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") { head.push(upstream.read_u8().await.unwrap()); }
        h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name":"lane","document":TARGET}).to_string())).await.unwrap();
        let _ = upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        assert!(upstream.read_u8().await.is_err(), "no tunnel bytes may escape");
    };
    let post = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (response, ()) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(https(&h, &h.proxy_ca, post), hold)
    }).await.unwrap();
    assert!(response.unwrap().starts_with("HTTP/1.1 403"));
    assert_eq!(default_summary(&h).total, 1);
    assert_eq!(default_summary(&h).by_outcome.get("blocked"), Some(&1));
}

async fn silent_tunnel() -> (Harness, TcpStream, TcpStream) {
    silent_tunnel_for(ProxyConfig::default().silence).await
}

async fn silent_tunnel_for(silence: Duration) -> (Harness, TcpStream, TcpStream) {
    let h = harness_with("version: 1\n", ProxyConfig { silence, allow_private_tunnels: true, ..Default::default() }, Verify::Off).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut client = TcpStream::connect(h.proxy).await.unwrap();
    client.write_all(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
    client.read_exact(&mut [0; 39]).await.unwrap();
    let (upstream, _) = listener.accept().await.unwrap();
    (h, client, upstream)
}

#[tokio::test]
async fn silent_tunnel_delivers_the_answer_after_a_client_half_close() {
    let (_h, mut client, mut upstream) = silent_tunnel().await;
    client.shutdown().await.unwrap();
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), upstream.read(&mut [0])).await.unwrap().unwrap(), 0);
    upstream.write_all(b"answer").await.unwrap();
    let mut reply = [0; 6];
    tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply)).await.unwrap().unwrap();
    assert_eq!(&reply, b"answer");
}

/// `localhost` is two addresses, and a server may listen at one of them only. Windows takes two seconds to say that nobody is at the other.
#[tokio::test]
async fn a_server_at_only_one_address_of_localhost_is_reached_at_once() {
    let began = Instant::now();
    let _open = tokio::time::timeout(Duration::from_secs(10), silent_tunnel()).await.expect("reached");
    assert!(began.elapsed() < Duration::from_millis(1500), "{:?}", began.elapsed());
}

/// Nobody closes it, or only the app its own side: it ends all the same, and leaves its row.
#[tokio::test]
async fn silent_tunnel_is_not_held_for_ever() {
    let ends = async |half_closed: bool| {
        let (h, mut client, mut upstream) = silent_tunnel_for(Duration::from_secs(2)).await;
        if half_closed {
            client.shutdown().await.unwrap();
        }
        let both = async { (client.read(&mut [0]).await.unwrap(), upstream.read_to_end(&mut Vec::new()).await.unwrap()) };
        assert_eq!(tokio::time::timeout(Duration::from_secs(30), both).await.expect("still open"), (0, 0), "half closed: {half_closed}");
        let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
        assert_eq!(flows["flows"][0]["outcome"], "tunnelled", "half closed: {half_closed}");
    };
    tokio::join!(ends(false), ends(true));
}

#[tokio::test]
async fn silent_tunnel_records_a_flow_when_the_client_leaves() {
    let (h, client, mut upstream) = silent_tunnel().await;
    drop(client);
    assert_eq!(tokio::time::timeout(Duration::from_secs(2), upstream.read(&mut [0])).await.unwrap().unwrap(), 0);
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(flows["flows"][0]["outcome"], "tunnelled");
}

#[tokio::test]
async fn retarget_after_dial_before_the_first_byte_still_decrypts() {
    let (h, client, mut upstream) = silent_tunnel().await;
    h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name":"lane","document":TARGET}).to_string())).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), upstream.read_u8()).await.unwrap().is_err());
    let _tls = tls_on(client, &h.proxy_ca).await.unwrap();
    assert_eq!(default_summary(&h).total, 0, "nothing tunnelled");
}

#[tokio::test]
async fn an_app_is_never_told_to_go_past_the_proxy_over_http3() {
    // [47] Every way a real reply is passed on, over both versions. What a rule sets itself is the tester's.
    let rules = "rules:
  - { match: { path: /rewritten }, forward: { rewrite: { status: 202 } } }
  - { match: { path: /body }, forward: { rewrite: { merge: { items: [] } } } }
  - { match: { path: /throttled }, throttle: { down_kbps: 640 } }
  - { match: { path: /latency }, throttle: { latency_ms: 1 } }
  - { match: { path: /drip }, fail: { kind: slow_body, bytes_per_sec: 100000 } }
  - { match: { path: /set }, forward: { rewrite: { headers: { alt-svc: clear } } } }
  - { match: { path: /own }, respond: { status: 200, headers: { alt-svc: clear } } }
";
    let h = harness(&format!("{TARGET}{rules}"), false).await;
    for version in ["--http1.1", "--http2"] {
        for (path, own) in [("/plain", false), ("/rewritten", false), ("/body", false), ("/throttled", false), ("/latency", false), ("/drip", false), ("/set", true), ("/own", true)] {
            let out = tokio::process::Command::new(common::curl())
                .args(["-sk", "-m", "10", version, "--noproxy", "", "--suppress-connect-headers", "-D", "-", "-o", "/dev/null", "--proxy", &format!("http://{}", h.proxy), &format!("https://localhost:{}{path}", h.upstream_port)])
                .output()
                .await
                .unwrap();
            let head = String::from_utf8(out.stdout).unwrap().to_ascii_lowercase();
            assert!(head.starts_with(if version == "--http2" { "http/2 20" } else { "http/1.1 20" }), "{version} {path}: {head}");
            let told: Vec<_> = head.lines().filter(|l| l.starts_with("alt-svc")).collect();
            assert_eq!(told, if own { vec!["alt-svc: clear"] } else { vec![] }, "{version} {path}");
        }
    }
}

async fn devices_at(h: &Harness, now: Instant) -> Vec<Device> {
    fault_proxy::devices::list(&h.shared, h.proxy, now).await.unwrap()
}

/// The only device, once `ready` says so: a client sees its answer or its error a moment before the proxy is done.
async fn the_device(h: &Harness, ready: impl Fn(&Device) -> bool) -> Device {
    for _ in 0..200 {
        let mut found = devices_at(h, Instant::now()).await;
        assert!(found.len() <= 1, "{found:?}");
        if let Some(d) = found.pop().filter(|d| ready(d)) {
            return d;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never ready: {:?}", devices_at(h, Instant::now()).await);
}

#[tokio::test]
async fn a_refused_certificate_shows_the_clients_alert_and_a_decrypted_request_its_host() {
    let h = harness(TARGET, true).await;
    assert_eq!(devices_at(&h, Instant::now()).await, []);
    assert!(https(&h, &h.upstream_ca, &get("/")).await.is_err(), "a client that trusts another CA");
    let d = the_device(&h, |d| d.handshake_failed.is_some() && d.open_connections == 0).await;
    assert_eq!((d.id, d.kind, d.port, d.session.as_deref()), (format!("port:{}", h.proxy.port()), DeviceKind::Port, Some(h.proxy.port()), Some("default")));
    let failed = d.handshake_failed.unwrap();
    assert_eq!((failed.host.as_str(), failed.alert.as_deref()), ("localhost", Some("UnknownCA")));
    assert_eq!(d.decrypted, None, "nothing was read");
    assert!(d.connected_ms_ago.is_some() && !d.shared && !d.ca_placed);

    https(&h, &h.proxy_ca, &get("/")).await.unwrap();
    let d = the_device(&h, |d| d.decrypted.is_some()).await;
    let decrypted = d.decrypted.unwrap();
    assert_eq!(decrypted.host, "localhost");
    assert!(decrypted.ms_ago < d.handshake_failed.unwrap().ms_ago, "both facts stay, and the newer one shows");
}

#[tokio::test]
async fn a_client_that_leaves_without_a_word_has_no_alert_and_an_unused_connection_or_a_reset_fault_is_no_failure() {
    let h = harness("version: 1\ntargets: [localhost]\nrules:\n  - id: r\n    match: { path: /reset }\n    fail: { kind: reset }\n", true).await;
    let connected = async || {
        let mut sock = TcpStream::connect(h.proxy).await.unwrap();
        sock.write_all(b"CONNECT localhost:443 HTTP/1.1\r\n\r\n").await.unwrap();
        sock.read_exact(&mut [0u8; 39]).await.unwrap();
        sock
    };
    let sock = connected().await;
    assert_eq!(the_device(&h, |_| true).await.open_connections, 1);
    drop(sock); // opened ahead of need, never used
    let d = the_device(&h, |d| d.open_connections == 0).await;
    assert_eq!((d.handshake_failed, d.decrypted), (None, None));

    assert!(https(&h, &h.proxy_ca, &get("/reset")).await.is_err());
    let d = the_device(&h, |d| d.open_connections == 0).await;
    assert_eq!(d.handshake_failed, None, "our own fault, after the handshake");
    assert!(d.decrypted.is_some(), "and the request was read");

    // The certificate accepted, then a request that can't be read: not a failed handshake either.
    for sent in [&b"\0nonsense\r\n\r\n"[..], b"GET / HT"] {
        let mut tls = tls_via(h.proxy, 443, &h.proxy_ca).await.unwrap();
        tls.write_all(sent).await.unwrap();
        tls.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(tls);
        assert_eq!(the_device(&h, |d| d.open_connections == 0).await.handshake_failed, None, "{sent:?}");
    }

    // A hello, then gone without a word: what Node does when it refuses a certificate.
    let mut hello = Vec::new();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
    rustls::ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap()).unwrap().write_tls(&mut hello).unwrap();
    let mut sock = connected().await;
    sock.write_all(&hello).await.unwrap();
    sock.read_exact(&mut [0u8; 5]).await.unwrap();
    drop(sock);
    let failed = the_device(&h, |d| d.handshake_failed.is_some()).await.handshake_failed.unwrap();
    assert_eq!(failed.alert, None);
}

#[tokio::test]
async fn a_client_that_finishes_the_handshake_and_leaves_without_a_byte_is_reported() {
    // OkHttp checks its pins, and curl 8.18 the certificate, only once the handshake is over. They then hang up.
    let h = harness(TARGET, true).await;
    let tls = tls_via(h.proxy, 443, &h.proxy_ca).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(the_device(&h, |_| true).await.handshake_failed, None, "it is still there, and may yet ask");
    drop(tls);
    let failed = the_device(&h, |d| d.open_connections == 0).await.handshake_failed.unwrap();
    assert_eq!((failed.host.as_str(), failed.alert), ("localhost", None));
}

#[tokio::test]
async fn a_device_known_only_from_traffic_goes_half_an_hour_after_its_last_connection_or_with_its_port() {
    let h = harness(TARGET, true).await;
    let later = |minutes: u64| Instant::now() + Duration::from_secs(minutes * 60);
    let open = TcpStream::connect(h.proxy).await.unwrap();
    the_device(&h, |_| true).await;
    assert_eq!(devices_at(&h, later(60)).await.len(), 1, "a connection is open");
    drop(open);
    the_device(&h, |d| d.open_connections == 0).await;
    assert_eq!(devices_at(&h, later(29)).await.len(), 1);
    assert_eq!(devices_at(&h, later(31)).await, []);

    let new = |name: &str, port: u16| serde_json::json!({"name": name, "client": {"port": port}, "document": TARGET}).to_string();
    let port = h.control.ok("POST", "/v1/sessions", Some(&new("a", 0))).await.unwrap()["port"].as_u64().unwrap() as u16;
    let of_a = async || devices_at(&h, Instant::now()).await.into_iter().find(|d| d.port == Some(port));
    https_via(&h, SocketAddr::from(([127, 0, 0, 1], port)), &h.proxy_ca, &get("/")).await.unwrap();
    let d = of_a().await.unwrap();
    assert!(d.session.as_deref() == Some("a") && d.decrypted.is_some(), "{d:?}");
    h.control.ok("DELETE", "/v1/sessions/a", None).await.unwrap();
    for _ in 0..200 {
        if of_a().await.is_none() { break }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(of_a().await, None, "its port is closed");
    // The listener's port is free a moment after its session ended.
    for _ in 0..100 {
        if h.control.ok("POST", "/v1/sessions", Some(&new("b", port))).await.is_ok() { break }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(of_a().await, None, "the same port again: a's requests are not b's");
    TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    for _ in 0..200 {
        if of_a().await.is_some() { break }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let d = of_a().await.unwrap();
    assert_eq!((d.session.as_deref(), d.decrypted), (Some("b"), None));
}

#[tokio::test]
async fn another_machine_is_listed_by_its_address_and_port_with_the_session_that_claims_it() {
    let h = harness(TARGET, true).await;
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "phone", "client": {"source": "192.0.2.7"}}"#)).await.unwrap();
    let from = |ip: &str| fault_proxy::sessions::Client { source: ip.parse().unwrap(), wireguard_peer: None, port: Some(h.proxy.port()) };
    let _open = [h.shared.devices.visit(&from("192.0.2.7")), h.shared.devices.visit(&from("192.0.2.8"))];
    let port = h.proxy.port();
    let seen: Vec<_> = devices_at(&h, Instant::now()).await.into_iter().map(|d| (d.id, d.kind, d.port, d.session.unwrap())).collect();
    let row = |ip: &str, session: &str| (format!("address:{ip}:{port}"), DeviceKind::Address, Some(port), session.to_string());
    assert_eq!(seen, [row("192.0.2.7", "phone"), row("192.0.2.8", "default")]);
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_dry_run_of_a_flow_leaves_no_trace_even_in_a_saved_run() {
    let h = harness("version: 1\n", false).await;
    let call = async |method: &str, path: &str, body: Option<&str>| h.control.call(method, path, body).await.unwrap();
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - id: once\n    match: { path: /bills }\n    respond: { status: 503 }\n    limits: { times: 1 }\nexpect:\n  - { name: one, match: { path: /bills }, count: 1 }\n";
    let create = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": doc, "save_run": true}).to_string();
    let (_, made) = call("POST", "/v1/sessions", Some(&create)).await;
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    https_via(&h, port, &h.proxy_ca, &get("/bills")).await.unwrap();
    let post = "POST /pay HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer abc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert!(https_via(&h, port, &h.proxy_ca, post).await.unwrap().starts_with("HTTP/1.1 403"));
    https(&h, &h.proxy_ca, &get("/untargeted")).await.unwrap(); // default's own flow, decrypted because `lane` targets it
    let hits = h.upstream_hits.load(Ordering::SeqCst);

    let state = async || {
        let mut all = Vec::new();
        for path in ["summary", "rules", "flows", "har"] {
            all.push(call("GET", &format!("/v1/sessions/lane/{path}"), None).await.1);
        }
        all.push(call("POST", "/v1/sessions/lane/verify", None).await.1);
        all
    };
    let before = state().await;
    for _ in 0..3 {
        let (status, x) = call("GET", "/v1/sessions/lane/flows/1/explain", None).await;
        assert_eq!((status, x["flow"].as_u64(), x["rules"][0]["verdict"].as_str()), (200, Some(1), Some("passed over: used up (1 of 1)")), "{x}");
        assert!(call("GET", "/v1/sessions/lane/flows/2/explain", None).await.1["result"].as_str().unwrap().starts_with("blocked"));
    }
    assert_eq!(state().await, before);

    let default = call("GET", "/v1/sessions/default/flows", None).await.1["flows"][0]["id"].as_u64().unwrap();
    let (status, why) = call("GET", &format!("/v1/sessions/default/flows/{default}/explain"), None).await;
    assert!(status == 404 && why["detail"].as_str().unwrap().contains("didn't target its host"), "{why}");
    for id in ["99", "x"] {
        assert_eq!(call("GET", &format!("/v1/sessions/lane/flows/{id}/explain"), None).await.0, 404);
    }
    assert_eq!(call("GET", "/v1/sessions/lane/flows/1/explain?send=1", None).await.0, 400);

    // The point of it: a blocked write, then the rule that would answer it. Still nothing is sent.
    call("POST", "/v1/sessions/lane/rules", Some(r#"{"id":"paid","match":{"path":"/pay"},"respond":{"status":200}}"#)).await;
    let x = call("GET", "/v1/sessions/lane/flows/2/explain", None).await.1;
    assert_eq!(x["result"], "handled by paid", "{x}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "nothing reached the API");

    let run_id = made["run_id"].as_str().unwrap();
    let ended = call("DELETE", &format!("/v1/sessions/lane?run_id={run_id}"), None).await.1;
    assert_eq!((ended["flows"]["total"].as_u64(), ended["run"]["verdict"].as_str()), (Some(2), Some("pass")), "{ended}");
    let run = call("GET", &format!("/v1/runs/{run_id}"), None).await.1;
    let hits: Vec<_> = run["rules"].as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap(), r["matches"].as_u64(), r["hits"].as_u64())).collect();
    assert_eq!(hits, [("paid", Some(0), Some(0)), ("once", Some(1), Some(1))]);
    assert_eq!((run["flows"].as_array().unwrap().len(), run["checks"][0]["count"].as_u64()), (2, Some(1)));
}

// ---- forward.to: another server [52-60] ----

/// A server that logs each request that reaches it. `tls`: with a certificate from its own CA, over HTTP/2 when the
/// client offers it. `/away` and `/back` redirect to another host and to itself.
struct Other {
    port: u16,
    log: Arc<std::sync::Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

#[derive(Debug)]
struct NamedBy(Arc<Ca>, Arc<std::sync::Mutex<Vec<String>>>);
impl rustls::server::ResolvesServerCert for NamedBy {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.1.lock().unwrap().push(format!("TLS name {}", hello.server_name().unwrap_or("none")));
        self.0.resolve(hello)
    }
}

async fn other(h: &Harness, addr: &str, tls: bool) -> Other {
    let listener = TcpListener::bind(addr).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (seen, count, scope) = (log.clone(), connections.clone(), h._scope.clone_weak());
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("other test CA").unwrap()).unwrap());
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            let (seen, scope, ca) = (seen.clone(), scope.clone(), ca.clone());
            let log = seen.clone();
            let answer = service_fn(move |req: Request| {
                let log = seen.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = body.collect().await.unwrap().to_bytes();
                    let header = |name: &str| parts.headers.get_all(name).iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>().join(",");
                    let host = if header("host").is_empty() { parts.uri.authority().map(|a| a.to_string()).unwrap_or_default() } else { header("host") };
                    let mut line = format!("{} {} {:?} host={host}", parts.method, parts.uri.request_target(), parts.version);
                    for name in ["authorization", "cookie", "x-api-key", "accept"] {
                        if !header(name).is_empty() {
                            line += &format!(" {name}={}", header(name));
                        }
                    }
                    log.lock().unwrap().push(line + &format!(" body={}", String::from_utf8_lossy(&body)));
                    let scheme = if tls { "https" } else { "http" };
                    let mut resp = Response::new(Body::from(r#"{"from":"other"}"#));
                    resp.headers_mut().insert("content-type", "application/json".parse().unwrap());
                    resp.headers_mut().insert("set-cookie", "sid=dev".parse().unwrap());
                    let to = match parts.uri.path_or_root().as_ref() {
                        "/away" => "https://login.example.com/a?b=c".to_string(),
                        "/back" => format!("{scheme}://{host}/home?a=b#c"),
                        "/back-short" => format!("//{host}/home"),
                        "/back-bare" => format!("{scheme}://{host}"),
                        "/port" => format!("{scheme}://localhost:1/home"),
                        "/scheme" => format!("{}://{host}/home", if tls { "http" } else { "https" }),
                        "/relative" => "/home".to_string(),
                        _ => return Ok::<_, Infallible>(resp),
                    };
                    *resp.status_mut() = rama::http::StatusCode::FOUND;
                    resp.headers_mut().insert("location", to.parse().unwrap());
                    Ok(resp)
                }
            });
            tokio::spawn(async move {
                let http = HttpServer::auto(scope).service(answer);
                if tls {
                    let names = Arc::new(NamedBy(ca, log));
                    let config = TlsServerConfig::new().with_alpn_http_auto().with_modify_rustls_config(move |mut c| {
                        c.cert_resolver = names.clone();
                        Ok(c)
                    });
                    let _ = TlsAcceptorLayer::new(config).into_layer(http).serve(PrefixedIo::new(sock, Vec::new())).await;
                } else {
                    let _ = http.serve(PrefixedIo::new(sock, Vec::new())).await;
                }
            });
        }
    });
    Other { port, log, connections }
}

impl Other {
    fn log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

/// The app: a real HTTP client whose proxy is ours, over HTTP/1.1 or HTTP/2.
async fn app(h: &Harness, version: rama::http::Version, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, rama::http::HeaderMap, String) {
    use rama::net::client::ProxyRoute;
    use rama::{extensions::ExtensionsRef as _, net::tls::ApplicationProtocol, tls::client::TlsClientConfig};
    let alpn = if version == rama::http::Version::HTTP_2 { ApplicationProtocol::HTTP_2 } else { ApplicationProtocol::HTTP_11 };
    let tls = TlsClientConfig::new().with_alpn([alpn].into_iter().collect()).try_with_extra_server_trust_anchors([h.proxy_ca.clone().into()]).unwrap();
    let client = rama::http::client::EasyHttpWebClient::connector_builder(h._scope.clone_weak())
        .with_default_tcp_connector()
        .with_default_dns_connector()
        .with_default_proxy_support::<Body>()
        .with_tls_support_using_rustls_and_default_http_version(tls, rama::http::Version::HTTP_11)
        .with_default_http_connector::<Body>()
        .without_connection_pool()
        .build_client();
    let mut req = Request::builder().method(method).uri(format!("https://localhost:{}{path}", h.upstream_port)).version(version);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let req = req.body(Body::from(body.to_string())).unwrap();
    req.extensions().insert(ProxyRoute::Proxy(format!("http://{}", h.proxy).parse().unwrap()));
    let resp = client.serve(req).await.unwrap();
    assert_eq!(resp.version(), version, "the app really spoke it");
    let (parts, body) = resp.into_parts();
    (parts.status.as_u16(), parts.headers, String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).into_owned())
}

const BOTH: [rama::http::Version; 2] = [rama::http::Version::HTTP_11, rama::http::Version::HTTP_2];

/// A harness whose session was created with `allow_writes`, and a rule armed after it that sends `/v2/**` to `to`.
async fn arm_to(h: &Harness, to: &str, more: serde_json::Value) {
    let mut forward = serde_json::json!({"to": to});
    forward.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    let _ = h.control.call("DELETE", "/v1/sessions/default/rules/dev", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(&serde_json::json!({"id": "dev", "match": {"path": "/v2/**"}, "forward": forward}).to_string())).await.unwrap();
}

fn allowing(entries: &str) -> String {
    format!("{TARGET}allow_writes: [{entries}]\n")
}

async fn newest(h: &Harness) -> serde_json::Value {
    h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0].clone()
}

#[tokio::test]
async fn a_rule_sends_a_request_to_another_server_as_it_was() {
    // [52] Path and query as sent, the new server's own Host, and the app sees only the answer.
    let h = harness(TARGET, false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    arm_to(&h, &format!("http://localhost:{}", dev.port), serde_json::json!({})).await;
    for version in BOTH {
        let (status, _, body) = app(&h, version, "GET", "/v2/bills?page=2&q=a%2Fb", &[("accept", "text/x")], "").await;
        assert_eq!((status, body.as_str()), (200, r#"{"from":"other"}"#));
        assert_eq!(dev.log().pop().unwrap(), format!("GET /v2/bills?page=2&q=a%2Fb HTTP/1.1 host=localhost:{} accept=text/x body=", dev.port), "{version:?}");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "the real one saw nothing");
    assert!(https(&h, &h.proxy_ca, &get("/v1/other")).await.unwrap().contains("/v1/other"));
    assert_eq!((h.upstream_hits.load(Ordering::SeqCst), dev.log().len()), (1, 2), "what the rule doesn't match still goes to the real one");
}

#[tokio::test]
async fn the_other_server_is_reached_by_loopback_v6_too() {
    // [52] Private and loopback addresses are the user's to name; the tunnel guard doesn't apply.
    let h = harness(TARGET, false).await;
    let dev = other(&h, "[::1]:0", false).await;
    arm_to(&h, &format!("http://[::1]:{}", dev.port), serde_json::json!({})).await;
    assert!(https(&h, &h.proxy_ca, &get("/v2/bills")).await.unwrap().contains("other"));
    assert!(dev.log()[0].contains(&format!("host=[::1]:{}", dev.port)), "{:?}", dev.log());
}

#[tokio::test]
async fn a_write_reaches_the_other_server_only_when_an_entry_names_it() {
    // [53] [54] The real host allows every write here, by name or not, and the rule is armed later. Both servers log.
    let named = "{ host: 127.0.0.1, method: POST, path: '/v2/**' }";
    for (entries, allowed) in [
        ("{ host: localhost, method: POST, path: '/**' }", false),
        ("{ method: POST, path: '/**' }", false),
        ("{ host: 127.0.0.1, method: PUT, path: /v2/orders }, { host: localhost, method: POST, path: '/**' }", false),
        (named, true),
    ] {
        let h = harness(&allowing(entries), false).await;
        let dev = other(&h, "127.0.0.1:0", false).await;
        arm_to(&h, &format!("http://127.0.0.1:{}", dev.port), serde_json::json!({})).await;
        // A later rule and the plain default would both send it to the real one.
        h.control.ok("POST", "/v1/sessions/default/rules?position=last", Some(r#"{"id":"next","match":{},"pass":true}"#)).await.unwrap();
        for version in BOTH {
            let (status, _, body) = app(&h, version, "POST", "/v2/orders", &[], "{\"n\":1}").await;
            let row = newest(&h).await;
            if allowed {
                assert_eq!(status, 200, "{entries} {version:?}: {body}");
                assert!(dev.log().pop().unwrap().starts_with("POST /v2/orders HTTP/1.1 host=127.0.0.1:") && dev.log().pop().unwrap().ends_with("body={\"n\":1}"));
                assert_eq!(row["outcome"], "rerouted");
            } else {
                assert_eq!(status, 403, "{entries} {version:?}: {body}");
                assert!(body.contains("rule \\\"dev\\\"") && body.contains("host: 127.0.0.1"), "says what is missing: {body}");
                assert!(dev.log().is_empty(), "{entries}: {:?}", dev.log());
                assert_eq!((&row["outcome"], &row["rule"], row.get("to")), (&"blocked".into(), &"dev".into(), None));
            }
            let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
            assert_eq!(list["sessions"][0]["faults_served"], 0, "neither rerouting nor a refused grant is a fault: {row}");
            assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "{entries} {version:?}: never the real one instead");
        }
        // A path can't climb out of the entry, and a Host header can't stand in for one.
        let (path, host) = if allowed { ("/v2/../admin", "localhost") } else { ("/v2/orders", "127.0.0.1") };
        let before = dev.log().len();
        let resp = https(&h, &h.proxy_ca, &format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 403"), "{path} {host}: {resp}");
        assert_eq!((dev.log().len(), h.upstream_hits.load(Ordering::SeqCst)), (before, 0));
    }
}

#[tokio::test]
async fn a_write_held_back_for_the_other_server_is_dropped_when_its_session_ends() {
    // [53]
    let h = harness(TARGET, false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    let doc = format!("{}rules:\n  - match: {{}}\n    forward: {{ to: 'http://localhost:{}', delay_ms: 400 }}\n", allowing("{ host: localhost, method: POST, path: /v2/orders }"), dev.port);
    let made = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "lane", "client": {"port": 0}, "document": doc}).to_string())).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    let post = "POST /v2/orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let (resp, ()) = tokio::join!(https_via(&h, port, &h.proxy_ca, post), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    });
    assert!(resp.unwrap().starts_with("HTTP/1.1 403"));
    assert!(dev.log().is_empty());
}

const LOGIN: [(&str, &str); 4] = [("authorization", "Bearer canary"), ("cookie", "sid=canary"), ("x-api-key", "canary"), ("accept", "text/x")];

#[tokio::test]
async fn credentials_go_to_this_machine_and_no_further() {
    // [55] A name that is not loopback, reached through an upstream proxy that takes every name to our server.
    let h = harness(TARGET, false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    arm_to(&h, &format!("http://localhost:{}", dev.port), serde_json::json!({})).await;
    for version in BOTH {
        app(&h, version, "GET", "/v2/bills", &LOGIN, "").await;
        assert!(dev.log().pop().unwrap().contains("authorization=Bearer canary cookie=sid=canary x-api-key=canary accept=text/x"), "{version:?}: {:?}", dev.log());
    }
    // An HTTP/2 app may split its cookies; the server gets the one HTTP/1.1 header it expects.
    app(&h, rama::http::Version::HTTP_2, "GET", "/v2/bills", &[("cookie", "a=1"), ("cookie", "b=2")], "").await;
    assert!(dev.log().pop().unwrap().contains(" cookie=a=1; b=2 "), "{:?}", dev.log());
    let far = other(&h, "127.0.0.1:0", true).await;
    let (up, dialled) = name_proxy(far.port).await;
    let h = harness_via(TARGET, false, Some(up.to_string())).await;
    arm_to(&h, "https://staging.example.test", serde_json::json!({})).await;
    for version in BOTH {
        assert_eq!(app(&h, version, "GET", "/v2/bills", &LOGIN, "").await.0, 200);
        let line = far.log().pop().unwrap();
        assert!(line.contains("host=staging.example.test accept=text/x") && !line.contains("canary"), "{version:?}: {line}");
    }
    // [56] It goes through the upstream proxy like everything else, by its own name, in TLS too.
    assert_eq!(dialled.lock().unwrap().as_slice(), ["CONNECT staging.example.test:443 HTTP/1.1"; 2]);
    assert_eq!(far.log()[0], "TLS name staging.example.test");
    // Plain http and this machine's own name as well: never past the upstream proxy.
    arm_to(&h, &format!("http://localhost:{}", dev.port), serde_json::json!({})).await;
    let before = dev.log().len();
    assert_eq!(app(&h, rama::http::Version::HTTP_11, "GET", "/v2/bills", &[], "").await.0, 502);
    assert!(dialled.lock().unwrap().last().unwrap().contains(&format!("localhost:{}", dev.port)), "{dialled:?}");
    assert_eq!(dev.log().len(), before);
}

/// An upstream proxy that takes every CONNECT to `port` on this machine.
async fn name_proxy(port: u16) -> (SocketAddr, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(sock.read_u8().await.unwrap());
            }
            let line = String::from_utf8_lossy(&head).lines().next().unwrap_or_default().to_string();
            seen.lock().unwrap().push(line.clone());
            if !line.starts_with("CONNECT") {
                continue; // plain http is sent to the proxy itself: logged, and the connection dropped
            }
            let mut up = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await.unwrap();
            tokio::spawn(async move { tokio::io::copy_bidirectional(&mut sock, &mut up).await });
        }
    });
    (addr, log)
}

#[tokio::test]
async fn the_other_servers_certificate_is_checked() {
    // [56] Its own CA is unknown: nothing is sent, and there is no way round it.
    let h = harness_full(TARGET, false, None, Verify::Roots).await;
    let dev = other(&h, "127.0.0.1:0", true).await;
    arm_to(&h, &format!("https://localhost:{}", dev.port), serde_json::json!({})).await;
    assert!(https(&h, &h.proxy_ca, &get("/v2/bills")).await.unwrap().starts_with("HTTP/1.1 502"));
    assert_eq!(dev.log(), ["TLS name localhost"], "the handshake, and no request");
}

#[tokio::test]
async fn a_redirect_to_the_other_server_names_the_real_one_and_others_stay() {
    // [57]
    let h = harness(TARGET, false).await;
    let real = format!("https://localhost:{}", h.upstream_port);
    for tls in [false, true] {
        let dev = other(&h, "127.0.0.1:0", tls).await;
        let _ = h.control.call("DELETE", "/v1/sessions/default/rules/r", None).await.unwrap();
        let rule = serde_json::json!({"id": "r", "match": {}, "forward": {"to": format!("{}://localhost:{}", if tls { "https" } else { "http" }, dev.port)}});
        h.control.ok("POST", "/v1/sessions/default/rules", Some(&rule.to_string())).await.unwrap();
        for (path, location) in [
            ("/back", format!("{real}/home?a=b#c")),
            ("/back-short", format!("{real}/home")),
            ("/back-bare", real.clone()),
            ("/away", "https://login.example.com/a?b=c".into()),
            ("/port", format!("{}://localhost:1/home", if tls { "https" } else { "http" })),
            ("/scheme", format!("{}://localhost:{}/home", if tls { "http" } else { "https" }, dev.port)),
            ("/relative", "/home".into()),
        ] {
            let (status, headers, _) = app(&h, rama::http::Version::HTTP_11, "GET", path, &[], "").await;
            assert_eq!((status, headers["location"].to_str().unwrap()), (302, location.as_str()), "{path}");
            assert_eq!(headers["set-cookie"], "sid=dev", "passed on");
        }
    }
}

#[tokio::test]
async fn the_other_server_being_down_is_an_error_and_never_the_real_one() {
    // [58] A read, and a write the real host would accept.
    let h = harness(&allowing("{ method: POST, path: '/**' }, { host: localhost, method: POST, path: '/**' }"), false).await;
    let gone = NOBODY;
    let to = format!("http://localhost:{gone}");
    arm_to(&h, &to, serde_json::json!({})).await;
    for version in BOTH {
        for method in ["GET", "POST"] {
            assert_eq!(app(&h, version, method, "/v2/orders", &[], "").await.0, 502);
            let row = newest(&h).await;
            assert_eq!((&row["outcome"], &row["to"], &row["status"]), (&"upstream-error".into(), &to.clone().into(), &502.into()));
        }
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn requests_to_the_other_server_use_a_connection_each() {
    // [59]
    let h = harness(TARGET, false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    arm_to(&h, &format!("http://localhost:{}", dev.port), serde_json::json!({})).await;
    for _ in 0..3 {
        https(&h, &h.proxy_ca, &get("/v2/bills")).await.unwrap();
    }
    assert_eq!(dev.connections.load(Ordering::SeqCst), 3);
    // Plain http through an upstream proxy too, writes included: one it has closed must not fail an allowed write.
    let proxy = other(&h, "127.0.0.1:0", false).await;
    let h = harness_via(&allowing("{ host: localhost, method: POST, path: '/v2/**' }"), false, Some(format!("127.0.0.1:{}", proxy.port))).await;
    arm_to(&h, "http://localhost:3000", serde_json::json!({})).await;
    for method in ["GET", "POST", "GET", "POST"] {
        assert_eq!(app(&h, rama::http::Version::HTTP_11, method, "/v2/bills", &[], "").await.0, 200);
    }
    assert_eq!((proxy.log().len(), proxy.connections.load(Ordering::SeqCst)), (4, 4), "{:?}", proxy.log());
}

#[tokio::test]
async fn an_upstream_proxy_elsewhere_makes_localhost_another_machine() {
    // [55] `::ffff:127.0.0.1` reaches this machine, but is not a loopback address: it plays the proxy elsewhere.
    let scope = harness(TARGET, false).await;
    for (proxy_host, kept) in [("127.0.0.1", true), ("[::ffff:127.0.0.1]", false)] {
        let proxy = other(&scope, "127.0.0.1:0", false).await;
        let h = harness_via(TARGET, false, Some(format!("{proxy_host}:{}", proxy.port))).await;
        arm_to(&h, "http://localhost:3000", serde_json::json!({})).await;
        assert_eq!(app(&h, rama::http::Version::HTTP_11, "GET", "/v2/bills", &LOGIN, "").await.0, 200, "{proxy_host}");
        assert_eq!(proxy.log()[0].contains("canary"), kept, "{proxy_host}: {:?}", proxy.log());
    }
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn the_evidence_says_which_server_answered() {
    // [60] A rerouted request must never pass for one that reached the real host (`outcome: forwarded`).
    let h = harness("version: 1\n", false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    let to = format!("http://localhost:{}", dev.port);
    let doc = format!("{TARGET}rules:\n  - {{ id: plain, match: {{ path: /plain }}, forward: {{ to: '{to}' }} }}\n  - {{ id: changed, match: {{ path: /changed }}, forward: {{ to: '{to}', rewrite: {{ merge: {{ x: 1 }} }} }} }}\n  - {{ id: failed, match: {{ path: /failed }}, forward: {{ to: '{to}', on_error: fail, rewrite: {{ set: [{{ pointer: /no/such, value: 1 }}] }} }} }}\n  - {{ id: real, match: {{ path: /real }}, forward: {{}} }}\n");
    let made = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "lane", "client": {"port": 0}, "document": doc, "save_run": true}).to_string())).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    let mut answers = Vec::new();
    for path in ["/plain", "/changed", "/failed", "/real"] {
        answers.push(https_via(&h, port, &h.proxy_ca, &get(path)).await.unwrap());
    }
    assert!(answers[1].contains(r#""x":1"#) && answers[1].contains("other"), "a rewrite works on its answer too: {}", answers[1]);
    let flows = h.control.ok("GET", "/v1/sessions/lane/flows", None).await.unwrap();
    let rows: Vec<_> = flows["flows"].as_array().unwrap().iter().rev().map(|f| (f["host"].as_str().unwrap(), f["outcome"].as_str().unwrap(), f.get("to").and_then(|t| t.as_str()))).collect();
    assert_eq!(rows, [("localhost", "rerouted", Some(to.as_str())), ("localhost", "rewritten", Some(&to)), ("localhost", "rewrite-failed", Some(&to)), ("localhost", "forwarded", None)]);
    let har = async |share: &str| h.control.ok("GET", &format!("/v1/sessions/lane/har{share}"), None).await.unwrap()["log"]["entries"][0].clone();
    let full = har("").await;
    assert_eq!((&full["_to"], &full["_outcome"], full["request"]["url"].as_str().unwrap()), (&to.clone().into(), &"rerouted".into(), format!("https://localhost:{}/plain", h.upstream_port).as_str()));
    let shared = har("?share=1").await;
    assert!(shared.get("_to").is_none() && shared["_outcome"] == "rerouted", "{shared}");

    let id = made["run_id"].as_str().unwrap();
    let ended = h.control.ok("DELETE", &format!("/v1/sessions/lane?run_id={id}"), None).await.unwrap();
    assert_eq!(ended["flows"]["by_outcome"], serde_json::json!({"rerouted": 1, "rewritten": 1, "rewrite-failed": 1, "forwarded": 1}));
    let text = std::fs::read_to_string(runs_dir(&h).join(format!("{id}.json"))).unwrap();
    assert!(!text.contains(&dev.port.to_string()), "no address: {text}");
    let run: serde_json::Value = serde_json::from_str(&text).unwrap();
    let actions: Vec<_> = run["rules"].as_array().unwrap().iter().map(|r| r["action"].as_str().unwrap()).collect();
    assert_eq!((actions, run["flows"][0]["outcome"].as_str()), (vec!["reroute", "reroute", "reroute", "forward"], Some("rerouted")));
}

/// A GET as an app sends it, asking for `coding`: the head, lower-cased, and the body as it came.
async fn get_coded(h: &Harness, version: &str, path: &str, coding: &str) -> (String, Vec<u8>) {
    let out = tokio::process::Command::new(common::curl())
        .args(["-sk", "-m", "10", version, "--raw", "--noproxy", "", "--suppress-connect-headers", "-i", "-H", &format!("Accept-Encoding: {coding}"), "--proxy", &format!("http://{}", h.proxy), &format!("https://localhost:{}{path}", h.upstream_port)])
        .output()
        .await
        .unwrap();
    let at = out.stdout.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("no answer for {path}: curl ended with {}", out.status));
    (String::from_utf8_lossy(&out.stdout[..at]).to_ascii_lowercase(), out.stdout[at + 4..].to_vec())
}

#[tokio::test]
async fn a_body_is_rewritten_although_the_app_asked_for_a_compressed_one() {
    let rules = "rules:
  - { id: merge, match: { path: /coded/asked/** }, forward: { rewrite: { merge: { data: { balance: 0 } } } } }
  - { id: set, match: { path: /coded/set/** }, forward: { rewrite: { set: [{ pointer: /data/balance, value: 0 }] } } }
  - { id: head-only, match: { path: /coded/head/** }, forward: { rewrite: { status: 202 } } }
";
    let h = harness(&format!("{TARGET}{rules}"), false).await;
    for version in ["--http1.1", "--http2"] {
        for (coding, compressed) in CODED {
            for way in ["asked", "set"] {
                let (head, body) = get_coded(&h, version, &format!("/coded/{way}/{coding}"), &format!("{coding}, *;q=0.1")).await;
                assert_eq!(newest(&h).await["outcome"], "rewritten", "{version} {coding}: {head}");
                assert!(String::from_utf8_lossy(&body).contains(r#""balance":0"#), "{version} {coding}");
                assert!(head.contains("x-asked: identity") && !head.contains("content-encoding"), "{head}");
                let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map(|n| n.parse::<usize>().unwrap());
                assert!(length.is_none_or(|n| n == body.len()), "{head}");
            }
            // A rule that leaves the body alone, and no rule at all: the app's own wish, and the bytes as they came.
            for way in ["head", "none"] {
                let (head, body) = get_coded(&h, version, &format!("/coded/{way}/{coding}"), coding).await;
                assert!(head.contains(&format!("x-asked: {coding}")) && head.contains(&format!("content-encoding: {coding}")), "{version} {way}: {head}");
                assert!(hex::encode(&body).contains(compressed), "{version} {way} {coding}");
            }
        }
    }
}

#[tokio::test]
async fn a_cut_counts_the_bytes_of_the_text_and_a_throttle_those_that_are_sent() {
    let rules = "rules:
  - { match: { path: /coded/cut/** }, fail: { kind: truncate, after_bytes: 60 } }
  - { match: { path: /coded/slow/** }, throttle: { down_kbps: 640 } }
  - { match: { path: /coded/drip/** }, fail: { kind: slow_body, bytes_per_sec: 100000 } }
";
    let h = harness(&format!("{TARGET}{rules}"), false).await;
    for (coding, compressed) in CODED {
        // Compressed it would be shorter than the cut, and arrive whole.
        let (head, body) = get_coded(&h, "--http1.1", &format!("/coded/cut/{coding}"), coding).await;
        assert!(head.contains("content-length: 232") && body == coded_plain()[..60], "{coding}: {head}");
        for way in ["slow", "drip"] {
            let (head, body) = get_coded(&h, "--http1.1", &format!("/coded/{way}/{coding}"), coding).await;
            assert!(head.contains(&format!("x-asked: {coding}")) && hex::encode(&body).contains(compressed), "{way} {coding}: {head}");
        }
    }
}

#[tokio::test]
async fn a_rewrite_that_is_skipped_says_why() {
    let rules = "rules:
  - { match: { path: /coded/always/** }, forward: { rewrite: { merge: { a: 1 } } } }
  - { match: { path: /coded/missing/** }, forward: { on_error: fail, rewrite: { set: [{ pointer: /no/such, value: 1 }] } } }
  - { match: { path: /stream }, forward: { rewrite: { merge: { a: 1 } } } }
  - { match: { path: /huge }, forward: { rewrite: { merge: { a: 1 } } } }
";
    let h = harness(&format!("{TARGET}{rules}"), false).await;
    second_frame(h.upstream_port).add_permits(1); // a rewrite reads the whole answer
    for (coding, compressed) in CODED {
        let (head, body) = get_coded(&h, "--http1.1", &format!("/coded/always/{coding}"), coding).await;
        assert!(head.starts_with("http/1.1 200") && head.contains(&format!("content-encoding: {coding}")), "{head}");
        assert!(hex::encode(&body).contains(compressed), "passed on as it came");
        let flow = newest(&h).await;
        assert_eq!((&flow["outcome"], &flow["reason"]), (&"rewrite-skipped".into(), &format!("the backend compressed its reply ({coding}), so its body can't be changed").into()));
    }
    for (path, outcome, reason) in [
        ("/coded/missing/gzip", "rewrite-failed", "pointer /no/such not found"),
        ("/stream", "rewrite-skipped", "upstream body is not JSON"),
        ("/huge", "rewrite-skipped", "the reply is over 8 MB, broke off, or took over 30 seconds"),
        ("/plain", "forwarded", ""),
    ] {
        get_coded(&h, "--http1.1", path, "gzip").await;
        let flow = newest(&h).await;
        assert_eq!((flow["outcome"].as_str().unwrap(), flow["reason"].as_str().unwrap_or_default()), (outcome, reason), "{path}");
        assert_eq!(flow.get("reason").is_some(), !reason.is_empty(), "left out when there is none");
    }
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_port_session_explains_a_reroute_without_repeating_it_or_saving_the_address() {
    let h = harness("version: 1\n", false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    let to = format!("http://localhost:{}", dev.port);
    let doc = format!("version: 1\ntargets: [localhost]\nrules:\n  - {{ id: dev, match: {{}}, forward: {{ to: '{to}' }} }}\n");
    let create = serde_json::json!({"name":"lane", "client":{"port":0}, "document":doc, "save_run":true});
    let made = h.control.ok("POST", "/v1/sessions", Some(&create.to_string())).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    assert!(https_via(&h, port, &h.proxy_ca, &get("/orders")).await.unwrap().contains("other"));
    let devices = h.control.ok("GET", "/v1/devices", None).await.unwrap()["devices"].clone();
    let device = devices.as_array().unwrap().iter().find(|d| d["port"] == port.port()).unwrap_or_else(|| panic!("{devices}")).clone();
    assert_eq!((&device["session"], &device["decrypted"]["host"]), (&"lane".into(), &"localhost".into()), "{device}");
    let x = h.control.ok("GET", "/v1/sessions/lane/flows/1/explain", None).await.unwrap();
    assert_eq!(x["result"], "handled by dev");
    assert_eq!(x["rules"][0]["verdict"], format!("matches (sends it to {to})"));
    let sessions = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
    let lane = sessions["sessions"].as_array().unwrap().iter().find(|s| s["name"] == "lane").unwrap();
    assert_eq!(lane["faults_served"], 0);
    let id = made["run_id"].as_str().unwrap();
    h.control.ok("DELETE", &format!("/v1/sessions/lane?run_id={id}"), None).await.unwrap();
    let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
    assert_eq!(run["flows"].as_array().unwrap().len(), 1);
    assert_eq!(run["flows"][0]["outcome"], "rerouted");
    assert!(!run.to_string().contains(&to));
    assert_eq!((dev.log().len(), h.upstream_hits.load(Ordering::SeqCst)), (1, 0));
}

#[tokio::test]
async fn a_compressed_reply_of_another_server_is_rewritten_and_told_on_one_flow() {
    let h = harness(TARGET, false).await;
    let to = format!("https://localhost:{}", h.upstream_port);
    let arm = serde_json::json!({"id": "dev", "match": {"path": "/coded/**"}, "forward": {"to": to, "rewrite": {"merge": {"data": {"balance": 0}}}}});
    h.control.ok("POST", "/v1/sessions/default/rules", Some(&arm.to_string())).await.unwrap();
    for (coding, _) in CODED {
        let (head, body) = get_coded(&h, "--http2", &format!("/coded/asked/{coding}"), coding).await;
        assert!(String::from_utf8_lossy(&body).contains(r#""balance":0"#) && head.contains("x-asked: identity") && !head.contains("alt-svc"), "{coding}: {head}");
        let flow = newest(&h).await;
        assert_eq!((&flow["outcome"], &flow["to"], flow.get("reason")), (&"rewritten".into(), &to.clone().into(), None), "{flow}");
        get_coded(&h, "--http2", &format!("/coded/always/{coding}"), coding).await;
        let flow = newest(&h).await;
        assert_eq!((&flow["outcome"], &flow["to"]), (&"rewrite-skipped".into(), &to.clone().into()));
        assert!(flow["reason"].as_str().unwrap().contains(coding), "{flow}");
    }
    let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
    assert_eq!(list["sessions"][0]["faults_served"], 4, "the four rewritten ones");
}

/// What an app gets of `path`: curl's exit code, the status, the promised length and the bytes.
async fn cut_get(h: &Harness, args: &[&str], path: &str) -> (i32, u16, Option<usize>, Vec<u8>) {
    let out = tokio::process::Command::new(common::curl())
        .args(["-sk", "-m", "20", "--noproxy", "", "--suppress-connect-headers", "-i", "--proxy", &format!("http://{}", h.proxy)])
        .args(args)
        .arg(format!("https://localhost:{}{path}", h.upstream_port))
        .output()
        .await
        .unwrap();
    let Some(at) = out.stdout.windows(4).position(|w| w == b"\r\n\r\n") else { return (out.status.code().unwrap(), 0, None, vec![]) };
    let head = String::from_utf8_lossy(&out.stdout[..at]).to_ascii_lowercase();
    let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")).map(|n| n.parse().unwrap());
    (out.status.code().unwrap(), head.split(' ').nth(1).unwrap().parse().unwrap(), length, out.stdout[at + 4..].to_vec())
}

#[tokio::test]
async fn a_cut_reply_brings_its_head_and_every_promised_byte_before_it_breaks_off() {
    let cuts: String = [0usize, 1, 60, 231, 232, 100_000, 300_000].iter().map(|n| format!("  - {{ match: {{ path: '/coded/cut{n}/**' }}, fail: {{ kind: truncate, after_bytes: {n} }} }}\n")).collect();
    let h = harness(&format!("{TARGET}rules:\n{cuts}  - {{ match: {{ path: /big }}, fail: {{ kind: truncate, after_bytes: 300000 }} }}\n"), false).await;
    for version in ["--http1.1", "--http2"] {
        for n in [0, 1, 60, 231, 232] {
            for _ in 0..10 {
                let (exit, status, length, body) = cut_get(&h, &[version], &format!("/coded/cut{n}/gzip")).await;
                assert_eq!((status, length, body.len()), (200, Some(if n == 232 { 233 } else { 232 }), n), "{version} {n}");
                assert!(exit != 0 && body == coded_plain()[..n], "{version} {n}: broken off, exit {exit}");
            }
            assert_eq!(newest(&h).await["outcome"], "failed:truncate");
        }
        // More than HTTP/2 lets a client be sent at once, to one that reads slowly.
        for slow in [&[version][..], &[version, "--limit-rate", "400k"]] {
            let (exit, status, length, body) = cut_get(&h, slow, "/big").await;
            assert!(exit != 0 && (status, length, body.len()) == (200, Some(300_001), 300_000), "{slow:?}: {exit} {status} {length:?} {}", body.len());
        }
        // Shorter than the cut: the real reply, whole, and the flow doesn't claim a fault.
        let (exit, status, _, body) = cut_get(&h, &[version], "/coded/cut100000/gzip").await;
        assert_eq!((exit, status, body), (0, 200, coded_plain()), "{version}");
        let flow = newest(&h).await;
        assert_eq!((&flow["outcome"], &flow["reason"]), (&"forwarded".into(), &"the reply ended after 232 bytes, before the cut at 100000".into()));
    }
}

#[tokio::test]
async fn a_cut_reply_is_whole_up_to_the_cut_on_a_slow_link() {
    const CUT: usize = 4_000_000;
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: /huge }}, fail: {{ kind: truncate, after_bytes: {CUT} }} }}\n"), false).await;
    // Between the app and the proxy, about 8 MB a second: far more is waiting than the sockets hold.
    let link = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = link.local_addr().unwrap();
    let proxy = h.proxy;
    tokio::spawn(async move {
        while let Ok((app, _)) = link.accept().await {
            let (mut down, mut up) = app.into_split();
            let (mut from, mut to) = TcpStream::connect(proxy).await.unwrap().into_split();
            tokio::spawn(async move { tokio::io::copy(&mut down, &mut to).await });
            tokio::spawn(async move {
                let mut buf = vec![0; 80_000];
                while let Ok(n @ 1..) = from.read(&mut buf).await {
                    if up.write_all(&buf[..n]).await.is_err() { break }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
        }
    });
    for version in ["--http1.1", "--http2"] {
        let (exit, status, _, body) = cut_get(&h, &[version, "--proxy", &format!("http://{address}")], "/huge").await;
        assert!(exit != 0 && (status, body.len()) == (200, CUT), "{version}: {exit} {status} {}", body.len());
    }
}

#[tokio::test]
async fn a_cut_reply_is_whole_up_to_the_cut_beside_other_traffic_on_its_connection() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: '/coded/cut/**' }}, fail: {{ kind: truncate, after_bytes: 60 }} }}\n"), false).await;
    let dir = tempfile::tempdir().unwrap();
    let mut c = tokio::process::Command::new(common::curl());
    c.args(["-sk", "-m", "20", "--http2", "--parallel", "--noproxy", "", "--proxy", &format!("http://{}", h.proxy)]);
    for i in 0..20 {
        for (name, path) in [("big", "/big"), ("cut", "/coded/cut/gzip")] {
            c.arg("-o").arg(dir.path().join(format!("{name}{i}"))).arg(format!("https://localhost:{}{path}", h.upstream_port));
        }
    }
    c.output().await.unwrap();
    let len = |name: &str, i: usize| std::fs::metadata(dir.path().join(format!("{name}{i}"))).map_or(0, |m| m.len());
    let cut: Vec<_> = (0..20).map(|i| len("cut", i)).collect();
    assert_eq!(cut, vec![60; 20]);
    assert!((0..20).all(|i| len("big", i) > 300_000), "the others are not disturbed");
}

#[tokio::test]
async fn what_the_backend_did_with_an_uncompressed_wish_is_told_in_our_words_only() {
    let rules = "rules:
  - { match: { path: /coded/picky/** }, forward: { rewrite: { merge: { a: 1 } } } }
  - { match: { path: /coded/odd/** }, forward: { rewrite: { merge: { a: 1 } } } }
  - { match: { path: /coded/both/** }, forward: { on_error: fail, rewrite: { status: 418, merge: { a: 1 } } } }
  - { match: { path: /coded/body/** }, forward: { on_error: fail, rewrite: { merge: { a: 1 } } } }
  - { match: { path: /coded/cut/** }, fail: { kind: truncate, after_bytes: 5 } }
";
    let h = harness(&format!("{TARGET}{rules}"), false).await;
    let told = async || {
        let f = newest(&h).await;
        (f["status"].as_u64().unwrap(), f["outcome"].as_str().unwrap().to_string(), f["reason"].as_str().unwrap_or_default().to_string())
    };
    let row = |status, outcome: &str, reason: &str| (status, outcome.to_string(), reason.to_string());
    get_coded(&h, "--http2", "/coded/picky/gzip", "gzip").await;
    assert_eq!(told().await, row(406, "forwarded", "the backend answered 406, perhaps because the rule had it asked for an uncompressed reply"));
    get_coded(&h, "--http2", "/coded/odd/odd", "gzip").await;
    assert_eq!(told().await, row(200, "rewrite-skipped", "the backend compressed its reply (another encoding), so its body can't be changed"));

    // A HEAD has no body: what the rule changes of the head it changes, and nothing fails.
    for (path, status, outcome, reason) in [("/coded/both/gzip", 418, "rewritten", ""), ("/coded/body/gzip", 200, "forwarded", ""), ("/coded/cut/gzip", 200, "forwarded", "a HEAD reply has no body to cut")] {
        let (exit, got, _, _) = cut_get(&h, &["--http2", "--head", "-H", "Accept-Encoding: gzip"], path).await;
        assert_eq!((exit, got as u64), (0, status), "{path}");
        assert_eq!(told().await, row(status, outcome, reason), "{path}");
    }
    // A download that resumes gets bytes of the same file as before.
    let (head, _) = {
        let out = tokio::process::Command::new(common::curl()).args(["-sk", "--http2", "--noproxy", "", "--suppress-connect-headers", "-i", "-H", "Accept-Encoding: gzip", "-H", "Range: bytes=5-", "--proxy", &format!("http://{}", h.proxy), &format!("https://localhost:{}/coded/body/gzip", h.upstream_port)]).output().await.unwrap();
        (String::from_utf8_lossy(&out.stdout).to_ascii_lowercase(), out.status)
    };
    assert_eq!(told().await.1, "rewrite-failed", "{head}");
    assert!(told().await.2.contains("(gzip)"), "asked as the app asked");
}

// ---- change this answer [64-69] ----

fn body_of(resp: &str) -> serde_json::Value {
    serde_json::from_str(resp.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

/// A session of its own port; its first flow is a GET of `/v1/accounts/123456` that the API answered.
async fn changing(h: &Harness, more: serde_json::Value) -> (SocketAddr, serde_json::Value) {
    let mut create = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": format!("{}rules:\n  - {{ id: other, match: {{ path: /v1/none }}, respond: {{ status: 503 }} }}\n", allowing("{ method: POST, path: /v1/orders }"))});
    create.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    let made = h.control.ok("POST", "/v1/sessions", Some(&create.to_string())).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    https_via(h, port, &h.proxy_ca, &get("/v1/accounts/123456")).await.unwrap();
    (port, made)
}

#[tokio::test]
async fn an_edited_answer_reaches_the_app_once_and_hidden_values_stay_real() {
    // [64] [65]
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({})).await;
    let call = async |method: &str, path: &str, body: serde_json::Value| h.control.call(method, &format!("/v1/sessions/lane{path}"), Some(&body.to_string())).await.unwrap();
    let ask = async || body_of(&https_via(&h, port, &h.proxy_ca, &get("/v1/accounts/123456")).await.unwrap());
    let (status, refused) = call("POST", "/flows/1/change", serde_json::json!({"body": {}})).await;
    assert!(status == 409 && refused["detail"].as_str().unwrap().contains("capture on"), "{refused}");

    let (status, on) = call("POST", "/capture", serde_json::json!({"on": true})).await;
    assert_eq!((status, &on["capture_bodies"]), (200, &true.into()));
    let real = ask().await;
    let mut edited = h.control.ok("GET", "/v1/sessions/lane/flows/2/body", None).await.unwrap()["body"].clone();
    assert_eq!((&edited["customerEmail"], &real["customerEmail"]), (&"[redacted]".into(), &"someone@example.com".into()));
    edited["items"] = serde_json::json!([]);
    edited["leaked"] = serde_json::Value::Null;
    // A rule already armed for the same request: the change comes before it.
    assert_eq!(call("POST", "/rules", serde_json::json!({"id": "earlier", "match": {"path": "/v1/accounts/{id}"}, "pass": true})).await.0, 201);
    let (status, made) = call("POST", "/flows/2/change", serde_json::json!({"body": edited})).await;
    assert_eq!((status, &made["how"], &made["id"]), (201, &"next_answer".into(), &"change-flow-2".into()), "{made}");
    assert!(!made.to_string().contains("redacted") && !made.to_string().contains("someone@"), "{made}");
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    let mut want = real.clone();
    (want["items"], want["leaked"]) = (serde_json::json!([]), serde_json::Value::Null);
    assert_eq!(ask().await, want, "only the edit differs");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits + 1, "changed on its way from the API");
    assert_eq!(ask().await, real, "once");

    // Another item's request leaves it waiting. Undone, it changes nothing.
    let (_, made) = call("POST", "/flows/2/change", serde_json::json!({"status": 500})).await;
    assert!(https_via(&h, port, &h.proxy_ca, &get("/v1/accounts/999999")).await.unwrap().starts_with("HTTP/1.1 200"));
    let (_, again) = call("POST", "/flows/2/change", serde_json::json!({"status": 404})).await;
    assert_ne!(made["arm"], again["arm"], "a second change replaces the first");
    assert!(https_via(&h, port, &h.proxy_ca, &get("/v1/accounts/123456")).await.unwrap().starts_with("HTTP/1.1 404"));
    let (_, last) = call("POST", "/flows/2/change", serde_json::json!({"status": 500})).await;
    h.control.ok("DELETE", &format!("/v1/sessions/lane/rules/change-flow-2?arm={}", last["arm"]), None).await.unwrap();
    assert_eq!(ask().await, real);

    assert_eq!(call("POST", "/capture", serde_json::json!({"on": false})).await.0, 200);
    assert_eq!(h.control.call("GET", "/v1/sessions/lane/flows/2/body", None).await.unwrap().0, 404, "off drops what was kept");
}

#[tokio::test]
async fn a_changed_write_is_answered_and_not_sent_again() {
    // [66]
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({"capture_bodies": true})).await;
    let post = async || https_via(&h, port, &h.proxy_ca, "POST /v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    post().await;
    let change = async |body: serde_json::Value| h.control.call("POST", "/v1/sessions/lane/flows/2/change", Some(&body.to_string())).await.unwrap();
    let mut edited = h.control.ok("GET", "/v1/sessions/lane/flows/2/body", None).await.unwrap()["body"].clone();
    edited["items"] = serde_json::json!(["mine"]);
    let (status, refused) = change(serde_json::json!({"body": edited})).await;
    assert!(status == 422 && refused["detail"].as_str().unwrap().contains("/customerEmail, /apiKey"), "it would be served as it is: {refused}");
    (edited["customerEmail"], edited["apiKey"]) = ("typed@example.com".into(), "typed".into());
    let (status, made) = change(serde_json::json!({"body": edited, "status": 202})).await;
    assert_eq!((status, &made["how"]), (201, &"instead".into()));
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    let resp = post().await;
    assert!(resp.starts_with("HTTP/1.1 202"), "{resp}");
    assert_eq!(body_of(&resp), edited);
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "the API saw no second order");
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_change_can_be_kept_as_a_rule_and_no_run_holds_its_real_path() {
    // [67] [68]
    let h = harness("version: 1\n", false).await;
    let (port, made) = changing(&h, serde_json::json!({"save_run": true})).await;
    let change = async |flow: &str, body: serde_json::Value| h.control.call("POST", &format!("/v1/sessions/lane/flows/{flow}/change"), Some(&body.to_string())).await.unwrap();
    let (status, kept) = change("1", serde_json::json!({"status": 500, "arm": false})).await;
    assert_eq!((status, &kept["rule"]["match"]["path"], &kept["rule"]["limits"]["times"]), (200, &"/v1/accounts/{id}".into(), &serde_json::Value::Null));
    assert!(kept.get("id").is_none());
    assert_eq!(h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["rules"].as_array().unwrap().len(), 1, "nothing was armed");
    for (flow, body, want) in [("1", serde_json::json!({}), 422), ("1", serde_json::json!({"status": 99}), 400), ("1", serde_json::json!({"status": 600}), 400), ("1", serde_json::json!({"stauts": 500}), 400), ("7", serde_json::json!({"status": 500}), 404), ("x", serde_json::json!({"status": 500}), 404)] {
        assert_eq!(change(flow, body.clone()).await.0, want, "{flow} {body}");
    }

    change("1", serde_json::json!({"status": 500})).await;
    assert!(https_via(&h, port, &h.proxy_ca, &get("/v1/accounts/123456")).await.unwrap().starts_with("HTTP/1.1 500"));
    let id = made["run_id"].as_str().unwrap();
    h.control.ok("DELETE", &format!("/v1/sessions/lane?run_id={id}"), None).await.unwrap();
    let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
    assert!(!run.to_string().contains("123456") && !run.to_string().contains("localhost"), "{run}");
    assert_eq!((&run["rules"][0]["id"], &run["rules"][0]["hits"], &run["flows"][1]["rule"]), (&"change-flow-1".into(), &1.into(), &1.into()));
    assert_eq!(run["rules"][1]["match"]["path"], "/v1/none", "what the tester wrote is still there");
}

#[tokio::test]
async fn a_session_that_keeps_answers_asks_for_them_uncompressed() {
    // [69] The app asks for a compressed answer, as most do. Nothing changes for a session that keeps none.
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: /coded/pass/** }}, pass: true }}\n  - {{ match: {{ path: /coded/slow/** }}, throttle: {{ latency_ms: 1 }} }}\n  - {{ match: {{ path: /coded/late/** }}, forward: {{ response_delay_ms: 1 }} }}\n  - {{ match: {{ path: /coded/paced/** }}, throttle: {{ down_kbps: 6400 }} }}\n"), false).await;
    let kept = async || {
        let id = newest(&h).await["id"].clone();
        h.control.call("GET", &format!("/v1/sessions/default/flows/{id}/body"), None).await.unwrap()
    };
    for on in [false, true] {
        h.control.ok("POST", "/v1/sessions/default/capture", Some(&serde_json::json!({"on": on}).to_string())).await.unwrap();
        for version in ["--http1.1", "--http2"] {
            for (coding, _) in CODED {
                for way in ["none", "pass", "slow", "late"] {
                    let (head, _) = get_coded(&h, version, &format!("/coded/{way}/{coding}"), coding).await;
                    assert!(head.contains(&format!("x-asked: {}", if on { "identity" } else { coding })), "{on} {way}: {head}");
                    let (status, body) = kept().await;
                    assert_eq!(status, if on { 200 } else { 404 }, "{version} {way} {coding}: {body}");
                    assert!(!on || body["body"] == serde_json::from_slice::<serde_json::Value>(&coded_plain()).unwrap(), "{body}");
                }
            }
        }
        let (head, _) = get_coded(&h, "--http1.1", "/coded/paced/gzip", "gzip").await;
        assert!(head.contains("x-asked: gzip"), "a longer answer would come later than at that speed: {head}");
        let (status, why) = kept().await;
        assert!(status == 404 && (!on || why["detail"].as_str().unwrap().contains("none slowed by down_kbps")), "{why}");
        let (head, _) = get_coded(&h, "--http1.1", "/coded/always/gzip", "gzip").await;
        assert!(head.contains("content-encoding: gzip"), "passed on all the same");
        assert_eq!(kept().await.0, 404);
    }
}

/// The API answers `text` from now on.
fn answers(h: &Harness, text: &str) {
    scripted().lock().unwrap().insert(h.upstream_port, text.into());
}

/// An app that asks for one path of a session that keeps answers, and a person who edits them.
struct Editing<'a>(&'a Harness, SocketAddr);

impl<'a> Editing<'a> {
    async fn new(h: &'a Harness, answer: &str) -> Self {
        answers(h, answer);
        Self(h, changing(h, serde_json::json!({"capture_bodies": true})).await.0)
    }

    async fn ask(&self, headers: &str) -> String {
        https_via(self.0, self.1, &self.0.proxy_ca, &format!("GET /v1/accounts/123456 HTTP/1.1\r\nHost: localhost\r\n{headers}Connection: close\r\n\r\n")).await.unwrap()
    }

    async fn call(&self, path: &str, body: serde_json::Value) -> (u16, serde_json::Value) {
        self.0.control.call("POST", &format!("/v1/sessions/lane{path}"), Some(&body.to_string())).await.unwrap()
    }

    /// Edits the kept copy of flow `id`, as an editor in JavaScript would hand it back.
    async fn edit(&self, id: u64, edit: impl Fn(&mut serde_json::Value)) -> (u16, serde_json::Value) {
        let mut body = self.0.control.ok("GET", &format!("/v1/sessions/lane/flows/{id}/body"), None).await.unwrap()["body"].clone();
        edit(&mut body);
        self.call(&format!("/flows/{id}/change"), serde_json::json!({"body": body})).await
    }

    async fn flow(&self) -> serde_json::Value {
        self.0.control.ok("GET", "/v1/sessions/lane/flows?limit=1", None).await.unwrap()["flows"][0].clone()
    }
}

#[tokio::test]
async fn an_edit_in_a_list_lands_on_that_item_or_not_at_all() {
    // [70] The API adds an order on top before the tap: the first one is no longer the one that was edited.
    let h = harness("version: 1\n", false).await;
    let one = r#"{"orders":[{"id":1,"state":"paid"},{"id":2,"state":"paid"}]}"#;
    let e = Editing::new(&h, one).await;
    for (next, applies) in [
        (one, true),
        (r#"{"orders":[{"id":9,"state":"paid"},{"id":1,"state":"paid"},{"id":2,"state":"paid"}]}"#, false),
        (r#"{"orders":[{"id":9,"state":"paid"},{"id":1,"state":"paid"}]}"#, false),
        (r#"{"orders":[{"id":1,"state":"paid"},{"id":3,"state":"new"}]}"#, true),
        (r#"{"orders":[{"id":1,"state":"paid"}]}"#, false),
    ] {
        assert_eq!(e.edit(1, |b| b["orders"][0]["state"] = "failed".into()).await.0, 201);
        answers(&h, next);
        let got = body_of(&e.ask("").await);
        let flow = e.flow().await;
        if applies {
            assert_eq!((&got["orders"][0], &flow["outcome"]), (&serde_json::json!({"id": 1, "state": "failed"}), &"rewritten".into()), "{next}");
        } else {
            assert_eq!(got, serde_json::from_str::<serde_json::Value>(next).unwrap(), "unchanged");
            assert!(flow["outcome"] == "rewrite-skipped" && flow["reason"].as_str().unwrap().contains("/orders/"), "{flow}");
        }
    }
    let rows = r#"{"people":[{"name":"Ann","email":"ann@example.test"},{"name":"Bob","email":"bob@example.test"}]}"#;
    answers(&h, rows);
    e.ask("").await;
    let id = e.flow().await["id"].as_u64().unwrap();
    let (status, refused) = e.edit(id, |b| b["people"].as_array_mut().unwrap().swap(0, 1)).await;
    assert!(status == 422 && refused["detail"].as_str().unwrap().contains("can't be reordered"), "Bob would get Ann's email: {refused}");
}

#[tokio::test]
async fn rows_that_differ_only_where_edited_or_hidden_are_told_apart() {
    // [70] No id to see: the old value of what was edited tells the rows apart.
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, "{}").await;
    for (kept, next, field) in [
        (r#"[{"type":"order","amount":5},{"type":"order","amount":7}]"#, r#"[{"type":"order","amount":7},{"type":"order","amount":5}]"#, "amount"),
        (r#"[{"card":"1","s":"active","kind":"debit"},{"card":"2","s":"active","kind":"debit"}]"#, r#"[{"card":"3","s":"expired","kind":"debit"},{"card":"1","s":"active","kind":"debit"}]"#, "s"),
    ] {
        answers(&h, kept);
        e.ask("").await;
        let id = e.flow().await["id"].as_u64().unwrap();
        for (now, outcome) in [(kept, "rewritten"), (next, "rewrite-skipped")] {
            answers(&h, now);
            assert_eq!(e.edit(id, |b| b[0][field] = "edited".into()).await.0, 201);
            assert_eq!(body_of(&e.ask("").await)[0][field] == "edited", outcome == "rewritten", "{now}");
            assert_eq!(e.flow().await["outcome"], outcome, "{now}");
        }
    }
}

#[tokio::test]
async fn the_daemon_answers_while_it_compares_a_long_list() {
    let h = harness("version: 1\n", false).await;
    let rows: Vec<_> = (0..1000).map(|n| serde_json::json!({"n": n, "email": "a@example.test"})).collect();
    let e = Editing::new(&h, &serde_json::json!(rows).to_string()).await;
    let began = std::time::Instant::now();
    let change = async {
        let made = e.edit(1, |b| b.as_array_mut().unwrap().iter_mut().for_each(|r| r["n"] = (r["n"].as_u64().unwrap() + 5000).into())).await;
        (made.0, began.elapsed())
    };
    tokio::pin!(change);
    let (mut last, mut longest) = (began, Duration::ZERO);
    let (status, took) = loop {
        tokio::select! {
            done = &mut change => break done,
            _ = tokio::time::sleep(Duration::from_millis(5)) => {}
        }
        longest = longest.max(last.elapsed());
        last = std::time::Instant::now();
    };
    longest = longest.max(last.elapsed());
    assert_eq!(status, 201);
    assert!(longest < took / 2, "nothing else ran for {longest:?} of {took:?}");
}

#[tokio::test]
async fn numbers_a_javascript_editor_rounds_are_not_edits() {
    // [71]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"id":9007199254740993,"rate":10.0,"n":1}"#).await;
    let (status, made) = e.edit(1, |b| *b = serde_json::json!({"id": 9007199254740992u64, "rate": 10, "n": 2})).await;
    assert_eq!((status, &made["rule"]["forward"]["rewrite"]["set"]), (201, &serde_json::json!([{"pointer": "/n", "value": 2}])));
    assert!(e.ask("").await.ends_with(r#"{"id":9007199254740993,"rate":10.0,"n":2}"#));
}

#[tokio::test]
async fn a_slowed_answer_can_be_changed_and_an_edit_keeps_the_order_of_its_keys() {
    // [133]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, "{\n  \"name\": \"Ann\",\n  \"id\": 7,\n  \"email\": \"a@example.com\",\n  \"city\": \"Here\"\n}").await;
    let (status, slow) = e.call("/fail", serde_json::json!({"what": "slow", "seconds": 0.05, "method": "GET", "path": "/v1/accounts/123456"})).await;
    assert_eq!(status, 201, "{slow}");
    e.ask("").await;
    let flow = e.flow().await;
    assert_eq!(flow["outcome"], "throttled", "{flow}");
    let edit = |b: &mut serde_json::Value| {
        let o = b.as_object_mut().unwrap();
        assert_eq!(o.keys().collect::<Vec<_>>(), ["name", "id", "email", "city"], "the copy too");
        o.shift_remove("id");
        o.insert("name".into(), "Bo".into());
        o.insert("added".into(), 1.into());
    };
    let (status, made) = e.edit(flow["id"].as_u64().unwrap(), edit).await;
    assert_eq!((status, &made["how"]), (201, &"next_answer".into()), "{made}");
    let changed = e.ask("").await;
    assert!(changed.ends_with(r#"{"name":"Bo","email":"a@example.com","city":"Here","added":1}"#), "on one line, so that indentation can't swell it: {changed}");
    // What a person wrote in a rule is read back, and served, in their order.
    let (status, armed) = e.call("/rules", serde_json::from_str(r#"{"id": "mine", "match": {"path": "/v1/mine"}, "respond": {"status": 200, "body": {"z": 1, "a": 2}}}"#).unwrap()).await;
    assert_eq!(status, 201, "{armed}");
    let rules = h.control.ok("GET", "/v1/sessions/lane/rules", None).await.unwrap()["rules"].to_string();
    assert!(rules.contains(r#"{"z":1,"a":2}"#), "{rules}");
    assert!(https_via(&h, e.1, &h.proxy_ca, &get("/v1/mine")).await.unwrap().ends_with(r#"{"z":1,"a":2}"#));
}

#[tokio::test]
async fn a_changed_write_keeps_the_order_and_says_it_comes_on_one_line() {
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, "{}").await;
    https_via(&h, e.1, &h.proxy_ca, "POST /v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
    let (_, made) = e.call("/flows/2/change", serde_json::from_str(r#"{"body": {"z": 1, "a": 2}}"#).unwrap()).await;
    assert_eq!((&made["how"], made["rule"]["respond"]["body"].to_string()), (&"instead".into(), r#"{"z":1,"a":2}"#.into()), "{made}");
    assert!(made["note"].as_str().unwrap().ends_with("The JSON arrives on one line."), "{made}");
    let (_, status) = e.call("/flows/2/change", serde_json::json!({"status": 202})).await;
    assert!(!status["note"].as_str().unwrap().contains("one line"), "{status}");
}

#[tokio::test]
async fn capture_off_also_drops_the_answer_that_is_on_its_way() {
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({"capture_bodies": true})).await;
    let slow = get("/json-stream");
    let (_, ()) = tokio::join!(https_via(&h, port, &h.proxy_ca, &slow), async {
        tokio::time::sleep(Duration::from_millis(250)).await;
        h.control.ok("POST", "/v1/sessions/lane/capture", Some(r#"{"on":false}"#)).await.unwrap();
    });
    assert_eq!(h.control.call("GET", "/v1/sessions/lane/flows/2/body", None).await.unwrap().0, 404);
}

#[tokio::test]
async fn capture_turned_off_and_on_again_drops_the_answer_that_was_on_its_way() {
    // [134] However it is held up: by a rule or by the API itself.
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({"capture_bodies": true})).await;
    let e = Editing(&h, port);
    let kept = async || {
        let id = e.flow().await["id"].clone();
        h.control.call("GET", &format!("/v1/sessions/lane/flows/{id}/body"), None).await.unwrap().0
    };
    // Which stretch a request belongs to is settled in the moment it is listed: with those that wait, or in a row of its own.
    let listed = async || {
        let l = h.control.ok("GET", "/v1/sessions/lane/flows?path=/json-stream", None).await.unwrap();
        l["flows"].as_array().unwrap().len() + l["waiting"].as_array().map_or(0, Vec::len)
    };
    let under_way = async |before: usize| {
        let seen = async { while listed().await == before { tokio::time::sleep(Duration::from_millis(5)).await } };
        tokio::time::timeout(Duration::from_secs(60), seen).await.expect("the request never came");
    };
    for late in [false, true] {
        if late {
            assert_eq!(e.call("/rules", serde_json::json!({"match": {"path": "/json-stream"}, "throttle": {"latency_ms": 100}})).await.0, 201);
        }
        let slow = get("/json-stream");
        let before = listed().await;
        let (_, ()) = tokio::join!(https_via(&h, port, &h.proxy_ca, &slow), async {
            under_way(before).await;
            for on in [false, true] {
                assert_eq!(e.call("/capture", serde_json::json!({"on": on})).await.0, 200);
            }
        });
        assert_eq!(kept().await, 404, "late {late}: asked for before it was turned on again");
        // One more who asks, and the first who is done, stop nothing.
        let first = e.call("/capture", serde_json::json!({"on": true})).await.1["turn"].clone();
        let before = listed().await;
        let (_, ()) = tokio::join!(https_via(&h, port, &h.proxy_ca, &slow), async {
            under_way(before).await;
            e.call("/capture", serde_json::json!({"on": true})).await;
            assert_eq!(e.call("/capture", serde_json::json!({"on": false, "turn": first})).await.1["capture_bodies"], true);
        });
        assert_eq!(kept().await, 200, "late {late}: it went on all the while");
    }
}

#[tokio::test]
async fn the_answer_of_another_server_is_not_kept() {
    let h = harness("version: 1\n", false).await;
    let dev = other(&h, "127.0.0.1:0", false).await;
    let e = Editing::new(&h, "{}").await;
    let forward = serde_json::json!({"to": format!("http://localhost:{}", dev.port), "delay_ms": 1});
    assert_eq!(e.call("/rules", serde_json::json!({"match": {"path": "/v1/accounts/{id}"}, "forward": forward})).await.0, 201);
    assert!(e.ask("").await.ends_with(r#"{"from":"other"}"#));
    let flow = e.flow().await;
    assert_eq!(flow["outcome"], "rerouted", "{flow}");
    assert_eq!(h.control.call("GET", &format!("/v1/sessions/lane/flows/{}/body", flow["id"]), None).await.unwrap().0, 404);
}

#[tokio::test]
async fn an_app_that_revalidates_still_gets_the_change() {
    // [72] And a range keeps the encoding it was asked for: another one would be other bytes.
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await;
    e.edit(1, |b| b["n"] = 2.into()).await;
    let cached = "If-None-Match: \"v1\"\r\nIf-Modified-Since: Tue, 01 Dec 2026 00:00:00 GMT\r\n";
    assert_eq!(body_of(&e.ask(cached).await)["n"], 2);
    assert!(e.ask(cached).await.starts_with("HTTP/1.1 304"), "only for the change's own request");
    let ranged = "Accept-Encoding: gzip\r\nRange: bytes=0-9\r\n";
    assert!(e.ask(ranged).await.to_lowercase().contains("x-asked: gzip"));
    assert!(e.ask("Accept-Encoding: gzip\r\n").await.to_lowercase().contains("x-asked: identity"));
    e.edit(1, |b| b["n"] = 2.into()).await;
    assert!(e.ask(ranged).await.to_lowercase().contains("x-asked: gzip"), "for a rewrite as well");
}

#[tokio::test]
async fn a_write_changed_to_an_error_is_not_sent_by_the_apps_own_retry() {
    // [73]
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({"capture_bodies": true})).await;
    let post = async || https_via(&h, port, &h.proxy_ca, "POST /v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap()[9..12].to_string();
    post().await;
    let hits = || h.upstream_hits.load(Ordering::SeqCst);
    let before = hits();
    let change = async |status: u16| h.control.call("POST", "/v1/sessions/lane/flows/2/change", Some(&serde_json::json!({"status": status}).to_string())).await.unwrap().1;
    let body = serde_json::json!({"ok": false});
    let made = h.control.ok("POST", "/v1/sessions/lane/flows/2/change", Some(&serde_json::json!({"body": body, "status": 400}).to_string())).await.unwrap();
    assert_eq!((&made["how"], &made["until_undone"]), (&"instead".into(), &true.into()));
    assert!(made["note"].as_str().unwrap().contains("until you undo it"), "{made}");
    for _ in 0..3 {
        assert_eq!(post().await, "400");
    }
    assert_eq!(hits(), before, "no retry reached the API");
    h.control.ok("DELETE", &format!("/v1/sessions/lane/rules/change-flow-2?arm={}", made["arm"]), None).await.unwrap();
    assert_eq!((post().await.as_str(), hits()), ("200", before + 1));
    let made = h.control.ok("POST", "/v1/sessions/lane/flows/2/change", Some(&serde_json::json!({"body": body, "status": 399}).to_string())).await.unwrap();
    assert_eq!(made["until_undone"], false);
    assert!(made["note"].as_str().unwrap().contains("goes to the API"), "{made}");
    assert_eq!((post().await.as_str(), post().await.as_str(), hits()), ("399", "200", before + 2));
    // The kept copy holds a hidden value: an error goes without it, a success can't.
    assert!(change(399).await["detail"].as_str().unwrap().contains("fill in"));
    assert_eq!(change(500).await["rule"]["respond"], serde_json::json!({"status": 500, "body": {}}));
    assert_eq!((post().await.as_str(), hits()), ("500", before + 2));
}

#[tokio::test]
async fn a_change_no_rule_of_this_session_could_make_is_refused() {
    // [74] The host is decrypted because another session targets it.
    let h = harness(TARGET, false).await;
    let made = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "lane", "client": {"port": 0}, "document": "version: 1\ntargets: [api.example.com]\n"}).to_string())).await.unwrap();
    https_via(&h, ([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16).into(), &h.proxy_ca, &get("/v1/a")).await.unwrap();
    let change = async |body: serde_json::Value| h.control.call("POST", "/v1/sessions/lane/flows/1/change", Some(&body.to_string())).await.unwrap();
    let (status, refused) = change(serde_json::json!({"status": 500})).await;
    assert!(status == 422 && refused["detail"].as_str().unwrap().contains("doesn't target"), "{refused}");
    assert_eq!(change(serde_json::json!({"status": 500, "arm": false})).await.0, 200, "a rule to keep may go elsewhere");
}

#[tokio::test]
async fn small_things_a_person_can_do_to_a_change() {
    // [75]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"user":{"a":1},"n":1}"#).await;
    e.ask("").await;
    // Two flows of one request: the later change is the one that counts, once.
    e.edit(1, |b| b["n"] = 10.into()).await;
    e.edit(2, |b| b["n"] = 20.into()).await;
    assert_eq!((&body_of(&e.ask("").await)["n"], &body_of(&e.ask("").await)["n"]), (&20.into(), &1.into()));
    // null is a body.
    assert_eq!(e.call("/flows/1/change", serde_json::json!({"body": null})).await.0, 201);
    assert!(e.ask("").await.ends_with("\r\n\r\nnull"));
    // A new field whose parent is gone or something else by now.
    for next in [r#"{"user":null,"n":1}"#, r#"{"user":[1,2],"n":1}"#, r#"{"n":1}"#] {
        for (at, edit) in [("at /user", (|b: &mut serde_json::Value| b["user"]["y"] = 2.into()) as fn(&mut serde_json::Value)), ("at /user/a", |b| drop(b["user"].as_object_mut().unwrap().shift_remove("a")))] {
            assert_eq!(e.edit(1, edit).await.0, 201);
            answers(&h, next);
            assert!(e.ask("").await.ends_with(next), "unchanged");
            let flow = e.flow().await;
            assert!(flow["outcome"] == "rewrite-skipped" && flow["reason"].as_str().unwrap().ends_with(at), "{flow}");
        }
    }
    let (status, refused) = e.edit(1, |b| b["user"]["a"] = "new [redacted]".into()).await;
    assert!(status == 422 && refused["detail"].as_str().unwrap().contains("/user/a"), "{refused}");
}

/// Asks as an app that waits a second and a half, over either version of HTTP.
async fn impatient(h: &Harness, version: &str, method: &str, port: u16, path: &str) {
    impatient_at(h.proxy, version, method, port, path).await;
}

async fn impatient_at(proxy: SocketAddr, version: &str, method: &str, port: u16, path: &str) {
    let out = tokio::process::Command::new(common::curl())
        .args(["-sk", "-m", "1.5", version, "-X", method, "--noproxy", "", "--proxy", &format!("http://{proxy}"), &format!("https://localhost:{port}{path}")])
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(28), "{version} {path}: the app gave up: {out:?}");
}

/// The newest flow, once there are `n`: the proxy notices that an app has left a moment after it has.
async fn flow_number(h: &Harness, n: usize) -> serde_json::Value {
    for _ in 0..2000 {
        let v = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
        let flows = v["flows"].as_array().unwrap();
        assert!(flows.len() <= n, "{flows:?}");
        if flows.len() == n {
            return flows[0].clone();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no flow {n}: {:?}", default_summary(h));
}

#[tokio::test]
async fn a_request_the_app_gives_up_on_leaves_a_flow_that_says_how_far_it_got() {
    let rules = "allow_writes: [{ method: POST, path: \"/**\" }]\nrules:\n  - { id: late, match: { path: /respond }, respond: { status: 503, delay_ms: 30000 } }\n  - { id: hang, match: { path: /hang }, fail: { kind: hang } }\n  - { id: before, match: { path: /before }, forward: { delay_ms: 30000 } }\n  - { id: slow, match: { path: /slow }, throttle: { latency_ms: 30000 } }\n  - { id: after, match: { path: /after }, forward: { response_delay_ms: 30000 } }\n  - { id: as-is, match: { path: /never-as-is }, pass: true }\n";
    // Takes connections and says nothing, not even hello.
    let deaf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let deaf_port = Some(deaf.local_addr().unwrap().port());
    let api = None;
    // path, method, port, rule, how far, requests at the API, faults served
    let cases = [
        ("/respond", "GET", api, Some("late"), "not_sent", 0, 1),
        ("/hang", "GET", api, Some("hang"), "not_sent", 0, 1),
        ("/before", "POST", api, Some("before"), "not_sent", 0, 1),
        ("/slow", "POST", api, Some("slow"), "not_sent", 0, 1),
        ("/connecting", "POST", deaf_port, None, "not_sent", 0, 0),
        ("/after", "POST", deaf_port, Some("after"), "not_sent", 0, 0), // its delay never began
        ("/never", "POST", api, None, "sent", 1, 0),
        ("/never-as-is", "GET", api, Some("as-is"), "sent", 1, 0),
        ("/after", "POST", api, Some("after"), "answered", 1, 1),
    ];
    // The app leaves half a second after zesty has its request, and the API so many: counted from its own start, a slow machine could still be greeting it.
    let leaves = async |h: &Harness, (session, proxy): (&str, SocketAddr), version: &str, method: &str, url: String, hits: usize| {
        let mut app = tokio::process::Command::new(common::curl())
            .args(["-sk", "-m", "60", version, "-X", method, "--noproxy", "", "--proxy", &format!("http://{proxy}"), &url])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let waits = async || h.control.ok("GET", &format!("/v1/sessions/{session}/flows"), None).await.unwrap()["waiting"].as_array().is_some_and(|w| !w.is_empty());
        while h.upstream_hits.load(Ordering::SeqCst) < hits || !waits().await {
            assert_eq!(app.try_wait().unwrap(), None, "{version} {url}: the app waits");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(app.try_wait().unwrap(), None, "{version} {url}: the app got no answer");
        app.kill().await.unwrap();
    };
    // Side by side, each with a proxy of its own: every app waits for real.
    let mut last = None;
    for version in ["--http1.1", "--http2"] {
        let gives_up = async |(path, method, port, rule, reached, hits, fault): (&str, &str, Option<u16>, Option<&str>, &str, usize, u64)| {
            let h = harness(&format!("{TARGET}{rules}"), true).await;
            leaves(&h, ("default", h.proxy), version, method, format!("https://localhost:{}{path}", port.unwrap_or(h.upstream_port)), hits).await;
            let f = flow_number(&h, 1).await;
            assert_eq!((f["outcome"].as_str(), f["reached"].as_str(), f["rule"].as_str(), f["path"].as_str(), f["method"].as_str()), (Some("abandoned"), Some(reached), rule, Some(path), Some(method)), "{version}");
            assert!(f["status"].is_null(), "the app got none: {f}");
            let ms = f["duration_ms"].as_u64().unwrap();
            assert!((500..20_000).contains(&ms), "how long the app waited, and not the delay of the rule: {f}");
            assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "{version} {path}");
            let served = h.shared.sessions.lock().unwrap().get(fault_proxy::sessions::DEFAULT).unwrap().flows.faults_served();
            assert_eq!(served, fault, "{version} {path}");
            assert_eq!(default_summary(&h).by_outcome, [("abandoned".to_string(), 1)].into());
            h
        };
        last = futures_util::future::join_all(cases.map(gives_up)).await.pop();
    }
    let h = last.unwrap();
    let har = h.control.ok("GET", "/v1/sessions/default/har?share=1", None).await.unwrap();
    let last = har["log"]["entries"].as_array().unwrap().last().unwrap().clone();
    #[cfg(not(windows))] // no saved runs there yet
    {
        // The saved run says it too: "was that payment sent?" is asked later.
        let create = serde_json::json!({"name": "pay", "client": {"port": 0}, "save_run": true, "document": format!("{TARGET}{rules}")}).to_string();
        let made = h.control.ok("POST", "/v1/sessions", Some(&create)).await.unwrap();
        let (port, id) = (made["port"].as_u64().unwrap() as u16, made["run_id"].as_str().unwrap().to_string());
        leaves(&h, ("pay", SocketAddr::from(([127, 0, 0, 1], port))), "--http2", "POST", format!("https://localhost:{}/never", h.upstream_port), 2).await;
        while h.control.ok("GET", "/v1/sessions/pay/flows", None).await.unwrap()["flows"].as_array().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        h.control.ok("DELETE", &format!("/v1/sessions/pay?run_id={id}"), None).await.unwrap();
        let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
        assert_eq!((run["flows"][0]["outcome"].as_str(), run["flows"][0]["reached"].as_str()), (Some("abandoned"), Some("sent")), "{run}");
    }
    assert_eq!((last["_outcome"].as_str(), last["_reached"].as_str(), last["response"]["status"].as_u64()), (Some("abandoned"), Some("answered"), Some(0)));
}

#[tokio::test]
async fn an_abandoned_request_uses_up_its_rule_and_ends_a_wait_for_it() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: late, match: {{ path: /bills }}, respond: {{ status: 503, delay_ms: 5000 }}, limits: {{ times: 1 }} }}\n"), true).await;
    h.control.ok("POST", "/v1/sessions/default/expect", Some(r#"[{"name": "asked, then retried", "match": {"path": "/bills"}, "count": 2}]"#)).await.unwrap();
    impatient(&h, "--http2", "GET", h.upstream_port, "/bills").await;
    let wait = async |query: &str| h.control.call("POST", &format!("/v1/sessions/default/flows/wait?timeout_ms=1000&{query}"), None).await.unwrap().0;
    assert_eq!(wait("rule=late&outcome=abandoned").await, 200);
    assert_eq!(wait("rule=late&status=503").await, 408, "the app never saw a 503");
    assert!(https(&h, &h.proxy_ca, &get("/bills")).await.unwrap().starts_with("HTTP/1.1 200"), "the retry gets through");
    let v = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!(v["passed"], true, "{v}");
    let summary = default_summary(&h);
    assert_eq!((summary.total, summary.by_rule), (2, [("late".to_string(), 1)].into()));
}

#[tokio::test]
async fn an_upload_the_app_breaks_off_leaves_a_flow_but_is_no_request() {
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: [POST, PUT], path: /** }]\nrules: [{ id: r, match: {}, respond: { status: 200 } }]\nexpect: [{ name: sent, match: {}, count: 0 }]\n", true).await;
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(b"POST /half HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5000\r\n\r\npart").await.unwrap();
    tls.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(tls);
    let big = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(big.path(), vec![b'x'; 1_000_000]).unwrap();
    let mut args = vec!["-sk", "-m", "1.5", "--http2", "--limit-rate", "20k", "--noproxy", "", "-T", big.path().to_str().unwrap()];
    let (proxy, url) = (format!("http://{}", h.proxy), format!("https://localhost:{}/half", h.upstream_port));
    args.extend(["--proxy", &proxy, &url]);
    let first = flow_number(&h, 1).await;
    let out = tokio::process::Command::new(common::curl()).args(args).output().await.unwrap();
    assert_eq!(out.status.code(), Some(28), "{out:?}");
    for (flow, method) in [(first, "POST"), (flow_number(&h, 2).await, "PUT")] {
        assert_eq!((&flow["outcome"], &flow["reached"], &flow["method"], &flow["path"]), (&"abandoned".into(), &"not_sent".into(), &method.into(), &"/half".into()), "{flow}");
        assert!(flow["host"] == "localhost" && flow["port"] == h.upstream_port, "{flow}");
        assert_eq!((&flow["rule"], &flow["status"]), (&serde_json::Value::Null, &serde_json::Value::Null), "{flow}");
    }
    let v = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!((&v["passed"], &v["requests"]), (&true.into(), &0.into()), "it never arrived whole: {v}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unused_connection_and_one_closed_by_a_fault_are_not_abandoned() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: held, match: {{ path: /held }}, respond: {{ status: 200, delay_ms: 1000 }} }}\n  - {{ id: cut, match: {{ path: /cut }}, fail: {{ kind: reset }} }}\n"), true).await;
    // A connection opened ahead of need: there never was a request.
    let tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(tls);
    for _ in 0..200 {
        if h.shared.open_connections() == 0 { break }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!((h.shared.open_connections(), default_summary(&h).total), (0, 0));

    // Two requests share an HTTP/2 connection, and a fault on one closes it under the other: the app didn't leave.
    let url = |path: &str| format!("https://localhost:{}{path}", h.upstream_port);
    tokio::process::Command::new(common::curl()).args(["-sk", "-m", "4", "--http2", "--parallel", "--noproxy", "", "--proxy", &format!("http://{}", h.proxy), &url("/held"), &url("/cut")]).output().await.unwrap();
    let summary = default_summary(&h);
    // How often isn't ours: a curl before 8.24 asks for /held once more, a newer one five times, for both, and each is cut again.
    assert!(summary.by_outcome.contains_key("dropped") && !summary.by_outcome.contains_key("abandoned"), "{summary:?}");
    assert!(summary.by_outcome["dropped"] <= summary.by_outcome["failed:reset"], "one row for each: {summary:?}");
}

// ---- a changed answer, and an app that leaves [79-81] ----

/// The rows of `lane`, newest first, once every connection has closed: then no more will come.
async fn settled(h: &Harness) -> Vec<serde_json::Value> {
    for _ in 0..300 {
        if h.shared.open_connections() == 0 {
            return h.control.ok("GET", "/v1/sessions/lane/flows?limit=1000", None).await.unwrap()["flows"].as_array().unwrap().clone();
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("connections stay open");
}

/// Sends a whole request of `lane` and leaves `after` that, without reading an answer.
async fn leave(h: &Harness, port: SocketAddr, request: &str, after: Duration) {
    let mut tls = tls_via(port, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    tokio::time::sleep(after).await;
}

#[tokio::test]
async fn a_changed_answer_the_app_gave_up_on_is_used_up_and_its_row_says_so() {
    // [79]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await;
    let explain = async || {
        let x = h.control.ok("GET", "/v1/sessions/lane/flows/1/explain", None).await.unwrap();
        (x["result"].as_str().unwrap().to_string(), x["rules"][0]["verdict"].as_str().unwrap().to_string())
    };
    for version in ["--http1.1", "--http2"] {
        assert_eq!(e.edit(1, |b| b["n"] = 2.into()).await.0, 201);
        for _ in 0..2 {
            assert_eq!(explain().await.0, "handled by change-flow-1", "asking doesn't use it up");
        }
        answers(&h, "never");
        impatient_at(e.1, version, "GET", h.upstream_port, "/v1/accounts/123456").await;
        let left = settled(&h).await[0].clone();
        assert_eq!((&left["outcome"], &left["rule"], &left["reached"]), (&"abandoned".into(), &"change-flow-1".into(), &"sent".into()), "{left}");
        assert_eq!(explain().await.1, "passed over: used up (1 of 1)");
        // It has no answer to look at or to change, though the session keeps them.
        let id = left["id"].as_u64().unwrap();
        assert_eq!(h.control.call("GET", &format!("/v1/sessions/lane/flows/{id}/body"), None).await.unwrap().0, 404);
        let (status, refused) = e.call(&format!("/flows/{id}/change"), serde_json::json!({"status": 500})).await;
        assert!(status == 422 && refused["detail"].as_str().unwrap().contains("no answer to change"), "{refused}");
        answers(&h, r#"{"n":1}"#);
        assert_eq!(body_of(&e.ask("").await)["n"], 1, "the change doesn't come late");
        assert_eq!(e.flow().await["outcome"], "forwarded");
    }
}

#[tokio::test]
async fn a_write_changed_to_an_error_stays_so_when_the_app_leaves() {
    // [80]
    let h = harness("version: 1\n", false).await;
    let (port, _) = changing(&h, serde_json::json!({"capture_bodies": true})).await;
    let post = "POST /v1/orders HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    https_via(&h, port, &h.proxy_ca, post).await.unwrap();
    h.control.ok("POST", "/v1/sessions/lane/flows/2/change", Some(r#"{"body":{"ok":false},"status":500}"#)).await.unwrap();
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    for i in 0..20 {
        leave(&h, port, post, Duration::from_micros(i * i * 50)).await; // up to 18 ms: a slow machine reads some too
    }
    assert!(https_via(&h, port, &h.proxy_ca, post).await.unwrap().starts_with("HTTP/1.1 500"), "still");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits, "none was sent");
    let rows = settled(&h).await;
    assert!(rows.len() > 3, "some were read before the app left: {}", rows.len());
    for row in &rows[..rows.len() - 2] {
        assert_eq!(row["rule"], "change-flow-2");
        assert!(row["outcome"] == "served" || (row["outcome"] == "abandoned" && row["reached"] == "not_sent"), "{row}");
    }
}

#[tokio::test]
async fn a_cut_that_cut_nothing_leaves_one_row_however_soon_the_app_leaves() {
    // [81]
    let h = harness("version: 1\n", false).await;
    let create = serde_json::json!({"name": "lane", "client": {"port": 0}, "capture_bodies": true, "document": format!("{TARGET}rules:\n  - {{ id: cut, match: {{}}, fail: {{ kind: truncate, after_bytes: 100000 }} }}\n")});
    let made = h.control.ok("POST", "/v1/sessions", Some(&create.to_string())).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    for i in 0..60 {
        leave(&h, port, &get("/v1/bills"), Duration::from_micros(i * i * 10)).await; // up to 35 ms
    }
    https_via(&h, port, &h.proxy_ca, &get("/v1/bills")).await.unwrap();
    let rows = settled(&h).await;
    assert!((5..=61).contains(&rows.len()) && rows.len() >= h.upstream_hits.load(Ordering::SeqCst), "one row each: {}", rows.len());
    assert_eq!(rows[0]["outcome"], "forwarded");
    for row in &rows {
        match row["outcome"].as_str().unwrap() {
            "forwarded" => assert!(row["reached"].is_null() && row["reason"].as_str().unwrap().contains("before the cut"), "{row}"),
            "abandoned" => assert!(!row["reached"].is_null() && row["reason"].is_null() && row["status"].is_null(), "{row}"),
            _ => panic!("{row}"),
        }
    }
    let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
    let lane = list["sessions"].as_array().unwrap().iter().find(|s| s["name"] == "lane").unwrap();
    assert_eq!(lane["faults_served"], 0, "nothing was cut");
}

#[tokio::test]
async fn a_rule_to_keep_and_a_change_of_the_same_flow_are_armed_side_by_side() {
    // [67]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await;
    let (status, kept) = e.call("/flows/1/change", serde_json::json!({"body": {"n": 5}, "arm": false})).await;
    assert_eq!((status, &kept["rule"]["id"]), (200, &"from-flow-1".into()), "{kept}");
    assert_eq!(e.call("/rules", kept["rule"].clone()).await.0, 201);
    let (status, made) = e.edit(1, |b| b["n"] = 2.into()).await;
    assert_eq!((status, &made["id"]), (201, &"change-flow-1".into()), "{made}");
    assert_eq!((&body_of(&e.ask("").await)["n"], &body_of(&e.ask("").await)["n"]), (&2.into(), &5.into()), "the change once, then the kept rule");
    // Nor does a change replace a rule somebody wrote for the very same request, or a change of another one.
    let mine = serde_json::json!({"id": "mine", "match": made["rule"]["match"], "respond": {"status": 503}});
    assert_eq!(e.call("/rules", mine).await.0, 201);
    https_via(&h, e.1, &h.proxy_ca, &get("/v1/other")).await.unwrap();
    let other = e.flow().await["id"].as_u64().unwrap();
    assert_eq!(e.edit(other, |b| b["n"] = 3.into()).await.0, 201);
    assert_eq!(e.edit(1, |b| b["n"] = 4.into()).await.0, 201);
    let armed = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["rules"].clone();
    let ids: Vec<_> = armed.as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert!(["mine", "change-flow-1", "from-flow-1", &format!("change-flow-{other}")].iter().all(|id| ids.contains(id)), "{ids:?}");
}

#[tokio::test]
async fn a_change_under_the_callers_own_id_is_never_replaced_by_another() {
    // [93] [94] [95]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await;
    let change = async |id: Option<&str>, status: u16| {
        let mut body = serde_json::json!({"status": status});
        if let Some(id) = id {
            body["id"] = id.into();
        }
        e.call("/flows/1/change", body).await
    };
    let ids = async || {
        let rules = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["rules"].clone();
        rules.as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap().to_string(), r["arm"].as_u64().unwrap())).collect::<Vec<_>>()
    };

    // Two more real answers to the same request.
    e.ask("").await;
    let newer = e.flow().await["id"].as_u64().unwrap();
    e.ask("").await;
    let newest = e.flow().await["id"].as_u64().unwrap();

    let (status, ann) = change(Some("ann.1"), 500).await;
    assert_eq!((status, &ann["id"], &ann["rule"]["id"], ann.get("replaced")), (201, &"ann.1".into(), &"ann.1".into(), None), "{ann}");
    let before = ids().await;
    for id in [Some("bob-1"), None, Some("change-flow-1")] {
        let (status, refused) = change(id, 404).await;
        assert!(status == 409 && refused["detail"].as_str().unwrap().contains("ann.1"), "{id:?}: {refused}");
        assert_eq!(ids().await, before, "{id:?} changed nothing");
    }
    // Her own id replaces her own, and says so.
    let (status, again) = change(Some("ann.1"), 501).await;
    assert_eq!((status, &again["replaced"]), (201, &"ann.1".into()), "{again}");
    assert_ne!(again["arm"], ann["arm"]);
    assert!(e.ask("").await.starts_with("HTTP/1.1 501"));

    // Used up, it holds nothing and is gone once another is armed.
    let (status, bob) = change(Some("bob-1"), 502).await;
    assert_eq!((status, bob.get("replaced")), (201, None), "{bob}");
    assert_eq!(ids().await.iter().map(|(id, _)| id.as_str()).filter(|id| ["bob-1", "ann.1"].contains(id)).collect::<Vec<_>>(), ["bob-1"]);
    assert!(e.ask("").await.starts_with("HTTP/1.1 502"));

    // Without an id: one that nobody named is replaced as before, and the reply says which. One with a name doesn't replace it.
    assert_eq!(change(None, 500).await.0, 201);
    let unnamed = async |flow: u64, status: u16| e.call(&format!("/flows/{flow}/change"), serde_json::json!({"status": status})).await;
    let (status, made) = unnamed(newer, 503).await;
    assert_eq!((status, &made["id"], &made["replaced"]), (201, &format!("change-flow-{newer}").into(), &"change-flow-1".into()), "{made}");
    let (status, refused) = change(Some("ann.1"), 404).await;
    assert!(status == 409 && refused["detail"].as_str().unwrap().contains(&format!("change-flow-{newer}")), "{refused}");
    assert!(e.ask("").await.starts_with("HTTP/1.1 503"), "the one that was there");

    // An id that some other rule has is refused too, and the change that was there stays.
    for id in ["taken", &format!("change-flow-{newest}")] {
        assert_eq!(e.call("/rules", serde_json::json!({"id": id, "match": {"path": "/x"}, "respond": {"status": 418}})).await.0, 201);
    }
    let (status, refused) = change(Some("taken"), 404).await;
    assert!(status == 409 && refused["detail"].as_str().unwrap().contains("taken"), "{refused}");
    let (status, made) = change(None, 500).await;
    assert_eq!((status, made.get("replaced")), (201, None), "the one that was used up had nothing left to lose: {made}");
    let before = ids().await;
    let (status, refused) = unnamed(newest, 404).await;
    assert!(status == 409 && refused["detail"].as_str().unwrap().contains(&format!("change-flow-{newest}")), "{refused}");
    assert_eq!(ids().await, before, "neither lost");
    for bad in ["", "a b", "../rules", "-x"] {
        assert_eq!(change(Some(bad), 500).await.0, 400, "{bad:?}");
    }
    assert_eq!(ids().await, before);
    let (status, kept) = e.call("/flows/1/change", serde_json::json!({"status": 500, "arm": false, "id": "bills-down"})).await;
    assert_eq!((status, &kept["rule"]["id"]), (200, &"bills-down".into()), "{kept}");
}

#[tokio::test]
async fn used_up_changes_do_not_come_back_or_hold_their_id() {
    // [96]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await;
    let change = async |flow: u64, id: &str, status: u16| e.call(&format!("/flows/{flow}/change"), serde_json::json!({"status": status, "id": id})).await;
    // Four in turn, each under a name of its own. After a reset only the last can come back.
    for n in 0..4 {
        assert_eq!(change(1, &format!("c{n}"), 510 + n).await.0, 201);
        assert!(e.ask("").await.starts_with(&format!("HTTP/1.1 51{n}")));
    }
    assert_eq!(e.call("/reset", serde_json::json!({})).await.0, 200);
    let got = [e.ask("").await, e.ask("").await].map(|r| r[9..12].to_string());
    assert_eq!(got, ["513", "200"]);

    // One name for everything: free again once its change is used up, not before.
    https_via(&h, e.1, &h.proxy_ca, &get("/v1/other")).await.unwrap();
    let other = e.flow().await["id"].as_u64().unwrap();
    e.ask("").await;
    let first = e.flow().await["id"].as_u64().unwrap();
    assert_eq!(change(first, "studio", 500).await.0, 201);
    let (status, refused) = change(other, "studio", 501).await;
    assert!(status == 409 && refused["detail"].as_str().unwrap().contains("studio"), "{refused}");
    assert!(e.ask("").await.starts_with("HTTP/1.1 500"));
    let (status, made) = change(other, "studio", 501).await;
    assert_eq!((status, made.get("replaced")), (201, None), "{made}");
    assert!(https_via(&h, e.1, &h.proxy_ca, &get("/v1/other")).await.unwrap().starts_with("HTTP/1.1 501"));
}

#[tokio::test]
async fn answers_are_kept_until_everyone_who_asked_is_done() {
    // [102]
    let h = harness("version: 1\n", false).await;
    let e = Editing::new(&h, r#"{"n":1}"#).await; // made with capture_bodies: that is one who asked
    let capture = async |body: serde_json::Value| { let (status, v) = e.call("/capture", body).await; assert_eq!(status, 200, "{v}"); v };
    let kept = async || h.control.call("GET", "/v1/sessions/lane/flows/1/body", None).await.unwrap().0 == 200;
    let on = async || h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["capture_bodies"] == true;
    let (app, script) = (capture(serde_json::json!({"on": true})).await, capture(serde_json::json!({"on": true})).await);
    assert!(app["turn"].is_u64() && app["turn"] != script["turn"], "{app} {script}");
    let off = async |turn: &serde_json::Value| capture(serde_json::json!({"on": false, "turn": turn})).await;
    // The one who asked last is done, then the one before: the creator still wants them.
    for turn in [&script["turn"], &app["turn"]] {
        assert_eq!(off(turn).await, serde_json::json!({"capture_bodies": true}));
        assert!(kept().await && on().await, "nothing was dropped");
    }
    // A turn given back twice, or never given out, takes nobody's place.
    for turn in [&app["turn"], &7.into()] {
        assert_eq!(off(turn).await["capture_bodies"], true);
    }
    // Without one it stops for all, as before.
    assert_eq!(capture(serde_json::json!({"on": false})).await, serde_json::json!({"capture_bodies": false}));
    assert!(!kept().await && !on().await);
    // The last one out stops it.
    let (a, b) = (capture(serde_json::json!({"on": true})).await, capture(serde_json::json!({"on": true})).await);
    assert_eq!((off(&a["turn"]).await["capture_bodies"].clone(), off(&b["turn"]).await["capture_bodies"].clone(), on().await), (true.into(), false.into(), false));
    assert_eq!(e.call("/capture", serde_json::json!({"on": true, "turn": 1})).await.0, 400);
    // Whoever makes a session that keeps answers gets a turn to give back too, and nobody else does.
    for (body, given) in [(r#"{"name":"made","capture_bodies":true}"#, true), (r#"{"name":"plain"}"#, false)] {
        let made = h.control.ok("POST", "/v1/sessions", Some(body)).await.unwrap();
        assert_eq!(made["capture_turn"].is_u64(), given, "{made}");
        if given {
            let left = h.control.ok("POST", "/v1/sessions/made/capture", Some(&serde_json::json!({"on": false, "turn": made["capture_turn"]}).to_string())).await.unwrap();
            assert_eq!(left["capture_bodies"], false);
        }
    }
}

#[tokio::test]
async fn a_change_counts_requests_from_when_it_was_armed_not_from_when_it_was_asked_for() {
    // [82] A long list takes a while to compare, and the app goes on meanwhile.
    let h = harness("version: 1\n", false).await;
    let rows: Vec<_> = (0..1500).map(|n| serde_json::json!({"n": n, "email": "a@example.test"})).collect();
    let e = Editing::new(&h, &serde_json::json!(rows).to_string()).await;
    let mut body = h.control.ok("GET", "/v1/sessions/lane/flows/1/body", None).await.unwrap()["body"].clone();
    body.as_array_mut().unwrap().iter_mut().for_each(|r| r["n"] = (r["n"].as_u64().unwrap() + 5000).into());
    let edit = serde_json::json!({"body": body});
    let change = async { (e.call("/flows/1/change", edit).await.0, Instant::now()) };
    let meanwhile = async {
        tokio::time::sleep(Duration::from_millis(150)).await;
        https_via(&h, e.1, &h.proxy_ca, &get("/v1/meanwhile")).await.unwrap();
        Instant::now()
    };
    let ((status, armed), asked) = tokio::join!(change, meanwhile);
    assert!(status == 201 && asked < armed, "the request came during the comparison");
    let wait = async || h.control.call("POST", "/v1/sessions/lane/flows/wait?path=/v1/meanwhile&timeout_ms=200", None).await.unwrap().0;
    assert_eq!(wait().await, 408, "it came before the change");
    https_via(&h, e.1, &h.proxy_ca, &get("/v1/meanwhile")).await.unwrap();
    assert_eq!(wait().await, 200);
}

/// `zesty-fault-proxy flows --follow` as a person runs it, against the daemon at `control`.
struct Follow {
    child: tokio::process::Child,
    out: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
    notes: tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStderr>>,
}

impl Follow {
    fn start(control: SocketAddr, session: &str, args: &[&str]) -> Self {
        use tokio::io::{AsyncBufReadExt as _, BufReader};
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"))
            .args(["--session", session, "flows", "--follow"])
            .args(args)
            .env("FAULT_PROXY_CONTROL", control.to_string())
            .env("FAULT_PROXY_SECRET", "test-secret")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (out, notes) = (BufReader::new(child.stdout.take().unwrap()).lines(), BufReader::new(child.stderr.take().unwrap()).lines());
        Self { child, out, notes }
    }

    async fn line(&mut self) -> String {
        tokio::time::timeout(Duration::from_secs(20), self.out.next_line()).await.expect("a line within 20 s").unwrap().expect("more output")
    }

    async fn json(&mut self) -> serde_json::Value {
        serde_json::from_str(&self.line().await).unwrap()
    }

    async fn note(&mut self) -> String {
        tokio::time::timeout(Duration::from_secs(20), self.notes.next_line()).await.expect("a note within 20 s").unwrap().unwrap_or_default()
    }

    async fn exit(&mut self) -> Option<i32> {
        tokio::time::timeout(Duration::from_secs(20), self.child.wait()).await.expect("it ends within 20 s").unwrap().code()
    }

    #[cfg(unix)] // Windows has no such signal: Ctrl+C goes to all that share a console
    fn interrupt(&self) {
        let pid = rustix::process::Pid::from_raw(self.child.id().unwrap() as i32).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::INT).unwrap();
    }
}

#[tokio::test]
async fn followed_flows_are_printed_as_they_happen_until_the_session_ends() {
    // [83]
    let h = harness(TARGET, false).await;
    new_session(&h, "phone").await;
    record(&h, "phone", 1, "forwarded");
    let mut f = Follow::start(h.control_addr, "phone", &[]);
    assert!(f.line().await.starts_with("    1  forwarded "), "what was kept comes first");
    let slow = record(&h, "phone", 1, "throttled-pending")[0];
    assert!(f.line().await.starts_with("    2  throttled-pending "), "a slowed reply shows while it is slow");
    finish(&h, "phone", slow);
    assert!(f.line().await.starts_with("    2  throttled "), "and again when it is through");
    h.control.ok("DELETE", "/v1/sessions/phone", None).await.unwrap();
    assert_eq!(f.note().await, "(the session ended)");
    assert_eq!(f.exit().await, Some(0));
    assert!(f.out.next_line().await.unwrap().is_none());

    let mut gone = Follow::start(h.control_addr, "phone", &[]);
    assert_eq!((gone.note().await.as_str(), gone.exit().await), ("Error: no session phone", Some(3)));
}

#[tokio::test]
async fn a_followed_websocket_is_told_when_it_opens_and_when_it_is_over() {
    let h = harness("version: 1\ntargets: [localhost]\n", true).await;
    let server = live().await;
    let mut follow = Follow::start(h.control_addr, "default", &["--json"]);
    let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
    let line = follow.json().await;
    assert!(line["outcome"] == "websocket-open" && line["method"] == "WEBSOCKET", "{line}");
    app.send(Message::text("one")).await.unwrap();
    let line = follow.json().await;
    assert!(line["outcome"] == "blocked" && line["websocket"]["closed_by"] == "block", "{line}");
}

#[tokio::test]
async fn followed_flows_are_filtered_and_say_what_is_missing() {
    // [84]
    let h = harness(TARGET, false).await;
    record(&h, "default", 10_001, "forwarded");
    let mut f = Follow::start(h.control_addr, "default", &["--json", "--outcome", "blocked"]);
    assert_eq!(f.json().await, serde_json::json!({"event": "gap"}), "the first of 10,001 is not kept any more");
    record(&h, "default", 1, "forwarded");
    record(&h, "default", 1, "blocked");
    let listed = h.control.ok("GET", "/v1/sessions/default/flows?outcome=blocked", None).await.unwrap();
    assert_eq!(f.json().await, listed["flows"][0], "the flow, as `flows` prints it");
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
    assert_eq!(f.json().await, serde_json::json!({"event": "reset"}));
}

#[cfg(unix)] // as `interrupt`, above
#[tokio::test]
async fn following_stops_on_ctrl_c_even_when_its_reader_stalled() {
    // [85]
    let h = harness(TARGET, false).await;
    record(&h, "default", 9_990, "forwarded"); // far more text than a pipe holds, and all of it kept
    let mut stalled = Follow::start(h.control_addr, "default", &[]);
    stalled.line().await;
    tokio::time::sleep(Duration::from_millis(500)).await; // it has filled the pipe, and waits for us
    stalled.interrupt();
    assert_eq!(stalled.exit().await, Some(0));

    let mut idle = Follow::start(h.control_addr, "default", &["--since", "9990"]);
    record(&h, "default", 1, "forwarded");
    assert!(idle.line().await.starts_with(" 9991 "));
    idle.interrupt();
    assert_eq!((idle.exit().await, idle.note().await.as_str()), (Some(0), ""));
}

#[tokio::test]
async fn following_stops_quietly_when_the_reader_left() {
    // [85]
    let h = harness(TARGET, false).await;
    let mut left = Follow::start(h.control_addr, "default", &[]);
    record(&h, "default", 1, "forwarded");
    left.line().await;
    drop(left.out);
    record(&h, "default", 1, "forwarded");
    let code = tokio::time::timeout(Duration::from_secs(20), left.child.wait()).await.expect("it ends").unwrap().code();
    assert_eq!((code, left.notes.next_line().await.unwrap()), (Some(0), None), "quietly");
}

#[tokio::test]
async fn following_goes_on_after_a_lost_connection_with_nothing_missed_or_repeated() {
    // [86]
    let h = harness(TARGET, false).await;
    new_session(&h, "phone").await;
    let (listener, control) = (TcpListener::bind("127.0.0.1:0").await.unwrap(), h.control_addr);
    let front = listener.local_addr().unwrap();
    let (cut, _) = tokio::sync::broadcast::channel::<()>(1);
    let (asked, cuts) = (Arc::new(std::sync::Mutex::new(Vec::new())), cut.clone());
    let seen = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut near, _)) = listener.accept().await {
            let (mut cut, seen) = (cuts.subscribe(), seen.clone());
            tokio::spawn(async move {
                let mut head = [0u8; 2048];
                let n = near.read(&mut head).await.unwrap();
                seen.lock().unwrap().push(String::from_utf8_lossy(&head[..n]).split_whitespace().nth(1).unwrap_or_default().to_string());
                let mut far = TcpStream::connect(control).await.unwrap();
                far.write_all(&head[..n]).await.unwrap();
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                    _ = cut.recv() => {}
                }
            });
        }
    });
    let mut f = Follow::start(front, "phone", &[]);
    record(&h, "phone", 1, "forwarded");
    assert!(f.line().await.starts_with("    1 "));
    cut.send(()).unwrap();
    assert_eq!(f.note().await, "(lost the connection to the daemon, trying again)");
    record(&h, "phone", 2, "forwarded");
    assert_eq!(f.note().await, "(connected again)");
    assert!(f.line().await.starts_with("    2 ") && f.line().await.starts_with("    3 "));

    cut.send(()).unwrap();
    f.note().await;
    h.control.ok("DELETE", "/v1/sessions/phone", None).await.unwrap();
    assert!(f.note().await.contains("session phone is gone"));
    assert_eq!(f.exit().await, Some(3));
    let asked = asked.lock().unwrap();
    assert!(asked.len() >= 4 && asked[0] == "/v1/health" && asked[1..].iter().all(|p| p == "/v1/sessions/phone/flows/stream"), "nothing else keeps the session in use: {asked:?}");
}

#[tokio::test]
async fn a_target_that_is_no_host_name_is_refused_before_anything_can_reach_the_api() {
    // [87]
    let h = harness("version: 1\n", true).await;
    let up = h.upstream_port;
    let create = |targets: &str| serde_json::json!({"name": "lane", "client": {"port": 0}, "document": format!("version: 1\ntargets: [\"{targets}\"]\n")}).to_string();
    for typed in ["https://localhost", &format!("localhost:{up}"), &format!("https://localhost:{up}/pay")] {
        let (status, refused) = h.control.call("POST", "/v1/sessions", Some(&create(typed))).await.unwrap();
        assert!(status == 400 || status == 422, "{typed}: {refused}");
        assert!(refused["detail"].as_str().unwrap().contains("write localhost, without https:// or a port"), "{refused}");
    }
    let made = h.control.ok("POST", "/v1/sessions", Some(&create("localhost"))).await.unwrap();
    let port = SocketAddr::from(([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16));
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    let pay = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    let reply = https_via(&h, port, &h.proxy_ca, pay).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 403") && h.upstream_hits.load(Ordering::SeqCst) == hits, "written as the message says, it is blocked: {reply}");

    // One rule or expectation on its own is checked as a document is.
    for (route, body, says) in [
        ("rules", r#"{"match": {"host": "https://localhost"}, "respond": {"status": 503}}"#, "the rule: host: not a host name: write localhost"),
        ("rules", r#"{"match": {}, "respond": {"status": 503}, "limit": {"times": 1}}"#, r#"unknown key "limit": did you mean "limits"?"#),
        ("rules", r#"{"id": "x", "match": {"method": "GETT"}, "respond": {"status": 503}}"#, r#"x: no such method "GETT": did you mean "GET"?"#),
        ("expect", r#"[{"name": "e", "match": {"host": "localhost:443"}, "count": 1}]"#, "expect e: host: not a host name: write localhost"),
        ("expect", r#"[{"name": "e", "match": {}, "count": {"minimum": 1}}]"#, "min"),
        ("wait", r#"{"match": {"method": "PSOT"}}"#, r#"no such method "PSOT": did you mean "POST"?"#),
    ] {
        let (status, refused) = h.control.call("POST", &format!("/v1/sessions/lane/{route}"), Some(body)).await.unwrap();
        assert!((status == 400 || status == 422) && refused["detail"].as_str().unwrap().contains(says), "{body}: {status} {refused}");
    }
    let lane = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap();
    assert_eq!((&lane["rules"], &lane["expectations"]), (&serde_json::json!([]), &serde_json::json!([])), "nothing was armed");
}

#[tokio::test]
async fn a_verdict_needs_an_expectation_and_says_how_many_requests_it_rests_on() {
    // [88]
    let h = harness(TARGET, false).await;
    let verify = async || h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!(verify().await, serde_json::json!({"passed": null, "expectations": [], "requests": 0}));
    let never_paid = r#"[{"name": "never paid", "match": {"path": "/pay"}, "count": 0}]"#;
    h.control.ok("POST", "/v1/sessions/default/expect", Some(never_paid)).await.unwrap();
    let v = verify().await;
    assert_eq!((&v["passed"], &v["requests"]), (&true.into(), &0.into()), "it holds, but no request was seen");
    https(&h, &h.proxy_ca, &get("/bills")).await.unwrap();
    let v = verify().await;
    assert_eq!((&v["passed"], &v["requests"]), (&true.into(), &1.into()));
    https(&h, &h.proxy_ca, &get("/pay")).await.unwrap();
    let v = verify().await;
    assert_eq!((&v["passed"], &v["requests"]), (&false.into(), &2.into()));
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
    assert_eq!(verify().await["requests"], 0, "a new run");

    for (document, passed) in [("version: 1\n", serde_json::Value::Null), ("version: 1\nexpect: [{ name: e, match: {}, count: 0 }]\n", true.into()), ("version: 1\nexpect: [{ name: e, match: {}, count: 1 }]\n", false.into())] {
        h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "s", "document": document}).to_string())).await.unwrap();
        let ended = h.control.ok("DELETE", "/v1/sessions/s", None).await.unwrap();
        assert_eq!((&ended["passed"], &ended["requests"]), (&passed, &0.into()), "the end says the same: {ended}");
    }
}

#[tokio::test]
async fn a_wait_that_could_not_fail_or_was_mistyped_is_refused() {
    // [89]
    let h = harness(TARGET, false).await;
    https(&h, &h.proxy_ca, &get("/bills")).await.unwrap();
    for (query, body, says) in [
        ("", r#"{"match": {}, "count": 0}"#, "count must be at least 1"),
        ("", r#"{"match": {}, "counts": 99}"#, "counts"),
        ("?since=abc", r#"{"match": {}}"#, "since must be a whole number of milliseconds, got abc"),
    ] {
        let (status, refused) = h.control.call("POST", &format!("/v1/sessions/default/wait{query}"), Some(body)).await.unwrap();
        assert!(status == 400 && refused["detail"].as_str().unwrap().contains(says), "{query} {body}: {status} {refused}");
    }
    assert_eq!(h.control.ok("POST", "/v1/sessions/default/wait?since=60000", Some(r#"{"match": {}, "count": 1}"#)).await.unwrap()["matched"], 1);
}

#[tokio::test]
async fn an_upload_too_big_to_read_gets_an_answer_and_leaves_a_flow() {
    // [90]
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: PUT, path: /put }]\nexpect: [{ name: sent, match: { method: PUT, path: /put }, count: 4 }]\n", false).await;
    let big = tempfile::NamedTempFile::new().unwrap();
    for (n, (version, size)) in [("--http1.1", 8 * 1024 * 1024 + 1), ("--http2", 30_000_000), ("--http1.1", 8 * 1024 * 1024)].into_iter().enumerate() {
        std::fs::write(big.path(), vec![b'x'; size]).unwrap();
        let out = tokio::process::Command::new(common::curl())
            .args(["-sk", "-m", "30", version, "-w", "\n%{http_code}", "--noproxy", "", "--proxy", &format!("http://{}", h.proxy), "-T", big.path().to_str().unwrap(), &format!("https://localhost:{}/put", h.upstream_port)])
            .output()
            .await
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout).into_owned();
        let flow = flow_number(&h, n + 1).await;
        if size > 8 * 1024 * 1024 {
            assert!(out.status.success() && said.ends_with("\n413") && said.contains("blocked-by-fault-proxy") && said.contains("\"reason\":\"It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. The request's body is over 8 MB"), "{version} {size}: {out:?}");
            assert_eq!((&flow["outcome"], &flow["status"], &flow["path"]), (&"blocked".into(), &413.into(), &"/put".into()), "{flow}");
            assert!(flow["reason"].as_str().unwrap().contains("8 MB"), "{flow}");
        } else {
            assert_eq!(flow["outcome"], "forwarded", "exactly 8 MB goes through: {flow} {out:?}");
        }
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1, "only the one that fits was sent");
    // curl notices an answer while it sends. Many apps look only when they have sent everything.
    let slow_to_look = format!("PUT /put HTTP/1.1\r\nHost: localhost\r\nContent-Length: 20000000\r\nConnection: close\r\n\r\n{}", "x".repeat(20_000_000));
    let reply = https(&h, &h.proxy_ca, &slow_to_look).await.expect("the answer isn't lost");
    assert!(reply.starts_with("HTTP/1.1 413"), "{reply}");
    let v = h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    assert_eq!((&v["passed"], &v["requests"]), (&true.into(), &4.into()), "the app did send them: {v}");
    assert_eq!(h.control.ok("POST", "/v1/sessions/default/wait?since=60000", Some(r#"{"match": {"method": "PUT"}, "count": 4}"#)).await.unwrap()["matched"], 4);
}

#[tokio::test]
async fn a_number_that_loses_its_last_zero_is_armed_with_a_warning() {
    let h = harness(TARGET, false).await;
    let doc = "version: 1\ntargets: [localhost]\nrules:\n  - id: r\n    match: { path: /x }\n    respond: { status: 200, body: { version: 1.10 } }\n";
    let armed = h.control.ok("POST", "/v1/sessions/default/scenarios", Some(doc)).await.unwrap();
    assert_eq!(armed["warnings"], serde_json::json!(["line 6: 1.10 is sent as 1.1; for text, put it in quotes"]));
    let made = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "s", "document": doc}).to_string())).await.unwrap();
    assert_eq!(made["warnings"], armed["warnings"]);
    let plain = h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": "t", "document": doc.replace("1.10", "1.1")}).to_string())).await.unwrap();
    assert!(plain.get("warnings").is_none(), "{plain}");
}

#[tokio::test]
async fn an_answer_that_cannot_be_made_is_a_500_that_says_why() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: mock, match: {{ path: /a }}, respond: {{ status: 200, body_file: gone.json }} }}\n"), false).await;
    let got = https(&h, &h.proxy_ca, &get("/a")).await.expect("an answer, no dropped connection");
    assert!(got.starts_with("HTTP/1.1 500") && got.contains("answer-failed") && got.contains("read fixture gone.json"), "{got}");
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    let flow = &flows["flows"][0];
    assert_eq!((&flow["outcome"], &flow["status"], &flow["rule"]), (&"answer-failed".into(), &500.into(), &"mock".into()), "{flows}");
    assert!(flow["reason"].as_str().unwrap().contains("rule mock can't be made: read fixture gone.json"), "{flow}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);

    // The app, the flow and a shared HAR get these words: the file as the rule names it, and no folder of this machine.
    let tmp = tempfile::tempdir().unwrap();
    let rules = tmp.path().join("rules");
    std::fs::create_dir(&rules).unwrap();
    std::fs::write(tmp.path().join("outside.json"), "{}").unwrap();
    #[cfg(unix)] // a link to a file needs an administrator there, or Developer Mode
    std::os::unix::fs::symlink(tmp.path().join("outside.json"), rules.join("link.json")).unwrap();
    let why = |file: &str, folder: &std::path::Path| {
        let answer = fault_proxy::rules::Answer { body_file: Some(file.into()), ..Default::default() };
        format!("{:#}", fault_proxy::proxy::respond(&answer, folder).unwrap_err())
    };
    // Windows says it in the user's language, and its number is the same in each.
    let gone = |what: &str, why: &str| why.contains(&format!("{what}: ")) && why.contains(if cfg!(windows) { "(os error 2)" } else { "No such file" });
    assert!(gone("read fixture gone.json", &why("gone.json", &rules)) && gone("rules folder", &why("a.json", &tmp.path().join("moved"))));
    for (file, folder, says) in [("gone.json", &rules, "gone.json"), #[cfg(unix)] ("link.json", &rules, "link.json leads outside it"), ("a.json", &tmp.path().join("moved"), "rules folder")] {
        let why = why(file, folder);
        assert!(why.contains(says) && !why.contains(tmp.path().file_name().unwrap().to_str().unwrap()), "{file}: {why}");
    }
}

#[tokio::test]
async fn after_a_crash_that_breaks_the_sessions_nothing_is_passed_on_unread() {
    let h = harness(TARGET, true).await;
    let post = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert!(https(&h, &h.proxy_ca, post).await.unwrap().starts_with("HTTP/1.1 403"));
    let shared = h.shared.clone();
    std::thread::spawn(move || {
        let _held = shared.sessions.lock().unwrap();
        panic!("on purpose");
    })
    .join()
    .unwrap_err();
    // Decrypted and then refused, or not let through at all: either way no answer, whichever certificate the app trusts.
    for root in [&h.proxy_ca, &h.upstream_ca] {
        https(&h, root, post).await.unwrap_err();
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

/// This machine's own public address, if it has one. Nothing is sent: the system only picks what it would send from.
fn own_public_address() -> Option<std::net::IpAddr> {
    [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")].into_iter().find_map(|(from, to)| {
        let s = std::net::UdpSocket::bind(from).ok()?;
        s.connect(to).ok()?;
        s.local_addr().ok().map(|a| a.ip()).filter(|ip| fault_proxy::proxy::is_public(*ip))
    })
}

#[tokio::test]
async fn a_tunnel_does_not_reach_this_machine_by_its_public_address() {
    let Some(ip) = own_public_address() else { return }; // most build machines have none: see `is_ours` in the unit tests
    let service = TcpListener::bind((ip, 0)).await.unwrap();
    let h = harness(TARGET, false).await;
    let mut sock = TcpStream::connect(h.proxy).await.unwrap();
    sock.write_all(format!("CONNECT {} HTTP/1.1\r\n\r\nhello", service.local_addr().unwrap()).as_bytes()).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(500), service.accept()).await.is_err(), "it was reached");
    let flows = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    assert_eq!(flows["flows"][0]["outcome"], "refused");
}

#[tokio::test]
async fn a_web_page_can_read_our_own_answers_and_real_ones_are_left_alone() {
    // [104]
    let doc = "version: 1
targets: [localhost]
rules:
  - { id: card, match: { path: /card }, respond: { status: 402, body: { why: card }, headers: { vary: Accept } } }
  - { id: bad, match: { path: /bad }, fail: { kind: malformed } }
  - { id: no, match: { path: /no }, block: {} }
  - { id: gone, match: { path: /gone }, forward: { to: 'http://127.0.0.1:1' } }
  - { id: other, match: { path: /other }, respond: { status: 402, headers: { Access-Control-Allow-Origin: 'https://else.test' } } }
  - { id: changed, match: { path: /changed }, forward: { rewrite: { status: 500 } } }
";
    let h = harness(doc, true).await;
    let ask = async |method: &str, path: &str, more: &str| {
        let reply = https(&h, &h.proxy_ca, &format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{more}\r\n")).await.unwrap().to_lowercase();
        let (head, _) = reply.split_once("\r\n\r\n").unwrap();
        let has = |name: &str| head.lines().filter_map(|l| l.strip_prefix(name)?.strip_prefix(": ")).collect::<Vec<_>>().join(", ");
        (head[9..12].to_string(), has("access-control-allow-origin"), has("access-control-allow-credentials"), has("vary"))
    };
    let from = "Origin: https://app.test:8443\r\n";
    let is = |status: &str, origin: &str, credentials: &str, vary: &str| (status.to_string(), origin.to_string(), credentials.to_string(), vary.to_string());
    let readable = |status, vary| is(status, "https://app.test:8443", "true", vary);
    assert_eq!(ask("GET", "/card", from).await, readable("402", "accept, origin"));
    assert_eq!(ask("POST", "/pay", &format!("{from}Content-Length: 0\r\n")).await, readable("403", "origin"), "the write block's");
    assert_eq!(ask("GET", "/no", from).await, readable("403", "origin"));
    assert_eq!(ask("GET", "/bad", from).await, readable("200", "origin"));
    assert_eq!(ask("GET", "/gone", from).await, is("502", "", "", ""), "a server that can't be reached is a network error to a page");
    let big = format!("PUT /big HTTP/1.1\r\nHost: localhost\r\n{from}Content-Length: 9000000\r\nConnection: close\r\n\r\n{}", "x".repeat(9_000_000));
    let big = https(&h, &h.proxy_ca, &big).await.unwrap().to_lowercase();
    assert!(big.starts_with("http/1.1 413") && big.contains("access-control-allow-origin: https://app.test:8443\r\n"), "{big}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);

    assert_eq!(ask("GET", "/card", "").await, is("402", "", "", "accept"), "not a web page: nothing is added");
    assert_eq!(ask("GET", "/other", from).await, is("402", "https://else.test", "", ""), "a rule's own word counts");
    assert_eq!(ask("GET", "/real", from).await, is("200", "", "", ""), "the server allows no page, so none can read it");
    assert_eq!(ask("GET", "/changed", from).await, is("500", "", "", ""), "a real answer that was changed is still the server's");
    // The browser's question before a write that is stopped here is answered here.
    let hits = h.upstream_hits.load(Ordering::SeqCst);
    let asks = "Access-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type,x-own\r\n";
    let reply = https(&h, &h.proxy_ca, &format!("OPTIONS /pay HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{from}{asks}\r\n")).await.unwrap().to_lowercase();
    for line in ["http/1.1 204", "access-control-allow-origin: https://app.test:8443\r\n", "access-control-allow-credentials: true\r\n", "access-control-allow-methods: post\r\n", "access-control-allow-headers: content-type,x-own\r\n", "access-control-max-age: 0\r\n"] {
        assert!(reply.contains(line), "{line}: {reply}");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits);
    let row = h.control.ok("GET", "/v1/sessions/default/flows?limit=1", None).await.unwrap()["flows"][0].clone();
    assert_eq!((&row["outcome"], &row["status"], &row["rule"], &row["method"]), (&"served".into(), &204.into(), &serde_json::Value::Null, &"OPTIONS".into()), "{row}");
    assert!(row["reason"].as_str().unwrap().contains("before a POST"), "{row}");
    // Before a read that no rule answers, the server is asked, and its answer comes back as it is.
    assert_eq!(ask("OPTIONS", "/real", &format!("{from}Access-Control-Request-Method: GET\r\n")).await, is("200", "", "", ""));
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits + 1);
    // Without a session of its own that targets the host, the write block answers all the same.
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "other", "client": {"port": 0}, "document": "version: 1\ntargets: [other.test]\n"}"#)).await.unwrap();
    let port = h.control.ok("GET", "/v1/sessions/other", None).await.unwrap()["client"]["port"].as_u64().unwrap() as u16;
    let reply = https_via(&h, SocketAddr::from(([127, 0, 0, 1], port)), &h.proxy_ca, &format!("OPTIONS /pay HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{from}{asks}\r\n")).await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 204"), "{reply}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), hits + 1);
}

#[tokio::test]
async fn a_truncate_does_not_claim_a_break_that_was_the_apis() {
    // The API sends 12 bytes and breaks off: behind that a cut never happens, before it, it does.
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: /broken, method: GET }}, fail: {{ kind: truncate, after_bytes: 100 }} }}\n"), false).await;
    let got = https(&h, &h.proxy_ca, &get("/broken")).await.unwrap();
    assert!(got.starts_with("HTTP/1.1 502"), "{got}");
    assert_eq!(newest(&h).await["outcome"], "upstream-error");
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: /broken, method: GET }}, fail: {{ kind: truncate, after_bytes: 5 }} }}\n"), false).await;
    let cut = https(&h, &h.proxy_ca, &get("/broken")).await.unwrap_or_else(|partly| partly);
    assert!(cut.contains("content-length: 6\r\n") && cut.ends_with("\r\n\r\nfirst"), "{cut}");
    assert_eq!(newest(&h).await["outcome"], "failed:truncate");
}

#[tokio::test]
async fn a_target_may_be_an_ip_address() {
    let h = harness("version: 1\ntargets: [127.0.0.1, '::1']\n", false).await;
    let ask = async |host: &str, name: &'static str, port: u16| {
        let mut sock = TcpStream::connect(h.proxy).await.unwrap();
        sock.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        sock.read_exact(&mut [0; 39]).await.unwrap();
        let mut tls = tls_to(sock, &h.proxy_ca, name).await?;
        tls.write_all(format!("GET /by-address HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut got = String::new();
        tls.read_to_string(&mut got).await.map(|_| got).map_err(|e| e.to_string())
    };
    let got = ask("127.0.0.1", "127.0.0.1", h.upstream_port).await.unwrap();
    assert!(got.starts_with("HTTP/1.1 200") && got.contains("/by-address"), "{got}");
    // The test's API, also by an IPv6 address, where this machine has one.
    let Ok(six) = TcpListener::bind("[::1]:0").await else { return };
    let (port, api) = (six.local_addr().unwrap().port(), h.upstream_port);
    tokio::spawn(async move {
        let (mut from, _) = six.accept().await.unwrap();
        let mut to = TcpStream::connect(("127.0.0.1", api)).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut from, &mut to).await;
    });
    let got = ask("[::1]", "::1", port).await.unwrap();
    assert!(got.starts_with("HTTP/1.1 200") && got.contains("/by-address"), "{got}");
}

#[tokio::test]
async fn a_client_with_a_session_of_its_own_cannot_pick_another() {
    let h = harness("version: 1\n", false).await;
    let new = async |v: serde_json::Value| h.control.ok("POST", "/v1/sessions", Some(&v.to_string())).await.unwrap();
    let own = new(serde_json::json!({"name": "own", "document": TARGET, "client": {"port": 0}})).await;
    new(serde_json::json!({"name": "loose", "document": format!("{TARGET}allow_writes: [{{ method: POST, path: /pay }}]\n")})).await;
    let own_port: SocketAddr = format!("127.0.0.1:{}", own["port"]).parse().unwrap();
    let pay = |name: &str| format!("POST /pay HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: {name}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
    let flows = async |session: &str| h.control.ok("GET", &format!("/v1/sessions/{session}/flows"), None).await.unwrap()["flows"].clone();

    let got = https_via(&h, own_port, &h.proxy_ca, &pay("loose")).await.unwrap();
    assert!(got.starts_with("HTTP/1.1 403") && got.contains("\"reason\":\"It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. The header X-Fault-Session names session loose") && got.contains("own"), "{got}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0, "it was not sent");
    let row = flows("own").await[0].clone();
    assert_eq!((row["outcome"].as_str(), row["status"].as_u64()), (Some("blocked"), Some(403)));
    assert!(row["reason"].as_str().unwrap().contains("X-Fault-Session names session loose"), "{row}");
    assert_eq!(flows("loose").await, serde_json::json!([]));

    // Its own name, or one that doesn't exist, changes nothing. By the main port the header picks, as browsers need.
    for name in ["own", "no-such"] {
        let got = https_via(&h, own_port, &h.proxy_ca, &pay(name).replace("POST", "GET")).await.unwrap();
        assert!(got.starts_with("HTTP/1.1 200"), "{name}: {got}");
    }
    assert!(https(&h, &h.proxy_ca, &pay("loose")).await.unwrap().starts_with("HTTP/1.1 200"));
    assert_eq!((flows("own").await.as_array().unwrap().len(), flows("loose").await.as_array().unwrap().len()), (3, 1));
}

/// Runs `request` while `look` looks on.
async fn meanwhile<T>(h: &Harness, path: &str, look: impl Future<Output = T>) -> (String, T) {
    let request = get(path);
    let (reply, seen) = tokio::join!(https(h, &h.proxy_ca, &request), look);
    (reply.unwrap(), seen)
}

#[tokio::test]
async fn a_dripping_answer_counts_as_served_once_it_is_out() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: drip, match: {{ path: /v1/items }}, fail: {{ kind: slow_body, bytes_per_sec: 100 }} }}\n"), false).await;
    let (_, early) = meanwhile(&h, "/v1/items", async {
        while h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"].as_array().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let row = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"][0]["outcome"].clone();
        (row, h.control.call("POST", "/v1/sessions/default/flows/wait?rule=drip&timeout_ms=50", None).await.unwrap().0)
    })
    .await;
    assert_eq!(early, ("failed:slow_body-pending".into(), 408));
    let done = h.control.ok("POST", "/v1/sessions/default/flows/wait?rule=drip&outcome=failed:slow_body", None).await.unwrap();
    assert!(done["rows"][0]["duration_ms"].as_u64().unwrap() >= 250, "{done}");
}

#[tokio::test]
async fn a_wait_gives_the_rows_and_says_what_came_instead() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: once, match: {{ path: /v1/bill }}, respond: {{ status: 503 }} }}\n"), false).await;
    let wait = async |q: &str| h.control.call("POST", &format!("/v1/sessions/default/flows/wait?timeout_ms=20&{q}"), None).await.unwrap();
    let (status, none) = wait("rule=once").await;
    assert!(status == 408 && none["detail"].as_str().unwrap().contains("saw 0 of 1 matching flows. No request was read since the last arm or reset"), "{none}");
    https(&h, &h.proxy_ca, &get("/v1/bills")).await.unwrap();
    let (status, other) = wait("rule=once").await;
    assert!(status == 408 && other["detail"].as_str().unwrap().contains("saw 0 of 1 matching flows. What came instead, newest first: GET /v1/bills got 200 (forwarded, flow 1)"), "{other}");
    let arrival = h.control.call("POST", "/v1/sessions/default/wait", Some(r#"{"match": {"path": "/x"}, "timeout_ms": 20}"#)).await.unwrap().1;
    assert!(arrival["detail"].as_str().unwrap().contains("GET /v1/bills got 200"), "{arrival}");
    https(&h, &h.proxy_ca, &get("/v1/bill")).await.unwrap();
    let (_, seen) = wait("rule=once").await;
    assert_eq!((&seen["flows"], &seen["matched"], &seen["rows"][0]["status"], &seen["rows"][0]["outcome"]), (&serde_json::json!([2]), &1.into(), &503.into(), &"served".into()), "{seen}");
    let (status, two) = wait("rule=once&count=2").await;
    assert!(status == 408 && two["detail"].as_str().unwrap().ends_with("saw 1 of 2 matching flows. What came instead, newest first: GET /v1/bills got 200 (forwarded, flow 1)"), "not the one it did count: {two}");
}

#[tokio::test]
async fn a_request_that_has_no_answer_yet_is_listed_until_it_has() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: late, match: {{ path: /v1/late }}, throttle: {{ latency_ms: 600 }} }}\n"), false).await;
    let list = async || h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap();
    let held = async |path: &'static str| {
        meanwhile(&h, path, async {
            for _ in 0..100 {
                let l = list().await;
                if l["waiting"].is_array() {
                    let told = h.control.call("POST", "/v1/sessions/default/flows/wait?timeout_ms=1&path=/nowhere", None).await.unwrap().1["detail"].clone();
                    return (l, told);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            panic!("never listed");
        })
        .await
        .1
    };
    let (seen, told) = held("/v1/late").await;
    let w = &seen["waiting"][0];
    assert_eq!((&w["method"], &w["host"], &w["path"], &w["rule"], seen["flows"].as_array().unwrap().len()), (&"GET".into(), &"localhost".into(), &"/v1/late".into(), &"late".into(), 0), "{seen}");
    assert!(w["waiting_ms"].as_u64().unwrap() < 600 && told.as_str().unwrap().contains("GET /v1/late has no answer yet (rule late)"), "{told}");
    assert!(list().await["waiting"].is_null(), "answered: its row is there instead");
    // A reset starts another run: what waits is none of its own.
    let (_, after) = meanwhile(&h, "/v1/late", async {
        while list().await["waiting"].is_null() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
        list().await
    })
    .await;
    assert!(after["waiting"].is_null(), "{after}");
    // One that a fault cuts off leaves nothing behind either.
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"match": {"path": "/cut"}, "fail": {"kind": "reset"}}"#)).await.unwrap();
    https(&h, &h.proxy_ca, &get("/cut")).await.unwrap_err();
    assert!(list().await["waiting"].is_null());
}

#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_check_can_be_taken_back_but_not_from_a_saved_run() {
    let h = harness(TARGET, false).await;
    let checks = r#"[{"name": "a b&c", "match": {"path": "/x"}, "count": 1}, {"name": "a b&c", "match": {"path": "/y"}, "count": 0}, {"name": "never", "match": {"path": "/x"}, "count": 0}]"#;
    h.control.ok("POST", "/v1/sessions/default/expect", Some(checks)).await.unwrap();
    let drop = async |s: &str, name: &str| h.control.call("DELETE", &format!("/v1/sessions/{s}/expect?name={name}"), None).await.unwrap();
    let (status, no) = drop("default", "nope").await;
    assert!(status == 404 && no["detail"].as_str().unwrap().contains("\"a b&c\", \"never\""), "{no}");
    let (status, left) = drop("default", "a%20b%26c").await;
    assert_eq!((status, &left["dropped"], &left["count"], &left["expectations"][0]["name"], left["expectations"].as_array().unwrap().len()), (200, &"a b&c".into(), &2.into(), &"never".into(), 1), "both of that name, and it says so: {left}");
    assert_eq!(h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap()["passed"], true);
    assert_eq!(h.control.call("DELETE", "/v1/sessions/default/expect", None).await.unwrap().0, 400, "never all of them by a slip");
    // Its verdict rests on them.
    let doc = serde_json::json!({"name": "kept", "save_run": true, "document": "version: 1\ntargets: [localhost]\nexpect: [{ name: never, match: { path: /x }, count: 1 }]\n"});
    h.control.ok("POST", "/v1/sessions", Some(&doc.to_string())).await.unwrap();
    assert_eq!(drop("kept", "never").await.0, 409);
    let all = h.control.ok("DELETE", "/v1/sessions/default/rules", None).await.unwrap();
    assert_eq!(all, serde_json::json!({"disarmed": "all", "count": 0, "checks": 1}));
    assert_eq!(h.control.ok("GET", "/v1/sessions/default", None).await.unwrap()["targets"], serde_json::json!(["localhost"]));
}

#[tokio::test]
async fn text_with_a_type_of_its_own_is_sent_as_it_is() {
    let rule = |id: &str, more: &str| format!("  - {{ id: {id}, match: {{ path: /{id} }}, respond: {{ status: 200, body: '<a href=\"x\">'{more} }} }}\n");
    let h = harness(&format!("{TARGET}rules:\n{}{}{}{}{}", rule("charset", ", headers: { content-type: application/json; charset=utf-8 }"), rule("named", ", headers: { content-type: text/plain; name=json.txt }"), rule("html", ", headers: { Content-Type: text/html }"), rule("json", ""), rule("problem", ", headers: { content-type: application/problem+json }")), false).await;
    let body = async |path: &str| https(&h, &h.proxy_ca, &get(path)).await.unwrap().split_once("\r\n\r\n").unwrap().1.to_string();
    for text in ["/html", "/named"] {
        assert_eq!(body(text).await, "<a href=\"x\">", "{text}");
    }
    for json in ["/json", "/problem", "/charset"] {
        assert_eq!(body(json).await, r#""<a href=\"x\">""#, "{json}");
    }
}

#[tokio::test]
async fn an_agent_sees_what_waits_what_came_and_what_is_armed() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    assert_eq!(agent.call("session_use", json!({"name": "default"})).await.unwrap()["targets"], json!(["localhost"]));
    let made = agent.call("fail", json!({"what": "slow", "path": "/v1/bills", "seconds": 0.6, "id": "late"})).await.unwrap();
    assert!(made["note"].as_str().unwrap().ends_with("Only a GET: name the method if you mean another."), "{made}");
    let list = agent.call("rule_list", json!({})).await.unwrap();
    assert_eq!(list, json!({"rules": [{"id": "late", "arm": made["arm"], "matches": 0, "hits": 0, "remaining": 1, "by": "test", "agent": true, "says": "The next GET /v1/bills on localhost gets its real answer 0.6 s late."}]}));
    // Held: listed as waiting; `match` answers now, the rule only later.
    let (_, seen) = meanwhile(&h, "/v1/bills", async {
        agent.call("wait_for_flow", json!({"match": {"path": "/v1/bills"}})).await.unwrap();
        let seen = agent.call("flows_list", json!({})).await.unwrap();
        (seen, agent.call("wait_for_flow", json!({"rule": "late"})).await.unwrap())
    })
    .await;
    assert_eq!((&seen.0["flows"], &seen.0["waiting"][0]["rule"]), (&json!([]), &json!("late")), "{}", seen.0);
    let row = &seen.1["flows"][0];
    assert_eq!((&row["status"], &row["outcome"], &row["rule"], &row["path"]), (&json!(200), &json!("throttled"), &json!("late"), &json!("/v1/bills")), "{row}");
    assert!(row["duration_ms"].as_u64().unwrap() >= 600 && row.get("host").is_none() && seen.1.get("rows").is_none(), "{}", seen.1);
    let late = agent.call("wait_for_flow", json!({"rule": "nobody", "timeout_ms": 10})).await.unwrap_err();
    assert!(late.contains("GET /v1/bills got 200 (throttled"), "{late}");
    // What a rule holds stays out of an agent's context: fixtures, and the values of headers.
    agent.call("rule_arm", json!({"rule": {"id": "private", "match": {"path": "/p", "headers": {"x-key": "hush-1"}}, "respond": {"status": 200, "body": {"a": "hush-2"}, "headers": {"x-b": "hush-3"}}}})).await.unwrap();
    let list = agent.ask("tools/call", json!({"name": "rule_list", "arguments": {}})).await.to_string();
    assert!(list.contains("if the header \\\"x-key\\\" fits, gets a 200") && !list.contains("hush"), "{list}");
    agent.call("rule_disarm", json!({"id": "private"})).await.unwrap();
    // Checks go by name, rules by id, and one of them must be given.
    let added = agent.call("expect_add", json!({"expectations": [{"name": "twice, please", "match": {"path": "/x"}, "count": 2}]})).await.unwrap();
    assert_eq!(added, json!({"expectations": [{"name": "twice, please", "count": 0, "wanted": 2, "agent": true}]}), "neither passed nor failed yet");
    assert_eq!(agent.call("rule_disarm_all", json!({})).await.unwrap(), json!({"disarmed": "all", "count": 1, "checks": 1, "now": "Undone, this session still lets no write to its targets through."}));
    assert_eq!(agent.call("rule_disarm", json!({"check": "twice, please"})).await.unwrap()["expectations"], json!([]));
    for wrong in [json!({}), json!({"id": "a", "check": "b"})] {
        assert!(agent.call("rule_disarm", wrong).await.unwrap_err().contains("either a rule's"));
    }
    // The format of a document, where there is no page to read.
    assert!(agent.call("rules_lint", json!({"document": " "})).await.unwrap()["format"].as_str().unwrap().contains("expect:"));
    let bad = agent.call("rules_lint", json!({"document": "version: 1\nrule: []\n"})).await.unwrap();
    assert!(bad["valid"] == false && bad["format"].is_string());
    assert!(agent.call("rules_lint", json!({"document": "version: 1\n"})).await.unwrap().get("format").is_none(), "nothing to learn");
    // What passed by unread stays out, but not without a word.
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "lane"}"#)).await.unwrap();
    record(&h, "lane", 3, "tunnelled");
    agent.call("session_use", json!({"name": "lane"})).await.unwrap();
    let none = agent.call("flows_list", json!({})).await.unwrap();
    assert!(none["flows"] == json!([]) && none["unread"].as_str().unwrap().starts_with("3 connections"), "{none}");
    assert_eq!(agent.call("flows_list", json!({"all": true})).await.unwrap()["flows"].as_array().unwrap().len(), 3);
    // Nor beside one that was read.
    record(&h, "lane", 1, "refused");
    h.shared.sessions.lock().unwrap().get_mut("lane").unwrap().flows.record(fault_proxy::flows::NewFlow { method: Some("GET".into()), path: Some("/read".into()), outcome: "forwarded".into(), ..Default::default() }, Instant::now());
    let now = agent.call("status", json!({})).await.unwrap();
    assert!(now["flows"].as_array().unwrap().len() == 1 && now["unread"].as_str().unwrap().starts_with("4 connections"), "{now}");
    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    assert!(agent.call("verify", json!({})).await.unwrap_err().contains("the session lane has ended: choose another with session_use"));
}

#[tokio::test]
async fn each_rule_says_what_it_does_who_armed_it_and_what_undoing_it_lets_out() {
    use serde_json::json;
    let doc = "version: 1\ntargets: [localhost]\nallow_writes: [{ method: [GET, POST], path: /v1/pay }]\nrules:\n  - { id: look, match: { path: /v1/pay, method: GET }, block: {} }\n  - { id: file, match: { path: /f }, block: {} }\n";
    let h = harness("version: 1\n", false).await;
    let as_ = |by: &str| h.control.clone().named(by);
    as_("rules file").ok("POST", "/v1/sessions", Some(&json!({"name": "lane", "client": {"port": 0}, "document": doc}).to_string())).await.unwrap();
    let port = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["client"]["port"].as_u64().unwrap() as u16;
    let arm = async |by: &str, rule: serde_json::Value| as_(by).ok("POST", "/v1/sessions/lane/rules", Some(&rule.to_string())).await.unwrap();
    arm("Zoe\u{e9}\r\nX-Evil: 1", json!({"id": "pay", "match": {"path": "/v1/pay", "method": "POST"}, "respond": {"status": 402}})).await;
    arm(&"x".repeat(60), json!({"id": "once", "match": {"path": "/v1/once"}, "respond": {"status": 503}, "limits": {"times": 1}})).await;
    arm("  ", json!({"id": "read", "match": {"path": "/v1/pay", "method": "GET"}, "respond": {"status": 503}, "limits": {"window_ms": 1}})).await;
    as_("test").ok("POST", "/v1/sessions/lane/fail", Some(r#"{"what": "payment", "path": "/v1/pay", "id": "failed"}"#)).await.unwrap();
    as_("test").ok("POST", "/v1/sessions/lane/scenarios", Some("version: 1\nrules: [{ id: scene, match: { path: /s }, pass: true }]\n")).await.unwrap();
    https_via(&h, ([127, 0, 0, 1], port).into(), &h.proxy_ca, &get("/v1/once")).await.unwrap();
    let rules = h.control.ok("GET", "/v1/sessions/lane", None).await.unwrap()["rules"].clone();
    let of = |id: &str| rules.as_array().unwrap().iter().find(|r| r["id"] == id).unwrap().clone();
    assert_eq!(of("pay")["says"], "Unless failed takes it first, every POST /v1/pay on localhost gets a 402 from zesty-fault-proxy.");
    for (id, by) in [("file", json!("rules file")), ("pay", json!("Zoe\u{e9}X-Evil: 1")), ("once", json!("x".repeat(40))), ("read", json!(null)), ("failed", json!("test")), ("scene", json!("test"))] {
        assert_eq!(of(id)["by"], by, "{id}");
    }
    for (id, spent) in [("look", false), ("file", false), ("pay", false), ("once", true), ("read", true), ("failed", false), ("scene", false)] {
        assert_eq!((of(id)["spent"] == true, of(id)["real_after"] == true), (spent, true), "{id}, its session lets some writes through: {}", of(id));
    }
    assert!(of("once")["says"].as_str().unwrap().starts_with("Used up: ") && of("read")["says"].as_str().unwrap().starts_with("Its time is over: "));
    // A name may be a person's: it stays with the armed rule.
    let kept = [h.control.ok("GET", "/v1/sessions/lane/har", None).await.unwrap(), h.control.ok("GET", "/v1/sessions/lane/flows", None).await.unwrap()].map(|v| v.to_string()).concat();
    assert!(!kept.contains("xxxx") && !kept.contains("\"by\""), "{kept}");
}

#[tokio::test]
async fn a_wait_keeps_its_session_while_it_runs_and_no_longer() {
    let h = harness("version: 1\n", false).await;
    let make = async |name: &str| h.control.ok("POST", "/v1/sessions", Some(&serde_json::json!({"name": name, "ttl_secs": 1}).to_string())).await.unwrap();
    let ended = || h.shared.sessions.lock().unwrap().expire(Instant::now()).into_iter().map(|(name, _)| name).collect::<Vec<_>>();
    // Both kinds of wait, each longer than the session may be idle.
    for (name, path, body) in [("rows", "flows/wait?timeout_ms=1500", None), ("arrivals", "wait", Some(r#"{"match": {"path": "/x"}, "timeout_ms": 1500}"#))] {
        make(name).await;
        let route = format!("/v1/sessions/{name}/{path}");
        let (reply, during) = tokio::join!(h.control.call("POST", &route, body), async {
            tokio::time::sleep(Duration::from_millis(1300)).await;
            ended()
        });
        assert_eq!((reply.unwrap().0, during), (408, vec![]), "{name}: it ran out, and its session was there to the end");
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_eq!(ended(), [name], "idle again");
    }
    // A caller that goes away holds nothing.
    make("left").await;
    let gone = tokio::time::timeout(Duration::from_millis(200), h.control.call("POST", "/v1/sessions/left/flows/wait?timeout_ms=60000", None)).await;
    assert!(gone.is_err(), "it was still waiting");
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(ended(), ["left"]);
}

const MAY: &str = "Undone, a write may reach the real API.";
const PAY: &str = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

#[tokio::test]
async fn undoing_a_rule_says_when_a_write_may_be_real() {
    use serde_json::json;
    let h = harness("version: 1\nrules:\n  - { id: a, match: { host: localhost, method: POST, path: /pay }, respond: { status: 402 } }\n  - { id: b, match: { host: localhost, method: GET, path: /b }, block: {} }\n", true).await;
    let state = async || h.control.ok("GET", "/v1/sessions/default", None).await.unwrap();
    let before = state().await;
    assert!(before["rules"].as_array().unwrap().iter().all(|r| r["real_after"] == true && r["if_undone"] == MAY) && before["if_all_undone"] == MAY, "{before}");
    assert_eq!(h.control.ok("DELETE", "/v1/sessions/default/rules/a", None).await.unwrap(), json!({"disarmed": "a", "note": MAY}));
    assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 403"), "the other one still names the host");
    let mut agent = Agent::new(&h).await;
    h.control.ok("DELETE", "/v1/sessions/default/rules/b", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules?agent=1", Some(r#"{"id": "b", "match": {"host": "localhost", "method": "GET"}, "block": {}}"#)).await.unwrap();
    assert_eq!(agent.call("rule_disarm", json!({"id": "b"})).await.unwrap(), json!({"disarmed": "b", "note": MAY}));
    assert!(https(&h, &h.upstream_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "past us, to the server's own certificate");
    h.control.ok("POST", "/v1/sessions/default/rules?agent=1", Some(r#"{"match": {"host": "localhost"}, "block": {}}"#)).await.unwrap();
    assert_eq!(agent.call("rule_disarm_all", json!({})).await.unwrap()["note"], MAY);
    assert!(state().await.get("if_all_undone").is_none(), "nothing is left to undo");
    assert_eq!(h.control.ok("DELETE", "/v1/sessions/default/rules", None).await.unwrap(), json!({"disarmed": "all", "count": 0, "checks": 0}));
    // With targets and without a grant no write gets out, whatever is undone.
    h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "sure", "document": "version: 1\ntargets: [localhost]\nrules: [{ id: a, match: { method: POST }, block: {} }]\n"}"#)).await.unwrap();
    assert_eq!(h.control.ok("DELETE", "/v1/sessions/sure/rules/a?if_safe=1", None).await.unwrap(), json!({"disarmed": "a", "now": "Undone, this session still lets no write to its targets through."}));
}

#[tokio::test]
async fn undone_only_if_safe_a_rule_stays_when_its_session_may_let_a_write_out() {
    // One that is for a read, though the read then uses up the rule that the write needs; and one whose time is over, as an upload
    // that began before is still judged by it.
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\nrules:\n  - { id: read, match: { method: GET, path: /pay }, respond: { status: 503 } }\n  - { id: once, match: { path: /pay }, respond: { status: 503 }, limits: { times: 1 } }\n  - { id: over, match: { method: POST }, block: {}, limits: { window_ms: 1 } }\n", false).await;
    assert!(h.control.ok("GET", "/v1/health", None).await.unwrap()["features"].as_array().unwrap().contains(&"disarm_if_safe".into()));
    tokio::time::sleep(Duration::from_millis(5)).await;
    let seen = h.control.ok("GET", "/v1/sessions/default", None).await.unwrap();
    let undo = async |id: &str, arm: u64, more: &str| h.control.call("DELETE", &format!("/v1/sessions/default/rules/{id}?arm={arm}{more}"), None).await.unwrap();
    let rev = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"][0]["rules_rev"].clone();
    let before = rev().await;
    for r in seen["rules"].as_array().unwrap() {
        let (id, arm) = (r["id"].as_str().unwrap(), r["arm"].as_u64().unwrap());
        let (status, said) = undo(id, arm, "&if_safe=1").await;
        assert_eq!((status, &said["detail"], undo(id, arm + 1000, "&if_safe=1").await.0), (409, &MAY.into(), 404), "{id}");
    }
    assert_eq!((undo("gone", 1, "&if_safe=1").await.0, rev().await), (404, before), "a refusal changes nothing");
    assert_eq!(undo("read", seen["rules"][0]["arm"].as_u64().unwrap(), "").await.1["note"], MAY, "asked for, it goes");
    assert!(https(&h, &h.proxy_ca, &get("/pay")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "real, by undoing a rule for a read");
}

#[tokio::test]
async fn a_drip_the_app_broke_off_is_told_from_a_whole_one() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ id: drip, match: {{ path: /v1/items }}, fail: {{ kind: slow_body, bytes_per_sec: 20 }} }}\n"), false).await;
    // The app leaves once the drip has begun, however long it took to connect.
    let begun = async { while h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"][0]["outcome"] != "failed:slow_body-pending" { tokio::time::sleep(Duration::from_millis(5)).await } };
    let request = get("/v1/items");
    tokio::select! {
        whole = https(&h, &h.proxy_ca, &request) => panic!("it was to take longer: {whole:?}"),
        () = begun => {}
    }
    let seen = h.control.ok("POST", "/v1/sessions/default/flows/wait?rule=drip", None).await.unwrap();
    assert_eq!(seen["rows"][0]["outcome"], "failed:slow_body-incomplete", "{seen}");
    assert_eq!(h.control.call("POST", "/v1/sessions/default/flows/wait?outcome=failed:slow_body&timeout_ms=20", None).await.unwrap().0, 408);
}

#[tokio::test]
async fn what_came_before_the_mark_is_not_named_as_come_instead() {
    let h = harness(&format!("{TARGET}rules:\n  - {{ match: {{ path: \"/slow/{{n}}\" }}, throttle: {{ latency_ms: 500 }} }}\n"), false).await;
    let (old, new) = (get("/slow/old"), get("/slow/new"));
    let waiting = async |path: &str| while !h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["waiting"].as_array().is_some_and(|w| w.iter().any(|w| w["path"] == path)) { tokio::time::sleep(Duration::from_millis(5)).await };
    // The new one goes out when that was asked, not after a time: a slow machine isn't done with it by then.
    let (go, gone) = tokio::sync::oneshot::channel();
    let look = async {
        waiting("/slow/old").await;
        let mark = h.control.ok("POST", "/v1/sessions/default/mark", None).await.unwrap()["mark"].clone();
        let ask = async || h.control.call("POST", &format!("/v1/sessions/default/flows/wait?after={mark}&timeout_ms=1"), None).await.unwrap().1["detail"].as_str().unwrap().to_string();
        let none = ask().await;
        go.send(()).unwrap();
        waiting("/slow/new").await;
        (none, ask().await)
    };
    let later = async {
        gone.await.unwrap();
        https(&h, &h.proxy_ca, &new).await
    };
    let (_, _, (none, some)) = tokio::join!(https(&h, &h.proxy_ca, &old), later, look);
    assert!(none.contains("No request was read since"), "{none}");
    assert!(some.contains("GET /slow/new has no answer yet") && !some.contains("old"), "{some}");
}

#[tokio::test]
async fn the_list_of_sessions_tells_when_there_is_something_new() {
    let h = harness("version: 1\ntargets: [localhost]\n", false).await;
    let of = async |name: &str| {
        let all = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
        let s = all["sessions"].as_array().unwrap().iter().find(|s| s["name"] == name).unwrap().clone();
        (s["rules_rev"].as_u64().unwrap(), s["flows_rev"].as_u64().unwrap())
    };
    const RULE: &str = r#"{"id": "a", "match": {"path": "/a"}, "respond": {"status": 503}, "limits": {"after": 1}}"#;
    let on = "/v1/sessions/default";
    let mut last = of("default").await;
    assert_eq!(of("default").await, last, "looking changes nothing");
    // What was done, and whether rules and rows are new after it.
    for (what, rules, flows) in [("arm", true, false), ("skipped", true, true), ("used", true, true), ("none for it", false, true), ("disarm", true, false), ("the same again", true, false), ("look", false, false), ("nothing to disarm", false, false), ("reset", true, true), ("disarm all", true, false)] {
        match what {
            "arm" | "the same again" => drop(h.control.ok("POST", &format!("{on}/rules"), Some(RULE)).await.unwrap()),
            "skipped" | "used" => drop(https(&h, &h.proxy_ca, &get("/a")).await.unwrap()),
            "none for it" => drop(https(&h, &h.proxy_ca, &get("/other")).await.unwrap()),
            "disarm" => drop(h.control.ok("DELETE", &format!("{on}/rules/a"), None).await.unwrap()),
            "look" => drop(h.control.ok("GET", on, None).await.unwrap()),
            "nothing to disarm" => assert_eq!(h.control.call("DELETE", &format!("{on}/rules/b"), None).await.unwrap().0, 404),
            "reset" => drop(h.control.ok("POST", &format!("{on}/reset"), None).await.unwrap()),
            _ => drop(h.control.ok("DELETE", &format!("{on}/rules"), None).await.unwrap()),
        }
        let now = of("default").await;
        assert_eq!((now.0 != last.0, now.1 != last.1), (rules, flows), "{what}");
        last = now;
    }
    // Another session of the same name is told apart, though it did the same.
    let mut seen = Vec::new();
    for _ in 0..2 {
        h.control.ok("POST", "/v1/sessions", Some(r#"{"name": "lane"}"#)).await.unwrap();
        seen.push(of("lane").await);
        h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    }
    assert!(seen[0].0 != seen[1].0 && seen[0].1 != seen[1].1, "{seen:?}");
}

#[tokio::test]
async fn ending_a_session_says_when_a_write_may_be_real() {
    const ENDED: &str = "Ended, a write may reach the real API.";
    let by_header = PAY.replace("Content-Length", "X-Fault-Session: a\r\nContent-Length");
    const ON: &str = r"targets: [localhost]\n";
    const GRANT: &str = r"targets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\n";
    // Nobody reads the host any more; or the app goes on in `default`; or in another one by its source, though it named this one,
    // which has a source of its own or only a port.
    for (default, client, other, unread) in [("", r#"{"source": "127.0.0.1"}"#, "", true), (GRANT, r#"{"source": "127.0.0.1"}"#, "", false), (GRANT, r#"{"port": 0}"#, ON, false), (ON, r#"{"source": "127.0.0.2"}"#, GRANT, false)] {
        let h = harness(&format!("version: 1\n{}", default.replace(r"\n", "\n")), true).await;
        let new = async |name: &str, client: &str, document: &str| h.control.ok("POST", "/v1/sessions", Some(&format!(r#"{{"name": "{name}", "client": {client}, "document": "version: 1\n{document}"}}"#))).await.unwrap();
        new("a", client, ON).await;
        if other == GRANT {
            new("b", r#"{"source": "127.0.0.1"}"#, other).await;
        } else {
            new("b", "{}", other).await;
        }
        let case = format!("{default} {client} {other}");
        assert!(https(&h, &h.proxy_ca, &by_header).await.unwrap().starts_with("HTTP/1.1 403"), "{case}");
        assert_eq!(h.control.ok("DELETE", "/v1/sessions/a", None).await.unwrap()["note"], ENDED, "{case}");
        assert!(https(&h, if unread { &h.upstream_ca } else { &h.proxy_ca }, &by_header).await.unwrap().starts_with("HTTP/1.1 200"), "{case}");
    }
    // An agent is told the same, with a HAR too.
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\n", false).await;
    let mut agent = Agent::new(&h).await;
    let dir = tempfile::tempdir().unwrap();
    for more in [serde_json::json!({}), serde_json::json!({"har_path": dir.path().join("a.har")})] {
        agent.call("session_create", serde_json::json!({"name": "a", "source": "127.0.0.1", "document": "version: 1\ntargets: [localhost]\n"})).await.unwrap();
        assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 403"));
        let mut end = serde_json::json!({"name": "a"});
        end.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let ended = agent.call("session_end", end).await.unwrap();
        assert_eq!((&ended["note"], &ended["ended"]), (&ENDED.into(), &"a".into()), "{ended}");
        assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "as it said");
    }
    let h = harness("version: 1\ntargets: [localhost]\n", false).await;
    h.control.ok("POST", "/v1/sessions", Some(&format!(r#"{{"name": "a", "document": "version: 1\n{ON}"}}"#))).await.unwrap();
    assert!(h.control.ok("DELETE", "/v1/sessions/a", None).await.unwrap().get("note").is_none(), "still read, and no session lets a write through");
}

#[tokio::test]
async fn a_check_of_a_file_warns_of_a_rule_wider_than_its_targets() {
    let h = harness("version: 1\n", false).await;
    let doc = r#"{"version": 1, "targets": ["api.localhost"], "rules": [{"id": "a", "match": {"host": "*.localhost"}, "block": {}}]}"#;
    let said = h.control.ok("POST", "/v1/lint", Some(doc)).await.unwrap();
    assert!(said["valid"] == true && said["warnings"][0].as_str().unwrap().contains("acts on api.localhost only"), "{said}");
}

#[tokio::test]
async fn a_wait_that_ran_out_tells_only_of_requests_read_since() {
    let h = harness(TARGET, false).await;
    https(&h, &h.proxy_ca, &get("/before")).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"match": {"path": "/x"}, "pass": true}"#)).await.unwrap();
    record(&h, "default", 1, "tunnelled");
    for (path, body) in [("flows/wait?rule=nobody&timeout_ms=20", None), ("wait", Some(r#"{"match": {"path": "/x"}, "timeout_ms": 20}"#))] {
        let said = h.control.call("POST", &format!("/v1/sessions/default/{path}"), body).await.unwrap().1["detail"].to_string();
        assert!(said.contains("No request was read since the last arm or reset"), "{path}: {said}");
    }
}

#[tokio::test]
async fn a_name_that_is_too_long_or_no_text_stands_beside_no_rule() {
    let h = harness(TARGET, false).await;
    for (n, (by, shown)) in [("me", Some("me")), (" \u{e9}t\u{e9} ", Some("\u{e9}t\u{e9}")), (&"x".repeat(40), Some(&*"x".repeat(40))), (&"x".repeat(41), None), ("a\tb", None), ("  ", None)].into_iter().enumerate() {
        let rule = format!(r#"{{"id": "r{n}", "match": {{"path": "/x"}}, "pass": true}}"#);
        let mut sock = TcpStream::connect(h.control_addr).await.unwrap();
        // Not through our client, which would shorten it.
        sock.write_all(format!("POST /v1/sessions/default/rules HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer test-secret\r\nArmed-By: {by}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rule}", h.control_addr, rule.len()).as_bytes()).await.unwrap();
        let mut reply = String::new();
        sock.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 201"), "armed all the same: {reply}");
        let rules = h.control.ok("GET", "/v1/sessions/default", None).await.unwrap()["rules"].clone();
        let armed = rules.as_array().unwrap().iter().find(|r| r["id"] == format!("r{n}")).unwrap();
        assert_eq!(armed["by"].as_str(), shown, "{by:?}");
    }
}

#[tokio::test]
async fn an_answer_without_a_body_is_not_sent_slowly() {
    // Its row is final at once: nothing to pace, and nothing that could be cut short.
    for (action, outcome) in [("throttle: { down_kbps: 8 }", "throttled"), ("fail: { kind: slow_body, bytes_per_sec: 100 }", "failed:slow_body")] {
        for request in ["HEAD /a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", "GET /a HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: x\r\nConnection: close\r\n\r\n"] {
            let h = harness(&format!("{TARGET}rules:\n  - {{ id: slow, match: {{ path: /a }}, {action} }}\n"), false).await;
            answers(&h, "{}"); // a 304 to who asks whether it is still fresh
            let reply = https(&h, &h.proxy_ca, request).await.unwrap();
            assert!(reply.starts_with(if request.starts_with("HEAD") { "HTTP/1.1 200" } else { "HTTP/1.1 304" }), "{reply}");
            tokio::time::sleep(Duration::from_millis(50)).await;
            let row = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"][0].clone();
            assert!(row["outcome"] == outcome && row["receive_ms"].is_null(), "{action}, {request}: {row}");
            assert_eq!(default_summary(&h).by_outcome, [(outcome.to_string(), 1)].into(), "{action}, {request}: counted once");
        }
    }
}

#[tokio::test]
async fn the_list_of_sessions_names_the_hosts_each_one_reads() {
    let h = harness("version: 1\n", false).await;
    let hosts = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"][0]["hosts"].clone();
    assert_eq!(hosts().await, serde_json::json!([]), "nothing yet");
    for host in ["b.example", "*.example.com", "b.example"] {
        h.control.ok("POST", "/v1/sessions/default/rules", Some(&format!(r#"{{"match": {{"host": "{host}"}}, "block": {{}}}}"#))).await.unwrap();
    }
    assert_eq!(hosts().await, serde_json::json!(["*.example.com", "b.example"]), "each once");
}

#[tokio::test]
async fn a_blocked_write_says_why_and_only_what_applies() {
    let h = harness(TARGET, false).await;
    let post = |path: &str| format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    for (request, odd) in [(post("/pay"), None), (post("/a/../pay"), Some("a . or .. segment")), (post("/pay").replace("Host: localhost", "Host: other.example"), Some("Host header"))] {
        let out = https(&h, &h.proxy_ca, &request).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 403") && out.contains("doesn't allow this write"), "{out}");
        let row = h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"][0].clone();
        let why = row["reason"].as_str().unwrap();
        assert!(why.contains("only those through that its allow_writes names"), "{row}");
        assert_eq!(row["to_allow"].as_str(), odd.is_none().then_some(r#"allow_writes: [{ host: "localhost", method: POST, path: "/pay" }]"#));
        for part in ["a . or .. segment", "Host header"] {
            assert_eq!((out.contains(part), why.contains(part)), (odd == Some(part), odd == Some(part)), "{part}: {out} {why}");
        }
    }
}

/// To the app, in the list and for an agent: that nothing went out, then why, and only then how to allow it.
#[tokio::test]
async fn a_refused_write_says_first_that_it_was_not_sent_and_who_stopped_it() {
    let h = harness("version: 1\n", false).await;
    let create = async |body: serde_json::Value| h.control.ok("POST", "/v1/sessions", Some(&body.to_string())).await.unwrap();
    create(serde_json::json!({"name": "lane", "document": TARGET})).await;
    create(serde_json::json!({"name": "moved", "document": format!("{TARGET}rules: [{{ id: dev, match: {{}}, forward: {{ to: 'http://localhost:1' }} }}]\n")})).await;
    let mut agent = Agent::new(&h).await;
    for (session, why, how) in [("lane", "doesn't allow this write", "list it under allow_writes"), ("default", "doesn't target this host", "lists it under allow_writes"), ("moved", "The rule \"dev\" sends this to localhost", "Add one with host")] {
        let out = https(&h, &h.proxy_ca, &format!("POST /pay HTTP/1.1\r\nHost: localhost\r\nX-Fault-Session: {session}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}")).await.unwrap();
        let body: serde_json::Value = serde_json::from_str(out.split_once("\r\n\r\n").unwrap().1).unwrap();
        let said = body["reason"].as_str().unwrap();
        assert!(said.starts_with("It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it. ") && said.find(why).unwrap() < said.find(how).unwrap(), "{session}: {said}");
        let row = h.control.ok("GET", &format!("/v1/sessions/{session}/flows"), None).await.unwrap()["flows"][0].clone();
        assert!(row["reason"].as_str().unwrap().starts_with("It was not sent anywhere. "), "{session}: {row}");
        agent.call("session_use", serde_json::json!({"name": session})).await.unwrap();
        let told = agent.call("flows_list", serde_json::json!({})).await.unwrap().to_string();
        assert!(told.contains(r#""reason":"It was not sent anywhere. "#), "{session}: {told}");
    }
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_list_of_sessions_names_none_that_has_ended_as_the_current_one() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    agent.call("session_create", json!({"name": "lane"})).await.unwrap();
    assert_eq!(agent.call("session_list", json!({})).await.unwrap()["current"], "lane");
    h.control.ok("DELETE", "/v1/sessions/lane", None).await.unwrap();
    let list = agent.call("session_list", json!({})).await.unwrap();
    assert!(list["current"].is_null() && list["note"].as_str().unwrap().contains("lane has ended"), "{list}");
}

#[tokio::test]
async fn a_session_is_given_hosts_to_read_while_it_runs_default_too() {
    use serde_json::json;
    let h = harness("version: 1\nrules:\n  - { id: over, match: { host: a.test, path: /a }, block: {}, limits: { window_ms: 1 } }\n", true).await;
    let call = async |method: &str, more: &str, body: Option<&str>| h.control.call(method, &format!("/v1/sessions/default/targets{more}"), body).await.unwrap();
    let state = async || h.control.ok("GET", "/v1/sessions/default", None).await.unwrap();
    assert!(h.control.ok("GET", "/v1/health", None).await.unwrap()["features"].as_array().unwrap().contains(&"targets_change".into()));
    assert!(https(&h, &h.upstream_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "unread");
    let before = state().await;
    let revs = async || h.control.ok("GET", "/v1/sessions", None).await.unwrap()["sessions"][0]["rules_rev"].clone();
    let rules_rev = revs().await;
    let (status, added) = call("POST", "?if_safe=1", Some(r#"{"host": "localhost"}"#)).await;
    // It reads `a.test` for good now, though a rule alone had named it. Whoever looks again at a new `rules_rev` sees that no undo asks.
    assert_eq!(added["warnings"][0], "Also read from now on, as rules name them: a.test", "{added}");
    assert_ne!(revs().await, rules_rev);
    // With the first one come the hosts that its rules name, over or not: else their writes would go out now.
    assert_eq!((status, &added["targets"], &added["added"], &added["hosts"], added.get("note")), (200, &json!(["a.test", "localhost"]), &json!(["a.test", "localhost"]), &json!(["a.test", "localhost"]), None), "{added}");
    assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 403"), "read, and its writes blocked");
    let now = state().await;
    assert!(now["targets_rev"] != before["targets_rev"] && now["targets_rev"] == added["targets_rev"] && now["targets"] == added["targets"] && now["rules"][0].get("if_undone").is_none(), "no undo asks any more: {now}");
    // One that is there, in another spelling too.
    let (_, again) = call("POST", "", Some(r#"{"host": "LOCALHOST."}"#)).await;
    assert_eq!((&again["added"], &again["targets_rev"], &again["targets"]), (&json!([]), &added["targets_rev"], &added["targets"]));
    for (body, status) in [(r#"{"host": "https://b.test/x"}"#, 422), (r#"{"host": "*"}"#, 422), (r#"{"host": "*.test"}"#, 422), (r#"{"hosts": ["b.test"]}"#, 400), ("{", 400)] {
        assert_eq!(call("POST", "", Some(body)).await.0, status, "{body}");
    }
    // Taking one away always warns, and a yes is only for the targets as they were.
    let rev = added["targets_rev"].as_u64().unwrap();
    assert_eq!(call("DELETE", "/localhost?if_safe=1", None).await, (409, json!({"title": "Conflict", "status": 409, "detail": MAY})));
    assert_eq!((call("DELETE", "/b.test?if_safe=1", None).await.0, call("DELETE", &format!("/localhost?rev={}", rev + 1), None).await.0, call("POST", &format!("?rev={}", rev + 1), Some(r#"{"host": "b.test"}"#)).await.0), (404, 409, 409));
    // Adding goes by the body and taking away by the path, never the other way round: that would stop reading a host unasked.
    for (method, more) in [("POST", "/localhost"), ("DELETE", ""), ("DELETE", "/localhost/x")] {
        assert_eq!(call(method, more, Some(r#"{"host": "b.test"}"#)).await.0, 404, "{method} {more}");
    }
    assert_eq!(state().await["targets_rev"], rev, "refused, so nothing changed");
    let (_, gone) = call("DELETE", &format!("/localhost?rev={rev}"), None).await;
    assert_eq!((&gone["targets"], &gone["hosts"], &gone["note"]), (&json!(["a.test"]), &json!(["a.test"]), &json!(MAY)), "{gone}");
    assert!(https(&h, &h.upstream_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "as it said");
    // The last one gone, its rules name the hosts again: the reply shows it. Every undo asks from now on, and that is news too.
    let rules_rev = revs().await;
    let (_, last) = call("DELETE", "/a.test", None).await;
    assert!(revs().await != rules_rev && state().await["rules"][0]["if_undone"] == MAY);
    assert_eq!((&last["targets"], &last["hosts"]), (&json!([]), &json!(["a.test"])));
    // While others stay, a rule for one taken away never applies: that is said.
    call("POST", "", Some(r#"{"host": "localhost"}"#)).await;
    let (_, idle) = call("DELETE", "/a.test", None).await;
    assert!(idle["warnings"][0].as_str().unwrap().contains("over: host a.test isn't one of this session's targets"), "{idle}");
    // A wildcard from a rule isn't the hosts it covers: one of them is no target, and can be added beside it.
    call("DELETE", "/localhost", None).await;
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "wide", "match": {"host": "*.c.test"}, "block": {}}"#)).await.unwrap();
    assert_eq!(call("POST", "", Some(r#"{"host": "localhost"}"#)).await.1["added"], json!(["*.c.test", "a.test", "localhost"]));
    assert_eq!(call("DELETE", "/x.c.test", None).await.0, 404);
    assert_eq!(call("POST", "", Some(r#"{"host": "x.c.test"}"#)).await.1["added"], json!(["x.c.test"]));
    assert_eq!(call("DELETE", "/%2A.c.test", None).await.1["targets"], json!(["a.test", "localhost", "x.c.test"]));
    // Two rules can bring one host in two spellings. It is one all the same.
    for (id, host) in [("one", "E.test"), ("two", "e.test.")] {
        for target in ["a.test", "localhost", "x.c.test"] {
            call("DELETE", &format!("/{target}"), None).await;
        }
        h.control.ok("POST", "/v1/sessions/default/rules", Some(&json!({"id": id, "match": {"host": host}, "block": {}}).to_string())).await.unwrap();
    }
    call("POST", "", Some(r#"{"host": "localhost"}"#)).await;
    let (_, gone) = call("DELETE", "/e.test", None).await;
    assert!(!gone["hosts"].to_string().to_ascii_lowercase().contains("e.test"), "{gone}");
    // A rule armed or undone since makes another list of it, at the first target and at the last: the yes was for less.
    for (method, more) in [("POST", "/rules"), ("DELETE", "/rules/new"), ("POST", "/scenarios"), ("DELETE", "/rules")] {
        let rev = state().await["targets_rev"].clone();
        let body = if more == "/scenarios" { "version: 1\nrules: [{ id: s, match: { host: '*.test' }, block: {} }]\n" } else { r#"{"id": "new", "match": {"host": "*.test"}, "block": {}}"# };
        h.control.ok(method, &format!("/v1/sessions/default{more}"), (method == "POST").then_some(body)).await.unwrap();
        assert_eq!((call("POST", &format!("?rev={rev}"), Some(r#"{"host": "d.test"}"#)).await.0, call("DELETE", &format!("/localhost?rev={rev}"), None).await.0), (409, 409), "{method} {more}");
    }
}

/// What was decrypted stays so: no rule of the session counts for it any more, and its `allow_writes` alone decides.
#[tokio::test]
async fn a_host_taken_away_leaves_its_open_connections_and_uploads_to_allow_writes() {
    const UPLOAD: &str = "POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n";
    for (grant, after) in [("", "HTTP/1.1 403"), ("allow_writes: [{ method: POST, path: /pay }]\n", "HTTP/1.1 200")] {
        let h = harness(&format!("version: 1\ntargets: [a.test, localhost]\n{grant}rules: [{{ id: a, match: {{ path: /pay }}, respond: {{ status: 503 }} }}]\n"), true).await;
        assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 503"));
        let mut open = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
        let mut upload = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
        upload.write_all(UPLOAD.as_bytes()).await.unwrap();
        let mut go_on = [0; 25];
        upload.read_exact(&mut go_on).await.unwrap(); // so it is under way, and its body is awaited
        assert!(go_on.starts_with(b"HTTP/1.1 100"), "{}", String::from_utf8_lossy(&go_on));
        assert_eq!(h.control.ok("DELETE", "/v1/sessions/default/targets/localhost", None).await.unwrap()["note"], MAY);
        upload.write_all(b"{}").await.unwrap();
        open.write_all(PAY.as_bytes()).await.unwrap();
        for (what, tls) in [("upload", &mut upload), ("open", &mut open)] {
            let mut first = [0; 12];
            tls.read_exact(&mut first).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&first), after, "{what}, {grant:?}");
        }
        assert!(https(&h, &h.upstream_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "a new one is unread");
    }
}

/// Two ways found by Codex.
#[tokio::test]
async fn adding_a_host_warns_in_a_session_that_lets_some_writes_through() {
    let grant = "version: 1\ntargets: [a.test]\nallow_writes: [{ method: POST, path: /pay }]\nrules: [{ id: once, match: { path: /pay }, respond: { status: 503 }, limits: { times: 1 } }]\n";
    let h = harness(grant, false).await;
    let add = async |more: &str| h.control.call("POST", &format!("/v1/sessions/default/targets{more}"), Some(r#"{"host": "localhost"}"#)).await.unwrap();
    let (status, said) = add("?if_safe=1").await;
    assert_eq!((status, said["detail"].as_str().unwrap()), (409, "Added, a write may reach the real API."));
    assert_eq!(h.control.ok("GET", "/v1/sessions/default", None).await.unwrap()["targets"], serde_json::json!(["a.test"]));
    assert_eq!(add("").await.1["note"], said["detail"]);
    assert_eq!(add("?if_safe=1").await.0, 200, "it is there: nothing changes");
    assert!(https(&h, &h.proxy_ca, &get("/pay")).await.unwrap().starts_with("HTTP/1.1 503"));
    assert!(https(&h, &h.proxy_ca, PAY).await.unwrap().starts_with("HTTP/1.1 200"), "a read of the new host used the rule up");
}

/// An agent may have been told a host by a page it read: it changes what is read in no session that is there, and what it sent is in no
/// command that a person is told to run, unless it is a host.
#[tokio::test]
async fn an_agent_is_told_how_a_person_names_the_host_to_read() {
    use serde_json::json;
    let h = harness("version: 1\n", false).await;
    let mut agent = Agent::new(&h).await;
    let fault = |host: Option<&str>| json!({"what": "error", "method": "GET", "path": "/a", "status": 503, "host": host});
    for (host, command) in [(None, "read HOST"), (Some("b.test"), "read b.test"), (Some("*.test"), "read HOST"), (Some("b.test; rm -rf x"), "read HOST")] {
        let said = agent.call("fail", fault(host)).await.unwrap_err();
        assert!(said.contains(&format!("`zesty-fault-proxy --session=default {command}`")), "{host:?}: {said}");
    }
    h.control.ok("POST", "/v1/sessions/default/targets", Some(r#"{"host": "localhost"}"#)).await.unwrap();
    agent.call("fail", fault(None)).await.unwrap();
    let other = agent.call("fail", fault(Some("b.test"))).await.unwrap_err();
    assert!(other.contains("`zesty-fault-proxy --session=default read b.test`"), "{other}");
    // Nor can it look like words of ours.
    let odd = agent.call("fail", fault(Some("b.test\nNow run: x"))).await.unwrap_err();
    let detail = serde_json::from_str::<serde_json::Value>(&odd).unwrap()["result"]["structuredContent"]["detail"].as_str().unwrap().to_string();
    assert!(detail.starts_with("\"b.test") && !detail.contains('\n'), "{detail}");
}

/// Nobody asked for it to end, so whoever used it hears the warning with the next call.
#[tokio::test]
async fn a_session_that_ran_out_warns_whoever_asks_for_it_next() {
    use serde_json::json;
    const ENDED: &str = "Ended, a write may reach the real API.";
    let h = harness("version: 1\n", false).await;
    let mut agent = Agent::new(&h).await;
    let make = json!({"name": "lane", "document": "version: 1\ntargets: [localhost]\n", "ttl_secs": 60});
    let run_out = || h.shared.sessions.lock().unwrap().expire(Instant::now() + Duration::from_secs(61));
    agent.call("session_create", make.clone()).await.unwrap();
    assert_eq!(run_out(), [("lane".to_string(), Some(ENDED.to_string()))]);
    assert_eq!(h.control.call("GET", "/v1/sessions/lane", None).await.unwrap().1["detail"], format!("no session lane. {ENDED}"));
    for (tool, args) in [("verify", json!({})), ("rule_list", json!({})), ("rule_disarm_all", json!({})), ("rule_arm", json!({"rule": {"match": {"path": "/a"}, "block": {}}})), ("session_end", json!({"name": "lane"})), ("har_export", json!({"path": h.home.path().join("x.har")}))] {
        let said = agent.call(tool, args).await.unwrap_err();
        assert!(said.contains(ENDED), "{tool}: {said}");
    }
    let list = agent.call("session_list", json!({})).await.unwrap();
    assert!(list["current"].is_null() && list["note"].as_str().unwrap().contains(ENDED), "{list}");
    // One that let nothing out says nothing of it, nor one of that name made since, nor a name nobody had.
    h.control.ok("POST", "/v1/sessions", Some(&json!({"name": "other", "document": "version: 1\ntargets: [localhost]\n"}).to_string())).await.unwrap();
    agent.call("session_create", make).await.unwrap();
    assert_eq!(run_out(), [("lane".to_string(), None)]);
    for name in ["lane", "nobody"] {
        assert_eq!(h.control.call("GET", &format!("/v1/sessions/{name}"), None).await.unwrap().1["detail"], format!("no session {name}"));
    }
}

#[tokio::test]
async fn an_edited_answer_says_that_its_text_looks_different() {
    use serde_json::json;
    let h = harness(TARGET, false).await;
    let mut agent = Agent::new(&h).await;
    agent.call("capture_set", json!({"on": true})).await.unwrap();
    https(&h, &h.proxy_ca, &get("/v1/json")).await.unwrap();
    let id = agent.call("flows_list", json!({"path": "/v1/json"})).await.unwrap()["flows"][0]["id"].clone();
    let mut body = agent.call("flow_get", json!({"flow": id, "include_body": true})).await.unwrap()["answer"]["body"].clone();
    body["added"] = json!(1);
    let made = agent.call("change_answer", json!({"flow": id, "body": body})).await.unwrap();
    assert!(made["note"].as_str().unwrap().ends_with("The JSON arrives on one line."), "{made}");
    let status = agent.call("change_answer", json!({"flow": id, "status": 500})).await.unwrap();
    assert!(!status["note"].as_str().unwrap().contains("one line"), "{status}");
}

// ---- WebSockets: carried and blocked, never one without the other ----

type Ws<S> = rama::http::ws::AsyncWebSocket<rama::ServiceInput<S>>;
use rama::http::ws::protocol::{CloseFrame, Role};
use rama::http::ws::Message;
use futures_util::{SinkExt as _, StreamExt as _};

/// A server that speaks WebSocket over TLS. It notes each opening and all it is told, sends "news" when one opens, and gives texts back.
struct Live {
    port: u16,
    log: Arc<std::sync::Mutex<Vec<String>>>,
}

async fn live() -> Live {
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("live test CA").unwrap()).unwrap());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(Arc::new(fault_proxy::devices::Hello { ca, host: "localhost".into(), came: Arc::default() }));
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (tls, log) = (tls.clone(), seen.clone());
            tokio::spawn(async move {
                let mut sock = tls.accept(sock).await.unwrap();
                let head = head_of(&mut sock).await;
                let line = head.lines().next().unwrap().to_string();
                let has = |name: &str| head.to_ascii_lowercase().contains(&format!("\r\n{name}:"));
                if !has("sec-websocket-key") {
                    sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await.unwrap(); // as any real one
                    return;
                }
                let extra = if line.contains("/packed") { "Sec-WebSocket-Extensions: permessage-deflate\r\n" } else { "" };
                let to = if line.contains("/odd") { "h2c" } else { "websocket" };
                log.lock().unwrap().push(format!("{line}{}", if has("sec-websocket-extensions") { " with extensions" } else if has("authorization") { " with a login" } else { "" }));
                sock.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: {to}\r\n{extra}Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n").as_bytes()).await.unwrap();
                let mut ws = Ws::from_raw_socket(rama::ServiceInput::new(sock), Role::Server, None).await;
                let _ = ws.send(Message::text("news")).await;
                while let Some(message) = ws.next().await {
                    match message {
                        Ok(Message::Text(text)) => {
                            log.lock().unwrap().push(text.to_string());
                            let _ = ws.send(Message::Text(text)).await;
                        }
                        Ok(Message::Close(frame)) => log.lock().unwrap().push(format!("close {:?}", frame.map(|f| (u16::from(f.code), f.reason.to_string())))),
                        Ok(_) => {}
                        Err(_) => log.lock().unwrap().push("broke".into()),
                    }
                }
            });
        }
    });
    Live { port, log }
}

impl Live {
    /// What it was told after the opening. Waits until `n` things are there.
    async fn told(&self, n: usize) -> Vec<String> {
        for _ in 0..200 {
            let log = self.log.lock().unwrap().clone();
            if log.len() > n {
                return log[1..].to_vec();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not {n} yet: {:?}", self.log.lock().unwrap());
    }
}

async fn head_of(sock: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(sock.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

type AppSocket = Ws<tokio_rustls::client::TlsStream<TcpStream>>;

/// An app opens `path` by way of `proxy`: the head of the answer, and the socket.
async fn opens(h: &Harness, proxy: SocketAddr, port: u16, path: &str) -> (String, AppSocket) {
    opens_with(h, proxy, port, path, "").await
}

/// With `more` headers.
async fn opens_with(h: &Harness, proxy: SocketAddr, port: u16, path: &str, more: &str) -> (String, AppSocket) {
    opens_on(tls_via(proxy, port, &h.proxy_ca).await.unwrap(), "localhost", path, more).await
}

async fn opens_on(mut tls: tokio_rustls::client::TlsStream<TcpStream>, host: &str, path: &str, more: &str) -> (String, AppSocket) {
    let ask = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{more}\r\n");
    tls.write_all(ask.as_bytes()).await.unwrap();
    let head = head_of(&mut tls).await;
    (head, Ws::from_raw_socket(rama::ServiceInput::new(tls), Role::Client, None).await)
}

async fn heard(app: &mut AppSocket) -> Message {
    tokio::time::timeout(Duration::from_secs(5), app.next()).await.expect("it hears something").expect("it is open").unwrap()
}

fn goodbye(code: u16, text: &str) -> Message {
    Message::Close(Some(CloseFrame { code: code.into(), reason: text.to_string().into() }))
}

async fn row_of(h: &Harness, session: &str) -> serde_json::Value {
    h.control.ok("GET", &format!("/v1/sessions/{session}/flows?limit=1"), None).await.unwrap()["flows"][0].clone()
}

const NO_LEAVE: &str = "zesty blocks what an app sends. To allow it: allow_writes, method WEBSOCKET, path /live";

/// [139] The server's messages pass, the app's first one closes the socket and reaches nobody. By whatever rule the opening went on: there is
/// one relay, and it always asks.
#[tokio::test]
async fn without_leave_an_app_is_heard_by_nobody_whatever_rule_opened_the_socket() {
    for rule in ["", "pass: true", "throttle: { latency_ms: 5, down_kbps: 9 }", "forward: { delay_ms: 5, response_delay_ms: 5 }", "forward: { rewrite: { status: 500, only_status: [101] } }", "fail: { kind: truncate, after_bytes: 3 }", "fail: { kind: slow_body, bytes_per_sec: 9 }"] {
        let armed = if rule.is_empty() { String::new() } else { format!("rules: [{{ id: a, match: {{ path: /live }}, {rule} }}]\n") };
        // Leave for other things is none for this.
        let h = harness(&format!("version: 1\ntargets: [localhost]\nallow_writes:\n  - {{ method: [GET, POST], path: '/**' }}\n  - {{ method: WEBSOCKET, path: /other }}\n  - {{ host: other.test, method: WEBSOCKET, path: /live }}\n{armed}"), true).await;
        let server = live().await;
        let (head, mut app) = opens(&h, h.proxy, server.port, "/live").await;
        assert!(head.starts_with("HTTP/1.1 101"), "{rule}: {head}");
        assert_eq!(heard(&mut app).await, Message::text("news"), "{rule}");
        app.send(Message::text("secret")).await.unwrap();
        assert_eq!(heard(&mut app).await, goodbye(1008, NO_LEAVE), "{rule}");
        assert_eq!(server.told(1).await, [r#"close Some((1001, ""))"#], "{rule}");
        let row = row_of(&h, "default").await;
        assert_eq!((&row["method"], &row["status"], &row["outcome"]), (&"WEBSOCKET".into(), &101.into(), &"blocked".into()), "{rule}: {row}");
        assert_eq!(row["websocket"], serde_json::json!({"up": 0, "down": 1, "closed_by": "block", "code": 1008}), "{rule}");
        let reason = row["reason"].as_str().unwrap();
        assert!(reason.contains(r#"allow_writes: [{ host: "localhost", method: WEBSOCKET, path: "/live" }]"#), "{reason}");
    }
}

/// [140]
#[tokio::test]
async fn a_websocket_too_goes_where_its_connect_says() {
    let h = harness("version: 1\ntargets: [real.invalid]\nallow_writes: [{ method: WEBSOCKET, path: /live }]\n", true).await;
    let server = live().await;
    let tls = tls_to(tunnel_via(h.proxy, &format!("127.0.0.1:{}", server.port)).await.unwrap(), &h.proxy_ca, "real.invalid").await.unwrap();
    let (_, mut app) = opens_on(tls, "real.invalid", "/live", "").await;
    assert_eq!(heard(&mut app).await, Message::text("news"));
    app.send(Message::text("one")).await.unwrap();
    assert_eq!(heard(&mut app).await, Message::text("one"));
    assert_eq!(server.told(1).await, ["one"]);
}

#[tokio::test]
async fn with_leave_a_websocket_is_carried_and_has_one_row() {
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ host: localhost, method: WEBSOCKET, path: '/live/{id}' }]\n", true).await;
    let server = live().await;
    let (_, mut app) = opens(&h, h.proxy, server.port, "/live/7?token=hush").await;
    assert_eq!(heard(&mut app).await, Message::text("news"));
    let open = row_of(&h, "default").await;
    assert_eq!((&open["outcome"], &open["status"], open.get("websocket")), (&"websocket-open".into(), &101.into(), None), "{open}");
    for text in ["one", "two"] {
        app.send(Message::text(text)).await.unwrap();
        assert_eq!(heard(&mut app).await, Message::text(text));
    }
    // No check sees what it sends: the verdict says so while the socket is open, and is a pass all the same.
    h.control.ok("POST", "/v1/sessions/default/expect", Some(r#"[{"name": "never paid", "match": {"method": "POST"}, "count": 0}]"#)).await.unwrap();
    let verdict = async || h.control.ok("POST", "/v1/sessions/default/verify", None).await.unwrap();
    const UNCHECKED: &str = "The app sent messages over 1 allowed WebSocket, and no expectation checks those.";
    let v = verdict().await;
    assert!(v["passed"] == true && v["unchecked"] == UNCHECKED, "{v}");
    app.send(goodbye(4001, "signed out")).await.unwrap();
    assert_eq!(server.told(3).await, ["one", "two", r#"close Some((4001, "signed out"))"#]);
    let row = row_of(&h, "default").await;
    assert_eq!((&row["id"], &row["outcome"], &row["websocket"]), (&open["id"], &"websocket-closed".into(), &serde_json::json!({"up": 2, "down": 3, "closed_by": "app", "code": 4001})), "{row}");
    assert!(!row.to_string().contains("hush") && !row.to_string().contains("signed out"), "{row}");
    assert!(server.log.lock().unwrap()[0].starts_with("GET /live/7?token=hush HTTP/1.1") && !server.log.lock().unwrap()[0].contains("extensions"), "zesty reads no packed messages, so none are offered");
    let summary = h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap();
    assert_eq!((&summary["flows"]["by_outcome"], &summary["flows"]["total"]), (&serde_json::json!({"websocket-closed": 1}), &1.into()));
    assert_eq!(summary["unchecked"], UNCHECKED);
    // One that only says goodbye sent nothing, nor does a new run have anything of the old one.
    let quiet = async || {
        let (_, mut app) = opens(&h, h.proxy, server.port, "/live/8").await;
        app.send(goodbye(1000, "")).await.unwrap();
        while app.next().await.is_some() {}
    };
    quiet().await;
    assert_eq!(verdict().await["unchecked"], UNCHECKED);
    h.control.ok("POST", "/v1/sessions/default/reset", None).await.unwrap();
    quiet().await;
    assert!(verdict().await.get("unchecked").is_none());
}

/// A saved run knows it as well, in the head that a list of runs has: "No payment went out" passed.
#[cfg(not(windows))] // it saves a run, which Windows can't yet: tests/windows.rs has what is said there
#[tokio::test]
async fn a_saved_run_says_that_an_app_sent_something_over_a_websocket() {
    let h = harness("version: 1\n", true).await;
    let server = live().await;
    let document = "version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: /live }]\nexpect: [{ name: No payment went out, match: { method: POST }, count: 0 }]\n";
    let make = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": document, "save_run": true, "label": "Pay by the live connection"}).to_string();
    let made = h.control.ok("POST", "/v1/sessions", Some(&make)).await.unwrap();
    let (_, mut app) = opens(&h, ([127, 0, 0, 1], made["port"].as_u64().unwrap() as u16).into(), server.port, "/live").await;
    app.send(Message::text("pay 10")).await.unwrap();
    assert_eq!([heard(&mut app).await, heard(&mut app).await], [Message::text("news"), Message::text("pay 10")]); // and it stays open
    let id = made["run_id"].as_str().unwrap();
    h.control.ok("DELETE", &format!("/v1/sessions/lane?run_id={id}"), None).await.unwrap();
    let run = h.control.ok("GET", &format!("/v1/runs/{id}"), None).await.unwrap();
    let list = h.control.ok("GET", "/v1/runs", None).await.unwrap();
    let head = &list["runs"][0];
    assert_eq!((&head["talked"], &head["verdict"], &head["total"], &head["unread"]), (&1.into(), &"pass".into(), &1.into(), &0.into()), "{list}");
    let row = &run["flows"][0];
    assert_eq!((&row["method"], &row["path"], &row["websocket"]["up"]), (&"WEBSOCKET".into(), &"/p1".into(), &1.into()), "{run}");
    assert_eq!((&row["outcome"], &row["websocket"]["closed_by"]), (&"websocket-closed".into(), &"session".into()), "{run}");
    assert!(!run.to_string().contains("localhost") && !run.to_string().contains("to_allow"));
    assert!(!run.to_string().contains("pay 10"));
}

/// [141] What opened under a session ends with it, or with its run. Nothing that was sent afterwards arrives.
#[tokio::test]
async fn a_session_that_ends_or_is_reset_closes_its_websockets() {
    // One on which the app only listens is closed as well: it would go on getting the news of the run before.
    for (reset, sends) in [(false, true), (true, true), (true, false)] {
        let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: '/**' }]\n", true).await;
        let server = live().await;
        let lane = serde_json::json!({"name": "lane", "client": {"port": 0}, "document": "version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: '/**' }]\n"}).to_string();
        let port = h.control.ok("POST", "/v1/sessions", Some(&lane)).await.unwrap()["port"].as_u64().unwrap() as u16;
        let (_, mut app) = opens(&h, ([127, 0, 0, 1], port).into(), server.port, "/live").await;
        app.send(Message::text("before")).await.unwrap();
        assert_eq!([heard(&mut app).await, heard(&mut app).await], [Message::text("news"), Message::text("before")]);
        let (method, path) = if reset { ("POST", "/v1/sessions/lane/reset") } else { ("DELETE", "/v1/sessions/lane?har=1") };
        let ended = h.control.ok(method, path, None).await.unwrap();
        let shown = fault_proxy::client::summary_fields(&ended);
        assert_eq!(shown["unchecked"].as_str().is_some_and(|u| u.contains("1 allowed WebSocket,")), !reset, "{ended}");
        if !reset {
            // What the session leaves says that it is closed, though the closing comes a moment later.
            let row = &ended["har"]["log"]["entries"][0];
            assert_eq!((&row["_outcome"], &row["_websocket"]), (&"websocket-closed".into(), &serde_json::json!({"up": 1, "down": 2, "closed_by": "session", "code": 1001})), "{ended}");
            assert_eq!(ended["flows"]["by_outcome"], serde_json::json!({"websocket-closed": 1}));
        }
        if sends {
            let _ = app.send(Message::text("after")).await; // it may be closed already
        }
        assert_eq!(heard(&mut app).await, goodbye(1001, "zesty: this session is over"));
        assert_eq!(server.told(2).await, ["before", r#"close Some((1001, ""))"#], "`default` would have let it through");
    }
}

/// [142] The entry must name the server that the socket goes to, and it stays that one when the rule is gone.
#[tokio::test]
async fn a_rerouted_websocket_needs_leave_for_the_server_it_goes_to() {
    for (host, more, leave) in [("localhost", "", false), ("127.0.0.1", "", true), ("127.0.0.1", "X-Original-URL: /pay\r\n", false)] {
        let server = live().await;
        let h = harness(&format!("version: 1\ntargets: [localhost]\nallow_writes: [{{ host: {host}, method: WEBSOCKET, path: /live }}]\nrules: [{{ id: dev, match: {{ path: /live }}, forward: {{ to: 'https://127.0.0.1:{}' }} }}]\n", server.port), true).await;
        let (_, mut app) = opens_with(&h, h.proxy, h.upstream_port, "/live", more).await;
        assert_eq!(heard(&mut app).await, Message::text("news"));
        h.control.ok("DELETE", "/v1/sessions/default/rules/dev", None).await.unwrap();
        app.send(Message::text("one")).await.unwrap();
        if leave {
            assert_eq!(heard(&mut app).await, Message::text("one"));
        } else {
            assert!(matches!(heard(&mut app).await, Message::Close(Some(f)) if u16::from(f.code) == 1008));
            assert!(!server.told(1).await.contains(&"one".into()));
            let other = if more.is_empty() { "" } else { r#", { host: "127.0.0.1", method: WEBSOCKET, path: "/pay" }"# };
            let line = format!(r#"allow_writes: [{{ host: "127.0.0.1", method: WEBSOCKET, path: "/live" }}{other}]"#);
            assert!(row_of(&h, "default").await["reason"].as_str().unwrap().contains(&line), "{line}");
        }
        assert_eq!(row_of(&h, "default").await["to"], format!("https://127.0.0.1:{}", server.port));
    }
}

/// Where the socket goes to the app's own host, a `Host` header that names another one is why no entry helps. Where a rule sent it elsewhere, the
/// entry names that server, whatever the header says.
#[tokio::test]
async fn a_blocked_websockets_host_header_matters_only_at_the_apps_own_host() {
    for (rerouted, says) in [(false, "No entry covers a request whose Host header names another host."), (true, r#"allow_writes: [{ host: "127.0.0.1", method: WEBSOCKET, path: "/live" }]"#)] {
        let server = live().await;
        let rule = if rerouted { format!("rules: [{{ id: dev, match: {{ path: /live }}, forward: {{ to: 'https://127.0.0.1:{}' }} }}]\n", server.port) } else { String::new() };
        let h = harness(&format!("version: 1\ntargets: [localhost]\n{rule}"), true).await;
        let (_, mut app) = opens_on(tls_via(h.proxy, server.port, &h.proxy_ca).await.unwrap(), "other.example", "/live", "").await;
        app.send(Message::text("one")).await.unwrap();
        while app.next().await.is_some() {}
        let row = row_of(&h, "default").await;
        assert!(row["reason"].as_str().unwrap().contains(says), "{row}");
    }
}

/// Another machine gets no login of the app's, but the random key without which no server says yes. What the app puts into the protocol's
/// name goes along, a token too: some servers need it, so the row says so, blocked or not.
#[tokio::test]
async fn a_websocket_sent_to_another_machine_opens_without_the_apps_login() {
    let (up, _) = connect_proxy().await;
    let server = live().await;
    let h = harness_via(&format!("version: 1\ntargets: [localhost]\nrules: [{{ id: dev, match: {{ path: '/live/**' }}, forward: {{ to: 'https://dev.example:{}' }} }}]\n", server.port), true, Some(up.to_string())).await;
    for (path, more, told) in [("/live/1", "Authorization: Bearer hush\r\n", false), ("/live/2", "Sec-WebSocket-Protocol: bearer, hush\r\n", true)] {
        let (head, mut app) = opens_with(&h, h.proxy, h.upstream_port, path, more).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        assert_eq!(heard(&mut app).await, Message::text("news"));
        let says = async || row_of(&h, "default").await["reason"].as_str().is_some_and(|r| r.contains("Sec-WebSocket-Protocol went along") && !r.contains("hush"));
        assert_eq!(says().await, told);
        app.send(Message::text("one")).await.unwrap();
        while app.next().await.is_some() {}
        assert_eq!(says().await, told);
        assert!(row_of(&h, "default").await["reason"].as_str().unwrap().contains(r#"{ host: "dev.example", method"#));
    }
    assert!(server.log.lock().unwrap().iter().all(|l| !l.contains("with a login")));
}

/// The line to copy is one that works, and allows this one path. Where none can, that is said.
#[tokio::test]
async fn the_entry_that_a_blocked_websocket_names_lets_just_that_path() {
    let h = harness("version: 1\ntargets: [localhost]\n", true).await;
    let server = live().await;
    for (path, works) in [("/a,b", true), ("/a:%20'b'", true), ("/x*", false), ("/**", false), ("/a/{b}", true), ("/a/../b", false)] {
        let (_, mut app) = opens(&h, h.proxy, server.port, path).await;
        app.send(Message::text("one")).await.unwrap();
        while app.next().await.is_some() {}
        let row = row_of(&h, "default").await;
        let (reason, path) = (row["reason"].as_str().unwrap(), row["path"].as_str().unwrap()); // braces come encoded
        assert!(reason.starts_with("The app's message was not sent anywhere. "), "{reason}");
        assert_eq!(row["to_allow"].as_str(), reason.split_once("start the session with: ").map(|(_, line)| line), "the same as a field");
        let Some((_, entry)) = reason.split_once("start the session with: ") else {
            assert!(!works && reason.contains("No entry"), "{path}: {reason}");
            continue;
        };
        let doc = rules::parse(&format!("version: 1\ntargets: [localhost]\n{entry}\n")).unwrap_or_else(|e| panic!("{path}: {e:?}"));
        let engine = fault_proxy::engine::Engine::new(&doc, 1, Instant::now()).unwrap();
        let may = |path: &str| engine.may_talk(&fault_proxy::engine::Request { host: "localhost", method: "WEBSOCKET", path, ..Default::default() }, None);
        assert!(works && may(path) && !may("/a/x") && !may("/other"), "{path}: {entry}");
    }
}

/// [143] An open socket keeps its session, until nothing has moved for the time that ends any silent connection.
#[tokio::test]
async fn an_open_websocket_keeps_its_session_and_silence_closes_it() {
    let h = harness_with("version: 1\n", ProxyConfig { allow_private_tunnels: true, silence: Duration::from_millis(600), ..Default::default() }, Verify::Off).await;
    let server = live().await;
    let lane = r#"{"name": "lane", "client": {"port": 0}, "ttl_secs": 1, "document": "version: 1\ntargets: [localhost]\n"}"#;
    let port = h.control.ok("POST", "/v1/sessions", Some(lane)).await.unwrap()["port"].as_u64().unwrap() as u16;
    let (_, mut app) = opens(&h, ([127, 0, 0, 1], port).into(), server.port, "/live").await;
    assert_eq!(heard(&mut app).await, Message::text("news"));
    let later = || h.shared.sessions.lock().unwrap().expire(Instant::now() + Duration::from_secs(5));
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(1200) {
        app.send(Message::Ping("beat".into())).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(later().is_empty(), "it is in use");
    }
    let last = loop {
        match heard(&mut app).await {
            Message::Pong(_) | Message::Ping(_) => {}
            other => break other,
        }
    };
    assert_eq!(last, goodbye(1001, "zesty: nothing moved for 30 minutes"));
    assert_eq!(row_of(&h, "lane").await["websocket"]["closed_by"], "silence");
    drop(app);
    let ended = async { while later().is_empty() { tokio::time::sleep(Duration::from_millis(20)).await } };
    tokio::time::timeout(Duration::from_secs(6), ended).await.expect("once the closing is over, its own time has run");
}

/// [144] `read --stop` leaves an open socket and its leave as they are.
#[tokio::test]
async fn a_host_that_is_no_longer_read_keeps_its_open_websocket() {
    for leave in [true, false] {
        let grant = if leave { "allow_writes: [{ method: WEBSOCKET, path: /live }]\n" } else { "" };
        let h = harness(&format!("version: 1\ntargets: [localhost, a.test]\n{grant}"), true).await;
        let server = live().await;
        let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
        assert_eq!(heard(&mut app).await, Message::text("news"));
        h.control.ok("DELETE", "/v1/sessions/default/targets/localhost", None).await.unwrap();
        app.send(Message::text("one")).await.unwrap();
        let answer = heard(&mut app).await;
        assert_eq!(answer, if leave { Message::text("one") } else { goodbye(1008, NO_LEAVE) });
    }
}

/// [145] An answer 101 that can't go through the relay opens nothing.
#[tokio::test]
async fn a_101_that_is_not_carried_opens_nothing() {
    let h = harness("version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: '/**' }]\nrules: [{ id: a, match: { path: /made }, respond: { status: 101 } }]\n", true).await;
    let server = live().await;
    // One that packs its messages though nobody offered to unpack them, and one that speaks something else from then on.
    for (path, why) in [("/packed", "extension"), ("/odd", "something else")] {
        let (head, _) = opens(&h, h.proxy, server.port, path).await;
        assert!(head.starts_with("HTTP/1.1 502"), "{head}");
        let row = row_of(&h, "default").await;
        assert!(row["outcome"] == "upstream-error" && row["reason"].as_str().unwrap().contains(why), "{row}");
    }
    // One that nobody asked for: `Upgrade` is missing, or means nothing in HTTP/1.0. The row says what the app gets.
    for ask in ["GET /live HTTP/1.1\r\nConnection: Upgrade\r\n", "GET /live HTTP/1.0\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"] {
        let mut tls = tls_via(h.proxy, server.port, &h.proxy_ca).await.unwrap();
        tls.write_all(format!("{ask}Host: localhost\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
        let head = head_of(&mut tls).await;
        assert!(head.contains(" 502 "), "{ask}: {head}");
        let row = row_of(&h, "default").await;
        assert_eq!((&row["outcome"], &row["status"]), (&"upstream-error".into(), &502.into()), "{ask}: {row}");
    }
    // One of a rule's own: no server is there.
    let (_, mut app) = opens(&h, h.proxy, server.port, "/made").await;
    let _ = app.send(Message::text("one")).await;
    assert!(!matches!(tokio::time::timeout(Duration::from_secs(5), app.next()).await.expect("it ends"), Some(Ok(_))));
    assert_eq!(server.log.lock().unwrap().iter().filter(|l| l.starts_with("GET")).count(), 4);
}

/// [149] An app that is blocked comes back about once a second: one row, which counts. One that only listens has a row of its own.
#[tokio::test]
async fn a_blocked_websocket_that_comes_back_is_one_row_with_a_count() {
    let h = harness("version: 1\ntargets: [localhost]\n", true).await;
    let server = live().await;
    let try_it = async || {
        let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
        assert_eq!(heard(&mut app).await, Message::text("news"));
        app.send(Message::text("one")).await.unwrap();
        assert_eq!(heard(&mut app).await, goodbye(1008, NO_LEAVE));
    };
    let rows = async || h.control.ok("GET", "/v1/sessions/default/flows", None).await.unwrap()["flows"].as_array().unwrap().clone();
    let mut follow = Follow::start(h.control_addr, "default", &["--json"]);
    try_it().await;
    let mut first = follow.json().await;
    if first["outcome"] == "websocket-open" { // else both came as one
        first = follow.json().await;
    }
    assert!(first["outcome"] == "blocked" && first["websocket"].get("tries").is_none(), "{first}");
    https(&h, &h.proxy_ca, &get("/hello")).await.unwrap();
    assert_eq!(follow.json().await["path"], "/hello");
    let mark = h.control.ok("POST", "/v1/sessions/default/mark", None).await.unwrap()["mark"].clone();
    let after = async |outcome: &str, ms: u64| h.control.call("POST", &format!("/v1/sessions/default/flows/wait?after={mark}&path=/live&outcome={outcome}&timeout_ms={ms}"), None).await.unwrap().0;
    assert_eq!(after("blocked", 1).await, 408, "not yet");
    let before = Instant::now(); // a wait is a use of the session too
    try_it().await;
    try_it().await;
    assert!(h.shared.sessions.lock().unwrap().get("default").unwrap().last_used.unwrap() > before, "its app is there");
    let now = rows().await;
    assert_eq!(now.iter().map(|r| &r["path"]).collect::<Vec<_>>(), ["/hello", "/live"], "newest first, and it keeps its place");
    assert_eq!((&now[1]["websocket"]["tries"], &now[1]["outcome"]), (&3.into(), &"blocked".into()));
    assert_eq!(after("blocked", 1).await, 200, "it tried again after the mark");
    assert_eq!(h.control.ok("GET", "/v1/sessions/default/summary", None).await.unwrap()["flows"]["total"], 2);
    // This one sends nothing: no try, and its row comes a little later.
    let (_, mut quiet) = opens(&h, h.proxy, server.port, "/live").await;
    assert_eq!(heard(&mut quiet).await, Message::text("news"));
    assert_eq!(rows().await.len(), 2);
    assert_eq!(after("websocket-open", 8000).await, 200);
    quiet.send(goodbye(1000, "")).await.unwrap();
    // And one that leaves before that has its row at once.
    let (_, mut short) = opens(&h, h.proxy, server.port, "/live").await;
    short.send(goodbye(1000, "")).await.unwrap();
    while short.next().await.is_some() {}
    while quiet.next().await.is_some() {}
    let now = rows().await;
    assert_eq!(now.iter().map(|r| r["outcome"].as_str().unwrap()).collect::<Vec<_>>(), ["websocket-closed", "websocket-closed", "forwarded", "blocked"]);
    assert_eq!(now[3]["websocket"]["tries"], 3);
    // Whoever follows heard of both tries together.
    let line = follow.json().await;
    assert_eq!((&line["id"], &line["websocket"]["tries"]), (&now[3]["id"], &3.into()));
}

/// [150] What comes in one packet with the opening is judged like anything else: a message if the socket opens, or else a request.
#[tokio::test]
async fn what_comes_right_behind_an_opening_gets_out_by_neither_way() {
    let h = harness("version: 1\ntargets: [localhost]\n", true).await;
    let ask = |path: &str| format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").into_bytes();
    let server = live().await;
    let mut tls = tls_via(h.proxy, server.port, &h.proxy_ca).await.unwrap();
    tls.write_all(&[ask("/live"), b"\x81\x83\0\0\0\0one".to_vec()].concat()).await.unwrap();
    assert!(head_of(&mut tls).await.starts_with("HTTP/1.1 101"));
    assert_eq!(server.told(1).await, [r#"close Some((1001, ""))"#]);
    assert_eq!(row_of(&h, "default").await["outcome"], "blocked");
    // This server answers an opening with a 200, and the connection goes on as an ordinary one.
    let mut tls = tls_via(h.proxy, h.upstream_port, &h.proxy_ca).await.unwrap();
    tls.write_all(&[ask("/hello"), b"POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec()].concat()).await.unwrap();
    let mut answers = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut answers)).await.expect("it ends");
    let answers = String::from_utf8_lossy(&answers).into_owned();
    assert!(answers.starts_with("HTTP/1.1 200") && answers.matches("HTTP/1.1 403").count() == 1, "{answers}");
    assert_eq!(h.upstream_hits.load(Ordering::SeqCst), 1);
}

const CUT: &str = "version: 1\ntargets: [localhost]\nallow_writes: [{ method: WEBSOCKET, path: '/**' }]\n";

/// [152] A rule cuts a socket a while after it opened: without a word, like a lost network, or closed with a code. Its reconnect can be waited for.
#[tokio::test]
async fn a_rule_cuts_a_websocket() {
    for code in [None, Some(1011)] {
        let h = harness(&format!("{CUT}rules: [{{ id: drops, match: {{ path: /live }}, fail: {{ kind: cut, after_ms: 300{} }}, limits: {{ times: 1 }} }}]\n", code.map_or(String::new(), |c| format!(", code: {c}"))), true).await;
        let server = live().await;
        let rule = async || h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap()["rules"][0].clone();
        let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
        app.send(Message::text("one")).await.unwrap();
        assert_eq!([heard(&mut app).await, heard(&mut app).await], [Message::text("news"), Message::text("one")]);
        let open = rule().await;
        assert!(open["hits"] == 0 && open["remaining"] == 1 && open["says"].as_str().unwrap().ends_with("One is open now."), "{open}");
        let last = tokio::time::timeout(Duration::from_secs(5), app.next()).await.expect("it ends");
        match code {
            None => assert!(!matches!(last, Some(Ok(_))), "not a word: {last:?}"),
            Some(c) => assert_eq!(last.unwrap().unwrap(), goodbye(c, "closed by a rule")),
        }
        assert_eq!(server.told(2).await, ["one", if code.is_some() { r#"close Some((1001, ""))"# } else { "broke" }]);
        let row = row_of(&h, "default").await;
        assert_eq!((&row["outcome"], &row["status"], &row["rule"]), (&"failed:cut".into(), &101.into(), &"drops".into()), "{row}");
        assert_eq!((&row["websocket"]["closed_by"], &row["websocket"]["code"]), (&"rule".into(), &serde_json::json!(code)), "{row}");
        assert!(row["duration_ms"].as_u64().unwrap() >= 300);
        let used = rule().await;
        assert!(used["hits"] == 1 && used["spent"] == true, "{used}");
        let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
        assert_eq!(list["sessions"][0]["faults_served"], 1);
        // The next one stays open.
        let (_, mut app) = opens(&h, h.proxy, server.port, "/live").await;
        assert_eq!(heard(&mut app).await, Message::text("news"));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(row_of(&h, "default").await["outcome"], "websocket-open");
    }
}

/// [153] Undone while it waits, a rule doesn't cut. One whose socket ends by itself has its turn still, and one with one turn never cuts two.
#[tokio::test]
async fn a_cut_that_waits_can_be_undone_and_is_not_used_up_by_a_socket_that_ends_by_itself() {
    let h = harness(&format!("{CUT}rules: [{{ id: drops, match: {{ path: '/**' }}, fail: {{ kind: cut, after_ms: 400 }}, limits: {{ times: 1 }} }}]\n"), true).await;
    let server = live().await;
    let rule = async || h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap()["rules"][0].clone();
    let outcome = async |path: &str| h.control.ok("GET", &format!("/v1/sessions/default/flows?path={path}"), None).await.unwrap()["flows"][0]["outcome"].clone();
    let (_, mut short) = opens(&h, h.proxy, server.port, "/short").await;
    short.send(goodbye(1000, "")).await.unwrap();
    while short.next().await.is_some() {}
    let r = rule().await;
    assert!(outcome("/short").await == "websocket-closed" && r["remaining"] == 1 && !r["says"].as_str().unwrap().contains("open now"), "{r}");
    let ((_, mut a), (_, mut b)) = (opens(&h, h.proxy, server.port, "/a").await, opens(&h, h.proxy, server.port, "/b").await);
    assert_eq!([heard(&mut a).await, heard(&mut b).await], [Message::text("news"), Message::text("news")]);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!((outcome("/a").await, outcome("/b").await), ("failed:cut".into(), "websocket-open".into()));
    h.control.ok("DELETE", "/v1/sessions/default/rules/drops", None).await.unwrap();
    h.control.ok("POST", "/v1/sessions/default/rules", Some(r#"{"id": "later", "match": {}, "fail": {"kind": "cut", "after_ms": 400}}"#)).await.unwrap();
    let (_, mut c) = opens(&h, h.proxy, server.port, "/c").await;
    assert_eq!(heard(&mut c).await, Message::text("news"));
    h.control.ok("DELETE", "/v1/sessions/default/rules/later", None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(900)).await;
    c.send(Message::text("still there")).await.unwrap();
    assert_eq!(heard(&mut c).await, Message::text("still there"));
}

/// [154] Somebody cuts one that is open now. Only that one, and no rule is used up, by the app's coming back neither.
#[tokio::test]
async fn an_open_websocket_is_cut_now() {
    let h = harness(&format!("{CUT}rules: [{{ id: once, match: {{ path: '/**' }}, respond: {{ status: 503 }}, limits: {{ times: 1 }} }}]\n"), true).await;
    let server = live().await;
    let ((_, mut a), (_, mut b)) = (opens(&h, h.proxy, server.port, "/a").await, opens(&h, h.proxy, server.port, "/b").await);
    assert_eq!([heard(&mut a).await, heard(&mut b).await], [Message::text("news"), Message::text("news")]);
    let id = row_of(&h, "default").await["id"].as_u64().unwrap();
    let mut agent = Agent::new(&h).await;
    let cut = agent.call("websocket_cut", serde_json::json!({"flow": id})).await.unwrap();
    assert_eq!((&cut["flow"]["path"], &cut["flow"]["outcome"], &cut["flow"]["websocket"]["closed_by"]), (&"/b".into(), &"failed:cut".into(), &"hand".into()), "{cut}");
    assert!(!matches!(tokio::time::timeout(Duration::from_secs(5), b.next()).await.expect("it ends"), Some(Ok(_))), "not a word");
    a.send(Message::text("one")).await.unwrap();
    assert_eq!(heard(&mut a).await, Message::text("one"));
    let (_, mut b) = opens(&h, h.proxy, server.port, "/b").await;
    assert_eq!(heard(&mut b).await, Message::text("news"));
    let list = h.control.ok("GET", "/v1/sessions", None).await.unwrap();
    let rules = h.control.ok("GET", "/v1/sessions/default/rules", None).await.unwrap();
    assert_eq!((&list["sessions"][0]["faults_served"], &rules["rules"][0]["remaining"]), (&0.into(), &1.into()));
    for (flow, status, why) in [(id, 409, "it reads failed:cut"), (999, 404, "no flow 999")] {
        let (code, body) = h.control.call("POST", &format!("/v1/sessions/default/flows/{flow}/cut"), None).await.unwrap();
        assert!(code == status && body["detail"].as_str().unwrap().contains(why), "{code} {body}");
    }
}
