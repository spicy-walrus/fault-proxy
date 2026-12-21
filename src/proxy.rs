//! Explicit-proxy mode: an HTTP CONNECT listener. Target hosts are decrypted (TLS terminated with a leaf from
//! the CA) and every request goes through the engine; other hosts are tunnelled unread, to public addresses only.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow};
use bytes::Bytes;
use futures_util::stream;
use rama::Layer;
use rama::Service;
use rama::error::BoxError;
use rama::extensions::{Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::body::util::BodyExt as _;
use rama::http::client::EasyHttpWebClient;
use rama::http::layer::map_response_body::MapResponseBodyLayer;
use rama::http::layer::remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer};
use rama::http::server::HttpServer;
use rama::http::{Body, HeaderName, HeaderValue, Request, Response, StatusCode, Version, header};
use rama::service::service_fn;
use rama::net::client::ProxyRoute;
use rama::tls::client::{ServerVerifyMode, TlsClientConfig};
use rama::tls::rustls::dep::rustls::pki_types::CertificateDer;
use rama::tls::rustls::server::{RustlsServerConfigExt, TlsAcceptorLayer};
use rama::tls::server::TlsServerConfig;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::ca::Ca;
use crate::engine::{self, Decision};
use crate::flows::NewFlow;
use crate::sessions::{Client, HEADER, Sessions};
use crate::rules::{Action, Answer, Fail, FailKind, Forward, OnError, Rewrite};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 8 * 1024 * 1024;
const UPSTREAM_ERROR: &str = r#"{"error":"upstream-error","by":"fault-proxy"}"#;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Folder that `body_file` paths are relative to.
    pub rules_dir: PathBuf,
    /// Let tunnels reach loopback and private addresses. Off by default (DNS rebinding guard); tests turn it on.
    pub allow_private_tunnels: bool,
    /// Verify upstream certificates. Only tests with a self-signed upstream turn this off.
    pub verify_upstream: bool,
    /// Address session listeners (`client.port`) bind to: the same as the main proxy.
    pub bind: std::net::IpAddr,
    /// Send forwarded requests and tunnels through this HTTP proxy (`host:port`), e.g. Proxyman.
    pub upstream_proxy: Option<String>,
    /// An extra CA (DER) to trust for upstream TLS: the upstream proxy's own CA when it decrypts too.
    pub upstream_ca: Option<Vec<u8>>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            rules_dir: PathBuf::from("."),
            allow_private_tunnels: false,
            verify_upstream: true,
            bind: std::net::Ipv4Addr::LOCALHOST.into(),
            upstream_proxy: None,
            upstream_ca: None,
        }
    }
}

/// Everything the proxy and the control API share.
pub struct Shared {
    pub sessions: Mutex<Sessions>,
    pub ca: Arc<Ca>,
    pub config: ProxyConfig,
    pub scope: WeakScope,
}

impl Shared {
    pub fn new(sessions: Sessions, ca: Arc<Ca>, config: ProxyConfig, scope: WeakScope) -> Self {
        Self { sessions: Mutex::new(sessions), ca, config, scope }
    }

    /// Record a flow in the session instance it arrived under (None if that instance has gone).
    pub fn record(&self, instance: u64, flow: NewFlow, started: Instant) -> Option<u64> {
        self.sessions.lock().ok().and_then(|mut s| s.record(instance, flow, started))
    }

    /// Whether session `instance` ended (or was replaced) since a request was decided under it: a write held back by
    /// a rule's delay must not reach the backend after its policy is gone. Counted as orphaned when it has.
    pub fn ended_since(&self, instance: u64) -> bool {
        // A poisoned lock can't prove the session is still there: fail closed (the write is not sent).
        self.sessions.lock().map_or(true, |mut s| {
            let gone = s.by_instance_mut(instance).is_none();
            if gone {
                s.orphaned += 1;
            }
            gone
        })
    }

    /// The session instance a client's request belongs to, fixed when it arrives (0 = default).
    pub fn pick(&self, client: &Client, header: Option<&str>) -> u64 {
        self.sessions.lock().map(|s| s.pick_instance(client, header)).unwrap_or(0)
    }

    /// Decrypt this host? Yes if any session targets it.
    pub fn any_targets(&self, host: &str) -> bool {
        self.sessions.lock().map(|s| s.any_targets(host)).unwrap_or(false)
    }
}

/// Accept connections until the listener fails.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) -> Result<()> {
    loop {
        let (sock, peer) = listener.accept().await?;
        let shared = shared.clone();
        let port = sock.local_addr().ok().map(|a| a.port());
        tokio::spawn(async move {
            let client = Client { source: peer.ip(), wireguard_peer: None, port };
            if let Err(e) = handle_connection(sock, client, shared).await {
                eprintln!("connection: {e:#}");
            }
        });
    }
}

/// `CONNECT host:port …` → the target and how many bytes the request took.
pub fn parse_connect(head: &[u8]) -> Option<(String, u16, usize)> {
    if !head.starts_with(b"CONNECT ") {
        return None;
    }
    let end = head.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let line = std::str::from_utf8(&head[..end]).ok()?.lines().next()?;
    let (host, port) = line.split_whitespace().nth(1)?.rsplit_once(':')?;
    Some((host.trim_matches(['[', ']']).to_ascii_lowercase(), port.parse().ok()?, end))
}

async fn handle_connection(mut sock: TcpStream, client: Client, shared: Arc<Shared>) -> Result<()> {
    let started = Instant::now();
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        head.extend_from_slice(&buf[..n]);
        if head.len() > MAX_HEAD {
            break;
        }
    }
    let Some((host, port, used)) = parse_connect(&head) else {
        if crate::ca_page::wants_ca(&head) {
            sock.write_all(&crate::ca_page::response(shared.ca.cert_der(), crate::ca_page::is_head(&head))).await?;
            return Ok(());
        }
        sock.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: 39\r\nconnection: close\r\n\r\nfault-proxy accepts only CONNECT here\r\n").await?;
        return Ok(());
    };
    let leftover = head[used..].to_vec();
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    if shared.any_targets(&host) {
        intercept(PrefixedIo::new(sock, leftover), host, port, shared, client).await
    } else {
        tunnel(sock, leftover, &host, port, &shared, &client, started).await
    }
}

/// Addresses a tunnel may reach: public unicast only (no loopback, private, link-local, CGNAT or multicast).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
                && v6.to_ipv4_mapped().is_none_or(|v4| is_public(IpAddr::V4(v4)))
        }
    }
}

async fn tunnel(mut sock: TcpStream, leftover: Vec<u8>, host: &str, port: u16, shared: &Shared, client: &Client, started: Instant) -> Result<()> {
    let session = shared.pick(client, None);
    // Resolve once and connect to a checked address, so a rebinding DNS answer can't sneak a private target in.
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await.map(Iterator::collect).unwrap_or_default();
    let allowed: Vec<SocketAddr> = addrs.into_iter().filter(|a| shared.config.allow_private_tunnels || is_public(a.ip())).collect();
    let flow = |outcome: &str| NewFlow { host: host.to_string(), port: (port != 443).then_some(port), outcome: outcome.into(), ..Default::default() };
    if allowed.is_empty() {
        shared.record(session, flow("refused"), started);
        return Ok(()); // dropping the socket closes the tunnel
    }
    let mut upstream = None;
    for addr in &allowed {
        if let Ok(s) = crate::upstream::dial(shared.config.upstream_proxy.as_deref(), *addr).await {
            upstream = Some(s);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        shared.record(session, flow("upstream-error"), started);
        return Ok(());
    };
    upstream.write_all(&leftover).await?;
    shared.record(session, flow("tunnelled"), started);
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
    Ok(())
}

pub async fn intercept<S>(io: PrefixedIo<S>, host: String, port: u16, shared: Arc<Shared>, client: Client) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Linger + Unpin + Send + 'static,
{
    let abort = io.abort.clone();
    let resolver = shared.ca.clone();
    let tls = TlsServerConfig::new().with_alpn_http_auto().with_modify_rustls_config(move |mut config| {
        config.cert_resolver = resolver.clone();
        Ok(config)
    });
    let handler = {
        let shared = shared.clone();
        service_fn(move |req: Request| {
            let (host, shared, abort, client) = (host.clone(), shared.clone(), abort.clone(), client.clone());
            async move {
                match handle(req, host, port, shared, client).await {
                    Ok(resp) => Ok::<_, Infallible>(resp),
                    Err(e) => {
                        // Drop the connection: the wrapper refuses the response bytes, so the client gets nothing.
                        let reset = e.downcast_ref::<DropConnection>().is_some_and(|d| d.reset);
                        abort.store(if reset { ABORT_RESET } else { ABORT_CLOSE }, Ordering::SeqCst);
                        if !e.is::<DropConnection>() {
                            eprintln!("request failed, dropping connection: {e}");
                        }
                        Ok(Response::new(Body::empty()))
                    }
                }
            }
        })
    };
    let http = HttpServer::auto(shared.scope.clone())
        .service((RemoveRequestHeaderLayer::hop_by_hop(), RemoveResponseHeaderLayer::hop_by_hop()).into_layer(handler));
    TlsAcceptorLayer::new(tls).into_layer(http).serve(io).await.map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

fn json_response(status: StatusCode, body: &str) -> Response {
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// The HTTP handler for decrypted requests. An `Err` closes the connection without a response (`close`, `reset`).
async fn handle(req: Request, host: String, port: u16, shared: Arc<Shared>, client: Client) -> Result<Response, BoxError> {
    let started = Instant::now();
    let method = req.method().as_str().to_owned();
    let target = req.uri().request_target().into_owned();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.clone(), None),
    };
    let headers: Vec<(String, String)> =
        req.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), v.to_str().unwrap_or_default().to_string())).collect();
    let (mut parts, body) = req.into_parts();
    let header = parts.headers.remove(HEADER).and_then(|v| v.to_str().ok().map(str::to_string)); // ours: never forwarded
    let session = shared.pick(&client, header.as_deref());
    let bytes = Body::with_limit(body, MAX_BODY).collect().await.map_err(|e| anyhow!("read request body: {e}"))?.to_bytes();
    let json: Option<Value> = serde_json::from_slice(&bytes).ok();
    let write = !["GET", "HEAD", "OPTIONS"].iter().any(|m| m.eq_ignore_ascii_case(&method));
    // Refused when a delayed write's session ended before it went out (recorded nowhere: the session is gone).
    let ended_reply = || json_response(StatusCode::FORBIDDEN, r#"{"error":"blocked-by-fault-proxy","reason":"the session ended before this write was sent"}"#);

    let (decision, no_cache) = {
        let mut sessions = shared.sessions.lock().map_err(|_| anyhow!("sessions lock poisoned"))?;
        match sessions.by_instance_mut(session) {
            // Decrypted because another session targets this host: this session forwards it untouched.
            Some(s) if s.engine.is_target(&host) => (
                s.engine.decide(
                    &engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, body: json.as_ref(), body_len: bytes.len() },
                    started,
                ),
                s.no_cache,
            ),
            Some(_) => (Decision::Forward, false),
            // The session ended (or was replaced) while this request was arriving: never send a write on without the
            // policy it came in under, and never judge it by another session's rules.
            None if write => (Decision::Blocked, false),
            None => (Decision::Forward, false),
        }
    };
    if no_cache {
        crate::nocache::request(&method, &mut parts.headers);
    }
    let flow = |status: Option<u16>, outcome: &str, rule: Option<&str>| NewFlow {
        host: host.clone(),
        port: (port != 443).then_some(port),
        method: Some(method.clone()),
        path: Some(path.clone()),
        status,
        outcome: outcome.into(),
        rule: rule.map(str::to_string),
    };
    // The backend couldn't be reached: a 502 and an `upstream-error` flow, whether or not a rule matched.
    let upstream_error = |e: BoxError, rule: Option<&str>| -> Result<Response, BoxError> {
        shared.record(session, flow(Some(502), "upstream-error", rule), started);
        eprintln!("upstream {method} {host}: {e}"); // never the path: it can carry account ids
        Ok(json_response(StatusCode::BAD_GATEWAY, UPSTREAM_ERROR))
    };
    let upstream_req = || -> Result<Request, BoxError> {
        let mut r = Request::from_parts(parts.clone(), Body::from(bytes.clone()));
        let authority = if port == 443 { host.clone() } else { format!("{host}:{port}") };
        *r.uri_mut() = format!("https://{authority}{target}").parse().map_err(|e| anyhow!("upstream uri: {e}"))?;
        Ok(r)
    };

    let result: Result<Response, BoxError> = async {
    match decision {
        Decision::Blocked => {
            shared.record(session, flow(Some(403), "blocked", None), started);
            Ok(json_response(StatusCode::FORBIDDEN, r#"{"error":"blocked-by-fault-proxy","reason":"writes to target hosts are blocked unless a rule allows them"}"#))
        }
        Decision::Forward | Decision::Rule { action: Action::Pass(_), .. } => {
            let rule = if let Decision::Rule { rule_id, .. } = &decision { Some(rule_id.clone()) } else { None };
            let resp = forward(upstream_req()?, &shared).await;
            match resp {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let capture = shared.sessions.lock().ok().and_then(|mut s| s.by_instance_mut(session).and_then(|s| s.capture.clone()));
                    if capture.is_none() || !crate::capture::worth_buffering(resp.headers()) {
                        shared.record(session, flow(Some(status), "forwarded", rule.as_deref()), started);
                        return Ok(resp);
                    }
                    // Capture on: the body streams on unchanged while a copy of at most MAX_BODY_BYTES is kept; a
                    // complete JSON copy is redacted (with the keys current then) and stored in this flow's instance.
                    let (parts, body) = resp.into_parts();
                    let Some(id) = shared.record(session, flow(Some(status), "forwarded", rule.as_deref()), started) else {
                        return Ok(Response::from_parts(parts, body));
                    };
                    let (shared, host, method, path) = (shared.clone(), host.clone(), method.clone(), path.clone());
                    let store = move |bytes: Bytes| {
                        // Keys read under the lock, redaction done outside it (every proxied request needs that lock).
                        let keys = shared.sessions.lock().ok().and_then(|mut s| s.by_instance_mut(session)?.capture.as_ref().map(|c| c.redact.clone()));
                        let Some(keys) = keys else { return };
                        let Some(first) = crate::capture::redact_json(&bytes, &keys) else { return };
                        if let Ok(mut s) = shared.sessions.lock()
                            && let Some(s) = s.by_instance_mut(session)
                            && s.flows.get(id).is_some()
                        {
                            // Keys added while this ran (a scenario armed): redact again with them, rarely, under the lock.
                            let current = s.capture.as_ref().map(|c| c.redact.clone()).unwrap_or_default();
                            let (json, redacted) = if current == keys { Some(first) } else { crate::capture::redact_json(&bytes, &current) }.unwrap_or_default();
                            s.captures.push(crate::capture::Captured { flow: id, host, method, path, status, body: json, redacted });
                        }
                    };
                    let expected = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse().ok());
                    Ok(Response::from_parts(parts, tee(body, crate::capture::MAX_BODY_BYTES, expected, store)))
                }
                Err(e) => upstream_error(e, rule.as_deref()),
            }
        }
        Decision::Rule { rule_id, action, answer } => match action {
            Action::Respond(_) => {
                let answer = answer.unwrap_or_default();
                if let Some(ms) = answer.delay_ms {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                let resp = respond(&answer, &shared.config.rules_dir)?;
                shared.record(session, flow(Some(resp.status().as_u16()), "served", Some(&rule_id)), started);
                Ok(resp)
            }
            Action::Block(b) => {
                let status = StatusCode::from_u16(b.status.unwrap_or(403)).unwrap_or(StatusCode::FORBIDDEN);
                shared.record(session, flow(Some(status.as_u16()), "blocked", Some(&rule_id)), started);
                Ok(json_response(status, r#"{"error":"blocked-by-fault-proxy"}"#))
            }
            Action::Throttle(t) => {
                // Latency first, then the upload at up_kbps; the response body comes down at down_kbps.
                // Packet loss needs packets: a rule with loss_pct fails to deserialize (unknown field), so none gets here.
                let upload_ms = t.up_kbps.map_or(0, |kbps| crate::rules::transfer_ms(bytes.len(), kbps));
                tokio::time::sleep(Duration::from_millis(t.latency_ms.saturating_add(upload_ms))).await;
                if write && shared.ended_since(session) {
                    return Ok(ended_reply());
                }
                let resp = match forward(upstream_req()?, &shared).await {
                    Ok(r) => r,
                    Err(e) => return upstream_error(e, Some(&rule_id)),
                };
                let bodyless = method == "HEAD" || matches!(resp.status().as_u16(), 100..=199 | 204 | 304);
                let instance = session;
                let paced = t.down_kbps.is_some() && !bodyless;
                // A paced body is `throttled-pending` until it ends: `throttled` when complete, else `throttled-incomplete`.
                let outcome = if paced { "throttled-pending" } else { "throttled" };
                let recorded = shared.record(session, flow(Some(resp.status().as_u16()), outcome, Some(&rule_id)), started);
                match (t.down_kbps, recorded) {
                    (Some(kbps), Some(id)) if paced => {
                        // Paced as it streams (a never-ending stream still flows); the flow's time ends with the body,
                        // and a transfer that did not complete says so.
                        let (parts, body) = resp.into_parts();
                        let expected = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse().ok());
                        let shared = shared.clone();
                        let done = move |complete: bool| {
                            if let Ok(mut s) = shared.sessions.lock() {
                                s.finish(instance, id, started, "throttled-pending", if complete { "throttled" } else { "throttled-incomplete" });
                            }
                        };
                        let rate = crate::rules::kbps_to_bytes_per_sec(kbps);
                        Ok(Response::from_parts(parts, pace(body, rate, Duration::ZERO, expected, done)))
                    }
                    _ => Ok(resp),
                }
            }
            Action::Forward(fw) => {
                tokio::time::sleep(Duration::from_millis(fw.delay_ms)).await;
                if write && shared.ended_since(session) {
                    return Ok(ended_reply());
                }
                let resp = match forward(upstream_req()?, &shared).await {
                    Ok(r) => r,
                    Err(e) => return upstream_error(e, Some(&rule_id)),
                };
                tokio::time::sleep(Duration::from_millis(fw.response_delay_ms)).await;
                let (resp, outcome) = rewrite_response(resp, &fw).await?;
                shared.record(session, flow(Some(resp.status().as_u16()), outcome, Some(&rule_id)), started);
                Ok(resp)
            }
            Action::Fail(f) => {
                let outcome = format!("failed:{}", fail_name(f.kind));
                // truncate and slow_body spoil a real response: fetch it first.
                let real = if matches!(f.kind, FailKind::Truncate | FailKind::SlowBody) {
                    match forward(upstream_req()?, &shared).await {
                        Ok(r) => Some(r),
                        Err(e) => return upstream_error(e, Some(&rule_id)),
                    }
                } else {
                    None
                };
                let result = fail(&f, real).await;
                let status = result.as_ref().ok().map(|r| r.status().as_u16());
                shared.record(session, flow(status, &outcome, Some(&rule_id)), started);
                result
            }
            Action::Pass(_) => unreachable!("handled above"),
        },
    }
    }
    .await;
    // Rule answers too: a cached fault would hide the next request from the rules.
    result.map(|mut resp| {
        if no_cache {
            crate::nocache::response(resp.headers_mut());
        }
        resp
    })
}

fn fail_name(kind: FailKind) -> &'static str {
    match kind {
        FailKind::Reset => "reset",
        FailKind::Close => "close",
        FailKind::Hang => "hang",
        FailKind::Truncate => "truncate",
        FailKind::SlowBody => "slow_body",
        FailKind::Malformed => "malformed",
        FailKind::TlsAlert => "tls_alert",
        FailKind::H2RstStream => "h2_rst_stream",
        FailKind::DnsFail => "dns_fail",
    }
}

/// Build a local answer. `body_file` is read from the rules folder and may not leave it.
pub fn respond(answer: &Answer, rules_dir: &Path) -> Result<Response, BoxError> {
    let (body, default_type) = if let Some(v) = &answer.body {
        (Bytes::from(serde_json::to_vec(v)?), "application/json")
    } else if let Some(t) = &answer.body_text {
        (Bytes::from(t.clone()), "text/plain; charset=utf-8")
    } else if let Some(f) = &answer.body_file {
        let rel = Path::new(f);
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            return Err(anyhow!("body_file must stay inside the rules folder: {f}").into());
        }
        let kind = if f.ends_with(".json") { "application/json" } else { "application/octet-stream" };
        (Bytes::from(std::fs::read(rules_dir.join(rel)).with_context(|| format!("read fixture {f}"))?), kind)
    } else {
        (Bytes::new(), "application/json")
    };
    let mut resp = Response::new(Body::from(body));
    *resp.status_mut() = StatusCode::from_u16(answer.status.unwrap_or(200))?;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(default_type));
    for (k, v) in &answer.headers {
        resp.headers_mut().insert(HeaderName::from_bytes(k.as_bytes())?, HeaderValue::from_str(v)?);
    }
    Ok(resp)
}

async fn forward(req: Request, shared: &Shared) -> Result<Response, BoxError> {
    // The upstream's CA is trusted only while an upstream proxy is in front of every forwarded connection.
    let upstream_ca = shared.config.upstream_ca.as_ref().filter(|_| shared.config.upstream_proxy.is_some());
    let verify = match (upstream_ca, shared.config.verify_upstream) {
        (_, false) => TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable),
        (Some(ca), true) => TlsClientConfig::default_http().try_with_extra_server_trust_anchors([CertificateDer::from(ca.clone())])?,
        (None, true) => TlsClientConfig::default_http(),
    };
    if let Some(proxy) = &shared.config.upstream_proxy {
        req.extensions().insert(ProxyRoute::Proxy(format!("http://{proxy}").parse()?));
    }
    let client = MapResponseBodyLayer::new_boxed_streaming_body().into_layer(
        EasyHttpWebClient::connector_builder(shared.scope.clone())
            .with_default_tcp_connector()
            .with_default_dns_connector()
            .with_default_proxy_support::<Body>()
            .with_tls_support_using_rustls_and_default_http_version(verify, Version::HTTP_11)
            .with_default_http_connector()
            .without_connection_pool()
            .build_client(),
    );
    client.serve(req).await.map_err(|e| anyhow!("{e}").into())
}

/// A `forward` rule's rewrite, applied to the real response.
async fn rewrite_response(resp: Response, fw: &Forward) -> Result<(Response, &'static str), BoxError> {
    let Some(rw) = &fw.rewrite else { return Ok((resp, "forwarded")) };
    if !rw.only_status.contains(&resp.status().as_u16()) {
        return Ok((resp, "forwarded"));
    }
    let (mut parts, body) = resp.into_parts();
    let apply_head = |parts: &mut rama::http::response::Parts| -> Result<(), BoxError> {
        if let Some(s) = rw.status {
            parts.status = StatusCode::from_u16(s)?;
        }
        for (k, v) in &rw.headers {
            let name = HeaderName::from_bytes(k.as_bytes())?;
            match v {
                Some(v) => drop(parts.headers.insert(name, HeaderValue::from_str(v)?)),
                None => drop(parts.headers.remove(name)),
            }
        }
        Ok(())
    };
    // Status and headers only: the body streams through untouched, however big or long-lived.
    if rw.merge.is_none() && rw.set.is_empty() {
        apply_head(&mut parts)?;
        return Ok((Response::from_parts(parts, body), "rewritten"));
    }
    // A body rewrite needs the whole body: at most MAX_BODY of it, within REWRITE_READ_LIMIT. Too big (declared or
    // read), too slow, or an error: a rewrite that can't be done, handled like any other (`on_error`), with the body
    // passed on unchanged: what was read first, then the rest, then its trailers.
    let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
    let read = if declared.is_some_and(|n| n > MAX_BODY) { Read { data: Bytes::new(), trailers: None, rest: Some(body), whole: false } } else { read_up_to(body, MAX_BODY, REWRITE_READ_LIMIT).await };
    let rewritten = if read.whole { rewrite_body(&read.data, rw).ok() } else { None };
    match rewritten {
        Some(new_body) => {
            apply_head(&mut parts)?;
            parts.headers.remove(header::CONTENT_LENGTH);
            // Trailers describe the original body (a checksum, say): not sent with a rewritten one.
            Ok((Response::from_parts(parts, Body::from(new_body)), "rewritten"))
        }
        None if fw.on_error == OnError::Fail => Ok((json_response(StatusCode::BAD_GATEWAY, r#"{"error":"rewrite-failed","by":"fault-proxy"}"#), "rewrite-failed")),
        None => Ok((Response::from_parts(parts, read.into_body()), "rewrite-skipped")),
    }
}

/// How long a body rewrite may spend reading the body before it gives up and passes it on unchanged.
const REWRITE_READ_LIMIT: Duration = Duration::from_secs(30);

/// What `read_up_to` got: `whole` when the body ended cleanly within the cap and the time limit (then `data` is all
/// of it and `trailers` its trailers); otherwise `rest` holds what is still to come (none after an error).
struct Read {
    data: Bytes,
    trailers: Option<rama::http::HeaderMap>,
    rest: Option<Body>,
    whole: bool,
}

impl Read {
    /// The body as it came: what was read, then the rest, then the trailers. A read that failed ends with an error.
    fn into_body(self) -> Body {
        use futures_util::StreamExt as _;
        use rama::http::body::Frame;
        let failed = !self.whole && self.rest.is_none();
        let head = stream::iter([Ok::<_, BoxError>(Frame::data(self.data))].into_iter().chain(self.trailers.map(|t| Ok(Frame::trailers(t)))));
        match self.rest {
            Some(rest) => Body::from_frame_stream(head.chain(rama::http::body::util::BodyStream::new(rest))),
            None if failed => Body::from_frame_stream(head.chain(stream::once(async { Err::<Frame<Bytes>, BoxError>("upstream body ended with an error".into()) }))),
            None => Body::from_frame_stream(head),
        }
    }
}

/// Read `body` until it ends, holds more than `cap` bytes, or `limit` has passed. Nothing is lost: what wasn't
/// read is left in `rest`.
async fn read_up_to(body: Body, cap: usize, limit: Duration) -> Read {
    use futures_util::StreamExt as _;
    let deadline = tokio::time::Instant::now() + limit;
    let mut frames = rama::http::body::util::BodyStream::new(body);
    let mut data = Vec::new();
    let mut trailers = None;
    while data.len() <= cap {
        match tokio::time::timeout_at(deadline, frames.next()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(d) => data.extend_from_slice(&d),
                Err(f) => trailers = f.into_trailers().ok(),
            },
            Ok(Some(Err(_))) => return Read { data: Bytes::from(data), trailers, rest: None, whole: false },
            Ok(None) => return Read { data: Bytes::from(data), trailers, rest: None, whole: true },
            Err(_) => break, // too slow: give up, keep the rest
        }
    }
    Read { data: Bytes::from(data), trailers, rest: Some(Body::from_frame_stream(frames)), whole: false }
}

/// Apply a JSON merge patch (RFC 7386) and JSON Pointer sets to a JSON body.
pub fn rewrite_body(body: &[u8], rw: &Rewrite) -> Result<Vec<u8>> {
    if rw.merge.is_none() && rw.set.is_empty() {
        return Ok(body.to_vec());
    }
    let mut doc: Value = serde_json::from_slice(body).context("upstream body is not JSON")?;
    if let Some(patch) = &rw.merge {
        merge_patch(&mut doc, patch);
    }
    for s in &rw.set {
        *doc.pointer_mut(&s.pointer).with_context(|| format!("pointer {} not found", s.pointer))? = s.value.clone();
    }
    Ok(serde_json::to_vec(&doc)?)
}

fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(Default::default());
            }
            if let Value::Object(t) = target {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                    }
                }
            }
        }
        _ => *target = patch.clone(),
    }
}

/// `real` is the backend's response, for the faults that spoil one (truncate, slow_body).
async fn fail(f: &Fail, real: Option<Response>) -> Result<Response, BoxError> {
    match f.kind {
        // No response at all: the server drops the connection.
        // Explicit mode can't send a TLS alert, an HTTP/2 stream reset or a DNS failure yet: those drop the connection.
        FailKind::Reset => Err(Box::new(DropConnection { reset: true })),
        FailKind::Close | FailKind::TlsAlert | FailKind::H2RstStream | FailKind::DnsFail => Err(Box::new(DropConnection { reset: false })),
        FailKind::Hang => {
            tokio::time::sleep(Duration::from_millis(f.for_ms.unwrap_or(10 * 60 * 1000))).await;
            Err(Box::new(DropConnection { reset: false }))
        }
        FailKind::Malformed => {
            let mut resp = Response::new(Body::from(f.body_text.clone().unwrap_or_else(|| r#"{"data": [1, 2, "#.into())));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok(resp)
        }
        FailKind::SlowBody => {
            // A drip, streamed: 100 ms before the first slice, then the rate (even below 10 bytes a second).
            let resp = real.ok_or_else(|| anyhow!("slow_body needs the real response"))?;
            let (parts, body) = resp.into_parts();
            Ok(Response::from_parts(parts, pace(body, f.bytes_per_sec.unwrap_or(1), Duration::from_millis(100), None, |_| {})))
        }
        FailKind::Truncate => {
            let resp = real.ok_or_else(|| anyhow!("truncate needs the real response"))?;
            let (mut parts, body) = resp.into_parts();
            // Read only past the cut, so a large download or an endless stream is cut too, not waited for.
            let after = (f.after_bytes.unwrap_or(0) as usize).min(MAX_BODY);
            let mut frames = rama::http::body::util::BodyDataStream::new(body);
            let mut read = Vec::new();
            let mut ended = false;
            // Up to the cut and no further: a stream that sends exactly that much and pauses is cut at once.
            while read.len() < after {
                match futures_util::StreamExt::next(&mut frames).await {
                    Some(chunk) => read.extend_from_slice(&chunk.map_err(|e| anyhow!("read upstream body: {e}"))?),
                    None => {
                        ended = true;
                        break;
                    }
                }
            }
            // Promise more than is sent, send `after_bytes`, then error the stream: the client sees a cut-off body.
            // The promise: the whole body when it ended, else the upstream's length, else one byte past the cut.
            let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
            let promised = if ended { read.len() } else { declared.filter(|n| *n > after).unwrap_or(after + 1) };
            parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(promised));
            let cut = Bytes::from(read).slice(..after.min(promised));
            Ok(Response::from_parts(parts, Body::from_stream(stream::iter([Ok::<Bytes, BoxError>(cut), Err(anyhow!("fault: truncate").into())]))))
        }
    }
}

/// Runs `f(complete)` once: when told, or when dropped (complete only if every promised byte went out).
struct Progress<F: FnOnce(bool)> {
    done: Option<F>,
    sent: u64,
    expected: Option<u64>,
}

impl<F: FnOnce(bool)> Progress<F> {
    fn finish(&mut self, complete: bool) {
        if let Some(f) = self.done.take() {
            f(complete);
        }
    }
}

impl<F: FnOnce(bool)> Drop for Progress<F> {
    fn drop(&mut self) {
        // Dropped before the end (the server may stop polling once Content-Length bytes are out, or the client left).
        let complete = self.expected == Some(self.sent);
        self.finish(complete);
    }
}

/// After a pause longer than this (slow origin or slow reader), pacing starts again from now: no burst to catch up.
const STALL: Duration = Duration::from_millis(100);

/// `body` at about `bytes_per_sec`, streamed: a frame is read only when the last one has gone out, the first slice
/// waits `first_delay`, and each slice goes out when the bytes before it would have taken that long at the rate
/// (measured in microseconds from an anchor, so small upstream frames don't add rounding). Trailers pass through.
/// `done(complete)` runs once: at the end of the stream (complete unless fewer than `expected` bytes came), on an
/// error (incomplete), or when the body is dropped early.
fn pace(body: Body, bytes_per_sec: u64, first_delay: Duration, expected: Option<u64>, done: impl FnOnce(bool) + Send + 'static) -> Body {
    use futures_util::StreamExt as _;
    use rama::http::body::Frame;
    let rate = bytes_per_sec.max(1);
    let slice = (rate as usize).div_ceil(10).max(1);
    let anchor = tokio::time::Instant::now() + first_delay;
    let state = (rama::http::body::util::BodyStream::new(body), Bytes::new(), anchor, 0u64, Progress { done: Some(done), sent: 0, expected });
    Body::from_frame_stream(stream::unfold(state, move |(mut inner, mut pending, mut anchor, mut since, mut progress)| async move {
        while pending.is_empty() {
            match inner.next().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => pending = data,
                    Err(trailers) => return Some((Ok(trailers), (inner, pending, anchor, since, progress))),
                },
                Some(Err(e)) => {
                    progress.finish(false);
                    return Some((Err::<Frame<Bytes>, BoxError>(e), (inner, pending, anchor, since, progress)));
                }
                None => {
                    let complete = progress.expected.is_none_or(|n| n == progress.sent);
                    progress.finish(complete);
                    return None;
                }
            }
        }
        let piece = pending.split_to(slice.min(pending.len()));
        let now = tokio::time::Instant::now();
        let mut at = anchor + Duration::from_micros(crate::rules::bytes_us(since, rate));
        if now > at + STALL {
            (anchor, since, at) = (now, 0, now);
        }
        tokio::time::sleep_until(at).await;
        // Woken late (a busy runtime): pace from now, so the slices after it don't go out together to catch up.
        let woke = tokio::time::Instant::now();
        if woke > at + STALL {
            (anchor, since) = (woke, 0);
        }
        since += piece.len() as u64;
        progress.sent += piece.len() as u64;
        Some((Ok(Frame::data(piece)), (inner, pending, anchor, since, progress)))
    }))
}

/// `body` passed through unchanged, frame by frame, while a copy of at most `cap` bytes is kept. `store(copy)` runs
/// once the whole body is in the copy: at the end of the stream, or as soon as it holds `expected` (Content-Length)
/// bytes, since the server may stop polling then. An overflow, an error or an early drop keeps nothing.
fn tee(body: Body, cap: usize, expected: Option<u64>, store: impl FnOnce(Bytes) + Send + 'static) -> Body {
    use futures_util::StreamExt as _;
    let state = (rama::http::body::util::BodyStream::new(body), Some(Vec::new()), Some(store));
    Body::from_frame_stream(stream::unfold(state, move |(mut inner, mut copy, mut store)| async move {
        match inner.next().await {
            Some(Ok(frame)) => {
                if let (Some(buf), Some(data)) = (copy.as_mut(), frame.data_ref()) {
                    if buf.len() + data.len() > cap {
                        copy = None; // too big to keep: stop copying, keep streaming
                    } else {
                        buf.extend_from_slice(data);
                        if expected == Some(buf.len() as u64)
                            && let (Some(whole), Some(f)) = (copy.take(), store.take())
                        {
                            f(Bytes::from(whole));
                        }
                    }
                }
                Some((Ok::<_, BoxError>(frame), (inner, copy, store)))
            }
            Some(Err(e)) => Some((Err(e), (inner, None, store))),
            None => {
                // A clean end short of the declared length is a cut-off body: nothing kept.
                if let (Some(buf), Some(f)) = (copy.filter(|b| expected.is_none_or(|n| n == b.len() as u64)), store.take()) {
                    f(Bytes::from(buf));
                }
                None
            }
        }
    }))
}

/// A stream with some bytes already read off it (while finding the CONNECT request) replayed first.
pub struct PrefixedIo<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
    extensions: Extensions,
    /// Set by the HTTP handler to drop the connection (`ABORT_CLOSE` or `ABORT_RESET`).
    pub abort: Arc<AtomicU8>,
}

const ABORT_CLOSE: u8 = 1;
const ABORT_RESET: u8 = 2;

/// A fault that ends the connection without a response.
#[derive(Debug)]
pub struct DropConnection {
    pub reset: bool,
}

impl std::fmt::Display for DropConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.reset { "fault: reset" } else { "fault: close" })
    }
}

impl std::error::Error for DropConnection {}

/// Turn a close into a TCP reset where the transport supports it.
pub trait Linger {
    fn zero_linger(&self) {}
}

impl Linger for TcpStream {
    fn zero_linger(&self) {
        let _ = self.set_zero_linger();
    }
}

impl Linger for tokio::io::DuplexStream {}

impl<S> PrefixedIo<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix, pos: 0, extensions: Extensions::default(), abort: Arc::default() }
    }
}

impl<S> ExtensionsRef for PrefixedIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Linger + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.abort.load(Ordering::SeqCst) {
            0 => Pin::new(&mut self.inner).poll_write(cx, buf),
            mode => {
                if mode == ABORT_RESET {
                    self.inner.zero_linger();
                }
                Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)))
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use futures_util::StreamExt as _;
    use rama::http::body::Frame;
    use std::sync::{Arc, Mutex};

    type Frames = Vec<Result<Frame<Bytes>, BoxError>>;

    fn body(frames: Frames) -> Body {
        Body::from_frame_stream(stream::iter(frames))
    }

    /// Each frame that comes out, with the (paused) time it arrived.
    async fn drain(b: Body) -> Vec<(Duration, Result<Frame<Bytes>, String>)> {
        let t = tokio::time::Instant::now();
        let mut s = rama::http::body::util::BodyStream::new(b);
        let mut out = Vec::new();
        while let Some(f) = s.next().await {
            out.push((t.elapsed(), f.map_err(|e| e.to_string())));
        }
        out
    }

    fn outcome() -> (Arc<Mutex<Vec<bool>>>, impl FnOnce(bool) + Send + 'static) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (seen, move |c| s.lock().unwrap().push(c))
    }

    #[tokio::test(start_paused = true)]
    async fn a_one_byte_a_second_drip_keeps_its_pace_and_its_trailers() {
        let mut trailers = rama::http::HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        let (done, f) = outcome();
        let out = drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abc"))), Ok(Frame::trailers(trailers))]), 1, Duration::from_millis(100), Some(3), f)).await;
        let at: Vec<u128> = out.iter().map(|(t, _)| t.as_millis()).collect();
        assert_eq!(at, [100, 1100, 2100, 2100], "a byte a second after the first delay; trailers at the end");
        let data: Vec<u8> = out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect();
        assert_eq!(data, b"abc");
        assert!(out.last().unwrap().1.as_ref().unwrap().trailers_ref().is_some_and(|t| t["grpc-status"] == "0"), "trailers pass through");
        assert_eq!(*done.lock().unwrap(), [true]);
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_stall_the_pace_restarts_instead_of_bursting() {
        let (_, f) = outcome();
        let mut s = rama::http::body::util::BodyStream::new(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abcd")))]), 10, Duration::ZERO, None, f));
        s.next().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await; // a slow reader
        let t = tokio::time::Instant::now();
        s.next().await.unwrap().unwrap();
        s.next().await.unwrap().unwrap();
        assert!(t.elapsed() >= Duration::from_millis(100), "the next two bytes are still 100 ms apart, not owed and sent at once: {:?}", t.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_or_a_short_body_is_incomplete() {
        let (done, f) = outcome();
        let out = drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab"))), Err("upstream died".into())]), 1000, Duration::ZERO, Some(10), f)).await;
        assert!(out.last().unwrap().1.is_err());
        assert_eq!(*done.lock().unwrap(), [false], "an error ends it as incomplete");
        let (done, f) = outcome();
        drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab")))]), 1000, Duration::ZERO, Some(10), f)).await;
        assert_eq!(*done.lock().unwrap(), [false], "a clean end short of Content-Length is incomplete");
        let (done, f) = outcome();
        drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab")))]), 1000, Duration::ZERO, Some(2), f)).await;
        assert_eq!(*done.lock().unwrap(), [true]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rewrite_read_keeps_everything_it_does_not_use() {
        let mut trailers = rama::http::HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("abc"));
        let data_of = |out: &[(Duration, Result<Frame<Bytes>, String>)]| -> Vec<u8> { out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect() };
        // Whole, with trailers: both kept, and passed on unchanged as a skip.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"not json"))), Ok(Frame::trailers(trailers.clone()))]), 100, Duration::from_secs(30)).await;
        assert!(r.whole && r.trailers.is_some());
        let out = drain(r.into_body()).await;
        assert_eq!(data_of(&out), b"not json");
        assert!(out.last().unwrap().1.as_ref().unwrap().trailers_ref().is_some_and(|t| t["x-checksum"] == "abc"), "trailers kept on a skip");
        // Over the cap: what was read, then the rest, nothing lost.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"abcdef"))), Ok(Frame::data(Bytes::from_static(b"ghi")))]), 4, Duration::from_secs(30)).await;
        assert!(!r.whole && r.rest.is_some());
        assert_eq!(data_of(&drain(r.into_body()).await), b"abcdefghi");
        // A stream that stalls: given up on at the limit, the rest still flows.
        let slow = Body::from_frame_stream(stream::unfold(0u8, |n| async move {
            match n {
                0 => Some((Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"first"))), 1)),
                1 => {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Some((Ok(Frame::data(Bytes::from_static(b"-late"))), 2))
                }
                _ => None,
            }
        }));
        let t = tokio::time::Instant::now();
        let r = read_up_to(slow, 100, Duration::from_secs(30)).await;
        assert_eq!(t.elapsed(), Duration::from_secs(30), "gave up at the limit");
        assert!(!r.whole);
        assert_eq!(data_of(&drain(r.into_body()).await), b"first-late");
        // An error mid-read: what was read, then the error.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"ab"))), Err("died".into())]), 100, Duration::from_secs(30)).await;
        assert!(!r.whole && r.rest.is_none());
        assert!(drain(r.into_body()).await.last().unwrap().1.is_err());
    }

    #[tokio::test]
    async fn the_capture_copy_is_kept_only_when_whole_and_within_the_cap() {
        let kept = |frames: Frames, cap: usize, expected: Option<u64>| async move {
            let store = Arc::new(Mutex::new(None));
            let s = store.clone();
            let out = drain(tee(body(frames), cap, expected, move |b| *s.lock().unwrap() = Some(b))).await;
            let passed: Vec<u8> = out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect();
            (passed, store.lock().unwrap().take())
        };
        let two = || vec![Ok(Frame::data(Bytes::from_static(b"{\"a\""))), Ok(Frame::data(Bytes::from_static(b":1}")))];
        assert_eq!(kept(two(), 100, None).await, (b"{\"a\":1}".to_vec(), Some(Bytes::from_static(b"{\"a\":1}"))));
        assert_eq!(kept(two(), 5, None).await, (b"{\"a\":1}".to_vec(), None), "over the cap: passed on whole, nothing kept");
        assert_eq!(kept(two(), 100, Some(20)).await.1, None, "ended short of its Content-Length: nothing kept");
        let mut never_ends = two();
        never_ends.push(Err("never finishes cleanly".into()));
        assert_eq!(kept(never_ends, 100, Some(7)).await.1, Some(Bytes::from_static(b"{\"a\":1}")), "kept as soon as Content-Length bytes are in");
    }
}
