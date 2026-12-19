//! The control API (docs/spec/02-control-api.md): JSON over HTTP on loopback, bearer secret from a 0600 file.
//! This version has one session, `default`.

use std::convert::Infallible;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use rama::Service as _;
use rama::http::body::util::BodyExt as _;
use rama::http::server::HttpServer;
use rama::http::{Body, HeaderValue, Method, Request, Response, StatusCode, header};
use rama::service::service_fn;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;

use crate::proxy::{PrefixedIo, Shared};
use crate::rules::{self, Expectation, Match, Rule};

pub const SESSION: &str = "default";

/// Read the control secret, creating it (32 random bytes, hex, mode 0600) on first use.
pub fn load_or_create_secret(path: &Path) -> Result<String> {
    if let Ok(s) = std::fs::read_to_string(path) {
        return Ok(s.trim().to_string());
    }
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    let secret = hex::encode(bytes);
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(secret.as_bytes())?;
    Ok(secret)
}

/// SHA-256 fingerprint of a DER certificate, as `AB:CD:…`.
pub fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der).iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub struct Control {
    pub shared: Arc<Shared>,
    pub secret: String,
    pub proxy_addr: std::net::SocketAddr,
}

/// Serve the control API until the listener fails.
pub async fn serve(listener: TcpListener, control: Arc<Control>) -> Result<()> {
    loop {
        let (sock, _) = listener.accept().await?;
        let control = control.clone();
        tokio::spawn(async move {
            let scope = control.shared.scope.clone();
            let svc = service_fn(move |req: Request| {
                let control = control.clone();
                async move { Ok::<_, Infallible>(route(req, &control).await) }
            });
            let _ = HttpServer::auto(scope).service(svc).serve(PrefixedIo::new(sock, Vec::new())).await;
        });
    }
}

fn reply(status: StatusCode, body: Value) -> Response {
    let mut resp = Response::new(Body::from(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// RFC 9457 problem details.
fn problem(status: StatusCode, detail: impl Into<String>) -> Response {
    let mut resp = reply(status, json!({"title": status.canonical_reason().unwrap_or("error"), "status": status.as_u16(), "detail": detail.into()}));
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/problem+json"));
    resp
}

#[derive(Deserialize)]
struct WaitBody {
    #[serde(rename = "match")]
    matcher: Match,
    #[serde(default = "one")]
    count: u64,
    #[serde(default = "five_seconds")]
    timeout_ms: u64,
}

fn one() -> u64 {
    1
}

fn five_seconds() -> u64 {
    5000
}

async fn route(req: Request, c: &Control) -> Response {
    let authorised = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|token| constant_time_eq(token.as_bytes(), c.secret.as_bytes()));
    if !authorised {
        return problem(StatusCode::UNAUTHORIZED, "send Authorization: Bearer <secret from the control-secret file>");
    }
    let method = req.method().clone();
    let path = req.uri().path_or_root().into_owned();
    let query = req.uri().request_target().split_once('?').map(|(_, q)| q.to_string()).unwrap_or_default();
    let body = match req.into_body().collect().await {
        Ok(b) => b.to_bytes(),
        Err(e) => return problem(StatusCode::BAD_REQUEST, format!("read body: {e}")),
    };
    let segments: Vec<&str> = path.trim_matches('/').split('/').collect();
    let now = Instant::now();
    let shared = &c.shared;
    let session_ok = |s: &str| s == SESSION;

    macro_rules! engine {
        () => {
            match shared.engine.lock() {
                Ok(e) => e,
                Err(_) => return problem(StatusCode::INTERNAL_SERVER_ERROR, "engine lock poisoned"),
            }
        };
    }

    match (&method, segments.as_slice()) {
        (&Method::GET, ["v1", "health"]) => reply(
            StatusCode::OK,
            json!({"version": env!("CARGO_PKG_VERSION"), "proxy": c.proxy_addr.to_string(), "ca_sha256": fingerprint(shared.ca.cert_der()), "sessions": [SESSION]}),
        ),
        (&Method::GET, ["v1", "ca"]) => reply(StatusCode::OK, json!({"sha256": fingerprint(shared.ca.cert_der()), "der_base64": base64_encode(shared.ca.cert_der())})),
        (&Method::POST, ["v1", "lint"]) => match parse_doc(&body) {
            Ok(doc) => reply(StatusCode::OK, json!({"valid": true, "rules": doc.rules.len()})),
            Err(e) => reply(StatusCode::OK, json!({"valid": false, "problems": e.lines().collect::<Vec<_>>()})),
        },
        (_, ["v1", "sessions", s, ..]) if !session_ok(s) => problem(StatusCode::NOT_FOUND, format!("no session {s}: this version has one session, {SESSION}")),
        (&Method::GET, ["v1", "sessions", _]) => {
            let e = engine!();
            reply(StatusCode::OK, json!({"id": SESSION, "rules": e.rules(), "expectations": e.verify(), "write_block": e.write_block}))
        }
        (&Method::GET, ["v1", "sessions", _, "rules"]) => reply(StatusCode::OK, json!({"rules": engine!().rules()})),
        (&Method::POST, ["v1", "sessions", _, "rules"]) => {
            let rule: Rule = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("not a rule: {e}")),
            };
            let problems = rules::validate(&rules::Document { version: 1, rules: vec![rule.clone()], ..Default::default() });
            if !problems.is_empty() {
                return problem(StatusCode::UNPROCESSABLE_ENTITY, problems.join("; "));
            }
            let first = !query.contains("position=last");
            match engine!().arm(rule, first, now) {
                Ok(id) => reply(StatusCode::CREATED, json!({"id": id})),
                Err(e) => problem(StatusCode::CONFLICT, e),
            }
        }
        (&Method::DELETE, ["v1", "sessions", _, "rules"]) => {
            engine!().disarm_all();
            reply(StatusCode::OK, json!({"disarmed": "all"}))
        }
        (&Method::DELETE, ["v1", "sessions", _, "rules", id]) => {
            if engine!().disarm(id) { reply(StatusCode::OK, json!({"disarmed": id})) } else { problem(StatusCode::NOT_FOUND, format!("no armed rule {id}")) }
        }
        (&Method::POST, ["v1", "sessions", _, "scenarios"]) => match parse_doc(&body) {
            Ok(doc) => {
                let mut e = engine!();
                let mut ids = Vec::new();
                for rule in doc.rules {
                    match e.arm(rule, false, now) {
                        Ok(id) => ids.push(id),
                        Err(err) => return problem(StatusCode::CONFLICT, err),
                    }
                }
                for exp in doc.expect {
                    if let Err(err) = e.expect(exp, now) {
                        return problem(StatusCode::UNPROCESSABLE_ENTITY, err);
                    }
                }
                reply(StatusCode::CREATED, json!({"armed": ids}))
            }
            Err(e) => problem(StatusCode::UNPROCESSABLE_ENTITY, e),
        },
        (&Method::POST, ["v1", "sessions", _, "expect"]) => {
            let list: Vec<Expectation> = match serde_json::from_slice(&body) {
                Ok(l) => l,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected a list of expectations: {e}")),
            };
            let mut e = engine!();
            for exp in list {
                if let Err(err) = e.expect(exp, now) {
                    return problem(StatusCode::UNPROCESSABLE_ENTITY, err);
                }
            }
            reply(StatusCode::OK, json!({"expectations": e.verify()}))
        }
        (&Method::POST, ["v1", "sessions", _, "verify"]) => {
            let results = engine!().verify();
            let passed = results.iter().all(|r| r.passed);
            reply(StatusCode::OK, json!({"passed": passed, "expectations": results}))
        }
        (&Method::POST, ["v1", "sessions", _, "reset"]) => {
            engine!().reset(now);
            if let Ok(mut f) = shared.flows.lock() {
                f.clear();
            }
            reply(StatusCode::OK, json!({"reset": true}))
        }
        (&Method::GET, ["v1", "sessions", _, "flows"]) => {
            let flows = shared.flows.lock().map(|f| f.list()).unwrap_or_default();
            let limit = query_param(&query, "limit").and_then(|v| v.parse().ok()).unwrap_or(100usize).min(1000);
            let host = query_param(&query, "host");
            let outcome = query_param(&query, "outcome");
            let picked: Vec<_> = flows
                .into_iter()
                .rev()
                .filter(|f| host.as_deref().is_none_or(|h| f.host == h))
                .filter(|f| outcome.as_deref().is_none_or(|o| f.outcome == o))
                .take(limit)
                .collect();
            reply(StatusCode::OK, json!({"flows": picked}))
        }
        (&Method::GET, ["v1", "sessions", _, "summary"]) => {
            let summary = shared.flows.lock().map(|f| f.summary()).unwrap_or_default();
            let e = engine!();
            reply(StatusCode::OK, json!({"flows": summary, "rules": e.rules(), "expectations": e.verify()}))
        }
        (&Method::POST, ["v1", "sessions", _, "wait"]) => {
            let w: WaitBody = match serde_json::from_slice(&body) {
                Ok(w) => w,
                Err(e) => return problem(StatusCode::BAD_REQUEST, format!("expected {{match, count?, timeout_ms?}}: {e}")),
            };
            let deadline = now + Duration::from_millis(w.timeout_ms.min(120_000));
            let since = query_param(&query, "since").and_then(|v| v.parse::<u64>().ok()).map(Duration::from_millis);
            let since = since.map_or(Instant::now() - Duration::from_secs(24 * 3600), |d| now - d);
            loop {
                let seen = match engine!().count_matching(&w.matcher, since) {
                    Ok(n) => n,
                    Err(e) => return problem(StatusCode::UNPROCESSABLE_ENTITY, e),
                };
                if seen >= w.count {
                    return reply(StatusCode::OK, json!({"matched": seen}));
                }
                if Instant::now() >= deadline {
                    return problem(StatusCode::REQUEST_TIMEOUT, format!("saw {seen} of {} matching requests", w.count));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        _ => problem(StatusCode::NOT_FOUND, format!("no route {method} {path}")),
    }
}

fn parse_doc(body: &[u8]) -> Result<rules::Document, String> {
    let text = std::str::from_utf8(body).map_err(|_| "body is not UTF-8".to_string())?;
    rules::parse(text).map_err(|e| e.to_string())
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}
