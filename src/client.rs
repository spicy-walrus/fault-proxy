//! A small client for the control API (loopback HTTP/1.1, JSON), shared by the CLI and the MCP server.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_CONTROL: &str = "127.0.0.1:8790";

/// `~/.config/fault-proxy`, or `$FAULT_PROXY_HOME`.
pub fn config_dir() -> PathBuf {
    std::env::var_os("FAULT_PROXY_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/fault-proxy"))
}

#[derive(Debug, Clone)]
pub struct Client {
    pub addr: SocketAddr,
    secret: String,
}

impl Client {
    pub fn new(addr: SocketAddr, secret: String) -> Self {
        Self { addr, secret }
    }

    /// Address from `$FAULT_PROXY_CONTROL` (default 127.0.0.1:8790); secret from `$FAULT_PROXY_SECRET` or the file.
    pub fn from_env(dir: &Path) -> Result<Self> {
        let addr = std::env::var("FAULT_PROXY_CONTROL").unwrap_or_else(|_| DEFAULT_CONTROL.into()).parse()?;
        let secret = match std::env::var("FAULT_PROXY_SECRET") {
            Ok(s) => s,
            Err(_) => std::fs::read_to_string(dir.join("control-secret"))
                .with_context(|| format!("no control secret in {} — is `fault-proxy serve` running?", dir.display()))?
                .trim()
                .to_string(),
        };
        Ok(Self { addr, secret })
    }

    /// Call the API. Returns the status and the JSON body (or the raw text as a JSON string).
    pub async fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value)> {
        let mut sock = TcpStream::connect(self.addr).await.with_context(|| format!("fault-proxy is not listening on {}", self.addr))?;
        let body = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            self.secret,
            body.len()
        );
        sock.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        sock.read_to_end(&mut raw).await?;
        parse_response(&raw)
    }

    /// Like `call`, but a non-2xx status is an error carrying the problem detail.
    pub async fn ok(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value> {
        let (status, value) = self.call(method, path, body).await?;
        if !(200..300).contains(&status) {
            bail!("{status}: {}", value.get("detail").and_then(Value::as_str).unwrap_or(&value.to_string()));
        }
        Ok(value)
    }
}

/// Status and JSON body (or the raw text as a JSON string) of a raw HTTP/1.1 response.
fn parse_response(raw: &[u8]) -> Result<(u16, Value)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("malformed response"))?;
    let head = std::str::from_utf8(&raw[..split])?;
    let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("no status"))?;
    let mut payload = raw[split + 4..].to_vec();
    if head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked")) {
        payload = dechunk(&payload)?;
    }
    let value = serde_json::from_slice(&payload).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&payload).into()));
    Ok((status, value))
}

fn dechunk(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("bad chunk"))?;
        let size = usize::from_str_radix(std::str::from_utf8(&data[..line_end])?.split(';').next().unwrap_or("0").trim(), 16)?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        out.extend_from_slice(data.get(..size).ok_or_else(|| anyhow!("short chunk"))?);
        data = data.get(size + 2..).unwrap_or_default();
    }
}

/// A rules file as the daemon should see it: every `body_file` (relative to the file's own folder, and kept inside
/// it) is inlined as `body` (JSON fixtures) or `body_text`. The daemon only reads fixtures under its own `--rules`
/// folder, so documents sent over the API carry their fixtures with them.
pub fn read_document(path: &Path) -> Result<String> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut doc: serde_json::Value = serde_saphyr::from_str(&text).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    inline_body_files(&mut doc, base)?;
    Ok(doc.to_string())
}

fn inline_body_files(v: &mut serde_json::Value, base: &Path) -> Result<()> {
    match v {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(rel)) = map.remove("body_file") {
                if rel.starts_with('/') || rel.split('/').any(|s| s == "..") {
                    return Err(anyhow!("body_file must stay inside the rules folder: {rel}"));
                }
                let bytes = std::fs::read(base.join(&rel)).with_context(|| format!("read fixture {rel}"))?;
                match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(json) => map.insert("body".into(), json),
                    Err(_) => map.insert(
                        "body_text".into(),
                        serde_json::Value::String(String::from_utf8(bytes).map_err(|_| anyhow!("fixture {rel} is binary: serve it from the daemon's --rules folder"))?),
                    ),
                };
            }
            map.values_mut().try_for_each(|x| inline_body_files(x, base))
        }
        serde_json::Value::Array(items) => items.iter_mut().try_for_each(|x| inline_body_files(x, base)),
        _ => Ok(()),
    }
}

/// A query string from `(key, value)` pairs, skipping unset values and percent-encoding the rest.
pub fn query(pairs: &[(&str, Option<String>)]) -> String {
    pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", encode(v))))
        .collect::<Vec<_>>()
        .join("&")
}

fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A file for run evidence (HAR, flows), readable by its owner only (0600). `replace` overwrites an existing file
/// (and narrows its mode); otherwise an existing file is refused, so earlier evidence is never lost.
pub fn evidence_file(path: &Path, replace: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut options = std::fs::OpenOptions::new();
    options.write(true).mode(0o600);
    if replace {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }
    let file = options.open(path)?;
    if replace {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn body_files_are_inlined_relative_to_the_rules_file_and_kept_inside_it() {
        let dir = std::env::temp_dir().join(format!("fp-doc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("fixtures")).unwrap();
        std::fs::write(dir.join("fixtures/bills.json"), r#"{"items":[]}"#).unwrap();
        std::fs::write(dir.join("fixtures/note.txt"), "plain").unwrap();
        let rules = "version: 1\nrules:\n  - id: a\n    match: { path: /a }\n    respond: { status: 200, body_file: fixtures/bills.json }\n  - id: b\n    match: { path: /b }\n    respond:\n      sequence:\n        - { status: 200, body_file: fixtures/note.txt }\n";
        std::fs::write(dir.join("r.yaml"), rules).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&read_document(&dir.join("r.yaml")).unwrap()).unwrap();
        assert_eq!(doc["rules"][0]["respond"]["body"], serde_json::json!({"items": []}));
        assert_eq!(doc["rules"][1]["respond"]["sequence"][0]["body_text"], "plain");
        assert!(!doc.to_string().contains("body_file"));
        // The parsed document is still a valid rules document.
        crate::rules::parse(&doc.to_string()).unwrap();

        std::fs::write(dir.join("bad.yaml"), "version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { body_file: ../secret }\n").unwrap();
        assert!(read_document(&dir.join("bad.yaml")).unwrap_err().to_string().contains("inside the rules folder"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn responses_parse_plain_and_chunked() {
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n{\"a\":1}").unwrap(), (200, serde_json::json!({"a": 1})));
        let chunked = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3;ext\r\n:12\r\nA\r\n}         \r\n0\r\n\r\n";
        assert_eq!(parse_response(chunked).unwrap(), (201, serde_json::json!({"a": 12})));
        // A header that merely mentions "chunked" is not a chunked body.
        assert_eq!(parse_response(b"HTTP/1.1 200 OK\r\nX-Note: chunked\r\n\r\n1\r\nok").unwrap().1, serde_json::json!("1\r\nok"));
        assert!(dechunk(b"5\r\nab").is_err(), "short chunk");
        assert!(dechunk(b"zz\r\n").is_err(), "bad size");
    }

    #[test]
    fn query_skips_unset_values_and_encodes_the_rest() {
        let q = query(&[("limit", Some("5".into())), ("host", None), ("path", Some("/v1/{id} a&b".into()))]);
        assert_eq!(q, "limit=5&path=/v1/%7Bid%7D%20a%26b");
        let f = crate::flows::FlowFilter::from_query(&query(&[("path", Some("/v1/{id}".into()))])).unwrap();
        assert!(f.path.is_some(), "the flow filter decodes what the client encodes");
    }

    #[test]
    fn evidence_files_are_owner_only_and_new_unless_replacing() {
        use std::os::unix::fs::PermissionsExt as _;
        let path = std::env::temp_dir().join(format!("fp-evidence-{}.har", std::process::id()));
        let _ = std::fs::remove_file(&path);
        std::fs::write(&path, "old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(evidence_file(&path, false).is_err(), "an existing file is refused");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        evidence_file(&path, true).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "replacing narrows the mode");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "", "and truncates");
        std::fs::remove_file(&path).unwrap();
        evidence_file(&path, false).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600, "a new file is owner-only");
        std::fs::remove_file(&path).unwrap();
    }
}
