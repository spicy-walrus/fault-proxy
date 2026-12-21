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
    let header = |name: &str| head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case(name)).map(|(_, v)| v.trim().to_ascii_lowercase()));
    if header("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        payload = dechunk(&payload)?;
    } else if let Some(len) = header("content-length") {
        let len: usize = len.parse().map_err(|_| anyhow!("the daemon's reply has a bad Content-Length"))?;
        if payload.len() != len {
            bail!("the daemon's reply was cut off ({} of {len} bytes)", payload.len());
        }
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
            // The last chunk, then the blank line that ends the message (no trailers are sent): anything else is cut off.
            return if data.starts_with(b"\r\n") { Ok(out) } else { Err(anyhow!("the daemon's reply was cut off (no end of message)")) };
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

/// Run evidence (a HAR) written safely: `stage` creates a private (0600) temporary file beside `path` straight away,
/// so a bad path fails before anything irreversible happens (ending a session); `publish` writes the content there
/// and only then moves the complete file into place. Until then a file already at `path` is untouched. With
/// `replace` false, an existing file at `path` is refused, at stage time and again at publish (no-replace link).
/// Something other than a file at `path` is refused at stage time. Dropping removes the temporary file.
pub struct Staged {
    path: PathBuf,
    tmp: PathBuf,
    /// Held open from stage to publish: the content goes through this handle, so it stays the private file made
    /// here even if something removes or replaces the name meanwhile.
    file: std::fs::File,
    /// (device, inode) of that file: only a file still matching it is moved into place or cleaned up.
    id: (u64, u64),
    replace: bool,
}

fn file_id(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (m.dev(), m.ino())
}

impl Staged {
    pub fn stage(path: &Path, replace: bool) -> std::io::Result<Staged> {
        use std::os::unix::fs::OpenOptionsExt as _;
        match std::fs::symlink_metadata(path) {
            Ok(_) if !replace => return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "a file is already there (choose a new name)")),
            Ok(m) if !m.is_file() => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "something other than a file is there")),
            _ => {}
        }
        let name = path.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path"))?;
        let tmp = path.with_file_name(format!(".{}.partial-{}", name.to_string_lossy(), std::process::id()));
        let file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        let id = file_id(&file.metadata()?);
        Ok(Staged { path: path.to_path_buf(), tmp, file, id, replace })
    }

    /// Whether the temporary name still holds the file made at stage time.
    fn still_ours(&self) -> bool {
        std::fs::symlink_metadata(&self.tmp).is_ok_and(|m| file_id(&m) == self.id)
    }

    pub fn publish(mut self, text: &str) -> std::io::Result<()> {
        std::io::Write::write_all(&mut self.file, text.as_bytes())?;
        self.file.sync_all()?;
        if !self.still_ours() {
            return Err(std::io::Error::other("the temporary file was moved or replaced; nothing was published"));
        }
        if self.replace {
            std::fs::rename(&self.tmp, &self.path)?;
        } else {
            // A link fails if something appeared at path meanwhile. Drives without hard links
            // (ENOTSUP on macOS, EPERM on Linux FAT) get the same promise from create_new, at the cost of copying.
            match std::fs::hard_link(&self.tmp, &self.path) {
                Err(e) if matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) => {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&self.path)?;
                    let made = file_id(&out.metadata()?);
                    if let Err(e) = std::io::Write::write_all(&mut out, text.as_bytes()).and_then(|()| out.sync_all()) {
                        // Never leave a partial file under the final name: remove the one made here (and only it).
                        if std::fs::symlink_metadata(&self.path).is_ok_and(|m| file_id(&m) == made) {
                            let _ = std::fs::remove_file(&self.path);
                        }
                        return Err(e);
                    }
                }
                other => other?,
            }
            // Published: the leftover temporary name is tidied up by Drop (a failure there loses nothing).
        }
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // The temporary name, if it still holds the file made at stage time (unpublished, or a second link to the
        // published file): never a different file now under that name.
        if self.still_ours() {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// Whether the daemon says it supports `feature` (in `/v1/health`): asked before a step that can't be undone, such
/// as ending a session with a share-safe HAR, so an older daemon is caught before anything is lost.
pub async fn supports(c: &Client, feature: &str) -> Result<bool> {
    let health = c.ok("GET", "/v1/health", None).await?;
    Ok(health.get("features").and_then(Value::as_array).is_some_and(|f| f.iter().any(|x| x == feature)))
}

/// Only the fields of an end summary that are meant to be shown: anything else in the reply is not echoed.
pub fn summary_fields(v: &Value) -> Value {
    let mut out = serde_json::Map::new();
    for k in ["ended", "flows", "rules", "expectations"] {
        if let Some(x) = v.get(k) {
            out.insert(k.into(), x.clone());
        }
    }
    Value::Object(out)
}

/// A session-end reply that is really the summary of session `name`: `ended` names it, `flows.total` is a count,
/// and `expectations` is a list of results. Anything else (a truncated or foreign body) leaves the outcome unknown
/// and must not read as a pass.
pub fn is_end_summary(v: &Value, name: &str) -> bool {
    v.get("ended").and_then(Value::as_str) == Some(name)
        && v.pointer("/flows/total").is_some_and(Value::is_u64)
        && v.get("expectations").and_then(Value::as_array).is_some_and(|e| e.iter().all(|x| x.get("passed").is_some_and(Value::is_boolean)))
}

/// Why `v` must not be written as the HAR that was asked for: not a HAR (`log.entries` a list of objects), or, when
/// `share` was asked for, not marked share-safe (a daemon older than this client ignores `share` and returns the full
/// HAR, with literal paths and captured bodies).
pub fn har_problem(v: &Value, share: bool) -> Option<&'static str> {
    match v.pointer("/log/entries").and_then(Value::as_array) {
        Some(entries) if entries.iter().all(|e| e.get("request").is_some_and(Value::is_object) && e.get("response").is_some_and(Value::is_object)) => {
            (share && v.pointer("/log/_shared") != Some(&Value::Bool(true))).then_some("the daemon ignored share (is it older than this client?), so it may hold full paths and bodies")
        }
        _ => Some("the daemon's reply is not a HAR"),
    }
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
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{\"a\":1}").is_err(), "short of Content-Length");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n{}").is_err(), "a Content-Length that isn't a number");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n").is_err(), "the last chunk without the end of the message");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n").is_err(), "no last chunk");
    }

    #[test]
    fn query_skips_unset_values_and_encodes_the_rest() {
        let q = query(&[("limit", Some("5".into())), ("host", None), ("path", Some("/v1/{id} a&b".into()))]);
        assert_eq!(q, "limit=5&path=/v1/%7Bid%7D%20a%26b");
        let f = crate::flows::FlowFilter::from_query(&query(&[("path", Some("/v1/{id}".into()))])).unwrap();
        assert!(f.path.is_some(), "the flow filter decodes what the client encodes");
    }

    #[test]
    fn staged_evidence_never_touches_an_existing_file_until_it_is_complete() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("fp-staged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.har");
        std::fs::write(&path, "yesterday").unwrap();
        // Staged but never published (the end failed): the old file is untouched and nothing is left behind.
        drop(Staged::stage(&path, true).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "yesterday");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file left");
        assert!(Staged::stage(&path, false).is_err(), "no-replace refuses an existing file up front");
        assert!(Staged::stage(&dir.join("missing/run.har"), true).is_err(), "a bad folder fails at stage time");
        std::fs::create_dir(dir.join("folder.har")).unwrap();
        assert!(Staged::stage(&dir.join("folder.har"), true).is_err(), "a folder at the path fails at stage time, before anything ends");
        std::fs::remove_dir(dir.join("folder.har")).unwrap();
        // The temporary name replaced by someone else's file meanwhile: not published, and their file is not deleted.
        let staged = Staged::stage(&path, true).unwrap();
        let tmp = staged.tmp.clone();
        std::fs::remove_file(&tmp).unwrap();
        std::fs::write(&tmp, "theirs").unwrap();
        assert!(staged.publish("mine").is_err());
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "theirs", "left alone");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "yesterday", "the target untouched");
        std::fs::remove_file(&tmp).unwrap();
        // Published with replace: complete, owner-only, and only then in place.
        Staged::stage(&path, true).unwrap().publish("today").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "today");
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // No-replace: a file that appears between stage and publish is not overwritten.
        let new = dir.join("new.har");
        let staged = Staged::stage(&new, false).unwrap();
        std::fs::write(&new, "someone else").unwrap();
        assert!(staged.publish("mine").is_err());
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "someone else");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2, "only run.har and new.har");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_real_summary_or_har_is_trusted() {
        use serde_json::json;
        let ok = json!({"ended": "s", "flows": {"total": 1}, "expectations": [{"passed": true}]});
        assert!(is_end_summary(&ok, "s"));
        assert!(!is_end_summary(&ok, "other"), "another session's summary");
        for bad in [json!("{\"flows\": {"), json!({"ended": "s", "expectations": []}), json!({"ended": "s", "flows": {}, "expectations": []}), json!({"ended": "s", "flows": {"total": 1}, "expectations": [{"passed": "yes"}]}), json!({"ended": "s", "flows": {"total": 1}, "expectations": {}})] {
            assert!(!is_end_summary(&bad, "s"), "{bad}");
        }
        let entry = json!({"request": {}, "response": {}});
        assert_eq!(har_problem(&json!({"log": {"entries": [entry]}}), false), None);
        assert!(har_problem(&json!({"log": {"entries": [{}]}}), false).is_some(), "an entry needs a request and a response");
        assert_eq!(har_problem(&json!({"log": {"_shared": true, "entries": []}}), true), None);
        assert!(har_problem(&json!({"log": {"entries": []}}), true).is_some_and(|p| p.contains("ignored share")), "an old daemon's full HAR");
        assert!(har_problem(&json!({"log": {"_shared": false, "entries": []}}), true).is_some());
        for bad in [serde_json::Value::Null, json!({"log": {}}), json!({"log": {"entries": [null]}})] {
            assert_eq!(har_problem(&bad, false), Some("the daemon's reply is not a HAR"), "{bad}");
        }
    }

}
