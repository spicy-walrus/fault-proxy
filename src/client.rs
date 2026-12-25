//! A small client for the control API (loopback HTTP/1.1, JSON), shared by the CLI and the MCP server.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub const DEFAULT_CONTROL: &str = "127.0.0.1:8790";

/// `~/.config/fault-proxy`, or `$FAULT_PROXY_HOME`.
pub fn config_dir() -> PathBuf {
    named_dir().unwrap_or_else(usual_dir)
}

/// The folder that `$FAULT_PROXY_HOME` names. Empty, it names none.
pub fn named_dir() -> Option<PathBuf> {
    std::env::var_os("FAULT_PROXY_HOME").filter(|d| !d.is_empty()).map(PathBuf::from)
}

/// The user's own folder. Windows sets no `HOME`: without this the keys would land in whatever folder zesty is started from.
pub fn home() -> Option<PathBuf> {
    if cfg!(windows) { std::env::home_dir().filter(|h| h.is_absolute()) } else { std::env::var_os("HOME").map(PathBuf::from) }
}

/// `~/.config/fault-proxy`, whatever `$FAULT_PROXY_HOME` says.
pub fn usual_dir() -> PathBuf {
    home().unwrap_or_default().join(".config/fault-proxy")
}

/// Where the daemon is: `$FAULT_PROXY_CONTROL`, or the usual address.
pub fn control_address() -> Result<SocketAddr> {
    std::env::var("FAULT_PROXY_CONTROL").unwrap_or_else(|_| DEFAULT_CONTROL.into()).parse().context("FAULT_PROXY_CONTROL isn't an IP address and port, such as 127.0.0.1:8790")
}

/// Whether a zesty-fault-proxy answers there. Asked without a secret: it says no to that in its own words, and not which version it is.
pub async fn is_zesty(addr: SocketAddr) -> bool {
    tokio::task::spawn_blocking(move || is_zesty_now(addr)).await.unwrap_or(false)
}

fn is_zesty_now(addr: SocketAddr) -> bool {
    use std::io::{Read as _, Write as _};
    let limit = std::time::Duration::from_secs(1);
    let until = std::time::Instant::now() + limit;
    let ask = || {
        let mut sock = std::net::TcpStream::connect_timeout(&addr, limit).ok()?;
        sock.write_all(format!("GET /v1/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).ok()?;
        let mut raw = [0; 4096]; // its answer is one short sentence: nobody can keep us here with a long one
        let mut n = 0;
        // All of it within the limit, not each piece of it.
        loop {
            sock.set_read_timeout(Some(until.checked_duration_since(std::time::Instant::now()).filter(|left| !left.is_zero())?)).ok()?;
            match sock.read(&mut raw[n..]) {
                Ok(more @ 1..) => n += more,
                _ => break,
            }
        }
        let (status, said) = parse_response(&raw[..n]).ok()?;
        Some(status == 401 && said["detail"].as_str()?.contains("control-secret file"))
    };
    ask().unwrap_or(false)
}

/// The usual address, if `addr` is another one and a zesty-fault-proxy answers there.
pub async fn another(addr: SocketAddr) -> Option<SocketAddr> {
    let usual = DEFAULT_CONTROL.parse().ok()?;
    tokio::task::spawn_blocking(move || another_now(addr, usual)).await.ok().flatten()
}

fn another_now(addr: SocketAddr, usual: SocketAddr) -> Option<SocketAddr> {
    (addr != usual && is_zesty_now(usual)).then_some(usual)
}

/// For whoever looks in the wrong place.
fn elsewhere(other: Option<SocketAddr>) -> String {
    other.map_or(String::new(), |a| format!(". Another zesty answers at {a}"))
}

async fn connect(addr: SocketAddr) -> Result<TcpStream> {
    // Linux would try for two minutes.
    let e = match tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect(addr)).await {
        Ok(Ok(sock)) => return Ok(sock),
        Ok(Err(e)) => e,
        Err(_) => std::io::ErrorKind::TimedOut.into(),
    };
    let what = match e.kind() {
        std::io::ErrorKind::ConnectionRefused => format!("zesty-fault-proxy is not listening on {addr}"),
        std::io::ErrorKind::TimedOut => format!("what answers at {addr} isn't zesty-fault-proxy, or it hangs"), // as `stop` says
        _ => format!("{addr} can't be reached"),
    };
    let other = elsewhere(another(addr).await);
    Err(e).with_context(|| format!("{what}{other}"))
}

#[derive(Debug, Clone)]
pub struct Client {
    pub addr: SocketAddr,
    secret: String,
    /// Who is calling, to stand beside the rules it arms: at most `BY_MAX` characters are sent.
    pub by: Option<String>,
    /// An agent's tools are: every change says so, and zesty then lets it take away only what agents made.
    pub agent: bool,
    /// The most of a reply read: `MAX_REPLY` (a field so a test can check the limit with a small one).
    max_reply: usize,
}

impl Client {
    pub fn new(addr: SocketAddr, secret: String) -> Self {
        Self { addr, secret, by: None, agent: false, max_reply: MAX_REPLY }
    }

    /// With the secret in `dir` and no other: `$FAULT_PROXY_SECRET` may be for another daemon. None there yet: with none.
    pub fn of_folder(addr: SocketAddr, dir: &Path) -> Self {
        Self::new(addr, std::fs::read_to_string(dir.join("control-secret")).unwrap_or_default().trim().to_string())
    }

    /// Address from `$FAULT_PROXY_CONTROL` (default 127.0.0.1:8790); secret from `$FAULT_PROXY_SECRET` or the file.
    pub fn from_env(dir: &Path) -> Result<Self> {
        let addr = control_address()?;
        let secret = match std::env::var("FAULT_PROXY_SECRET") {
            Ok(s) => s,
            Err(_) => std::fs::read_to_string(dir.join("control-secret"))
                .with_context(|| format!("no control secret in {} — has it been started? `zesty-fault-proxy start`{}", dir.display(), elsewhere(DEFAULT_CONTROL.parse().ok().and_then(|usual| another_now(addr, usual)))))?
                .trim()
                .to_string(),
        };
        Ok(Self::new(addr, secret))
    }

    pub fn named(self, by: impl Into<String>) -> Self {
        Self { by: Some(by.into()), ..self }
    }

    /// Call the API. Returns the status and the JSON body (or the raw text as a JSON string). A daemon that stops
    /// answering is given up on after a deadline (a `wait` gets its own timeout plus a margin), and a reply is read
    /// up to MAX_REPLY; a give-up says the outcome is unknown, and nothing is retried.
    pub async fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value)> {
        let limit = deadline_for(method, path, body);
        let unknown = || {
            let what = if method == "DELETE" { " (the session may or may not have ended)" } else { "" };
            anyhow!("no complete reply from zesty-fault-proxy within {}s: the outcome is unknown{what}", limit.as_secs())
        };
        tokio::time::timeout(limit, self.exchange(method, path, body)).await.map_err(|_| unknown())?
    }

    async fn exchange(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value)> {
        let mut sock = connect(self.addr).await?;
        let body = body.unwrap_or("");
        // In the query and not in a header: a zesty that doesn't know it refuses, where it would pass over a header and undo.
        let mark = if !self.agent || method == "GET" { "" } else if path.contains('?') { "&agent=1" } else { "?agent=1" };
        // Its name comes from elsewhere: nothing in it may start another header.
        let by: String = self.by.iter().flat_map(|b| b.chars()).filter(|c| !c.is_control()).take(BY_MAX).collect();
        let by = if by.trim().is_empty() { String::new() } else { format!("Armed-By: {by}\r\n") };
        let req = format!(
            "{method} {path}{mark} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n{by}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            self.secret,
            body.len()
        );
        sock.write_all(req.as_bytes()).await?;
        let mut raw = Vec::new();
        (&mut sock).take(self.max_reply as u64 + 1).read_to_end(&mut raw).await?;
        if raw.len() > self.max_reply {
            bail!("the daemon's reply is over {} MB; not read", self.max_reply.div_ceil(1024 * 1024));
        }
        parse_response(&raw)
    }

    /// Like `call`, for whoever takes the answer for zesty's. Each route says something when it says yes: with nothing in it, a reader
    /// would find no list, no warning, and take that for none.
    pub async fn read(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, Value)> {
        let (status, value) = self.call(method, path, body).await?;
        if (200..300).contains(&status) && value.as_object().is_none_or(serde_json::Map::is_empty) {
            bail!("the daemon's answer says nothing that can be read, so the outcome is unknown");
        }
        Ok((status, value))
    }

    /// Open a reply that keeps coming (`flows/stream`): its status, and its body to read as it arrives. Asked for over
    /// HTTP/1.0, so the body is plain text without chunk framing, and ends with the connection. The caller sets the
    /// deadlines.
    pub async fn stream(&self, path: &str, last_event_id: Option<u64>) -> Result<(u16, BufReader<TcpStream>)> {
        let mut sock = connect(self.addr).await?;
        let resume = last_event_id.map(|id| format!("Last-Event-ID: {id}\r\n")).unwrap_or_default();
        sock.write_all(format!("GET {path} HTTP/1.0\r\nHost: {}\r\nAuthorization: Bearer {}\r\n{resume}\r\n", self.addr, self.secret).as_bytes()).await?;
        let mut body = BufReader::new(sock);
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            if (&mut body).take(MAX_HEAD - head.len() as u64).read_until(b'\n', &mut head).await? == 0 {
                bail!("malformed response");
            }
        }
        Ok((status_of(std::str::from_utf8(&head)?)?, body))
    }

    /// Like `read`, but a non-2xx status is an error carrying the problem detail.
    pub async fn ok(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value> {
        let (status, value) = self.read(method, path, body).await?;
        if !(200..300).contains(&status) {
            bail!(Refused { status, detail: value.get("detail").and_then(Value::as_str).map_or_else(|| value.to_string(), str::to_string) });
        }
        Ok(value)
    }
}

/// The list `key` of a reply, where an empty one lets something out or says that all is well: none at all is an error then.
pub fn list<'a>(reply: &'a Value, key: &str, what: &str) -> Result<&'a Vec<Value>> {
    reply[key].as_array().with_context(|| format!("{what} isn't known: the daemon's answer has no list of them"))
}

/// After an undo: the daemon says that a write may be real now (`note`) or that none is (`now`), unless there was nothing to undo.
/// With neither, nobody may take it for the second.
pub fn says_what_gets_out(undone: &Value) -> Result<()> {
    let says = undone["note"].is_string() || undone["now"].is_string() || undone["count"] == 0;
    if says { Ok(()) } else { bail!("it is undone, but whether a write reaches the real API now isn't known: the daemon doesn't say") }
}

/// Whether the address refused: only then is no daemon there. Any other failure says nothing of that.
pub fn nobody_there(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
}

/// The daemon's answer was no: a status that isn't 2xx, and why.
#[derive(Debug, thiserror::Error)]
#[error("{status}: {detail}")]
pub struct Refused {
    pub status: u16,
    detail: String,
}

/// The most of a control reply read (a HAR of 10,000 flows with captured bodies is well under this).
const MAX_REPLY: usize = 256 * 1024 * 1024;

/// The longest name a client may give itself.
pub const BY_MAX: usize = 40;

/// The most of a streamed reply's head read.
const MAX_HEAD: u64 = 64 * 1024;

/// How long to wait for a reply: a `wait` for its own `timeout_ms` (default 5 s, at most 120 s) plus 10 s, anything
/// else 60 s (a large HAR takes a moment to build).
fn deadline_for(method: &str, path: &str, body: Option<&str>) -> std::time::Duration {
    let (route, query) = path.split_once('?').unwrap_or((path, ""));
    // Only the two wait routes (`POST /v1/sessions/NAME/wait` and `.../flows/wait`), not a session or rule that
    // happens to be named "wait".
    let segments: Vec<&str> = route.trim_start_matches('/').split('/').collect();
    let most = |secs| crate::device::wait(std::time::Duration::from_secs(secs), "FAULT_PROXY_TEST_ANSWER_MS");
    let is_wait = method == "POST" && matches!(segments.as_slice(), ["v1", "sessions", _, "wait"] | ["v1", "sessions", _, "flows", "wait"]);
    if is_wait {
        let in_query = query.split('&').find_map(|kv| kv.strip_prefix("timeout_ms=")?.parse::<u64>().ok());
        let in_body = body.and_then(|b| serde_json::from_str::<Value>(b).ok()).and_then(|v| v.get("timeout_ms")?.as_u64());
        let ms = in_query.or(in_body).unwrap_or(5_000).min(120_000);
        std::time::Duration::from_millis(ms) + most(10)
    } else {
        most(60)
    }
}

fn status_of(head: &str) -> Result<u16> {
    head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| anyhow!("no status"))
}

/// Status and JSON body (or the raw text as a JSON string) of a raw HTTP/1.1 response.
fn parse_response(raw: &[u8]) -> Result<(u16, Value)> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("the daemon stopped before it answered, so the outcome is unknown (a run being saved then may be in `runs list`)"))?;
    let head = std::str::from_utf8(&raw[..split])?;
    let status = status_of(head)?;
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
        // Each chunk ends with CRLF: anything else is not this framing.
        if data.get(size..size + 2) != Some(b"\r\n") {
            bail!("bad chunk end");
        }
        data = &data[size + 2..];
    }
}

/// A rules file as the daemon should see it: every `body_file` (relative to the file's own folder, and kept inside
/// it) is inlined as `body` (JSON fixtures) or `body_text`. The daemon only reads fixtures under its own `--rules`
/// folder, so documents sent over the API carry their fixtures with them. Also the numbers that change on the way.
pub fn read_document(path: &Path) -> Result<(String, Vec<String>)> {
    let text = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let mut doc: serde_json::Value = crate::yaml::read(&text).map_err(|e| anyhow!("{}: {e}", path.display()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let mut warnings = crate::yaml::warnings(&text);
    inline_body_files(&mut doc, base, &mut warnings)?;
    // Here, where a mistake still has its place in the file: what is sent is one line of JSON.
    if let Err(e @ crate::rules::RulesError::Parse(_)) = crate::rules::parse(&text) {
        bail!("{}: {e}", path.display());
    }
    Ok((doc.to_string(), warnings))
}

/// The path of fixture `rel` under `base`, if it really is inside: no absolute path or `..`, and, followed
/// through any symlinks, still under `base` (a link in the rules folder must not reach a file outside it).
/// An error goes to the app and into its flow: it names `rel` only, never where the folder is.
pub fn fixture_path(base: &Path, rel: &str) -> Result<PathBuf> {
    // A rules file named without a folder (`app.yaml`) has an empty parent: that is the current folder.
    let base = if base.as_os_str().is_empty() { Path::new(".") } else { base };
    let p = Path::new(rel);
    if p.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        bail!("body_file must stay inside the rules folder: {rel}");
    }
    let (root, file) = (std::fs::canonicalize(base).context("rules folder")?, std::fs::canonicalize(base.join(p)).with_context(|| format!("read fixture {rel}"))?);
    if !file.starts_with(&root) {
        bail!("body_file must stay inside the rules folder: {rel} leads outside it");
    }
    Ok(file)
}

/// Inline `body_file` where the rules format has it, and nowhere else: a rule's `respond`, and each answer in its
/// `sequence`. A `body_file` key inside a fixture body or a match is the app's data, left as it is.
fn inline_body_files(doc: &mut serde_json::Value, base: &Path, warnings: &mut Vec<String>) -> Result<()> {
    let Some(rules) = doc.get_mut("rules").and_then(serde_json::Value::as_array_mut) else { return Ok(()) };
    for respond in rules.iter_mut().filter_map(|r| r.get_mut("respond")) {
        inline_answer(respond, base, warnings)?;
        if let Some(sequence) = respond.get_mut("sequence").and_then(serde_json::Value::as_array_mut) {
            sequence.iter_mut().try_for_each(|a| inline_answer(a, base, warnings))?;
        }
    }
    Ok(())
}

fn inline_answer(answer: &mut serde_json::Value, base: &Path, warnings: &mut Vec<String>) -> Result<()> {
    let Some(map) = answer.as_object_mut() else { return Ok(()) };
    // Checked before anything is replaced, so the rules check still sees what the file said.
    let rel = match map.get("body_file") {
        None => return Ok(()),
        Some(serde_json::Value::String(rel)) => rel.clone(),
        Some(other) => bail!("body_file must be a path, got {other}"),
    };
    if map.contains_key("body") || map.contains_key("body_text") {
        bail!("use one of body, body_text, body_file (body_file {rel} is given with another)");
    }
    map.shift_remove("body_file");
    let bytes = std::fs::read(fixture_path(base, &rel)?).with_context(|| format!("read fixture {rel}"))?;
    match serde_json::from_slice::<serde_json::Value>(&bytes) {
        Ok(json) => {
            warnings.extend(std::str::from_utf8(&bytes).ok().and_then(crate::yaml::json_numbers).map(|why| format!("{rel}, {why}")));
            map.insert("body".into(), json)
        }
        Err(_) => map.insert(
            "body_text".into(),
            serde_json::Value::String(String::from_utf8(bytes).map_err(|_| anyhow!("fixture {rel} is binary: serve it from the daemon's --rules folder"))?),
        ),
    };
    Ok(())
}

/// A query string from `(key, value)` pairs, skipping unset values and percent-encoding the rest.
pub fn query(pairs: &[(&str, Option<String>)]) -> String {
    pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", encode(v))))
        .collect::<Vec<_>>()
        .join("&")
}

pub fn encode(value: &str) -> String {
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
    /// (device, inode) of that file: only a file still matching it is moved into place or cleaned up. None on a
    /// drive without hard links (exFAT/FAT), whose inode numbers aren't stable either (exFAT's changes when the
    /// file gets its first data): there the folder is trusted not to change under us, and the name alone is used.
    id: Option<(u64, u64)>,
    replace: bool,
    /// Kept on purpose: the only complete copy, after the final copy failed (its path is in the error).
    keep: bool,
}

/// Whether a hard-link error means "this drive has no hard links". Rust has no kind for ENOTSUP on macOS (it
/// reads as Uncategorized), so the raw codes are checked too: ENOTSUP/EOPNOTSUPP, and EPERM (Linux FAT).
fn no_hard_links(e: &std::io::Error) -> bool {
    const NOT_SUPPORTED: &[i32] = if cfg!(target_os = "macos") { &[45, 102] } else if cfg!(windows) { &[1, 50] } else { &[95] };
    matches!(e.kind(), std::io::ErrorKind::Unsupported | std::io::ErrorKind::PermissionDenied) || e.raw_os_error().is_some_and(|c| NOT_SUPPORTED.contains(&c))
}

#[cfg(unix)]
fn file_id(f: &std::fs::File) -> std::io::Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    f.metadata().map(|m| (m.dev(), m.ino()))
}

#[cfg(windows)]
use zesty_windows::id as file_id;

/// Which file has this name now, a link itself and not what it leads to.
fn id_at(path: &Path) -> std::io::Result<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(path).map(|m| (m.dev(), m.ino()))
    }
    #[cfg(windows)]
    {
        const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        file_id(&std::os::windows::fs::OpenOptionsExt::custom_flags(std::fs::OpenOptions::new().read(true), OPEN_REPARSE_POINT).open(path)?)
    }
}

impl Staged {
    pub fn stage(path: &Path, replace: bool) -> std::io::Result<Staged> {
        match std::fs::symlink_metadata(path) {
            Ok(_) if !replace => return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists, "a file is already there (choose a new name)")),
            Ok(m) if !m.is_file() => return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "something other than a file is there")),
            _ => {}
        }
        let name = path.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "not a file path"))?;
        let tmp = path.with_file_name(format!(".{}.partial-{}", name.to_string_lossy(), std::process::id()));
        let file = crate::private::new_file(&tmp)?;
        let by_handle = file_id(&file)?;
        // Does this drive have hard links (and so stable inodes)? A probe link says, and is removed at once.
        let probe = tmp.with_file_name(format!("{}.probe", tmp.file_name().map_or_else(Default::default, |n| n.to_string_lossy().into_owned())));
        let id = match std::fs::hard_link(&tmp, &probe) {
            Ok(()) => {
                let _ = std::fs::remove_file(&probe);
                Some(by_handle)
            }
            Err(e) if no_hard_links(&e) => None,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp);
                return Err(e);
            }
        };
        Ok(Staged { path: path.to_path_buf(), tmp, file, id, replace, keep: false })
    }

    /// After the content is written and synced, any failure to put it in place keeps the complete temporary file
    /// (it may be the only record of a run whose session has ended) and names it in the error.
    fn kept(&mut self, e: std::io::Error) -> std::io::Error {
        self.keep = true;
        std::io::Error::new(e.kind(), format!("{e}; the complete file is kept at {}", self.tmp.display()))
    }

    /// Whether the temporary name still holds the file made at stage time.
    fn still_ours(&self) -> bool {
        match self.id {
            None => std::fs::symlink_metadata(&self.tmp).is_ok(),
            Some(id) => id_at(&self.tmp).is_ok_and(|now| now == id),
        }
    }

    pub fn publish(mut self, text: &str) -> std::io::Result<()> {
        std::io::Write::write_all(&mut self.file, text.as_bytes())?;
        self.file.sync_all()?;
        if !self.still_ours() {
            return Err(std::io::Error::other("the temporary file was moved or replaced; nothing was published"));
        }
        if self.replace {
            if let Err(e) = std::fs::rename(&self.tmp, &self.path) {
                return Err(self.kept(e));
            }
        } else {
            // A link fails if something appeared at path meanwhile. Drives without hard links
            // (ENOTSUP on macOS, EPERM on Linux FAT) get the same promise from create_new, at the cost of copying.
            let linked = if self.id.is_some() { std::fs::hard_link(&self.tmp, &self.path) } else { Err(std::io::ErrorKind::Unsupported.into()) };
            match linked {
                Err(e) if no_hard_links(&e) => {
                    let mut out = match crate::private::new_file(&self.path) {
                        Ok(f) => f,
                        // No final file at all (no room for it, say): the complete copy stays, and is named.
                        Err(e) => return Err(self.kept(e)),
                    };
                    if let Err(e) = std::io::Write::write_all(&mut out, text.as_bytes()).and_then(|()| out.sync_all()) {
                        // Never leave a partial file under the final name: remove the one made here (and only it).
                        // Made here a moment ago with create_new (the folder is trusted on such a drive).
                        let _ = std::fs::remove_file(&self.path);
                        // The complete copy stays where it is: it may be the only record of the run.
                        return Err(self.kept(e));
                    }
                }
                Err(e) => return Err(self.kept(e)),
                Ok(()) => {}
            }
            // Published: the leftover temporary name is tidied up by Drop (a failure there loses nothing).
        }
        Ok(())
    }
}

impl Staged {
    /// Publish `har`, if it is one and as safe to share as was asked. How many entries it has, or why it was not written.
    pub fn publish_har(self, har: Option<&Value>, share: bool) -> Result<usize, String> {
        let har = har.ok_or("the daemon returned no HAR (is it older than this client?)")?;
        har_problem(har, share).map_or(Ok(()), Err)?;
        let text = serde_json::to_string_pretty(har).map_err(|e| e.to_string())? + "\n";
        self.publish(&text).map_err(|e| e.to_string())?;
        Ok(har["log"]["entries"].as_array().map_or(0, Vec::len))
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // The temporary name, if it still holds the file made at stage time (unpublished, or a second link to the
        // published file), unless it was kept on purpose. Assumes nobody else writes to that folder meanwhile:
        // between the identity check and the removal, a swapped-in file would not be noticed.
        if !self.keep && self.still_ours() {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

/// A name for what is in `list`: another one as soon as anything in it is another.
pub fn mark_of(list: &Value) -> String {
    use std::hash::{DefaultHasher, Hash as _, Hasher as _};
    let mut h = DefaultHasher::new();
    list.to_string().hash(&mut h);
    format!("{:016x}", h.finish())
}

/// Whether the daemon says it supports `feature` (in `/v1/health`): asked before a step that can't be undone, such
/// as ending a session with a share-safe HAR, so an older daemon is caught before anything is lost.
pub async fn supports(c: &Client, feature: &str) -> Result<bool> {
    let health = c.ok("GET", "/v1/health", None).await?;
    Ok(health.get("features").and_then(Value::as_array).is_some_and(|f| f.iter().any(|x| x == feature)))
}

/// Only the fields of an end summary that are meant to be shown, down to each item and only of the type each
/// should have (a name a string, a count a number, maps of counts): anything else in the reply (a partial HAR, say,
/// even under a known key) is not echoed.
pub fn summary_fields(v: &Value) -> Value {
    let text = |x: &Value| x.as_str().map(|s| Value::String(s.to_string()));
    let number = |x: &Value| x.as_u64().map(Value::from);
    let wanted = |x: &Value| serde_json::from_value::<crate::rules::Count>(x.clone()).ok();
    let counts = |x: &Value| -> Value { Value::Object(x.as_object().map_or_else(Default::default, |o| o.iter().filter_map(|(k, n)| Some((k.clone(), number(n)?))).collect())) };
    let items = |x: Option<&Value>, f: &dyn Fn(&Value) -> Option<Value>| -> Value { Value::Array(x.and_then(Value::as_array).map_or_else(Vec::new, |a| a.iter().filter_map(f).collect())) };
    let flows = &v["flows"];
    let mut out = serde_json::json!({
        "ended": text(&v["ended"]),
        "passed": v["passed"].as_bool(),
        "requests": number(&v["requests"]),
        "flows": {"total": number(&flows["total"]), "by_outcome": counts(&flows["by_outcome"]), "by_rule": counts(&flows["by_rule"])},
        "rules": items(v.get("rules"), &|r| Some(serde_json::json!({"id": text(&r["id"])?, "matches": number(&r["matches"]), "hits": number(&r["hits"]), "remaining": number(&r["remaining"])}))),
        // A result whose pass/fail is known is always shown, a failed one above all: a malformed name becomes a
        // placeholder rather than hiding the row.
        "expectations": items(v.get("expectations"), &|e| {
            let mut row = serde_json::json!({"name": text(&e["name"]).unwrap_or_else(|| Value::String("(unnamed)".into())), "count": number(&e["count"]), "wanted": wanted(&e["wanted"]), "passed": e["passed"].as_bool()?});
            if e["agent"] == true {
                row["agent"] = true.into(); // whose check failed
            }
            Some(row)
        }),
    });
    // That a write may be real now, and what the verdict says nothing of: never dropped on the way to a person or an agent.
    for key in ["note", "unchecked"] {
        if let Some(said) = text(&v[key]) {
            out[key] = said;
        }
    }
    out
}

/// What to say when expectations were checked but the session saw no request: a `count: 0` passes then, whatever the app
/// did. An older daemon doesn't count them.
pub fn nothing_seen(v: &Value) -> Option<&'static str> {
    let checked = v["expectations"].as_array().is_some_and(|e| !e.is_empty());
    (checked && v["requests"] == 0).then_some("WARNING: nothing that an expectation here could count was decrypted in this session, so an expectation of none proves nothing. Did the app use this proxy, and trust its CA?")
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
        // Each entry at least as the daemon writes it: a request with a method and URL, a response with a status.
        Some(entries)
            if entries.iter().all(|e| {
                e.pointer("/request/method").is_some_and(Value::is_string)
                    && e.pointer("/request/url").is_some_and(Value::is_string)
                    && e.pointer("/response/status").is_some_and(Value::is_number)
            }) =>
        {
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
    fn the_usual_folder_is_the_one_in_the_home_folder() {
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).expect("tests have a home");
        assert_eq!(usual_dir(), Path::new(&home).join(".config/fault-proxy"));
    }

    #[test]
    fn only_a_zestys_own_refusal_makes_it_a_zesty() {
        use std::io::{Read as _, Write as _};
        let own = r#"{"detail": "the secret is in the control-secret file"}"#;
        for (status, body, zesty) in [("401 Unauthorized", own, true), ("401 Unauthorized", r#"{"detail": "log in first"}"#, false), ("200 OK", own, false)] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            std::thread::spawn(move || {
                let (mut sock, _) = listener.accept().unwrap();
                let _ = sock.read(&mut [0; 1024]);
                let _ = write!(sock, "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n\r\n{body}");
            });
            assert_eq!(is_zesty_now(at), zesty, "{status} {body}");
        }
    }

    #[test]
    fn another_zesty_is_named_only_if_one_answers_at_the_usual_address_and_that_is_not_the_one_asked() {
        use std::io::{Read as _, Write as _};
        let zesty = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let usual = zesty.local_addr().unwrap();
        std::thread::spawn(move || {
            for mut sock in zesty.incoming().flatten() {
                let _ = sock.read(&mut [0; 1024]);
                let _ = sock.write_all(b"HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\n\r\n{\"detail\": \"the secret is in the control-secret file\"}");
            }
        });
        let nobody = SocketAddr::from(([127, 0, 0, 1], 1));
        assert_eq!(another_now(nobody, usual), Some(usual));
        assert_eq!(another_now(usual, usual), None, "the one asked is no other");
        assert_eq!(another_now(usual, nobody), None, "none answers there");
        assert_eq!((elsewhere(Some(usual)), elsewhere(None)), (format!(". Another zesty answers at {usual}"), String::new()));
    }

    #[test]
    fn body_files_are_inlined_relative_to_the_rules_file_and_kept_inside_it() {
        let dir = std::env::temp_dir().join(format!("fp-doc-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("fixtures")).unwrap();
        std::fs::write(dir.join("fixtures/bills.json"), r#"{"items":[]}"#).unwrap();
        std::fs::write(dir.join("fixtures/note.txt"), "plain").unwrap();
        let rules = "version: 1\nrules:\n  - id: a\n    match: { path: /a }\n    respond: { status: 200, body_file: fixtures/bills.json }\n  - id: b\n    match: { path: /b }\n    respond:\n      sequence:\n        - { status: 200, body_file: fixtures/note.txt }\n";
        std::fs::write(dir.join("r.yaml"), rules).unwrap();
        let doc: serde_json::Value = serde_json::from_str(&read_document(&dir.join("r.yaml")).unwrap().0).unwrap();
        assert_eq!(doc["rules"][0]["respond"]["body"], serde_json::json!({"items": []}));
        assert_eq!(doc["rules"][1]["respond"]["sequence"][0]["body_text"], "plain");
        assert!(!doc.to_string().contains("body_file"));
        // A body_file key that is the app's own data (inside a fixture body, or a match) is left alone.
        std::fs::write(dir.join("data.yaml"), "version: 1\nrules:\n  - id: c\n    match: { path: /c }\n    respond: { status: 200, body: { body_file: not-a-fixture } }\n").unwrap();
        let data: serde_json::Value = serde_json::from_str(&read_document(&dir.join("data.yaml")).unwrap().0).unwrap();
        assert_eq!(data["rules"][0]["respond"]["body"]["body_file"], "not-a-fixture");
        // The parsed document is still a valid rules document.
        crate::rules::parse(&doc.to_string()).unwrap();

        std::fs::write(dir.join("bad.yaml"), "version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { body_file: ../secret }\n").unwrap();
        assert!(read_document(&dir.join("bad.yaml")).unwrap_err().to_string().contains("inside the rules folder"));
        // A symlink inside the folder that points outside it is refused too.
        #[cfg(unix)] // a link to a file needs an administrator there, or Developer Mode
        {
            let outside = std::env::temp_dir().join(format!("fp-doc-outside-{}.json", std::process::id()));
            std::fs::write(&outside, "{\"secret\": true}").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("fixtures/escape.json")).unwrap();
            std::fs::write(dir.join("link.yaml"), "version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { status: 200, body_file: fixtures/escape.json }\n").unwrap();
            assert!(read_document(&dir.join("link.yaml")).unwrap_err().to_string().contains("leads outside"));
            assert!(fixture_path(&dir, "fixtures/escape.json").is_err() && fixture_path(&dir, "fixtures/bills.json").is_ok(), "the daemon's check is the same");
            let _ = std::fs::remove_file(&outside);
        }
        // A body_file that isn't a path, or one given with a body, is an error, not quietly dropped or overridden.
        std::fs::write(dir.join("num.yaml"), "version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { status: 200, body_file: 42 }\n").unwrap();
        assert!(read_document(&dir.join("num.yaml")).unwrap_err().to_string().contains("must be a path"));
        std::fs::write(dir.join("both.yaml"), "version: 1\nrules:\n  - id: x\n    match: { path: /x }\n    respond: { status: 200, body: {a: 1}, body_file: fixtures/bills.json }\n").unwrap();
        assert!(read_document(&dir.join("both.yaml")).unwrap_err().to_string().contains("one of body"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_hard_links_is_read_from_the_kind_or_the_raw_code() {
        assert!(no_hard_links(&std::io::Error::from(std::io::ErrorKind::Unsupported)), "a kind alone");
        let code = if cfg!(target_os = "macos") { 45 } else if cfg!(windows) { 50 } else { 95 };
        assert!(no_hard_links(&std::io::Error::from_raw_os_error(code)), "a raw code alone");
        assert!(!no_hard_links(&std::io::Error::from(std::io::ErrorKind::NotFound)));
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
        assert!(dechunk(b"2\r\n{}XX0\r\n\r\n").is_err(), "a chunk not ended by CRLF");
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
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&path).unwrap().permissions()) & 0o777, 0o600);
        #[cfg(windows)]
        crate::private::only_mine(&path).unwrap();
        // No-replace: a file that appears between stage and publish is not overwritten.
        let new = dir.join("new.har");
        let staged = Staged::stage(&new, false).unwrap();
        let tmp = staged.tmp.clone();
        std::fs::write(&new, "someone else").unwrap();
        let err = staged.publish("mine").unwrap_err().to_string();
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "someone else");
        // Ours is complete and may be the only copy (its session ended): kept beside it, and named.
        assert!(err.contains("kept at") && err.contains(&tmp.display().to_string()), "{err}");
        assert_eq!(std::fs::read_to_string(&tmp).unwrap(), "mine");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 3, "run.har, new.har and the kept copy");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Needs a folder on a drive without hard links (exFAT/FAT): FP_NOLINK_DIR, and FP_NOLINK_BYTES a size that fits
    /// once but not twice. Run by hand: `FP_NOLINK_DIR=/Volumes/x FP_NOLINK_BYTES=... cargo test -- --ignored nolink`.
    #[test]
    #[ignore = "needs an exFAT/FAT folder"]
    fn nolink_publish_writes_whole_files_and_keeps_the_only_copy_when_space_runs_out() {
        let dir = PathBuf::from(std::env::var("FP_NOLINK_DIR").unwrap());
        let big: usize = std::env::var("FP_NOLINK_BYTES").unwrap().parse().unwrap();
        let small = dir.join("small.har");
        Staged::stage(&small, false).unwrap().publish("{\"log\":{}}").unwrap();
        assert_eq!(std::fs::read_to_string(&small).unwrap(), "{\"log\":{}}", "published by copy");
        assert_eq!(std::fs::read_dir(&dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().contains(".partial-")).count(), 0, "no temporary file left");
        std::fs::remove_file(&small).unwrap();
        let target = dir.join("big.har");
        let staged = Staged::stage(&target, false).unwrap();
        let tmp = staged.tmp.clone();
        let err = staged.publish(&"x".repeat(big)).unwrap_err().to_string();
        assert!(err.contains("kept at"), "{err}");
        assert!(!target.exists(), "no partial file under the final name");
        assert_eq!(std::fs::metadata(&tmp).unwrap().len(), big as u64, "the complete copy is kept");
        std::fs::remove_file(&tmp).unwrap();
    }

    #[test]
    fn a_wait_gets_its_own_timeout_plus_a_margin_and_everything_else_a_minute() {
        use std::time::Duration;
        assert_eq!(deadline_for("POST", "/v1/sessions/s/wait", Some(r#"{"match":{},"timeout_ms":30000}"#)), Duration::from_secs(40));
        assert_eq!(deadline_for("POST", "/v1/sessions/s/wait?since=500", Some("{}")), Duration::from_secs(15), "the default 5 s");
        assert_eq!(deadline_for("POST", "/v1/sessions/s/wait", Some(r#"{"timeout_ms":999999}"#)), Duration::from_secs(130), "capped like the daemon caps it");
        assert_eq!(deadline_for("GET", "/v1/sessions/s/har", None), Duration::from_secs(60));
        assert_eq!(deadline_for("POST", "/v1/sessions/s/flows/wait?rule=r&timeout_ms=20000", None), Duration::from_secs(30), "a flow wait's timeout is in its query");
        assert_eq!(deadline_for("DELETE", "/v1/sessions/wait", None), Duration::from_secs(60), "a session named wait is not a wait");
        assert_eq!(deadline_for("DELETE", "/v1/sessions/s/rules/wait", None), Duration::from_secs(60), "nor a rule named wait");
        assert_eq!(deadline_for("POST", "/v1/sessions/s/rules", Some(r#"{"timeout_ms":1000}"#)), Duration::from_secs(60), "only a wait route");
        assert_eq!(deadline_for("GET", "/v1/sessions/s/wait", None), Duration::from_secs(60), "and only a POST to it");
    }

    #[tokio::test]
    async fn a_large_reply_is_read_whole() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let big = format!(r#"{{"x":"{}"}}"#, "a".repeat(3 * 1024 * 1024)); // a HAR of a few MB
        let len = big.len();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 4096];
            let _ = sock.read(&mut req).await;
            let _ = sock.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n{big}").as_bytes()).await;
        });
        let (status, v) = Client::new(addr, "x".into()).call("GET", "/v1/sessions/s/har", None).await.unwrap();
        assert_eq!((status, v["x"].as_str().map(str::len)), (200, Some(3 * 1024 * 1024)));
    }

    #[tokio::test]
    async fn a_reply_at_the_limit_is_read_and_one_byte_more_is_refused() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        for (max_reply, ok) in [(reply.len(), true), (reply.len() - 1, false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let _ = sock.read(&mut [0u8; 4096]).await;
                let _ = sock.write_all(reply.as_bytes()).await;
            });
            let c = Client { max_reply, ..Client::new(addr, "x".into()) };
            let r = c.call("GET", "/v1/health", None).await;
            match ok {
                true => assert_eq!(r.unwrap().0, 200, "exactly the limit is read"),
                false => assert!(r.unwrap_err().to_string().contains("over 1 MB; not read"), "one byte over is refused"),
            }
        }
    }

    #[tokio::test]
    async fn a_stream_is_read_as_it_comes_from_where_it_left_off() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let long = |len: usize| format!("HTTP/1.0 200 OK\r\n{}\r\n", format!("X-Pad: {}\r\n", "a".repeat(91)).repeat(len / 100));
        for (since, reply, status) in [
            (None, "HTTP/1.0 200 OK\r\nX: y\r\n\r\nfirst\n".to_string(), Some(200)),
            (Some(7), "HTTP/1.0 404 Not Found\r\n\r\nfirst\n".to_string(), Some(404)),
            (None, long(60_000) + "first\n", Some(200)),
            (None, long(70_000) + "first\n", None), // a head with no end in sight
            (None, "HTTP/1.0 200 OK\r\n".to_string(), None),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 4096];
                let n = sock.read(&mut request).await.unwrap();
                let _ = sock.write_all(reply.as_bytes()).await;
                String::from_utf8_lossy(&request[..n]).into_owned()
            });
            let opened = tokio::time::timeout(std::time::Duration::from_secs(5), Client::new(addr, "x".into()).stream("/v1/s", since)).await.expect("a silent end is noticed");
            assert_eq!(opened.as_ref().ok().map(|(s, _)| *s), status);
            if let Ok((_, mut body)) = opened {
                let mut line = String::new();
                body.read_line(&mut line).await.unwrap();
                assert_eq!(line, "first\n");
            }
            let resume = if since.is_some() { "Last-Event-ID: 7\r\n" } else { "" };
            assert_eq!(server.await.unwrap(), format!("GET /v1/s HTTP/1.0\r\nHost: {addr}\r\nAuthorization: Bearer x\r\n{resume}\r\n"));
        }
    }

    #[tokio::test]
    async fn a_delete_that_gets_no_answer_says_the_session_may_have_ended() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut silent = Vec::new();
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                sock.read_u8().await.unwrap();
                tokio::time::pause(); // asked: from here on the clock jumps to the next deadline
                silent.push(sock);
            }
        });
        let err = Client::new(addr, "x".into()).call("DELETE", "/v1/sessions/s", None).await.unwrap_err().to_string();
        assert!(err.contains("may or may not have ended"), "{err}");
        tokio::time::resume();
        let err = Client::new(addr, "x".into()).call("GET", "/v1/sessions/s", None).await.unwrap_err().to_string();
        assert!(err.contains("outcome is unknown") && !err.contains("may or may not"), "the same timeout, but only a DELETE says it: {err}");
    }

    #[tokio::test]
    async fn only_a_refusal_says_that_nobody_listens() {
        let asked = async |at: SocketAddr| Client::new(at, "x".into()).call("GET", "/v1/health", None).await.unwrap_err().to_string();
        let nobody = asked(([127, 0, 0, 1], 1).into()).await;
        assert!(nobody.contains("is not listening on 127.0.0.1:1"), "{nobody}");

        let full = tokio::net::TcpSocket::new_v4().unwrap();
        full.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let full = full.listen(1).unwrap(); // and never accepts
        let at = full.local_addr().unwrap();
        let waiting: Vec<_> = (0..20).map(|_| tokio::spawn(TcpStream::connect(at))).collect();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(waiting.iter().any(|w| !w.is_finished()), "its queue is full");
        tokio::time::pause(); // nobody has to sit this out
        let hangs = asked(at).await;
        assert!(hangs.contains("or it hangs") && !hangs.contains("not listening"), "{hangs}");
    }

    #[tokio::test]
    async fn a_daemon_that_never_answers_is_given_up_on() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.read_u8().await.unwrap();
            tokio::time::pause(); // asked: from here on the clock jumps to the next deadline
            tokio::time::sleep(std::time::Duration::from_secs(30)).await; // never replies
        });
        let c = Client::new(addr, "x".into());
        let t = tokio::time::Instant::now();
        let err = c.call("POST", "/v1/sessions/s/wait", Some(r#"{"timeout_ms":0}"#)).await.unwrap_err().to_string();
        let took = t.elapsed();
        assert!(err.contains("outcome is unknown") && took >= std::time::Duration::from_secs(9) && took < std::time::Duration::from_secs(12), "{err} after {took:?}: given up at the deadline, not before");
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
        let entry = json!({"request": {"method": "GET", "url": "https://h/x"}, "response": {"status": 200}});
        assert_eq!(har_problem(&json!({"log": {"entries": [entry]}}), false), None);
        assert!(har_problem(&json!({"log": {"entries": [{}]}}), false).is_some(), "an entry needs a request and a response");
        assert!(har_problem(&json!({"log": {"entries": [{"request": {}, "response": {}}]}}), false).is_some(), "with a method, URL and status");
        assert!(har_problem(&json!({"log": {"entries": [{"request": {"method": "GET"}, "response": {"status": 200}}]}}), false).is_some(), "each of them: no URL");
        assert!(har_problem(&json!({"log": {"entries": [{"request": {"method": "GET", "url": "u"}, "response": {}}]}}), false).is_some(), "no status");
        let shown = summary_fields(&json!({"ended": "s", "flows": {"total": 1, "raw": "secret"}, "expectations": [{"name": "e", "count": 1, "wanted": 1, "passed": true, "evidence": "x"}], "har": {}, "note": {"raw": "evidence"}}));
        assert_eq!(shown, json!({"ended": "s", "passed": null, "requests": null, "flows": {"total": 1, "by_outcome": {}, "by_rule": {}}, "rules": [], "expectations": [{"name": "e", "count": 1, "wanted": 1, "passed": true}]}), "known fields only, at every level");
        let odd = summary_fields(&json!({"ended": "s", "flows": {"total": 1, "by_outcome": {"served": 1, "x": {"raw": "evidence"}}}, "expectations": [{"name": {"raw": "evidence"}, "passed": true}]}));
        assert!(!odd.to_string().contains("evidence"), "values of the wrong type are dropped: {odd}");
        let failed = summary_fields(&json!({"ended": "s", "flows": {"total": 0}, "expectations": [{"name": 7, "passed": false}]}));
        assert_eq!(failed["expectations"], json!([{"name": "(unnamed)", "count": null, "wanted": null, "passed": false}]), "a failed row is never hidden");
        assert_eq!(har_problem(&json!({"log": {"_shared": true, "entries": []}}), true), None);
        assert!(har_problem(&json!({"log": {"entries": []}}), true).is_some_and(|p| p.contains("ignored share")), "an old daemon's full HAR");
        assert!(har_problem(&json!({"log": {"_shared": false, "entries": []}}), true).is_some());
        for bad in [serde_json::Value::Null, json!({"log": {}}), json!({"log": {"entries": [null]}})] {
            assert_eq!(har_problem(&bad, false), Some("the daemon's reply is not a HAR"), "{bad}");
        }
    }

}
