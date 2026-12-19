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

    /// Like `call`, but a non-2xx status is an error carrying the problem detail.
    pub async fn ok(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value> {
        let (status, value) = self.call(method, path, body).await?;
        if !(200..300).contains(&status) {
            bail!("{status}: {}", value.get("detail").and_then(Value::as_str).unwrap_or(&value.to_string()));
        }
        Ok(value)
    }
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
