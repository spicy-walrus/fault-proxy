//! Upstream forwarding (spec 00, Modes): send everything fault-proxy lets through to another proxy, such as
//! Proxyman, so a person can watch a run there. Forwarded requests go through it as an HTTP proxy; tunnels to
//! other hosts go through it with CONNECT to the address fault-proxy already checked (so the private-address
//! guard still holds and the upstream can't re-resolve the name to somewhere else).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Most a CONNECT reply head may be before it's refused.
const MAX_REPLY: usize = 8192;

/// The CONNECT request for `target` (`host:port` or `ip:port`).
pub fn connect_request(target: &str) -> String {
    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n")
}

/// The status code of a complete reply head (`HTTP/1.x NNN ...` up to the blank line), or None.
pub fn reply_status(head: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(head).ok()?;
    let (head, _) = text.split_once("\r\n\r\n")?;
    let line = head.lines().next()?;
    let mut parts = line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// A TCP stream to `target`: direct, or through `upstream` with CONNECT when one is set.
pub async fn dial(upstream: Option<&str>, target: SocketAddr) -> Result<TcpStream> {
    let Some(proxy) = upstream else {
        return Ok(tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target)).await??);
    };
    let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(proxy)).await??;
    s.write_all(connect_request(&target.to_string()).as_bytes()).await?;
    let mut head = Vec::new();
    let mut buf = [0u8; 1024];
    // Byte budget, not a loop counter: a reply that never ends its head is refused.
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        if head.len() > MAX_REPLY {
            bail!("upstream proxy {proxy}: CONNECT reply head too long");
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf)).await??;
        if n == 0 {
            bail!("upstream proxy {proxy} closed the connection during CONNECT");
        }
        head.extend_from_slice(&buf[..n]);
    }
    match reply_status(&head) {
        Some(200) => Ok(s),
        Some(code) => bail!("upstream proxy {proxy} refused CONNECT {target}: {code}"),
        None => bail!("upstream proxy {proxy}: not an HTTP reply to CONNECT"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_request_names_the_target_twice() {
        assert_eq!(connect_request("93.184.216.34:443"), "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n");
    }

    #[test]
    fn reply_status_reads_only_a_complete_http_1_head() {
        assert_eq!(reply_status(b"HTTP/1.1 200 Connection established\r\n\r\n"), Some(200));
        assert_eq!(reply_status(b"HTTP/1.0 407 Proxy Authentication Required\r\nX: y\r\n\r\nbody"), Some(407));
        assert_eq!(reply_status(b"HTTP/1.1 200 OK\r\n"), None, "head not finished");
        assert_eq!(reply_status(b"HTTP/2 200\r\n\r\n"), None);
        assert_eq!(reply_status(b"SSH-2.0\r\n\r\n"), None);
        assert_eq!(reply_status(b"HTTP/1.1 abc\r\n\r\n"), None);
        assert_eq!(reply_status(b"HTTP/1.1\r\n\r\n"), None);
        assert_eq!(reply_status(&[0xff, 0xfe, b'\r', b'\n', b'\r', b'\n']), None);
    }
}
