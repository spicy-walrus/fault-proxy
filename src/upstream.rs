//! Upstream forwarding (spec 00, Modes): send everything zesty-fault-proxy lets through to another proxy, such as
//! Proxyman, so a person can watch a run there. Forwarded requests go through it as an HTTP proxy; tunnels to
//! other hosts go through it with CONNECT to the address zesty-fault-proxy already checked (so the private-address
//! guard still holds and the upstream can't re-resolve the name to somewhere else).

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Result, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Most a CONNECT reply head may be before it's refused.
const MAX_REPLY: usize = 8192;

/// An upstream proxy address must be `host:port` with a numeric port (`[v6]:port` for IPv6).
/// The value is not echoed back: a mistyped one can hold credentials (`user:pass@host:port`).
pub fn check_address(addr: &str) -> Result<(), String> {
    let bad = || "--upstream-proxy: expected host:port, e.g. 127.0.0.1:9090 or [::1]:9090".to_string();
    let (host, port) = addr.rsplit_once(':').ok_or_else(bad)?;
    let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        // A DNS name or IPv4 address: labels of 1-63 letters, digits and hyphens, never starting or ending with one.
        None => {
            host.len() <= 253
                && host.split('.').all(|l| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        }
    };
    if host_ok && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|p| p > 0) { Ok(()) } else { Err(bad()) }
}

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
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

/// As `dial`, where another address is tried if this one says no. Windows takes two seconds to say it of an address of this machine, and an app that goes to
/// `localhost` would wait for that each time its server listens at one of the two only. The last address is asked as patiently as ever: a busy server says no too.
pub async fn dial_one_of_several(upstream: Option<&str>, target: SocketAddr) -> Result<TcpStream> {
    if upstream.is_some() {
        return dial(upstream, target).await;
    }
    Ok(tokio::time::timeout(Duration::from_secs(5), connect_once(target)).await??)
}

/// A connection to `target`. If that is this machine, a no is heard at once on Windows too, as everywhere else.
pub(crate) async fn connect_once(target: SocketAddr) -> std::io::Result<TcpStream> {
    #[cfg(windows)]
    if target.ip().is_loopback() {
        let socket = if target.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() }?;
        zesty_windows::ask_once(&socket)?;
        return socket.connect(target).await;
    }
    TcpStream::connect(target).await
}

/// A TCP stream to `target`: direct, or through `upstream` with CONNECT when one is set.
pub async fn dial(upstream: Option<&str>, target: SocketAddr) -> Result<TcpStream> {
    let Some(proxy) = upstream else {
        return Ok(tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(target)).await??);
    };
    let mut s = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(proxy)).await??;
    s.write_all(connect_request(&target.to_string()).as_bytes()).await?;
    // One byte at a time, so nothing after the head (the tunnel's first bytes) is read off the stream; one
    // deadline for the whole head, so a proxy dripping bytes can't hold the tunnel open.
    let read_head = async {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_REPLY {
                bail!("upstream proxy {proxy}: CONNECT reply head too long");
            }
            if s.read(&mut byte).await? == 0 {
                bail!("upstream proxy {proxy} closed the connection during CONNECT");
            }
            head.push(byte[0]);
        }
        Ok(head)
    };
    let head = tokio::time::timeout(Duration::from_secs(5), read_head)
        .await
        .map_err(|_| anyhow::anyhow!("upstream proxy {proxy}: no CONNECT reply within 5 s"))??;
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
    fn an_upstream_address_needs_a_host_and_a_port() {
        for ok in ["127.0.0.1:9090", "localhost:8888", "proxy.example.com:3128", "[::1]:9090"] {
            assert!(check_address(ok).is_ok(), "{ok}");
        }
        let long_label = format!("{}.test:9090", "a".repeat(64));
        assert!(check_address(&format!("{}.test:9090", "a".repeat(63))).is_ok(), "63 characters is the limit");
        for bad in [long_label.as_str(), "-:9090", "-proxy.test:9090", "proxy-.test:9090", "localhost", "localhost:", ":9090", "127.0.0.1:0", "127.0.0.1:65536", "127.0.0.1:+80", "http://h:1", "u@h:1", "::1:9090", "[::1:9090", "::1]:9090", "h :1", "[]:9090", "[not:ipv6]:9090", "host?x:9090", "a..b:1", "user:pw@h:1"] {
            // One fixed message: the value itself (it may hold credentials) is never echoed.
            assert_eq!(check_address(bad), Err("--upstream-proxy: expected host:port, e.g. 127.0.0.1:9090 or [::1]:9090".to_string()), "{bad}");
        }
    }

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
        assert_eq!(reply_status(b"HTTP/1.x 200 OK\r\n\r\n"), None, "only 1.0 and 1.1");
        assert_eq!(reply_status(b"HTTP/1.1 20 OK\r\n\r\n"), None, "three digits");
        assert_eq!(reply_status(b"HTTP/1.1 +20 OK\r\n\r\n"), None);
        assert_eq!(reply_status(b"HTTP/1.1 2000 OK\r\n\r\n"), None);
        assert_eq!(reply_status(&[0xff, 0xfe, b'\r', b'\n', b'\r', b'\n']), None);
    }
}
