//! The CA download a device can open through the proxy itself, like mitmproxy's `mitm.it` and Charles's
//! `chls.pro/ssl`: set the device's proxy, then browse to `http://fault-proxy.test/`. `.test` is reserved
//! (RFC 2606) and never resolves, so the page exists only through fault-proxy. WireGuard mode serves the same
//! response at `http://10.66.0.1/ca.crt`.

/// The host a device browses to through the proxy to get the CA.
pub const HOST: &str = "fault-proxy.test";

/// Whether a request head (as a proxy receives it: `GET http://host/path HTTP/1.1`) asks for the CA page.
pub fn wants_ca(head: &[u8]) -> bool {
    let Some(line) = std::str::from_utf8(head).ok().and_then(|t| t.lines().next()) else { return false };
    let mut parts = line.split(' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return false };
    let Some(rest) = target.strip_prefix("http://") else { return false };
    let host = rest.split(['/', '?']).next().unwrap_or_default();
    (method == "GET" || method == "HEAD") && host.split(':').next().is_some_and(|h| h.eq_ignore_ascii_case(HOST))
}

/// The CA certificate (DER) as a download: Android and iOS offer to install it.
pub fn response(der: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=fault-proxy-ca.crt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        der.len()
    )
    .into_bytes();
    out.extend_from_slice(der);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_get_or_head_for_the_reserved_host_wants_the_ca() {
        for yes in ["GET http://fault-proxy.test/ HTTP/1.1", "GET http://Fault-Proxy.TEST/ca.crt HTTP/1.1", "HEAD http://fault-proxy.test HTTP/1.1", "GET http://fault-proxy.test:80/?x HTTP/1.1"] {
            assert!(wants_ca(format!("{yes}\r\nHost: x\r\n\r\n").as_bytes()), "{yes}");
        }
        for no in ["POST http://fault-proxy.test/ HTTP/1.1", "GET http://example.com/ HTTP/1.1", "GET https://fault-proxy.test/ HTTP/1.1", "GET http://fault-proxy.test.evil.com/ HTTP/1.1", "GET / HTTP/1.1", "CONNECT fault-proxy.test:443 HTTP/1.1", "GET", ""] {
            assert!(!wants_ca(format!("{no}\r\n\r\n").as_bytes()), "{no}");
        }
        assert!(!wants_ca(&[0xff, 0xfe]));
    }

    #[test]
    fn the_response_is_a_named_download_of_exactly_the_certificate() {
        let r = response(b"DER");
        let text = String::from_utf8(r).unwrap_or_default();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Type: application/x-x509-ca-cert\r\n") && text.contains("filename=fault-proxy-ca.crt"));
        assert!(text.contains("Content-Length: 3\r\n") && text.ends_with("\r\n\r\nDER"), "{text}");
    }
}
