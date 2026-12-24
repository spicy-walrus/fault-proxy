//! The CA download a device can open through the proxy itself, like mitmproxy's `mitm.it` and Charles's
//! `chls.pro/ssl`: set the device's proxy, then browse to `http://fault-proxy.test/`. `.test` is reserved
//! (RFC 2606) and never resolves, so the page exists only through zesty-fault-proxy. WireGuard mode serves the same
//! response at `http://10.66.0.1/ca.crt`.

/// The host a device browses to through the proxy to get the CA.
pub const HOST: &str = "fault-proxy.test";

/// Whether a request head (as a proxy receives it: `GET http://host/path HTTP/1.1`) asks for the CA page.
pub fn wants_ca(head: &[u8]) -> bool {
    let Some(line) = std::str::from_utf8(head).ok().and_then(|t| t.lines().next()) else { return false };
    let mut parts = line.split(' ');
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else { return false };
    let Some(rest) = target.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = authority.split_once(':').unwrap_or((authority, "80"));
    let port_ok = port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok();
    (method == "GET" || method == "HEAD") && port_ok && host.eq_ignore_ascii_case(HOST)
}

/// Whether a request to WireGuard's gateway address (origin form: `GET /ca.crt HTTP/1.1`) asks for the CA: a GET or
/// HEAD of `/` or `/ca.crt`, with an HTTP/1.x version. Anything else there gets a 404.
pub fn wants_ca_at_gateway(head: &[u8]) -> bool {
    // A complete line only (a read that stopped early is not a request), and exactly HTTP/1.0 or 1.1.
    let Some((line, _)) = std::str::from_utf8(head).ok().and_then(|t| t.split_once("\r\n")) else { return false };
    let parts: Vec<&str> = line.split(' ').collect();
    matches!(parts.as_slice(), [method, target, version] if (*method == "GET" || *method == "HEAD") && (*target == "/" || *target == "/ca.crt") && (*version == "HTTP/1.1" || *version == "HTTP/1.0"))
}

/// A bare 404 for anything else at the gateway address.
pub const NOT_FOUND: &[u8] = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Whether the request is a HEAD (headers only, no body).
pub fn is_head(head: &[u8]) -> bool {
    head.starts_with(b"HEAD ")
}

/// The CA certificate (DER) as a download: Android and iOS offer to install it. A HEAD gets the headers only.
pub fn response(der: &[u8], head_only: bool) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=fault-proxy-ca.crt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        der.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(der);
    }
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
        for no in ["GET http://fault-proxy.test:65536/ HTTP/1.1", "GET http://fault-proxy.test:+80/ HTTP/1.1", "GET http://fault-proxy.test:abc/ HTTP/1.1", "GET http://fault-proxy.test:/ HTTP/1.1", "GET http://user@fault-proxy.test/ HTTP/1.1", "POST http://fault-proxy.test/ HTTP/1.1", "GET http://example.com/ HTTP/1.1", "GET https://fault-proxy.test/ HTTP/1.1", "GET http://fault-proxy.test.evil.com/ HTTP/1.1", "GET / HTTP/1.1", "CONNECT fault-proxy.test:443 HTTP/1.1", "GET", ""] {
            assert!(!wants_ca(format!("{no}\r\n\r\n").as_bytes()), "{no}");
        }
        assert!(!wants_ca(&[0xff, 0xfe]));
    }

    #[test]
    fn the_gateway_serves_the_ca_only_for_get_or_head_of_the_ca_paths() {
        for yes in ["GET /ca.crt HTTP/1.1", "GET / HTTP/1.1", "HEAD /ca.crt HTTP/1.0"] {
            assert!(wants_ca_at_gateway(format!("{yes}\r\nHost: 10.66.0.1\r\n\r\n").as_bytes()), "{yes}");
        }
        for no in ["POST /ca.crt HTTP/1.1", "GET /admin HTTP/1.1", "GET /ca.crt", "GET /ca.crt HTTP/2", "GET  /ca.crt HTTP/1.1", "GE", ""] {
            assert!(!wants_ca_at_gateway(format!("{no}\r\n\r\n").as_bytes()), "{no}");
        }
        assert!(!wants_ca_at_gateway(&[0xff, 0xfe, b'\r', b'\n']));
        assert!(!wants_ca_at_gateway(b"GET / HTTP/1.1"), "no end of line: a read cut short");
        assert!(!wants_ca_at_gateway(b"GET / HTTP/1.\r\n\r\n"), "not a version");
    }

    #[test]
    fn the_response_is_a_named_download_of_exactly_the_certificate() {
        let text = String::from_utf8(response(b"DER", false)).unwrap_or_default();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or_default();
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(head.contains("Content-Type: application/x-x509-ca-cert") && head.contains("filename=fault-proxy-ca.crt"));
        assert!(head.contains("Content-Length: 3"), "{head}");
        assert_eq!(body, "DER", "exactly the certificate");
        let only_head = String::from_utf8(response(b"DER", true)).unwrap_or_default();
        assert_eq!(only_head.split_once("\r\n\r\n").map(|(h, b)| (h.contains("Content-Length: 3"), b)), Some((true, "")), "HEAD: same length, no body");
        assert!(is_head(b"HEAD http://fault-proxy.test/ HTTP/1.1") && !is_head(b"GET http://fault-proxy.test/ HTTP/1.1"));
    }
}
