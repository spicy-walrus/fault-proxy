use wg_relay::{dns_nxdomain, dns_qname, host_faulted, http_connect, tls_sni};

/// A minimal but well-formed TLS 1.2-style ClientHello with an SNI extension (plus one other extension first).
fn client_hello(host: &str) -> Vec<u8> {
    let mut ext = Vec::new();
    ext.extend([0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]); // ec_point_formats, to prove we skip other extensions
    let name = host.as_bytes();
    let list_len = 3 + name.len();
    ext.extend([0x00, 0x00]);
    ext.extend(((list_len + 2) as u16).to_be_bytes());
    ext.extend((list_len as u16).to_be_bytes());
    ext.push(0);
    ext.extend((name.len() as u16).to_be_bytes());
    ext.extend(name);
    let mut body = vec![0x03, 0x03];
    body.extend([7u8; 32]); // random
    body.push(0); // session id
    body.extend([0x00, 0x02, 0x13, 0x01]); // one cipher suite
    body.extend([0x01, 0x00]); // null compression
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

#[test]
fn reads_sni_from_a_client_hello() {
    assert_eq!(tls_sni(&client_hello("API.example.com")).as_deref(), Some("api.example.com"));
    assert_eq!(tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
    assert_eq!(tls_sni(&client_hello("api.example.com")[..20]), None, "truncated hello must not panic");
}

#[test]
fn parses_connect_requests() {
    let req = b"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n\x16\x03";
    let (host, port, used) = http_connect(req).unwrap();
    assert_eq!((host.as_str(), port), ("api.example.com", 443));
    assert_eq!(&req[used..], b"\x16\x03");
    assert_eq!(http_connect(b"GET / HTTP/1.1\r\n\r\n"), None);
    assert_eq!(http_connect(b"CONNECT half-a-request"), None);
}

#[test]
fn answers_resolver_discovery_with_nxdomain() {
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["_dns", "resolver", "arpa"] {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 64, 0, 1]); // SVCB
    assert_eq!(dns_qname(&q).as_deref(), Some("_dns.resolver.arpa"));
    let a = dns_nxdomain(&q).unwrap();
    assert_eq!(&a[..2], &[0xab, 0xcd], "same id");
    assert_eq!(a[2] & 0x80, 0x80, "is a response");
    assert_eq!(a[3] & 0x0f, 3, "NXDOMAIN");
    assert_eq!(&a[12..], &q[12..], "same question");
}

#[test]
fn fault_list_matches_hosts_and_subdomains_only() {
    let list = "# comment\napi.example.com\n\n";
    assert!(host_faulted("api.example.com", list));
    assert!(host_faulted("eu.api.example.com", list));
    assert!(!host_faulted("notapi.example.com", list));
    assert!(!host_faulted("example.com", list));
}

use wg_relay::{intercepted, match_http_rule, parse_http_rules};

#[test]
fn http_rules_parse_match_and_report_bad_lines() {
    let (rules, errors) = parse_http_rules(
        "# comment\napi.example.com GET /v2/bills 503\napi.example.com * /v2/ 500\nAPI.example.com post * 429\nbroken line\napi.example.com GET /x 999\n",
    );
    assert_eq!(rules.len(), 3);
    assert_eq!(errors, ["broken line", "api.example.com GET /x 999"]);
    assert_eq!(match_http_rule(&rules, "api.example.com", "GET", "/v2/bills/123"), Some(503), "first match wins");
    assert_eq!(match_http_rule(&rules, "api.example.com", "PUT", "/v2/usage"), Some(500));
    assert_eq!(match_http_rule(&rules, "api.example.com", "POST", "/anything"), Some(429), "method is case-insensitive");
    assert_eq!(match_http_rule(&rules, "api.example.com", "GET", "/v1/other"), None);
    assert_eq!(match_http_rule(&rules, "other.example.com", "GET", "/v2/bills"), None);
    assert!(intercepted(&rules, "api.example.com"));
    assert!(!intercepted(&rules, "other.example.com"));
}
