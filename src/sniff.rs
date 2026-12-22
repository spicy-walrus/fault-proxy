//! Reading just enough of a connection or packet to route it: TLS SNI, a plain request's host, DNS questions.

/// The handshake bytes carried by the TLS records at the start of `data` (consecutive records of type 22,
/// payloads joined), and whether the first handshake message is complete in them. A ClientHello may span records.
pub fn tls_handshake(data: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut at = 0;
    let whole = |hs: &[u8]| hs.len() >= 4 && hs.len() >= 4 + (usize::from(hs[1]) << 16 | usize::from(hs[2]) << 8 | usize::from(hs[3]));
    while data.len() >= at + 5 && data[at] == 0x16 {
        let len = usize::from(u16::from_be_bytes([data[at + 3], data[at + 4]]));
        let end = at + 5 + len;
        out.extend_from_slice(&data[at + 5..end.min(data.len())]);
        if end > data.len() || whole(&out) {
            break; // a record cut short, or the message is all here
        }
        at = end;
    }
    let complete = whole(&out);
    (out, complete)
}

/// The server name (SNI) from a TLS ClientHello, if `data` starts with one (across records if it spans them).
pub fn tls_sni(data: &[u8]) -> Option<String> {
    let (data, _) = tls_handshake(data);
    // Handshake type 0x01 (ClientHello), length (3); then client version (2) and random (32).
    if data.first() != Some(&0x01) {
        return None;
    }
    let mut at = 4 + 2 + 32;
    let skip = |at: &mut usize, len_bytes: usize| -> Option<()> {
        let len = match len_bytes {
            1 => usize::from(*data.get(*at)?),
            _ => usize::from(u16::from_be_bytes([*data.get(*at)?, *data.get(*at + 1)?])),
        };
        *at += len_bytes + len;
        Some(())
    };
    skip(&mut at, 1)?; // session id
    skip(&mut at, 2)?; // cipher suites
    skip(&mut at, 1)?; // compression methods
    let ext_end = at + 2 + usize::from(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]));
    at += 2;
    while at + 4 <= ext_end.min(data.len()) {
        let kind = u16::from_be_bytes([data[at], data[at + 1]]);
        let len = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
        if kind == 0 {
            // server_name list: list length (2), name type (1) = 0 (host_name), name length (2), name
            let name_len = usize::from(u16::from_be_bytes([*data.get(at + 7)?, *data.get(at + 8)?]));
            let name = data.get(at + 9..at + 9 + name_len)?;
            return std::str::from_utf8(name).ok().map(|s| s.to_ascii_lowercase());
        }
        at += 4 + len;
    }
    None
}

/// First question name of a DNS message.
pub fn dns_qname(msg: &[u8]) -> Option<String> {
    dns_question(msg).map(|(name, _)| name)
}

/// The first question's name, and where it ends: its type and class follow.
fn dns_question(msg: &[u8]) -> Option<(String, usize)> {
    let mut at = 12;
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*msg.get(at)?);
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).to_ascii_lowercase());
        at += 1 + len;
    }
    (!labels.is_empty()).then(|| (labels.join("."), at + 1))
}

/// Our own answer to a phone's DNS question, for those that would take it past the proxy. None: the resolver's to answer.
/// - `_dns.resolver.arpa` doesn't exist: the phone doesn't discover an encrypted resolver and keeps using this one.
/// - AAAA (28) has no records: the tunnel carries IPv4 only, so an IPv6 connection would go around it or nowhere.
/// - SVCB (64) and HTTPS (65) have none: they carry the keys for Encrypted Client Hello, which hides a target's name.
pub fn dns_own_answer(query: &[u8]) -> Option<Vec<u8>> {
    let (name, end) = dns_question(query)?;
    let kind = query.get(end..end + 4)?;
    let code = match kind {
        _ if name == "_dns.resolver.arpa" => 3, // NXDOMAIN
        [0, 28 | 64 | 65, _, _] => 0,
        _ => return None,
    };
    Some(dns_no_records(query, end, 0, code))
}

/// "Too long for one datagram: ask again over TCP."
pub fn dns_truncated(query: &[u8]) -> Option<Vec<u8>> {
    let (_, end) = dns_question(query)?;
    query.get(end..end + 4)?;
    Some(dns_no_records(query, end, 0x02, 0))
}

fn dns_no_records(query: &[u8], end: usize, flags: u8, code: u8) -> Vec<u8> {
    let mut answer = query[..end + 4].to_vec(); // without what followed the question (EDNS): it isn't counted below
    answer[2] = 0x80 | (query[2] & 0x79) | flags; // a response, to the same kind of query, keeping RD
    answer[3] = 0x80 | code; // RA
    answer[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // the question, and no records
    answer
}

/// What the start of a plain HTTP/1 request says about its host.
#[derive(Debug, PartialEq)]
pub enum PlainHttp {
    No,
    /// It is, or may be, one whose host is still to come.
    Unfinished,
    /// The host in its request line, else its `Host` header, else "".
    Host(String),
}

pub fn plain_http(data: &[u8]) -> PlainHttp {
    let start = data.iter().take_while(|b| matches!(b, b'\r' | b'\n')).count(); // servers skip line breaks before a request
    let data = &data[start..];
    let method = data.iter().take_while(|b| method_byte(**b)).count();
    if method > 32 || data.get(method).is_some_and(|b| method == 0 || *b != b' ') || start == 0 && data.is_empty() {
        return PlainHttp::No;
    }
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split_inclusive('\n').filter(|l| l.ends_with('\n')).map(str::trim_end); // whole lines only
    let Some(first) = lines.next() else { return PlainHttp::Unfinished };
    if !matches!(first.split_whitespace().collect::<Vec<_>>()[..], [_, _, "HTTP/1.1" | "HTTP/1.0"]) {
        return PlainHttp::No;
    }
    let mut host = named_host(first);
    while host.is_none() {
        match lines.next() {
            None => return PlainHttp::Unfinished,
            Some("") => host = Some(String::new()),
            Some(line) => host = named_host(line),
        }
    }
    PlainHttp::Host(host.unwrap_or_default())
}

fn method_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-'
}

/// The host that a line of a request names: a `Host` header, or a request line with a whole URL. (One that starts with `/`
/// is a path, whatever addresses it holds.) A body before the request line may be on the same line: only the end counts.
fn named_host(line: &str) -> Option<String> {
    let mut words = line.split_whitespace().rev();
    let target = words.next().filter(|w| matches!(*w, "HTTP/1.1" | "HTTP/1.0")).and_then(|_| words.next());
    let authority = match target.filter(|t| !t.starts_with('/')).and_then(|t| t.split_once("://")) {
        Some((_, rest)) => rest.split(['/', '?', '#']).next()?,
        None => line.split_once(':').filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"))?.1.trim(),
    };
    let host = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next(),
        None => host.split(':').next(),
    };
    host.map(str::to_ascii_lowercase)
}

/// Every host named on a plain HTTP connection as its lines pass, in its first request or a later one.
/// shortcut: bodies aren't told apart from requests, so an upload with a line like `Host: a-target` counts too.
#[derive(Debug, Default)]
pub struct HostWatch {
    /// The line that isn't whole yet, up to LINE_MAX.
    line: Vec<u8>,
}

/// Longer lines than servers take: the rest of one isn't kept.
const LINE_MAX: usize = 64 * 1024;

impl HostWatch {
    /// The first host named in a line that ends in `data` for which `wanted` says yes.
    pub fn find(&mut self, data: &[u8], wanted: impl Fn(&str) -> bool) -> Option<String> {
        for part in data.split_inclusive(|b| *b == b'\n') {
            self.line.extend_from_slice(&part[..part.len().min(LINE_MAX.saturating_sub(self.line.len()))]);
            if part.ends_with(b"\n") {
                let line = std::mem::take(&mut self.line);
                if let Some(host) = named_host(String::from_utf8_lossy(&line).trim()).filter(|h| wanted(h)) {
                    return Some(host);
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_requests_host_is_known_as_soon_as_it_is_whole() {
        let host = |h: &str| PlainHttp::Host(h.into());
        for (sent, is) in [
            ("GET / HTTP/1.1\r\nHost: API.example.com:8080\r\n", host("api.example.com")),
            ("GET / HTTP/1.1\nx: Host: no\nHOST :api.example.com\n", host("api.example.com")),
            ("GET http://user:pw@api.example.com:80/x?u=http://b/ HTTP/1.1\r\n", host("api.example.com")),
            ("GET http://api.example.com HTTP/1.0\r\n", host("api.example.com")),
            ("GET / HTTP/1.1\r\nHost: [2001:DB8::1]:80\r\n", host("2001:db8::1")),
            ("POST /pay?next=https://other.example/x HTTP/1.1\r\nHost: api.example.com\r\n", host("api.example.com")),
            ("POST /go/https://other.example/x HTTP/1.1\r\nHost: api.example.com\r\n", host("api.example.com")),
            ("\r\n\nPOST /pay HTTP/1.1\r\nHost: api.example.com\r\n", host("api.example.com")),
            ("post /pay HTTP/1.1\r\nHost: api.example.com\r\n", host("api.example.com")),
            ("PAY2 /pay HTTP/1.1\r\nHost: api.example.com\r\n", host("api.example.com")),
            ("\r\n", PlainHttp::Unfinished),
            ("M-SEARCH * HTTP/1.1\r\nHost: a\r\n", host("a")),
            ("GET / HTTP/1.0\r\n\r\nHost: body\r\n", host("")),
            ("GET / HTTP/1.1\r\nHost: api.exam", PlainHttp::Unfinished),
            ("GET / HTTP/1.1\r\nAccept: */*\r\n", PlainHttp::Unfinished),
            ("GET / HT", PlainHttp::Unfinished),
            ("PO", PlainHttp::Unfinished),
            ("", PlainHttp::No),
            ("get key\r\n", PlainHttp::No),
            ("SSH-2.0-OpenSSH_10\r\n", PlainHttp::No),
            ("NICK someone\r\n", PlainHttp::No),
            ("PRI * HTTP/2.0\r\n\r\n", PlainHttp::No),
            ("\u{16}\u{3}\u{1}", PlainHttp::No),
        ] {
            assert_eq!(plain_http(sent.as_bytes()), is, "{sent:?}");
        }
        assert_eq!(plain_http(&[b'A'; 32]), PlainHttp::Unfinished);
        assert_eq!(plain_http(&[b'A'; 33]), PlainHttp::No);
    }

    #[test]
    fn a_host_is_found_in_any_line_however_it_is_cut() {
        let sent = b"GET /?u=http://target/ HTTP/1.1\r\nHost: other\r\n\r\nsee http://target/ now\r\nx-host: target\r\nPOST /pay HTTP/1.1\r\nHost: TARGET:80\r\n";
        let found = |pieces: &[&[u8]]| {
            let mut watch = HostWatch::default();
            pieces.iter().map(|p| watch.find(p, |h| h == "target")).collect::<Vec<_>>()
        };
        let last = Some("target".to_string());
        for cut in 1..sent.len() {
            assert_eq!(found(&[&sent[..cut], &sent[cut..]]), [None, last.clone()], "cut at {cut}");
        }
        for line in ["POST http://target/pay HTTP/1.1\n", "{\"a\": 1}POST http://target/pay HTTP/1.0\r\n"] {
            assert_eq!(found(&[line.as_bytes()]), std::slice::from_ref(&last));
        }
        // A line that never ends costs no more than LINE_MAX, and the next one is read.
        let mut watch = HostWatch::default();
        for _ in 0..3 {
            assert_eq!(watch.find(&[b'x'; LINE_MAX], |_| true), None);
        }
        assert_eq!(watch.line.len(), LINE_MAX);
        assert_eq!(watch.find(b"\nHost: target\n", |_| true), last);
    }
}
