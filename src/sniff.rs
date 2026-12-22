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
    let mut answer = query[..end + 4].to_vec(); // without what followed the question (EDNS): it isn't counted below
    answer[2] = 0x80 | (query[2] & 0x79); // a response, to the same kind of query, keeping RD
    answer[3] = 0x80 | code; // RA
    answer[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // the question, and no records
    Some(answer)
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
    let method = data.iter().take_while(|b| b.is_ascii_uppercase() || **b == b'-').count();
    if method == 0 || method > 32 || data.get(method).is_some_and(|b| *b != b' ') {
        return PlainHttp::No;
    }
    let text = String::from_utf8_lossy(data);
    let mut lines = text.split_inclusive('\n').filter(|l| l.ends_with('\n')).map(str::trim_end); // whole lines only
    let Some(first) = lines.next() else { return PlainHttp::Unfinished };
    let [_, target, "HTTP/1.1" | "HTTP/1.0"] = first.split_whitespace().collect::<Vec<_>>()[..] else { return PlainHttp::No };
    let mut authority = target.split_once("://").map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
    while authority.is_none() {
        match lines.next() {
            None => return PlainHttp::Unfinished,
            Some("") => authority = Some(""),
            Some(line) => authority = line.split_once(':').filter(|(name, _)| name.trim().eq_ignore_ascii_case("host")).map(|(_, value)| value.trim()),
        }
    }
    let host = authority.unwrap_or_default();
    let host = host.rsplit_once('@').map_or(host, |(_, host)| host);
    let host = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next(),
        None => host.split(':').next(),
    };
    PlainHttp::Host(host.unwrap_or_default().to_ascii_lowercase())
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
            ("M-SEARCH * HTTP/1.1\r\nHost: a\r\n", host("a")),
            ("GET / HTTP/1.0\r\n\r\nHost: body\r\n", host("")),
            ("GET / HTTP/1.1\r\nHost: api.exam", PlainHttp::Unfinished),
            ("GET / HTTP/1.1\r\nAccept: */*\r\n", PlainHttp::Unfinished),
            ("GET / HT", PlainHttp::Unfinished),
            ("PO", PlainHttp::Unfinished),
            ("", PlainHttp::No),
            ("get / HTTP/1.1\r\n", PlainHttp::No),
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
}
