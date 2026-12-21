//! Reading just enough of a connection or packet to route it: TLS SNI, DNS question names.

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
    (!labels.is_empty()).then(|| labels.join("."))
}

/// An NXDOMAIN answer to `query` (same id and question). Used for `_dns.resolver.arpa`, so phones don't
/// discover an encrypted resolver and keep using plain DNS through the tunnel.
pub fn dns_nxdomain(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut answer = query.to_vec();
    answer[2] = 0x80 | (query[2] & 0x01); // QR = response, keep RD
    answer[3] = 0x80 | 0x03; // RA, RCODE = NXDOMAIN
    answer[6..12].fill(0); // no answer, authority or additional records
    Some(answer)
}
