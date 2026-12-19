//! Spike steps 2–3: make the WireGuard tunnel usable (DNS + TCP relay) and serve a first rule to a real
//! phone: reset connections to fault-listed hosts. Throwaway code — see docs/spec/05-wireguard-spike.md.
//! Pure helpers live here so they can be unit-tested; the runtime is in main.rs.

/// The server name (SNI) from a TLS ClientHello, if `data` starts with one.
pub fn tls_sni(data: &[u8]) -> Option<String> {
    // Record header: type 0x16 (handshake), version (2), length (2); then handshake type 0x01 (ClientHello).
    if data.len() < 6 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let mut at = 5 + 4 + 2 + 32; // handshake header, client version, random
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

/// `CONNECT host:port HTTP/1.1 …` — a phone that still has a Wi-Fi HTTP proxy set sends these into the
/// tunnel. Returns the target and how many bytes the request took (up to and including the blank line).
pub fn http_connect(data: &[u8]) -> Option<(String, u16, usize)> {
    if !data.starts_with(b"CONNECT ") {
        return None;
    }
    let end = data.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let line = std::str::from_utf8(&data[..end]).ok()?.lines().next()?;
    let target = line.split_whitespace().nth(1)?;
    let (host, port) = target.rsplit_once(':')?;
    Some((host.trim_matches(['[', ']']).to_ascii_lowercase(), port.parse().ok()?, end))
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

/// Does `host` match a fault-list entry? Entries match the host itself and its subdomains.
pub fn host_faulted(host: &str, list: &str) -> bool {
    list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).any(|entry| {
        let entry = entry.to_ascii_lowercase();
        host == entry || host.ends_with(&format!(".{entry}"))
    })
}
