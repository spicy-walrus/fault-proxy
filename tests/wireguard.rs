#![allow(clippy::unwrap_used)] // tests panic on purpose
//! WireGuard mode, offline: boringtun clients play the phones.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use fault_proxy::ca::{self, Ca};
use fault_proxy::proxy::{ProxyConfig, Shared};
use fault_proxy::rules;
use fault_proxy::sessions::Sessions;
use fault_proxy::sniff::{dns_own_answer, dns_qname, tls_sni};
use fault_proxy::wireguard::{self, PeerFile, SERVER_IP, WgCore};

fn temp_config(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("fp-wg-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn secret_of(peer: &PeerFile) -> StaticSecret {
    use base64::Engine as _;
    let bytes: [u8; 32] = base64::engine::general_purpose::STANDARD.decode(&peer.private_key).unwrap().try_into().unwrap();
    StaticSecret::from(bytes)
}

fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, 17, 0, 0];
    p.extend(src.octets());
    p.extend(dst.octets());
    // IPv4 header checksum
    let mut acc: u32 = p.chunks(2).map(|w| u32::from(u16::from_be_bytes([w[0], w[1]]))).sum();
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    let ck = !(acc as u16);
    p[10] = (ck >> 8) as u8;
    p[11] = ck as u8;
    p.extend(40000u16.to_be_bytes());
    p.extend(dst_port.to_be_bytes());
    p.extend(((8 + payload.len()) as u16).to_be_bytes());
    p.extend([0, 0]); // UDP checksum optional over IPv4
    p.extend(payload);
    p
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend(label.as_bytes());
    }
    q.extend([0, 0, 1, 0, 1]);
    q
}

/// Handshake a client with the core (all in memory). Returns the client's tunnel.
fn connect(core: &WgCore, me: &PeerFile, server_public: PublicKey, from: SocketAddr, first: &[u8]) -> (Tunn, Vec<Vec<u8>>) {
    let mut client = Tunn::new(secret_of(me), server_public, None, None, 99, None);
    let mut buf = vec![0u8; 65_535];
    let mut to_core: Vec<Vec<u8>> = match client.encapsulate(first, &mut buf) {
        TunnResult::WriteToNetwork(p) => vec![p.to_vec()],
        other => panic!("expected a handshake, got {other:?}"),
    };
    let mut delivered = Vec::new();
    for _ in 0..10 {
        let mut to_client = Vec::new();
        for d in to_core.drain(..) {
            let r = core.receive(from, &d);
            to_client.extend(r.replies.into_iter().map(|(_, d)| d));
            delivered.extend(r.packets);
        }
        for d in to_client {
            let mut input: &[u8] = &d;
            while let TunnResult::WriteToNetwork(p) = client.decapsulate(None, input, &mut buf) {
                to_core.push(p.to_vec());
                input = &[];
            }
        }
        if to_core.is_empty() {
            break;
        }
    }
    (client, delivered)
}

#[test]
fn sniffing_helpers() {
    let mut hello = vec![0x16, 0x03, 0x01, 0, 0, 0x01, 0, 0, 0, 0x03, 0x03];
    hello.extend([7u8; 32]);
    hello.extend([0, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
    let name = b"api.example.com";
    let mut ext = vec![0x00, 0x00];
    ext.extend(((name.len() + 5) as u16).to_be_bytes());
    ext.extend(((name.len() + 3) as u16).to_be_bytes());
    ext.push(0);
    ext.extend((name.len() as u16).to_be_bytes());
    ext.extend(name);
    hello.extend((ext.len() as u16).to_be_bytes());
    hello.extend(ext);
    // The lengths a real hello carries: the record's (bytes 3-4) and the handshake message's (bytes 6-8).
    let record = (hello.len() - 5) as u16;
    hello[3..5].copy_from_slice(&record.to_be_bytes());
    let message = (hello.len() - 9) as u32;
    hello[6..9].copy_from_slice(&message.to_be_bytes()[1..]);
    assert_eq!(tls_sni(&hello).as_deref(), Some("api.example.com"));
    assert_eq!(tls_sni(b"GET / HTTP/1.1\r\n"), None);
    let q = dns_query("_dns.resolver.arpa");
    assert_eq!(dns_qname(&q).as_deref(), Some("_dns.resolver.arpa"));
    let a = dns_own_answer(&q).unwrap();
    assert_eq!((a[2] & 0x80, a[3] & 0x0f), (0x80, 3));
    // Questions whose answer would take a phone past the proxy have no records; every other goes to the resolver.
    for (kind, ours) in [(1u8, false), (5, false), (15, false), (16, false), (28, true), (64, true), (65, true), (255, false)] {
        let mut q = dns_query("API.example.com");
        let end = q.len();
        q[end - 3] = kind;
        let question = q.clone();
        q[11] = 1; // and an EDNS record, as phones send
        q.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        let answer = dns_own_answer(&q);
        assert_eq!(answer.is_some(), ours, "type {kind}");
        let Some(a) = answer else { continue };
        assert_eq!(a[..2], q[..2], "the same id");
        assert_eq!(a[2..12], [0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0], "no error, one question, no records");
        assert_eq!(a[12..], question[12..], "nothing after the question");
    }
    assert_eq!(dns_own_answer(&dns_query("example.com")[..20]), None, "cut short");
}

#[test]
fn peers_get_their_own_keys_and_addresses() {
    let dir = temp_config("peers");
    let a = wireguard::add_peer(&dir, "iphone").unwrap();
    let b = wireguard::add_peer(&dir, "samsung").unwrap();
    assert_eq!((a.address, b.address), (Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 3)));
    assert_ne!(a.public_key, b.public_key);
    let config = wireguard::client_config(&b, &PublicKey::from(&wireguard::server_secret(&dir).unwrap()), "192.0.2.1:51820".parse().unwrap());
    assert!(config.contains("Address = 10.66.0.3/32, fd10:6600::3/128\n") && config.contains("AllowedIPs = 0.0.0.0/0, ::/0\n"), "no way around the tunnel: {config}");
    assert!(wireguard::add_peer(&dir, "iphone").is_err(), "names are unique");
    assert!(wireguard::add_peer(&dir, "../evil").is_err(), "names can't escape the folder");
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(dir.join("wireguard/peers/iphone.json")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(wireguard::remove_peer(&dir, "iphone").unwrap());
    assert_eq!(wireguard::list_peers(&dir).unwrap().len(), 1);
    let c = wireguard::add_peer(&dir, "pixel").unwrap();
    assert_eq!(c.address, Ipv4Addr::new(10, 66, 0, 2), "freed addresses are reused");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn two_phones_are_told_apart_and_cannot_spoof_each_other() {
    let dir = temp_config("route");
    let a = wireguard::add_peer(&dir, "iphone").unwrap();
    let b = wireguard::add_peer(&dir, "samsung").unwrap();
    let server = wireguard::server_secret(&dir).unwrap();
    let server_public = PublicKey::from(&server);
    let core = WgCore::new(server, &[a.clone(), b.clone()]).unwrap();
    let (from_a, from_b): (SocketAddr, SocketAddr) = ("192.0.2.10:4000".parse().unwrap(), "192.0.2.11:4000".parse().unwrap());

    let (mut client_a, got_a) = connect(&core, &a, server_public, from_a, &udp_packet(a.address, SERVER_IP, 53, &dns_query("one.example")));
    assert_eq!(got_a.len(), 1, "iphone's packet is delivered");
    let (mut client_b, got_b) = connect(&core, &b, server_public, from_b, &udp_packet(b.address, SERVER_IP, 53, &dns_query("two.example")));
    assert_eq!(got_b.len(), 1, "samsung's packet is delivered");

    // The samsung claims the iphone's tunnel address: dropped.
    let mut buf = vec![0u8; 65_535];
    let spoof = udp_packet(a.address, SERVER_IP, 53, &dns_query("spoof.example"));
    let TunnResult::WriteToNetwork(d) = client_b.encapsulate(&spoof, &mut buf) else { panic!() };
    let r = core.receive(from_b, d);
    assert_eq!(r.peer.as_deref(), Some("samsung"));
    assert!(r.packets.is_empty(), "packets must come from the peer's own address");

    // A reply to the samsung's address is encrypted for the samsung only.
    let reply = udp_packet(SERVER_IP, b.address, 40000, b"hello samsung");
    let (to, datagram) = core.send(&reply).unwrap();
    assert_eq!(to, from_b);
    let mut out = vec![0u8; 65_535];
    assert!(matches!(client_b.decapsulate(None, &datagram, &mut out), TunnResult::WriteToTunnelV4(..)));
    assert!(!matches!(client_a.decapsulate(None, &datagram, &mut out), TunnResult::WriteToTunnelV4(..)), "the iphone can't read it");
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_forged_packet_does_not_move_a_peer() {
    let dir = temp_config("forged");
    let a = wireguard::add_peer(&dir, "iphone").unwrap();
    let server = wireguard::server_secret(&dir).unwrap();
    let server_public = PublicKey::from(&server);
    let core = WgCore::new(server, std::slice::from_ref(&a)).unwrap();
    let phone: SocketAddr = "192.0.2.10:4000".parse().unwrap();
    connect(&core, &a, server_public, phone, &udp_packet(a.address, SERVER_IP, 53, &dns_query("one.example")));

    // A data packet naming the iphone's session index, but not encrypted with its keys, from somewhere else.
    let attacker: SocketAddr = "192.0.2.66:5000".parse().unwrap();
    for low in 0..=255u32 {
        let mut forged = vec![4u8, 0, 0, 0];
        forged.extend(((1u32 << 8) | low).to_le_bytes());
        forged.extend([0u8; 8 + 32]);
        assert!(core.receive(attacker, &forged).packets.is_empty());
    }
    let (to, _) = core.send(&udp_packet(SERVER_IP, a.address, 40000, b"hi")).unwrap();
    assert_eq!(to, phone, "replies still go to the phone");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn full_stack_answers_resolver_discovery_over_real_udp() {
    let dir = temp_config("stack");
    let phone = wireguard::add_peer(&dir, "phone").unwrap();
    let server = wireguard::server_secret(&dir).unwrap();
    let server_public = PublicKey::from(&server);
    let core = Arc::new(WgCore::new(server, std::slice::from_ref(&phone)).unwrap());
    let scope = rama::graceful::Scope::new();
    let sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("wg test CA").unwrap()).unwrap());
    let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig::default(), scope.clone_weak()));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = socket.local_addr().unwrap();
    tokio::spawn(wireguard::serve(socket, core, shared));

    let client_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut client = Tunn::new(secret_of(&phone), server_public, None, None, 7, None);
    let mut buf = vec![0u8; 65_535];
    let query = udp_packet(phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"));
    if let TunnResult::WriteToNetwork(d) = client.encapsulate(&query, &mut buf) {
        client_sock.send_to(d, server_addr).await.unwrap();
    }
    let mut recv = vec![0u8; 65_535];
    let deadline = Instant::now() + Duration::from_secs(5);
    let answer = loop {
        assert!(Instant::now() < deadline, "no DNS answer through the tunnel");
        let Ok(Ok((n, _))) = tokio::time::timeout(Duration::from_millis(500), client_sock.recv_from(&mut recv)).await else { continue };
        let mut input: &[u8] = &recv[..n];
        let mut found = None;
        loop {
            match client.decapsulate(None, input, &mut buf) {
                TunnResult::WriteToNetwork(p) => {
                    client_sock.send_to(p, server_addr).await.unwrap();
                    input = &[];
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    found = Some(p.to_vec());
                    break;
                }
                _ => break,
            }
        }
        if let Some(p) = found {
            break p;
        }
    };
    let dns = &answer[28..];
    assert_eq!(dns_qname(dns).as_deref(), Some("_dns.resolver.arpa"));
    assert_eq!(dns[3] & 0x0f, 3, "NXDOMAIN, so the phone keeps using plain DNS");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_peers_last_handshake_is_listed_and_a_peer_the_daemon_does_not_serve_has_no_session() {
    let dir = temp_config("devices");
    let (phone, idle) = (wireguard::add_peer(&dir, "phone").unwrap(), wireguard::add_peer(&dir, "idle").unwrap());
    let secret = wireguard::server_secret(&dir).unwrap();
    let public = PublicKey::from(&secret);
    let core = Arc::new(WgCore::new(secret, &[phone.clone(), idle.clone()]).unwrap());
    wireguard::add_peer(&dir, "late").unwrap();
    let scope = rama::graceful::Scope::new();
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("wg devices CA").unwrap()).unwrap());
    let sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
    let shared = Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), ..Default::default() }, scope.clone_weak());
    let main: SocketAddr = "127.0.0.1:8899".parse().unwrap();
    let seen = async || fault_proxy::devices::list(&shared, main, Instant::now()).await.unwrap().into_iter().map(|d| (d.id, d.session, d.handshake_ms_ago.is_some())).collect::<Vec<_>>();
    let row = |id: &str, session: Option<&str>, shaken| (id.to_string(), session.map(str::to_string), shaken);
    assert_eq!(seen().await, [row("wireguard:phone", None, false), row("wireguard:idle", None, false), row("wireguard:late", None, false)], "WireGuard is off");
    let _ = shared.devices.wireguard.set(core.clone());
    connect(&core, &phone, public, "192.0.2.7:5000".parse().unwrap(), &udp_packet(phone.address, SERVER_IP, 53, b"x"));
    assert_eq!(seen().await, [row("wireguard:phone", Some("default"), true), row("wireguard:idle", Some("default"), false), row("wireguard:late", None, false)]);
    // The same name with a new key is another phone's config: the running daemon doesn't serve it.
    wireguard::remove_peer(&dir, "phone").unwrap();
    wireguard::add_peer(&dir, "phone").unwrap();
    assert_eq!(seen().await[0], row("wireguard:phone", None, false));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_packet_that_claims_no_length_is_never_passed_on() {
    let dir = tempfile::tempdir().unwrap();
    let phone = wireguard::add_peer(dir.path(), "phone").unwrap();
    let secret = wireguard::server_secret(dir.path()).unwrap();
    let public = PublicKey::from(&secret);
    let core = WgCore::new(secret, std::slice::from_ref(&phone)).unwrap();
    let mut packet = udp_packet(phone.address, SERVER_IP, 53, b"x");
    packet[2..4].fill(0); // the TCP library takes an empty read for "the device is gone", and stops
    let (_, delivered) = connect(&core, &phone, public, "192.0.2.7:5000".parse().unwrap(), &packet);
    assert!(delivered.is_empty(), "{delivered:?}");
}
