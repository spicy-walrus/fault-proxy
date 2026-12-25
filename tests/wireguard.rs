#![allow(clippy::unwrap_used)] // tests panic on purpose
//! WireGuard mode, offline: boringtun clients play the phones.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use fault_proxy::ca::{self, Ca};
use fault_proxy::line::State;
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

/// A TCP packet from port 40000.
fn tcp_packet(src: Ipv4Addr, dst: SocketAddr, flags: u8, seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
    let SocketAddr::V4(dst) = dst else { panic!("IPv4") };
    let mut p = udp_packet(src, *dst.ip(), dst.port(), &[&[0; 12], payload].concat()); // the same addresses and length
    p[9] = 6;
    (p[10], p[11]) = (0, 0);
    let sum = |words: &[u8], from: u32| words.chunks(2).fold(from, |s, w| s + (u32::from(w[0]) << 8) + u32::from(*w.get(1).unwrap_or(&0)));
    let folded = |mut s: u32| { while s > 0xffff { s = (s & 0xffff) + (s >> 16); } (!(s as u16)).to_be_bytes() };
    let ck = folded(sum(&p[..20], 0));
    p[10..12].copy_from_slice(&ck);
    p[24..28].copy_from_slice(&seq.to_be_bytes());
    p[28..32].copy_from_slice(&ack.to_be_bytes());
    p[32..40].copy_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    let length = (p.len() - 20) as u32;
    let ck = folded(sum(&p[20..], sum(&p[12..20], 6 + length)));
    p[36..38].copy_from_slice(&ck);
    p
}

/// A phone with a tunnel over real UDP.
struct Phone {
    address: Ipv4Addr,
    sock: tokio::net::UdpSocket,
    tunnel: Tunn,
    server: SocketAddr,
}

impl Phone {
    async fn new(me: &PeerFile, server_public: PublicKey, server: SocketAddr) -> Self {
        Self { address: me.address, sock: tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap(), tunnel: Tunn::new(secret_of(me), server_public, None, None, 7, None), server }
    }

    async fn send(&mut self, packet: &[u8]) {
        let mut buf = vec![0u8; 65_535];
        if let TunnResult::WriteToNetwork(d) = self.tunnel.encapsulate(packet, &mut buf) {
            self.sock.send_to(d, self.server).await.unwrap();
        }
    }

    /// The next IP packet out of the tunnel.
    async fn next(&mut self, within: Duration) -> Option<Vec<u8>> {
        let (mut recv, mut buf) = (vec![0u8; 65_535], vec![0u8; 65_535]);
        let deadline = tokio::time::Instant::now() + within;
        while let Ok(Ok((n, _))) = tokio::time::timeout_at(deadline, self.sock.recv_from(&mut recv)).await {
            let mut input: &[u8] = &recv[..n];
            loop {
                match self.tunnel.decapsulate(None, input, &mut buf) {
                    TunnResult::WriteToNetwork(p) => {
                        self.sock.send_to(p, self.server).await.unwrap();
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) => return Some(p.to_vec()),
                    _ => break,
                }
            }
        }
        None
    }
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
    assert!(wireguard::add_peer(&dir, "iPhone").is_err(), "on a Mac that is the same file");
    assert_eq!(wireguard::list_peers(&dir).unwrap(), [a.clone(), b.clone()], "both as they were");
    assert!(wireguard::add_peer(&dir, "../evil").is_err(), "names can't escape the folder");
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("wireguard/peers/iphone.json")).unwrap().permissions()) & 0o777, 0o600);
    #[cfg(windows)]
    fault_proxy::private::only_mine(&dir.join("wireguard/peers/iphone.json")).unwrap();
    assert!(wireguard::remove_peer(&dir, "iphone").unwrap());
    assert_eq!(wireguard::list_peers(&dir).unwrap().len(), 1);
    let c = wireguard::add_peer(&dir, "pixel").unwrap();
    assert_eq!(c.address, Ipv4Addr::new(10, 66, 0, 4), "a freed address waits its turn");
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
    let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), ..Default::default() }, scope.clone_weak()));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = socket.local_addr().unwrap();
    tokio::spawn(wireguard::serve(socket, core, shared));

    let mut phone = Phone::new(&phone, server_public, server_addr).await;
    phone.send(&udp_packet(phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"))).await;
    let answer = phone.next(Duration::from_secs(5)).await.expect("no DNS answer through the tunnel");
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
    // Settings that lead to an address this machine doesn't have are told of a phone that never came, not of one that did, however old they are.
    for name in ["phone", "idle", "late"] {
        std::fs::write(dir.join(format!("wireguard/{name}.conf")), "[Peer]\nEndpoint = 192.0.2.1:51821\n").unwrap();
    }
    let old = async || fault_proxy::devices::list(&shared, main, Instant::now()).await.unwrap().into_iter().filter_map(|d| d.old_address.map(|o| (d.id, o.was, o.now))).collect::<Vec<_>>();
    if let Some(ip) = fault_proxy::doctor::lan_ip() {
        assert_eq!(old().await, [("wireguard:idle".to_string(), "192.0.2.1:51821".to_string(), format!("{ip}:51821"))], "with the port it had");
        std::fs::write(dir.join("wireguard/idle.conf"), format!("[Peer]\nEndpoint = {ip}:51821\n")).unwrap();
    }
    assert_eq!(old().await, [], "an address of this machine");
    // The same name with a new key is another phone's config: the running daemon doesn't serve it.
    let client = || fault_proxy::sessions::Client { source: phone.address.into(), wireguard_peer: Some("phone".into()), port: None };
    let old = shared.devices.visit(&client());
    old.decrypted("api.example.com");
    let phone_row = async || fault_proxy::devices::list(&shared, main, Instant::now()).await.unwrap().into_iter().find(|d| d.id == "wireguard:phone").unwrap();
    let shows = |d: &fault_proxy::devices::Device| (d.decrypted.is_some(), d.connected_ms_ago.is_some(), d.open_connections);
    assert_eq!(shows(&phone_row().await), (true, true, 1));
    wireguard::remove_peer(&dir, "phone").unwrap();
    wireguard::add_peer(&dir, "phone").unwrap();
    assert!(seen().await.contains(&row("wireguard:phone", None, false)));
    // Once it is served, it shows nothing of the old one, whose last connection may still be ending.
    core.set_peers(&wireguard::list_peers(&dir).unwrap()).unwrap();
    old.decrypted("api.example.com");
    let d = phone_row().await;
    assert_eq!((d.session.as_deref(), shows(&d)), (Some("default"), (false, false, 0)));
    shared.devices.visit(&client()).decrypted("api.example.com");
    assert_eq!(shows(&phone_row().await), (true, true, 0), "its own");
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

#[test]
fn peers_come_and_go_without_disturbing_the_others() {
    let dir = temp_config("live");
    let stays = wireguard::add_peer(&dir, "stays").unwrap();
    let server = wireguard::server_secret(&dir).unwrap();
    let public = PublicKey::from(&server);
    let core = WgCore::new(server, std::slice::from_ref(&stays)).unwrap();
    let at = |last: u8| SocketAddr::from(([192, 0, 2, last], 4000));
    let asks = |p: &PeerFile| udp_packet(p.address, SERVER_IP, 53, &dns_query("one.example"));
    let reaches = |p: &PeerFile| core.send(&udp_packet(SERVER_IP, p.address, 40000, b"hi")).is_some();
    connect(&core, &stays, public, at(1), &asks(&stays));
    assert!(!core.set_peers(std::slice::from_ref(&stays)).unwrap(), "nothing changed");

    let late = wireguard::add_peer(&dir, "late").unwrap();
    assert!(connect(&core, &late, public, at(2), &asks(&late)).1.is_empty(), "not served yet");
    assert!(core.set_peers(&[stays.clone(), late.clone()]).unwrap());
    let (mut tunnel, got) = connect(&core, &late, public, at(2), &asks(&late));
    assert!(got.len() == 1 && reaches(&late) && reaches(&stays), "served, and the other needs no new handshake");

    // Removed: neither its open tunnel nor a new handshake gets in, and nothing goes out to it.
    assert!(core.set_peers(std::slice::from_ref(&stays)).unwrap());
    let mut buf = vec![0u8; 65_535];
    let TunnResult::WriteToNetwork(d) = tunnel.encapsulate(&asks(&late), &mut buf) else { panic!("an open tunnel") };
    assert!(core.receive(at(2), d).packets.is_empty() && connect(&core, &late, public, at(2), &asks(&late)).1.is_empty() && !reaches(&late));
    assert!(reaches(&stays));

    // The same name with a new key is another phone. A key that can't be read stops nobody else.
    let again = PeerFile { public_key: late.public_key.clone(), private_key: late.private_key.clone(), ..stays.clone() };
    let broken = PeerFile { name: "broken".into(), public_key: "?".into(), address: Ipv4Addr::new(10, 66, 0, 9), ..late.clone() };
    assert!(core.set_peers(&[broken, again.clone()]).is_err());
    assert!(core.handshake(&again).is_some() && core.handshake(&stays).is_none());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn a_removed_phones_address_is_not_the_next_ones() {
    let dir = temp_config("round");
    let add = |name: &str| wireguard::add_peer(&dir, name).unwrap().address.octets()[3];
    assert_eq!((add("a"), add("b"), add("c")), (2, 3, 4));
    for (gone, name, gets) in [("c", "d", 5), ("d", "e", 6), ("a", "f", 7)] {
        assert!(wireguard::remove_peer(&dir, gone).unwrap());
        assert_eq!(add(name), gets, "an answer still on its way to {gone} must not reach {name}");
    }
    // Peers from before this was kept: the highest counts. At the end it starts over, past those in use.
    std::fs::remove_file(dir.join("wireguard/last-address")).unwrap();
    assert!(wireguard::remove_peer(&dir, "f").unwrap());
    assert_eq!(add("g"), 8);
    std::fs::write(dir.join("wireguard/last-address"), "254").unwrap();
    assert_eq!((add("h"), add("i")), (2, 4), "3 is b's");
    // Where it can't be written (a full disk), a phone still gets out.
    std::fs::remove_file(dir.join("wireguard/last-address")).unwrap();
    std::fs::create_dir(dir.join("wireguard/last-address")).unwrap();
    assert!(wireguard::remove_peer(&dir, "h").unwrap());
    assert!(wireguard::list_peers(&dir).unwrap().iter().all(|p| p.name != "h"));
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn a_running_daemon_lets_a_new_phone_in_and_a_removed_one_out() {
    use tokio::io::AsyncReadExt as _;
    let dir = temp_config("running");
    let public = PublicKey::from(&wireguard::server_secret(&dir).unwrap());
    let core = Arc::new(WgCore::new(wireguard::server_secret(&dir).unwrap(), &[]).unwrap());
    let scope = rama::graceful::Scope::new();
    let sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("wg live CA").unwrap()).unwrap());
    let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), allow_private_tunnels: true, ..Default::default() }, scope.clone_weak()));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap();
    tokio::spawn(wireguard::serve(socket, core.clone(), shared.clone()));
    let becomes = async |p: &PeerFile, served: bool| {
        for _ in 0..200 {
            if core.handshake(p).is_some() == served { return }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("{} is {}served", p.name, if served { "not " } else { "still " });
    };

    let (one, two) = (wireguard::add_peer(&dir, "one").unwrap(), wireguard::add_peer(&dir, "two").unwrap());
    becomes(&one, true).await;
    becomes(&two, true).await;
    // Each opens a connection to a server and says something.
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = backend.local_addr().unwrap();
    // One of them has a session of its own, which it gets by its name.
    let mine = fault_proxy::sessions::ClientMatch { wireguard_peer: Some("one".into()), ..Default::default() };
    shared.sessions.lock().unwrap().create("mine", mine, &rules::parse("version: 1\n").unwrap(), None, Instant::now()).unwrap();
    let mut open = Vec::new();
    for peer in [&one, &two] {
        let mut phone = Phone::new(peer, public, server).await;
        phone.send(&tcp_packet(peer.address, dst, 0x02, 100, 0, b"")).await;
        let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
        let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
        phone.send(&tcp_packet(peer.address, dst, 0x18, 101, ack, b"hey there\r\n")).await; // no request: nothing to wait for
        let (mut heard, _) = tokio::time::timeout(Duration::from_secs(10), backend.accept()).await.expect("reached the server").unwrap();
        let mut said = [0; 11];
        heard.read_exact(&mut said).await.unwrap();
        assert_eq!(&said, b"hey there\r\n");
        open.push((phone, heard));
    }
    assert_eq!(shared.open_connections(), 2);
    let seen = |session: &str| shared.sessions.lock().unwrap().get(session).unwrap().flows.list().len();
    assert_eq!((seen("mine"), seen("default")), (1, 1), "each in its own session");

    // A peer file that can't be read keeps nobody in who was removed, and puts nobody out.
    std::fs::write(dir.join("wireguard/peers/broken.json"), "{").unwrap();
    assert!(wireguard::remove_peer(&dir, "one").unwrap());
    becomes(&one, false).await;
    let ended = tokio::time::timeout(Duration::from_secs(5), open[0].1.read(&mut [0; 8])).await.expect("its open connection ends");
    assert!(matches!(ended, Ok(0) | Err(_)));
    let asks = |p: &PeerFile| udp_packet(p.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"));
    open[0].0.send(&asks(&one)).await;
    open[1].0.send(&asks(&two)).await;
    let dns = async |phone: &mut Phone, within| loop { match phone.next(within).await { Some(p) if p[9] == 17 => return true, Some(_) => {} None => return false } };
    assert!(dns(&mut open[1].0, Duration::from_secs(5)).await, "the other phone is as before");
    assert!(!dns(&mut open[0].0, Duration::from_millis(300)).await, "the removed one hears nothing");
    assert_eq!(shared.open_connections(), 1);

    // Nor does a folder that can't be read for a moment.
    #[cfg(unix)] // it shuts the folder by its mode
    {
        let folder = |mode| std::fs::set_permissions(dir.join("wireguard/peers"), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        folder(0o000);
        tokio::time::sleep(Duration::from_millis(700)).await;
        folder(0o700);
    }
    assert!(core.handshake(&two).is_some());
    std::fs::remove_dir_all(dir).ok();
}

/// A phone's connection to a server, just opened.
struct Opened {
    core: Arc<WgCore>,
    phone: Phone,
    backend: tokio::net::TcpListener,
    dst: SocketAddr,
    /// The first byte that will come to the phone.
    first: u32,
    /// How much the phone may send before an answer.
    window: u16,
    dir: std::path::PathBuf,
    _scope: rama::graceful::Scope,
}

impl Opened {
    async fn new(tag: &str) -> Self {
        let dir = temp_config(tag);
        let public = PublicKey::from(&wireguard::server_secret(&dir).unwrap());
        let me = wireguard::add_peer(&dir, "phone").unwrap();
        let core = Arc::new(WgCore::new(wireguard::server_secret(&dir).unwrap(), std::slice::from_ref(&me)).unwrap());
        let scope = rama::graceful::Scope::new();
        let sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
        let ca = Arc::new(Ca::from_pem(&ca::generate_pem("wg window CA").unwrap()).unwrap());
        let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), allow_private_tunnels: true, ..Default::default() }, scope.clone_weak()));
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(wireguard::serve(socket, core.clone(), shared));
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = backend.local_addr().unwrap();
        let mut phone = Phone::new(&me, public, server).await;
        phone.send(&tcp_packet(me.address, dst, 0x02, 100, 0, b"")).await;
        let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
        let first = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
        Self { core, phone, backend, dst, first, window: u16::from_be_bytes([answer[34], answer[35]]), dir, _scope: scope }
    }

    async fn send(&mut self, seq: u32, ack: u32, data: &[u8]) {
        let packet = tcp_packet(self.phone.address, self.dst, if data.is_empty() { 0x10 } else { 0x18 }, seq, ack, data);
        self.phone.send(&packet).await;
    }

    /// The next packet's first byte (counted from `first`), length, the byte it wants next and its window.
    async fn next(&mut self, within: Duration) -> Option<(usize, usize, u32, u16)> {
        let p = self.phone.next(within).await?;
        let number = |at: usize| u32::from_be_bytes(p[at..at + 4].try_into().unwrap());
        Some((number(24).wrapping_sub(self.first) as usize, p.len() - 20 - usize::from(p[32] >> 4) * 4, number(28), u16::from_be_bytes([p[34], p[35]])))
    }
}

impl Drop for Opened {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// All phones share one socket. Windows tells it at its next read that an answer found nobody, and that must hold up nobody else.
#[tokio::test]
async fn phones_that_are_gone_hold_up_no_other() {
    let dir = temp_config("gone");
    let public = PublicKey::from(&wireguard::server_secret(&dir).unwrap());
    let peers: Vec<_> = (0..41).map(|i| wireguard::add_peer(&dir, &format!("phone{i}")).unwrap()).collect();
    let core = Arc::new(WgCore::new(wireguard::server_secret(&dir).unwrap(), &peers).unwrap());
    let scope = rama::graceful::Scope::new();
    let sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("wg gone CA").unwrap()).unwrap());
    let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), allow_private_tunnels: true, ..Default::default() }, scope.clone_weak()));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap();
    tokio::spawn(wireguard::serve(socket, core, shared));
    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut here = Phone::new(&peers[40], public, server).await;
    // Each says hello and is gone before it can be answered: nothing else runs meanwhile.
    for me in &peers[..40] {
        let mut buf = vec![0u8; 2048];
        let TunnResult::WriteToNetwork(hello) = Tunn::new(secret_of(me), public, None, None, 7, None).encapsulate(&[], &mut buf) else { panic!("a hello") };
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap().send_to(hello, server).unwrap();
    }
    let began = Instant::now();
    here.send(&tcp_packet(peers[40].address, backend.local_addr().unwrap(), 0x02, 100, 0, b"")).await;
    here.next(Duration::from_secs(20)).await.expect("SYN-ACK");
    let took = began.elapsed();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(took < Duration::from_secs(1), "{took:?}");
}

const LOST_PATCH: &str = "is vendor/ipstack still the one that is built? See vendor/README.md";

/// The Wi-Fi is gone for a moment in the middle of a download.
#[tokio::test]
async fn what_a_stop_lost_comes_back_at_once_and_not_one_packet_for_each_timer() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut c = Opened::new("stop").await;
    c.send(101, c.first, b"hey there\r\n").await; // no request: nothing to wait for
    let (mut api, _) = tokio::time::timeout(Duration::from_secs(10), c.backend.accept()).await.expect("reached the server").unwrap();
    tokio::spawn(async move {
        // It reads what it was sent: closed with that unread, Windows resets the connection, and the answer is lost.
        api.read_exact(&mut [0; 11]).await?;
        api.write_all(&[b'x'; 200_000]).await
    });
    // The phone hears none of the first packets, until the library's timer sends the first one again.
    let (mut sent, mut again) = (0, None);
    while again.is_none() || sent < 32 * 1024 {
        let (at, length, ..) = c.next(Duration::from_secs(30)).await.expect("it is sent again");
        if at == 0 && sent > 0 && length > 0 {
            again = Some(length);
        }
        sent = sent.max(at + length);
    }
    assert_eq!(sent, 32 * 1024, "what is on its way to a phone at most");
    // The line is back. The first answer makes room for something new, but what was lost must come before it. Only the order
    // counts, no clock: on a busy machine a later answer can look too quick to the library, which then rightly waits for its timer.
    // The library's own tests follow the repair to its end, on a clock of their own.
    let mut have = again.unwrap();
    c.send(112, c.first + have as u32, b"").await;
    for _ in 0..2 {
        let (at, length) = loop {
            let (at, length, ..) = c.next(Duration::from_secs(30)).await.expect("more after an answer");
            if at + length > have {
                break (at, length);
            }
        };
        assert_eq!(at, have, "of {sent} bytes: {LOST_PATCH}");
        have += length;
    }
}

/// A packet of an upload is lost: the phone must see from each answer that one is missing, and sends it again without a timer.
#[tokio::test]
async fn a_gap_in_an_upload_changes_nothing_in_the_answers() {
    let mut c = Opened::new("gap").await;
    for i in 1..4 {
        c.send(101 + i * 1000, c.first, &[b'x'; 1000]).await;
        let (_, _, wants, window) = c.next(Duration::from_secs(5)).await.expect("an answer");
        assert_eq!((wants, window), (101, 48 * 1024), "{LOST_PATCH}");
    }
}

#[tokio::test]
async fn a_phone_may_send_much_before_it_waits_for_an_answer() {
    assert_eq!(Opened::new("window").await.window, 48 * 1024);
}

/// What a line does to packets and to a connection is tried in `line`: here, that a phone's traffic goes through it, both ways,
/// with a connection that was open before.
#[tokio::test]
async fn a_phones_open_connection_goes_through_its_line() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const SECOND: Duration = Duration::from_secs(1);
    let mut c = Opened::new("line").await;
    c.send(101, c.first, b"hey there\r\n").await; // no request: nothing to wait for
    let (api, _) = tokio::time::timeout(10 * SECOND, c.backend.accept()).await.expect("reached the server").unwrap();
    let (mut hears, mut says) = api.into_split();
    hears.read_exact(&mut [0; 11]).await.unwrap();
    while c.next(SECOND / 2).await.is_some() {} // the answer to that
    let line = c.core.line("phone").unwrap();

    line.set(State::Stopped);
    tokio::spawn(async move { let _ = says.write_all(&[b'x'; 200_000]).await; std::future::pending::<()>().await });
    assert_eq!(c.next(SECOND / 2).await, None, "nothing comes down");
    let ask = udp_packet(c.phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"));
    c.phone.send(&ask).await;
    c.send(112, c.first, b"more").await;
    let mut more = [0; 4];
    assert!(tokio::time::timeout(SECOND / 2, hears.read_exact(&mut more)).await.is_err(), "nor goes anything up");
    assert_eq!(c.next(SECOND / 2).await, None);
    assert!(c.core.handshake(&wireguard::list_peers(&c.dir).unwrap()[0]).unwrap().1.is_some(), "the tunnel itself stays up");

    // Now it goes on, and more than 32 KB may be on its way.
    line.set(State::Slow);
    let (mut answered, mut sent) = (false, 0);
    while !answered || sent <= 33 * 1024 {
        let p = c.phone.next(10 * SECOND).await.expect("it goes on");
        if p[9] == 17 {
            answered = true;
            continue;
        }
        let at = u32::from_be_bytes(p[24..28].try_into().unwrap()).wrapping_sub(c.first) as usize;
        let length = p.len() - 20 - usize::from(p[32] >> 4) * 4;
        if sent == 0 && at == 0 && length > 0 {
            c.send(116, c.first + 1, b"").await; // one byte of it has come: whoever waits to send more looks again
        }
        sent = sent.max(at + length);
    }
    tokio::time::timeout(10 * SECOND, hears.read_exact(&mut more)).await.expect("in time").unwrap();
    assert_eq!(&more, b"more");
}

/// The line that somebody still has in hand lets go when its phone has been removed: there is nobody any more to whom that belongs.
#[tokio::test]
async fn what_a_removed_phone_had_sent_reaches_nobody() {
    let c = Opened::new("line-gone").await;
    let (public, server) = (PublicKey::from(&wireguard::server_secret(&c.dir).unwrap()), c.phone.server);
    let stays = wireguard::add_peer(&c.dir, "stays").unwrap();
    let served = async |p: &PeerFile, is: bool| tokio::time::timeout(Duration::from_secs(5), async { while c.core.handshake(p).is_some() != is { tokio::time::sleep(Duration::from_millis(20)).await } }).await.unwrap();
    served(&stays, true).await;
    let goes = wireguard::list_peers(&c.dir).unwrap().into_iter().find(|p| p.name == "phone").unwrap();
    let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = other.local_addr().unwrap();

    let line = c.core.line("phone").unwrap();
    line.set(State::Stopped);
    let mut phone = Phone::new(&goes, public, server).await;
    phone.send(&tcp_packet(goes.address, dst, 0x02, 100, 0, b"")).await;
    assert!(phone.next(Duration::from_millis(500)).await.is_none(), "held");
    assert!(wireguard::remove_peer(&c.dir, "phone").unwrap());
    served(&goes, false).await;
    line.set(State::Off);

    // One that came later is served, so the held one has had its turn.
    let mut phone = Phone::new(&stays, public, server).await;
    phone.send(&tcp_packet(stays.address, dst, 0x02, 100, 0, b"")).await;
    let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
    phone.send(&tcp_packet(stays.address, dst, 0x18, 101, u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1, b"hey there\r\n")).await;
    tokio::time::timeout(Duration::from_secs(10), other.accept()).await.expect("reached the server").unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(300), other.accept()).await.is_err(), "and nobody else did");
}

/// A phone's TCP connection, as simple as a line that loses nothing allows. What it writes goes into the tunnel, and what comes, out of it.
async fn dial(mut phone: Phone, dst: SocketAddr) -> tokio::io::DuplexStream {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let (app, mut io) = tokio::io::duplex(64 * 1024);
    let (here, connected) = tokio::sync::oneshot::channel();
    let mut here = Some(here);
    tokio::spawn(async move {
        let me = phone.address;
        phone.send(&tcp_packet(me, dst, 0x02, 100, 0, b"")).await;
        let (mut seq, mut ack, mut buf) = (101, None, [0; 1300]);
        loop {
            tokio::select! {
                p = phone.next(Duration::from_secs(60)) => {
                    // Of this connection: an earlier one, to another address, may still have something to say.
                    let Some(p) = p.filter(|p| p[9] == 6 && IpAddr::from(<[u8; 4]>::try_from(&p[12..16]).unwrap()) == dst.ip()) else { continue };
                    let (from, flags, data) = (u32::from_be_bytes(p[24..28].try_into().unwrap()), p[33], &p[20 + usize::from(p[32] >> 4) * 4..]);
                    if flags & 0x02 != 0 {
                        ack = Some(from.wrapping_add(1));
                    } else if ack == Some(from) {
                        ack = Some(from.wrapping_add(data.len() as u32 + u32::from(flags & 1)));
                        if io.write_all(data).await.is_err() || flags & 0x05 != 0 { return }
                    } // else it came twice
                    phone.send(&tcp_packet(me, dst, 0x10, seq, ack.unwrap(), b"")).await;
                    here.take().into_iter().for_each(|h| h.send(()).unwrap());
                }
                n = io.read(&mut buf), if ack.is_some() => {
                    let Ok(n @ 1..) = n else { return };
                    phone.send(&tcp_packet(me, dst, 0x18, seq, ack.unwrap(), &buf[..n])).await;
                    seq += n as u32;
                }
            }
        }
    });
    connected.await.unwrap();
    app
}

/// A phone's way in: a session `mine` for the peer `phone`, with the control API, and what an app needs that trusts the CA.
struct Tunnelled {
    dir: std::path::PathBuf,
    me: PeerFile,
    public: PublicKey,
    server: SocketAddr,
    core: Arc<WgCore>,
    shared: Arc<Shared>,
    config: tokio_rustls::rustls::ClientConfig,
    client: fault_proxy::client::Client,
    _scope: rama::graceful::Scope,
}

async fn tunnelled(tag: &str, doc: &str) -> Tunnelled {
    use tokio_rustls::rustls;
    let dir = temp_config(tag);
    let public = PublicKey::from(&wireguard::server_secret(&dir).unwrap());
    let me = wireguard::add_peer(&dir, "phone").unwrap();
    let core = Arc::new(WgCore::new(wireguard::server_secret(&dir).unwrap(), std::slice::from_ref(&me)).unwrap());
    let scope = rama::graceful::Scope::new();
    let mut sessions = Sessions::new(&rules::parse("version: 1\n").unwrap(), 1, Instant::now()).unwrap();
    sessions.create("mine", fault_proxy::sessions::ClientMatch { wireguard_peer: Some("phone".into()), ..Default::default() }, &rules::parse(doc).unwrap(), None, Instant::now()).unwrap();
    let ca = Arc::new(Ca::from_pem(&ca::generate_pem("held CA").unwrap()).unwrap());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.cert_der().to_vec().into()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth();
    let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig { config_dir: dir.clone(), ..Default::default() }, scope.clone_weak()));
    let _ = shared.devices.wireguard.set(core.clone()); // `serve` does it too, but only once it runs: a request could come before
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server = socket.local_addr().unwrap();
    tokio::spawn(wireguard::serve(socket, core.clone(), shared.clone()));
    let control = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let control_addr = control.local_addr().unwrap();
    let client = fault_proxy::client::Client::new(control_addr, "test-secret".into());
    tokio::spawn(fault_proxy::control::serve(control, Arc::new(fault_proxy::control::Control { shared: shared.clone(), secret: "test-secret".into(), proxy_addr: control_addr, control_addr, #[cfg(windows)] stop: Arc::default() })));
    Tunnelled { dir, me, public, server, core, shared, config, client, _scope: scope }
}

/// Where the line stops, on the way of an app from nothing to its payment. `Nowhere`: it is slow all the time, and goes off when the app has
/// just got the answer that its payment waited for, and nothing is held.
#[derive(Debug, Clone, Copy, PartialEq)]
enum HeldAt { Name, FirstPacket, Greeting, Request, BehindARead, Upload, Nowhere }

#[derive(Debug, Clone, Copy, PartialEq)]
enum Waits {
    No,
    Yes,
    /// By the control API alone: a `lift`, and then the undo.
    ByApi,
}

/// A payment that the line holds, and a rule that answers it here and is taken back as soon as the line lets go. Says what the app
/// got, and how many payments came to the server.
async fn pay_through_a_stop(at: HeldAt, waits: Waits) -> (String, usize) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio_rustls::rustls::pki_types::ServerName;
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    let paid = Arc::new(AtomicUsize::new(0));
    let count = paid.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = api.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let (mut got, mut buf) = (Vec::new(), [0; 4096]);
                while let Ok(n @ 1..) = c.read(&mut buf).await {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        count.fetch_add(usize::from(got.starts_with(b"POST")), Ordering::SeqCst);
                        got.clear();
                        c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
                    }
                }
            });
        }
    });

    let doc = format!("version: 1\ntargets: [api.example.com]\nallow_writes: [{{ host: 127.0.0.1, method: POST, path: /pay }}]\nrules:\n  - {{ id: 'no', match: {{ path: /pay }}, respond: {{ status: 503 }} }}\n  - {{ match: {{ host: api.example.com }}, forward: {{ to: 'http://127.0.0.1:{port}' }} }}\n");
    let Tunnelled { dir, me, public, server, core, shared, config, client, .. } = tunnelled(&format!("held-{at:?}-{waits:?}"), &doc).await;
    let line = core.line("phone").unwrap();

    let (reached, mut stops) = tokio::sync::mpsc::channel(1);
    let mut phone = Phone::new(&me, public, server).await;
    let app = tokio::spawn(async move {
        // The app is there, and goes on when the line has been stopped.
        let here = async |step: HeldAt| if step == at { let (go, gone) = tokio::sync::oneshot::channel(); reached.send(go).await.unwrap(); gone.await.unwrap() };
        let query = udp_packet(phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"));
        phone.send(&query).await; // so the tunnel is up
        phone.next(Duration::from_secs(10)).await.expect("an answer");
        here(HeldAt::Name).await;
        phone.send(&query).await;
        phone.next(Duration::from_secs(10)).await.expect("an answer");
        here(HeldAt::FirstPacket).await;
        let io = dial(phone, "192.0.2.1:443".parse().unwrap()).await;
        here(HeldAt::Greeting).await;
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from("api.example.com").unwrap(), io).await.unwrap();
        let mut ask = async |request: &str, body: &[u8]| {
            tls.write_all(format!("{request} HTTP/1.1\r\nhost: api.example.com\r\ncontent-length: {}\r\n\r\n", body.len()).as_bytes()).await.unwrap();
            for byte in body {
                tokio::time::sleep(Duration::from_millis(1600)).await; // four times: longer than the 5 s that a phone gets after a stop
                tls.write_all(&[*byte]).await.unwrap();
            }
            let (mut got, mut buf) = (Vec::new(), [0; 1024]);
            while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = tls.read(&mut buf).await.unwrap();
                assert!(n > 0, "closed after {got:?}");
                got.extend_from_slice(&buf[..n]);
            }
            String::from_utf8_lossy(&got[9..12]).into_owned()
        };
        if matches!(at, HeldAt::Request | HeldAt::Upload) {
            ask("GET /me", b"").await; // the connection was used before
        }
        here(HeldAt::Request).await;
        here(HeldAt::BehindARead).await;
        if at == HeldAt::BehindARead {
            ask("GET /token", b"").await;
        }
        here(HeldAt::Upload).await;
        if at == HeldAt::Nowhere {
            ask("GET /token", b"").await;
            here(HeldAt::Nowhere).await;
            tokio::time::sleep(Duration::from_millis(600)).await;
        }
        ask("POST /pay", if at == HeldAt::Upload { b"{  }" } else { b"" }).await
    });
    if at == HeldAt::Nowhere {
        line.set(State::Slow);
    }
    let go_on = stops.recv().await.unwrap();
    if waits == Waits::ByApi {
        assert_eq!(client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "lift"}"#)).await.unwrap()["line"], "lift");
        assert!(client.ok("POST", "/v1/sessions/mine/verify", None).await.unwrap()["unchecked"].as_str().unwrap().contains("may still wait"));
    } else if at != HeldAt::Nowhere {
        line.set(State::Stopped);
    }
    go_on.send(()).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await; // so all that is on its way is held, or has come
    assert!(!app.is_finished());
    if waits == Waits::ByApi {
        let undone = client.ok("DELETE", "/v1/sessions/mine/rules/no", None).await.unwrap();
        assert!(undone["disarmed"] == "no" && undone["warnings"][0].as_str().unwrap().contains("ended the lift of session mine"), "{undone}");
        let said = client.ok("GET", "/v1/sessions/mine/summary", None).await.unwrap()["unchecked"].as_str().unwrap().to_string();
        assert!(said.starts_with("This phone's line was bad on purpose for ") && !said.contains("may still wait"), "{said}");
        let now = client.ok("GET", "/v1/sessions/mine/network", None).await.unwrap();
        assert!(now["line"] == "off" && now["ended_early"].as_str().unwrap().contains("an undo in session mine, by "), "{now}");
    } else {
        if waits == Waits::Yes { line.over().await.unwrap() } else { line.set(State::Off) }
        assert!(shared.sessions.lock().unwrap().get_mut("mine").unwrap().engine.disarm("no"));
    }
    let got = tokio::time::timeout(Duration::from_secs(10), app).await.expect("in time").unwrap();
    if waits == Waits::ByApi {
        let flows = client.ok("GET", "/v1/sessions/mine/flows?path=/pay", None).await.unwrap();
        assert_eq!(flows["flows"][0]["network"], "lift", "held at {at:?}: {flows}");
    }
    std::fs::remove_dir_all(&dir).ok();
    (got, paid.load(Ordering::SeqCst))
}

/// The line stops, somebody taps Pay, the line comes back, and the rule is taken back at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_payment_that_the_line_held_is_judged_by_the_rules_it_was_sent_under() {
    let mut all = Vec::new();
    for at in [HeldAt::Name, HeldAt::FirstPacket, HeldAt::Greeting, HeldAt::Request, HeldAt::BehindARead, HeldAt::Upload, HeldAt::Nowhere] {
        for (waits, expected) in [(Waits::No, ("200", 1)), (Waits::Yes, ("503", 0)), (Waits::ByApi, ("503", 0))] {
            if at == HeldAt::Nowhere && waits == Waits::ByApi {
                continue; // a lift holds everything
            }
            all.push(tokio::spawn(async move {
                let (got, paid) = pay_through_a_stop(at, waits).await;
                ((got.as_str(), paid) != expected).then(|| format!("held at {at:?}, waits {waits:?}: the app got {got}, the server {paid} payments"))
            }));
        }
    }
    let mut wrong = Vec::new();
    for one in all {
        wrong.extend(one.await.unwrap());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// With nothing held, whoever takes something back doesn't wait: neither for a connection that was used, nor for one that is new and
/// passes unread, as a phone opens them all the time.
#[tokio::test]
async fn a_quiet_phone_keeps_nobody_waiting() {
    let mut c = Opened::new("quiet").await;
    let line = c.core.line("phone").unwrap();
    c.send(101, c.first, b"hey there\r\n").await; // no request: nothing to wait for
    let _open = tokio::time::timeout(Duration::from_secs(10), c.backend.accept()).await.expect("reached the server").unwrap();
    while c.next(Duration::from_millis(500)).await.is_some() {}
    line.set(State::Slow);
    let start = Instant::now();
    assert_eq!(line.over().await, Ok(()));
    assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
}

/// A WebSocket stays open for hours. Once all that the app has sent on it is judged, nobody waits for it, and what a stop held gets through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_websocket_keeps_nobody_waiting() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut c, _) = api.accept().await.unwrap();
        let mut buf = [0; 4096];
        assert!(c.read(&mut buf).await.unwrap() > 0);
        c.write_all(b"HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: x\r\n\r\n").await.unwrap();
        while let Ok(1..) = c.read(&mut buf).await {
            c.write_all(b"\x81\x02ok").await.unwrap(); // a text of its own for each of the app's
        }
    });
    let doc = format!("version: 1\ntargets: [api.example.com]\nallow_writes: [{{ host: 127.0.0.1, method: WEBSOCKET, path: /live }}]\nrules: [{{ match: {{ host: api.example.com }}, forward: {{ to: 'http://127.0.0.1:{port}' }} }}]\n");
    let t = tunnelled("socket", &doc).await;
    let line = t.core.line("phone").unwrap();
    let mut phone = Phone::new(&t.me, t.public, t.server).await;
    phone.send(&udp_packet(phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"))).await;
    phone.next(Duration::from_secs(10)).await.expect("an answer");
    let io = dial(phone, "192.0.2.1:443".parse().unwrap()).await;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(t.config)).connect("api.example.com".try_into().unwrap(), io).await.unwrap();
    tls.write_all(b"GET /live HTTP/1.1\r\nhost: api.example.com\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-version: 13\r\nsec-websocket-key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n").await.unwrap();
    let mut got = Vec::new();
    let mut until = async |tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>, end: &[u8]| {
        let all = async { while !got.ends_with(end) { let mut one = [0; 1]; tls.read_exact(&mut one).await.unwrap(); got.push(one[0]) } };
        tokio::time::timeout(Duration::from_secs(10), all).await.unwrap_or_else(|_| panic!("in time: {}", String::from_utf8_lossy(&got)));
        got.clear();
    };
    until(&mut tls, b"\r\n\r\n").await;
    const TEXT: &[u8] = b"\x81\x82\0\0\0\0hi"; // masked, with a mask that changes nothing
    tls.write_all(TEXT).await.unwrap();
    until(&mut tls, b"\x81\x02ok").await;
    line.set(State::Stopped);
    tls.write_all(TEXT).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await; // so it is held
    let start = Instant::now();
    assert_eq!(line.over().await, Ok(()), "it was read, and nothing on it is still to be judged");
    assert!(start.elapsed() < Duration::from_secs(9), "the 5 s that a phone gets after a stop, and not the 15 of one that isn't done: {:?}", start.elapsed());
    until(&mut tls, b"\x81\x02ok").await;
    std::fs::remove_dir_all(&t.dir).ok();
}

/// How many payments come to the server when an app `gives_up` on one that the line holds, leaves that connection as it is, and pays again on
/// another. (One that hangs up properly pays once: its goodbye is read together with the request. Tried on 24 December 2026.)
async fn payments(gives_up: bool) -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let api = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = api.local_addr().unwrap().port();
    let paid = Arc::new(AtomicUsize::new(0));
    let count = paid.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = api.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let (mut got, mut buf) = (Vec::new(), [0; 4096]);
                while let Ok(n @ 1..) = c.read(&mut buf).await {
                    got.extend_from_slice(&buf[..n]);
                    if got.windows(4).any(|w| w == b"\r\n\r\n") {
                        count.fetch_add(usize::from(got.starts_with(b"POST")), Ordering::SeqCst);
                        got.clear();
                        let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
                    }
                }
            });
        }
    });
    let doc = format!("version: 1\ntargets: [api.example.com]\nallow_writes: [{{ host: 127.0.0.1, method: POST, path: /pay }}]\nrules: [{{ match: {{ host: api.example.com }}, forward: {{ to: 'http://127.0.0.1:{port}' }} }}]\n");
    let t = tunnelled(&format!("twice-{gives_up}"), &doc).await;
    let config = Arc::new(t.config);
    let connect = async |ip: &str| {
        let mut phone = Phone::new(&t.me, t.public, t.server).await;
        phone.send(&udp_packet(phone.address, SERVER_IP, 53, &dns_query("_dns.resolver.arpa"))).await; // so the tunnel is up
        tokio::time::timeout(Duration::from_millis(300), phone.next(Duration::from_secs(9))).await.ok();
        let io = dial(phone, format!("{ip}:443").parse().unwrap()).await;
        tokio_rustls::TlsConnector::from(config.clone()).connect("api.example.com".try_into().unwrap(), io).await.unwrap()
    };
    const PAY: &[u8] = b"POST /pay HTTP/1.1\r\nhost: api.example.com\r\ncontent-length: 2\r\n\r\n{}";
    let answered = async |tls: &mut tokio_rustls::client::TlsStream<tokio::io::DuplexStream>| {
        let mut got = [0; 12];
        tokio::time::timeout(Duration::from_secs(20), tls.read_exact(&mut got)).await.expect("in time").unwrap();
        assert_eq!(&got, b"HTTP/1.1 200");
    };
    let mut first = connect("192.0.2.1").await;
    first.write_all(b"GET /me HTTP/1.1\r\nhost: api.example.com\r\n\r\n").await.unwrap();
    answered(&mut first).await;
    let lift = t.client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "lift"}"#)).await.unwrap();
    assert!(lift["warnings"][0].as_str().unwrap().contains("may do it twice"), "{lift}");
    first.write_all(PAY).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(paid.load(Ordering::SeqCst), 0, "it is held");
    if gives_up {
        let again = async { let mut second = connect("192.0.2.2").await; second.write_all(PAY).await.unwrap(); answered(&mut second).await };
        let off = async { tokio::time::sleep(Duration::from_secs(1)).await; t.client.ok("DELETE", "/v1/sessions/mine/network", None).await.unwrap() };
        tokio::join!(again, off);
    } else {
        t.client.ok("DELETE", "/v1/sessions/mine/network", None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    std::fs::remove_dir_all(&t.dir).ok();
    paid.load(Ordering::SeqCst)
}

/// What the warning says of a session that lets writes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_that_gives_up_on_a_held_payment_and_pays_again_may_do_it_twice() {
    let (waits, gives_up) = tokio::join!(tokio::spawn(payments(false)), tokio::spawn(payments(true)));
    assert_eq!((waits.unwrap(), gives_up.unwrap()), (1, 2));
}

/// An app that quits, or Ctrl+C: what they took back is taken back, though it has to wait for a phone that is asleep. What they armed isn't.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undoing_goes_on_when_the_caller_hangs_up_and_arming_does_not() {
    let t = tunnelled("hangs-up", "version: 1\ntargets: [api.example.com]\nrules: [{ id: one, match: { path: /x }, block: {} }]\n").await;
    let mut phone = Phone::new(&t.me, t.public, t.server).await;
    let dst = "192.0.2.1:443".parse().unwrap();
    phone.send(&tcp_packet(phone.address, dst, 0x02, 100, 0, b"")).await;
    let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
    let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
    t.client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    phone.send(&tcp_packet(phone.address, dst, 0x18, 101, ack, b"\x16\x03\x01\x02\0")).await;
    phone.send(&tcp_packet(phone.address, dst, 0x18, 206, ack, b"and goes on")).await; // 100 bytes before this are lost
    tokio::time::sleep(Duration::from_millis(300)).await;
    let leaves = async |method: &str, route: &str, body: Option<&str>| assert!(tokio::time::timeout(Duration::from_millis(500), t.client.ok(method, &format!("/v1/sessions/mine/{route}"), body)).await.is_err(), "{route}: it has to wait");
    leaves("DELETE", "network", None).await; // closes what the phone had begun
    leaves("POST", "rules", Some(r#"{"id": "two", "match": {"path": "/y"}, "block": {}}"#)).await;
    leaves("DELETE", "rules/one", None).await;
    let armed = async || t.client.ok("GET", "/v1/sessions/mine/rules", None).await.unwrap()["rules"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(armed().await, ["one"], "not yet");
    let off = async { while !armed().await.is_empty() { tokio::time::sleep(Duration::from_millis(100)).await } };
    tokio::time::timeout(Duration::from_secs(18), off).await.expect("undone, and nothing armed");
    assert_eq!(t.client.ok("GET", "/v1/sessions/mine/network", None).await.unwrap()["line"], "off");
    std::fs::remove_dir_all(&t.dir).ok();
}

/// Nobody changes anything meanwhile, which would tidy up too. Whoever loses the settings on a phone does just that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_phone_under_an_old_name_does_not_inherit_its_bad_line() {
    let t = tunnelled("same-name", "version: 1\n").await;
    t.client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    let word = || {
        let mut sessions = t.shared.sessions.lock().unwrap();
        let flows = &mut sessions.get_mut("mine").unwrap().flows;
        let id = flows.record(fault_proxy::flows::NewFlow { phone: true, ..Default::default() }, Instant::now());
        flows.get(id).unwrap().network
    };
    assert!(word().is_some());
    assert!(wireguard::remove_peer(&t.dir, "phone").unwrap());
    let becomes = async |p: &PeerFile, served: bool| {
        let all = async { while t.core.handshake(p).is_some() != served { tokio::time::sleep(Duration::from_millis(20)).await } };
        tokio::time::timeout(Duration::from_secs(10), all).await.expect("in time");
    };
    becomes(&t.me, false).await;
    let new = wireguard::add_peer(&t.dir, "phone").unwrap();
    becomes(&new, true).await;
    assert_eq!(word(), None);
    std::fs::remove_dir_all(&t.dir).ok();
}

/// By its words alone a program would take it for another 409, such as the one of a write that may get out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_a_sleeping_phone_holds_up_is_refused_with_a_mark() {
    let t = tunnelled("busy", "version: 1\ntargets: [api.example.com]\n").await;
    let mut phone = Phone::new(&t.me, t.public, t.server).await;
    let dst = "192.0.2.1:443".parse().unwrap();
    phone.send(&tcp_packet(phone.address, dst, 0x02, 100, 0, b"")).await;
    let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
    let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
    t.client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    phone.send(&tcp_packet(phone.address, dst, 0x18, 101, ack, b"\x16\x03\x01\x02\0")).await; // a TLS greeting of 512 bytes begins
    phone.send(&tcp_packet(phone.address, dst, 0x18, 206, ack, b"and goes on")).await; // 100 bytes before this are lost
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, on) = t.client.read("POST", "/v1/sessions/mine/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    assert!(status == 409 && on.get("busy").is_none(), "it is on already: {on}");
    let (status, held_up) = t.client.read("POST", "/v1/sessions/mine/reset", None).await.unwrap();
    assert!(status == 409 && held_up["busy"] == 1, "{held_up}");
    std::fs::remove_dir_all(&t.dir).ok();
}

/// The phone sends the end of a request whose beginning was lost on the way, and falls asleep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_phone_asleep_is_closed_when_its_line_ends_and_its_row_says_why() {
    let t = tunnelled("asleep", "version: 1\ntargets: [api.example.com]\n").await;
    let mut phone = Phone::new(&t.me, t.public, t.server).await;
    let dst = "192.0.2.1:8443".parse().unwrap();
    phone.send(&tcp_packet(phone.address, dst, 0x02, 100, 0, b"")).await;
    let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
    let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
    phone.send(&tcp_packet(phone.address, dst, 0x10, 101, ack, b"")).await;
    let line = t.client.ok("POST", "/v1/sessions/mine/network", Some(r#"{"line": "slow"}"#)).await.unwrap();
    assert_eq!(line["line"], "slow");
    // With a number that isn't its own it goes on.
    let still = t.client.ok("DELETE", "/v1/sessions/mine/network?id=1", None).await.unwrap();
    assert!(still["line"] == "slow" && still["id"] == line["id"], "{still}");
    assert!(t.client.ok("DELETE", "/v1/sessions/mine/network?id=x", None).await.unwrap_err().to_string().contains("400"));
    phone.send(&tcp_packet(phone.address, dst, 0x18, 101, ack, b"\x16\x03\x01\x02\0")).await; // a TLS greeting of 512 bytes begins
    phone.send(&tcp_packet(phone.address, dst, 0x18, 206, ack, b"and goes on")).await; // 100 bytes before this are lost
    // Another connection, which zesty refuses without reading a request.
    let plain = "192.0.2.1:80".parse().unwrap();
    phone.send(&tcp_packet(phone.address, plain, 0x02, 100, 0, b"")).await;
    let answer = loop {
        let p = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
        if p[20..22] == 80_u16.to_be_bytes() {
            break p;
        }
    };
    let ack = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
    phone.send(&tcp_packet(phone.address, plain, 0x18, 101, ack, b"GET / HTTP/1.1\r\nhost: api.example.com\r\n\r\n")).await;
    // A wait that runs out while the line is bad: what it waited for may be in it.
    let why = t.client.ok("POST", "/v1/sessions/mine/flows/wait?outcome=served&timeout_ms=500", None).await.unwrap_err().to_string();
    assert!(why.contains("bad on purpose for 1 s") && why.contains("may still wait in it"), "{why}");
    let start = Instant::now();
    let off = t.client.ok("DELETE", "/v1/sessions/mine/network", None).await.unwrap();
    assert!(off["line"] == "off" && (14..19).contains(&start.elapsed().as_secs()), "{off} after {:?}", start.elapsed());
    let flows = t.client.ok("GET", "/v1/sessions/mine/flows", None).await.unwrap();
    assert!(flows["flows"][0]["outcome"] == "abandoned" && flows["flows"][0]["reason"].as_str().unwrap().contains("bad line was over"), "{flows}");
    assert!(flows["flows"][0]["host"] == "192.0.2.1" && flows["flows"][0]["port"] == 8443, "{flows}");
    assert_eq!(flows["flows"][0]["network"], "slow");
    assert!(flows["flows"][1]["outcome"] == "refused" && flows["flows"][1]["network"] == "slow", "{flows}");
    // Whoever waited in vain, or asks for the verdict, is told of the line, also when it has long been good again.
    let wait = r#"{"match": {"path": "/pay"}, "timeout_ms": 1}"#;
    for (route, body) in [("flows/wait?outcome=served&timeout_ms=1", None), ("wait", Some(wait))] {
        let why = t.client.ok("POST", &format!("/v1/sessions/mine/{route}"), body).await.unwrap_err().to_string();
        assert!(why.contains("saw 0 of 1") && why.contains("bad on purpose for ") && !why.contains("may still wait"), "{route}: {why}");
    }
    t.client.ok("POST", "/v1/sessions/mine/expect", Some(r#"[{"name": "no payment", "match": {"path": "/pay"}, "count": 0}]"#)).await.unwrap();
    let said = t.client.ok("POST", "/v1/sessions/mine/verify", None).await.unwrap();
    assert!(said["passed"] == true && said["unchecked"].as_str().unwrap().contains("0 of 0 requests met it"), "{said}");
    let ended = t.client.ok("DELETE", "/v1/sessions/mine", None).await.unwrap();
    assert!(ended["passed"] == true && ended["unchecked"].as_str().unwrap().contains("0 of 0 requests met it"), "{ended}");
    std::fs::remove_dir_all(&t.dir).ok();
}
