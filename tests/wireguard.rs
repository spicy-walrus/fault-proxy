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

#[cfg(unix)]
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
    let folder = |mode| std::fs::set_permissions(dir.join("wireguard/peers"), std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    folder(0o000);
    tokio::time::sleep(Duration::from_millis(700)).await;
    folder(0o700);
    assert!(core.handshake(&two).is_some());
    std::fs::remove_dir_all(dir).ok();
}

/// A phone's connection to a server, just opened.
struct Opened {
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
        tokio::spawn(wireguard::serve(socket, core, shared));
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dst = backend.local_addr().unwrap();
        let mut phone = Phone::new(&me, public, server).await;
        phone.send(&tcp_packet(me.address, dst, 0x02, 100, 0, b"")).await;
        let answer = phone.next(Duration::from_secs(5)).await.expect("SYN-ACK");
        let first = u32::from_be_bytes(answer[24..28].try_into().unwrap()) + 1;
        Self { phone, backend, dst, first, window: u16::from_be_bytes([answer[34], answer[35]]), dir, _scope: scope }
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
