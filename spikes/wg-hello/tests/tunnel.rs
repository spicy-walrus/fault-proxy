//! A second boringtun instance plays the phone, entirely in memory: handshake, then a DNS query and a
//! TCP SYN through the tunnel. The server must decrypt both and attribute them.

use std::net::{Ipv4Addr, SocketAddr};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::PublicKey;
use wg_hello::{random_secret, Flow, Server, TUNNEL_PEER_IP};

fn ipv4(proto: u8, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
    let total = 20 + l4.len();
    let mut p = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 0, 0, 0, 64, proto, 0, 0];
    p.extend(TUNNEL_PEER_IP.octets());
    p.extend(dst.octets());
    p.extend(l4);
    p
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut msg = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        msg.push(label.len() as u8);
        msg.extend(label.as_bytes());
    }
    msg.extend([0, 0, 1, 0, 1]);
    let mut udp = vec![0xc0, 0x00, 0, 53, 0, (8 + msg.len()) as u8, 0, 0];
    udp.extend(msg);
    udp
}

#[test]
fn decrypts_and_attributes_peer_traffic() {
    let server_secret = random_secret().unwrap();
    let peer_secret = random_secret().unwrap();
    let mut server = Server::new(server_secret.clone(), PublicKey::from(&peer_secret));
    let mut phone = Tunn::new(peer_secret, PublicKey::from(&server_secret), None, None, 7, None);
    let phone_addr: SocketAddr = "192.0.2.10:40000".parse().unwrap();
    let mut buf = vec![0u8; 65_535];
    let mut seen: Vec<Flow> = Vec::new();

    let dns = ipv4(17, Ipv4Addr::new(10, 66, 0, 1), &dns_query("api.example.com"));
    let syn = ipv4(6, Ipv4Addr::new(93, 184, 215, 14), &[0xc0, 0x01, 0x01, 0xbb, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);

    // First send queues the packet and starts a handshake.
    let mut to_server: Vec<Vec<u8>> = match phone.encapsulate(&dns, &mut buf) {
        TunnResult::WriteToNetwork(p) => vec![p.to_vec()],
        other => panic!("expected a handshake initiation, got {other:?}"),
    };
    // Shuttle datagrams both ways until nothing is left in flight.
    for _ in 0..10 {
        let mut to_phone = Vec::new();
        for d in to_server.drain(..) {
            let (replies, flows) = server.handle_datagram(phone_addr, &d);
            to_phone.extend(replies);
            seen.extend(flows);
        }
        for d in to_phone {
            let mut input: &[u8] = &d;
            while let TunnResult::WriteToNetwork(p) = phone.decapsulate(None, input, &mut buf) {
                to_server.push(p.to_vec());
                input = &[];
            }
        }
        if to_server.is_empty() {
            break;
        }
    }
    if let TunnResult::WriteToNetwork(p) = phone.encapsulate(&syn, &mut buf) {
        let (_, flows) = server.handle_datagram(phone_addr, p);
        seen.extend(flows);
    }

    assert!(seen.iter().any(|f| f.dns_name.as_deref() == Some("api.example.com")), "DNS query not seen: {seen:?}");
    assert!(seen.iter().any(|f| f.proto == "tcp" && f.dst_port == 443 && f.dst == Ipv4Addr::new(93, 184, 215, 14)), "TCP SYN not seen: {seen:?}");
}

#[test]
fn ignores_garbage() {
    let mut server = Server::new(random_secret().unwrap(), PublicKey::from(&random_secret().unwrap()));
    let (replies, flows) = server.handle_datagram("192.0.2.1:1".parse().unwrap(), b"not wireguard");
    assert!(replies.is_empty() && flows.is_empty());
}
