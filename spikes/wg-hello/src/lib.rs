//! Spike step 1 ("hello tunnel"): terminate WireGuard in userspace and log what the peer sends.
//! Throwaway code — see docs/spec/05-wireguard-spike.md. No forwarding yet: the peer has no internet
//! while connected; this only proves we can decrypt and attribute its traffic.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr};

use base64::Engine as _;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};

pub const TUNNEL_SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
pub const TUNNEL_PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
const BUF: usize = 65_535;

pub fn random_secret() -> std::io::Result<StaticSecret> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(StaticSecret::from(bytes))
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A new flow the peer opened, as seen inside the tunnel.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Flow {
    pub proto: &'static str,
    pub dst: Ipv4Addr,
    pub dst_port: u16,
    /// For DNS queries: the name asked for.
    pub dns_name: Option<String>,
}

pub struct Server {
    tunn: Tunn,
    flows: BTreeSet<Flow>,
    out: Vec<u8>,
}

impl Server {
    pub fn new(server_secret: StaticSecret, peer_public: PublicKey) -> Self {
        Self { tunn: Tunn::new(server_secret, peer_public, None, None, 1, None), flows: BTreeSet::new(), out: vec![0; BUF] }
    }

    /// Feed one UDP datagram from the peer. Returns datagrams to send back to it, and any flows seen for the first time.
    pub fn handle_datagram(&mut self, from: SocketAddr, datagram: &[u8]) -> (Vec<Vec<u8>>, Vec<Flow>) {
        let mut replies = Vec::new();
        let mut new_flows = Vec::new();
        let mut input: &[u8] = datagram;
        loop {
            match self.tunn.decapsulate(Some(from.ip()), input, &mut self.out) {
                TunnResult::WriteToNetwork(packet) => {
                    replies.push(packet.to_vec());
                    input = &[]; // after a handshake reply, flush anything queued
                }
                TunnResult::WriteToTunnelV4(packet, _src) => {
                    if let Some(flow) = parse_ipv4(packet)
                        && self.flows.insert(flow.clone())
                    {
                        new_flows.push(flow);
                    }
                    break;
                }
                TunnResult::WriteToTunnelV6(..) | TunnResult::Done => break,
                TunnResult::Err(e) => {
                    eprintln!("wireguard: {e:?}");
                    break;
                }
            }
        }
        (replies, new_flows)
    }

    /// Call every ~250 ms: keepalives and handshake retries.
    pub fn tick(&mut self) -> Option<Vec<u8>> {
        match self.tunn.update_timers(&mut self.out) {
            TunnResult::WriteToNetwork(packet) => Some(packet.to_vec()),
            _ => None,
        }
    }

    pub fn flows(&self) -> impl Iterator<Item = &Flow> {
        self.flows.iter()
    }
}

/// Protocol, destination and (for UDP/53) the DNS name of an IPv4 packet. None for anything we can't read.
pub fn parse_ipv4(p: &[u8]) -> Option<Flow> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let l4 = p.get(ihl..)?;
    let port = |at: usize| l4.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
    match p[9] {
        6 => Some(Flow { proto: "tcp", dst, dst_port: port(2)?, dns_name: None }),
        17 => {
            let dst_port = port(2)?;
            let dns_name = if dst_port == 53 { l4.get(8..).and_then(dns_qname) } else { None };
            Some(Flow { proto: "udp", dst, dst_port, dns_name })
        }
        1 => Some(Flow { proto: "icmp", dst, dst_port: 0, dns_name: None }),
        _ => None,
    }
}

/// First question name of a DNS message.
fn dns_qname(msg: &[u8]) -> Option<String> {
    let mut at = 12; // header
    let mut labels = Vec::new();
    loop {
        let len = usize::from(*msg.get(at)?);
        if len == 0 {
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression pointers don't appear in a question we sent ourselves
        }
        labels.push(String::from_utf8_lossy(msg.get(at + 1..at + 1 + len)?).into_owned());
        at += 1 + len;
    }
    (!labels.is_empty()).then(|| labels.join("."))
}

/// wg-quick style config for the phone (WireGuard app: "Create from QR code").
pub fn client_config(peer_secret: &StaticSecret, server_public: &PublicKey, endpoint: SocketAddr) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {TUNNEL_PEER_IP}/32\nDNS = {TUNNEL_SERVER_IP}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n",
        b64(peer_secret.to_bytes().as_ref()),
        b64(server_public.as_bytes()),
    )
}
