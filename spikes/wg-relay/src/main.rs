//! `wg-relay <lan-ip> [port]` — the phone's traffic, through WireGuard, out to the internet, with one rule:
//! TLS connections to hosts listed in ~/.config/fault-proxy/spike-wg/fault-hosts are reset.
//! The list is re-read for every connection, so faults switch on and off without a restart.
//! Uses the keys wg-hello created (same tunnel config on the phone).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskCx, Poll};
use std::time::Duration;

use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipstack::{IpStack, IpStackConfig, IpStackStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::timeout;
use wg_relay::{dns_nxdomain, dns_qname, host_faulted, http_connect, intercepted, parse_http_rules, tls_sni};

use wg_relay::mitm::{self, Mitm, PhoneIo};

const MTU: u16 = 1420; // WireGuard's default inner MTU
const DNS_UPSTREAM: &str = "1.1.1.1:53";

/// Feeds decrypted packets to ipstack and collects the packets it wants to send back.
struct TunnelDevice {
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
}

impl AsyncRead for TunnelDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.inbound.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                buf.put_slice(&packet[..packet.len().min(buf.remaining())]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF stops the stack
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for TunnelDevice {
    fn poll_write(self: Pin<&mut Self>, _: &mut TaskCx<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let _ = self.outbound.send(buf.to_vec()); // one write = one IP packet
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskCx<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn key(dir: &Path, name: &str) -> Result<StaticSecret> {
    let bytes = std::fs::read(dir.join(name)).with_context(|| format!("{name} missing: run wg-hello once to create keys"))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("{name} is not 32 bytes"))?;
    Ok(StaticSecret::from(arr))
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let _lan_ip = args.next().context("usage: wg-relay <this Mac's LAN IP> [port]")?;
    let port: u16 = args.next().map(|p| p.parse()).transpose()?.unwrap_or(51820);
    let dir = PathBuf::from(std::env::var("HOME")?).join(".config/fault-proxy/spike-wg");
    let fault_file = dir.join("fault-hosts");
    let rules_file = dir.join("http-rules");
    // HTTP rules need TLS interception: FP_CA names a PEM with the CA certificate and key the phone trusts.
    let scope = rama::graceful::Scope::new();
    // FP_CA overrides it; otherwise the spike's own CA, created on first run (0600). Phones fetch the certificate
    // at http://10.66.0.1/ca.crt through the tunnel.
    let ca_path = std::env::var("FP_CA").map(PathBuf::from).unwrap_or_else(|_| dir.join("ca.pem"));
    if !ca_path.exists() {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&ca_path)?;
        std::io::Write::write_all(&mut f, mitm::generate_ca_pem()?.as_bytes())?;
        println!("created CA {}", ca_path.display());
    }
    let mitm = Some(Arc::new(Mitm::load(&std::fs::read_to_string(&ca_path)?, scope.clone_weak(), rules_file.clone())?));

    let server = key(&dir, "server.secret")?;
    let peer = PublicKey::from(&key(&dir, "peer.secret")?);
    let tunn = Arc::new(Mutex::new(Tunn::new(server, peer, None, None, 1, None)));
    let socket = Arc::new(UdpSocket::bind(("0.0.0.0", port)).await?);
    let peer_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::default();

    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut config = IpStackConfig::default();
    config.mtu(MTU)?;
    let mut stack = IpStack::new(config, TunnelDevice { inbound: in_rx, outbound: out_tx });
    println!("relaying on udp {port}; fault list: {}; http rules: {}", fault_file.display(), if mitm.is_some() { rules_file.display().to_string() } else { "off (no FP_CA)".into() });

    // Network → tunnel: decrypt and hand packets to the stack.
    {
        let (tunn, socket, peer_addr) = (tunn.clone(), socket.clone(), peer_addr.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut out = vec![0u8; 65_535];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else { continue };
                let mut to_peer = Vec::new();
                let mut to_stack = Vec::new();
                {
                    let mut t = tunn.lock().unwrap();
                    let mut input: &[u8] = &buf[..n];
                    loop {
                        match t.decapsulate(Some(from.ip()), input, &mut out) {
                            TunnResult::WriteToNetwork(p) => {
                                to_peer.push(p.to_vec());
                                input = &[];
                            }
                            TunnResult::WriteToTunnelV4(p, _) => {
                                to_stack.push(p.to_vec());
                                break;
                            }
                            TunnResult::Err(e) => {
                                eprintln!("wireguard: {e:?}");
                                break;
                            }
                            _ => break,
                        }
                    }
                }
                *peer_addr.lock().unwrap() = Some(from);
                for p in to_peer {
                    let _ = socket.send_to(&p, from).await;
                }
                for p in to_stack {
                    let _ = in_tx.send(p).await;
                }
            }
        });
    }

    // Stack → network: encrypt what the stack sends back to the phone.
    {
        let (tunn, socket, peer_addr) = (tunn.clone(), socket.clone(), peer_addr.clone());
        tokio::spawn(async move {
            let mut out = vec![0u8; 65_535];
            while let Some(packet) = out_rx.recv().await {
                let datagram = match tunn.lock().unwrap().encapsulate(&packet, &mut out) {
                    TunnResult::WriteToNetwork(p) => Some(p.to_vec()),
                    _ => None,
                };
                let to = *peer_addr.lock().unwrap();
                if let (Some(d), Some(to)) = (datagram, to) {
                    let _ = socket.send_to(&d, to).await;
                }
            }
        });
    }

    // Timers: keepalives and handshake retries.
    {
        let (tunn, socket, peer_addr) = (tunn.clone(), socket.clone(), peer_addr.clone());
        tokio::spawn(async move {
            let mut out = vec![0u8; 65_535];
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let datagram = match tunn.lock().unwrap().update_timers(&mut out) {
                    TunnResult::WriteToNetwork(p) => Some(p.to_vec()),
                    _ => None,
                };
                let to = *peer_addr.lock().unwrap();
                if let (Some(d), Some(to)) = (datagram, to) {
                    let _ = socket.send_to(&d, to).await;
                }
            }
        });
    }

    loop {
        match stack.accept().await? {
            IpStackStream::Tcp(tcp) => {
                let (fault_file, rules_file, mitm) = (fault_file.clone(), rules_file.clone(), mitm.clone());
                tokio::spawn(async move {
                    if let Err(e) = relay_tcp(tcp, &fault_file, &rules_file, mitm).await {
                        eprintln!("tcp: {e:#}");
                    }
                });
            }
            IpStackStream::Udp(udp) if udp.peer_addr().port() == 53 => {
                tokio::spawn(dns(udp));
            }
            // Other UDP (QUIC on 443) is dropped, so apps fall back to TCP.
            _ => {}
        }
    }
}

async fn dns(mut udp: ipstack::IpStackUdpStream) {
    let upstream = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut buf = vec![0u8; 4096];
    while let Ok(Ok(n)) = timeout(Duration::from_secs(10), udp.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        let query = &buf[..n];
        let name = dns_qname(query).unwrap_or_default();
        let answer = if name == "_dns.resolver.arpa" {
            dns_nxdomain(query)
        } else {
            let mut answer = vec![0u8; 4096];
            match upstream.send_to(query, DNS_UPSTREAM).await {
                Ok(_) => match timeout(Duration::from_secs(3), upstream.recv(&mut answer)).await {
                    Ok(Ok(m)) => Some(answer[..m].to_vec()),
                    _ => None,
                },
                Err(_) => None,
            }
        };
        println!("dns  {name}{}", if answer.is_none() { "  (no answer)" } else { "" });
        if let Some(a) = answer {
            let _ = udp.write_all(&a).await;
        }
    }
}

async fn relay_tcp(mut phone: ipstack::IpStackTcpStream, fault_file: &Path, rules_file: &Path, mitm: Option<Arc<Mitm>>) -> Result<()> {
    let mut dst = phone.peer_addr();
    if dst == SocketAddr::from((wg_relay::TUNNEL_SERVER_IP, 80))
        && let Some(m) = &mitm
    {
        let mut request = vec![0u8; 2048];
        let _ = timeout(Duration::from_secs(2), phone.read(&mut request)).await;
        let der = m.ca_der();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-x509-ca-cert\r\nContent-Disposition: attachment; filename=fault-proxy-ca.crt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            der.len()
        );
        phone.write_all(head.as_bytes()).await?;
        phone.write_all(der).await?;
        phone.shutdown().await.ok();
        println!("http GET 10.66.0.1/ca.crt  → served the CA certificate");
        return Ok(());
    }
    if dst.port() == 853 {
        println!("tcp  {dst}  refused (DNS over TLS: phones fall back to plain DNS)");
        return Ok(()); // dropping the stream closes it
    }
    // Peek at the start of the connection: a CONNECT (stale Wi-Fi proxy) and/or a TLS ClientHello.
    let mut head = vec![0u8; 4096];
    let mut n = timeout(Duration::from_millis(1500), phone.read(&mut head)).await.unwrap_or(Ok(0))?;
    let mut host: Option<String> = None;
    if let Some((target, port, used)) = http_connect(&head[..n]) {
        phone.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        dst = tokio::net::lookup_host((target.as_str(), port)).await?.next().context("CONNECT target did not resolve")?;
        host = Some(target);
        head.drain(..used);
        n -= used;
        if n == 0 {
            n = timeout(Duration::from_millis(1500), phone.read(&mut head)).await.unwrap_or(Ok(0))?;
        }
    }
    if let Some(sni) = tls_sni(&head[..n]) {
        host = Some(sni);
    }
    let label = host.clone().unwrap_or_else(|| dst.to_string());
    let list = std::fs::read_to_string(fault_file).unwrap_or_default();
    if host.as_deref().is_some_and(|h| host_faulted(h, &list)) {
        println!("tcp  {label}  RESET by fault rule");
        return Ok(()); // closing before any upstream connection: the app sees the connection drop
    }
    if let (Some(mitm), Some(h)) = (mitm, host.as_deref()) {
        let (rules, bad) = parse_http_rules(&std::fs::read_to_string(rules_file).unwrap_or_default());
        for line in bad {
            eprintln!("http-rules: ignoring malformed line: {line}");
        }
        if intercepted(&rules, h) && tls_sni(&head[..n]).is_some() {
            println!("tls  {h}  intercepted");
            return mitm::serve(PhoneIo::new(phone, head[..n].to_vec()), h.to_string(), mitm).await;
        }
    }
    let mut upstream = match timeout(Duration::from_secs(5), TcpStream::connect(dst)).await {
        Ok(Ok(s)) => s,
        _ => {
            println!("tcp  {label}  could not reach {dst}");
            return Ok(());
        }
    };
    println!("tcp  {label}  → {dst}");
    upstream.write_all(&head[..n]).await?;
    let _ = tokio::io::copy_bidirectional(&mut phone, &mut upstream).await;
    Ok(())
}
