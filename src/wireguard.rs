//! WireGuard mode (decision 0004): phones connect with the official WireGuard app; boringtun decrypts, ipstack
//! turns packets into TCP/UDP streams, and TCP goes through the same interception and engine as explicit mode.
//! One peer (key, tunnel address) per device.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard};
use std::task::{Context as TaskCx, Poll};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context as _, Result, anyhow, bail};
use base64::Engine as _;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use ipstack::{IpStack, IpStackConfig, IpStackStream, TcpConfig};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use crate::begun::Open;
use crate::flows::NewFlow;
use crate::line::{self, Line, Way};
use crate::proxy::{self, Linger, Shared, Tunnel, parse_connect};
use crate::sessions::Client;
use crate::sniff::{PlainHttp, dns_address, dns_found, dns_own_answer, dns_truncated, plain_http, read_head, tls_sni};

/// The server's own address inside the tunnel: the phones' DNS server, and where they download the CA.
pub const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
const MTU: u16 = 1420;

/// The addresses that phones get for hosts: 198.18.0.0/15, which nobody has on the internet (RFC 2544), and browsers don't take for a local one.
const NAMES: u32 = 0xc612_0000;
const NAMES_MAX: u32 = 1 << 17;
/// For how many seconds a phone keeps one: what it still has after a restart leads nowhere.
const NAMES_KEPT: u8 = 10;

/// An address of its own for each host that phones look up. An app may send requests for one host on its connection to another, if
/// both have the same address (HTTP/2, RFC 9113 9.1.1): those for a target would go out unread. All hosts, not only targets: a host
/// may become one while the app still has its address, or has already begun to share.
pub struct Names(Mutex<Given>);

struct Given {
    addresses: HashMap<String, u32>,
    hosts: HashMap<u32, String>,
    next: u32,
}

impl Default for Names {
    fn default() -> Self {
        // Not the same ones after a restart: a phone may still have those, for other hosts.
        let next = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |t| t.subsec_micros() % NAMES_MAX);
        Self(Mutex::new(Given { addresses: HashMap::new(), hosts: HashMap::new(), next }))
    }
}

impl Names {
    fn address(&self, host: String) -> Ipv4Addr {
        let mut given = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let at = given.addresses.get(&host).copied().unwrap_or_else(|| {
            let at = given.next;
            given.next = (at + 1) % NAMES_MAX;
            // All given out: the one given first has a new host.
            if let Some(old) = given.hosts.insert(at, host.clone()) {
                given.addresses.remove(&old);
            }
            given.addresses.insert(host, at);
            at
        });
        Ipv4Addr::from(NAMES + at)
    }

    /// None: not one of these addresses. Some(None): one that isn't given out.
    fn host(&self, address: IpAddr) -> Option<Option<String>> {
        let IpAddr::V4(v4) = address else { return None };
        let at = u32::from(v4).checked_sub(NAMES).filter(|at| *at < NAMES_MAX)?;
        Some(self.0.lock().unwrap_or_else(PoisonError::into_inner).hosts.get(&at).cloned())
    }

    /// The resolver's `answer` as it goes to the phone.
    fn answer(&self, query: &[u8], answer: Vec<u8>) -> Vec<u8> {
        dns_found(query, &answer).and_then(|host| dns_address(query, self.address(host), NAMES_KEPT)).unwrap_or(answer)
    }
}

thread_local! {
    /// Decrypt/encrypt scratch space, reused for every datagram on this thread.
    static SCRATCH: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0u8; 65_535]);
}

/// Where phones' DNS goes: this machine's own resolver (it may be the only one the network allows), else 1.1.1.1.
pub fn dns_upstream(resolv_conf: &str) -> SocketAddr {
    resolv_conf
        .lines()
        .filter_map(|l| l.trim().strip_prefix("nameserver"))
        .find_map(|ip| ip.trim().parse::<IpAddr>().ok())
        .map_or_else(|| SocketAddr::from(([1, 1, 1, 1], 53)), |ip| SocketAddr::new(ip, 53))
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn unb64_key(s: &str) -> Result<[u8; 32]> {
    let v = base64::engine::general_purpose::STANDARD.decode(s.trim())?;
    v.try_into().map_err(|_| anyhow!("a WireGuard key is 32 bytes"))
}

fn random_key() -> Result<StaticSecret> {
    Ok(StaticSecret::from(crate::private::random()?))
}

/// One device's tunnel: its keys and address. Stored as `<config>/wireguard/peers/<name>.json` (0600).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PeerFile {
    pub name: String,
    pub address: Ipv4Addr,
    pub private_key: String,
    pub public_key: String,
}

fn wg_dir(config: &Path) -> PathBuf {
    config.join("wireguard")
}

/// The server key, created (0600) on first use.
pub fn server_secret(config: &Path) -> Result<StaticSecret> {
    let path = wg_dir(config).join("server.key");
    let key = crate::private::read_or_make(&path, || Ok(b64(random_key()?.to_bytes().as_ref())))?;
    unb64_key(&key).map(StaticSecret::from).with_context(|| format!("{} is damaged: move it aside, and the next start makes a new key, which phones need new settings for", path.display()))
}

pub fn list_peers(config: &Path) -> Result<Vec<PeerFile>> {
    let dir = wg_dir(config).join("peers");
    let mut peers = Vec::new();
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(peers),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())), // not "no peers": a running daemon would put every phone out
    };
    for e in entries {
        let path = e?.path();
        if path.extension().is_some_and(|x| x == "json") {
            peers.push(serde_json::from_str(&std::fs::read_to_string(&path)?).with_context(|| format!("read {}", path.display()))?);
        }
    }
    peers.sort_by_key(|p: &PeerFile| p.address);
    Ok(peers)
}

pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    ok.then_some(()).ok_or_else(|| "peer names use letters, digits, - and _".into())
}

fn peer_file(config: &Path, name: &str) -> PathBuf {
    wg_dir(config).join("peers").join(format!("{name}.json"))
}

/// The last tunnel address given out. They go round: a removed phone's is not the next one's, which could get an answer
/// that was still on its way to the other.
fn last_address(config: &Path, peers: &[PeerFile]) -> u8 {
    let kept = std::fs::read_to_string(wg_dir(config).join("last-address")).ok().and_then(|s| s.trim().parse().ok());
    kept.unwrap_or_else(|| peers.iter().map(|p| p.address.octets()[3]).max().unwrap_or(1))
}

/// Add a peer with a fresh key and the next free tunnel address (10.66.0.2 onwards).
pub fn add_peer(config: &Path, name: &str) -> Result<PeerFile> {
    check_name(name).map_err(anyhow::Error::msg)?;
    let dir = wg_dir(config).join("peers");
    let _held = crate::private::hold(&dir)?; // or two added at once get one address
    let peers = list_peers(config)?;
    // On a Mac's usual file system, `phone` is the file of `Phone`.
    if let Some(there) = peers.iter().find(|p| p.name.eq_ignore_ascii_case(name)) {
        bail!("a peer named {} already exists{}", there.name, if there.name == name { "" } else { ": use a name that differs in more than capitals" });
    }
    let last = last_address(config, &peers);
    let host = (last.saturating_add(1).max(2)..=254).chain(2..=last.min(254)).find(|h| !peers.iter().any(|p| p.address.octets()[3] == *h)).context("no free tunnel addresses")?;
    let key = random_key()?;
    let peer = PeerFile {
        name: name.to_string(),
        address: Ipv4Addr::new(10, 66, 0, host),
        private_key: b64(key.to_bytes().as_ref()),
        public_key: b64(PublicKey::from(&key).as_bytes()),
    };
    crate::private::write(&wg_dir(config).join("last-address"), &host.to_string())?;
    // Whole at once: a running daemon reads it.
    crate::private::write(&peer_file(config, name), &serde_json::to_string_pretty(&peer)?)?;
    Ok(peer)
}

pub fn remove_peer(config: &Path, name: &str) -> Result<bool> {
    let path = peer_file(config, name);
    // By the names in the folder: on a Mac's usual file system, `phone` finds the file of `Phone` too.
    if std::fs::read_dir(wg_dir(config).join("peers")).is_ok_and(|all| all.flatten().any(|e| Some(e.file_name().as_os_str()) == path.file_name())) {
        let _held = crate::private::hold(&wg_dir(config).join("peers")); // or a phone added meanwhile is not in that note
        let last = list_peers(config).map(|peers| last_address(config, &peers));
        crate::private::patiently(|| std::fs::remove_file(&path))?;
        // Only a note: nothing about it may keep the phone in.
        if let Ok(last) = last {
            let _ = crate::private::write(&wg_dir(config).join("last-address"), &last.to_string());
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

/// The wg-quick config for a phone (import it, or scan it as a QR code in the WireGuard app). It takes IPv6 into the
/// tunnel too, where it is dropped: outside it, a target could be reached unseen.
pub fn client_config(peer: &PeerFile, server_public: &PublicKey, endpoint: SocketAddr) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}/32, fd10:6600::{}/128\nDNS = {SERVER_IP}\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\nPersistentKeepalive = 25\n",
        peer.private_key,
        peer.address,
        peer.address.octets()[3],
        b64(server_public.as_bytes()),
    )
}

/// Where the settings that were made for a phone lead, as `show_peer` in main.rs saved them.
pub fn saved_endpoint(config: &Path, name: &str) -> Option<String> {
    let conf = std::fs::read_to_string(wg_dir(config).join(format!("{name}.conf"))).ok()?;
    Some(conf.lines().find_map(|l| l.strip_prefix("Endpoint = "))?.trim().to_string())
}

struct PeerState {
    /// In the top 24 bits of our session indexes, so data packets name their peer. Never given out twice.
    index: u32,
    name: String,
    address: Ipv4Addr,
    public: PublicKey,
    tunn: Mutex<Tunn>,
    endpoint: Mutex<Option<SocketAddr>>,
    /// The last handshake. Kept here because the tunnel forgets it once the session has expired.
    handshake: Mutex<Option<Instant>>,
    since: Instant,
    line: Arc<Line>,
    /// Dropped with the peer, which ends its connections (`until_removed`).
    here: watch::Sender<()>,
}

impl PeerState {
    fn is(&self, file: &PeerFile) -> bool {
        self.name == file.name && self.address == file.address && b64(self.public.as_bytes()) == file.public_key
    }
}

/// The WireGuard side without sockets: route datagrams to peers, decrypt, and encrypt replies by tunnel address.
pub struct WgCore {
    secret: StaticSecret,
    public: PublicKey,
    peers: RwLock<Vec<PeerState>>,
    last_index: AtomicU32,
}

/// What a datagram produced: datagrams to send back, and decrypted IP packets for the stack.
#[derive(Debug, Default)]
pub struct Received {
    pub replies: Vec<(SocketAddr, Vec<u8>)>,
    pub packets: Vec<Vec<u8>>,
    pub peer: Option<String>,
}

impl WgCore {
    pub fn new(secret: StaticSecret, peers: &[PeerFile]) -> Result<Self> {
        let core = Self { public: PublicKey::from(&secret), secret, peers: RwLock::default(), last_index: AtomicU32::new(0) };
        core.set_peers(peers)?;
        Ok(core)
    }

    /// Serve exactly these from now on, and say whether that changed anything. One that stays keeps its tunnel. One whose key
    /// can't be read is an error, after all the others.
    pub fn set_peers(&self, files: &[PeerFile]) -> Result<bool> {
        let mut changed = self.keep_peers(|p| files.iter().any(|f| p.is(f)));
        let mut peers = self.peers.write().unwrap_or_else(PoisonError::into_inner);
        let mut trouble = Ok(());
        for f in files {
            if peers.iter().any(|p| p.is(f)) {
                continue;
            }
            match unb64_key(&f.public_key) {
                Ok(key) => {
                    let (public, index) = (PublicKey::from(key), self.last_index.fetch_add(1, Ordering::Relaxed) + 1);
                    let tunn = Mutex::new(Tunn::new(self.secret.clone(), public, None, None, index, None));
                    peers.push(PeerState { index, name: f.name.clone(), address: f.address, public, tunn, endpoint: Mutex::default(), handshake: Mutex::default(), since: Instant::now(), line: Arc::default(), here: watch::Sender::default() });
                    changed = true;
                }
                Err(e) => trouble = Err(e),
            }
        }
        trouble.map(|()| changed)
    }

    /// Put out every peer that `keep` doesn't want, and say whether there was one.
    fn keep_peers(&self, keep: impl Fn(&PeerState) -> bool) -> bool {
        let mut peers = self.peers.write().unwrap_or_else(PoisonError::into_inner);
        let before = peers.len();
        peers.retain(keep);
        peers.len() != before
    }

    /// Serve the peers in the files as they are now.
    fn follow_files(&self, config: &Path) -> Result<bool> {
        match list_peers(config) {
            Ok(files) => self.set_peers(&files),
            Err(e) => {
                // One that can't be read keeps nobody in whose own file is gone.
                self.keep_peers(|p| !matches!(peer_file(config, &p.name).try_exists(), Ok(false)));
                Err(e)
            }
        }
    }

    fn peers(&self) -> RwLockReadGuard<'_, Vec<PeerState>> {
        self.peers.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn peer_for<'a>(&self, peers: &'a [PeerState], datagram: &[u8]) -> Option<&'a PeerState> {
        let by_index = |receiver: u32| peers.iter().find(|p| p.index == receiver >> 8);
        match Tunn::parse_incoming_packet(datagram).ok()? {
            Packet::HandshakeInit(init) => {
                let half = parse_handshake_anon(&self.secret, &self.public, &init).ok()?;
                peers.iter().find(|p| p.public.as_bytes() == &half.peer_static_public)
            }
            Packet::HandshakeResponse(p) => by_index(p.receiver_idx),
            Packet::PacketCookieReply(p) => by_index(p.receiver_idx),
            Packet::PacketData(p) => by_index(p.receiver_idx),
        }
    }

    pub fn receive(&self, from: SocketAddr, datagram: &[u8]) -> Received {
        let mut out = Received::default();
        let peers = self.peers();
        let Some(peer) = self.peer_for(&peers, datagram) else { return out };
        out.peer = Some(peer.name.clone());
        let Ok(mut tunn) = peer.tunn.lock() else { return out };
        let mut authentic = false;
        SCRATCH.with_borrow_mut(|buf| {
            let mut input: &[u8] = datagram;
            loop {
                match tunn.decapsulate(Some(from.ip()), input, buf) {
                    TunnResult::WriteToNetwork(p) => {
                        authentic = true;
                        out.replies.push((from, p.to_vec()));
                        input = &[]; // flush anything queued behind the handshake
                    }
                    TunnResult::WriteToTunnelV4(p, src) => {
                        authentic = true;
                        // Only accept packets from the peer's own tunnel address. One that claims no length is empty, and the
                        // TCP library takes an empty read for "the device is gone": it would stop for every phone.
                        if src == peer.address && !p.is_empty() {
                            out.packets.push(p.to_vec());
                        }
                        break;
                    }
                    TunnResult::Done => {
                        authentic |= input == datagram; // a keepalive decrypted fine
                        break;
                    }
                    _ => break,
                }
            }
        });
        if authentic && let (Some(age), Ok(mut at)) = (tunn.time_since_last_handshake(), peer.handshake.lock()) {
            *at = Instant::now().checked_sub(age);
        }
        drop(tunn);
        // Roaming: the peer's latest address wins, but only for a packet made with its keys. The session index in a
        // data packet is guessable, so a forged one must not redirect the phone's replies.
        if authentic && let Ok(mut ep) = peer.endpoint.lock() {
            *ep = Some(from);
        }
        out
    }

    /// Encrypt an IP packet for the peer whose tunnel address is its destination.
    pub fn send(&self, packet: &[u8]) -> Option<(SocketAddr, Vec<u8>)> {
        let dst = Ipv4Addr::new(*packet.get(16)?, packet[17], packet[18], packet[19]);
        let peers = self.peers();
        let peer = peers.iter().find(|p| p.address == dst)?;
        let endpoint = (*peer.endpoint.lock().ok()?)?;
        let mut buf = vec![0u8; packet.len() + 148];
        match peer.tunn.lock().ok()?.encapsulate(packet, &mut buf) {
            TunnResult::WriteToNetwork(d) => Some((endpoint, d.to_vec())),
            _ => None,
        }
    }

    /// The peer that owns a tunnel address, its line, and what tells when it is removed.
    fn owner(&self, address: IpAddr) -> Option<(String, Arc<Line>, watch::Receiver<()>)> {
        self.peers().iter().find(|p| IpAddr::V4(p.address) == address).map(|p| (p.name.clone(), p.line.clone(), p.here.subscribe()))
    }

    /// The line of the peer with this name. It ends with the peer.
    pub fn line(&self, name: &str) -> Option<Arc<Line>> {
        self.peers().iter().find(|p| p.name == name).map(|p| p.line.clone())
    }

    /// Hands a packet to or from a phone to `on`: at once, or when its line lets it go.
    async fn pass<F: Future<Output = ()> + Send + 'static>(&self, way: Way, packet: Vec<u8>, on: impl Fn(Vec<u8>) -> F + Clone + Send + 'static) {
        let at = if way == Way::Down { 16 } else { 12 };
        let phone = packet.get(at..at + 4);
        let line = self.peers().iter().find(|p| Some(&p.address.octets()[..]) == phone).map(|p| p.line.clone());
        let now = match line {
            Some(line) => line.pass(way, packet, on.clone()),
            None => Some(packet),
        };
        if let Some(packet) = now {
            on(packet).await;
        }
    }

    /// Since when a peer has been served, and its last handshake, if there was one. None: this daemon doesn't serve it, under
    /// that name and key.
    pub fn handshake(&self, peer: &PeerFile) -> Option<(Instant, Option<Instant>)> {
        let peers = self.peers();
        let served = peers.iter().find(|p| p.is(peer))?;
        Some((served.since, served.handshake.lock().map_or(None, |at| *at)))
    }

    /// Keepalives and handshake retries, for every peer.
    pub fn tick(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut out = Vec::new();
        SCRATCH.with_borrow_mut(|buf| {
            for p in self.peers().iter() {
                let Some(endpoint) = p.endpoint.lock().ok().and_then(|e| *e) else { continue };
                if let Ok(mut t) = p.tunn.lock()
                    && let TunnResult::WriteToNetwork(d) = t.update_timers(buf)
                {
                    out.push((endpoint, d.to_vec()));
                }
            }
        });
        out
    }
}

/// Feeds decrypted packets to ipstack and collects the packets it sends back.
struct TunnelDevice {
    inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
}

impl AsyncRead for TunnelDevice {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskCx<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.inbound.poll_recv(cx) {
            Poll::Ready(Some(p)) => {
                buf.put_slice(&p[..p.len().min(buf.remaining())]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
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

impl Linger for ipstack::IpStackTcpStream {}

/// Run WireGuard mode on `socket` until it fails.
pub async fn serve(socket: UdpSocket, core: Arc<WgCore>, shared: Arc<Shared>) -> Result<()> {
    let socket = Arc::new(socket);
    let _ = shared.devices.wireguard.set(core.clone()); // one per daemon
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(1024);
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let mut config = IpStackConfig::default();
    config.mtu(MTU).map_err(|e| anyhow!("{e}"))?;
    // The library as published waits after 16 KB each way. Twice as much on its way to a phone halves most downloads. More would
    // be quicker over a good line, but the library doesn't adapt to a narrow one: with 64 KB and more, connections that share it
    // crowd each other out. Up, 1 MB took a phone 3 seconds over busy Wi-Fi (20 ms each way), and now 1.1. From 64 KB up, one
    // burst can overflow this socket's buffer on Linux.
    let mut tcp = TcpConfig::default();
    tcp.read_buffer_size = 48 * 1024;
    tcp.max_unacked_bytes = line::ON_ITS_WAY;
    // The library's own 60 seconds cut off every slower answer.
    tcp.timeout = shared.config.silence;
    config.with_tcp_config(tcp);
    let mut stack = IpStack::new(config, TunnelDevice { inbound: in_rx, outbound: out_tx });
    crate::log::out(format!("  wireguard dns -> {}", resolver().map_or_else(|| "nowhere: this computer names no DNS server, so a phone finds no host by its name".into(), |at| at.to_string())));

    {
        let (core, socket) = (core.clone(), socket.clone());
        let on = move |p| {
            let in_tx = in_tx.clone();
            async move { let _ = in_tx.send(p).await; }
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            loop {
                let (n, from) = match socket.recv_from(&mut buf).await {
                    Ok(got) => got,
                    // Windows' word that an answer found nobody: that phone is gone, and the others wait for theirs.
                    Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(50)).await; // passing trouble must not end every phone's tunnel
                        continue;
                    }
                };
                let r = core.receive(from, &buf[..n]);
                for (to, d) in r.replies {
                    let _ = socket.send_to(&d, to).await;
                }
                for p in r.packets {
                    core.pass(Way::Up, p, on.clone()).await;
                }
            }
        });
    }
    {
        let (core, socket) = (core.clone(), socket.clone());
        let on = {
            let core = core.clone();
            move |p: Vec<u8>| {
                let (core, socket) = (core.clone(), socket.clone());
                async move {
                    if let Some((to, d)) = core.send(&p) {
                        let _ = socket.send_to(&d, to).await;
                    }
                }
            }
        };
        tokio::spawn(async move {
            while let Some(packet) = out_rx.recv().await {
                core.pass(Way::Down, packet, on.clone()).await;
            }
        });
    }
    {
        let (core, socket, shared, config) = (core.clone(), socket.clone(), shared.clone(), shared.config.config_dir.clone());
        tokio::spawn(async move {
            let mut readable = true;
            loop {
                tokio::time::sleep(Duration::from_millis(250)).await;
                // `wg peer add` and `rm` only write files. No names in the log.
                let followed = core.follow_files(&config);
                crate::network::phones_changed(&shared);
                if matches!(followed, Ok(true)) {
                    crate::log::out(format!("  wireguard now serves {} peer(s)", core.peers().len()));
                }
                if followed.is_err() && readable {
                    crate::log::err("wireguard: a peer file can't be read, so a new phone may not get in: zesty-fault-proxy wg peer list".to_string());
                }
                readable = followed.is_ok();
                for (to, d) in core.tick() {
                    let _ = socket.send_to(&d, to).await;
                }
            }
        });
    }

    loop {
        match stack.accept().await.map_err(|e| anyhow!("{e}"))? {
            IpStackStream::Tcp(tcp) => {
                let Some((peer, line, removed)) = core.owner(tcp.local_addr().ip()) else { continue };
                if tcp.peer_addr().port() == 53 {
                    let Some(resolver) = resolver() else { continue };
                    tokio::spawn(until_removed(removed, dns_tcp(tcp, resolver, shared.clone())));
                    continue;
                }
                let client = Client { source: tcp.local_addr().ip(), wireguard_peer: Some(peer), port: None };
                let SocketAddr::V4(to) = tcp.peer_addr() else { continue }; // the tunnel lets no IPv6 in
                let open = line.opened((tcp.local_addr().port(), to), tcp.first_byte());
                let work = crate::begun::stepped(open.clone(), tcp_stream(tcp, line, open, shared.clone(), client.clone()));
                let shared = shared.clone();
                tokio::spawn(async move {
                    match until_removed(removed, work).await {
                        Some(None) => closed_with_its_line(&shared, &client, to),
                        Some(Some(Err(e))) => crate::log::err(format!("wireguard tcp: {e:#}")),
                        _ => {}
                    }
                });
            }
            IpStackStream::Udp(udp) if udp.peer_addr().port() == 53 => {
                let Some((_, _, removed)) = core.owner(udp.local_addr().ip()) else { continue };
                tokio::spawn(until_removed(removed, dns(udp, resolver, shared.clone())));
            }
            _ => {} // other UDP (QUIC) and ICMP are dropped: apps fall back to TCP
        }
    }
}

/// Nobody asked for this one to end: its row says why it did.
fn closed_with_its_line(shared: &Shared, client: &Client, to: SocketAddrV4) {
    let host = shared.names.host(IpAddr::V4(*to.ip())).flatten().unwrap_or_else(|| to.ip().to_string());
    let reason = "closed: the phone's bad line was over, and 15 seconds later not all had come of what it had begun here";
    let session = shared.pick(client, None);
    let flow = NewFlow { host, port: (to.port() != 443).then_some(to.port()), outcome: "abandoned".into(), reason: Some(reason.into()), phone: shared.own_phone(client, session), ..Default::default() };
    shared.record(session, flow, std::time::Instant::now());
}

/// `work`, unless its phone is removed first: then it is dropped, and its connections with it.
async fn until_removed<T>(mut removed: watch::Receiver<()>, work: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        _ = removed.changed() => None,
        done = work => Some(done),
    }
}

/// The one in use now: it changes with the network, and a phone's questions must follow.
#[cfg(unix)]
fn resolver() -> Option<SocketAddr> {
    Some(dns_upstream(&std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default()))
}

/// None: Windows names none. No public one is taken instead: whoever runs it would see what the phone asks for, and nobody chose that.
#[cfg(windows)]
fn resolver() -> Option<SocketAddr> {
    zesty_windows::dns_server().ok().flatten().map(|ip| SocketAddr::new(ip.into(), 53))
}

async fn dns(mut udp: impl AsyncRead + AsyncWrite + Unpin, resolver: impl Fn() -> Option<SocketAddr>, shared: Arc<Shared>) {
    let mut buf = vec![0u8; 4096];
    while let Ok(Ok(n)) = timeout(Duration::from_secs(10), udp.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        let query = &buf[..n];
        let answer = match dns_own_answer(query) {
            None => match resolver() {
                Some(at) => ask(query, at).await.map(|a| shared.names.answer(query, a)),
                None => None,
            },
            own => own,
        };
        if let Some(a) = answer.and_then(|a| fits(query, a)) {
            let _ = udp.write_all(&a).await;
        }
    }
}

async fn ask(query: &[u8], resolver: SocketAddr) -> Option<Vec<u8>> {
    let upstream = UdpSocket::bind(if resolver.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await.ok()?;
    upstream.connect(resolver).await.ok()?; // only its answers are heard
    upstream.send(query).await.ok()?;
    let mut answer = vec![0u8; 4096];
    let n = timeout(Duration::from_secs(3), upstream.recv(&mut answer)).await.ok()?.ok()?;
    answer.truncate(n);
    Some(answer)
}

/// An answer as it goes to the phone: one too long for a packet in the tunnel becomes a call to ask again over TCP.
fn fits(query: &[u8], answer: Vec<u8>) -> Option<Vec<u8>> {
    if answer.len() > usize::from(MTU) - 28 { dns_truncated(query) } else { Some(answer) }
}

/// DNS over TCP, for the long answers: every message has its length in front.
async fn dns_tcp(mut phone: impl AsyncRead + AsyncWrite + Unpin, resolver: SocketAddr, shared: Arc<Shared>) -> std::io::Result<()> {
    async fn message(io: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
        timeout(Duration::from_secs(10), async {
            let mut m = vec![0; usize::from(io.read_u16().await?)];
            io.read_exact(&mut m).await?;
            Ok(m)
        })
        .await?
    }
    let framed = |m: &[u8]| [&(m.len() as u16).to_be_bytes()[..], m].concat();
    let mut upstream = None;
    loop {
        let query = message(&mut phone).await?;
        let answer = match dns_own_answer(&query) {
            Some(own) => own,
            None => {
                let resolver = match &mut upstream {
                    Some(r) => r,
                    none => none.insert(timeout(Duration::from_secs(5), tokio::net::TcpStream::connect(resolver)).await??),
                };
                resolver.write_all(&framed(&query)).await?;
                shared.names.answer(&query, message(resolver).await?)
            }
        };
        phone.write_all(&framed(&answer)).await?;
    }
}

async fn tcp_stream(mut phone: ipstack::IpStackTcpStream, line: Arc<Line>, open: Arc<Open>, shared: Arc<Shared>, client: Client) -> Result<()> {
    let started = Instant::now();
    let dst = phone.peer_addr();
    if dst == SocketAddr::from((SERVER_IP, 80)) {
        // http://10.66.0.1/ca.crt — the CA certificate, so a phone can install it with one visit.
        // Read the whole request line (bounded, 2 s): a fragmented HEAD must not get the body.
        let mut head = Vec::new();
        let _ = timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 512];
            while head.len() < 2048 && !head.windows(2).any(|w| w == b"\r\n") {
                match phone.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => head.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await;
        let reply = if crate::ca_page::wants_ca_at_gateway(&head) {
            crate::ca_page::response(shared.ca.cert_der(), crate::ca_page::is_head(&head))
        } else {
            crate::ca_page::NOT_FOUND.to_vec()
        };
        phone.write_all(&reply).await?;
        phone.shutdown().await.ok();
        return Ok(());
    }
    if dst.port() == 853 {
        return Ok(()); // refuse DNS over TLS fast: phones fall back to plain DNS through the tunnel
    }
    let phone = line.narrowed(phone, open, ipstack::IpStackTcpStream::set_max_unacked_bytes);
    route_stream(phone, dst, shared, client, started).await
}

/// Where a phone's TCP connection to `dst` goes: decrypted (a target's TLS, or a CONNECT to one) or tunnelled
/// unread. Generic over the stream so it can be tested without a tunnel.
async fn route_stream<S>(mut phone: S, dst: SocketAddr, shared: Arc<Shared>, client: Client, started: Instant) -> Result<()>
where
    S: AsyncRead + AsyncWrite + proxy::Linger + Unpin + Send + 'static,
{
    let _open = shared.hold();
    let visit = shared.devices.visit(&client).on(phone.open());
    // Peek: a CONNECT (a Wi-Fi HTTP proxy still set on the phone) and/or a TLS ClientHello, read until either is
    // whole (a hello split across packets is still read for its name), within a size and time bound.
    let mut head = read_head(&mut phone, Vec::new()).await?;
    let mut port = dst.port();
    let mut host = None;
    if let Some((target, to, used)) = parse_connect(&head) {
        phone.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        port = to;
        head.drain(..used);
        head = read_head(&mut phone, head).await?;
        host = Some(target);
    }
    let dialled = host.as_ref().map_or(Ok(dst.ip()), |h| h.parse());
    if let Some(given) = dialled.ok().and_then(|ip| shared.names.host(ip)) {
        // Not given out by this run: nobody knows any more where the app pointed. Its hello may say one name for another server.
        let Some(known) = given else {
            let reason = "it goes to an address that the phone got before zesty-fault-proxy was restarted: the app has to look the host up again";
            let session = shared.pick(&client, None);
            let flow = NewFlow { host: dst.ip().to_string(), port: (port != 443).then_some(port), outcome: "refused".into(), reason: Some(reason.into()), phone: shared.own_phone(&client, session), ..Default::default() };
            shared.record(session, flow, started);
            return Ok(());
        };
        host = Some(known);
    }
    let tunnel = Tunnel { host: host.clone().unwrap_or_else(|| dst.ip().to_string()), connect: host, plain: false, port, started };
    tunnel.route(phone, head, Some(dst), shared, client, visit).await
}

impl Tunnel {
    /// Named by what the phone sent first, when that names a host.
    pub fn named_by(mut self, head: &[u8]) -> Self {
        let plain = plain_http(head);
        self.plain = plain != PlainHttp::No;
        let plain = match plain {
            PlainHttp::Host(name) if !name.is_empty() => Some(name),
            _ => None,
        };
        self.host = tls_sni(head).or(plain).unwrap_or(self.host);
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::sniff::tests::tls_hello;

    #[test]
    fn the_slowest_answer_a_rule_can_ask_for_is_not_cut_off() {
        // Ten minutes before the request, ten after it, and one for the real API.
        assert!(crate::proxy::ProxyConfig::default().silence >= Duration::from_millis(2 * crate::rules::MAX_WAIT_MS + 60_000));
    }

    #[tokio::test]
    async fn a_connect_to_a_target_is_never_passed_on_unread() {
        // Followed by plain HTTP, or by a TLS hello that names a host nobody targets.
        for sent in [b"POST /pay HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n".to_vec(), tls_hello("other.example")] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = backend.local_addr().unwrap().port();
            let doc = crate::rules::parse("version: 1\ntargets: [127.0.0.1]\n").unwrap();
            let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg connect test CA").unwrap()).unwrap());
            let scope = rama::graceful::Scope::new();
            let config = proxy::ProxyConfig { allow_private_tunnels: true, ..Default::default() };
            let shared = Arc::new(Shared::new(crate::sessions::Sessions::new(&doc, 1, Instant::now()).unwrap(), ca, config, scope.clone_weak()));
            let (mut client, phone_io) = tokio::io::duplex(64 * 1024);
            let phone = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("pixel".into()), port: None };
            tokio::spawn(route_stream(phone_io, "127.0.0.1:443".parse().unwrap(), shared, phone, Instant::now()));
            client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
            client.write_all(&sent).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(500), backend.accept()).await.is_err(), "it went out unread");
        }
    }

    /// A phone's connection to `dst`, with `doc` in the default session.
    fn phone_to(dst: SocketAddr, doc: &str) -> (tokio::io::DuplexStream, Arc<Shared>, tokio::task::JoinHandle<Result<()>>) {
        let shared = shared(doc);
        let (client, routed) = phone_on(&shared, dst);
        (client, shared, routed)
    }

    fn shared(doc: &str) -> Arc<Shared> {
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg plain test CA").unwrap()).unwrap());
        let config = proxy::ProxyConfig { allow_private_tunnels: true, ..Default::default() };
        shared_by(doc, ca, config, &rama::graceful::Scope::new())
    }

    fn shared_by(doc: &str, ca: Arc<crate::ca::Ca>, config: proxy::ProxyConfig, scope: &rama::graceful::Scope) -> Arc<Shared> {
        let sessions = crate::sessions::Sessions::new(&crate::rules::parse(doc).unwrap(), 1, Instant::now()).unwrap();
        Arc::new(Shared::new(sessions, ca, config, scope.clone_weak()))
    }

    fn phone_on(shared: &Arc<Shared>, dst: SocketAddr) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let (client, phone_io) = tokio::io::duplex(64 * 1024);
        let phone = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("pixel".into()), port: None };
        (client, tokio::spawn(route_stream(phone_io, dst, shared.clone(), phone, Instant::now())))
    }

    fn a_query(host: &str) -> Vec<u8> {
        let labels = host.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat());
        [7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0].into_iter().chain(labels).chain([0, 0, 1, 0, 1]).collect()
    }

    /// What a phone gets for `host` when the resolver says `real`.
    async fn look_up(shared: &Arc<Shared>, host: &str, real: [u8; 4]) -> Ipv4Addr {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = server.local_addr().unwrap();
        let (mut phone, io) = tokio::io::duplex(4096);
        tokio::spawn(dns(io, move || Some(to), shared.clone()));
        let query = a_query(host);
        phone.write_all(&query).await.unwrap();
        let mut buf = [0; 512];
        let (n, from) = timeout(Duration::from_secs(5), server.recv_from(&mut buf)).await.expect("asked").unwrap();
        assert_eq!(buf[..n], query);
        server.send_to(&dns_address(&query, real.into(), 200).unwrap(), from).await.unwrap();
        let n = timeout(Duration::from_secs(5), phone.read(&mut buf)).await.expect("answered").unwrap();
        Ipv4Addr::from(<[u8; 4]>::try_from(&buf[n - 4..n]).unwrap())
    }

    fn target(shared: &Shared, host: &str) {
        let lane = crate::rules::parse(&format!("version: 1\ntargets: [{host}]\n")).unwrap();
        shared.sessions.lock().unwrap().create("lane", Default::default(), &lane, None, Instant::now()).unwrap();
        shared.retarget();
    }

    /// The first line of the answer to a write sent to `host` over TLS that zesty-fault-proxy ends.
    async fn write_to(shared: &Shared, client: tokio::io::DuplexStream, host: &'static str) -> String {
        let mut tls = timeout(Duration::from_secs(5), handshake_as(&shared.ca, client, host)).await.unwrap().expect("decrypted");
        tls.write_all(format!("POST /pay HTTP/1.1\r\nHost: {host}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.unwrap();
        let mut reply = [0; 12];
        tls.read_exact(&mut reply).await.unwrap();
        String::from_utf8_lossy(&reply).into()
    }

    #[tokio::test]
    async fn a_write_to_a_target_does_not_travel_on_the_connection_to_a_host_with_the_same_address() {
        // 127.0.0.1 stays as it is, so there both hosts have one address: what an app does then is what this is about.
        for (real, shares) in [([127, 0, 0, 1], true), ([203, 0, 113, 5], false)] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = backend.local_addr().unwrap().port();
            let shared = shared(TARGET);
            let (img, api) = (look_up(&shared, "localhost", real).await, look_up(&shared, "api.example.com", real).await);
            assert_eq!((look_up(&shared, "LOCALHOST", real).await, look_up(&shared, "api.example.com", real).await), (img, api), "each keeps its own");
            let (mut open, _) = phone_on(&shared, (img, port).into());
            let mut sent = tls_hello("localhost");
            open.write_all(&sent).await.unwrap();
            let (mut server, _) = timeout(Duration::from_secs(5), backend.accept()).await.expect("passed on").unwrap();
            // As OkHttp does it: on the connection that is there, if it goes to the same address.
            if img == api {
                open.write_all(b"POST /pay").await.unwrap();
                sent.extend(b"POST /pay");
            } else {
                let (client, _) = phone_on(&shared, (api, port).into());
                assert_eq!(write_to(&shared, client, "api.example.com").await, "HTTP/1.1 403");
            }
            drop(open);
            let mut got = Vec::new();
            timeout(Duration::from_secs(5), server.read_to_end(&mut got)).await.unwrap().unwrap();
            assert_eq!((got, img == api), (sent, shares));
        }
    }

    #[tokio::test]
    async fn a_host_keeps_its_address_when_it_becomes_a_target_and_when_the_session_ends() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let shared = shared("version: 1\n");
        let (host, other) = (look_up(&shared, "localhost", [203, 0, 113, 5]).await, look_up(&shared, "other.example", [203, 0, 113, 5]).await);
        assert_ne!(host, other, "before anybody targets it, so nothing is shared when somebody does");
        // Its connection doesn't say whose it is: the address does.
        let (mut before, routed) = phone_on(&shared, (host, port).into());
        before.write_all(b"NICK someone\r\n").await.unwrap();
        timeout(Duration::from_secs(5), backend.accept()).await.expect("passed on").unwrap();
        // Its row comes a moment after the server has accepted.
        let row = async { while shared.sessions.lock().unwrap().get("default").unwrap().flows.list().is_empty() { tokio::time::sleep(Duration::from_millis(5)).await } };
        timeout(Duration::from_secs(5), row).await.expect("a row");
        assert_eq!(only_flow(&shared).host, "localhost");
        target(&shared, "localhost");
        timeout(Duration::from_secs(2), routed).await.expect("closed").unwrap().unwrap();
        // The app still has the address.
        let (client, _) = phone_on(&shared, (host, port).into());
        assert_eq!(write_to(&shared, client, "localhost").await, "HTTP/1.1 403");
        shared.sessions.lock().unwrap().end("lane").unwrap();
        let (mut after, _) = phone_on(&shared, (host, port).into());
        after.write_all(&tls_hello("localhost")).await.unwrap();
        drop(after);
        assert_eq!(received(&backend).await, Some(tls_hello("localhost")), "the real host, unread");
        // The same through a proxy that is still set on the phone.
        let (mut proxied, _) = phone_on(&shared, "192.0.2.1:8080".parse().unwrap());
        proxied.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\nNICK someone\r\n").as_bytes()).await.unwrap();
        proxied.read_exact(&mut [0; 39]).await.unwrap();
        drop(proxied);
        assert_eq!(received(&backend).await.as_deref(), Some(&b"NICK someone\r\n"[..]));
    }

    /// An app that tests a staging server under the real name: by an address of its own choice, or by looking up the one and saying the other.
    #[tokio::test]
    async fn a_connection_that_is_read_goes_where_the_app_pointed_and_never_to_the_real_host_instead() {
        const REAL: &str = "version: 1\ntargets: [real.invalid]\nallow_writes: [{ method: POST, path: /pay }]\n";
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg staging test CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        let open = shared_by(REAL, ca.clone(), proxy::ProxyConfig { allow_private_tunnels: true, ..Default::default() }, &scope);
        let (staging, real) = (look_up(&open, "localhost", [203, 0, 113, 5]).await, look_up(&open, "real.invalid", [203, 0, 113, 6]).await);
        for (dialled, arrives) in [(Ipv4Addr::LOCALHOST, true), (staging, true), (real, false)] {
            let (client, _) = phone_on(&open, (dialled, port).into());
            let ca = ca.clone();
            let app = tokio::spawn(async move {
                let mut tls = handshake_as(&ca, client, "real.invalid").await.expect("read: our certificate");
                tls.write_all(b"POST /pay HTTP/1.1\r\nHost: real.invalid\r\nContent-Length: 0\r\n\r\n").await.unwrap();
                let mut reply = [0; 12];
                let _ = tls.read_exact(&mut reply).await;
                String::from_utf8_lossy(&reply).into_owned()
            });
            if arrives {
                let (mut server, _) = timeout(Duration::from_secs(5), backend.accept()).await.expect("it arrives where the app pointed").unwrap();
                let head = read_head(&mut server, Vec::new()).await.unwrap();
                assert_eq!(tls_sni(&head).as_deref(), Some("real.invalid"), "{dialled}: its certificate is asked for by the real name");
            } else {
                assert_eq!(timeout(Duration::from_secs(20), app).await.unwrap().unwrap(), "HTTP/1.1 502", "the name itself: nobody has it");
                assert_eq!(received(&backend).await, None);
            }
        }
        // A private address that the app chose is none that a tunnel may reach, before any rule is asked.
        let rule = "rules: [{ match: { path: /** }, forward: { to: 'http://127.0.0.1:1' } }]\n";
        let shut = shared_by(&format!("{REAL}{rule}"), ca, proxy::ProxyConfig::default(), &scope);
        let (mut client, routed) = phone_on(&shut, (Ipv4Addr::LOCALHOST, port).into());
        client.write_all(&tls_hello("real.invalid")).await.unwrap();
        timeout(Duration::from_secs(5), routed).await.expect("closed").unwrap().unwrap();
        let row = only_flow(&shut);
        assert!(row.outcome == "refused" && row.reason.as_deref().is_some_and(|r| r.contains("names real.invalid, but it goes to 127.0.0.1")), "{row:?}");
        assert_eq!(received(&backend).await, None);
        // Unless a person names it.
        let named = shared_by(&REAL.replace("[real.invalid]", "[real.invalid, 127.0.0.1]"), shut.ca.clone(), proxy::ProxyConfig::default(), &scope);
        let (client, _) = phone_on(&named, (Ipv4Addr::LOCALHOST, port).into());
        let its = named.clone();
        let app = tokio::spawn(async move { write_to(&its, client, "real.invalid").await });
        let (mut server, _) = timeout(Duration::from_secs(5), backend.accept()).await.expect("it arrives").unwrap();
        assert_eq!(tls_sni(&read_head(&mut server, Vec::new()).await.unwrap()).as_deref(), Some("real.invalid"));
        app.abort();
        // That one, and no other private address.
        let (mut client, routed) = phone_on(&named, "192.168.255.254:443".parse().unwrap());
        client.write_all(&tls_hello("real.invalid")).await.unwrap();
        timeout(Duration::from_secs(5), routed).await.expect("closed").unwrap().unwrap();
        let rows = named.sessions.lock().unwrap().get("default").unwrap().flows.list();
        assert!(rows.iter().any(|r| r.outcome == "refused" && r.host == "real.invalid" && r.reason.as_deref().is_some_and(|r| r.contains("192.168.255.254"))), "{rows:?}");
    }

    /// A company's own DNS: the target's name has a private address. The phone got one of ours for it, or still has the real one.
    #[tokio::test]
    async fn a_target_whose_name_has_a_private_address_is_reached() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg own DNS test CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        let shared = shared_by("version: 1\ntargets: [localhost]\nallow_writes: [{ method: POST, path: /pay }]\n", ca, proxy::ProxyConfig::default(), &scope);
        let ours = look_up(&shared, "localhost", [192, 168, 1, 20]).await;
        assert_eq!(ours.octets()[0], 198);
        for dialled in [ours, Ipv4Addr::LOCALHOST] {
            let (client, _) = phone_on(&shared, (dialled, port).into());
            let its = shared.clone();
            let app = tokio::spawn(async move { write_to(&its, client, "localhost").await });
            let (mut server, _) = timeout(Duration::from_secs(5), backend.accept()).await.unwrap_or_else(|_| panic!("{dialled}: it doesn't arrive")).unwrap();
            assert_eq!(tls_sni(&read_head(&mut server, Vec::new()).await.unwrap()).as_deref(), Some("localhost"));
            app.abort();
        }
    }

    #[tokio::test]
    async fn an_address_from_before_a_restart_leads_nowhere_whatever_the_connection_names() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = SocketAddr::from((Ipv4Addr::new(198, 19, 255, 255), backend.local_addr().unwrap().port()));
        // A host that nobody reads, one that is read (it may have been a staging server's address), and none.
        for sent in [tls_hello("localhost"), tls_hello("api.example.com"), b"NICK someone\r\n".to_vec()] {
            let (mut client, shared, routed) = phone_to(to, TARGET);
            client.write_all(&sent).await.unwrap();
            timeout(Duration::from_secs(2), routed).await.expect("closed").unwrap().unwrap();
            let row = only_flow(&shared);
            assert!(row.outcome == "refused" && row.reason.as_deref().is_some_and(|r| r.contains("before zesty-fault-proxy was restarted")), "{row:?}");
            assert_eq!((row.host.as_str(), row.port), ("198.19.255.255", Some(to.port())));
        }
        assert_eq!(received(&backend).await, None);
    }

    /// Whatever became of it, a row of a phone in its own session is that phone's: a bad line is named only there.
    #[tokio::test]
    async fn a_row_without_a_request_is_the_phones_too() {
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg own rows test CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        for (dst, says) in [(Some(Ipv4Addr::new(198, 19, 255, 255)), "before zesty-fault-proxy was restarted"), (Some(Ipv4Addr::LOCALHOST), "but it goes to 127.0.0.1"), (None, "")] {
            let shared = shared_by(TARGET, ca.clone(), proxy::ProxyConfig::default(), &scope);
            let its = crate::sessions::ClientMatch { wireguard_peer: Some("pixel".into()), ..Default::default() };
            shared.sessions.lock().unwrap().create("mine", its, &crate::rules::parse(TARGET).unwrap(), None, Instant::now()).unwrap();
            if let Some(dst) = dst {
                let (mut client, routed) = phone_on(&shared, (dst, 443).into());
                client.write_all(&tls_hello("api.example.com")).await.unwrap();
                timeout(Duration::from_secs(5), routed).await.expect("closed").unwrap().unwrap();
            } else {
                // An upload that the app breaks off.
                let to = look_up(&shared, "api.example.com", [203, 0, 113, 5]).await;
                let (client, _) = phone_on(&shared, (to, 443).into());
                let mut tls = timeout(Duration::from_secs(5), handshake_as(&shared.ca, client, "api.example.com")).await.unwrap().expect("decrypted");
                tls.write_all(b"POST /pay HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 9\r\n\r\npart").await.unwrap();
                tls.flush().await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let rows = || shared.sessions.lock().unwrap().get("mine").unwrap().flows.list();
            let row = timeout(Duration::from_secs(5), async { loop { if let Some(r) = rows().pop() { break r } tokio::time::sleep(Duration::from_millis(20)).await } }).await.expect("a row");
            assert!(row.phone && row.outcome == if dst.is_some() { "refused" } else { "abandoned" } && row.reason.unwrap_or_default().contains(says), "{dst:?}");
        }
    }

    #[test]
    fn addresses_run_out_only_for_the_host_that_had_its_first() {
        let names = Names::default();
        for (address, ours) in [("198.17.255.255", false), ("198.18.0.0", true), ("198.19.255.255", true), ("198.20.0.0", false), ("::1", false)] {
            assert_eq!(names.host(address.parse().unwrap()).is_some(), ours, "{address}");
        }
        names.0.lock().unwrap().next = NAMES_MAX - 1;
        let (last, first) = (names.address("a".into()), names.address("b".into()));
        assert_eq!((last, first), (Ipv4Addr::new(198, 19, 255, 255), Ipv4Addr::new(198, 18, 0, 0)));
        names.0.lock().unwrap().next = NAMES_MAX - 1;
        assert_eq!(names.address("c".into()), last);
        assert_eq!((names.host(last.into()), names.host(first.into())), (Some(Some("c".into())), Some(Some("b".into()))));
        assert_eq!(names.address("b".into()), first);
        assert_ne!(names.address("a".into()), last, "a new one: that is somebody else's now");
    }

    #[test]
    fn only_an_answer_with_an_address_elsewhere_gets_one_of_ours() {
        let query = a_query("api.example.com");
        // Each record: its name as a pointer to the question, its type, and its data.
        let answer = |code: u8, records: &[(u8, &[u8])]| {
            let mut a = query.clone();
            (a[2], a[3], a[7]) = (0x81, 0x80 + code, records.len() as u8);
            for (kind, data) in records {
                a.extend([0xc0, 12, 0, *kind, 0, 1, 0, 0, 1, 0, 0, data.len() as u8]);
                a.extend(*data);
            }
            a
        };
        let cname = (5, &[3, b'c', b'd', b'n', 0xc0, 16][..]);
        let names = Names::default();
        for (code, records, ours) in [
            (0, &[(1, &[203, 0, 113, 5][..])][..], true),
            (0, &[cname, (1, &[203, 0, 113, 5])], true),
            (0, &[(1, &[0, 0, 0, 0]), (1, &[10, 0, 0, 5])], true),
            (0, &[(1, &[0, 0, 0, 0])], false),
            (0, &[(1, &[127, 0, 0, 1])], false),
            (0, &[cname], false),
            (0, &[], false),
            (3, &[], false),
        ] {
            let real = answer(code, records);
            let got = names.answer(&query, real.clone());
            if ours {
                assert_eq!(got, dns_address(&query, names.address("api.example.com".into()), NAMES_KEPT).unwrap());
            } else {
                assert_eq!(got, real);
            }
        }
        // A server may write the name out instead of pointing at the question, also behind another record.
        let name = &query[12..query.len() - 4];
        for before in [&[][..], &[&[0xc0, 12, 0, 5, 0, 1, 0, 0, 1, 0, 0, 2][..], &[0xc0, 16]].concat()] {
            let mut out = answer(0, &[]);
            out[7] = if before.is_empty() { 1 } else { 2 };
            out.extend([before, name, &[0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 203, 0, 113, 5]].concat());
            assert_eq!(names.answer(&query, out), dns_address(&query, names.address("api.example.com".into()), NAMES_KEPT).unwrap());
        }
        // Cut short anywhere: as it came. And a question for something else is not about an address.
        let whole = answer(0, &[cname, (1, &[203, 0, 113, 5])]);
        for n in 0..whole.len() {
            assert_eq!(names.answer(&query, whole[..n].to_vec()), whole[..n], "{n}");
        }
        let mut text = query.clone();
        let kind = text.len() - 3;
        text[kind] = 16;
        assert_eq!(names.answer(&text, whole.clone()), whole);
    }

    fn only_flow(shared: &Shared) -> crate::flows::Flow {
        let flows = shared.sessions.lock().unwrap().get("default").unwrap().flows.list();
        assert_eq!(flows.len(), 1, "{flows:?}");
        flows[0].clone()
    }

    /// Lets everything that can happen now happen, then moves the clock on.
    async fn later(secs: f32) {
        tokio::time::sleep(Duration::from_millis(30)).await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs_f32(secs)).await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    /// Everything a server got on the one connection made to it, once that has ended. None: nobody connected.
    async fn received(backend: &tokio::net::TcpListener) -> Option<Vec<u8>> {
        let (mut sock, _) = timeout(Duration::from_millis(200), backend.accept()).await.ok()?.unwrap();
        let mut got = Vec::new();
        let _ = timeout(Duration::from_millis(200), sock.read_to_end(&mut got)).await;
        Some(got)
    }

    const TARGET: &str = "version: 1\ntargets: [api.example.com]\n";

    #[tokio::test]
    async fn a_target_that_is_named_late_is_read_as_if_it_had_been_at_once() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, shared, _) = phone_to(backend.local_addr().unwrap(), TARGET);
        later(3.5).await;
        let mut tls = timeout(Duration::from_secs(5), handshake(&shared.ca, client)).await.unwrap().expect("decrypted");
        tls.write_all(b"POST /pay HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        let mut reply = [0; 12];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HTTP/1.1 403");
        assert_eq!(received(&backend).await, Some(vec![]), "dialled, as the server may speak first, and told nothing");
    }

    #[tokio::test]
    async fn a_late_plain_request_to_a_target_is_closed_and_says_why() {
        for parts in [&["POST /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n"][..], &["POST /pay HTTP/1.1\r\n", "Host: api.example.com\r\n\r\n"]] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, shared, _) = phone_to(backend.local_addr().unwrap(), TARGET);
            later(3.5).await;
            for part in parts {
                client.write_all(part.as_bytes()).await.unwrap();
                later(1.0).await;
            }
            assert!(matches!(timeout(Duration::from_secs(1), client.read(&mut [0; 16])).await, Ok(Ok(0) | Err(_))), "closed");
            assert_eq!(received(&backend).await, Some(vec![]), "{parts:?}");
            let flow = only_flow(&shared);
            assert_eq!((flow.outcome.as_str(), flow.host.as_str()), ("refused", "api.example.com"));
        }
    }

    #[tokio::test]
    async fn a_connect_that_comes_late_or_inside_another_is_closed_and_says_why() {
        let hello = tls_hello("api.example.com");
        let connect = |to: &str, more: &str| format!("CONNECT {to}:443 HTTP/1.1\r\n{more}\r\n").into_bytes();
        for (silence, first, connect) in [
            (3.5, None, connect("api.example.com", "")),
            (3.5, None, connect("192.0.2.1", "")),
            (3.5, None, connect("api.example.com", "Host: api.example.com:443\r\n")),
            (0.0, Some(()), connect("api.example.com", "")),
        ] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = backend.local_addr().unwrap();
            let (mut client, shared, routed) = phone_to(to, TARGET);
            later(silence).await;
            if first.is_some() {
                client.write_all(format!("CONNECT {to} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
                later(0.0).await;
            }
            client.write_all(&connect).await.unwrap();
            let _ = client.write_all(&hello).await;
            timeout(Duration::from_secs(1), routed).await.expect("closed").unwrap().unwrap();
            assert!(received(&backend).await.unwrap_or_default().is_empty(), "{}", String::from_utf8_lossy(&connect));
            let flow = only_flow(&shared);
            assert!(flow.outcome == "refused" && flow.reason.as_deref().unwrap().contains("CONNECT"), "{flow:?}");
        }
    }

    #[tokio::test]
    async fn half_a_hello_or_connect_is_waited_for_and_never_passed_on() {
        let hello = tls_hello("api.example.com");
        for silence in [0.0, 3.5] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let to = backend.local_addr().unwrap();
            let dialled = (silence > 0.0).then(Vec::new);
            // The rest comes: the target is recognised, and it is ours that answers.
            let (mut client, _, _) = phone_to(to, TARGET);
            later(silence).await;
            client.write_all(&hello[..20]).await.unwrap();
            later(25.0).await;
            client.write_all(&hello[20..]).await.unwrap();
            let kind = timeout(Duration::from_secs(1), client.read_u8()).await.expect("answered").unwrap();
            assert!([0x15, 0x16].contains(&kind), "a TLS record: {kind}");
            assert_eq!(received(&backend).await, dialled);
            // The rest never comes.
            for half in [&hello[..20], b"CONNECT api.example.com:443 HTTP/1.1\r\n"] {
                let (mut client, shared, routed) = phone_to(to, TARGET);
                later(silence).await;
                client.write_all(half).await.unwrap();
                later(29.0).await;
                assert!(!routed.is_finished(), "still waiting");
                later(1.5).await;
                timeout(Duration::from_secs(1), routed).await.expect("closed").unwrap().unwrap();
                assert_eq!(received(&backend).await, dialled);
                let flow = only_flow(&shared);
                assert_eq!((flow.outcome.as_str(), flow.host.as_str()), ("refused", "127.0.0.1"));
                assert!(flow.reason.unwrap().contains("half"));
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_speaks_first_is_heard_and_what_the_phone_then_says_is_still_looked_at() {
        for (says, passes) in [(b"NICK someone\r\n".to_vec(), true), (tls_hello("other.example"), true), (tls_hello("api.example.com"), false), (b"POST /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n".to_vec(), false)] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, shared, routed) = phone_to(backend.local_addr().unwrap(), TARGET);
            later(3.5).await;
            let (mut server, _) = timeout(Duration::from_secs(1), backend.accept()).await.expect("dialled").unwrap();
            for greeting in [b"220 hi", b"221 yo"] {
                server.write_all(greeting).await.unwrap();
                let mut heard = [0; 6];
                timeout(Duration::from_secs(1), client.read_exact(&mut heard)).await.expect("heard").unwrap();
                assert_eq!(&heard, greeting);
            }
            assert_eq!(only_flow(&shared).outcome, "tunnelled");
            client.write_all(&says).await.unwrap();
            let mut got = vec![0; says.len()];
            if passes {
                timeout(Duration::from_secs(1), server.read_exact(&mut got)).await.expect("passed on").unwrap();
                assert_eq!(got, says);
                server.write_all(b"ok").await.unwrap();
                client.read_exact(&mut [0; 2]).await.unwrap();
                assert_eq!(only_flow(&shared).outcome, "tunnelled", "one flow");
            } else {
                timeout(Duration::from_secs(1), routed).await.expect("closed").unwrap().unwrap();
                assert_eq!(server.read(&mut got).await.unwrap_or(0), 0, "{says:?}");
                let flows = shared.sessions.lock().unwrap().get("default").unwrap().flows.list();
                assert_eq!(flows[0].outcome, "tunnelled-closed", "{flows:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_server_that_finishes_first_ends_the_phones_side_too() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut client, _, routed) = phone_to(backend.local_addr().unwrap(), TARGET);
        later(3.5).await;
        let (mut server, _) = timeout(Duration::from_secs(1), backend.accept()).await.expect("dialled").unwrap();
        server.write_all(b"the time").await.unwrap();
        drop(server);
        let mut heard = Vec::new();
        timeout(Duration::from_secs(1), client.read_to_end(&mut heard)).await.expect("ended").unwrap();
        assert_eq!(heard, b"the time");
        drop(client);
        timeout(Duration::from_secs(1), routed).await.expect("over").unwrap().unwrap();
    }

    #[tokio::test]
    async fn an_ordinary_host_that_is_slow_gets_every_byte() {
        let (hello, plain) = (tls_hello("other.example"), b"GET / HTTP/1.1\r\nHost: other.example\r\n\r\n".to_vec());
        for (sent, cut) in [(&hello, 0), (&hello, 20), (&plain, 0), (&plain, 20)] {
            for silence in [0.0, 3.5] {
                let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (mut client, shared, _) = phone_to(backend.local_addr().unwrap(), TARGET);
                later(silence).await;
                client.write_all(&sent[..cut]).await.unwrap();
                later(3.5).await;
                client.write_all(&sent[cut..]).await.unwrap();
                assert_eq!(received(&backend).await.as_ref(), Some(sent), "cut at {cut} after {silence} s");
                assert_eq!(only_flow(&shared).outcome, "tunnelled");
            }
        }
    }

    #[tokio::test]
    async fn plain_http_to_a_target_is_closed_and_says_why() {
        for sent in [
            &["POST /pay HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n"][..],
            &["POST /pay HT", "TP/1.1\r\nAccept: */*\r\nhOsT:", "  API.example.com.:80 \r\n\r\n"],
            &["POST http://api.example.com/pay HTTP/1.1\r\nHost: other.example\r\n\r\n"],
            &["PROPFIND /pay HTTP/1.0\r\nHost: api.example.com\r\n\r\n"],
            &["POST /pay?next=https://other.example/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n"],
            &["POST /go/https://other.example/x HTTP/1.1\r\nHost: api.example.com\r\n\r\n"],
            &["\r\npost /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n"],
            &["P0ST /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n"],
            &["POST /pay HTTP/1.1\r\nHost: other.example\r\nHost: api.example.com\r\n\r\n"],
            &["GET / HTTP/1.1\r\nHost: other.example\r\n\r\nPOST /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n"],
        ] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, shared, _) = phone_to(backend.local_addr().unwrap(), "version: 1\ntargets: [api.example.com]\n");
            for part in sent {
                client.write_all(part.as_bytes()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(timeout(Duration::from_millis(300), backend.accept()).await.is_err(), "{sent:?} went out unread");
            assert!(matches!(client.read(&mut [0; 16]).await, Ok(0) | Err(_)), "closed");
            let flow = only_flow(&shared);
            assert_eq!((flow.outcome.as_str(), flow.host.trim_end_matches('.')), ("refused", "api.example.com"));
            assert!(flow.reason.unwrap().contains("plain http"));
        }
    }

    #[tokio::test]
    async fn other_plain_connections_pass_whole_and_close_when_their_host_becomes_a_target() {
        for (sent, named) in [("GET / HTTP/1.1\r\nHost: other.example\r\n\r\nrest", "other.example"), ("GET /share?u=https://api.example.com/ HTTP/1.1\r\nHost: other.example\r\n\r\n", "other.example"), ("NICK someone\r\n", "127.0.0.1"), ("GET / HTTP/1.0\r\n\r\n", "127.0.0.1")] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, shared, routed) = phone_to(backend.local_addr().unwrap(), "version: 1\ntargets: [api.example.com]\n");
            client.write_all(sent.as_bytes()).await.unwrap();
            let (mut upstream, _) = timeout(Duration::from_secs(1), backend.accept()).await.expect("at once").unwrap();
            let mut got = vec![0; sent.len()];
            upstream.read_exact(&mut got).await.unwrap();
            assert_eq!(got, sent.as_bytes());
            assert_eq!(only_flow(&shared).host, named);
            let lane = crate::rules::parse(&format!("version: 1\ntargets: [{named}]\n")).unwrap();
            shared.sessions.lock().unwrap().create("lane", Default::default(), &lane, None, Instant::now()).unwrap();
            shared.retarget();
            timeout(Duration::from_secs(2), routed).await.expect("closed").unwrap().unwrap();
            assert_eq!(only_flow(&shared).outcome, "tunnelled-closed");
        }
    }

    #[tokio::test]
    async fn a_later_plain_request_that_names_a_target_never_gets_through() {
        let first = "POST /up HTTP/1.1\r\nHost: other.example\r\nContent-Length: 30\r\n\r\nsee https://api.example.com/ .";
        // Its target in one packet or cut anywhere, in a Host line or in the request line.
        for parts in [
            &["GET /2 HTTP/1.1\r\nHost: other.example\r\n\r\n", "POST /pay HTTP/1.1\r\nHost: api.example.com\r\n\r\n"][..],
            &["POST /pay HTTP/1.1\r\nAccept: */*\r\nHo", "st: api.exam", "ple.com\r", "\n\r\n"],
            &["POST http://api.exam", "ple.com/pay HTTP/1.1\r\nHost: other.example\r\n\r\n"],
        ] {
            let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, shared, routed) = phone_to(backend.local_addr().unwrap(), "version: 1\ntargets: [api.example.com]\n");
            client.write_all(first.as_bytes()).await.unwrap();
            let (mut upstream, _) = timeout(Duration::from_secs(1), backend.accept()).await.unwrap().unwrap();
            for part in parts {
                let _ = client.write_all(part.as_bytes()).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            timeout(Duration::from_secs(1), routed).await.expect("closed").unwrap().unwrap();
            let mut got = Vec::new();
            let _ = upstream.read_to_end(&mut got).await;
            let got = String::from_utf8(got).unwrap();
            assert!(got.starts_with(first), "the first went through whole: {got}");
            // What was cut mid-line had gone on before it said whose it is: no server acts on a head without its end.
            let whole: Vec<_> = got[first.len()..].rsplit("\r\n\r\n").skip(1).collect();
            assert!(whole.iter().all(|head| !head.contains("api.example.com")), "{parts:?}: a whole request arrived: {got}");
            let flows = shared.sessions.lock().unwrap().get("default").unwrap().flows.list();
            let seen: Vec<_> = flows.iter().map(|f| (f.host.as_str(), f.outcome.as_str(), f.reason.is_some())).collect();
            assert_eq!(seen, [("other.example", "tunnelled-closed", false), ("api.example.com", "refused", true)]);
        }
    }

    #[tokio::test]
    async fn an_unread_connection_is_closed_when_a_session_targets_its_host() {
        for (sent, target) in [
            (tls_hello("other.example"), "127.0.0.1"),
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), "127.0.0.1"),
            (tls_hello("other.example"), "other.example"),
        ] {
            check_tunnel_close(sent, target).await;
        }
    }

    async fn check_tunnel_close(sent: Vec<u8>, target: &str) {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = backend.local_addr().unwrap().port();
        let parse = |doc: &str| crate::rules::parse(doc).unwrap();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg tunnel test CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        let config = proxy::ProxyConfig { allow_private_tunnels: true, ..Default::default() };
        let shared = Arc::new(Shared::new(crate::sessions::Sessions::new(&parse("version: 1\n"), 1, Instant::now()).unwrap(), ca, config, scope.clone_weak()));
        let (mut client, phone_io) = tokio::io::duplex(64 * 1024);
        let phone = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("pixel".into()), port: None };
        let routed = tokio::spawn(route_stream(phone_io, "127.0.0.1:443".parse().unwrap(), shared.clone(), phone, Instant::now()));
        client.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).await.unwrap();
        client.write_all(&sent).await.unwrap();
        let (mut upstream, _) = backend.accept().await.unwrap();
        let mut got = vec![0; sent.len()];
        upstream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, sent, "passed on unread");
        shared.sessions.lock().unwrap().create("lane", Default::default(), &parse(&format!("version: 1\ntargets: [{target}]\n")), None, Instant::now()).unwrap();
        shared.retarget();
        tokio::time::timeout(Duration::from_secs(2), routed).await.expect("closed").unwrap().unwrap();
        let flows = shared.sessions.lock().unwrap().get("default").unwrap().flows.list();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].outcome, "tunnelled-closed");
    }

    #[tokio::test]
    async fn retarget_during_wireguard_dial_replays_the_hello_into_intercept() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = proxy::ProxyConfig { allow_private_tunnels: true, upstream_proxy: Some(listener.local_addr().unwrap().to_string()), ..Default::default() };
        let scope = rama::graceful::Scope::new();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg dial test CA").unwrap()).unwrap());
        let doc = crate::rules::parse("version: 1\n").unwrap();
        let shared = Arc::new(Shared::new(crate::sessions::Sessions::new(&doc, 1, Instant::now()).unwrap(), ca.clone(), config, scope.clone_weak()));
        let (client, phone_io) = tokio::io::duplex(64 * 1024);
        let phone = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("pixel".into()), port: None };
        tokio::spawn(route_stream(phone_io, "127.0.0.1:443".parse().unwrap(), shared.clone(), phone, Instant::now()));
        let hold = async {
            let (mut upstream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") { head.push(upstream.read_u8().await.unwrap()); }
            let lane = crate::rules::parse("version: 1\ntargets: [api.example.com]\n").unwrap();
            shared.sessions.lock().unwrap().create("lane", Default::default(), &lane, None, Instant::now()).unwrap();
            shared.retarget();
            let _ = upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            assert!(upstream.read_u8().await.is_err(), "ClientHello escaped");
        };
        let (tls, ()) = timeout(Duration::from_secs(5), async { tokio::join!(handshake(&ca, client), hold) }).await.unwrap();
        let mut tls = tls.unwrap();
        tls.write_all(b"POST /pay HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n").await.unwrap();
        let mut reply = [0; 12];
        tls.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"HTTP/1.1 403");
    }

    async fn handshake(ca: &crate::ca::Ca, client_io: tokio::io::DuplexStream) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        handshake_as(ca, client_io, "api.example.com").await
    }

    async fn handshake_as(ca: &crate::ca::Ca, client_io: tokio::io::DuplexStream, host: &'static str) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::io::DuplexStream>> {
        use tokio_rustls::rustls::{self, pki_types::ServerName};
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.cert_der().to_vec().into()).unwrap();
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tokio_rustls::TlsConnector::from(Arc::new(config)).connect(ServerName::try_from(host).unwrap(), client_io).await
    }

    /// A real TLS client whose bytes reach the router in 20-byte pieces, 10 ms apart, as a phone's split packets
    /// would: the handshake completes only if the router read the whole hello, found the name and decrypted.
    #[tokio::test]
    async fn a_target_whose_hello_arrives_in_pieces_is_still_decrypted() {
        let doc = crate::rules::parse("version: 1\ntargets: [api.example.com]\n").unwrap();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("wg split test CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        let shared = Arc::new(Shared::new(crate::sessions::Sessions::new(&doc, 1, Instant::now()).unwrap(), ca.clone(), proxy::ProxyConfig::default(), scope.clone_weak()));
        let (client_io, mut relay_a) = tokio::io::duplex(64 * 1024);
        let (mut relay_b, phone_io) = tokio::io::duplex(64 * 1024);
        // The relay: client -> phone side in small, spaced pieces; the other way straight through.
        tokio::spawn(async move {
            let (mut a_read, mut a_write) = tokio::io::split(&mut relay_a);
            let (mut b_read, mut b_write) = tokio::io::split(&mut relay_b);
            let up = async {
                let mut buf = [0u8; 20];
                loop {
                    match a_read.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if b_write.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            };
            let down = tokio::io::copy(&mut b_read, &mut a_write);
            let _ = tokio::join!(up, down);
        });
        let dst: SocketAddr = "203.0.113.5:443".parse().unwrap();
        let phone = Client { source: "10.66.0.2".parse().unwrap(), wireguard_peer: Some("pixel".into()), port: None };
        tokio::spawn(route_stream(phone_io, dst, shared.clone(), phone, Instant::now()));
        let handshake = handshake(&ca, client_io);
        let tls = tokio::time::timeout(Duration::from_secs(10), handshake).await.expect("in time");
        assert!(tls.is_ok(), "decrypted with a leaf for api.example.com: {:?}", tls.as_ref().err());
        assert_eq!(shared.open_connections(), 1, "a connected phone counts before any request");
    }

    #[tokio::test]
    async fn a_phones_dns_follows_the_mac_to_another_network() {
        let query = [&[7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4][..], b"long", &[4], b"test", &[0, 0, 1, 0, 1]].concat();
        let (home, office) = (UdpSocket::bind("127.0.0.1:0").await.unwrap(), UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let now = Arc::new(Mutex::new(home.local_addr().unwrap()));
        let (mut phone, io) = tokio::io::duplex(4096);
        let set = now.clone();
        tokio::spawn(dns(io, move || Some(*set.lock().unwrap()), shared("version: 1\n")));
        // Asked over the same socket all along, as a phone may.
        for (server, answer) in [(&home, 1), (&office, 2)] {
            *now.lock().unwrap() = server.local_addr().unwrap();
            phone.write_all(&query).await.unwrap();
            let mut got = [0; 512];
            let (n, from) = timeout(Duration::from_secs(5), server.recv_from(&mut got)).await.expect("the resolver of now is asked").unwrap();
            assert_eq!(got[..n], query);
            // Somebody else is quicker: only the one that was asked is heard.
            UdpSocket::bind("127.0.0.1:0").await.unwrap().send_to(&[66; 40], from).await.unwrap();
            server.send_to(&[answer; 40], from).await.unwrap();
            let n = timeout(Duration::from_secs(5), phone.read(&mut got)).await.expect("answered").unwrap();
            assert_eq!(got[..n], [answer; 40]);
        }
    }

    #[tokio::test]
    async fn a_long_dns_answer_is_asked_again_over_tcp_where_the_same_questions_are_ours() {
        let query = |kind: u8| [&[7, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4][..], b"long", &[4], b"test", &[0, 0, kind, 0, 1]].concat();
        let most = usize::from(MTU) - 28;
        assert_eq!(fits(&query(16), vec![1; most]).unwrap().len(), most);
        let cut = fits(&query(16), vec![1; most + 1]).unwrap();
        assert_eq!((&cut[..12], &cut[12..]), (&[7, 7, 0x83, 0x80, 0, 1, 0, 0, 0, 0, 0, 0][..], &query(16)[12..]), "truncated, and nothing else");

        let shared = shared("version: 1\n");
        let resolver = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (mut phone, io) = tokio::io::duplex(64 * 1024);
        tokio::spawn(dns_tcp(io, resolver.local_addr().unwrap(), shared.clone()));
        let ask = async |phone: &mut tokio::io::DuplexStream, kind: u8| {
            let q = query(kind);
            phone.write_all(&[&(q.len() as u16).to_be_bytes()[..], &q].concat()).await.unwrap();
            let mut a = vec![0; usize::from(phone.read_u16().await.unwrap())];
            phone.read_exact(&mut a).await.unwrap();
            a
        };
        for kind in [28, 64, 65] {
            assert_eq!(ask(&mut phone, kind).await, dns_own_answer(&query(kind)).unwrap());
        }
        assert!(timeout(Duration::from_millis(50), resolver.accept()).await.is_err(), "the resolver wasn't asked");
        let answers = async {
            let (mut sock, _) = resolver.accept().await.unwrap();
            for _ in 0..2 {
                let mut q = vec![0; usize::from(sock.read_u16().await.unwrap())];
                sock.read_exact(&mut q).await.unwrap();
                assert_eq!(q, query(16));
                sock.write_all(&[&3000u16.to_be_bytes()[..], &[9; 3000]].concat()).await.unwrap();
            }
            let mut q = vec![0; usize::from(sock.read_u16().await.unwrap())];
            sock.read_exact(&mut q).await.unwrap();
            let a = dns_address(&q, Ipv4Addr::new(203, 0, 113, 5), 200).unwrap();
            sock.write_all(&[&(a.len() as u16).to_be_bytes()[..], &a].concat()).await.unwrap();
        };
        let asks = async {
            for _ in 0..2 {
                assert_eq!(ask(&mut phone, 16).await, [9; 3000]);
            }
            assert_eq!(ask(&mut phone, 1).await, dns_address(&query(1), shared.names.address("long.test".into()), NAMES_KEPT).unwrap(), "ours here too");
        };
        timeout(Duration::from_secs(5), async { tokio::join!(answers, asks) }).await.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn dns_goes_to_a_server_that_windows_names() {
        let out = std::process::Command::new("powershell").args(["-NoProfile", "-Command", "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses"]).output().unwrap();
        let named: Vec<String> = String::from_utf8(out.stdout).unwrap().lines().map(|l| l.trim().to_string()).collect();
        let ours = format!("{:?}", resolver());
        assert!(named.iter().any(|ip| ours.contains(&format!("{ip}:53"))), "not one of the {} that Windows names", named.len()); // no address of the network in a log
    }

    #[test]
    fn dns_goes_to_this_machines_resolver() {
        let conf = "# macOS\nsearch lan\nnameserver fe80::1%en0\nnameserver 192.168.1.1\nnameserver 8.8.8.8\n";
        assert_eq!(dns_upstream(conf), "192.168.1.1:53".parse::<SocketAddr>().unwrap(), "the first one that parses (a scoped IPv6 address doesn't)");
        assert_eq!(dns_upstream("nameserver 2001:db8::53\n"), "[2001:db8::53]:53".parse::<SocketAddr>().unwrap());
        assert_eq!(dns_upstream(""), "1.1.1.1:53".parse::<SocketAddr>().unwrap(), "no resolv.conf: a public resolver");
    }
}
