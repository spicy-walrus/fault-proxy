//! Explicit-proxy mode: an HTTP CONNECT listener. Target hosts are decrypted (TLS terminated with a leaf from
//! the CA) and every request goes through the engine; other hosts are tunnelled unread, to public addresses only.

use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow};
use bytes::Bytes;
use futures_util::stream;
use rama::{Layer, Service};
use rama::error::{BoxError, CauseExt, extra::OpaqueError};
use rama::extensions::{Egress, Extension, Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::client::{EasyHttpWebClient, HttpConnectorLayer, HttpPooledConnectorConfig};
use rama::http::layer::remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer};
use rama::http::core::server::conn::{HeaderReadTimeout, IdleTimeout};
use rama::http::server::HttpServer;
use rama::http::{Body, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version, header};
use rama::layer::{HijackLayer, MapInputLayer};
use rama::matcher::match_fn;
use rama::service::service_fn;
use rama::net::client::pool::{PoolPartition, ReuseKey};
use rama::net::client::{ConnectRequest, ProxyRoute};
use rama::net::stream::layer::{BytesRWTracker, BytesRWTrackerHandle, OutgoingBytesTrackerLayer};
use rama::tls::client::{ServerVerifyMode, TlsClientConfig, TlsPoolId};
use rama::tls::rustls::dep::rustls::pki_types::CertificateDer;
use rama::tls::rustls::server::{RustlsServerConfigExt, TlsAcceptorLayer};
use rama::tls::server::TlsServerConfig;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::begun::Asked;
use crate::body::{Read, REWRITE_READ_LIMIT, pace, read_up_to, tee};
use crate::ca::Ca;
use crate::devices::{Hello, Visit};
use crate::engine::{self, Decision};
use crate::flows::{NewFlow, Reached};
use crate::sessions::{Client, HEADER, Sessions};
use crate::rules::{Action, Answer, Destination, Fail, FailKind, Forward, OnError, Respond, Rewrite, destination, secret_header};

const MAX_HEAD: usize = 16 * 1024;
const HEAD_WAIT: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 8 * 1024 * 1024;
/// How long an app may take to send a request's body.
const UPLOAD_LIMIT: Duration = Duration::from_secs(24 * 3600);
const UPSTREAM_ERROR: &str = r#"{"error":"upstream-error","by":"fault-proxy"}"#;

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Folder that `body_file` paths are relative to.
    pub rules_dir: PathBuf,
    /// Let tunnels reach loopback and private addresses. Off by default (DNS rebinding guard); tests turn it on.
    pub allow_private_tunnels: bool,
    /// How long a client may take over a whole request head, and how long a connection may stay open before its first one.
    pub head_wait: Duration,
    /// How long nothing may come of a request's body.
    pub upload_wait: Duration,
    /// How long nothing may move, in either direction, on a connection that is passed on unread, or on a phone's.
    pub silence: Duration,
    /// Verify upstream certificates. Only tests with a self-signed upstream turn this off.
    pub verify_upstream: bool,
    /// Address session listeners (`client.port`) bind to: the same as the main proxy.
    pub bind: std::net::IpAddr,
    /// Send forwarded requests and tunnels through this HTTP proxy (`host:port`), e.g. Proxyman.
    pub upstream_proxy: Option<String>,
    /// An extra CA (DER) to trust for upstream TLS: the upstream proxy's own CA when it decrypts too.
    pub upstream_ca: Option<Vec<u8>>,
    /// Where saved runs are kept.
    pub runs: crate::runs::Place,
    /// Who started the daemon (`--started-by`), as `/v1/health` reports it.
    pub started_by: String,
    /// The UDP port that phones reach over WireGuard, for its health.
    pub wireguard_port: Option<u16>,
    /// zesty-fault-proxy's own folder, where changes to this Mac are journaled.
    pub config_dir: PathBuf,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            rules_dir: PathBuf::from("."),
            allow_private_tunnels: false,
            head_wait: Duration::from_secs(60),
            // A phone whose line stopped for a minute may wait another before it sends again.
            upload_wait: Duration::from_secs(180),
            // A mail app may wait 29 minutes for new mail without a word (IMAP IDLE, RFC 2177).
            silence: Duration::from_secs(30 * 60),
            verify_upstream: true,
            bind: std::net::Ipv4Addr::LOCALHOST.into(),
            upstream_proxy: None,
            upstream_ca: None,
            runs: crate::runs::Place::usual(crate::client::home().unwrap_or_default()),
            started_by: "cli".into(),
            wireguard_port: None,
            config_dir: PathBuf::from("."),
        }
    }
}

type Upstream = rama::service::BoxService<Request, Response, OpaqueError>;

/// Everything the proxy and the control API share.
pub struct Shared {
    pub sessions: Mutex<Sessions>,
    pub ca: Arc<Ca>,
    pub config: ProxyConfig,
    pub scope: WeakScope,
    /// Each open proxy connection holds a clone from its first byte to its last, even after its session has ended.
    open: Arc<()>,
    upstream: Mutex<Option<Upstream>>,
    /// How many requests of an address are still sending their body, and whether the log has said that they were too many.
    uploads: Mutex<std::collections::HashMap<IpAddr, (usize, bool)>>,
    /// Told whenever a session may have a new target, for the tunnels that are open (`until_targeted`).
    retargeted: tokio::sync::watch::Sender<()>,
    /// The iOS Simulator's route.
    pub simulator: crate::simulator::Route,
    /// What each device's traffic has shown.
    pub devices: crate::devices::Seen,
    /// What agents show in zesty Studio.
    pub show: crate::show::Shown,
    /// The bad lines that are on.
    pub lines: crate::network::Lines,
    /// The addresses that phones have for hosts.
    pub names: crate::wireguard::Names,
}

impl Shared {
    /// Whether a tunnel may go to this address.
    fn may_reach(&self, ip: IpAddr) -> bool {
        self.config.allow_private_tunnels || is_public(ip) && !is_ours(ip)
    }

    pub fn new(sessions: Sessions, ca: Arc<Ca>, config: ProxyConfig, scope: WeakScope) -> Self {
        Self { sessions: Mutex::new(sessions), ca, config, scope, open: Arc::default(), upstream: Mutex::default(), uploads: Mutex::default(), retargeted: Default::default(), simulator: Default::default(), devices: Default::default(), show: Default::default(), names: Default::default(), lines: Default::default() }
    }

    /// Record a flow in the session instance it arrived under (None if that instance has gone).
    pub fn record(&self, instance: u64, flow: NewFlow, started: Instant) -> Option<u64> {
        self.sessions.lock().ok().and_then(|mut s| s.record(instance, flow, started))
    }

    /// A write held during a rule delay or connection setup is orphaned if its original session ended or was reset.
    pub fn ended_since(&self, instance: u64, started: Instant) -> bool {
        // A poisoned lock can't prove the session is still there: fail closed (the write is not sent).
        self.sessions.lock().map_or(true, |mut s| {
            let gone = s.by_instance_mut(instance).is_none_or(|s| s.engine.before_reset(started));
            if gone {
                s.orphaned += 1;
            }
            gone
        })
    }

    /// The session instance a client's request belongs to, fixed when it arrives (0 = default).
    pub fn pick(&self, client: &Client, header: Option<&str>) -> u64 {
        self.sessions.lock().map(|s| s.pick_instance(client, header)).unwrap_or(0)
    }

    /// Whether this client is the very phone that the session was made for. Another may name the session in a header, also another phone,
    /// and that one has a line of its own.
    pub fn own_phone(&self, client: &Client, instance: u64) -> bool {
        client.wireguard_peer.is_some() && self.sessions.lock().is_ok_and(|mut s| s.by_instance_mut(instance).is_some_and(|s| s.client.wireguard_peer == client.wireguard_peer))
    }

    /// Counts a proxy connection as open until the result is dropped.
    pub fn hold(&self) -> Arc<()> {
        self.open.clone()
    }

    /// Proxy connections open now, in any session or one that has ended.
    pub fn open_connections(&self) -> usize {
        Arc::strong_count(&self.open) - 1
    }

    /// Call after anything that can give a session a new target: a session created, or rules armed.
    pub fn retarget(&self) {
        self.retargeted.send_replace(());
    }

    /// Decrypt this host? Yes if any session targets it. After a crash that broke the sessions nobody can say any more what
    /// may pass unread: then every host is one, and its requests are refused.
    pub fn any_targets(&self, host: &str) -> bool {
        self.sessions.lock().map_or(true, |s| s.any_targets(host))
    }
}

/// The next connection. Running out of files, or a client gone too soon, is no reason to stop listening: a session's
/// port would refuse everything, and the daemon would take its write block with it.
pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    let mut said = false;
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(e) => {
                if !std::mem::replace(&mut said, true) {
                    crate::log::err(format!("can't take a connection, trying again: {e}"));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Accept connections.
pub async fn serve(listener: TcpListener, shared: Arc<Shared>) -> Result<()> {
    loop {
        let (sock, peer) = accept(&listener).await;
        let shared = shared.clone();
        let port = sock.local_addr().ok().map(|a| a.port());
        tokio::spawn(async move {
            let client = Client { source: peer.ip(), wireguard_peer: None, port };
            if let Err(e) = handle_connection(sock, client, shared).await {
                crate::log::err(format!("connection: {e:#}"));
            }
        });
    }
}

/// `CONNECT host:port …` → the target and how many bytes the request took.
pub fn parse_connect(head: &[u8]) -> Option<(String, u16, usize)> {
    if !head.starts_with(b"CONNECT ") {
        return None;
    }
    let end = head.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    let line = std::str::from_utf8(&head[..end]).ok()?.lines().next()?;
    let (host, port) = line.split_whitespace().nth(1)?.rsplit_once(':')?;
    Some((host.trim_matches(['[', ']']).to_ascii_lowercase(), port.parse().ok()?, end))
}

/// What a client sends up to the blank line (or MAX_HEAD). None: it left first, or took longer than HEAD_WAIT, so that
/// one which fell off the network doesn't hold a file for ever.
async fn request_head(io: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + HEAD_WAIT;
    let mut head = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() <= MAX_HEAD {
        match tokio::time::timeout_at(deadline, io.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => return Ok(None),
            Ok(n) => head.extend_from_slice(&buf[..n?]),
        }
    }
    Ok(Some(head))
}

async fn handle_connection(mut sock: TcpStream, client: Client, shared: Arc<Shared>) -> Result<()> {
    let _open = shared.hold();
    let visit = shared.devices.visit(&client);
    let started = Instant::now();
    let Some(head) = request_head(&mut sock).await? else { return Ok(()) };
    let Some((host, port, used)) = parse_connect(&head) else {
        if crate::ca_page::wants_ca(&head) {
            sock.write_all(&crate::ca_page::response(shared.ca.cert_der(), crate::ca_page::is_head(&head))).await?;
            return Ok(());
        }
        sock.write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-type: text/plain\r\ncontent-length: 39\r\nconnection: close\r\n\r\nzesty-fault-proxy accepts only CONNECT here\r\n").await?;
        return Ok(());
    };
    let leftover = head[used..].to_vec();
    sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
    Tunnel { host, connect: None, plain: false, port, started }.route(sock, leftover, None, shared, client, visit).await
}

/// Addresses a tunnel may reach: public unicast only (no loopback, private, link-local, CGNAT or multicast).
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (o[0] == 100 && (64..128).contains(&o[1])))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
                && embedded(s).is_none_or(|v4| is_public(IpAddr::V4(v4)))
        }
    }
}

/// The IPv4 address an IPv6 one stands for: mapped, compatible, translated (NAT64) or 6to4.
fn embedded(v6: [u16; 8]) -> Option<Ipv4Addr> {
    let (a, b) = match v6 {
        [0, 0, 0, 0, 0, 0 | 0xffff, a, b] | [0x64, 0xff9b, 0, 0, 0, 0, a, b] | [0x2002, a, b, ..] => (a, b),
        _ => return None,
    };
    Some(Ipv4Addr::from(u32::from(a) << 16 | u32::from(b)))
}

/// Whether an address is one of this machine's, public ones too. Nothing is sent: the system only picks the address that it
/// would send from, and to its own that is the same one.
fn is_ours(ip: IpAddr) -> bool {
    let any: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    std::net::UdpSocket::bind((any, 0)).and_then(|s| s.connect((ip, 9)).and_then(|()| s.local_addr())).is_ok_and(|a| a.ip() == ip)
}

/// Two hosts can be named, and each is watched: by the CONNECT or the address that a phone dialled, and in the TLS hello.
pub(crate) struct Tunnel {
    pub host: String,
    pub connect: Option<String>,
    /// It began with a plain HTTP request, which `host` is read from.
    pub plain: bool,
    pub port: u16,
    pub started: Instant,
}

impl Tunnel {
    async fn until_targeted(&self, shared: &Shared) -> String {
        let mut changed = shared.retargeted.subscribe(); // subscribe before checking
        loop {
            if let Some(name) = std::iter::once(&self.host).chain(&self.connect).find(|name| shared.any_targets(name)) {
                return name.clone();
            }
            let _ = changed.changed().await; // shared owns the sender throughout
        }
    }

    /// `dst`: where a phone's connection was going (WireGuard). Without one, only the CONNECT says whose it is.
    pub async fn route<S>(mut self, mut io: S, mut head: Vec<u8>, dst: Option<SocketAddr>, shared: Arc<Shared>, client: Client, visit: Visit) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Linger + Unpin + Send + 'static,
    {
        let session = shared.pick(&client, None);
        let phone = shared.own_phone(&client, session);
        let started = self.started;
        let mut relayed = None;
        let mut dialled = None;
        let moved = Mutex::new(tokio::time::Instant::now());
        // Where the app pointed. No name in a hello changes that. Over WireGuard an address that isn't one of ours was the app's own choice.
        let to = match dst {
            None => self.host.clone(),
            Some(dst) => self.connect.clone().unwrap_or_else(|| dst.ip().to_string()),
        };
        let tls = |head: &[u8]| head.first() == Some(&0x16);
        if dst.is_none() && tls(&head) {
            head = crate::sniff::read_head(&mut io, head).await?;
        }
        let target = loop {
            if dst.is_some() {
                self = self.named_by(&head);
            } else {
                // The CONNECT says where it goes, perhaps by address only. A target's name in the hello counts all the same.
                self.connect = crate::sniff::tls_sni(&head);
            }
            let flow = |outcome: &str| NewFlow {
                host: self.host.clone(), port: (self.port != 443).then_some(self.port), outcome: outcome.into(), phone, ..Default::default()
            };
            let record = |outcome: &str| shared.record(session, flow(outcome), started);
            let pass = || {
                visit.unread();
                record("tunnelled")
            };
            let refuse = |host: &str, reason: &str| {
                shared.record(session, NewFlow { host: host.into(), reason: Some(reason.into()), ..flow("refused") }, started);
            };
            const PLAIN: &str = "a target's plain http can't be faulted or write-blocked, so it is closed: use https";
            if (dst.is_some() || tls(&head)) && crate::sniff::half(&head) {
                refuse(&self.host, "only half of a TLS hello or a CONNECT came, which can't be read, so it is closed");
                break None;
            }
            if dst.is_some() && head.starts_with(b"CONNECT ") {
                // One that comes at once is followed before this. Here the connection to the server may already be open.
                refuse(&self.host, "a CONNECT that comes late, or inside another, isn't followed, so it is closed: try again");
                break None;
            }
            let mut watch = self.plain.then(crate::sniff::HostWatch::default);
            let mut named = None;
            let mut spoke = false;
            tokio::select! {
                biased;
                name = self.until_targeted(&shared) => {
                    // An ended session can leave a relay without a flow id. Never replay its bytes.
                    if relayed.is_some() {
                        break None;
                    }
                    if self.plain {
                        refuse(&self.host, PLAIN);
                        return Ok(());
                    }
                    break Some(name);
                }
                () = silent(&moved, shared.config.silence) => {
                    relayed.get_or_insert_with(pass);
                    crate::log::err(format!("connection to {}: closed, as nothing moved on it for {} minutes", self.host, shared.config.silence.as_secs() / 60));
                    return Ok(());
                }
                result = async {
                    if let Some(host) = watch.as_mut().and_then(|w| w.find(&head, |h| shared.any_targets(h))) {
                        named = Some(host);
                        return Ok(());
                    }
                    let mut upstream = match dialled.take() {
                        Some(upstream) => upstream,
                        None => match dial(&to, self.port, &shared).await {
                            Ok(upstream) => upstream,
                            Err(None) => {
                                record("upstream-error");
                                return Ok(());
                            }
                            Err(Some(reason)) => {
                                refuse(&self.host, reason);
                                return Ok(());
                            }
                        },
                    };
                    let mut server = Heard { io: &mut upstream, moved: &moved };
                    // CONNECT can arrive alone. Wait for either peer, including a server greeting.
                    if head.is_empty() {
                        first_bytes(&mut io, &mut head, &mut server, || { relayed.get_or_insert_with(pass); }).await?;
                        if (dst.is_some() || tls(&head)) && !head.is_empty() {
                            spoke = true;
                            dialled = Some(upstream);
                            return Ok(());
                        }
                    }
                    // A cancelled write_all could already have sent part of the hello. Track the first write.
                    let sent = if head.is_empty() { 0 } else { server.write(&head).await? };
                    relayed.get_or_insert_with(pass);
                    server.write_all(&head[sent..]).await?;
                    let mut io = Watched { io: &mut io, watch: watch.as_mut(), wanted: |h: &str| shared.any_targets(h), named: &mut named };
                    let _ = tokio::io::copy_bidirectional(&mut io, &mut server).await;
                    Ok(())
                } => match named {
                    Some(host) => {
                        refuse(&host, PLAIN);
                        break None;
                    }
                    None if !spoke => return result,
                    None => {}
                },
            }
            // The app spoke, after a silence: none of it has gone on, and it may name a target.
            head = crate::sniff::read_head(&mut io, head).await?;
        };
        if let Some(mut target) = target {
            // A CONNECT to an address that is a target. A target's name in the hello, which may come later, counts more: the server shows its certificate.
            if dst.is_none() && target == to && to.parse::<IpAddr>().is_ok() {
                let Ok(read) = tokio::time::timeout(shared.config.head_wait, crate::sniff::read_head(&mut io, head)).await else { return Ok(()) };
                head = read?;
                target = crate::sniff::tls_sni(&head).filter(|name| shared.any_targets(name)).unwrap_or(target);
            }
            // Read for the name in its hello, it still goes where the app pointed: to a staging server, perhaps, and never to the real one instead.
            let at = (to != target).then_some(to);
            // Named as a target itself, it is where a person wants it to go.
            if let Some(at) = at.as_ref().filter(|at| !shared.any_targets(at)) {
                let look_up = async |host: &str| tokio::net::lookup_host((host, self.port)).await.map(Iterator::collect::<Vec<_>>).unwrap_or_default();
                let mut there = look_up(at).await;
                let known = !there.is_empty();
                there.retain(|addr| !shared.may_reach(addr.ip()));
                // A private one that is the target's own, by a company's DNS, is reached as it is by the name.
                if !there.is_empty() {
                    let its_own = look_up(&target).await;
                    there.retain(|addr| !its_own.contains(addr));
                }
                if !known || !there.is_empty() {
                    let reason = format!("its TLS hello names {target}, but it goes to {at}, which isn't known or isn't a public address. If you mean that server, name {at} in the session's targets as well");
                    shared.record(session, NewFlow { host: self.host, reason: Some(reason), outcome: "refused".into(), phone, ..Default::default() }, started);
                    return Ok(());
                }
            }
            return intercept(PrefixedIo::new(io, head), target, self.port, at, shared, client, visit).await;
        }
        if let Some(Some(id)) = relayed && let Ok(mut sessions) = shared.sessions.lock() {
            sessions.finish(session, id, started, "tunnelled", "tunnelled-closed");
        }
        Ok(())
    }
}

/// A connection to `host`, resolved once. Only a checked address is dialled. An error is why it was refused, or None: nobody answered there.
async fn dial(host: &str, port: u16, shared: &Shared) -> Result<TcpStream, Option<&'static str>> {
    let mut failure = Some("no address is known for this name on this computer. Is it written as the app means it?");
    let mut there = tokio::net::lookup_host((host, port)).await.into_iter().flatten().peekable();
    while let Some(addr) = there.next() {
        if !shared.may_reach(addr.ip()) {
            failure = failure.and(Some("its address is private or this computer's own, and zesty connects there only for a host that it was told to read"));
            continue;
        }
        failure = None;
        let through = shared.config.upstream_proxy.as_deref();
        let reached = if there.peek().is_some() { crate::upstream::dial_one_of_several(through, addr).await } else { crate::upstream::dial(through, addr).await };
        if let Ok(upstream) = reached { return Ok(upstream) }
    }
    Err(failure)
}

/// Reads the client's first bytes onto `head` (none: it has finished). A server that speaks before is heard, and `heard` told.
async fn first_bytes(io: &mut (impl AsyncRead + AsyncWrite + Unpin), head: &mut Vec<u8>, upstream: &mut (impl AsyncRead + Unpin), mut heard: impl FnMut()) -> std::io::Result<()> {
    let mut buf = [0; 8 * 1024];
    let mut open = true;
    loop {
        tokio::select! {
            n = io.read_buf(head) => return n.map(drop),
            n = upstream.read(&mut buf), if open => {
                let n = n?;
                heard();
                open = n > 0;
                if open { io.write_all(&buf[..n]).await? } else { io.shutdown().await? }
            }
        }
    }
}

/// Waits for `time`, and not at all for none: a sleep of 0 lasts until the clock's next tick, a millisecond or more.
async fn pause(time: Duration) {
    if !time.is_zero() {
        tokio::time::sleep(time).await;
    }
}

/// Waits until nothing has `moved` for `limit`.
pub(crate) async fn silent(moved: &Mutex<tokio::time::Instant>, limit: Duration) {
    loop {
        let until = *moved.lock().unwrap_or_else(std::sync::PoisonError::into_inner) + limit;
        if until <= tokio::time::Instant::now() {
            return;
        }
        tokio::time::sleep_until(until).await;
    }
}

/// The server's side of a connection being passed on. All of it goes through here, both ways, so this notes when something last `moved`.
struct Heard<'a, S> {
    io: &'a mut S,
    moved: &'a Mutex<tokio::time::Instant>,
}

impl<S> Heard<'_, S> {
    fn note<T>(&self, done: Poll<T>) -> Poll<T> {
        if done.is_ready() {
            *self.moved.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = tokio::time::Instant::now();
        }
        done
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Heard<'_, S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let done = Pin::new(&mut *self.io).poll_read(cx, buf);
        self.note(done)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Heard<'_, S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let done = Pin::new(&mut *self.io).poll_write(cx, buf);
        self.note(done)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

/// A plain connection being passed on: it breaks off before the line that names a target, so no server gets that request.
struct Watched<'a, S, F> {
    io: &'a mut S,
    watch: Option<&'a mut crate::sniff::HostWatch>,
    wanted: F,
    named: &'a mut Option<String>,
}

impl<S: AsyncRead + Unpin, F: Fn(&str) -> bool + Unpin> AsyncRead for Watched<'_, S, F> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        std::task::ready!(Pin::new(&mut *this.io).poll_read(cx, buf))?;
        if let Some(watch) = &mut this.watch
            && let Some(host) = watch.find(&buf.filled()[before..], &this.wanted)
        {
            *this.named = Some(host);
            buf.set_filled(before);
            return Poll::Ready(Err(std::io::ErrorKind::ConnectionAborted.into()));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin, F: Unpin> AsyncWrite for Watched<'_, S, F> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.get_mut().io).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().io).poll_shutdown(cx)
    }
}

/// A client that refuses our certificate after the handshake leaves at once. One that stayed this long, and leaves without an
/// alert, only never used the connection.
const UNUSED: Duration = Duration::from_secs(5);

/// Counts what the client sends once the TLS handshake is over, and notes when that was.
struct Shaken<S> {
    http: S,
    sent: Arc<OnceLock<(BytesRWTrackerHandle, Instant)>>,
}

impl<S: Service<BytesRWTracker<IO>>, IO: ExtensionsRef + Send + 'static> Service<IO> for Shaken<S> {
    type Output = S::Output;
    type Error = S::Error;

    fn serve(&self, io: IO) -> impl Future<Output = Result<Self::Output, Self::Error>> + Send + '_ {
        let io = BytesRWTracker::new(io);
        let _ = self.sent.set((io.handle(), Instant::now()));
        self.http.serve(io)
    }
}

/// `at`: the host or address that its requests go to, if not `host`. The server's certificate is still checked for `host`.
pub async fn intercept<S>(io: PrefixedIo<S>, host: String, port: u16, at: Option<String>, shared: Arc<Shared>, client: Client, visit: Visit) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Linger + Unpin + Send + 'static,
{
    let abort = io.abort.clone();
    let visit = Arc::new(visit);
    let (hello, sent) = (Arc::new(AtomicBool::new(false)), Arc::new(OnceLock::new()));
    let asked = Arc::new(AtomicBool::new(false));
    let resolver = Arc::new(Hello { ca: shared.ca.clone(), host: host.clone(), came: hello.clone() });
    let tls = TlsServerConfig::new().with_alpn_http_auto().with_modify_rustls_config(move |mut config| {
        config.cert_resolver = resolver.clone();
        Ok(config)
    });
    let handler = {
        let (shared, visit, host, asked) = (shared.clone(), visit.clone(), host.clone(), asked.clone());
        service_fn(move |req: Request| {
            visit.decrypted(&host);
            asked.store(true, Ordering::Relaxed);
            let (host, at, shared, abort, client) = (host.clone(), at.clone(), shared.clone(), abort.clone(), client.clone());
            let page = req.headers().get(header::ORIGIN).cloned();
            let under_way = visit.asks();
            async move {
                match handle(req, host, port, at, shared, (client, under_way), abort.clone()).await {
                    Ok(mut resp) => {
                        if let Some(page) = page.filter(|_| resp.extensions().contains::<Ours>()) {
                            readable_by(page, resp.headers_mut());
                        }
                        Ok::<_, Infallible>(resp)
                    }
                    Err(e) => {
                        // Drop the connection: the wrapper refuses the response bytes, so the client gets nothing.
                        let reset = e.downcast_ref::<DropConnection>().is_some_and(|d| d.reset);
                        abort.store(if reset { ABORT_RESET } else { ABORT_CLOSE }, Ordering::SeqCst);
                        if !e.is::<DropConnection>() {
                            // No error of Rama's is known to get here, so no test holds this cut.
                            crate::log::err(format!("request failed, dropping connection: {}", cause_only(&e)));
                        }
                        Ok(Response::new(Body::empty()))
                    }
                }
            }
        })
    };
    // Rama's own 10 seconds cost a phone its upload when the line stopped for a while just then. After a request a
    // connection may rest for 90 seconds, as Rama has it.
    let wait = shared.config.head_wait;
    let head = HeaderReadTimeout { grace: wait, min_rate: 0, ceiling: wait };
    let idle = IdleTimeout { first_request: wait, ..IdleTimeout::DEFAULT };
    let mut http = HttpServer::auto(shared.scope.clone());
    http.http1_mut().set_header_read_timeout(head).set_idle_timeout(idle);
    http.h2_mut().set_header_read_timeout(head).set_idle_timeout(idle);
    let http = http
        .service((RemoveRequestHeaderLayer::hop_by_hop(), RemoveResponseHeaderLayer::hop_by_hop()).into_layer(handler));
    let http = Shaken { http, sent: sent.clone() };
    let acceptor = TlsAcceptorLayer::new(tls).into_layer(http);
    let mut served = std::pin::pin!(acceptor.serve(io));
    let served = match tokio::time::timeout(wait, &mut served).await {
        Ok(served) => served,
        Err(_) if sent.get().is_none() => {
            crate::log::err(format!("connection to {host}: closed, as its TLS handshake wasn't done in {} seconds", wait.as_secs()));
            return Ok(());
        }
        Err(_) => served.await,
    };
    // A client can also refuse the certificate once the handshake is over (OkHttp's pins, newer curl): it leaves unheard.
    // No error, so no line in the log: a browser's spare connections end like this too.
    if served.is_ok() && let Some(line) = sent.get().and_then(|(_, since)| let_go(&host, asked.load(Ordering::Relaxed), since.elapsed(), wait)) {
        crate::log::err(line);
    }
    let alert = served.as_ref().err().and_then(|e| crate::devices::alert(&**e));
    if hello.load(Ordering::Relaxed) && sent.get().is_none_or(|(sent, since)| sent.read() == 0 && (alert.is_some() || since.elapsed() < UNUSED)) {
        visit.handshake_failed(&host, alert);
    }
    served.map_err(|e| anyhow!("{}", cause_only(&e)))
}

/// What went wrong, for the log. Rama puts what it adds to an error behind a ` | `, a request's whole address among it.
fn cause_only(e: &BoxError) -> String {
    let said = e.to_string();
    said.split_once(" | ").map_or(said.as_str(), |(what, _)| what).to_string()
}

/// What to say of a connection that ended: nothing, unless we closed it because no request came (`asked`). Rama reports only a head cut
/// in the middle, and what came of a request may be half a TLS record, which nobody could read.
fn let_go(host: &str, asked: bool, open_for: Duration, wait: Duration) -> Option<String> {
    (!asked && open_for >= wait).then(|| format!("connection to {host}: closed, as no whole request came in {} seconds", wait.as_secs()))
}

/// Marks an answer made here on purpose. Not the 502 for a server that can't be reached: a page sees a network error then.
#[derive(Debug)]
struct Ours;
impl Extension for Ours {}

fn our_response(body: impl Into<Body>) -> Response {
    let resp = Response::new(body.into());
    resp.extensions().insert(Ours);
    resp
}

/// Lets a web page of another address read our answer, as it could read the server's. The browser would report a network
/// error instead. With cookies it takes no `*`. A rule that names an origin itself is left alone.
fn readable_by(page: HeaderValue, headers: &mut HeaderMap) {
    if !headers.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, page);
        headers.entry(header::ACCESS_CONTROL_ALLOW_CREDENTIALS).or_insert(HeaderValue::from_static("true"));
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
    }
}

fn json_response(status: StatusCode, body: &str) -> Response {
    as_json(status, our_response(body.to_string()))
}

fn as_json(status: StatusCode, mut resp: Response) -> Response {
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

/// The most requests of one address that may be sending their body at a time. Each can hold up to `MAX_BODY` in memory.
const MAX_UPLOADS: usize = 256;
const TOO_MANY: &str = "256 requests from this address are still sending their body, the most zesty-fault-proxy holds.";

/// A request that is still sending its body, counted until this is dropped.
struct Upload<'a> {
    shared: &'a Shared,
    from: IpAddr,
}

impl<'a> Upload<'a> {
    /// None: there are too many already.
    fn begin(shared: &'a Shared, from: IpAddr) -> Option<Self> {
        let mut uploads = shared.uploads.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (count, told) = uploads.entry(from).or_default();
        if *count >= MAX_UPLOADS {
            if !std::mem::replace(told, true) {
                crate::log::err(format!("{from}: {MAX_UPLOADS} requests are still sending their body, so more get a 503 until one is done"));
            }
            return None;
        }
        *count += 1;
        Some(Self { shared, from })
    }
}

impl Drop for Upload<'_> {
    fn drop(&mut self) {
        let mut uploads = self.shared.uploads.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((count, _)) = uploads.get_mut(&self.from) {
            *count -= 1;
            if *count == 0 {
                uploads.remove(&self.from);
            }
        }
    }
}

const TOO_BIG: &str = "The request's body is over 8 MB, the most zesty-fault-proxy reads.";

/// What every refusal says first; then why, and last how to allow it. Who reads only the beginning, a person or an agent, must not learn there how to lift the block.
const NOT_SENT: &str = "It was not sent anywhere.";

/// The same for the app, whose reader may not know that anything stands between it and the server.
const STOPPED: &str = "It was not sent anywhere. zesty-fault-proxy, between the app and the server, stopped it.";

/// Refuses a request that no rule gets to judge. It counts all the same: the app did send it.
fn turn_away(shared: &Shared, (session, phone): (u64, bool), req: engine::Request<'_>, port: u16, started: Instant, status: StatusCode, why: &str) -> Response {
    if let Ok(mut sessions) = shared.sessions.lock()
        && let Some(s) = sessions.by_instance_mut(session).filter(|s| s.engine.is_target(req.host))
    {
        s.engine.note(&req, started);
    }
    shared.record(session, NewFlow {
        host: req.host.into(),
        port: (port != 443).then_some(port),
        method: Some(req.method.into()),
        path: Some(req.path.into()),
        status: Some(status.as_u16()),
        outcome: "blocked".into(),
        reason: Some(format!("{NOT_SENT} {why}")),
        phone,
        ..Default::default()
    }, started);
    json_response(status, &serde_json::json!({"error": "blocked-by-fault-proxy", "reason": format!("{STOPPED} {why}")}).to_string())
}

/// The HTTP handler for decrypted requests. An `Err` closes the connection without a response (`close`, `reset`).
async fn handle(req: Request, host: String, port: u16, at: Option<String>, shared: Arc<Shared>, (client, under_way): (Client, Option<Asked>), abort: Arc<AtomicU8>) -> Result<Response, BoxError> {
    let started = Instant::now();
    let upgrade = rama::http::utils::request_signals_upgrade(&req);
    // The rules know a WebSocket's opening by a method of its own. What goes on to the server stays the `GET` it is.
    let socket = upgrade && req.method().as_str() == "GET" && is_websocket(req.headers());
    // A request that calls itself by that name is none, and stays a write: it gets one that no request can have.
    let method = match req.method().as_str() {
        _ if socket => engine::WEBSOCKET.to_owned(),
        m if m.eq_ignore_ascii_case(engine::WEBSOCKET) => format!("{m}?"),
        m => m.to_owned(),
    };
    let target = req.uri().request_target().into_owned();
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (target.clone(), None),
    };
    // HTTP/2 names its host in the URI: added as the header it stands for.
    let headers: Vec<(String, String)> = (req.headers().iter().map(|(k, v)| (k.as_str().to_ascii_lowercase(), String::from_utf8_lossy(v.as_bytes()).into_owned())))
        .chain(req.uri().host().map(|h| ("host".into(), h.to_string())))
        .collect();
    let app_side = socket.then(|| rama::http::io::upgrade::handle_upgrade(&req));
    let (mut parts, body) = req.into_parts();
    if socket {
        parts.headers.remove("sec-websocket-extensions"); // the relay reads messages as they are, so none may be packed
    }
    let header = parts.headers.remove(HEADER).and_then(|v| v.to_str().ok().map(str::to_string)); // ours: never forwarded
    let session = shared.pick(&client, header.as_deref());
    let phone = shared.own_phone(&client, session);
    let barred = shared.sessions.lock().ok().and_then(|s| s.barred(&client, header.as_deref()));
    // On one's own computer the limit would protect from nobody, and refuse a request of somebody's parallel tests.
    let upload = if rama::http::StreamingBody::is_end_stream(&body) || is_ours(client.source) {
        None
    } else {
        let upload = Upload::begin(&shared, client.source);
        if upload.is_none() {
            return Ok(turn_away(&shared, (session, phone), engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, body: None, body_len: 0 }, port, started, StatusCode::SERVICE_UNAVAILABLE, TOO_MANY));
        }
        upload
    };
    // An app that leaves before all of it is here ends this, over HTTP/2 without a word.
    let mut uploading = Unanswered {
        flow: Some(NewFlow { host: host.clone(), port: (port != 443).then_some(port), method: Some(method.clone()), path: Some(path.clone()), outcome: "abandoned".into(), phone, ..Default::default() }),
        before: false, after: false, progress: Arc::default(), abort: abort.clone(), shared: shared.clone(), session, started,
    };
    let quiet = shared.config.upload_wait;
    let read = read_up_to(body, MAX_BODY, UPLOAD_LIMIT, quiet).await;
    drop(upload);
    if read.rest.is_some() && read.data.len() <= MAX_BODY {
        return Err(anyhow!("nothing came of an upload to {host} for {} seconds", quiet.as_secs()).into());
    }
    if read.rest.is_some() || read.whole {
        uploading.flow = None;
    }
    if read.rest.is_some() {
        return Ok(turn_away(&shared, (session, phone), engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, body: None, body_len: read.data.len() }, port, started, StatusCode::PAYLOAD_TOO_LARGE, TOO_BIG));
    }
    if !read.whole {
        return Err(anyhow!("the app broke off its upload").into());
    }
    let bytes = read.data;
    let json: Option<Value> = serde_json::from_slice(&bytes).ok();
    if let Some(why) = barred {
        return Ok(turn_away(&shared, (session, phone), engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, body: json.as_ref(), body_len: bytes.len() }, port, started, StatusCode::FORBIDDEN, &why));
    }
    let write = engine::writes(&engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, ..Default::default() });
    // A refused write has no flow to record once its session, or its run, is over.
    let over_reply = |what: &str| json_response(StatusCode::FORBIDDEN, &format!(r#"{{"error":"blocked-by-fault-proxy","reason":"{STOPPED} The session {what} while it waited."}}"#));
    let ended_reply = || over_reply("ended or was reset");

    let (decision, no_cache, capture) = {
        let mut sessions = shared.sessions.lock().map_err(|_| anyhow!("sessions lock poisoned"))?;
        let req = engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, body: json.as_ref(), body_len: bytes.len() };
        let judged = match sessions.by_instance_mut(session) {
            // Reset while this request was arriving: it must not use up a fault of the new run, nor pass without one.
            Some(s) if s.engine.before_reset(started) => {
                if write {
                    return Ok(over_reply("was reset"));
                }
                (Decision::Forward, false, None)
            }
            Some(s) if s.engine.is_target(&host) => (s.engine.decide(&req, started), s.no_cache, s.capturing_since()),
            // Decrypted because another session targets this host: this one's rules don't apply, but the write block
            // does. A device whose own session has ended lands here while other tests still run.
            Some(s) if s.engine.may_send(&req) => (s.engine.unjudged(&req), false, s.capturing_since()),
            Some(_) => (Decision::Blocked, false, None),
            // The session ended (or was replaced) while this request was arriving: never send a write on without the
            // policy it came in under, and never judge it by another session's rules.
            None if write => (Decision::Blocked, false, None),
            None => (Decision::Forward, false, None),
        };
        if let Some(s) = sessions.by_instance_mut(session).filter(|s| !s.engine.before_reset(started)) {
            let rule = match &judged.0 {
                Decision::Rule { rule_id, .. } => Some(rule_id.clone()),
                _ => None,
            };
            s.flows.begin(crate::flows::Waiting { method: method.clone(), host: host.clone(), path: path.clone(), rule, waiting_ms: 0 }, started);
        }
        judged
    };
    let connection = under_way.as_ref().map(Asked::connection);
    drop(under_way);
    if no_cache {
        crate::nocache::request(&method, &mut parts.headers);
    }
    // A HEAD has no body to work on. A range is part of the file as it was first sent: the app would join two different ones.
    let head = method == "HEAD";
    let whole = !head && !parts.headers.contains_key(header::RANGE);
    let plain = whole && matches!(&decision, Decision::Rule { action, .. } if works_on_text(action));
    // Capture keeps the API's own answers, late ones too. Not at a set speed: a copy needs an answer that isn't compressed, and
    // that is a longer one.
    let copied = capture.is_some() && match &decision {
        Decision::Forward | Decision::Rule { action: Action::Pass(_), .. } => true,
        Decision::Rule { action: Action::Throttle(t), .. } => t.down_kbps.is_none(),
        Decision::Rule { action: Action::Forward(fw), .. } => fw.rewrite.is_none() && fw.to.is_none(),
        _ => false,
    };
    if plain || whole && copied {
        parts.headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("identity"));
    }
    if let Decision::Rule { from_flow: true, .. } = &decision {
        crate::nocache::revalidate(&method, &mut parts.headers);
    }
    let arm = match &decision {
        Decision::Rule { arm, .. } | Decision::NotAllowedThere { arm, .. } => Some(*arm),
        _ => None,
    };
    // The server a rule sends this request to instead of the real one.
    let to = match &decision {
        Decision::Rule { action: Action::Forward(Forward { to: Some(to), .. }), .. } => Some(destination(to).map_err(anyhow::Error::msg)?),
        _ => None,
    };
    let real = Destination { https: true, host: host.clone(), port }.to_string();
    let flow = |status: Option<u16>, outcome: &str, rule: Option<&str>| NewFlow {
        arm,
        host: host.clone(),
        port: (port != 443).then_some(port),
        method: Some(method.clone()),
        path: Some(path.clone()),
        status,
        outcome: outcome.into(),
        rule: rule.map(str::to_string),
        to: to.as_ref().map(ToString::to_string),
        delayed: false,
        phone,
        to_allow: None,
        write_refused: false,
        reason: (upgrade && matches!(outcome, "forwarded" | "rerouted" | "upstream-error") && (socket == (outcome == "upstream-error")) && (socket || status == Some(101))).then(|| if socket {
            "a WebSocket: zesty-fault-proxy opens one over HTTP/1.1 only, and the server gave no answer to that".into()
        } else {
            "an upgrade to something other than a WebSocket: zesty-fault-proxy doesn't carry it, so the app and the server get nothing more".into()
        }),
        reached: None,
    };
    let progress = Arc::new(Progress::default());
    let (rule, before, after) = match &decision {
        Decision::Rule { rule_id, action, .. } => {
            let (before, after) = match action {
                Action::Respond(_) | Action::Fail(Fail { kind: FailKind::Hang, .. }) => (true, false),
                Action::Throttle(t) => (t.latency_ms > 0 || t.up_kbps.is_some(), false),
                Action::Forward(fw) => (fw.delay_ms > 0, fw.response_delay_ms > 0),
                _ => (false, false),
            };
            (Some(rule_id.as_str()), before, after)
        }
        _ => (None, false, false),
    };
    let mut unanswered = Unanswered { flow: Some(flow(None, "abandoned", rule)), before, after, progress: progress.clone(), abort, shared: shared.clone(), session, started };
    // Records the API's answer, and keeps a copy of it where it is one to keep.
    let record = |resp: Response, flow: NewFlow| -> Response {
        if !copied || !crate::capture::worth_buffering(resp.headers()) {
            shared.record(session, flow, started);
            return resp;
        }
        let status = resp.status().as_u16();
        // Capture on: the body streams on unchanged while a copy of at most MAX_BODY_BYTES is kept; a
        // complete JSON copy is redacted (with the keys current then) and stored in this flow's instance.
        let (parts, body) = resp.into_parts();
        let Some(id) = shared.record(session, flow, started) else {
            return Response::from_parts(parts, body);
        };
        let (shared, host, method, path) = (shared.clone(), host.clone(), method.clone(), path.clone());
        let store = move |bytes: Bytes| {
            // Keys read under the lock, redaction done outside it (every proxied request needs that lock).
            let keys = shared.sessions.lock().ok().and_then(|mut s| Some(s.by_instance_mut(session)?.redact.clone()));
            let Some(keys) = keys else { return };
            let Some(first) = crate::capture::redact_json(&bytes, &keys) else { return };
            if let Ok(mut s) = shared.sessions.lock()
                && let Some(s) = s.by_instance_mut(session)
                && s.capturing_since() == capture // turned off meanwhile, if only for a moment: nothing from before is kept
                && s.flows.get(id).is_some()
            {
                // Keys added while this ran (a scenario armed): redact again with them, rarely, under the lock.
                let (json, redacted) = if s.redact == keys { Some(first) } else { crate::capture::redact_json(&bytes, &s.redact) }.unwrap_or_default();
                s.captures.push(crate::capture::Captured { flow: id, host, method, path, status, body: json, redacted });
            }
        };
        let expected = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse().ok());
        Response::from_parts(parts, tee(body, crate::capture::MAX_BODY_BYTES, expected, store))
    };
    let upstream_error = |e: BoxError, rule: Option<&str>| -> Result<Response, BoxError> {
        if write && e.has_cause::<EndedWrite>() {
            return Ok(ended_reply());
        }
        shared.record(session, flow(Some(502), "upstream-error", rule), started);
        crate::log::err(format!("upstream {method} {host}{}: {}", to.as_ref().map(|to| format!(" (sent to {to})")).unwrap_or_default(), cause_only(&e))); // never the path: it can carry account ids
        Ok(as_json(StatusCode::BAD_GATEWAY, Response::new(Body::from(UPSTREAM_ERROR))))
    };
    let reusable = (!upgrade && !write && matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")).then_some(session);
    let forward = async |reuse: Option<u64>| -> Result<Response, BoxError> {
        let _passed = connection.as_ref().map(|c| c.passes());
        let client = upstream_client(&shared)?;
        let mut head = parts.clone();
        head.uri = format!("{}{target}", to.as_ref().map_or(real.clone(), ToString::to_string)).parse().map_err(|e| anyhow!("upstream uri: {e}"))?;
        if let Some(to) = &to {
            address_to(to, shared.config.upstream_proxy.as_deref(), &mut head)?;
        }
        // Downstream ConnectionClose is hop-local. Upgrades need the protocol metadata.
        if !upgrade { head.extensions = Extensions::default(); }
        if let Some(at) = at.as_ref().filter(|_| to.is_none()) {
            head.extensions.insert(rama::net::client::ConnectorTarget::Authority(rama::net::address::HostWithPort { host: at.parse()?, port }));
        }
        if let Some(proxy) = &shared.config.upstream_proxy {
            head.extensions.insert(ProxyRoute::Proxy(format!("http://{proxy}").parse()?));
        }
        let request = |pool| {
            let mut next = head.clone();
            next.extensions = head.extensions.fork();
            set_reuse(&next.extensions, next.version, pool);
            Request::from_parts(next, Body::from(bytes.clone()))
        };
        let req = request(reuse);
        if socket {
            req.extensions().insert(rama::net::http::TargetHttpVersion(Version::HTTP_11));
        }
        if write {
            req.extensions().insert(WriteSession(session, started));
        }
        req.extensions().insert_arc(progress.clone());
        let probe = reuse.filter(|_| bytes.is_empty()).map(|_| req.extensions().insert_arc(Arc::<Attempt>::default()));
        let result = client.serve(req).await;
        let result = if probe.is_some_and(|p| p.retry(&result)) { client.serve(request(None)).await } else { result };
        if result.is_err() && shared.config.upstream_proxy.is_some() {
            // Rama remembers a proxy it couldn't reach for a minute, and refuses it: a new client asks again.
            shared.upstream.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
        let mut resp = result.map_err(OpaqueError::into_box_error)?;
        progress.0.store(ANSWERED, Ordering::Relaxed);
        if resp.status() == StatusCode::SWITCHING_PROTOCOLS && !parts.headers.contains_key(header::UPGRADE) {
            return Err(anyhow!("it switched to another protocol, which nobody asked for").into()); // the app would get a 502 for it anyway
        }
        // "I also speak HTTP/3": the app would remember that for a day or more, and HTTP/3 goes past an HTTP proxy. (The
        // HTTP/2 frame that says the same never gets here: Rama's client drops it unless an observer asks for it.)
        resp.headers_mut().remove(header::ALT_SVC);
        Ok(resp)
    };

    let result: Result<Response, BoxError> = async {
    // The one way for a WebSocket: every decision that sends its opening on ends here, whatever else its rule would do to an answer.
    if let Some(app_side) = app_side && let Some(way) = way(&decision) {
        pause(way.before).await;
        let mut resp = match forward(None).await {
            Ok(resp) => resp,
            Err(e) => return upstream_error(e, way.rule),
        };
        pause(way.after).await;
        if let Some(to) = &to {
            name_real_host(resp.headers_mut(), to, &real);
        }
        // Browsers can set no header of a WebSocket but this one, so some apps put their token there, and some servers need it.
        let along = to.as_ref().filter(|to| !to.is_loopback() && parts.headers.contains_key(header::SEC_WEBSOCKET_PROTOCOL)).map(|to| format!("its Sec-WebSocket-Protocol went along to {to}: some apps put a token there"));
        let row = |status: StatusCode, outcome: &str, why: Option<&str>| {
            let flow = flow(Some(status.as_u16()), outcome, way.rule);
            let why: Vec<&str> = why.into_iter().chain(along.as_deref()).collect();
            NewFlow { delayed: !(way.before + way.after).is_zero(), reason: if why.is_empty() { flow.reason } else { Some(why.join("; ")) }, ..flow }
        };
        if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
            shared.record(session, row(resp.status(), if to.is_some() { "rerouted" } else { "forwarded" }, way.unlike), started);
            return Ok(resp);
        }
        let packed = resp.headers().contains_key("sec-websocket-extensions");
        if packed || !is_websocket(resp.headers()) {
            let why = if packed { "a WebSocket: the server chose an extension that nobody offered, so its messages couldn't be read" } else { "a WebSocket: the server switched to something else" };
            shared.record(session, row(StatusCode::BAD_GATEWAY, "upstream-error", Some(why)), started);
            return Ok(as_json(StatusCode::BAD_GATEWAY, Response::new(Body::from(UPSTREAM_ERROR))));
        }
        let server_side = rama::http::io::upgrade::handle_upgrade(&resp);
        let opening = crate::carry::Opening {
            shared: shared.clone(), session, started, host: host.clone(), path: path.clone(), headers: headers.clone(),
            to: to.clone().unwrap_or_else(|| Destination { https: true, host: host.clone(), port }), rerouted: to.is_some(),
            cut: way.cut.zip(arm).map(|(f, arm)| crate::carry::Cut { arm, after: Duration::from_millis(f.after_ms.unwrap_or(0)), code: f.code }),
        };
        let Some(socket) = opening.open(row(resp.status(), crate::carry::OPEN, way.unlike)) else {
            return Ok(json_response(StatusCode::FORBIDDEN, r#"{"error":"blocked-by-fault-proxy","reason":"The session ended or was reset while this WebSocket opened. The opening reached the server, and nothing was sent over it."}"#));
        };
        let carried = socket.carry(app_side, server_side);
        match connection.clone() {
            Some(open) => drop(tokio::spawn(crate::begun::stepped(open, carried))),
            None => drop(tokio::spawn(carried)),
        }
        return Ok(resp);
    }
    let as_sent = engine::Request { host: &host, method: &method, path: &path, query: query.as_deref(), headers: &headers, ..Default::default() };
    let named: String = engine::writes_named(&as_sent).iter().map(|(place, m)| format!(" Its {place} names {m}, which a server may do instead of the {method}: that needs an entry with method: {m} too.")).collect();
    let elsewhere = engine::paths_named(&as_sent).into_iter().filter(|(_, p)| *p != path && p.starts_with('/'));
    let elsewhere: String = elsewhere.map(|(header, p)| format!(" Its header {header} names {p}, which a server may take instead: that needs an entry with path: {p} too.")).collect();
    match decision {
        Decision::Blocked => {
            let never = engine::Engine::never_granted(&as_sent).map_or(elsewhere, |why| format!(" {why}")) + &named;
            // Not where a header names another write: this line alone wouldn't let it through.
            let to_allow = named.is_empty().then(|| engine::Engine::to_allow(&as_sent, &host).ok()).flatten();
            shared.record(session, NewFlow { to_allow, reason: Some(format!("{NOT_SENT} It is a write, and this session lets only those through that its allow_writes names.{never}")), ..flow(Some(403), "blocked", None) }, started);
            let Some((name, targets)) = shared.sessions.lock().ok().and_then(|mut s| s.by_instance_mut(session).map(|s| (s.name.clone(), s.engine.is_target(&host)))) else {
                return Ok(ended_reply());
            };
            let fix = if targets {
                "answer it with a rule, or list it under allow_writes in the document the session is created with"
            } else {
                "the session doesn't target this host, though this connection is decrypted because another one did: send the write through a session that lists it under allow_writes"
            };
            let reason = format!("{STOPPED} The session {name:?} doesn't allow this write: {fix}.{never}");
            Ok(json_response(StatusCode::FORBIDDEN, &serde_json::json!({"error": "blocked-by-fault-proxy", "reason": reason}).to_string()))
        }
        Decision::NotAllowedThere { rule_id, host: there, .. } => {
            shared.record(session, NewFlow { write_refused: true, reason: Some(format!("{NOT_SENT} It is a write, and no allow_writes entry names {there}, where the rule sends it.{elsewhere}{named}")), ..flow(Some(403), "blocked", Some(&rule_id)) }, started);
            let reason = format!("{STOPPED} The rule {rule_id:?} sends this to {there}, and no allow_writes entry names that host for this write. Add one with host: {there}, this method and this path to the document the session is created with.{elsewhere}{named}");
            Ok(json_response(StatusCode::FORBIDDEN, &serde_json::json!({"error": "blocked-by-fault-proxy", "reason": reason}).to_string()))
        }
        Decision::Question { method: asked } => {
            let reason = format!("a browser asks this before a {asked}, which would be answered here: so is this, and no server was asked");
            shared.record(session, NewFlow { reason: Some(reason), ..flow(Some(204), "served", None) }, started);
            let mut resp = our_response(Body::empty());
            *resp.status_mut() = StatusCode::NO_CONTENT;
            let given = resp.headers_mut();
            given.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_str(&asked)?);
            if let Some(names) = parts.headers.get(header::ACCESS_CONTROL_REQUEST_HEADERS) {
                given.insert(header::ACCESS_CONTROL_ALLOW_HEADERS, names.clone());
            }
            given.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("0")); // the rule may be gone the next time
            Ok(resp)
        }
        Decision::Forward | Decision::Rule { action: Action::Pass(_), .. } => {
            let rule = if let Decision::Rule { rule_id, .. } = &decision { Some(rule_id.clone()) } else { None };
            let resp = forward(reusable).await;
            match resp {
                Ok(resp) => {
                    let flow = flow(Some(resp.status().as_u16()), "forwarded", rule.as_deref());
                    Ok(record(resp, flow))
                }
                Err(e) => upstream_error(e, rule.as_deref()),
            }
        }
        Decision::Rule { arm, rule_id, action, from_flow } => match action {
            Action::Respond(Respond { answer, .. }) => {
                if let Some(ms) = answer.delay_ms {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                }
                // Not `served`: the app gets nothing that the rule describes, and a dropped connection would look like a planned one.
                let made = if answer.body_file.is_some() {
                    let dir = shared.config.rules_dir.clone();
                    tokio::task::spawn_blocking(move || respond(&answer, &dir)).await.unwrap_or_else(|e| Err(e.into())) // it may lie on a slow disk
                } else {
                    respond(&answer, &shared.config.rules_dir)
                };
                let (resp, outcome, reason) = match made {
                    Ok(resp) => (resp, "served", None),
                    Err(e) => {
                        let why = format!("the answer of rule {rule_id} can't be made: {e:#}");
                        (json_response(StatusCode::INTERNAL_SERVER_ERROR, &serde_json::json!({"error": "answer-failed", "by": "fault-proxy", "reason": why}).to_string()), "answer-failed", Some(why))
                    }
                };
                let flow = flow(Some(resp.status().as_u16()), outcome, Some(&rule_id));
                shared.record(session, NewFlow { reason: reason.or(flow.reason), ..flow }, started);
                Ok(resp)
            }
            Action::Block(b) => {
                let status = StatusCode::from_u16(b.status.unwrap_or(403)).unwrap_or(StatusCode::FORBIDDEN);
                shared.record(session, flow(Some(status.as_u16()), "blocked", Some(&rule_id)), started);
                Ok(json_response(status, r#"{"error":"blocked-by-fault-proxy"}"#))
            }
            Action::Throttle(t) => {
                // Latency first, then the upload at up_kbps; the response body comes down at down_kbps.
                // Packet loss needs packets: a rule with loss_pct fails to deserialize (unknown field), so none gets here.
                let upload_ms = t.up_kbps.map_or(0, |kbps| crate::rules::transfer_ms(bytes.len(), kbps));
                pause(Duration::from_millis(t.latency_ms.saturating_add(upload_ms))).await;
                if write && shared.ended_since(session, started) {
                    return Ok(ended_reply());
                }
                let resp = match forward(None).await {
                    Ok(r) => r,
                    Err(e) => return upstream_error(e, Some(&rule_id)),
                };
                let bodyless = method == "HEAD" || matches!(resp.status().as_u16(), 100..=199 | 204 | 304);
                let paced = t.down_kbps.filter(|_| !bodyless);
                let Some(kbps) = paced else {
                    let flow = flow(Some(resp.status().as_u16()), "throttled", Some(&rule_id));
                    return Ok(record(resp, flow));
                };
                // A transfer that did not complete says so.
                let recorded = shared.record(session, flow(Some(resp.status().as_u16()), "throttled-pending", Some(&rule_id)), started);
                let Some(id) = recorded else { return Ok(resp) };
                let rate = crate::rules::kbps_to_bytes_per_sec(kbps);
                Ok(sent_slowly(resp, rate, Duration::ZERO, &shared, (session, id, started), ["throttled-pending", "throttled", "throttled-incomplete"]))
            }
            Action::Forward(fw) => {
                pause(Duration::from_millis(fw.delay_ms)).await;
                if write && shared.ended_since(session, started) {
                    return Ok(ended_reply());
                }
                let mut resp = match forward(reusable.filter(|_| fw == Forward::default())).await {
                    Ok(r) => r,
                    Err(e) => return upstream_error(e, Some(&rule_id)),
                };
                pause(Duration::from_millis(fw.response_delay_ms)).await;
                if let Some(to) = &to {
                    name_real_host(resp.headers_mut(), to, &real);
                }
                let refused = plain && resp.status() == StatusCode::NOT_ACCEPTABLE;
                let (resp, outcome, reason) = rewrite_response(resp, &fw, head).await?;
                // Another status than the changed answer had, such as a 401 before a retry.
                if from_flow
                    && outcome == "forwarded"
                    && let Some(s) = shared.sessions.lock().ok().as_mut().and_then(|s| s.by_instance_mut(session))
                {
                    s.engine.give_back(arm, started);
                }
                let reason = refused.then(|| REFUSED_PLAIN.into()).or(reason);
                let outcome = if to.is_some() && outcome == "forwarded" { "rerouted" } else { outcome };
                let delayed = fw.delay_ms > 0 || fw.response_delay_ms > 0;
                let flow = flow(Some(resp.status().as_u16()), outcome, Some(&rule_id));
                Ok(record(resp, NewFlow { delayed, reason: reason.or(flow.reason), ..flow }))
            }
            Action::Fail(f) if f.kind == FailKind::SlowBody => {
                let resp = match forward(None).await {
                    Ok(r) => r,
                    Err(e) => return upstream_error(e, Some(&rule_id)),
                };
                let bodyless = method == "HEAD" || matches!(resp.status().as_u16(), 100..=199 | 204 | 304);
                let outcome = if bodyless { "failed:slow_body" } else { "failed:slow_body-pending" };
                let recorded = shared.record(session, flow(Some(resp.status().as_u16()), outcome, Some(&rule_id)), started);
                match recorded {
                    // A drip, streamed: 100 ms before the first slice, then the rate (even below 10 bytes a second).
                    Some(id) if !bodyless => Ok(sent_slowly(resp, f.bytes_per_sec.unwrap_or(1), Duration::from_millis(100), &shared, (session, id, started), ["failed:slow_body-pending", "failed:slow_body", "failed:slow_body-incomplete"])),
                    _ => Ok(resp),
                }
            }
            Action::Fail(f) => {
                let outcome = format!("failed:{}", fail_name(f.kind));
                // truncate spoils a real response: fetch it first.
                let real = if f.kind == FailKind::Truncate {
                    match forward(None).await {
                        Ok(r) => Some(r),
                        Err(e) => return upstream_error(e, Some(&rule_id)),
                    }
                } else {
                    None
                };
                let refused = plain && real.as_ref().is_some_and(|r| r.status() == StatusCode::NOT_ACCEPTABLE);
                let (result, uncut) = match fail(&f, real, head).await {
                    Ok((resp, uncut)) => (Ok(resp), uncut),
                    Err(e) if e.is::<DropConnection>() => (Err(e), None),
                    Err(e) => return upstream_error(e, Some(&rule_id)), // the server broke off by itself, before the cut
                };
                let status = result.as_ref().ok().map(|r| r.status().as_u16());
                // Nothing was cut: the app has the real reply, and no fault was served.
                let outcome = if uncut.is_some() { "forwarded" } else { &outcome };
                let reason = uncut.or_else(|| refused.then(|| REFUSED_PLAIN.into()));
                shared.record(session, NewFlow { reason, ..flow(status, outcome, Some(&rule_id)) }, started);
                result
            }
            Action::Pass(_) => unreachable!("handled above"),
        },
    }
    }
    .await;
    unanswered.flow = None;
    if result.is_err() && let Some(s) = shared.sessions.lock().ok().as_mut().and_then(|s| s.by_instance_mut(session)) {
        s.flows.forget(started); // recorded or not, nothing more comes
    }
    // Rule answers too: a cached fault would hide the next request from the rules.
    result.map(|mut resp| {
        if no_cache {
            crate::nocache::response(resp.headers_mut());
        }
        resp
    })
}

fn is_websocket(headers: &rama::http::HeaderMap) -> bool {
    headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// How a WebSocket's opening goes on to its server.
#[derive(Default)]
struct Way<'a> {
    rule: Option<&'a str>,
    before: Duration,
    after: Duration,
    /// What its rule would do to another answer, and not to this one.
    unlike: Option<&'static str>,
    cut: Option<&'a Fail>,
}

/// None: it is answered or refused here.
fn way(decision: &Decision) -> Option<Way<'_>> {
    const UNLIKE: Option<&str> = Some("a WebSocket opens as the server says: the rule can't change, cut or slow its answer");
    let Decision::Rule { rule_id, action, .. } = decision else {
        return matches!(decision, Decision::Forward).then(Way::default);
    };
    let way = Way { rule: Some(rule_id), ..Default::default() };
    match action {
        Action::Pass(_) => Some(way),
        Action::Throttle(t) => Some(Way { before: Duration::from_millis(t.latency_ms), unlike: UNLIKE.filter(|_| t.up_kbps.or(t.down_kbps).is_some()), ..way }),
        Action::Forward(fw) => Some(Way { before: Duration::from_millis(fw.delay_ms), after: Duration::from_millis(fw.response_delay_ms), unlike: UNLIKE.filter(|_| fw.rewrite.is_some()), ..way }),
        Action::Fail(f) if matches!(f.kind, FailKind::Truncate | FailKind::SlowBody) => Some(Way { unlike: UNLIKE, ..way }),
        Action::Fail(f) if f.kind == FailKind::Cut => Some(Way { cut: Some(f), ..way }),
        Action::Respond(_) | Action::Block(_) | Action::Fail(_) => None,
    }
}

/// `resp`, its body paced as it streams (a never-ending one still flows). Its row (session instance, id, start) reads `pending`
/// until the body ends, then `whole` or `cut`, and its time ends with it.
fn sent_slowly(resp: Response, rate: u64, lead: Duration, shared: &Arc<Shared>, (session, id, started): (u64, u64, Instant), [pending, whole, cut]: [&'static str; 3]) -> Response {
    let (parts, body) = resp.into_parts();
    let expected = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse().ok());
    let shared = shared.clone();
    let done = move |complete: bool| {
        if let Ok(mut s) = shared.sessions.lock() {
            s.finish(session, id, started, pending, if complete { whole } else { cut });
        }
    };
    Response::from_parts(parts, pace(body, rate, lead, expected, done))
}

fn fail_name(kind: FailKind) -> &'static str {
    match kind {
        FailKind::Reset => "reset",
        FailKind::Close => "close",
        FailKind::Hang => "hang",
        FailKind::Truncate => "truncate",
        FailKind::SlowBody => "slow_body",
        FailKind::Malformed => "malformed",
        FailKind::Cut => "cut",
    }
}

/// Build a local answer. `body_file` is read from the rules folder and may not leave it.
pub fn respond(answer: &Answer, rules_dir: &Path) -> Result<Response> {
    // Text for a page or a script, not a JSON string in quotes.
    let own_type = answer.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).is_some_and(|(_, v)| {
        let kind = v.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
        !(kind.ends_with("/json") || kind.ends_with("+json"))
    });
    let (body, default_type) = if let Some(Value::String(t)) = answer.body.as_ref().filter(|_| own_type) {
        (Bytes::from(t.clone()), "text/plain; charset=utf-8")
    } else if let Some(v) = &answer.body {
        (Bytes::from(serde_json::to_vec(v)?), "application/json")
    } else if let Some(t) = &answer.body_text {
        (Bytes::from(t.clone()), "text/plain; charset=utf-8")
    } else if let Some(f) = &answer.body_file {
        let kind = if f.ends_with(".json") { "application/json" } else { "application/octet-stream" };
        (Bytes::from(std::fs::read(crate::client::fixture_path(rules_dir, f)?).with_context(|| format!("read fixture {f}"))?), kind)
    } else {
        (Bytes::new(), "application/json")
    };
    let mut resp = our_response(body);
    *resp.status_mut() = StatusCode::from_u16(answer.status.unwrap_or(200))?;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(default_type));
    for (k, v) in &answer.headers {
        resp.headers_mut().insert(HeaderName::from_bytes(k.as_bytes())?, HeaderValue::from_str(v)?);
    }
    Ok(resp)
}

/// How far a request has got on its way to a server: 0, `HANDED_OVER` or `ANSWERED`.
#[derive(Debug, Default)]
struct Progress(AtomicU8);
impl Extension for Progress {}

const HANDED_OVER: u8 = 1;
const ANSWERED: u8 = 2;

/// Records a request whose handling is dropped half way: nobody waits for its answer any more. (The HTTP server drops it
/// when the client's connection closes, or its HTTP/2 stream is reset.)
struct Unanswered {
    /// None once it has its answer, which records a flow of its own.
    flow: Option<NewFlow>,
    /// Whether its rule holds a request back before the server has answered, and after.
    before: bool,
    after: bool,
    progress: Arc<Progress>,
    abort: Arc<AtomicU8>,
    shared: Arc<Shared>,
    session: u64,
    started: Instant,
}

impl Drop for Unanswered {
    fn drop(&mut self) {
        let Some(flow) = self.flow.take() else { return };
        let reached = match self.progress.0.load(Ordering::Relaxed) {
            ANSWERED => Reached::Answered,
            HANDED_OVER => Reached::Sent,
            _ => Reached::NotSent,
        };
        // Not the app's doing when a fault on the same connection closed it.
        let outcome = if self.abort.load(Ordering::SeqCst) == 0 { flow.outcome.clone() } else { "dropped".into() };
        let delayed = self.before || (self.after && reached == Reached::Answered);
        self.shared.record(self.session, NewFlow { outcome, delayed, reached: Some(reached), ..flow }, self.started);
    }
}

#[derive(Debug)]
struct WriteSession(u64, Instant);
impl Extension for WriteSession {}

#[derive(Debug, thiserror::Error)]
#[error("write session ended")]
struct EndedWrite;

// The dial layer runs only on a pool miss. Snapshot plaintext reads just before dispatch.
#[derive(Debug, Default)]
struct Attempt(OnceLock<Option<(BytesRWTrackerHandle, usize)>>);
impl Extension for Attempt {}

impl Attempt {
    fn retry(&self, result: &Result<Response, OpaqueError>) -> bool {
        let Some(Some((io, before))) = self.0.get() else { return false };
        match result {
            Err(e) => io.read() == *before || never_processed(e),
            // RFC 9110 §15.5.9 permits repeating an outstanding request after 408.
            Ok(resp) => resp.status() == StatusCode::REQUEST_TIMEOUT
                && header::hop_by_hop::connection_header_names(resp.headers()).any(|name| name == "close"),
        }
    }
}

// Rama's unprocessed signals include a GOAWAY excluding our stream, even though the frame counted as bytes.
fn never_processed(err: &(dyn std::error::Error + 'static)) -> bool {
    std::iter::successors(Some(err), |e| e.source()).any(|e| {
        e.downcast_ref::<rama::http::core::Error>().is_some_and(|e| e.is_canceled() || e.is_closed() || e.is_refused())
    })
}

fn set_reuse(ext: &Extensions, version: Version, reuse: Option<u64>) {
    if let Some(instance) = reuse {
        ext.insert(PoolPartition::new(ReuseKey::new((instance, version))));
    } else {
        // The first covers TLS only; plain http to an upstream proxy needs a partition of its own.
        static ONCE: AtomicU64 = AtomicU64::new(0);
        ext.insert(TlsPoolId::non_reusable());
        ext.insert(PoolPartition::new(ReuseKey::new(("once", ONCE.fetch_add(1, Ordering::Relaxed)))));
    }
}

fn upstream_client(shared: &Arc<Shared>) -> Result<Upstream, BoxError> {
    let mut slot = shared.upstream.lock().map_err(|_| anyhow!("upstream lock poisoned"))?;
    if let Some(client) = slot.as_ref() {
        return Ok(client.clone());
    }
    // The upstream's CA is trusted only while an upstream proxy is in front of every forwarded connection.
    let verify = match (shared.config.upstream_proxy.as_ref().and(shared.config.upstream_ca.as_ref()), shared.config.verify_upstream) {
        (_, false) => TlsClientConfig::default_http().with_server_verify(ServerVerifyMode::Disable),
        (Some(ca), true) => TlsClientConfig::default_http().try_with_extra_server_trust_anchors([CertificateDer::from(ca.clone())])?,
        (None, true) => TlsClientConfig::default_http(),
    };
    // Check after DNS, dial and TLS. An error bypasses response rewrites, faults and flow recording.
    let owner = Arc::downgrade(shared);
    let guard = HijackLayer::new(
        match_fn(move |req: &Request| {
            req.extensions().get_ref::<WriteSession>()
                .is_some_and(|session| owner.upgrade().is_none_or(|shared| shared.ended_since(session.0, session.1)))
        }),
        service_fn(|_: Request| async { Err::<Response, _>(EndedWrite) }),
    );
    let client = EasyHttpWebClient::connector_builder(shared.scope.clone())
        .with_default_tcp_connector()
        .with_default_dns_connector()
        .with_default_proxy_support::<Body>()
        .with_tls_support_using_rustls_and_default_http_version(verify, Version::HTTP_11)
        .with_custom_http_connector((
            MapInputLayer::new(|input: ConnectRequest| {
                if let Some(p) = input.extensions().get_ref::<Attempt>() { p.0.get_or_init(|| None); }
                input
            }),
            HttpConnectorLayer::<Body>::new(shared.scope.clone()),
            OutgoingBytesTrackerLayer::new(),
        ))
        .with_connection_pool(HttpPooledConnectorConfig {
            max_streams_per_connection: NonZeroUsize::new(1), // isolate stalled downloads and connection loss
            max_idle_total: NonZeroUsize::new(32),
            idle_timeout: Some(Duration::from_secs(5)),
            http1_body_drain: None,
            ..Default::default()
        })
        .build_client()
        .with_jit_layer((guard, MapInputLayer::new(|req: Request| {
            if let Some(p) = req.extensions().get_ref::<Progress>() {
                p.0.store(HANDED_OVER, Ordering::Relaxed);
            }
            if let Some(p) = req.extensions().get_ref::<Attempt>()
                && let Some(conn) = req.extensions().get_ref::<Egress<Extensions>>()
                && let Some(io) = conn.0.get_ref::<BytesRWTrackerHandle>()
            {
                p.0.get_or_init(|| Some((io.clone(), io.read())));
            }
            req
        })))
        .boxed();
    *slot = Some(client.clone());
    // Rama reaps on checkout. Retire even a completely quiet pool without interrupting active bodies.
    let weak = Arc::downgrade(shared);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(30)).await;
        if let Some(shared) = weak.upgrade() {
            shared.upstream.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    });
    Ok(client)
}

/// Addresses a request to the server a rule names instead of the real one.
fn address_to(to: &Destination, upstream_proxy: Option<&str>, head: &mut rama::http::request::Parts) -> Result<(), BoxError> {
    head.headers.insert(header::HOST, HeaderValue::from_str(&to.authority())?);
    // Through an upstream proxy on another machine, `localhost` is that machine.
    let proxy_here = upstream_proxy.is_none_or(|p| destination(&format!("https://{p}")).is_ok_and(|p| p.is_loopback()));
    if !(to.is_loopback() && proxy_here) {
        // The user signed in to the real host, not to this one. A WebSocket's key is no secret, but a random number that the answer needs.
        let secret: Vec<HeaderName> = head.headers.keys().filter(|k| secret_header(k.as_str()) && **k != header::SEC_WEBSOCKET_KEY).cloned().collect();
        for name in secret {
            head.headers.remove(name);
        }
    }
    Ok(())
}

/// A redirect to the server that answered names the real host again: the app can't reach the other one (on a phone,
/// `localhost` is the phone), and the next request comes back through the rules.
fn name_real_host(headers: &mut HeaderMap, to: &Destination, real: &str) {
    let Some(location) = headers.get(header::LOCATION).and_then(|v| v.to_str().ok()) else { return };
    let Some((scheme, rest)) = location.split_once("//") else { return };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let scheme = if scheme.is_empty() { if to.https { "https:" } else { "http:" } } else { scheme };
    if destination(&format!("{}//{}", scheme.to_ascii_lowercase(), &rest[..end])).as_ref() == Ok(to)
        && let Ok(location) = HeaderValue::from_str(&format!("{real}{}", &rest[end..]))
    {
        headers.insert(header::LOCATION, location);
    }
}

/// Whether an action needs the real body as text: to change it, or to cut it at a byte the tester counted. The backend
/// is then asked not to compress. Throttling is about the network, so it counts what is really sent.
fn works_on_text(action: &Action) -> bool {
    match action {
        Action::Forward(fw) => fw.rewrite.as_ref().is_some_and(Rewrite::changes_body),
        Action::Fail(f) => f.kind == FailKind::Truncate,
        _ => false,
    }
}

const REFUSED_PLAIN: &str = "the backend answered 406, perhaps because the rule had it asked for an uncompressed reply";

/// The encodings a reason may name. Any other text in that header is the backend's own, and stays out of the evidence.
const ENCODINGS: [&str; 6] = ["gzip", "x-gzip", "deflate", "br", "zstd", "compress"];

/// A `forward` rule's rewrite, applied to the real response (`head`: to a HEAD): the outcome, and why the body was not
/// rewritten.
async fn rewrite_response(resp: Response, fw: &Forward, head: bool) -> Result<(Response, &'static str, Option<String>), BoxError> {
    let Some(rw) = &fw.rewrite else { return Ok((resp, "forwarded", None)) };
    if !rw.only_status.contains(&resp.status().as_u16()) {
        let only = rw.only_status.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        let why = format!("the answer's status is {}, and the rule changes only {only}: passed on as it came", resp.status().as_u16());
        return Ok((resp, "forwarded", Some(why)));
    }
    let (mut parts, body) = resp.into_parts();
    let apply_head = |parts: &mut rama::http::response::Parts| -> Result<(), BoxError> {
        if let Some(s) = rw.status {
            parts.status = StatusCode::from_u16(s)?;
        }
        for (k, v) in &rw.headers {
            let name = HeaderName::from_bytes(k.as_bytes())?;
            match v {
                Some(v) => drop(parts.headers.insert(name, HeaderValue::from_str(v)?)),
                None => drop(parts.headers.remove(name)),
            }
        }
        Ok(())
    };
    // Status and headers only: the body streams through untouched, however big or long-lived.
    if !rw.changes_body() || head {
        let changed = !rw.changes_body() || rw.status.is_some() || !rw.headers.is_empty();
        apply_head(&mut parts)?;
        return Ok((Response::from_parts(parts, body), if changed { "rewritten" } else { "forwarded" }, None));
    }
    // A body rewrite needs the whole body: at most MAX_BODY of it, within REWRITE_READ_LIMIT. Too big (declared or
    // read), too slow, or an error: a rewrite that can't be done, handled like any other (`on_error`), with the body
    // passed on unchanged: what was read first, then the rest, then its trailers.
    let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
    let read = if declared.is_some_and(|n| n > MAX_BODY) { Read { data: Bytes::new(), trailers: None, rest: Some(body), whole: false } } else { read_up_to(body, MAX_BODY, REWRITE_READ_LIMIT, REWRITE_READ_LIMIT).await };
    let rewritten = if read.whole { rewrite_body(&read.data, rw) } else { Err(anyhow!("the reply is over 8 MB, broke off, or took over 30 seconds")) };
    match rewritten {
        Ok(new_body) => {
            apply_head(&mut parts)?;
            parts.headers.remove(header::CONTENT_LENGTH);
            // Trailers describe the original body (a checksum, say): not sent with a rewritten one.
            Ok((Response::from_parts(parts, Body::from(new_body)), "rewritten", None))
        }
        Err(e) => {
            let coding = parts.headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).filter(|c| read.whole && !c.eq_ignore_ascii_case("identity"));
            let why = Some(coding.map_or_else(|| e.to_string(), |c| {
                let name = ENCODINGS.iter().find(|known| known.eq_ignore_ascii_case(c)).unwrap_or(&"another encoding");
                format!("the backend compressed its reply ({name}), so its body can't be changed")
            }));
            if fw.on_error == OnError::Fail {
                return Ok((json_response(StatusCode::BAD_GATEWAY, r#"{"error":"rewrite-failed","by":"fault-proxy"}"#), "rewrite-failed", why));
            }
            Ok((Response::from_parts(parts, read.into_body()), "rewrite-skipped", why))
        }
    }
}


/// Apply a JSON merge patch (RFC 7386) and JSON Pointer sets to a JSON body.
pub fn rewrite_body(body: &[u8], rw: &Rewrite) -> Result<Vec<u8>> {
    if !rw.changes_body() {
        return Ok(body.to_vec());
    }
    let mut doc: Value = serde_json::from_slice(body).context("upstream body is not JSON")?;
    if let Some(check) = rw.only_if.iter().find(|check| !check.holds(Some(&doc))) {
        return Err(anyhow!("the answer is not as the rule expects at {}", check.pointer));
    }
    if let Some(patch) = &rw.merge {
        merge_patch(&mut doc, patch);
    }
    for s in &rw.set {
        *doc.pointer_mut(&s.pointer).with_context(|| format!("pointer {} not found", s.pointer))? = s.value.clone();
    }
    Ok(serde_json::to_vec(&doc)?)
}

fn merge_patch(target: &mut Value, patch: &Value) {
    match patch {
        Value::Object(p) => {
            if !target.is_object() {
                *target = Value::Object(Default::default());
            }
            if let Value::Object(t) = target {
                t.retain(|k, _| !p.get(k).is_some_and(Value::is_null));
                for (k, v) in p.iter().filter(|(_, v)| !v.is_null()) {
                    merge_patch(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        }
        _ => *target = patch.clone(),
    }
}

/// `data`, and a receiver that ends once nobody holds it any more: the server has written it out, or given up on it.
fn until_gone(data: Vec<u8>) -> (Bytes, tokio::sync::oneshot::Receiver<()>) {
    struct Held(Vec<u8>, #[expect(dead_code, reason = "dropped with the data")] tokio::sync::oneshot::Sender<()>);
    impl AsRef<[u8]> for Held {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }
    let (held, gone) = tokio::sync::oneshot::channel();
    (Bytes::from_owner(Held(data, held)), gone)
}

/// The response a fault gives, if any, and why it is the real one after all. `real` is the backend's response, for the faults that
/// spoil one (truncate, slow_body).
async fn fail(f: &Fail, real: Option<Response>, head: bool) -> Result<(Response, Option<String>), BoxError> {
    match f.kind {
        // No response at all: the server drops the connection.
        FailKind::Reset => Err(Box::new(DropConnection { reset: true })),
        FailKind::Close => Err(Box::new(DropConnection { reset: false })),
        FailKind::Hang => {
            tokio::time::sleep(Duration::from_millis(f.for_ms.unwrap_or(10 * 60 * 1000))).await;
            Err(Box::new(DropConnection { reset: false }))
        }
        FailKind::Malformed => {
            let mut resp = our_response(f.body_text.clone().unwrap_or_else(|| r#"{"data": [1, 2, "#.into()));
            resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
            Ok((resp, None))
        }
        FailKind::SlowBody => unreachable!("paced by the caller"),
        FailKind::Cut => unreachable!("takes only WebSockets, which `way` lets on"),
        FailKind::Truncate => {
            let resp = real.ok_or_else(|| anyhow!("truncate needs the real response"))?;
            if head {
                return Ok((resp, Some("a HEAD reply has no body to cut".into())));
            }
            let (mut parts, body) = resp.into_parts();
            // Read only past the cut, so a large download or an endless stream is cut too, not waited for.
            let after = (f.after_bytes.unwrap_or(0) as usize).min(MAX_BODY);
            let mut frames = rama::http::body::util::BodyDataStream::new(body);
            let mut read = Vec::new();
            let mut ended = false;
            // Up to the cut and no further: a stream that sends exactly that much and pauses is cut at once.
            while read.len() < after {
                match futures_util::StreamExt::next(&mut frames).await {
                    // Only up to the cut: the rest of a large frame is never copied.
                    Some(chunk) => {
                        let chunk = chunk.map_err(|e| anyhow!("read upstream body: {e}"))?;
                        read.extend_from_slice(&chunk[..chunk.len().min(after - read.len())]);
                    }
                    None => {
                        ended = true;
                        break;
                    }
                }
            }
            if ended {
                let why = format!("the reply ended after {} bytes, before the cut at {after}", read.len());
                return Ok((Response::from_parts(parts, Body::from(read)), Some(why)));
            }
            // Promise more than is sent, send `after_bytes`, then error the stream: the client sees a cut-off body.
            // The promise: the upstream's length, else one byte past the cut.
            let declared = parts.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok());
            let promised = declared.filter(|n| *n > after).unwrap_or(after + 1).to_string();
            // An error resets an HTTP/2 stream, and that throws away what is still queued on it, headers included. So it waits
            // until the last thing sent has left the queue.
            let (last, gone) = until_gone(if after == 0 { promised.clone().into() } else { read });
            let (length, cut) = if after == 0 { (last, None) } else { (promised.into(), Some(Ok::<Bytes, BoxError>(last))) };
            parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from_maybe_shared(length)?);
            let error = stream::once(async move {
                gone.await.ok();
                Err(anyhow!("fault: truncate").into())
            });
            Ok((Response::from_parts(parts, Body::from_stream(futures_util::StreamExt::chain(stream::iter(cut), error))), None))
        }
    }
}


/// A stream with some bytes already read off it (while finding the CONNECT request) replayed first.
pub struct PrefixedIo<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
    extensions: Extensions,
    /// Set by the HTTP handler to drop the connection (`ABORT_CLOSE` or `ABORT_RESET`).
    pub abort: Arc<AtomicU8>,
}

const ABORT_CLOSE: u8 = 1;
const ABORT_RESET: u8 = 2;

/// A fault that ends the connection without a response.
#[derive(Debug)]
pub struct DropConnection {
    pub reset: bool,
}

impl std::fmt::Display for DropConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.reset { "fault: reset" } else { "fault: close" })
    }
}

impl std::error::Error for DropConnection {}

/// Turn a close into a TCP reset where the transport supports it.
pub trait Linger {
    fn zero_linger(&self) {}
    /// On a phone's line: what is under way on this connection.
    fn open(&self) -> Option<Arc<crate::begun::Open>> {
        None
    }
}

impl Linger for TcpStream {
    fn zero_linger(&self) {
        let _ = self.set_zero_linger();
    }
}

impl Linger for tokio::io::DuplexStream {}

impl<S> PrefixedIo<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix, pos: 0, extensions: Extensions::default(), abort: Arc::default() }
    }
}

impl<S> ExtensionsRef for PrefixedIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Linger + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        match self.abort.load(Ordering::SeqCst) {
            0 => Pin::new(&mut self.inner).poll_write(cx, buf),
            mode => {
                if mode == ABORT_RESET {
                    self.inner.zero_linger();
                }
                Poll::Ready(Err(std::io::Error::from(std::io::ErrorKind::ConnectionAborted)))
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Closed on one side only, it still waits for a late answer, and each byte, whichever way it goes, starts the time again.
#[tokio::test(start_paused = true)]
#[allow(clippy::unwrap_used)]
async fn a_connection_passed_on_may_be_silent_for_so_long_in_both_directions_together() {
    let limit = ProxyConfig::default().silence;
    assert_eq!(limit, Duration::from_secs(30 * 60));
    let nearly = limit - Duration::from_secs(60);
    let ((mut app, mut near), (mut far, mut server)) = (tokio::io::duplex(1024), tokio::io::duplex(1024));
    let relay = async {
        let moved = Mutex::new(tokio::time::Instant::now());
        let mut far = Heard { io: &mut far, moved: &moved };
        tokio::select! {
            () = silent(&moved, limit) => tokio::time::Instant::now(),
            _ = tokio::io::copy_bidirectional(&mut near, &mut far) => panic!("neither side has ended it"),
        }
    };
    let talk = async {
        let mut one = [0];
        for _ in 0..2 {
            tokio::time::sleep(nearly).await;
            app.write_all(b"?").await.unwrap();
            server.read_exact(&mut one).await.unwrap();
        }
        app.shutdown().await.unwrap();
        assert_eq!(server.read(&mut one).await.unwrap(), 0);
        for _ in 0..2 {
            tokio::time::sleep(nearly).await;
            server.write_all(b"!").await.unwrap();
            app.read_exact(&mut one).await.unwrap();
        }
        tokio::time::Instant::now()
    };
    let both = async { tokio::join!(relay, talk) };
    let (closed, last) = tokio::time::timeout(limit * 10, both).await.expect("closed though something had moved");
    assert_eq!((closed - last).as_secs(), limit.as_secs());
}

#[tokio::test(start_paused = true)]
#[allow(clippy::unwrap_used)]
async fn a_client_that_sends_no_whole_head_is_let_go() {
    use tokio::io::duplex;
    for sent in ["", "CONNECT api.example.com:443 HTTP/1.1\r\n"] {
        let (mut client, mut io) = duplex(1024);
        client.write_all(sent.as_bytes()).await.unwrap();
        let from = tokio::time::Instant::now();
        assert_eq!(request_head(&mut io).await.unwrap(), None);
        assert_eq!(from.elapsed().as_secs(), HEAD_WAIT.as_secs());
    }
    let (mut client, mut io) = duplex(1024);
    let slow = async {
        for part in ["CONNECT api.example.com:443", " HTTP/1.1\r\n\r\nhello"] {
            tokio::time::sleep(HEAD_WAIT / 3).await;
            client.write_all(part.as_bytes()).await.unwrap();
        }
    };
    let (head, ()) = tokio::join!(request_head(&mut io), slow);
    assert_eq!(head.unwrap().unwrap(), b"CONNECT api.example.com:443 HTTP/1.1\r\n\r\nhello");
    drop(client);
    assert_eq!(request_head(&mut io).await.unwrap(), None, "it left");
    let (mut client, mut io) = duplex(64 * 1024);
    client.write_all(&[b'x'; MAX_HEAD + 1]).await.unwrap();
    assert!(request_head(&mut io).await.unwrap().is_some(), "answered with an error, not waited for");
}

#[test]
#[allow(clippy::unwrap_used)]
fn this_machines_own_addresses_are_known() {
    for (ip, ours) in [("127.0.0.1", true), ("::1", true), ("192.0.2.1", false), ("2001:db8::1", false)] {
        assert_eq!(is_ours(ip.parse().unwrap()), ours, "{ip}");
    }
}

#[test]
#[allow(clippy::unwrap_used)]
fn reuse_requires_the_same_origin_and_protocol() {
    use rama::http::client::HttpConnIdentifier;
    use rama::net::client::pool::ReqToConnID;
    let key = |authority: &str, version| {
        let input = ConnectRequest::new(authority.parse().unwrap());
        set_reuse(input.extensions(), version, Some(1));
        HttpConnIdentifier::new().id(&input).unwrap()
    };
    let warm = key("a.example:443", Version::HTTP_11);
    assert_ne!(warm, key("a.example:443", Version::HTTP_2));
    assert_ne!(warm, key("b.example:443", Version::HTTP_11));
    assert_ne!(warm, key("a.example:8443", Version::HTTP_11));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_connection_closed_for_want_of_a_request_is_said_and_one_the_client_left_is_not() {
        let wait = ProxyConfig::default().head_wait;
        assert_eq!(wait, Duration::from_secs(60), "docs/spec/02-control-api.md says so");
        assert_eq!(let_go("h.test", false, wait - Duration::from_millis(1), wait), None);
        assert_eq!(let_go("h.test", true, wait, wait), None, "it had its answer");
        assert_eq!(let_go("h.test", false, wait, wait).as_deref(), Some("connection to h.test: closed, as no whole request came in 60 seconds"));
    }

    /// From when a request goes on to its server until the answer is here its connection isn't closed: the app would send it again.
    #[tokio::test]
    async fn a_request_on_its_way_to_the_server_is_noted_until_its_answer_is_here() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doc = format!("version: 1\ntargets: [h.test]\nrules: [{{ match: {{}}, forward: {{ to: 'http://{}' }} }}]\n", server.local_addr().unwrap());
        let ca = Arc::new(Ca::from_pem(&crate::ca::generate_pem("on its way CA").unwrap()).unwrap());
        let scope = rama::graceful::Scope::new();
        let shared = Arc::new(Shared::new(Sessions::new(&crate::rules::parse(&doc).unwrap(), 1, Instant::now()).unwrap(), ca, ProxyConfig::default(), scope.clone_weak()));
        let begun = Arc::new(crate::begun::Begun::default());
        let open = Arc::new(begun.opened((1, "192.0.2.1:443".parse().unwrap()), 1));
        let client = Client { source: "203.0.113.1".parse().unwrap(), wireguard_peer: Some("p".into()), port: None };
        let req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        let answer = tokio::spawn(handle(req, "h.test".into(), 443, None, shared, (client, Some(open.asks())), Arc::default()));
        let (mut there, _) = server.accept().await.unwrap();
        assert!(there.read(&mut [0; 1024]).await.unwrap() > 0);
        assert_eq!(begun.on_their_way(), 1);
        there.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
        assert_eq!(answer.await.unwrap().unwrap().status().as_u16(), 200);
        assert_eq!(begun.on_their_way(), 0);
    }

    /// Whoever names the phone's session in a header has rows there, and never crossed its line: a browser, or another phone.
    #[tokio::test]
    async fn only_the_phone_itself_is_on_its_line() {
        let doc = crate::rules::parse("version: 1\ntargets: [h.test]\nrules: [{ match: {}, respond: { status: 200 } }]\n").unwrap();
        let ca = Arc::new(Ca::from_pem(&crate::ca::generate_pem("own line CA").unwrap()).unwrap());
        let mut sessions = Sessions::new(&doc, 1, Instant::now()).unwrap();
        sessions.create("a", crate::sessions::ClientMatch { wireguard_peer: Some("a".into()), ..Default::default() }, &doc, None, Instant::now()).unwrap();
        sessions.create("c", Default::default(), &doc, None, Instant::now()).unwrap();
        sessions.get_mut("a").unwrap().flows.line_on(crate::network::Kind::Slow, Instant::now());
        let scope = rama::graceful::Scope::new();
        let shared = Arc::new(Shared::new(sessions, ca, ProxyConfig::default(), scope.clone_weak()));
        // The last one is turned away, as a phone with a session of its own can't use another. That row is in its own session.
        for (peer, names, status) in [(Some("a"), "a", 200), (Some("b"), "a", 200), (None, "a", 200), (Some("a"), "c", 403)] {
            let client = Client { source: "203.0.113.1".parse().unwrap(), wireguard_peer: peer.map(Into::into), port: None };
            let req = Request::builder().uri("/x").header(HEADER, names).body(Body::empty()).unwrap();
            assert_eq!(handle(req, "h.test".into(), 443, None, shared.clone(), (client, None), Arc::default()).await.unwrap().status().as_u16(), status);
        }
        let sessions = shared.sessions.lock().unwrap();
        let flows = &sessions.get("a").unwrap().flows;
        assert_eq!(flows.iter().map(|f| f.network).collect::<Vec<_>>(), [Some(crate::network::Kind::Slow), None, None, Some(crate::network::Kind::Slow)]);
        assert_eq!((flows.summary().total, flows.summary().on_bad_line), (4, 2));
    }

    /// Its answer may take minutes, and by then nothing about it is still to be decided.
    #[tokio::test]
    async fn a_request_that_is_judged_is_no_longer_under_way() {
        let doc = crate::rules::parse("version: 1\ntargets: [h.test]\nrules: [{ match: {}, fail: { kind: hang } }]\n").unwrap();
        let ca = Arc::new(Ca::from_pem(&crate::ca::generate_pem("judged CA").unwrap()).unwrap());
        let shared = Arc::new(Shared::new(Sessions::new(&doc, 1, Instant::now()).unwrap(), ca, ProxyConfig::default(), rama::graceful::Scope::new().clone_weak()));
        let begun = Arc::new(crate::begun::Begun::default());
        let open = Arc::new(begun.opened((1, "192.0.2.1:443".parse().unwrap()), 1));
        let client = Client { source: "203.0.113.1".parse().unwrap(), wireguard_peer: Some("p".into()), port: None };
        let req = Request::builder().method("POST").uri("/x").body(Body::empty()).unwrap();
        let answer = handle(req, "h.test".into(), 443, None, shared, (client, Some(open.asks())), Arc::default());
        open.dry();
        let mut work = Box::pin(crate::begun::stepped(open, answer));
        assert!(futures_util::poll!(&mut work).is_pending());
        assert_eq!(tokio::time::timeout(Duration::from_secs(1), begun.judged(None)).await, Ok(Ok(())));
    }

    #[tokio::test]
    async fn no_delay_is_no_wait() {
        assert!(futures_util::FutureExt::now_or_never(pause(Duration::ZERO)).is_some());
        assert!(futures_util::FutureExt::now_or_never(pause(Duration::from_millis(1))).is_none());
    }

    /// A file on a slow disk keeps no other request waiting. A pipe plays that disk: whoever reads it waits until somebody writes.
    #[cfg(unix)] // Windows has no pipe with a place in a folder
    #[tokio::test]
    async fn a_file_that_takes_long_to_read_holds_nobody_else_up() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("slow.json");
        assert!(std::process::Command::new("mkfifo").arg(&pipe).status().unwrap().success());
        let doc = crate::rules::parse("version: 1\ntargets: [h.test]\nrules: [{ match: { path: /slow }, respond: { status: 200, body_file: slow.json } }, { match: {}, respond: { status: 201 } }]\n").unwrap();
        let ca = Arc::new(Ca::from_pem(&crate::ca::generate_pem("slow disk CA").unwrap()).unwrap());
        let shared = Arc::new(Shared::new(Sessions::new(&doc, 1, Instant::now()).unwrap(), ca, ProxyConfig { rules_dir: dir.path().into(), ..Default::default() }, rama::graceful::Scope::new().clone_weak()));
        let ask = |path: &str| {
            let client = Client { source: "203.0.113.1".parse().unwrap(), wireguard_peer: None, port: None };
            handle(Request::builder().uri(path).body(Body::empty()).unwrap(), "h.test".into(), 443, None, shared.clone(), (client, None), Arc::default())
        };
        let (done, other_is_done) = std::sync::mpsc::channel();
        // Without that word the disk answers after 5 seconds, so that this ends.
        let disk = std::thread::spawn(move || { let word = other_is_done.recv_timeout(Duration::from_secs(5)); std::fs::write(pipe, "{}").unwrap(); word });
        let other = async { let status = ask("/other").await.unwrap().status(); let _ = done.send(()); status };
        let (slow, other) = tokio::join!(ask("/slow"), other);
        assert_eq!((slow.unwrap().status().as_u16(), other.as_u16()), (200, 201));
        assert!(disk.join().unwrap().is_ok(), "the other request waited for the file");
    }

    /// Only what is half sent counts, for each address, and nothing of this machine's own.
    #[tokio::test]
    async fn one_address_holds_only_so_many_half_sent_uploads() {
        let doc = crate::rules::parse("version: 1\ntargets: [h.test]\nrules: [{ match: { method: PUT }, fail: { kind: hang } }, { match: {}, respond: { status: 200 } }]\n").unwrap();
        let ca = Arc::new(Ca::from_pem(&crate::ca::generate_pem("uploads CA").unwrap()).unwrap());
        let shared = Arc::new(Shared::new(Sessions::new(&doc, 1, Instant::now()).unwrap(), ca, ProxyConfig::default(), rama::graceful::Scope::new().clone_weak()));
        let ask = |from: &str, method: &str, body: Body| {
            let client = Client { source: from.parse().unwrap(), wireguard_peer: None, port: None };
            let req = Request::builder().method(method).uri("/x").body(body).unwrap();
            Box::pin(handle(req, "h.test".into(), 443, None, shared.clone(), (client, None), Arc::default()))
        };
        let endless = || Body::from_stream(futures_util::stream::pending::<Result<rama::bytes::Bytes, BoxError>>());
        let (one, two, three) = ("203.0.113.1", "203.0.113.2", "203.0.113.3");
        let mut held = Vec::new();
        for from in [one, "127.0.0.1"] {
            for _ in 0..MAX_UPLOADS {
                let mut upload = ask(from, "POST", endless());
                assert!(futures_util::poll!(&mut upload).is_pending());
                held.push((from, upload));
            }
        }
        let status = async |from, method, body| ask(from, method, body).await.unwrap().status().as_u16();
        assert_eq!(status(one, "POST", Body::from("a")).await, 503);
        assert_eq!(status(one, "POST", endless()).await, 503);
        assert_eq!(status(one, "GET", Body::empty()).await, 200, "it holds nothing");
        assert_eq!(status(two, "POST", Body::from("a")).await, 200, "another address");
        assert_eq!(status("127.0.0.1", "POST", Body::from("a")).await, 200, "this machine");
        let at = held.iter().position(|(from, _)| *from == one).unwrap();
        drop(held.swap_remove(at));
        for _ in 0..2 {
            assert_eq!(status(one, "POST", Body::from("a")).await, 200, "one has gone, and one that is done counts no more");
        }
        let blocked = shared.sessions.lock().unwrap().by_instance_mut(0).unwrap().flows.summary().by_outcome.get("blocked").copied();
        assert_eq!(blocked, Some(2));
        for _ in 0..MAX_UPLOADS {
            let mut waits = ask(three, "PUT", Body::from("a"));
            assert!(futures_util::poll!(&mut waits).is_pending());
            held.push((three, waits));
        }
        assert_eq!(status(three, "POST", Body::from("a")).await, 200, "those wait for an answer, but their bodies are here");
        held.clear();
        assert!(shared.uploads.lock().unwrap().is_empty());
    }
}
