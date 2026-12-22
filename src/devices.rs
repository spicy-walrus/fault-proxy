//! The devices this daemon can tell apart, and what their traffic has proved (`GET /v1/devices`). A device is one way
//! in: a WireGuard peer, a device `attach` changed, the Simulator's route, or an address or port traffic came by.
//! What was seen is kept in memory only, and never guessed: no fact here says that a device trusts the CA.

use std::collections::BTreeMap;
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rama::tls::rustls::dep::rustls;
use serde::{Deserialize, Serialize};

use crate::device;
use crate::proxy::Shared;
use crate::sessions::Client;
use crate::wireguard::{self, WgCore};

/// The most ways in remembered; the one quiet for longest goes first.
const KEEP: usize = 256;
/// How long a device known only from its traffic stays listed after its last connection closed.
const LISTED: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    Wireguard,
    Android,
    Simulator,
    /// Known only from its traffic: another machine's address, which may be another device tomorrow.
    Address,
    /// Known only from its traffic: something on this machine (a browser, a test, a tunnel) using one proxy port.
    Port,
}

/// A request that was read inside TLS: the app that sent it accepted our certificate for this host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Decrypted {
    pub host: String,
    pub ms_ago: u64,
}

/// A TLS handshake the client began and didn't finish.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HandshakeFailed {
    pub host: String,
    pub ms_ago: u64,
    /// The TLS alert the client answered with, e.g. `UnknownCA`: the app doesn't trust the CA, or pins its own
    /// certificate. Absent: it ended without one, which some apps do when they refuse a certificate, and any app does
    /// when it cancels a request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Device {
    /// `wireguard:NAME`, `android:SERIAL`, `simulator`, `address:IP:PORT` or `port:PORT`.
    pub id: String,
    pub kind: DeviceKind,
    /// The session its next connection goes to. Absent: nothing receives it (its port is closed, or the running daemon
    /// doesn't serve this peer).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The proxy port it uses; absent over WireGuard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Another device here uses the same port. What was seen there could be either's, so neither row shows it.
    pub shared: bool,
    /// `device attach --ca` put the CA in the emulator's user store. An app may still not trust it.
    pub ca_placed: bool,
    pub open_connections: usize,
    /// The last WireGuard handshake, if any since the daemon started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_ms_ago: Option<u64>,
    /// When its newest connection was opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_ms_ago: Option<u64>,
    /// The newest one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decrypted: Option<Decrypted>,
    /// The newest one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handshake_failed: Option<HandshakeFailed>,
}

#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct DevicesReply {
    pub devices: Vec<Device>,
}

/// How a connection came in: all the daemon has to tell devices apart by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Way {
    Peer(String),
    /// From this machine, on this proxy port.
    Local(u16),
    Address(IpAddr, u16),
}

impl Way {
    fn of(client: &Client) -> Option<Self> {
        let source = client.source.to_canonical();
        match (&client.wireguard_peer, client.port) {
            (Some(peer), _) => Some(Way::Peer(peer.clone())),
            (None, Some(port)) if source.is_loopback() => Some(Way::Local(port)),
            (None, Some(port)) => Some(Way::Address(source, port)),
            (None, None) => None,
        }
    }

    fn port(&self) -> Option<u16> {
        match self {
            Way::Peer(_) => None,
            Way::Local(p) | Way::Address(_, p) => Some(*p),
        }
    }
}

#[derive(Debug, Clone)]
struct Facts {
    connected: Instant,
    /// The last time a connection was opened or closed.
    last: Instant,
    decrypted: Option<(String, Instant)>,
    failed: Option<(String, Option<String>, Instant)>,
}

impl Facts {
    /// Whether a device known only from its traffic is still listed, with no connection open.
    fn recent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) < LISTED
    }
}

/// One open connection, telling its row what happens on it.
pub struct Visit(Arc<Mutex<Facts>>);

impl Visit {
    pub fn decrypted(&self, host: &str) {
        if let Ok(mut f) = self.0.lock() {
            f.decrypted = Some((host.into(), Instant::now()));
        }
    }

    pub fn handshake_failed(&self, host: &str, error: &(dyn Error + 'static)) {
        if let Ok(mut f) = self.0.lock() {
            f.failed = Some((host.into(), alert(error), Instant::now()));
        }
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        if let Ok(mut f) = self.0.lock() {
            f.last = Instant::now();
        }
    }
}

/// The TLS alert the client sent, if that is what ended the handshake.
fn alert(error: &(dyn Error + 'static)) -> Option<String> {
    // The TLS library wraps its error in an io::Error, whose `source` skips the error it holds.
    let inner = error.downcast_ref::<std::io::Error>().and_then(|e| e.get_ref()).and_then(|e| e.downcast_ref());
    match inner {
        Some(rustls::Error::AlertReceived(a)) => Some(format!("{a:?}")),
        _ => None,
    }
}

/// Notes whether the client got as far as its hello: a connection opened and dropped unused is no failed handshake.
#[derive(Debug)]
pub struct Hello {
    pub ca: Arc<crate::ca::Ca>,
    pub came: Arc<AtomicBool>,
}

impl rustls::server::ResolvesServerCert for Hello {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.came.store(true, Ordering::Relaxed);
        self.ca.resolve(hello)
    }
}

/// What has been seen of each way in, since the daemon started.
#[derive(Default)]
pub struct Seen {
    rows: Mutex<BTreeMap<Way, Arc<Mutex<Facts>>>>,
    /// The WireGuard side, once it runs.
    pub wireguard: OnceLock<Arc<WgCore>>,
}

/// A row as it is now: its facts, and how many connections are open.
type Row = (Facts, usize);

impl Seen {
    /// A connection has opened. It counts as open until the result is dropped.
    pub fn visit(&self, client: &Client) -> Visit {
        let now = Instant::now();
        let fresh = || Arc::new(Mutex::new(Facts { connected: now, last: now, decrypted: None, failed: None }));
        let (Some(way), Ok(mut rows)) = (Way::of(client), self.rows.lock()) else { return Visit(fresh()) };
        if !rows.contains_key(&way) && rows.len() >= KEEP {
            // The one quiet for longest, an open one only when all are.
            let oldest = rows.iter().min_by_key(|(_, r)| (Arc::strong_count(r) > 1, r.lock().map_or(now, |f| f.last))).map(|(w, _)| w.clone());
            oldest.and_then(|w| rows.remove(&w));
        }
        let row = rows.entry(way).or_insert_with(fresh).clone();
        if let Ok(mut f) = row.lock() {
            (f.connected, f.last) = (now, now);
        }
        Visit(row)
    }

    /// A port has a new owner: what came by it before was somebody else's.
    pub fn forget_port(&self, port: u16) {
        if let Ok(mut rows) = self.rows.lock() {
            rows.retain(|way, _| way.port() != Some(port));
        }
    }

    fn rows(&self) -> BTreeMap<Way, Row> {
        let rows = self.rows.lock();
        rows.iter().flat_map(|r| r.iter()).filter_map(|(w, r)| Some((w.clone(), (r.lock().ok()?.clone(), Arc::strong_count(r) - 1)))).collect()
    }
}

impl Device {
    fn new(id: String, kind: DeviceKind, port: Option<u16>) -> Self {
        Self { id, kind, session: None, port, shared: false, ca_placed: false, open_connections: 0, handshake_ms_ago: None, connected_ms_ago: None, decrypted: None, handshake_failed: None }
    }

    /// Fill in what was seen `since` this device got its way in: anything earlier was another's.
    fn saw(mut self, row: Option<&Row>, since: Option<Instant>, now: Instant) -> Self {
        let Some((facts, open)) = row else { return self };
        let ago = |t: Instant| since.is_none_or(|s| t >= s).then(|| ms(now.saturating_duration_since(t)));
        self.open_connections = *open;
        self.connected_ms_ago = ago(facts.connected);
        self.decrypted = facts.decrypted.as_ref().and_then(|(host, t)| Some(Decrypted { host: host.clone(), ms_ago: ago(*t)? }));
        self.handshake_failed = facts.failed.as_ref().and_then(|(host, alert, t)| Some(HandshakeFailed { host: host.clone(), ms_ago: ago(*t)?, alert: alert.clone() }));
        self
    }
}

fn ms(d: Duration) -> u64 {
    d.as_millis() as u64
}

/// The devices `device attach` changed, without what only a daemon knows.
pub fn attached(dir: &Path) -> Result<Vec<Device>> {
    Ok(device::journal(dir)?.iter().map(android).collect())
}

fn android(e: &device::Entry) -> Device {
    let port = e.proxy.rsplit(':').next().and_then(|p| p.parse().ok());
    Device { ca_placed: e.ca_file.is_some() && e.ca_placed, ..Device::new(android_id(&e.serial), DeviceKind::Android, port) }
}

pub fn android_id(serial: &str) -> String {
    format!("android:{serial}")
}

pub fn wireguard_id(name: &str) -> String {
    format!("wireguard:{name}")
}

/// Every device known now. An unreadable journal or peer file is an error, never "no devices".
pub async fn list(shared: &Shared, main: SocketAddr, now: Instant) -> Result<Vec<Device>> {
    let dir = &shared.config.config_dir;
    let (peers, journal) = (wireguard::list_peers(dir)?, device::journal(dir)?);
    let simulator = shared.simulator.attached().await;
    let rows = shared.devices.rows();

    // Everything that owns a port, with when it got it.
    let mut owners: Vec<(Device, Option<Instant>)> = journal
        .iter()
        .map(|e| {
            let age = e.attached_unix_ms.map(|t| Duration::from_millis(ms(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()).saturating_sub(t)));
            (android(e), age.and_then(|age| now.checked_sub(age)))
        })
        .collect();
    owners.extend(simulator.map(|(port, since)| (Device::new("simulator".into(), DeviceKind::Simulator, Some(port)), Some(since))));

    let sessions = shared.sessions.lock().map_err(|_| anyhow::anyhow!("sessions lock poisoned"))?;
    let live = |port: u16| port == main.port() || sessions.list(now).iter().any(|s| s.client.port == Some(port));
    let by_port = |source: IpAddr, port: u16| live(port).then(|| sessions.pick(&Client { source, wireguard_peer: None, port: Some(port) }, None));

    let mut out: Vec<Device> = Vec::new();
    for p in &peers {
        let device = Device::new(wireguard_id(&p.name), DeviceKind::Wireguard, None);
        let Some(handshake) = shared.devices.wireguard.get().and_then(|core| core.handshake(p)) else {
            out.push(device); // added since the daemon started, or it runs without WireGuard
            continue;
        };
        let session = sessions.pick(&Client { source: p.address.into(), wireguard_peer: Some(p.name.clone()), port: None }, None);
        let handshake_ms_ago = handshake.map(|t| ms(now.saturating_duration_since(t)));
        out.push(Device { session: Some(session), handshake_ms_ago, ..device.saw(rows.get(&Way::Peer(p.name.clone())), None, now) });
    }
    let ports: Vec<Option<u16>> = owners.iter().map(|(d, _)| d.port).collect();
    for (device, since) in owners {
        let Some(port) = device.port else {
            out.push(device);
            continue;
        };
        let session = by_port(Ipv4Addr::LOCALHOST.into(), port);
        let shared = ports.iter().filter(|p| **p == Some(port)).count() > 1;
        let device = if shared { device } else { device.saw(rows.get(&Way::Local(port)), since, now) };
        out.push(Device { session, shared, ..device });
    }
    for (way, row) in &rows {
        let (id, kind, source, port) = match way {
            Way::Local(p) if !ports.contains(&Some(*p)) => (format!("port:{p}"), DeviceKind::Port, Ipv4Addr::LOCALHOST.into(), *p),
            Way::Address(ip, p) => (format!("address:{}", SocketAddr::new(*ip, *p)), DeviceKind::Address, *ip, *p),
            _ => continue,
        };
        let session = by_port(source, port);
        let (facts, open) = row;
        if *open > 0 || session.is_some() && facts.recent(now) {
            out.push(Device { session, ..Device::new(id, kind, Some(port)).saw(Some(row), None, now) });
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn client(source: &str, port: u16) -> Client {
        Client { source: source.parse().unwrap(), wireguard_peer: None, port: Some(port) }
    }

    #[test]
    fn a_way_in_is_a_peer_an_address_with_its_port_or_a_port_of_this_machine() {
        let address = |ip: &str, port| Some(Way::Address(ip.parse().unwrap(), port));
        for (source, port, way) in [("127.0.0.1", 1, Some(Way::Local(1))), ("::1", 1, Some(Way::Local(1))), ("::ffff:127.0.0.1", 1, Some(Way::Local(1))), ("192.0.2.7", 2, address("192.0.2.7", 2)), ("::ffff:192.0.2.7", 2, address("192.0.2.7", 2))] {
            assert_eq!(Way::of(&client(source, port)), way, "{source}");
        }
        let peer = Client { wireguard_peer: Some("phone".into()), port: None, ..client("10.66.0.2", 0) };
        assert_eq!(Way::of(&peer), Some(Way::Peer("phone".into())));
        assert_eq!(Way::of(&Client { wireguard_peer: None, ..peer }), None);
    }

    #[test]
    fn the_way_quiet_for_longest_makes_room_and_an_open_one_stays() {
        let seen = Seen::default();
        let open = seen.visit(&client("192.0.2.1", 1));
        for port in 2..=KEEP as u16 {
            seen.visit(&client("192.0.2.1", port));
        }
        let ports = || seen.rows().keys().filter_map(Way::port).collect::<Vec<_>>();
        assert_eq!(ports().len(), KEEP);
        seen.visit(&client("192.0.2.1", 2)); // known already: nothing goes, and it is no longer the quietest
        assert_eq!(ports().len(), KEEP);
        seen.visit(&client("192.0.2.1", 1000));
        assert_eq!(ports().len(), KEEP);
        assert!(ports().contains(&1) && ports().contains(&2) && !ports().contains(&3) && ports().contains(&1000));
        drop(open);
        seen.forget_port(1000);
        assert_eq!(ports().len(), KEEP - 1);
        assert!(!ports().contains(&1000));
    }

    #[test]
    fn the_half_hour_starts_when_the_last_connection_closes() {
        let seen = Seen::default();
        let visit = seen.visit(&client("192.0.2.1", 1));
        std::thread::sleep(Duration::from_millis(5));
        let closing = Instant::now();
        drop(visit);
        let (facts, open) = seen.rows().into_values().next().unwrap();
        assert!(open == 0 && facts.connected < closing && facts.last >= closing, "{facts:?}");
        assert!(facts.recent(facts.last + LISTED - Duration::from_nanos(1)) && !facts.recent(facts.last + LISTED));
    }

    #[test]
    fn nothing_seen_before_a_device_got_its_way_in_is_its_own() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let row = (Facts { connected: at(10), last: at(10), decrypted: Some(("a".into(), at(5))), failed: Some(("b".into(), None, at(10))) }, 2);
        let d = Device::new("x".into(), DeviceKind::Android, Some(1)).saw(Some(&row), Some(at(10)), at(12));
        assert_eq!((d.open_connections, d.connected_ms_ago, d.decrypted), (2, Some(2000), None));
        assert_eq!(d.handshake_failed, Some(HandshakeFailed { host: "b".into(), ms_ago: 2000, alert: None }));
    }

    #[test]
    fn a_ca_counts_as_placed_only_once_confirmed() {
        let entry = |ca_file: Option<&str>, ca_placed| device::Entry { serial: "s".into(), previous_proxy: String::new(), proxy: "10.0.2.2:8901".into(), reverse_port: None, ca_file: ca_file.map(str::to_string), ca_cert: None, ca_placed, attached_unix_ms: None };
        for (file, placed, want) in [(Some("/x.0"), true, true), (Some("/x.0"), false, false), (None, true, false)] {
            let d = android(&entry(file, placed));
            assert_eq!((d.ca_placed, d.port, d.id.as_str()), (want, Some(8901), "android:s"));
        }
    }
}
