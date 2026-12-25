//! The devices this daemon can tell apart, and what their traffic has proved (`GET /v1/devices`). A device is one way
//! in: a WireGuard peer, a device `attach` changed, the Simulator's route, or an address or port traffic came by.
//! What was seen is kept in memory only, and never guessed: no fact here says that a device trusts the CA.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use rama::tls::rustls::dep::rustls;
use serde::{Deserialize, Serialize};

use crate::begun::{Asked, Open};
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

/// A TLS connection that ended before the client sent anything in it: during the handshake, or right after.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct HandshakeFailed {
    pub host: String,
    pub ms_ago: u64,
    /// The TLS alert the client answered with. `UnknownCA`, `BadCertificate`, `CertificateUnknown`, `CertificateExpired`,
    /// `CertificateRevoked`, `UnsupportedCertificate` and `AccessDenied` mean the app refused the certificate: it
    /// doesn't trust the CA, or pins its own. Any other means something else went wrong. Absent: the app gave no
    /// reason. Some refuse a certificate that way, often those that pin their own. An app that cancels a request, soon
    /// closes a connection it didn't use, or offers no TLS version or cipher we have looks the same. So such an end never
    /// takes the place of an alert for the same host. A connection kept open unused for 5 seconds that ends without an alert is no failure, and isn't here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Device {
    /// `wireguard:NAME`, `android:SERIAL`, `simulator`, `address:IP:PORT` or `port:PORT`.
    pub id: String,
    pub kind: DeviceKind,
    /// What people call it: the peer's name, an emulator's AVD, an Android phone's own name or else its model (as it was when
    /// attached), or the Simulators running now, which share one route. Absent: not known. Personal data: only here, never in flows,
    /// HAR files, saved runs or the log.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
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
    /// It was attached before the session on its port began (or before the daemon started, for the main port), so
    /// perhaps by an earlier run that never detached it.
    #[serde(default)]
    pub attached_earlier: bool,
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
    /// This phone has not connected since the daemon started, and its settings as saved here lead to an address this machine doesn't have.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_address: Option<OldAddress>,
    /// This phone's line is bad on purpose, or ending. Absent: it isn't, or the daemon is older and doesn't say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<crate::network::NetworkReply>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct OldAddress {
    /// The `Endpoint` in the saved settings. The phone's own may have been changed since.
    pub was: String,
    /// What to put there: this machine's address on its default route, with the same port.
    pub now: String,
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

/// Something seen on a connection.
#[derive(Debug, Clone)]
struct Fact {
    /// When its connection was opened: a device attached later than that didn't open it.
    opened: Instant,
    at: Instant,
    host: String,
    alert: Option<String>,
}

#[derive(Debug, Clone)]
struct Facts {
    /// When each open connection was opened.
    open: Vec<Instant>,
    connected: Instant,
    /// The last time a connection was opened or closed.
    last: Instant,
    decrypted: Vec<Fact>,
    failed: Vec<Fact>,
}

/// Adds the newest fact, and drops those it replaces for every reader: the ones on a connection no younger. One on a younger
/// connection stays, for a device attached between the two. So does an alert when the new one has none (see `saw`).
fn note(facts: &mut Vec<Fact>, new: Fact) {
    facts.retain(|f| f.opened > new.opened || (new.alert.is_none() && f.alert.is_some()));
    facts.push(new);
}

impl Facts {
    /// Whether a device known only from its traffic is still listed, with no connection open.
    fn recent(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.last) < LISTED
    }
}

/// One open connection, telling its row what happens on it.
pub struct Visit {
    row: Arc<Mutex<Facts>>,
    opened: Instant,
    /// On a phone's line: what is under way on it.
    open: Option<Arc<Open>>,
}

impl Visit {
    pub fn on(mut self, open: Option<Arc<Open>>) -> Self {
        self.open = open;
        self
    }

    /// It is passed on unread from now on.
    pub fn unread(&self) {
        self.open.iter().for_each(|o| o.unread());
    }

    /// A request was read, and isn't judged before the result is dropped.
    pub fn asks(&self) -> Option<Asked> {
        self.open.as_ref().map(|o| o.asks())
    }

    pub fn decrypted(&self, host: &str) {
        if let Ok(mut f) = self.row.lock() {
            note(&mut f.decrypted, Fact { opened: self.opened, at: Instant::now(), host: host.into(), alert: None });
        }
    }

    pub fn handshake_failed(&self, host: &str, alert: Option<String>) {
        if let Ok(mut f) = self.row.lock() {
            note(&mut f.failed, Fact { opened: self.opened, at: Instant::now(), host: host.into(), alert });
        }
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        if let Ok(mut f) = self.row.lock() {
            f.last = Instant::now();
            if let Some(i) = f.open.iter().position(|t| *t == self.opened) {
                f.open.swap_remove(i);
            }
        }
    }
}

/// The TLS alert the client sent, if that is what ended the connection.
pub fn alert(error: &(dyn Error + 'static)) -> Option<String> {
    use std::io;
    // The TLS library puts its error in an io::Error. After the handshake that comes with context, and boxed twice by the HTTP server.
    rama::error::error_chain(error).find_map(|e| {
        let e = e.downcast_ref::<io::Error>().or_else(|| e.downcast_ref::<Box<io::Error>>().map(|e| &**e))?;
        match e.get_ref()?.downcast_ref()? {
            rustls::Error::AlertReceived(a) => Some(format!("{a:?}")),
            _ => None,
        }
    })
}

/// Notes whether the client got as far as its hello: a connection opened and dropped unused is no failed handshake.
#[derive(Debug)]
pub struct Hello {
    pub ca: Arc<crate::ca::Ca>,
    /// Where the connection goes, for a client that names no server: one that connects to an IP address doesn't.
    pub host: String,
    pub came: Arc<AtomicBool>,
}

impl rustls::server::ResolvesServerCert for Hello {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.came.store(true, Ordering::Relaxed);
        if hello.server_name().is_none() { self.ca.leaf(&self.host).ok() } else { self.ca.resolve(hello) }
    }
}

/// What has been seen of each way in, since the daemon started.
#[derive(Default)]
pub struct Seen {
    rows: Mutex<BTreeMap<Way, Arc<Mutex<Facts>>>>,
    /// The WireGuard side, once it runs.
    pub wireguard: OnceLock<Arc<WgCore>>,
}

impl Seen {
    /// A connection has opened. It counts as open until the result is dropped.
    pub fn visit(&self, client: &Client) -> Visit {
        let now = Instant::now();
        let fresh = || Arc::new(Mutex::new(Facts { open: vec![], connected: now, last: now, decrypted: vec![], failed: vec![] }));
        let (Some(way), Ok(mut rows)) = (Way::of(client), self.rows.lock()) else { return Visit { row: fresh(), opened: now, open: None } };
        if !rows.contains_key(&way) && rows.len() >= KEEP {
            // The one quiet for longest, an open one only when all are.
            let oldest = rows.iter().min_by_key(|(_, r)| r.lock().map_or((true, now), |f| (!f.open.is_empty(), f.last))).map(|(w, _)| w.clone());
            oldest.and_then(|w| rows.remove(&w));
        }
        let row = rows.entry(way).or_insert_with(fresh).clone();
        if let Ok(mut f) = row.lock() {
            (f.connected, f.last) = (now, now);
            f.open.push(now);
        }
        Visit { row, opened: now, open: None }
    }

    /// A port has a new owner: what came by it before was somebody else's.
    pub fn forget_port(&self, port: u16) {
        if let Ok(mut rows) = self.rows.lock() {
            rows.retain(|way, _| way.port() != Some(port));
        }
    }

    fn rows(&self) -> BTreeMap<Way, Facts> {
        let rows = self.rows.lock();
        rows.iter().flat_map(|r| r.iter()).filter_map(|(w, r)| Some((w.clone(), r.lock().ok()?.clone()))).collect()
    }
}

impl Device {
    fn new(id: String, kind: DeviceKind, port: Option<u16>) -> Self {
        Self { id, kind, names: vec![], session: None, port, shared: false, ca_placed: false, attached_earlier: false, open_connections: 0, handshake_ms_ago: None, connected_ms_ago: None, decrypted: None, handshake_failed: None, old_address: None, network: None }
    }

    /// Fill in what was seen on connections opened `since` this device got its way in: an earlier one is another's, however
    /// recently it was used.
    fn saw(mut self, facts: Option<&Facts>, since: Option<Instant>, now: Instant) -> Self {
        let Some(facts) = facts else { return self };
        let own = |opened: Instant| since.is_none_or(|s| opened >= s);
        let ago = |t: Instant| ms(now.saturating_duration_since(t));
        let newest = |facts: &[Fact]| facts.iter().rfind(|f| own(f.opened)).cloned();
        // A client that leaves without a word says less than the alert it, or another app, gave for that host before.
        let alert = |last: &Fact| facts.failed.iter().rfind(|f| own(f.opened) && f.alert.is_some() && f.host == last.host).cloned();
        let failed = newest(&facts.failed).map(|last| alert(&last).unwrap_or(last));
        self.open_connections = facts.open.iter().filter(|t| own(**t)).count();
        self.connected_ms_ago = own(facts.connected).then(|| ago(facts.connected));
        self.decrypted = newest(&facts.decrypted).map(|f| Decrypted { host: f.host, ms_ago: ago(f.at) });
        self.handshake_failed = failed.map(|f| HandshakeFailed { host: f.host, ms_ago: ago(f.at), alert: f.alert });
        self
    }
}

fn ms(d: Duration) -> u64 {
    d.as_millis() as u64
}

/// The devices `device attach` changed, without what only a daemon knows.
pub fn attached(dir: &Path) -> Result<Vec<Device>> {
    Ok(newest(device::journal(dir)?).iter().map(android).collect())
}

/// One for each serial, the last: an earlier one is an emulator that is off, whose serial another has now.
fn newest(journal: Vec<device::Entry>) -> Vec<device::Entry> {
    let last = |i: usize, e: &device::Entry| !journal[i + 1..].iter().any(|later| later.serial == e.serial);
    journal.iter().enumerate().filter(|(i, e)| last(*i, e)).map(|(_, e)| e.clone()).collect()
}

fn android(e: &device::Entry) -> Device {
    let port = e.proxy.rsplit(':').next().and_then(|p| p.parse().ok());
    Device { ca_placed: e.ca_file.is_some() && e.ca_placed, names: e.name.iter().cloned().collect(), ..Device::new(android_id(&e.serial), DeviceKind::Android, port) }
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
    let (peers, journal) = (wireguard::list_peers(dir)?, newest(device::journal(dir)?));
    let simulator = shared.simulator.attached().await;
    let rows = shared.devices.rows();
    // Before the lock: it reads files.
    let served: Vec<_> = peers
        .iter()
        .map(|p| {
            let served = shared.devices.wireguard.get().and_then(|core| core.handshake(p));
            let old = served.filter(|(_, handshake)| handshake.is_none()).and_then(|_| crate::doctor::old_address(&wireguard::saved_endpoint(dir, &p.name)?, crate::doctor::lan_ip()));
            (p, served, old)
        })
        .collect();

    // Everything that owns a port, with when it got it. The wall clock is read first, right before the other: a pause between
    // them dates an attach too late, which hides a connection, never too early, which would credit it with another's.
    let (clock, tick) = (SystemTime::now(), Instant::now());
    let mut owners: Vec<(Device, Option<Instant>, Option<u64>)> = journal
        .iter()
        .map(|e| {
            let age = e.attached_unix_ms.map(|t| Duration::from_millis(ms(clock.duration_since(UNIX_EPOCH).unwrap_or_default()).saturating_sub(t)));
            (android(e), age.and_then(|age| tick.checked_sub(age)), e.attached_unix_ms)
        })
        .collect();
    owners.extend(simulator.map(|(port, since)| (Device { names: shared.simulator.names(), ..Device::new("simulator".into(), DeviceKind::Simulator, Some(port)) }, Some(since), None)));

    let mut lines = crate::network::phones(shared); // before the sessions are locked
    let sessions = shared.sessions.lock().map_err(|_| anyhow::anyhow!("sessions lock poisoned"))?;
    // Once, not for every row: requests wait for this lock.
    let live: BTreeSet<u16> = sessions.iter().filter_map(|s| s.client.port).chain([main.port()]).collect();
    let by_port = |source: IpAddr, port: u16| live.contains(&port).then(|| sessions.pick(&Client { source, wireguard_peer: None, port: Some(port) }, None));

    let mut out: Vec<Device> = Vec::new();
    for (p, served, old_address) in served {
        let device = Device { names: vec![p.name.clone()], old_address, ..Device::new(wireguard_id(&p.name), DeviceKind::Wireguard, None) };
        let Some((since, handshake)) = served else {
            out.push(device); // it runs without WireGuard, or hasn't read the file yet
            continue;
        };
        let session = sessions.pick(&Client { source: p.address.into(), wireguard_peer: Some(p.name.clone()), port: None }, None);
        let handshake_ms_ago = handshake.map(|t| ms(now.saturating_duration_since(t)));
        out.push(Device { session: Some(session), handshake_ms_ago, network: lines.remove(&p.name), ..device.saw(rows.get(&Way::Peer(p.name.clone())), Some(since), now) });
    }
    let ports: Vec<Option<u16>> = owners.iter().map(|(d, ..)| d.port).collect();
    for (device, since, attached) in owners {
        let Some(port) = device.port else {
            out.push(device);
            continue;
        };
        let session = by_port(Ipv4Addr::LOCALHOST.into(), port);
        let shared = ports.iter().filter(|p| **p == Some(port)).count() > 1;
        let device = if shared { device } else { device.saw(rows.get(&Way::Local(port)), since, now) };
        let began = session.as_deref().and_then(|s| sessions.get(s)).map(|s| s.flows.started_unix_ms());
        out.push(Device { session, shared, attached_earlier: attached.is_some_and(|t| began.is_some_and(|b| t < b)), ..device });
    }
    for (way, facts) in &rows {
        let (id, kind, source, port) = match way {
            Way::Local(p) if !ports.contains(&Some(*p)) => (format!("port:{p}"), DeviceKind::Port, Ipv4Addr::LOCALHOST.into(), *p),
            Way::Address(ip, p) => (format!("address:{}", SocketAddr::new(*ip, *p)), DeviceKind::Address, *ip, *p),
            _ => continue,
        };
        let session = by_port(source, port);
        if !facts.open.is_empty() || session.is_some() && facts.recent(now) {
            out.push(Device { session, ..Device::new(id, kind, Some(port)).saw(Some(facts), None, now) });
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
        let facts = seen.rows().into_values().next().unwrap();
        assert!(facts.open.is_empty() && facts.connected < closing && facts.last >= closing, "{facts:?}");
        assert!(facts.recent(facts.last + LISTED - Duration::from_nanos(1)) && !facts.recent(facts.last + LISTED));
    }

    #[test]
    fn only_connections_opened_since_a_device_got_its_way_in_are_its_own_however_recently_used() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        let fact = |opened, seen, host: &str| Fact { opened: at(opened), at: at(seen), host: host.into(), alert: None };
        let mut decrypted = Vec::new();
        for (opened, seen, host) in [(1, 2, "old"), (10, 11, "own"), (3, 12, "old, still open")] {
            note(&mut decrypted, fact(opened, seen, host));
        }
        let facts = Facts { open: vec![at(3), at(10), at(10)], connected: at(10), last: at(12), decrypted, failed: vec![fact(9, 13, "old")] };
        let see = |since| Device::new("x".into(), DeviceKind::Android, Some(1)).saw(Some(&facts), since, at(14));
        let d = see(Some(at(10)));
        assert_eq!((d.open_connections, d.connected_ms_ago, d.handshake_failed), (2, Some(4000), None));
        assert_eq!(d.decrypted, Some(Decrypted { host: "own".into(), ms_ago: 3000 }), "another's newer request hides nothing");
        assert_eq!(see(None).decrypted.unwrap().host, "old, still open");
        let none = see(Some(at(11)));
        assert_eq!((none.open_connections, none.connected_ms_ago, none.decrypted), (0, None, None));
        // What replaces an older fact for everyone takes its place.
        let mut same = vec![fact(1, 2, "a")];
        note(&mut same, fact(1, 3, "b"));
        assert!(same.len() == 1 && same[0].host == "b");
    }

    #[test]
    fn a_leave_without_a_word_hides_no_alert_for_its_host_and_only_an_alert_of_the_same_device_hides_it() {
        let t = Instant::now();
        let at = |s: u64| t + Duration::from_secs(s);
        // (opened, host, alert), each seen a second after it was opened; then since when to look, and what shows.
        type Left = (u64, &'static str, Option<&'static str>);
        let cases: [(&[Left], u64, Left); 6] = [
            (&[(1, "a", Some("UnknownCA")), (3, "a", None), (5, "a", None)], 0, (1, "a", Some("UnknownCA"))),
            (&[(1, "a", Some("UnknownCA")), (3, "b", None)], 0, (3, "b", None)),
            (&[(1, "a", Some("UnknownCA")), (3, "b", None), (5, "a", None)], 0, (1, "a", Some("UnknownCA"))),
            (&[(1, "a", Some("UnknownCA")), (3, "a", None)], 2, (3, "a", None)),
            (&[(1, "a", Some("UnknownCA")), (3, "a", Some("CloseNotify"))], 0, (3, "a", Some("CloseNotify"))),
            (&[(1, "a", None), (3, "a", Some("UnknownCA"))], 0, (3, "a", Some("UnknownCA"))),
        ];
        for (left, since, (opened, host, alert)) in cases {
            let mut facts = Facts { open: vec![], connected: t, last: t, decrypted: vec![], failed: vec![] };
            for (opened, host, alert) in left {
                note(&mut facts.failed, Fact { opened: at(*opened), at: at(opened + 1), host: (*host).into(), alert: alert.map(str::to_string) });
            }
            assert!(facts.failed.len() <= 2, "bounded: {facts:?}");
            let d = Device::new("x".into(), DeviceKind::Android, Some(1)).saw(Some(&facts), Some(at(since)), at(10));
            assert_eq!(d.handshake_failed, Some(HandshakeFailed { host: host.into(), ms_ago: (9 - opened) * 1000, alert: alert.map(str::to_string) }), "{left:?}");
        }
    }

    #[test]
    fn a_ca_counts_as_placed_only_once_confirmed() {
        let entry = |ca_file: Option<&str>, ca_placed| device::Entry { serial: "s".into(), previous_proxy: String::new(), proxy: "10.0.2.2:8901".into(), reverse_port: None, ca_file: ca_file.map(str::to_string), ca_cert: None, ca_placed, ca_folder_made: false, attached_unix_ms: None, name: None };
        for (file, placed, want) in [(Some("/x.0"), true, true), (Some("/x.0"), false, false), (None, true, false)] {
            let d = android(&entry(file, placed));
            assert_eq!((d.ca_placed, d.port, d.id.as_str()), (want, Some(8901), "android:s"));
        }
    }
}
