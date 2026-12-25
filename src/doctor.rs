//! `zesty-fault-proxy doctor`: pre-flight checks on this machine (docs/spec/04-cli.md). Each check says ok, warn or fail,
//! with the evidence and a one-line fix. It never changes a device or a setting (`adb devices` may start adb's own
//! server), and never runs a fix. What the daemon has seen comes from its API; asking other tools is done here.

use std::net::{IpAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::client::Client;
use crate::devices::{self, Device, DeviceKind, DevicesReply, OldAddress};
use crate::simulator;
use crate::wireguard;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "CheckStatus")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

/// What a check is about: fixed words, for a program to tell checks apart by.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(rename = "CheckKind")]
pub enum Kind {
    Daemon,
    Ca,
    ControlSecret,
    CaExpiry,
    MacProxy,
    Firewall,
    AndroidProxy,
    AttachedDevice,
    DeviceJournal,
    WireguardEndpoint,
    WireguardPeer,
    TlsHandshake,
    SimulatorRoute,
    SimulatorTraffic,
    SimulatorHttp3,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[schemars(rename = "DoctorCheck")]
pub struct Check {
    pub kind: Kind,
    pub name: String,
    /// The `id` in `/v1/devices` of the device it is about.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub status: Status,
    /// It couldn't be looked at, or not judged: `status` is `warn`, and means neither yes nor no.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    #[schemars(default)]
    pub unknown: bool,
    /// What is wrong, in a sentence; absent when `status` is `ok`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
    /// The evidence.
    pub detail: String,
    /// What to do, for a person to read. Never run this text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    /// The fix as a program's arguments, when it only undoes a change of zesty-fault-proxy's own. Run it without a shell, and
    /// only when a person asks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run: Option<Vec<String>>,
    /// How to reverse the fix, when it can be.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct DoctorReply {
    /// The worst of the checks.
    pub status: Status,
    pub checks: Vec<Check>,
}

fn good(kind: Kind, name: &str, detail: impl Into<String>) -> Check {
    Check { kind, name: name.into(), device: None, status: Status::Ok, unknown: false, problem: None, detail: detail.into(), fix: None, run: None, undo: None }
}

/// A warning or a failure always says what is wrong, why we think so, and what to do.
fn bad(kind: Kind, name: &str, status: Status, problem: &str, detail: impl Into<String>, fix: &str) -> Check {
    Check { status, problem: Some(problem.into()), fix: Some(fix.into()), ..good(kind, name, detail) }
}

/// What couldn't be looked at. Never `ok`, and never what is only true of a look that found nothing.
fn unseen(kind: Kind, name: &str, problem: &str, why: impl Into<String>, fix: &str) -> Check {
    Check { unknown: true, ..bad(kind, name, Status::Warn, problem, why, fix) }
}

impl Check {
    fn on(self, device: String) -> Self {
        Self { device: Some(device), ..self }
    }

    fn undo(self, how: String) -> Self {
        Self { undo: Some(how), ..self }
    }

    /// The fix is this command of ours. It undoes something, so it has no undo of its own.
    fn run(self, args: &[&str]) -> Self {
        let run: Vec<String> = std::iter::once("zesty-fault-proxy").chain(args.iter().copied()).map(str::to_string).collect();
        // The serial is a device's word: `run` takes no shell, but a person pastes `fix` into one.
        let fix = if args.iter().all(|a| pasteable(a)) { run.join(" ") } else { "detach it with zesty-fault-proxy device detach; its serial has characters a shell would act on, so quote it".into() };
        Self { fix: Some(fix), run: Some(run), undo: None, ..self }
    }
}

/// Asks the daemon, for a few seconds: a frozen one would hold up everything else that there is to say.
async fn ask(c: &Client, path: &str) -> anyhow::Result<Value> {
    const LIMIT: Duration = Duration::from_secs(5);
    tokio::time::timeout(LIMIT, c.ok("GET", path, None)).await.map_err(|_| anyhow::anyhow!("it gave no answer in {} s", LIMIT.as_secs()))?
}

/// Every check, in order. `client`: or why there is none, such as no control secret yet.
pub async fn run(dir: &Path, client: Result<&Client, &anyhow::Error>, binary: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    // Its main proxy port, once it has said yes.
    let main = match client {
        Ok(c) => match ask(c, "/v1/health").await {
            Ok(h) => h["proxy"].as_str().and_then(|p| p.rsplit(':').next()?.parse::<u16>().ok().map(|port| (p.to_string(), port))).ok_or_else(|| daemon_problem(&anyhow::anyhow!("what answers at {} doesn't look like zesty-fault-proxy", c.addr))),
            Err(e) => Err(daemon_problem(&e)),
        },
        Err(e) => Err(daemon_problem(e)),
    };
    let client = client.ok();
    let (main, proxy, daemon) = match main {
        Ok((proxy, port)) => (Some(port), Some(proxy.clone()), good(Kind::Daemon, "daemon", format!("running, proxy {proxy}"))),
        Err(problem) => (None, None, problem),
    };
    out.push(daemon);
    out.extend(files(dir));
    // Ports a device may legitimately point at: the main proxy and every session's own port. None: the daemon didn't say, so
    // nobody knows whether a device is in use.
    let mut ports: Option<Vec<u16>> = None;
    if let (Some(c), Some(main)) = (client, main)
        && let Ok(reply) = ask(c, "/v1/sessions").await
        && let Ok(sessions) = crate::client::list(&reply, "sessions", "which sessions there are")
    {
        ports = Some(sessions.iter().filter_map(|s| s["client"]["port"].as_u64()).map(|p| p as u16).chain([main]).collect());
    }
    let ports = ports.as_deref();
    let lan = lan_ip();
    let seen: Option<Vec<Device>> = match (client, main) {
        (Some(c), Some(_)) => ask(c, "/v1/devices").await.ok().and_then(|v| serde_json::from_value::<DevicesReply>(v).ok()).map(|r| r.devices),
        _ => None,
    };
    if cfg!(target_os = "macos") {
        out.push(mac_proxy(run_cmd("scutil", &["--proxy"]).await));
        if !only_here(proxy.as_deref(), seen.as_deref()) {
            out.push(firewall(binary).await);
        }
    }
    if main.is_some() && seen.is_none() {
        out.push(unseen(Kind::TlsHandshake, "devices' traffic", "What the devices' traffic has shown isn't known.", "the daemon doesn't say which devices it has seen: it is older than this program, or can't read a file", "look at its log; restart it if it is older"));
    }
    let seen = seen.unwrap_or_default();
    let journal = crate::device::journal(dir);
    // Attached emulators that aren't there now, with what has their serial instead.
    let mut away: Vec<(&crate::device::Entry, String)> = Vec::new();
    for e in journal.iter().flatten().filter(|e| crate::device::is_emulator(&e.serial)) {
        let said = run_cmd("adb", &["-s", &e.serial, "emu", "avd", "name"]).await;
        away.extend(said.ok().and_then(|s| crate::device::said_name(&s)).filter(|now| !crate::device::may_be(e, Some(now))).map(|now| (e, now)));
    }
    let instead = |e: &crate::device::Entry| away.iter().find(|(a, _)| *a == e).map(|(_, now)| now);
    let ours: Vec<&str> = journal.iter().flatten().filter(|e| instead(e).is_none()).map(|e| e.serial.as_str()).collect();
    out.extend(android(dir, lan, ports, &ours).await);
    out.extend(wireguard_endpoints(dir, lan, &seen));
    out.extend(simulator(dir, client.filter(|_| main.is_some())).await);
    match &journal {
        Ok(entries) => {
            for e in entries {
                if let (Some(was), Some(now)) = (&e.name, instead(e)) {
                    out.push(bad(Kind::AttachedDevice, &format!("attached {}", e.serial), Status::Warn, "An emulator that isn't running was left attached.", format!("{was} had this serial and still has the proxy {}; {now} has the serial now", e.proxy), "start that emulator again on the same port, then detach it with zesty-fault-proxy device detach").on(devices::android_id(&e.serial)));
                    continue;
                }
                // None: this device isn't connected, so nobody can say.
                let reversed = match e.reverse_port {
                    Some(port) => run_cmd("adb", &["-s", &e.serial, "reverse", "--list"]).await.ok().map(|list| has_reverse(&list, port)),
                    None => Some(true),
                };
                let earlier = seen.iter().any(|d| d.id == devices::android_id(&e.serial) && d.attached_earlier);
                out.push(attached(e, known(ports, &e.proxy, true).await, reversed, earlier));
            }
        }
        Err(e) => out.push(bad(Kind::DeviceJournal, "device journal", Status::Fail, "The record of changed devices can't be read.", format!("{e:#}"), "undo its devices by hand, then move the file aside")),
    }
    out.extend(seen.iter().flat_map(traffic));
    out
}

/// Why the daemon couldn't be asked. "Not running" only when nothing listens there: any other may be in use.
fn daemon_problem(e: &anyhow::Error) -> Check {
    let kind = e.downcast_ref::<std::io::Error>().map(std::io::Error::kind);
    if kind == Some(std::io::ErrorKind::NotFound) {
        // The secret's file: the first start makes it.
        return bad(Kind::Daemon, "daemon", Status::Fail, "The zesty-fault-proxy daemon hasn't been started here yet.", format!("{e:#}"), "start it: zesty-fault-proxy start --target api.example.com, with your own hosts: without them, the writes of an app that keeps trying are real. If it was started with another folder, name that in FAULT_PROXY_HOME");
    }
    if kind == Some(std::io::ErrorKind::ConnectionRefused) {
        return bad(Kind::Daemon, "daemon", Status::Fail, "The zesty-fault-proxy daemon isn't running.", format!("{e:#}"), "start it: zesty-fault-proxy start --target api.example.com, with your own hosts: without them, the writes of an app that keeps trying are real. If it runs on another control port, say where in FAULT_PROXY_CONTROL");
    }
    bad(Kind::Daemon, "daemon", Status::Fail, "The zesty-fault-proxy daemon can't be asked.", format!("{e:#}"), "check FAULT_PROXY_CONTROL (its address) and FAULT_PROXY_HOME (the folder with its secret)")
}

/// The daemon's ports, or none at all where it didn't say and nobody listens at the port of `proxy`: then the device has no network, whoever
/// set that. None: somebody listens there, or it can't be told. `ours`: the device is attached.
async fn known<'a>(ports: Option<&'a [u16]>, proxy: &str, ours: bool) -> Option<&'a [u16]> {
    let Some((host, port)) = proxy.rsplit_once(':') else { return ports };
    // An emulator's name for this machine. 127.0.0.1 is the device itself, such as an ad blocker on it, unless `attach` let adb carry the port here.
    if ports.is_some() || !(host == "10.0.2.2" || ours && host == "127.0.0.1") {
        return ports;
    }
    let looked = tokio::time::timeout(crate::start::REFUSED + Duration::from_secs(1), tokio::net::TcpStream::connect(("127.0.0.1", port.parse::<u16>().ok()?))).await;
    matches!(looked, Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused).then_some(&[])
}

/// What to do about a device while the daemon doesn't say which ports are its own.
const ASK_FIRST: &str = "nothing yet, as a test may be using it: get the daemon check above to ok, then run doctor again";

/// A device `attach` changed: fine while its port is live, else left behind. Only that device is detached: others may
/// be in use.
fn attached(e: &crate::device::Entry, ports: Option<&[u16]>, reversed: Option<bool>, earlier: bool) -> Check {
    let name = format!("attached {}", e.serial);
    let Some(ports) = ports else {
        return unseen(Kind::AttachedDevice, &name, "doctor can't tell whether this device is in use.", format!("its proxy is {}, and the daemon didn't say which ports are its own", e.proxy), ASK_FIRST).on(devices::android_id(&e.serial));
    };
    let live = e.proxy.rsplit(':').next().and_then(|p| p.parse().ok()).is_some_and(|p| ports.contains(&p));
    let detach = ["device", "detach", "--", &e.serial];
    let check = match (live, reversed) {
        (false, _) => bad(Kind::AttachedDevice, &name, Status::Warn, "This device was left attached.", format!("its changes are not undone, and nothing of ours listens on {}", e.proxy), "").run(&detach),
        (true, Some(false)) => bad(Kind::AttachedDevice, &name, Status::Warn, "This phone's way to zesty-fault-proxy is gone, so its requests fail.", format!("its proxy is still {}, but adb no longer carries that port to this machine. Attach it again after detaching", e.proxy), "").run(&detach),
        (true, None) => unseen(Kind::AttachedDevice, &name, "This phone's way to zesty-fault-proxy couldn't be looked at.", format!("its proxy is {}, a live zesty-fault-proxy port, but adb can't reach the phone now", e.proxy), "connect the phone, then run doctor again"),
        (true, Some(true)) => {
            let mut detail = format!("proxy {}, a live zesty-fault-proxy port", e.proxy);
            if earlier {
                detail += "; attached before this session or daemon started, so perhaps left by an earlier run";
            }
            good(Kind::AttachedDevice, &name, detail)
        }
    };
    check.on(devices::android_id(&e.serial))
}

/// Whether `adb reverse --list` has our port: each line ends with the device's side and this machine's.
fn has_reverse(list: &str, port: u16) -> bool {
    let port = format!("tcp:{port}");
    list.lines().any(|l| l.split_whitespace().rev().take(2).filter(|p| *p == port).count() == 2)
}

/// Whether text from a device may stand in a command someone will paste: nothing a shell would act on.
pub fn pasteable(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || ".:_-[]".contains(c))
}

/// The TLS alerts that say a client refused the certificate itself.
const REFUSALS: &[&str] = &["UnknownCA", "BadCertificate", "CertificateUnknown", "CertificateExpired", "CertificateRevoked", "UnsupportedCertificate", "AccessDenied"];

/// What a device's traffic shows is wrong.
fn traffic(d: &Device) -> Vec<Check> {
    let mut out = Vec::new();
    let peer = d.id.strip_prefix("wireguard:").filter(|_| d.kind == DeviceKind::Wireguard);
    if let Some(peer) = peer {
        let name = format!("wireguard peer {peer}");
        if d.session.is_none() {
            out.push(bad(Kind::WireguardPeer, &name, Status::Warn, "The running daemon doesn't serve this peer.", "the daemon runs without --wireguard, or can't read the peer files (then its log says so)", "restart it with zesty-fault-proxy serve --wireguard; if it runs with it, look at zesty-fault-proxy wg peer list"));
        } else if d.handshake_ms_ago.is_none() {
            out.push(bad(Kind::WireguardPeer, &name, Status::Warn, "This peer has not connected.", "no WireGuard handshake since the daemon started", "turn the tunnel on in the phone's WireGuard app; if it is on, check the endpoint and the firewall"));
        }
        if let (Some(line), Some(session)) = (&d.network, &d.session) {
            use crate::network::Now;
            let how = match line.line {
                Now::Slow | Now::Off => "it is slow", // one that is off isn't in the list
                Now::Lift => "nothing passes, as in a lift",
                Now::Ending => "it is being switched off, and something that the phone had begun isn't done yet",
            };
            let left = line.left_secs.map(|s| format!(", for {s} s more")).unwrap_or_default();
            let by = line.by.as_deref().map(|b| format!(", switched on by {b}")).unwrap_or_default();
            let check = bad(Kind::WireguardPeer, &name, Status::Warn, "This phone's line is bad on purpose.", format!("{how}{left}{by}. It ends by itself"), "nothing: it is off as soon as that is done");
            out.push(if line.line == Now::Ending { check } else { check.run(&["--session", session, "network", "off"]) });
        }
    }
    if let Some(f) = &d.handshake_failed
        // An app that works leaves unused connections behind too: without an alert, those are no problem.
        && d.decrypted.as_ref().is_none_or(|ok| f.ms_ago < ok.ms_ago && (f.alert.is_some() || f.host != ok.host))
    {
        let ago = f.ms_ago / 1000;
        const TRUST: &str = "trust the CA on the device, and in the app's debug build on Android (docs/testable-apps.md); an app that pins its certificate can't be decrypted";
        const ENDED: &str = "A TLS connection ended before the app sent a request.";
        let (problem, detail, fix) = match f.alert.as_deref() {
            Some(alert) if REFUSALS.contains(&alert) && d.ca_placed => (
                "Our certificate was refused, though the CA is on this device.",
                format!("{} {ago} s ago: the TLS alert was {alert}. device attach put the CA in the user store, but not every app looks there", f.host),
                "If it was Chrome or a web page in an app: close that app fully and open it again, as it may have read the store before the CA was there. If it was an app of yours, its debug build must trust user CAs (docs/testable-apps.md); one that pins its certificate can't be decrypted".into(),
            ),
            Some(alert) if REFUSALS.contains(&alert) => ("An app refused our certificate.", format!("{} {ago} s ago: the app answered with the TLS alert {alert}", f.host), TRUST.to_string()),
            Some(alert) => (ENDED, format!("{} {ago} s ago: the app sent the TLS alert {alert}, which doesn't blame the certificate", f.host), "try the request again; if it keeps failing, look up that alert".into()),
            None => (ENDED, format!("{} {ago} s ago, and the app gave no reason: it may have refused our certificate (one that pins its own often leaves like this), cancelled the request, didn't need the connection, or offered no TLS version or cipher we have", f.host), format!("try the request again. If every one ends like this: {TRUST}")),
        };
        out.push(bad(Kind::TlsHandshake, &format!("tls {}", d.id), Status::Warn, problem, detail, &fix));
    }
    out.into_iter().map(|c| c.on(d.id.clone())).collect()
}

/// Who else may read it, and how to end that. None: nobody.
#[cfg(unix)]
fn others_read(_: &Path, m: &std::fs::Metadata) -> std::io::Result<Option<(String, String)>> {
    let open = std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o077 != 0;
    Ok(open.then(|| ("is readable by others".into(), "chmod 600 ".into())))
}

#[cfg(windows)]
fn others_read(path: &Path, _: &std::fs::Metadata) -> std::io::Result<Option<(String, String)>> {
    let who = zesty_windows::strangers_at(path)?;
    Ok((!who.is_empty()).then(|| (format!("is open to {}", who.join(", ")), "move it into a folder of your own, and take the rights of others away: ".into())))
}

fn files(dir: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    for (kind, name, file) in [(Kind::Ca, "ca", "ca.pem"), (Kind::ControlSecret, "control secret", "control-secret")] {
        let path = dir.join(file);
        out.push(match std::fs::metadata(&path).and_then(|m| Ok((others_read(&path, &m)?, m))) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => unseen(kind, name, "A file zesty-fault-proxy needs couldn't be looked at.", format!("{}: {e}", path.display()), "check who may read that folder"),
            Err(_) => bad(kind, name, Status::Warn, "A file zesty-fault-proxy needs isn't there yet.", format!("{} missing", path.display()), "zesty-fault-proxy serve creates it"),
            Ok((Some((how, fix)), _)) => {
                bad(kind, name, Status::Fail, "Other users of this machine can read a secret.", format!("{} {how}", path.display()), &format!("{fix}{}", path.display()))
            }
            Ok((None, m)) if m.len() == 0 => bad(kind, name, Status::Fail, "A file zesty-fault-proxy needs is empty: the start that made it was cut short.", format!("{} is empty", path.display()), "start zesty-fault-proxy serve again: it makes a new one"),
            Ok(_) => good(kind, name, format!("{} ({})", path.display(), if cfg!(windows) { "yours alone" } else { "0600" })),
        });
    }
    // Missing or empty, it is told above.
    let pem = std::fs::read(dir.join("ca.pem")).map(|b| String::from_utf8_lossy(&b).into_owned());
    if !matches!(&pem, Ok(p) if p.is_empty()) && !matches!(&pem, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        let ca = pem.map_err(anyhow::Error::from).and_then(|pem| crate::ca::Ca::from_pem(&pem));
        out.push(match ca.as_ref().map(|ca| (ca, x509_parser::parse_x509_certificate(ca.cert_der()))) {
            Ok((ca, Ok((_, cert)))) => ca_expiry((cert.validity().not_after.timestamp() - time::OffsetDateTime::now_utc().unix_timestamp()) / 86_400, &crate::control::fingerprint(ca.cert_der())),
            Ok((_, Err(e))) => unseen(Kind::CaExpiry, "ca expiry", UNREAD, e.to_string(), NEW_CA),
            Err(e) => unseen(Kind::CaExpiry, "ca expiry", UNREAD, format!("{e:#}"), NEW_CA),
        });
    }
    out
}

const UNREAD: &str = "The CA can't be read, so nobody knows how long it is valid.";
const NEW_CA: &str = "check who may read ca.pem; if it is damaged, move it aside and start again: a new one is made, and devices must trust that";

fn ca_expiry(days: i64, fp: &str) -> Check {
    match days {
        d if d < 0 => bad(Kind::CaExpiry, "ca expiry", Status::Fail, "The CA has expired: every device refuses it.", format!("expired ({fp})"), "move ca.pem aside; serve makes a new one (devices must trust it again)"),
        d if d < 30 => bad(Kind::CaExpiry, "ca expiry", Status::Warn, "The CA expires soon.", format!("expires in {d} days ({fp})"), "plan a new CA and re-trust it on devices"),
        d => good(Kind::CaExpiry, "ca expiry", format!("{d} days left, sha256 {fp}")),
    }
}

/// The Mac's own proxy should be off, so runs stay scoped to the devices pointed at zesty-fault-proxy.
fn mac_proxy(scutil: Result<String, NotRun>) -> Check {
    const UNSEEN: &str = "Whether this Mac's own proxy is on couldn't be looked at.";
    const LOOK: &str = "look yourself: System Settings → Network → Details → Proxies";
    let scutil = match scutil {
        Ok(s) if s.contains("<dictionary>") => s,
        Ok(_) => return unseen(Kind::MacProxy, "mac proxy", UNSEEN, "scutil --proxy printed no settings", LOOK),
        Err(e) => return unseen(Kind::MacProxy, "mac proxy", UNSEEN, e.why, LOOK),
    };
    let on = |key: &str| scutil.lines().any(|l| l.trim() == format!("{key} : 1"));
    if on("HTTPEnable") || on("HTTPSEnable") {
        bad(Kind::MacProxy, "mac proxy", Status::Warn, "This Mac's own proxy is on.", "this Mac's HTTP/HTTPS proxy is on: its own traffic goes through it too", "System Settings → Network → Details → Proxies, unless you meant it")
    } else {
        good(Kind::MacProxy, "mac proxy", "off")
    }
}

/// The Simulator's PAC, on every network service (the Mac may have changed networks since).
async fn simulator(dir: &Path, client: Option<&Client>) -> Vec<Check> {
    const ROUTE: &str = "Whether the Simulator's route is as it should be couldn't be looked at.";
    let unseen_route = |why: String| unseen(Kind::SimulatorRoute, "simulator route", ROUTE, why, "look yourself: System Settings → Network → Details → Proxies → Automatic proxy configuration").on("simulator".into());
    let journal = simulator::journal(dir);
    let held = match &journal {
        Ok(Some(_)) => match simulator::lock(dir) {
            Ok(l) => l.is_none(),
            Err(e) => return vec![unseen_route(format!("whether a daemon holds it can't be told: {e:#}"))],
        },
        _ => false,
    };
    let attached = journal.as_ref().ok().and_then(|j| j.clone()).filter(|_| held);
    let pacs = simulator::services().and_then(|all| {
        anyhow::ensure!(!all.is_empty(), "networksetup named no network service");
        all.into_iter().map(|(name, device)| Ok((simulator::pac(&name)?, name, device))).collect::<anyhow::Result<Vec<_>>>()
    });
    let mut out = match pacs {
        Ok(pacs) => simulator_route(journal, held, simulator::primary_device().ok().as_deref(), &pacs),
        Err(e) => {
            // What the journal alone says is still true.
            let mut out = if held { Vec::new() } else { simulator_route(journal, false, None, &[]) };
            // Only a Mac has the route.
            if cfg!(target_os = "macos") || attached.is_some() {
                out.push(unseen_route(format!("{e:#}")));
            }
            out
        }
    };
    let Some(attached) = attached else { return out };
    // Only a decrypted request has a path.
    let seen = match client {
        Some(c) => ask(c, &format!("/v1/sessions/{}/flows?limit=1&path=/**&since={}", attached.session, attached.newest_flow)).await.and_then(|v| Ok(crate::client::list(&v, "flows", "whether a request came")?.len())),
        None => Err(anyhow::anyhow!("the daemon can't be asked: see above")),
    };
    if let Err(e) = &seen {
        out.push(unseen(Kind::SimulatorTraffic, "simulator traffic", "Whether traffic from the Simulator is read isn't known.", format!("{e:#}"), "look in zesty-fault-proxy flows for a request of the app").on("simulator".into()));
    }
    if matches!(seen, Ok(0)) {
        out.push(bad(Kind::SimulatorTraffic, "simulator traffic", Status::Warn, "No traffic from the Simulator has been read yet.", format!("session {} has not seen one decrypted request since the Simulator was attached: the app may be going past zesty-fault-proxy, to the real API", attached.session), "open the app on a screen that calls a target, then run doctor again. Still nothing: try a new Simulator, and check that the app trusts the CA").on("simulator".into()));
    }
    let remembered = simulator::look(&attached.hosts);
    if let Err(e) = &remembered {
        out.push(unseen(Kind::SimulatorHttp3, "simulator http/3", "Whether web pages in the Simulator go past zesty-fault-proxy couldn't be looked at.", format!("{e:#}"), "trust no result without a flow that shows it").on("simulator".into()));
    }
    out.extend(remembered.unwrap_or_default().into_iter().map(|w| bad(Kind::SimulatorHttp3, "simulator http/3", Status::Warn, "Web pages in the Simulator may go past zesty-fault-proxy.", w, "trust no result without a flow that shows it").on("simulator".into())));
    out
}

/// `held`: a running daemon has the route. A PAC of ours is fine only then, and on the service that carries the traffic.
fn simulator_route(journal: anyhow::Result<Option<simulator::Journal>>, held: bool, primary: Option<&str>, pacs: &[(simulator::Pac, String, String)]) -> Vec<Check> {
    const NAME: &str = "simulator route";
    /// Not `restore`, which would detach the devices in use too.
    const DETACH: &[&str] = &["simulator", "detach"];
    let mut out = Vec::new();
    let journal = match journal {
        Ok(j) => j,
        Err(e) => return vec![bad(Kind::SimulatorRoute, NAME, Status::Fail, "The record of this Mac's changed proxy settings can't be read.", format!("{e:#}"), "check the Mac's proxy settings by hand, then move the file aside")],
    };
    for (pac, service, device) in pacs.iter().filter(|(p, ..)| p.url.as_deref().is_some_and(simulator::is_ours)) {
        let ours = journal.as_ref().is_some_and(|j| j.device == *device);
        let stale = journal.as_ref().is_some_and(|j| Some(&j.pac) != pac.url.as_ref());
        out.push(match (pac.on, ours && held) {
            (true, true) if stale => bad(Kind::SimulatorRoute, NAME, Status::Fail, "The Simulator bypasses zesty-fault-proxy for the newest targets.", format!("macOS did not take the session's new targets on {service}: they go straight to the real API, with no faults and no write block"), "zesty-fault-proxy simulator detach, then attach again"),
            (true, true) if primary == Some(device) => good(Kind::SimulatorRoute, NAME, format!("PAC on for {service}. Whether an app follows it, only its flows show")),
            (true, true) if primary.is_none() => unseen(Kind::SimulatorRoute, NAME, "Whether the Simulator goes through zesty-fault-proxy couldn't be looked at.", format!("the PAC is on for {service}, but which network carries this Mac's traffic can't be told"), "is this Mac on a network? Then trust no result without a flow that shows it"),
            (true, true) => bad(Kind::SimulatorRoute, NAME, Status::Fail, "The Simulator bypasses zesty-fault-proxy.", format!("the PAC is on {service}, but this Mac's traffic now goes another way: the Simulator bypasses faults and the write block"), "zesty-fault-proxy simulator detach, then attach again"),
            (true, false) => {
                let set = |on: &str| format!("networksetup -setautoproxystate \"{service}\" {on}");
                let c = bad(
                    Kind::SimulatorRoute,
                    NAME,
                    Status::Fail,
                    "A Simulator route was left on.",
                    format!("zesty-fault-proxy's PAC is on for {service} with no daemon behind it: its hosts go straight to the real API, with no faults and no write block"),
                    &format!("{} (unless another zesty-fault-proxy home uses it)", set("off")),
                );
                if ours { c.run(DETACH) } else { c.undo(set("on")) }
            }
            (false, _) => good(Kind::SimulatorRoute, NAME, format!("off; zesty-fault-proxy's address is still stored on {service} (macOS can't clear it), unused")),
        });
    }
    if held && !pacs.iter().any(|(p, ..)| p.on && p.url.as_deref().is_some_and(simulator::is_ours)) {
        out.push(bad(Kind::SimulatorRoute, NAME, Status::Fail, "The Simulator bypasses zesty-fault-proxy.", "attached, but the PAC is not on in this Mac's settings (changed by hand, or another network location): the Simulator bypasses faults and the write block", "switch back, or zesty-fault-proxy simulator detach"));
    }
    if let Some(j) = journal.filter(|_| !held) {
        out.push(bad(Kind::SimulatorRoute, NAME, Status::Warn, "A Simulator route was not undone.", format!("changes to {} not undone", j.service), "").run(DETACH));
    }
    out.into_iter().map(|c| c.on("simulator".into())).collect()
}

/// Whether the daemon is reached from this machine alone, so that no firewall matters: its proxy, and no phone over
/// WireGuard, which always listens to the network. False when it didn't say.
fn only_here(proxy: Option<&str>, seen: Option<&[Device]>) -> bool {
    proxy.and_then(|p| p.parse::<std::net::SocketAddr>().ok()).is_some_and(|p| p.ip().is_loopback())
        && seen.is_some_and(|seen| !seen.iter().any(|d| d.kind == DeviceKind::Wireguard && d.session.is_some()))
}

async fn firewall(binary: &Path) -> Check {
    const FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let bin = binary.to_string_lossy();
    firewall_says(run_cmd(FW, &["--getglobalstate"]).await, run_cmd(FW, &["--getappblocked", &bin]).await, &bin)
}

fn firewall_says(state: Result<String, NotRun>, blocked: Result<String, NotRun>, bin: &str) -> Check {
    const UNSEEN: &str = "Whether the firewall keeps phones out couldn't be looked at.";
    const LOOK: &str = "look yourself: System Settings → Network → Firewall";
    let (state, blocked) = match (state, blocked) {
        (Ok(state), _) if state.contains("(State = 0)") => return good(Kind::Firewall, "firewall", "macOS application firewall is off"),
        (Err(e), _) | (_, Err(e)) => return unseen(Kind::Firewall, "firewall", UNSEEN, e.why, LOOK),
        (Ok(state), Ok(blocked)) => (state, blocked),
    };
    if state.contains("(State = 2)") {
        bad(Kind::Firewall, "firewall", Status::Warn, "The firewall keeps phones out.", "it blocks all incoming connections", "System Settings → Network → Firewall → Options: switch off \"Block all incoming connections\"")
    } else if !state.contains("(State = 1)") {
        unseen(Kind::Firewall, "firewall", UNSEEN, format!("socketfilterfw said: {}", state.trim()), LOOK)
    } else if blocked.contains("permitted") {
        good(Kind::Firewall, "firewall", format!("{bin} may accept incoming connections"))
    } else {
        bad(Kind::Firewall, "firewall", Status::Warn, "The firewall may keep phones out.", format!("{bin} is not allowed yet: phones and WireGuard can't reach it"), "run zesty-fault-proxy serve once and click Allow (each rebuild of the binary asks again)")
    }
}

/// Each adb device's global proxy: empty, or pointing at a live zesty-fault-proxy port on this Mac. `ours`: the attached ones.
async fn android(dir: &Path, lan: Option<IpAddr>, ports: Option<&[u16]>, ours: &[&str]) -> Vec<Check> {
    let list = match run_cmd("adb", &["devices"]).await {
        Ok(list) if list.contains("List of devices attached") => list,
        Err(e) if e.missing => return Vec::new(), // nobody tests Android here
        other => return vec![unseen(Kind::AndroidProxy, "android", "Whether Android devices point at zesty-fault-proxy couldn't be looked at.", other.map_or_else(|e| e.why, |_| "adb devices printed no list".into()), "run adb devices yourself; adb kill-server often helps")],
    };
    let mut out = Vec::new();
    for serial in list.lines().skip(1).filter_map(|l| l.strip_suffix("\tdevice")) {
        let (dumpsys, get) = (["-s", serial, "shell", "dumpsys", "connectivity"], ["-s", serial, "shell", GLOBAL_PROXY]);
        let (dump, settings) = tokio::join!(run_cmd("adb", &dumpsys), run_cmd("adb", &get));
        let Some((proxy, global)) = effective_proxy(&dump.unwrap_or_default(), settings.ok().as_deref()) else {
            out.push(unseen(Kind::AndroidProxy, &format!("android {serial}"), "This device's proxy can't be read.", "neither its settings nor its connectivity dump says whether it has one", "if its requests fail, look on the device: Wi-Fi → this network → Proxy").on(devices::android_id(serial)));
            continue;
        };
        let ports = known(ports, &proxy, ours.contains(&serial)).await;
        let check = android_proxy(serial, &proxy, global, lan, ports);
        if global && check.status != Status::Ok && let Some(home) = crate::device::attached_elsewhere(dir, serial) {
            out.push(unseen(Kind::AndroidProxy, &check.name, "This device is attached from another zesty-fault-proxy home, so doctor can't tell here whether it is in use.", format!("proxy {proxy}, set from {}", home.display()), "run doctor with FAULT_PROXY_HOME set to that folder").on(devices::android_id(serial)));
            continue;
        }
        // A global proxy on a device we attached is undone by detaching, which knows what was there before.
        let detach = global && ports.is_some() && check.status != Status::Ok && ours.contains(&serial);
        out.push(if detach { check.run(&["device", "detach", "--", serial]) } else { check });
    }
    out
}

/// The global proxy in effect (host, then port), then the setting. Android keeps the first two for itself: `settings delete
/// global http_proxy` leaves them, and the proxy, in place, also over a restart. Seen on Android 15.
const GLOBAL_PROXY: &str = "for k in global_http_proxy_host global_http_proxy_port http_proxy; do settings get global $k; done";

/// The proxy in effect as `host:port` ("" when there is none), and whether it is the global one (`settings global http_proxy`),
/// not the network's own (Android keeps a Wi-Fi proxy per network). None: nothing here says.
pub fn effective_proxy(dumpsys: &str, settings: Option<&str>) -> Option<(String, bool)> {
    // "[host] port ..." when set, else "none" or "null". Anything else (a PAC script) can't be told.
    let read = |value: &str| match value.trim() {
        "none" | "null" => Some(String::new()),
        set => {
            let (host, rest) = set.strip_prefix('[')?.split_once(']')?;
            rest.split_whitespace().next().map(|port| format!("{host}:{port}"))
        }
    };
    let line = |key: &str| dumpsys.lines().find_map(|l| l.trim().strip_prefix(key));
    if let Some(proxy) = line("Global proxy:").and_then(read).filter(|p| !p.is_empty()) {
        return Some((proxy, true));
    }
    if let Some(default) = line("Default proxy:") {
        return read(default).map(|p| (p, false));
    }
    // Some versions (Android 13 and 15, not 17) print neither line: what `GLOBAL_PROXY` says, then the entry of the network in use.
    let [host, port, setting] = settings?.lines().map(str::trim).collect::<Vec<_>>()[..] else { return None };
    if !matches!(host, "" | "null") {
        return Some((format!("{host}:{port}"), true));
    }
    if !matches!(setting, "" | "null" | ":0") {
        return Some((setting.into(), true));
    }
    let used = format!("NetworkAgentInfo{{network{{{}}}", line("Active default network:")?.trim());
    let (_, link) = dumpsys.lines().find(|l| l.trim().starts_with(&used))?.split_once("lp{{")?;
    let link = link.split("}}").next()?;
    link.split_once("HttpProxy:").map_or(Some(String::new()), |(_, p)| read(p)).map(|p| (p, false))
}

pub fn android_proxy(serial: &str, proxy: &str, global: bool, lan: Option<IpAddr>, ports: Option<&[u16]>) -> Check {
    const KIND: Kind = Kind::AndroidProxy;
    let name = format!("android {serial}");
    let id = devices::android_id(serial);
    if proxy.is_empty() || proxy == ":0" || proxy == "null" {
        return good(KIND, &name, "no proxy").on(id);
    }
    let put = |value: &str| format!("adb -s {serial} shell settings put global http_proxy {value}");
    let paste = pasteable(serial) && pasteable(proxy);
    let clear = if global && !paste { "clear the device's global http_proxy setting with adb; no command is shown, because its serial or proxy has characters a shell would act on".to_string() } else if global { put(":0") } else { "on the device: Wi-Fi → this network → Proxy → None (or this machine's address)".to_string() };
    let parts = proxy.rsplit_once(':');
    let here = parts.is_some_and(|(host, _)| host == "10.0.2.2" || host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || own(host, lan));
    let Some(ports) = ports else {
        return unseen(KIND, &name, "doctor can't tell whether this device is in use.", format!("proxy {proxy}, and the daemon didn't say which ports are its own"), ASK_FIRST).on(id);
    };
    let live = parts.and_then(|(_, port)| port.parse::<u16>().ok()).is_some_and(|p| ports.contains(&p));
    let check = match (parts, here, live) {
        (None, ..) => bad(KIND, &name, Status::Warn, "This device's proxy setting can't be read.", format!("unreadable proxy {proxy}"), &clear),
        (_, true, true) => return good(KIND, &name, format!("proxy {proxy} is a live zesty-fault-proxy port")).on(id),
        (_, true, false) => bad(KIND, &name, Status::Fail, "This device points at a closed port, so its requests fail.", format!("proxy {proxy}: nothing of ours listens on that port"), &clear),
        (_, false, _) => bad(
            KIND,
            &name,
            Status::Fail,
            "This device points at another machine, or at an old address of this one.",
            format!("proxy {proxy} is not this machine (now {}): a stale setting breaks every request", lan.map_or("?".into(), |i| i.to_string())),
            &clear,
        ),
    };
    let check = match (paste, global) {
        (false, _) => check, // what it was is in the evidence
        (true, true) => check.undo(put(proxy)),
        (true, false) => check.undo(format!("on the device, set the proxy to {proxy} again")),
    };
    check.on(id)
}

/// WireGuard peer configs carry this machine's address; DHCP can move it. `seen`: a phone that is connected has found its way, whatever
/// the file here says.
fn wireguard_endpoints(dir: &Path, lan: Option<IpAddr>, seen: &[Device]) -> Vec<Check> {
    let peers = match wireguard::list_peers(dir) {
        Ok(peers) => peers,
        Err(e) => return vec![unseen(Kind::WireguardEndpoint, "wireguard", "The phones' WireGuard settings couldn't be looked at.", format!("{e:#}"), "look at the files in its folder: a daemon that reads them puts every phone out")],
    };
    peers
        .iter()
        .filter_map(|p| {
            let conf = std::fs::read_to_string(dir.join("wireguard").join(format!("{}.conf", p.name))).ok()?;
            let endpoint = wireguard::saved_endpoint(dir, &p.name)?;
            let name = format!("wireguard {}", p.name);
            let id = devices::wireguard_id(&p.name);
            let old = old_address(&endpoint, lan);
            // A tunnel in use says hello every two minutes, and is void after three.
            let connected = seen.iter().find(|d| d.id == id).and_then(|d| d.handshake_ms_ago).filter(|ms| *ms < 180_000);
            let check = match (&old, connected) {
                (None, _) => good(Kind::WireguardEndpoint, &name, format!("endpoint {endpoint}")),
                (Some(old), Some(ms)) => good(
                    Kind::WireguardEndpoint,
                    &name,
                    format!("connected {} s ago, though the settings saved here say {}, which this machine doesn't have. If the phone's WireGuard app says that too, change its Endpoint to {}, or to the port of --wg-port if that is another one now. With a VPN on, use this machine's Wi-Fi address instead", ms / 1000, old.was, old.now),
                ),
                (Some(old), None) => bad(
                    Kind::WireguardEndpoint,
                    &name,
                    Status::Fail,
                    "The settings saved for this phone lead to an address this machine doesn't have.",
                    format!("they say {}, this machine is at {}, and nothing shows that the phone is connected", old.was, old.now),
                    &format!("in the phone's WireGuard app, edit the tunnel and change only the Endpoint to {0}, or to the port of --wg-port if that is another one now; no key has to be typed. With a VPN on, use this machine's Wi-Fi address instead, in both places. Then save it here too: zesty-fault-proxy wg peer config {1} --endpoint {0}", old.now, p.name),
                ),
            };
            // 0.3.0 made configs without it. On an iPhone, IPv6 then goes around the tunnel, and with it a target's traffic.
            let around = !conf.lines().any(|l| l.starts_with("AllowedIPs") && l.contains("::/0"));
            let around = around.then(|| {
                let fix = format!("zesty-fault-proxy wg peer config {} --endpoint {}  (then import it on the phone in place of the old one)", p.name, old.map_or(endpoint, |o| o.now));
                bad(Kind::WireguardEndpoint, &name, Status::Warn, "This phone's IPv6 traffic can go around the tunnel, unseen.", "its config was made by an older zesty-fault-proxy: AllowedIPs lacks ::/0", &fix)
            });
            Some([Some(check), around].into_iter().flatten().map(|c| c.on(id.clone())).collect::<Vec<_>>())
        })
        .flatten()
        .collect()
}

/// `endpoint`, and what to put in its place, if this machine doesn't have that address. None too for a name that somebody wrote there, and without a network.
pub fn old_address(endpoint: &str, lan: Option<IpAddr>) -> Option<OldAddress> {
    let (host, port) = endpoint.rsplit_once(':')?;
    host.trim_matches(['[', ']']).parse::<IpAddr>().ok()?;
    let now = lan.filter(|_| !own(host, lan))?;
    Some(OldAddress { was: endpoint.into(), now: std::net::SocketAddr::new(now, port.parse().ok()?).to_string() })
}

/// Whether `host` is an address of this machine that others can reach. It can have several, as with Wi-Fi and a cable, or a VPN:
/// a socket binds only to its own.
fn own(host: &str, lan: Option<IpAddr>) -> bool {
    host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok_and(|ip| !ip.is_loopback() && !ip.is_unspecified() && (lan == Some(ip) || UdpSocket::bind((ip, 0)).is_ok()))
}

/// This machine's address on its default route (no packet is sent).
pub fn lan_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// Why a command told us nothing.
#[derive(Debug)]
struct NotRun {
    why: String,
    /// There is no such program here.
    missing: bool,
}

/// A command's stdout. Over 5 seconds is given up on (an unauthorised adb device can hang).
async fn run_cmd(program: &str, args: &[&str]) -> Result<String, NotRun> {
    let what = format!("{program} {}", args.join(" "));
    let not = |why: String, missing| Err(NotRun { why, missing });
    let child = tokio::process::Command::new(program).args(args).kill_on_drop(true).output();
    match tokio::time::timeout(crate::device::wait(Duration::from_secs(5), "FAULT_PROXY_TEST_ADB_MS"), child).await {
        Err(_) => not(format!("{what} gave no answer in 5 s"), false),
        Ok(Err(e)) => not(format!("{program} can't be run: {e}"), e.kind() == std::io::ErrorKind::NotFound),
        Ok(Ok(out)) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
        Ok(Ok(out)) => not(format!("{what} failed: {}", String::from_utf8_lossy(&out.stderr).trim()), false),
    }
}

/// The worst status, for the exit code.
pub fn worst(checks: &[Check]) -> Status {
    if checks.iter().any(|c| c.status == Status::Fail) {
        Status::Fail
    } else if checks.iter().any(|c| c.status == Status::Warn) {
        Status::Warn
    } else {
        Status::Ok
    }
}

pub fn as_json(checks: Vec<Check>) -> Value {
    serde_json::json!(DoctorReply { status: worst(&checks), checks })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_firewall_matters_only_to_what_the_network_can_reach() {
        let phone = |kind: &str, session: Option<&str>| -> Vec<Device> {
            let mut d = serde_json::json!({"id": "x:1", "kind": kind, "shared": false, "ca_placed": false, "open_connections": 0});
            if let Some(session) = session {
                d["session"] = session.into();
            }
            vec![serde_json::from_value(d).unwrap()]
        };
        for proxy in ["127.0.0.1:8899", "[::1]:8899"] {
            assert!(only_here(Some(proxy), Some(&[])), "{proxy}");
        }
        let here = Some("127.0.0.1:8899");
        assert!(only_here(here, Some(&phone("port", Some("lane")))));
        assert!(only_here(here, Some(&phone("wireguard", None))), "the daemon runs without --wireguard");
        assert!(!only_here(here, Some(&phone("wireguard", Some("default")))));
        assert!(!only_here(here, None), "it didn't say");
        assert!(!only_here(None, Some(&[])), "it doesn't run");
        for open in ["0.0.0.0:8899", "192.0.2.1:8899", "[::]:8899"] {
            assert!(!only_here(Some(open), Some(&[])), "{open}");
        }
    }

    #[test]
    fn what_the_firewall_does_is_only_said_when_it_was_told() {
        let said = |state: &str, app: &str| firewall_says(Ok(state.into()), Ok(app.into()), "zesty");
        let not = || Err(NotRun { why: "it hangs".into(), missing: false });
        for (check, status, unknown) in [
            (said("Firewall is disabled. (State = 0)", ""), Status::Ok, false),
            (firewall_says(Ok("Firewall is disabled. (State = 0)".into()), not(), "zesty"), Status::Ok, false),
            (said("Firewall is enabled. (State = 1)", "Incoming connection to zesty is permitted."), Status::Ok, false),
            (said("Firewall is enabled. (State = 1)", "The application is not part of the firewall"), Status::Warn, false),
            (said("Firewall is blocking all non-essential incoming connections. (State = 2)", "Incoming connection to zesty is permitted."), Status::Warn, false),
            (said("", ""), Status::Warn, true),
            (said("Firewall is enabled. (State = 9)", ""), Status::Warn, true),
            (firewall_says(not(), Ok(String::new()), "zesty"), Status::Warn, true),
            (firewall_says(Ok("Firewall is enabled. (State = 1)".into()), not(), "zesty"), Status::Warn, true),
        ] {
            assert_eq!((check.status, check.unknown), (status, unknown), "{check:?}");
        }
        assert!(mac_proxy(Ok(String::new())).unknown && mac_proxy(Err(NotRun { why: "x".into(), missing: true })).unknown);
    }

    #[test]
    fn android_proxy_flags_stale_and_dead_settings() {
        let lan: Option<IpAddr> = "192.168.68.56".parse().ok();
        let ports = Some(&[8899, 8901][..]);
        assert_eq!(android_proxy("s", ":0", true, lan, ports).status, Status::Ok);
        assert_eq!(android_proxy("s", "10.0.2.2:8901", true, lan, ports).status, Status::Ok);
        assert_eq!(android_proxy("s", "192.168.68.56:8899", false, lan, ports).status, Status::Ok);
        // The Samsung case: a Wi-Fi proxy left at an old DHCP address.
        let stale = android_proxy("s", "192.168.68.53:9090", false, lan, ports);
        assert_eq!(stale.status, Status::Fail);
        assert!(stale.detail.contains("not this machine"), "{}", stale.detail);
        assert!(stale.fix.unwrap().contains("Wi-Fi"), "a Wi-Fi proxy can't be cleared with the global setting");
        // Right host, but no session listens there any more.
        assert_eq!(android_proxy("s", "10.0.2.2:8902", true, lan, ports).status, Status::Fail);
        // A shell character in either one, and there is no command to paste.
        for (serial, proxy) in [("s", "10.0.2.2$(x):1"), ("s;x", "10.0.2.2:1")] {
            let c = android_proxy(serial, proxy, true, lan, ports);
            assert!(c.undo.is_none() && c.fix.as_ref().unwrap().contains("no command is shown"), "{c:?}");
        }
        // The command is there when it is safe, and a Wi-Fi proxy is always cleared on the device.
        for (proxy, global, fix) in [("10.0.2.2:1", true, "http_proxy :0"), ("10.0.2.2$(x):1", false, "on the device")] {
            let c = android_proxy("s", proxy, global, lan, ports);
            assert!(c.fix.as_ref().unwrap().contains(fix), "{c:?}");
        }
    }

    #[test]
    fn effective_proxy_reads_dumpsys() {
        let read = |dump: &str| effective_proxy(dump, Some("\n0\n:0\n")).map(|(proxy, global)| format!("{proxy} {global}"));
        assert_eq!(read("ProxyTracker:\n  Global proxy: none\n  Default proxy: [192.168.68.53] 9090 xl=\n").unwrap(), "192.168.68.53:9090 false");
        assert_eq!(read("ProxyTracker:\n  Global proxy: none\n  Default proxy: null\n").unwrap(), " false");
        assert_eq!(read("nothing here"), None);
        assert_eq!(read("  Global proxy: none\n  Default proxy: PAC Script: x\n"), None);
        // Set over adb: the global line wins.
        assert_eq!(read("ProxyTracker:\n  Global proxy: [127.0.0.1] 52062 xl=\n  Default proxy: none\n").unwrap(), "127.0.0.1:52062 true");
        // What is in effect, not what is stored; and a setting that couldn't be read is not "none".
        assert_eq!(effective_proxy("Global proxy: none\nDefault proxy: none\n", Some("10.0.2.2\n1\n10.0.2.2:1\n")), Some((String::new(), false)));
        assert_eq!(effective_proxy("Active default network: 1\nNetworkAgentInfo{network{1} lp{{}}", None), None);
        assert_eq!(effective_proxy("", Some("error\n")), None);
        assert_eq!(effective_proxy("", Some("null\nnull\n10.0.2.2:1\n")), Some(("10.0.2.2:1".into(), true)), "a version without those two");
        // Another part of the network's line may say HttpProxy too.
        assert_eq!(read("Active default network: 1\nNetworkAgentInfo{network{1} lp{{A}} HttpProxy: [h] 1}").unwrap(), " false");
    }

    #[test]
    fn mac_proxy_reads_scutil() {
        assert_eq!(mac_proxy(Ok("<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}".into())).status, Status::Ok);
        assert_eq!(mac_proxy(Ok("<dictionary> {\n  HTTPSEnable : 1\n  HTTPSPort : 9090\n}".into())).status, Status::Warn);
    }

    #[test]
    fn the_simulator_route_is_fine_only_with_its_daemon_and_on_the_service_in_use() {
        let pac = |url: &str, on| simulator::Pac { url: Some(url.into()), on };
        let ours = "http://127.0.0.1:8790/fault-proxy.pac?v=1";
        let journal = |service: &str| Some(simulator::Journal { location: "Automatic".into(), service: service.into(), device: if service == "Wi-Fi" { "en0" } else { "en7" }.into(), pac: ours.into(), session: "sim".into(), hosts: vec![], newest_flow: 0, previous: simulator::Pac { url: None, on: false }, switched_off: vec![], restoring: false });
        let see = |journal, held, primary, pacs: &[(simulator::Pac, &str, &str)]| {
            let pacs: Vec<_> = pacs.iter().map(|(p, n, d)| (p.clone(), n.to_string(), d.to_string())).collect();
            simulator_route(Ok(journal), held, primary, &pacs).into_iter().map(|c| (c.status, c.fix.unwrap_or_default())).collect::<Vec<_>>()
        };
        let restore = "zesty-fault-proxy simulator detach".to_string();
        assert_eq!(see(None, false, Some("en0"), &[(pac("http://pac.corp.test/fault-proxy.pac", true), "Wi-Fi", "en0")]), [], "someone else's");
        assert_eq!(see(journal("Wi-Fi"), true, Some("en0"), &[(pac(ours, true), "Wi-Fi", "en0")]), [(Status::Ok, String::new())]);
        assert_eq!(see(journal("Wi-Fi"), true, Some("en7"), &[(pac(ours, true), "Wi-Fi", "en0")])[0].0, Status::Fail);
        assert!(simulator_route(Ok(journal("Wi-Fi")), true, None, &[(pac(ours, true), "Wi-Fi".into(), "en0".into())])[0].unknown, "no word of where the traffic goes");
        assert_eq!(see(journal("Wi-Fi"), false, Some("en0"), &[(pac(ours, true), "Wi-Fi", "en0")]), [(Status::Fail, restore.clone()), (Status::Warn, restore.clone())]);
        let old = "http://127.0.0.1:8790/fault-proxy.pac?v=0";
        assert_eq!(see(journal("Wi-Fi"), true, Some("en0"), &[(pac(old, true), "Wi-Fi", "en0")])[0].0, Status::Fail, "an older target list");
        assert_eq!(see(journal("Wi-Fi"), true, Some("en0"), &[(pac(ours, true), "Renamed", "en0")])[0].0, Status::Ok);
        // On where no journal says so: `restore` can't help, so the fix is the setting itself.
        for journal in [None, journal("USB LAN")] {
            let fix = &see(journal, true, Some("en0"), &[(pac(ours, true), "Wi-Fi", "en0")])[0];
            assert!(fix.0 == Status::Fail && fix.1.contains("-setautoproxystate \"Wi-Fi\" off"), "{fix:?}");
        }
        assert_eq!(see(None, false, Some("en0"), &[(pac(ours, false), "Wi-Fi", "en0")]), [(Status::Ok, String::new())], "left behind, off");
        for not_on in [vec![], vec![(pac("http://pac.corp.test/p.pac", true), "Wi-Fi", "en0")], vec![(pac(ours, false), "Wi-Fi", "en0")]] {
            assert_eq!(see(journal("Wi-Fi"), true, Some("en0"), &not_on).last().unwrap().0, Status::Fail, "attached, and not in effect");
        }
        assert_eq!(see(journal("Wi-Fi"), false, Some("en0"), &[]), [(Status::Warn, restore)], "other settings may still be off");
        assert_eq!(simulator_route(Err(anyhow::anyhow!("unreadable")), false, None, &[])[0].status, Status::Fail);
    }

    #[test]
    fn ca_expiry_boundaries() {
        assert_eq!(ca_expiry(-1, "fp").status, Status::Fail);
        assert_eq!(ca_expiry(0, "fp").status, Status::Warn);
        assert_eq!(ca_expiry(29, "fp").status, Status::Warn);
        assert_eq!(ca_expiry(30, "fp").status, Status::Ok);
    }

    #[cfg(unix)] // by their mode. tests/windows.rs has what counts there
    #[test]
    fn files_flag_loose_permissions_and_count_ca_days() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("fp-doctor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(files(&dir).iter().all(|c| c.status == Status::Warn && !c.unknown), "missing files warn, and are known to be missing");
        let shut = dir.join("shut");
        std::fs::create_dir(&shut).unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unseen = files(&shut);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(unseen.len() >= 2 && unseen.iter().all(|c| c.unknown), "in a folder that nobody may read, nothing is known");
        std::fs::write(dir.join("ca.pem"), crate::ca::generate_pem("doctor test").unwrap()).unwrap();
        std::fs::write(dir.join("control-secret"), "s").unwrap();
        std::fs::set_permissions(dir.join("ca.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.join("control-secret"), std::fs::Permissions::from_mode(0o640)).unwrap();
        let checks = files(&dir);
        std::fs::write(dir.join("control-secret"), "").unwrap();
        std::fs::set_permissions(dir.join("control-secret"), std::fs::Permissions::from_mode(0o600)).unwrap();
        let empty = files(&dir).into_iter().find(|c| c.name == "control secret").unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(empty.status == Status::Fail && empty.detail.contains("is empty"), "{}", empty.detail);
        let by = |n: &str| checks.iter().find(|c| c.name == n).unwrap();
        assert_eq!(by("ca").status, Status::Ok);
        assert_eq!(by("control secret").status, Status::Fail, "group-readable secret");
        // A new CA is valid for 365 days.
        assert!(by("ca expiry").detail.starts_with("364 days") || by("ca expiry").detail.starts_with("365 days"), "{}", by("ca expiry").detail);
    }

    #[test]
    fn wireguard_endpoint_must_be_this_machine() {
        let dir = std::env::temp_dir().join(format!("fp-doctor-wg-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("wireguard/peers")).unwrap();
        std::fs::write(dir.join("wireguard/peers/phone.json"), r#"{"name":"phone","address":"10.66.0.2","private_key":"k","public_key":"p"}"#).unwrap();
        let phone = |handshake: Option<u64>| -> Vec<Device> {
            vec![serde_json::from_value(serde_json::json!({"id": "wireguard:phone", "kind": "wireguard", "shared": false, "ca_placed": false, "open_connections": 0, "handshake_ms_ago": handshake})).unwrap()]
        };
        let look = |endpoint: &str, allowed: &str, lan: &str, seen: &[Device]| {
            std::fs::write(dir.join("wireguard/phone.conf"), format!("[Peer]\nAllowedIPs = {allowed}\nEndpoint = {endpoint}\n")).unwrap();
            wireguard_endpoints(&dir, lan.parse().ok(), seen)
        };
        const ALL: &str = "0.0.0.0/0, ::/0";
        let here = look("192.168.1.5:51820", ALL, "192.168.1.5", &[]);
        let moved = look("192.168.1.5:51821", ALL, "192.168.1.9", &phone(None));
        // Another address of this machine, as with Wi-Fi and a cable; and its own loopback, which no phone can reach.
        let second = lan_ip().map(|ip| look(&format!("{ip}:51820"), ALL, "192.168.1.9", &[])[0].status);
        let loopback = look("127.0.0.1:51820", ALL, "192.168.1.9", &[])[0].status;
        let old = look("192.168.1.5:51820", "0.0.0.0/0", "192.168.1.5", &[]);
        // Written there by hand: nobody looks it up here.
        let named = look("this-machine.local:51820", ALL, "192.168.1.5", &[])[0].status;
        // It answers, so its app has another address than the file here, or found the way by itself.
        let connected = look("192.168.1.5:51820", ALL, "192.168.1.9", &phone(Some(12_000)));
        let long_ago = look("192.168.1.5:51820", ALL, "192.168.1.9", &phone(Some(180_000)))[0].status;
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(here.len(), 1);
        assert_eq!(here[0].status, Status::Ok);
        assert_eq!((moved.len(), moved[0].status), (1, Status::Fail));
        let fix = moved[0].fix.as_deref().unwrap();
        assert!(fix.find("With a VPN on, use this machine's Wi-Fi address instead").unwrap() < fix.find("zesty-fault-proxy wg").unwrap(), "before the step that would save the VPN's: {fix}");
        assert!(fix.contains("change only the Endpoint to 192.168.1.9:51821") && fix.contains("wg peer config phone --endpoint 192.168.1.9:51821"), "with the port it had: {fix}");
        assert!(second.is_none_or(|s| s == Status::Ok), "a tunnel that works");
        assert_eq!(loopback, Status::Fail);
        assert_eq!((old.len(), old[0].status, old[1].status), (2, Status::Ok, Status::Warn));
        assert!(old[1].problem.as_deref().unwrap().contains("IPv6") && old[1].fix.as_deref().unwrap().contains("wg peer config phone --endpoint 192.168.1.5:51820 "));
        assert_eq!(named, Status::Ok);
        assert_eq!((connected.len(), connected[0].status, long_ago), (1, Status::Ok, Status::Fail));
        assert!(connected[0].detail.starts_with("connected 12 s ago") && connected[0].detail.contains("192.168.1.5:51820") && connected[0].detail.contains("With a VPN on"), "{}", connected[0].detail);
    }

    #[test]
    fn a_failed_handshake_is_reported_until_a_newer_request_is_read_and_never_blamed_on_the_ca_without_an_alert() {
        let device = |failed: Option<(u64, Option<&str>)>, read: Option<u64>| -> Device {
            let mut d = serde_json::json!({"id": "port:1", "kind": "port", "session": "s", "port": 1, "shared": false, "ca_placed": false, "open_connections": 0});
            if let Some((ms_ago, alert)) = failed {
                d["handshake_failed"] = serde_json::json!({"host": "h.test", "ms_ago": ms_ago, "alert": alert});
            }
            if let Some(ms_ago) = read {
                d["decrypted"] = serde_json::json!({"host": "h.test", "ms_ago": ms_ago});
            }
            serde_json::from_value(d).unwrap()
        };
        assert!(traffic(&device(None, Some(1))).is_empty());
        assert!(traffic(&device(Some((9000, Some("UnknownCA"))), Some(9000))).is_empty(), "the same moment: read");
        let refused = traffic(&device(Some((4000, Some("UnknownCA"))), Some(9000)));
        assert!(refused.len() == 1 && refused[0].status == Status::Warn && refused[0].detail.contains("h.test 4 s ago") && refused[0].detail.contains("UnknownCA"), "{refused:?}");
        assert_eq!(refused[0].device.as_deref(), Some("port:1"));
        for (alert, blames_it) in [("BadCertificate", true), ("CertificateUnknown", true), ("AccessDenied", true), ("CloseNotify", false), ("ProtocolVersion", false), ("HandshakeFailure", false), ("InternalError", false)] {
            let c = &traffic(&device(Some((4000, Some(alert))), None))[0];
            assert_eq!(c.problem.as_ref().unwrap().contains("refused our certificate"), blames_it, "{alert}");
            assert!(c.detail.contains(alert), "{c:?}");
        }
        assert!(traffic(&device(Some((4000, None)), Some(9000))).is_empty(), "a spare connection of an app that works");
        let mut elsewhere = device(Some((4000, None)), Some(9000));
        elsewhere.decrypted.as_mut().unwrap().host = "other.test".into();
        assert_eq!(traffic(&elsewhere).len(), 1, "a request to another host says nothing of this one");
        let ended = &traffic(&device(Some((4000, None)), None))[0];
        assert!(ended.detail.contains("gave no reason") && !ended.problem.as_ref().unwrap().contains("certificate"), "{ended:?}");
    }

    #[test]
    fn a_reversed_port_is_ours_only_when_both_sides_are() {
        for (list, has) in [("UsbFfs tcp:8901 tcp:8901\n", true), ("a tcp:1 tcp:1\n(reverse) tcp:8901 tcp:8901", true), ("UsbFfs tcp:8901 tcp:9\n", false), ("UsbFfs tcp:89011 tcp:8901", false), ("", false)] {
            assert_eq!(has_reverse(list, 8901), has, "{list}");
        }
    }

    #[test]
    fn a_peer_is_reported_until_it_has_connected() {
        let peer = |session: Option<&str>, ago: Option<u64>| -> Vec<Option<String>> {
            let mut d = serde_json::json!({"id": "wireguard:p", "kind": "wireguard", "shared": false, "ca_placed": false, "open_connections": 0});
            if let Some(s) = session {
                d["session"] = s.into();
            }
            if let Some(ms) = ago {
                d["handshake_ms_ago"] = ms.into();
            }
            traffic(&serde_json::from_value(d).unwrap()).into_iter().map(|c| c.problem).collect()
        };
        assert_eq!(peer(None, None), [Some("The running daemon doesn't serve this peer.".to_string())]);
        assert_eq!(peer(Some("default"), None), [Some("This peer has not connected.".to_string())]);
        assert_eq!(peer(Some("default"), Some(1)), []);
        let line = |network: serde_json::Value| traffic(&serde_json::from_value(serde_json::json!({"id": "wireguard:p", "kind": "wireguard", "shared": false, "ca_placed": false, "open_connections": 0, "session": "app", "handshake_ms_ago": 1, "network": network})).unwrap());
        let slow = &line(serde_json::json!({"line": "slow", "left_secs": 40, "by": "codex"}))[0];
        assert_eq!((slow.status, slow.problem.as_deref(), &slow.detail[..]), (Status::Warn, Some("This phone's line is bad on purpose."), "it is slow, for 40 s more, switched on by codex. It ends by itself"));
        assert_eq!(slow.run.as_ref().unwrap().join(" "), "zesty-fault-proxy --session app network off");
        assert_eq!(line(serde_json::json!({"line": "lift", "left_secs": 3}))[0].detail, "nothing passes, as in a lift, for 3 s more. It ends by itself");
        let ending = &line(serde_json::json!({"line": "ending"}))[0];
        assert!(ending.detail.contains("being switched off") && ending.run.is_none(), "switching it off once more does nothing: {ending:?}");
    }

    #[test]
    fn worst_status_wins() {
        let c = |s| Check { status: s, ..good(Kind::Daemon, "x", "") };
        assert_eq!(worst(&[c(Status::Ok)]), Status::Ok);
        assert_eq!(worst(&[c(Status::Ok), c(Status::Warn)]), Status::Warn);
        assert_eq!(worst(&[c(Status::Warn), c(Status::Fail), c(Status::Ok)]), Status::Fail);
        assert_eq!(as_json(vec![c(Status::Warn)])["checks"][0]["name"], "x");
    }
}
