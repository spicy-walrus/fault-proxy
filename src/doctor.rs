//! `fault-proxy doctor`: pre-flight checks on this machine (docs/spec/04-cli.md). Each check says ok, warn or fail,
//! with a one-line fix. It only reads: it never changes a device or a setting.

use std::net::{IpAddr, UdpSocket};
use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::client::Client;
use crate::simulator;
use crate::wireguard;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: String,
    pub status: Status,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

fn check(name: &str, status: Status, detail: impl Into<String>, fix: Option<&str>) -> Check {
    Check { name: name.into(), status, detail: detail.into(), fix: fix.map(str::to_string) }
}

/// Every check, in order. `client` is None when no control secret exists yet.
pub async fn run(dir: &Path, client: Option<&Client>, binary: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    let daemon = match client {
        Some(c) => c.ok("GET", "/v1/health", None).await.ok(),
        None => None,
    };
    out.push(match &daemon {
        Some(h) => check("daemon", Status::Ok, format!("running, proxy {}", h["proxy"].as_str().unwrap_or("?")), None),
        None => check("daemon", Status::Fail, "not reachable", Some("start it: fault-proxy serve")),
    });
    out.extend(files(dir));
    // Ports a device may legitimately point at: the main proxy and every session's own port.
    let mut ports: Vec<u16> = Vec::new();
    if let (Some(c), Some(h)) = (client, &daemon) {
        ports.extend(h["proxy"].as_str().and_then(|p| p.rsplit(':').next()).and_then(|p| p.parse::<u16>().ok()));
        if let Ok(list) = c.ok("GET", "/v1/sessions", None).await {
            ports.extend(list["sessions"].as_array().into_iter().flatten().filter_map(|s| s["client"]["port"].as_u64()).map(|p| p as u16));
        }
    }
    let lan = lan_ip();
    if cfg!(target_os = "macos") {
        out.push(mac_proxy(&run_cmd("scutil", &["--proxy"]).await.unwrap_or_default()));
        out.push(firewall(binary).await);
    }
    out.extend(android(lan, &ports).await);
    out.extend(wireguard_endpoints(dir, lan));
    out.extend(simulator(dir, client).await);
    match crate::device::journal(dir) {
        Ok(journal) if !journal.is_empty() => {
            let serials: Vec<&str> = journal.iter().map(|e| e.serial.as_str()).collect();
            out.push(check("device journal", Status::Warn, format!("changes not undone on {}", serials.join(", ")), Some("fault-proxy restore (or device detach SERIAL)")));
        }
        Ok(_) => {}
        Err(e) => out.push(check("device journal", Status::Fail, format!("{e:#}"), Some("undo its devices by hand, then move the file aside"))),
    }
    out
}

fn files(dir: &Path) -> Vec<Check> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut out = Vec::new();
    for (name, file, fix) in [
        ("ca", "ca.pem", "fault-proxy serve creates it"),
        ("control secret", "control-secret", "fault-proxy serve creates it"),
    ] {
        let path = dir.join(file);
        out.push(match std::fs::metadata(&path) {
            Err(_) => check(name, Status::Warn, format!("{} missing", path.display()), Some(fix)),
            Ok(m) if m.permissions().mode() & 0o077 != 0 => {
                check(name, Status::Fail, format!("{} is readable by others", path.display()), Some(&format!("chmod 600 {}", path.display())))
            }
            Ok(_) => check(name, Status::Ok, format!("{} (0600)", path.display()), None),
        });
    }
    if let Ok(pem) = std::fs::read_to_string(dir.join("ca.pem"))
        && let Ok(ca) = crate::ca::Ca::from_pem(&pem)
        && let Ok((_, cert)) = x509_parser::parse_x509_certificate(ca.cert_der())
    {
        let days = (cert.validity().not_after.timestamp() - time::OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
        let fp = crate::control::fingerprint(ca.cert_der());
        out.push(ca_expiry(days, &fp));
    }
    out
}

fn ca_expiry(days: i64, fp: &str) -> Check {
    match days {
        d if d < 0 => check("ca expiry", Status::Fail, format!("expired ({fp})"), Some("move ca.pem aside; serve makes a new one (devices must trust it again)")),
        d if d < 30 => check("ca expiry", Status::Warn, format!("expires in {d} days ({fp})"), Some("plan a new CA and re-trust it on devices")),
        d => check("ca expiry", Status::Ok, format!("{d} days left, sha256 {fp}"), None),
    }
}

/// The Mac's own proxy should be off, so runs stay scoped to the devices pointed at fault-proxy.
pub fn mac_proxy(scutil: &str) -> Check {
    let on = |key: &str| scutil.lines().any(|l| l.trim() == format!("{key} : 1"));
    if on("HTTPEnable") || on("HTTPSEnable") {
        check("mac proxy", Status::Warn, "this Mac's HTTP/HTTPS proxy is on: its own traffic goes through it too", Some("System Settings → Network → Details → Proxies, unless you meant it"))
    } else {
        check("mac proxy", Status::Ok, "off", None)
    }
}

/// The Simulator's PAC, on every network service (the Mac may have changed networks since).
async fn simulator(dir: &Path, client: Option<&Client>) -> Vec<Check> {
    let pacs = simulator::services().unwrap_or_default().into_iter().filter_map(|(name, device)| Some((simulator::pac(&name).ok()?, name, device))).collect::<Vec<_>>();
    let journal = simulator::journal(dir);
    let held = matches!(journal, Ok(Some(_))) && simulator::lock(dir).is_ok_and(|l| l.is_none());
    let attached = journal.as_ref().ok().and_then(|j| j.clone()).filter(|_| held);
    let mut out = simulator_route(journal, held, simulator::primary_device().ok().as_deref(), &pacs);
    let Some(attached) = attached else { return out };
    if let Some(c) = client
        && let Ok(seen) = c.ok("GET", &format!("/v1/sessions/{}/flows?limit=1&path=/**", attached.session), None).await // only a decrypted request has a path
        && seen["flows"].as_array().is_some_and(Vec::is_empty)
    {
        out.push(check("simulator traffic", Status::Warn, format!("session {} has not seen one decrypted request yet: the app may be going past fault-proxy, to the real API", attached.session), Some("open the app on a screen that calls a target, then run doctor again. Still nothing: try a new Simulator, and check that the app trusts the CA")));
    }
    out.extend(simulator::remembered(&attached.hosts).into_iter().map(|w| check("simulator http/3", Status::Warn, w, Some("trust no result without a flow that shows it"))));
    out
}

/// `held`: a running daemon has the route. A PAC of ours is fine only then, and on the service that carries the traffic.
fn simulator_route(journal: anyhow::Result<Option<simulator::Journal>>, held: bool, primary: Option<&str>, pacs: &[(simulator::Pac, String, String)]) -> Vec<Check> {
    const NAME: &str = "simulator route";
    const RESTORE: &str = "fault-proxy restore";
    let mut out = Vec::new();
    let journal = match journal {
        Ok(j) => j,
        Err(e) => return vec![check(NAME, Status::Fail, format!("{e:#}"), Some("check the Mac's proxy settings by hand, then move the file aside"))],
    };
    for (pac, service, device) in pacs.iter().filter(|(p, ..)| p.url.as_deref().is_some_and(simulator::is_ours)) {
        let ours = journal.as_ref().is_some_and(|j| j.device == *device);
        let stale = journal.as_ref().is_some_and(|j| Some(&j.pac) != pac.url.as_ref());
        out.push(match (pac.on, ours && held) {
            (true, true) if stale => check(NAME, Status::Fail, format!("macOS did not take the session's new targets on {service}: they go straight to the real API, with no faults and no write block"), Some("fault-proxy simulator detach, then attach again")),
            (true, true) if primary == Some(device) => check(NAME, Status::Ok, format!("PAC on for {service}. Whether an app follows it, only its flows show"), None),
            (true, true) => check(NAME, Status::Fail, format!("the PAC is on {service}, but this Mac's traffic now goes another way: the Simulator bypasses faults and the write block"), Some("fault-proxy simulator detach, then attach again")),
            (true, false) => check(
                NAME,
                Status::Fail,
                format!("fault-proxy's PAC is on for {service} with no daemon behind it: its hosts go straight to the real API, with no faults and no write block"),
                Some(&if ours { RESTORE.to_string() } else { format!("networksetup -setautoproxystate \"{service}\" off (unless another fault-proxy home uses it)") }),
            ),
            (false, _) => check(NAME, Status::Ok, format!("off; fault-proxy's address is still stored on {service} (macOS can't clear it), unused"), None),
        });
    }
    if held && !pacs.iter().any(|(p, ..)| p.on && p.url.as_deref().is_some_and(simulator::is_ours)) {
        out.push(check(NAME, Status::Fail, "attached, but the PAC is not on in this Mac's settings (changed by hand, or another network location): the Simulator bypasses faults and the write block", Some("switch back, or fault-proxy simulator detach")));
    }
    if let Some(j) = journal.filter(|_| !held) {
        out.push(check(NAME, Status::Warn, format!("changes to {} not undone", j.service), Some(RESTORE)));
    }
    out
}

async fn firewall(binary: &Path) -> Check {
    const FW: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
    let state = run_cmd(FW, &["--getglobalstate"]).await.unwrap_or_default();
    if !state.contains("enabled") {
        return check("firewall", Status::Ok, "macOS application firewall is off", None);
    }
    let bin = binary.to_string_lossy();
    let blocked = run_cmd(FW, &["--getappblocked", &bin]).await.unwrap_or_default();
    if blocked.contains("permitted") {
        check("firewall", Status::Ok, format!("{bin} may accept incoming connections"), None)
    } else {
        check("firewall", Status::Warn, format!("{bin} is not allowed yet: phones and WireGuard can't reach it"), Some("run fault-proxy serve once and click Allow (each rebuild of the binary asks again)"))
    }
}

/// Each adb device's global proxy: empty, or pointing at a live fault-proxy port on this Mac.
async fn android(lan: Option<IpAddr>, ports: &[u16]) -> Vec<Check> {
    let Some(list) = run_cmd("adb", &["devices"]).await else { return Vec::new() };
    let mut out = Vec::new();
    for serial in list.lines().skip(1).filter_map(|l| l.strip_suffix("\tdevice")) {
        // The proxy in effect, global or this Wi-Fi network's (Android keeps a Wi-Fi proxy per network).
        let dump = run_cmd("adb", &["-s", serial, "shell", "dumpsys", "connectivity"]).await.unwrap_or_default();
        let global = dump.lines().any(|l| l.trim().starts_with("Global proxy: [")); // a Wi-Fi proxy shows "none" here
        out.push(android_proxy(serial, &effective_proxy(&dump), global, lan, ports));
    }
    out
}

/// `ProxyTracker`'s "Default proxy: [host] port ..." line as `host:port`, or "" when there is none.
pub fn effective_proxy(dumpsys: &str) -> String {
    // A global proxy (settings global http_proxy) wins over the network's own; Android lists it first.
    let read = |key: &str| {
        let line = dumpsys.lines().find_map(|l| l.trim().strip_prefix(key))?.trim();
        let (host, rest) = line.strip_prefix('[')?.split_once(']')?; // "none" / "null" has no brackets
        rest.split_whitespace().next().map(|port| format!("{host}:{port}"))
    };
    read("Global proxy:").or_else(|| read("Default proxy:")).unwrap_or_default()
}

pub fn android_proxy(serial: &str, proxy: &str, global: bool, lan: Option<IpAddr>, ports: &[u16]) -> Check {
    let name = format!("android {serial}");
    if proxy.is_empty() || proxy == ":0" || proxy == "null" {
        return check(&name, Status::Ok, "no global proxy", None);
    }
    let clear = if global {
        format!("adb -s {serial} shell settings put global http_proxy :0")
    } else {
        "on the device: Wi-Fi → this network → Proxy → None (or this machine's address)".to_string()
    };
    let Some((host, port)) = proxy.rsplit_once(':') else {
        return check(&name, Status::Warn, format!("unreadable proxy {proxy}"), Some(&clear));
    };
    let here = host == "10.0.2.2" || host == "127.0.0.1" || lan.is_some_and(|ip| ip.to_string() == host);
    let live = port.parse::<u16>().is_ok_and(|p| ports.contains(&p));
    match (here, live) {
        (true, true) => check(&name, Status::Ok, format!("proxy {proxy} is a live fault-proxy port"), None),
        (true, false) => check(&name, Status::Fail, format!("proxy {proxy}: nothing of ours listens on that port"), Some(&clear)),
        (false, _) => check(
            &name,
            Status::Fail,
            format!("proxy {proxy} is not this machine (now {}): a stale setting breaks every request", lan.map_or("?".into(), |i| i.to_string())),
            Some(&clear),
        ),
    }
}

/// WireGuard peer configs carry this machine's address; DHCP can move it.
fn wireguard_endpoints(dir: &Path, lan: Option<IpAddr>) -> Vec<Check> {
    let Ok(peers) = wireguard::list_peers(dir) else { return Vec::new() };
    peers
        .iter()
        .filter_map(|p| {
            let conf = std::fs::read_to_string(dir.join("wireguard").join(format!("{}.conf", p.name))).ok()?;
            let endpoint = conf.lines().find_map(|l| l.strip_prefix("Endpoint = "))?.trim().to_string();
            let host = endpoint.rsplit_once(':').map_or(endpoint.as_str(), |(h, _)| h);
            Some(match lan {
                Some(ip) if ip.to_string() != host => check(
                    &format!("wireguard {}", p.name),
                    Status::Fail,
                    format!("peer config points at {endpoint}, this machine is now {ip}"),
                    Some(&format!("fault-proxy wg peer config {} --endpoint {ip}  (then re-import on the phone)", p.name)),
                ),
                _ => check(&format!("wireguard {}", p.name), Status::Ok, format!("endpoint {endpoint}"), None),
            })
        })
        .collect()
}

/// This machine's address on its default route (no packet is sent).
fn lan_ip() -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// A command's stdout, or None if it is missing, fails or takes over 5 seconds (an unauthorised adb device can hang).
async fn run_cmd(program: &str, args: &[&str]) -> Option<String> {
    let child = tokio::process::Command::new(program).args(args).kill_on_drop(true).output();
    let out = tokio::time::timeout(Duration::from_secs(5), child).await.ok()?.ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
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

pub fn as_json(checks: &[Check]) -> Value {
    serde_json::json!({ "status": worst(checks), "checks": checks })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn android_proxy_flags_stale_and_dead_settings() {
        let lan: Option<IpAddr> = "192.168.68.56".parse().ok();
        let ports = [8899, 8901];
        assert_eq!(android_proxy("s", ":0", true, lan, &ports).status, Status::Ok);
        assert_eq!(android_proxy("s", "10.0.2.2:8901", true, lan, &ports).status, Status::Ok);
        assert_eq!(android_proxy("s", "192.168.68.56:8899", false, lan, &ports).status, Status::Ok);
        // The Samsung case: a Wi-Fi proxy left at an old DHCP address.
        let stale = android_proxy("s", "192.168.68.53:9090", false, lan, &ports);
        assert_eq!(stale.status, Status::Fail);
        assert!(stale.detail.contains("not this machine"), "{}", stale.detail);
        assert!(stale.fix.unwrap().contains("Wi-Fi"), "a Wi-Fi proxy can't be cleared with the global setting");
        // Right host, but no session listens there any more.
        assert_eq!(android_proxy("s", "10.0.2.2:8902", true, lan, &ports).status, Status::Fail);
    }

    #[test]
    fn effective_proxy_reads_dumpsys() {
        assert_eq!(effective_proxy("ProxyTracker:\n  Global proxy: none\n  Default proxy: [192.168.68.53] 9090 xl=\n"), "192.168.68.53:9090");
        assert_eq!(effective_proxy("ProxyTracker:\n  Global proxy: none\n  Default proxy: null\n"), "");
        assert_eq!(effective_proxy("nothing here"), "");
        // Set over adb: the global line wins.
        assert_eq!(effective_proxy("ProxyTracker:\n  Global proxy: [127.0.0.1] 52062 xl=\n  Default proxy: none\n"), "127.0.0.1:52062");
    }

    #[test]
    fn mac_proxy_reads_scutil() {
        assert_eq!(mac_proxy("<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n}").status, Status::Ok);
        assert_eq!(mac_proxy("<dictionary> {\n  HTTPSEnable : 1\n  HTTPSPort : 9090\n}").status, Status::Warn);
    }

    #[test]
    fn the_simulator_route_is_fine_only_with_its_daemon_and_on_the_service_in_use() {
        let pac = |url: &str, on| simulator::Pac { url: Some(url.into()), on };
        let ours = "http://127.0.0.1:8790/fault-proxy.pac?v=1";
        let journal = |service: &str| Some(simulator::Journal { location: "Automatic".into(), service: service.into(), device: if service == "Wi-Fi" { "en0" } else { "en7" }.into(), pac: ours.into(), session: "sim".into(), hosts: vec![], previous: simulator::Pac { url: None, on: false }, switched_off: vec![], restoring: false });
        let see = |journal, held, primary, pacs: &[(simulator::Pac, &str, &str)]| {
            let pacs: Vec<_> = pacs.iter().map(|(p, n, d)| (p.clone(), n.to_string(), d.to_string())).collect();
            simulator_route(Ok(journal), held, primary, &pacs).into_iter().map(|c| (c.status, c.fix.unwrap_or_default())).collect::<Vec<_>>()
        };
        let restore = "fault-proxy restore".to_string();
        assert_eq!(see(None, false, Some("en0"), &[(pac("http://pac.corp.test/fault-proxy.pac", true), "Wi-Fi", "en0")]), [], "someone else's");
        assert_eq!(see(journal("Wi-Fi"), true, Some("en0"), &[(pac(ours, true), "Wi-Fi", "en0")]), [(Status::Ok, String::new())]);
        for elsewhere in [Some("en7"), None] {
            assert_eq!(see(journal("Wi-Fi"), true, elsewhere, &[(pac(ours, true), "Wi-Fi", "en0")])[0].0, Status::Fail);
        }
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

    #[test]
    fn files_flag_loose_permissions_and_count_ca_days() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("fp-doctor-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(files(&dir).iter().all(|c| c.status == Status::Warn), "missing files warn");
        std::fs::write(dir.join("ca.pem"), crate::ca::generate_pem("doctor test").unwrap()).unwrap();
        std::fs::write(dir.join("control-secret"), "s").unwrap();
        std::fs::set_permissions(dir.join("ca.pem"), std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(dir.join("control-secret"), std::fs::Permissions::from_mode(0o640)).unwrap();
        let checks = files(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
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
        std::fs::write(dir.join("wireguard/phone.conf"), "[Peer]\nEndpoint = 192.168.1.5:51820\n").unwrap();
        let here = wireguard_endpoints(&dir, "192.168.1.5".parse().ok());
        let moved = wireguard_endpoints(&dir, "192.168.1.9".parse().ok());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(here.len(), 1);
        assert_eq!(here[0].status, Status::Ok);
        assert_eq!(moved[0].status, Status::Fail);
    }

    #[test]
    fn worst_status_wins() {
        let c = |s| check("x", s, "", None);
        assert_eq!(worst(&[c(Status::Ok)]), Status::Ok);
        assert_eq!(worst(&[c(Status::Ok), c(Status::Warn)]), Status::Warn);
        assert_eq!(worst(&[c(Status::Warn), c(Status::Fail), c(Status::Ok)]), Status::Fail);
        assert_eq!(as_json(&[c(Status::Warn)])["checks"][0]["name"], "x");
    }
}
