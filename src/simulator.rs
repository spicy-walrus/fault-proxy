//! The iOS Simulator's route (ADR 0006): a PAC on the Mac's primary network service that sends one session's target
//! hosts here and everything else direct. Journaled before any change, like `device`, and undone on detach, when the
//! session ends, on the daemon's clean exit, and at its next start after a crash.
//!
//! `networksetup` can fail and still exit 0, so every change is read back.

use std::fs::File;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::proxy::Shared;
use crate::rules::host_matches;

/// The PAC's path on the control API: always the same, so an address left behind is recognisably ours.
pub const PAC_PATH: &str = "/fault-proxy.pac";
/// The longest one `networksetup` may take.
const LIMIT: Duration = Duration::from_secs(10);

/// The proxies a person or another tool sets by hand.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Http,
    Https,
    Socks,
}

impl Kind {
    /// Its name, and how to read and switch it.
    fn commands(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Kind::Http => ("HTTP proxy", "-getwebproxy", "-setwebproxystate"),
            Kind::Https => ("HTTPS proxy", "-getsecurewebproxy", "-setsecurewebproxystate"),
            Kind::Socks => ("SOCKS proxy", "-getsocksfirewallproxy", "-setsocksfirewallproxystate"),
        }
    }
}

/// A proxy that was on, and where it pointed: it is switched on again only while it still points there.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Manual {
    pub kind: Kind,
    pub server: String,
    pub port: String,
}

/// A service's automatic proxy setting.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pac {
    pub url: Option<String>,
    pub on: bool,
}

/// What was changed, and what to put back.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Journal {
    /// The network location it was changed in: each has its own settings for a service of the same name.
    pub location: String,
    pub service: String,
    /// The service's device: it finds the service again after it is renamed.
    pub device: String,
    /// The address wanted now. Its `?v=` changes with the targets.
    pub pac: String,
    /// The session and its targets, for `doctor`.
    pub session: String,
    pub hosts: Vec<String>,
    /// The session's newest flow when it was attached: only later ones can show that the route works.
    pub newest_flow: u64,
    pub previous: Pac,
    pub switched_off: Vec<Manual>,
    /// Putting back has begun: the previous address, already set but not yet switched off, is still our doing.
    pub restoring: bool,
}

/// What undoing did: the service, and what a person should know (a setting left as it is, or an address that stays).
#[derive(Debug, Serialize, Deserialize, schemars::JsonSchema)]
#[schemars(title = "SimulatorDetached")]
pub struct Undone {
    pub service: String,
    pub notes: Vec<String>,
}

/// The route this daemon holds, if any.
#[derive(Default)]
pub struct Route {
    /// Locked while the Mac's settings change.
    attached: tokio::sync::Mutex<Option<Attached>>,
    /// What the PAC address answers. A lock of its own, never held for long: macOS asks while it decides where
    /// traffic goes, also while a change is under way.
    script: std::sync::Mutex<Option<String>>,
    /// The Simulators last seen running while attached.
    names: std::sync::Mutex<Vec<String>>,
}

impl Route {
    /// All direct unless attached (an old address may still be set somewhere).
    pub fn script(&self) -> String {
        self.script.lock().ok().and_then(|s| s.clone()).unwrap_or_else(|| script(&[], ""))
    }

    /// The attached session's port, and since when. Waits while the Mac's settings change.
    pub async fn attached(&self) -> Option<(u16, Instant)> {
        self.attached.lock().await.as_ref().and_then(|a| Some((a.proxy.rsplit(':').next()?.parse().ok()?, a.since)))
    }

    pub fn names(&self) -> Vec<String> {
        self.names.lock().map(|n| n.clone()).unwrap_or_default()
    }

    /// Look which Simulators run now. When that can't be told, none is named: the last ones may have gone.
    async fn look_for_names(&self) {
        let running = blocking(|| Ok(booted()?.into_iter().filter_map(|d| d["name"].as_str().map(str::to_string)).collect())).await;
        if let Ok(mut names) = self.names.lock() {
            *names = running.unwrap_or_default();
        }
    }

    fn serve(&self, script: Option<String>) {
        if let Ok(mut s) = self.script.lock() {
            *s = script;
        }
    }
}

struct Attached {
    session: String,
    instance: u64,
    proxy: String,
    /// The address macOS last took. Not the wanted one: a change that failed is tried again.
    url: String,
    /// Why the last change failed, to say it once.
    trouble: String,
    since: Instant,
    /// Held while attached, and freed by the system in a crash: a journal nobody holds was left behind.
    lock: Arc<File>,
}

#[derive(Debug, Serialize, schemars::JsonSchema)]
pub struct SimulatorReply {
    /// The network service that was changed, e.g. `Wi-Fi`.
    service: String,
    session: String,
    /// Where the PAC sends the hosts.
    proxy: String,
    /// The session's targets, as rules write them (`*.example.com` is subdomains only).
    hosts: Vec<String>,
    /// Apps whose web pages may go straight to a target, past the faults and the write block.
    warnings: Vec<String>,
}

fn journal_path(dir: &Path) -> PathBuf {
    dir.join("simulator-journal.json")
}

/// The change not yet undone, if any. An unreadable journal is an error, never "nothing to undo".
pub fn journal(dir: &Path) -> Result<Option<Journal>> {
    let path = journal_path(dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).map(Some).with_context(|| format!("{} is unreadable; move it aside after checking the Mac's proxy settings by hand", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("read {}", path.display())),
    }
}

impl Journal {
    /// Whether the route goes by the daemon at `control`: another one may use the same folder.
    pub fn goes_by(&self, control: SocketAddr) -> bool {
        self.pac.starts_with(&format!("http://{control}/"))
    }
}

fn save(dir: &Path, j: &Journal) -> Result<()> {
    crate::device::write_atomically(&journal_path(dir), serde_json::to_string_pretty(j)?)
}

/// The route's lock, or None while a running daemon holds it.
pub fn lock(dir: &Path) -> Result<Option<File>> {
    crate::private::folder(dir)?;
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("simulator.lock"))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(e)) => Err(e).context("lock the Simulator route"),
    }
}

/// Runs a command, for at most `LIMIT`. `held` is the route's lock: the command shares it, so that if the daemon is
/// killed the lock stays taken until the command, which may still change something, has ended too. In a process group of
/// its own: a second Ctrl+C must not stop it half way through putting things back.
fn run(program: &str, args: &[&str], held: Option<&File>) -> Result<String> {
    if cfg!(test) {
        bail!("a unit test must not run {program}: it could change this Mac"); // tests/simulator.rs has a stand-in
    }
    let stdin = held.map_or(Ok(Stdio::null()), |f| f.try_clone().map(Stdio::from))?;
    let limit = crate::device::wait(LIMIT, "FAULT_PROXY_TEST_NETWORKSETUP_MS");
    let mut command = Command::new(program);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let out = crate::device::output_within(command.args(args).stdin(stdin), limit).with_context(|| format!("run {program} (macOS only)"))?;
    let what = args.first().unwrap_or(&"");
    let out = out.with_context(|| format!("{program} {what} did not finish in {} seconds and was stopped", limit.as_secs()))?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    ensure!(out.status.success(), "{program} {what}: {}{}", text.trim(), String::from_utf8_lossy(&out.stderr).trim());
    Ok(text)
}

fn read(args: &[&str]) -> Result<String> {
    run("networksetup", args, None)
}

fn set(held: &File, args: &[&str]) -> Result<()> {
    run("networksetup", args, Some(held)).map(drop)
}

/// Every enabled network service and its device, in the Mac's order.
fn parse_services(order: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name = None;
    for line in order.lines() {
        if let Some((_, device)) = line.strip_prefix("(Hardware Port: ").and_then(|l| l.rsplit_once(", Device: ")) {
            out.extend(name.take().map(|n| (n, device.trim_end_matches(')').to_string())));
        } else {
            // "(2) Wi-Fi"; a disabled service is "(*) Wi-Fi".
            name = line.strip_prefix('(').and_then(|l| l.split_once(") ")).filter(|(n, _)| *n != "*").map(|(_, n)| n.to_string());
        }
    }
    out
}

pub fn services() -> Result<Vec<(String, String)>> {
    Ok(parse_services(&read(&["-listnetworkserviceorder"])?))
}

/// The device of the default route, e.g. `en0`.
pub fn primary_device() -> Result<String> {
    let route = run("route", &["-n", "get", "default"], None)?;
    route.lines().find_map(|l| l.trim().strip_prefix("interface: ")).map(str::to_string).context("this Mac has no default route")
}

/// The service that carries this Mac's traffic, and its device.
fn primary_service() -> Result<(String, String)> {
    let device = primary_device()?;
    services()?.into_iter().find(|(_, d)| *d == device).with_context(|| format!("no network service uses {device}, which carries this Mac's traffic (a VPN?)"))
}

fn location() -> Result<String> {
    Ok(read(&["-getcurrentlocation"])?.trim().to_string())
}

/// The journaled service's name now: it may have been renamed since, and others may use the same device.
fn service_now(dir: &Path, j: &Journal) -> Result<String> {
    let here = location()?;
    ensure!(here == j.location, "the Simulator was attached in the network location {:?}, and this Mac is now in {here:?}: switch back to {:?}, then zesty-fault-proxy restore. If that location was renamed or removed, switch the automatic proxy off by hand in the one that has it on, then delete {}", j.location, j.location, journal_path(dir).display());
    let same_device = services()?.into_iter().filter(|(_, d)| *d == j.device).map(|(n, _)| n);
    if let Some(ours) = std::iter::once(j.service.clone()).chain(same_device).find(|n| pac(n).is_ok_and(|p| same_pac(&p, j))) {
        return Ok(ours);
    }
    ensure!(pac(&j.service).is_ok(), "this Mac has no network service {:?} now, and no other on its device has zesty-fault-proxy's PAC. If you removed it, there is nothing left to put back: delete {}", j.service, journal_path(dir).display());
    Ok(j.service.clone())
}

/// `Enabled: Yes` (or `Auto Proxy Discovery: On`). Neither answer is an error, never "off".
fn parse_on(text: &str) -> Result<bool> {
    text.lines()
        .find_map(|l| match l.trim().strip_prefix("Enabled: ").or_else(|| l.trim().strip_prefix("Auto Proxy Discovery: "))? {
            "Yes" | "On" => Some(true),
            "No" | "Off" => Some(false),
            _ => None,
        })
        .context("networksetup's answer doesn't say whether the setting is on")
}

/// The value after `key` on its own line, or "" (macOS shows an address never set as `(null)`).
fn field<'a>(text: &'a str, key: &str) -> &'a str {
    text.lines().find_map(|l| l.strip_prefix(key)).map(str::trim).filter(|v| *v != "(null)").unwrap_or_default()
}

pub fn pac(service: &str) -> Result<Pac> {
    let text = read(&["-getautoproxyurl", service])?;
    let url = Some(field(&text, "URL: ")).filter(|u| !u.is_empty()).map(str::to_string);
    Ok(Pac { url, on: parse_on(&text)? })
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn set_pac_url(held: &File, service: &str, url: &str) -> Result<()> {
    set(held, &["-setautoproxyurl", service, url])?; // switches it on too
    let now = pac(service)?;
    ensure!(now.url.as_deref() == Some(url) && now.on, "{service}: macOS did not take the PAC address");
    Ok(())
}

fn set_pac_on(held: &File, service: &str, on: bool) -> Result<()> {
    if pac(service)?.on != on {
        set(held, &["-setautoproxystate", service, on_off(on)])?;
        ensure!(pac(service)?.on == on, "{service}: macOS did not switch the PAC {}", on_off(on));
    }
    Ok(())
}

/// Whether a proxy is on, and where it points.
fn manual(service: &str, kind: Kind) -> Result<(bool, Manual)> {
    let text = read(&[kind.commands().1, service])?;
    Ok((parse_on(&text)?, Manual { kind, server: field(&text, "Server: ").into(), port: field(&text, "Port: ").into() }))
}

fn switch(held: &File, service: &str, kind: Kind, on: bool) -> Result<()> {
    let (name, _, command) = kind.commands();
    set(held, &[command, service, on_off(on)])?;
    ensure!(manual(service, kind)?.0 == on, "{service}: macOS did not switch the {name} {}", on_off(on));
    Ok(())
}

/// Switch a proxy on again, unless that could leave the Mac without a network: macOS sends everything to a proxy that
/// is on, whether it answers or not. The note says why it stays off.
fn switch_back(held: &File, service: &str, was: &Manual) -> Result<Option<String>> {
    let (on, now) = manual(service, was.kind)?;
    let (name, address) = (was.kind.commands().0, format!("{}:{}", was.server, was.port));
    if on {
        return Ok(None);
    }
    if now != *was {
        return Ok(Some(format!("the {name} stays off: it was {address}, and that was changed meanwhile")));
    }
    let local = address.to_socket_addrs().is_ok_and(|mut a| a.all(|a| a.ip().is_loopback()));
    if local && !address.to_socket_addrs().is_ok_and(|mut a| a.any(|a| TcpStream::connect_timeout(&a, Duration::from_secs(1)).is_ok())) {
        return Ok(Some(format!("the {name} stays off: nothing answers at {address} now, and switching it on would cut this Mac off")));
    }
    switch(held, service, was.kind, true)?;
    Ok(None)
}

/// Whether a PAC address is zesty-fault-proxy's, from any daemon.
pub fn is_ours(url: &str) -> bool {
    url.strip_prefix("http://127.0.0.1:").and_then(|r| r.split_once('/')).is_some_and(|(_, path)| path.split('?').next() == PAC_PATH.strip_prefix('/'))
}

/// Journal, then point the primary service at `pac`. A failure part way is undone before it is reported.
fn change(dir: &Path, held: &File, pac_url: &str, (session, hosts, newest_flow): (String, Vec<String>, u64), replace: bool) -> Result<String> {
    if let Some(j) = journal(dir)? {
        bail!("an earlier Simulator route on {} was not undone: zesty-fault-proxy restore", j.service);
    }
    let (service, device) = primary_service()?;
    let mut previous = pac(&service)?;
    if previous.url.as_deref().is_some_and(is_ours) {
        ensure!(!previous.on, "{service} already has a zesty-fault-proxy PAC on, from another daemon or one that is gone: detach it there, or networksetup -setautoproxystate \"{service}\" off");
        previous.url = None; // left behind by an earlier run: nothing of anyone's to put back
    }
    previous.on &= previous.url.is_some(); // on, with no address: that does nothing
    ensure!(!parse_on(&read(&["-getproxyautodiscovery", &service])?)?, "{service} has proxy auto-discovery on, which zesty-fault-proxy doesn't change: switch it off first, in the Mac's proxy settings");
    let mut switched_off = Vec::new();
    for kind in [Kind::Http, Kind::Https, Kind::Socks] {
        let (on, proxy) = manual(&service, kind)?;
        if on {
            switched_off.push(proxy);
        }
    }
    if !replace && (previous.on || !switched_off.is_empty()) {
        let on: Vec<&str> = previous.on.then_some("automatic proxy (PAC)").into_iter().chain(switched_off.iter().map(|m| m.kind.commands().0)).collect();
        bail!("{service} already has its {} on, set by something else. With --replace it is switched off while attached and put back afterwards", on.join(" and "));
    }
    let j = Journal { location: location()?, service: service.clone(), device, pac: pac_url.into(), session, hosts, newest_flow, previous, switched_off, restoring: false };
    save(dir, &j)?;
    let changed = j.switched_off.iter().try_for_each(|m| switch(held, &service, m.kind, false)).and_then(|()| set_pac_url(held, &service, pac_url));
    if let Err(e) = changed {
        return Err(match undo(dir, held) {
            Ok(_) => e.context("not attached; the Mac's settings are back as they were"),
            Err(u) => e.context(format!("not attached, and the Mac's settings are NOT back as they were ({u:#}): zesty-fault-proxy restore")),
        });
    }
    Ok(service)
}

/// macOS caches the script by address, so a different script needs a different one.
fn versioned(control: SocketAddr, script: &str) -> String {
    format!("http://{control}{PAC_PATH}?v={}", hex::encode(&Sha256::digest(script)[..6]))
}

/// Whether the PAC set now is the one the journal is about, for whatever targets.
fn same_pac(now: &Pac, j: &Journal) -> bool {
    now.url.as_deref().is_some_and(|u| u.split('?').next() == j.pac.split('?').next())
}

/// Put back what the journal records, and drop it. The caller holds the lock. None: nothing to undo. Each setting is
/// tried even when another fails; the journal stays until all are done.
fn undo(dir: &Path, held: &File) -> Result<Option<Undone>> {
    let Some(mut j) = journal(dir)? else { return Ok(None) };
    let service = service_now(dir, &j)?;
    let (mut notes, mut failed) = (Vec::new(), Vec::new());
    match undo_pac(dir, held, &service, &mut j) {
        Ok(note) => notes.extend(note),
        Err(e) => failed.push(format!("{e:#}")),
    }
    for m in &j.switched_off {
        match switch_back(held, &service, m) {
            Ok(note) => notes.extend(note),
            Err(e) => failed.push(format!("{e:#}")),
        }
    }
    ensure!(failed.is_empty(), "{}", failed.join("; "));
    std::fs::remove_file(journal_path(dir)).context("remove the Simulator journal")?;
    Ok(Some(Undone { service, notes }))
}

fn undo_pac(dir: &Path, held: &File, service: &str, j: &mut Journal) -> Result<Option<String>> {
    let now = pac(service)?;
    if now == j.previous {
        return Ok(None); // never changed (a crash right after the journal), or already back
    }
    let ours = same_pac(&now, j);
    if !ours && !(j.restoring && now.url == j.previous.url) {
        let was = j.previous.url.as_ref().map_or(String::new(), |u| format!(" (before, it was {} at {u})", on_off(j.previous.on)));
        return Ok(Some(format!("the automatic proxy was changed meanwhile: left as it is now{was}")));
    }
    let mut note = None;
    if ours && !now.on && j.previous.on {
        j.previous.on = false;
        note = Some("the automatic proxy was switched off meanwhile: its earlier address is back, but it stays off".to_string());
    }
    j.restoring = true;
    save(dir, j)?;
    match &j.previous.url {
        Some(url) => set_pac_url(held, service, url)?,
        None => note = Some("the automatic proxy is off, but macOS can't clear its address: zesty-fault-proxy's stays, unused".into()),
    }
    set_pac_on(held, service, j.previous.on)?;
    Ok(note)
}

/// Undo a route no running daemon holds: what a crash left. None: nothing to undo, or it is still held after `wait` (by
/// a running daemon, or by a command a killed one left behind).
pub fn recover(dir: &Path, wait: Duration) -> Result<Option<Undone>> {
    let deadline = Instant::now() + wait;
    while journal(dir)?.is_some() {
        if let Some(held) = lock(dir)? {
            return undo(dir, &held);
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(None)
}

/// Apps in running Simulators whose web views remember an HTTP/3 route to a target. Safari was seen to take one although
/// the PAC named a proxy, and HTTP/3 can't go through ours; a program using URLSession there was caught. Only a sign:
/// such an app may still obey the PAC, and one without it may not. shortcut: only WebKit's usual file is looked at.
pub fn remembered(hosts: &[String]) -> Vec<String> {
    look(hosts).unwrap_or_else(|e| vec![format!("could not check the running Simulators for web pages that remember an HTTP/3 route, which may skip zesty-fault-proxy ({e:#})")])
}

/// The running Simulators, as simctl lists them.
fn booted() -> Result<Vec<serde_json::Value>> {
    let list: serde_json::Value = serde_json::from_str(&run("xcrun", &["simctl", "list", "devices", "booted", "-j"], None)?)?;
    Ok(list["devices"].as_object().into_iter().flat_map(|o| o.values()).filter_map(|v| v.as_array()).flatten().cloned().collect())
}

/// Trust the certificate in `pem` in each running Simulator: the names of those that took it, and why any other didn't. An error
/// when none did. simctl can only empty a whole keychain, so nothing here takes it out again.
pub fn trust(pem: &str) -> Result<(Vec<String>, Vec<String>)> {
    let running = booted()?;
    ensure!(!running.is_empty(), "No Simulator is running, so none can be given the certificate. Nothing was changed: start one first, or attach without --ca");
    let file = std::env::temp_dir().join(format!("fault-proxy-ca-{}-{}.pem", std::process::id(), std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_nanos())));
    let (mut trusted, mut refused) = (Vec::new(), Vec::new());
    std::fs::write(&file, crate::device::cert_only(pem)?).with_context(|| format!("write {}", file.display()))?;
    for device in &running {
        let (name, id) = (device["name"].as_str().unwrap_or("?"), device["udid"].as_str().unwrap_or_default());
        match run("xcrun", &["simctl", "keychain", id, "add-root-cert", &file.to_string_lossy()], None) {
            Ok(_) => trusted.push(name.to_string()),
            Err(e) => refused.push(format!("{name} didn't take the certificate: {e:#}")),
        }
    }
    let _ = std::fs::remove_file(&file);
    ensure!(!trusted.is_empty(), "{}. Nothing was changed", refused.join("; "));
    Ok((trusted, refused))
}

pub(crate) fn look(hosts: &[String]) -> Result<Vec<String>> {
    let mut out = std::collections::BTreeSet::new();
    for device in booted()? {
        let (Some(name), Some(data)) = (device["name"].as_str(), device["dataPath"].as_str()) else { continue };
        for home in folders(&Path::new(data).join("Containers/Data/Application")) {
            for app in folders(&home.join("Library/Caches")) {
                let store = app.join("WebKit/AlternativeServices/AlternativeService.sqlite");
                if !store.exists() {
                    continue;
                }
                let app = app.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let known = match http3_hosts(&store) {
                    Ok(known) => known,
                    Err(e) => {
                        out.insert(format!("{app} in {name}: could not read whether its web pages remember an HTTP/3 route to a target, which may skip zesty-fault-proxy ({e:#})"));
                        continue;
                    }
                };
                out.extend(known.lines().filter(|h| hosts.iter().any(|t| host_matches(t, h))).map(|h| {
                    format!("{app} in {name}: its web pages remember an HTTP/3 route to {h}. Safari was seen to take one straight to the real API, past the faults and the write block. Use a new Simulator, or delete the app and install it again")
                }));
            }
        }
    }
    const SHOWN: usize = 5;
    let more = out.len().saturating_sub(SHOWN);
    let mut out: Vec<String> = out.into_iter().take(SHOWN).collect();
    if more > 0 {
        out.push(format!("and {more} more like these"));
    }
    Ok(out)
}

/// The hosts a store holds a current HTTP/3 route to. From a copy, for the owner's eyes only and gone at once: the rows
/// are often still in the log beside the file, and reading that in place needs to write there.
fn http3_hosts(store: &Path) -> Result<String> {
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("fault-proxy-http3-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)));
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&dir)?;
    #[cfg(windows)] // there is no Simulator, so nothing gets here
    std::fs::create_dir(&dir)?;
    let read = || {
        let (copy, log) = (dir.join("store"), store.with_extension("sqlite-wal"));
        std::fs::copy(store, &copy)?;
        if log.exists() {
            std::fs::copy(log, dir.join("store-wal"))?;
        }
        // Type 1 is HTTP/3; the others are DNS hints and saved TLS sessions.
        // Without the user's ~/.sqliterc: a `.mode` there changes how the hosts are printed, and none would match.
        run("sqlite3", &["-init", "/dev/null", &copy.to_string_lossy(), "select distinct host from alt_services where type = 1 and expires_time > strftime('%s', 'now')"], None)
    };
    let hosts = read();
    std::fs::remove_dir_all(&dir)?;
    hosts
}

fn folders(of: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(of).into_iter().flatten().flatten().map(|e| e.path()).collect()
}

/// The PAC: `hosts` (as in `rules::host_matches`) to `proxy`, everything else direct.
pub fn script(hosts: &[String], proxy: &str) -> String {
    let hosts = serde_json::json!(hosts.iter().map(|h| h.strip_suffix('.').unwrap_or(h).to_ascii_lowercase()).collect::<Vec<_>>());
    format!(
        r#"var targets = {hosts};
function FindProxyForURL(url, host) {{
  host = host.toLowerCase().replace(/\.$/, "");
  for (var i = 0; i < targets.length; i++) {{
    var t = targets[i], suffix = t.slice(1);
    if (t.slice(0, 2) === "*." ? host.slice(-suffix.length) === suffix : host === t) return "PROXY {proxy}";
  }}
  return "DIRECT";
}}
"#
    )
}

/// networksetup blocks; the daemon must not.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f).await?
}

pub async fn attach(shared: &Shared, main: SocketAddr, control: SocketAddr, session: String, replace: bool) -> Result<SimulatorReply> {
    ensure!(!cfg!(windows), "the iOS Simulator is a part of macOS only: there is none here to attach"); // it would run Windows' own `route`, which is another program
    let mut slot = shared.simulator.attached.lock().await;
    if let Some(a) = &*slot {
        bail!("the Simulator is attached to session {}: detach it first (one session at a time)", a.session);
    }
    let (instance, hosts, newest_flow, port) = {
        let g = shared.sessions.lock().map_err(|_| anyhow::anyhow!("sessions lock poisoned"))?;
        let s = g.get(&session).with_context(|| format!("no session {session}"))?;
        let port = s.client.port.or((session == crate::sessions::DEFAULT).then_some(main.port()));
        (s.instance, s.engine.hosts(), s.flows.iter().next_back().map_or(0, |f| f.id), port.with_context(|| format!("session {session} has no port of its own: zesty-fault-proxy session new {session} --port 0"))?)
    };
    ensure!(!hosts.is_empty(), "session {session} targets no hosts, so there is nothing to route: create it with a rules file that lists targets");
    let ip = if main.ip().is_unspecified() { std::net::Ipv4Addr::LOCALHOST.into() } else { main.ip() };
    let proxy = SocketAddr::new(ip, port).to_string();
    let script = script(&hosts, &proxy);
    let url = versioned(control, &script);
    shared.simulator.serve(Some(script)); // before the change: macOS may ask at once
    let (dir, wanted, targets) = (shared.config.config_dir.clone(), url.clone(), (session.clone(), hosts.clone(), newest_flow));
    let changed = blocking(move || {
        let lock = lock(&dir)?.context("another running zesty-fault-proxy daemon has the Simulator route")?;
        let service = change(&dir, &lock, &wanted, targets, replace)?;
        Ok((Arc::new(lock), service))
    });
    match changed.await {
        Ok((lock, service)) => {
            *slot = Some(Attached { session: session.clone(), instance, proxy: proxy.clone(), url, trouble: String::new(), since: Instant::now(), lock });
            drop(slot); // looking takes a few seconds, and changes nothing
            let targets = hosts.clone();
            let (warnings, ()) = tokio::join!(blocking(move || Ok(remembered(&targets))), shared.simulator.look_for_names());
            let warnings = warnings?;
            Ok(SimulatorReply { service, session, proxy, hosts, warnings })
        }
        Err(e) => {
            shared.simulator.serve(None);
            Err(e)
        }
    }
}

/// Undo the route this daemon holds. A failure keeps it held, so it can be tried again. None: not attached.
pub async fn detach(shared: &Shared) -> Result<Option<Undone>> {
    let mut slot = shared.simulator.attached.lock().await;
    let Some(a) = &*slot else { return Ok(None) };
    let (dir, lock) = (shared.config.config_dir.clone(), a.lock.clone());
    let undone = blocking(move || undo(&dir, &lock)).await?;
    *slot = None; // frees the lock, after the journal has gone
    shared.simulator.serve(None);
    Ok(undone)
}

/// Follow the attached session: detach when it has ended, and set a new address when its targets have changed.
pub async fn sync(shared: &Shared) {
    let mut slot = shared.simulator.attached.lock().await;
    let Some(a) = &mut *slot else { return };
    let hosts = match shared.sessions.lock() {
        Ok(mut g) => g.by_instance_mut(a.instance).map(|s| s.engine.hosts()),
        Err(_) => return, // broken by a crash, not ended: the route stays, and what comes by it is refused
    };
    let Some(hosts) = hosts else {
        let session = a.session.clone();
        drop(slot);
        match detach(shared).await {
            Ok(u) => crate::log::err(format!("Simulator detached: session {session} ended{}", u.map_or(String::new(), |u| u.notes.iter().map(|n| format!("; {n}")).collect()))),
            Err(e) => crate::log::err(format!("Simulator NOT detached after session {session} ended ({e:#}): zesty-fault-proxy simulator detach")),
        }
        return;
    };
    let new = script(&hosts, &a.proxy);
    if hosts.is_empty() && new != shared.simulator.script() {
        crate::log::err(format!("session {} targets no hosts any more: the Simulator's traffic all goes direct, with no faults and no write block", a.session));
    }
    let Some(control) = a.url.strip_prefix("http://").and_then(|r| r.split('/').next()?.parse().ok()) else { return };
    let wanted = versioned(control, &new);
    shared.simulator.serve(Some(new));
    if wanted == a.url {
        return;
    }
    let (dir, lock, url) = (shared.config.config_dir.clone(), a.lock.clone(), wanted.clone());
    // Journaled with the address: `doctor` reads both.
    let done = blocking(move || {
        let mut j = journal(&dir)?.context("the Simulator journal is gone")?;
        let service = service_now(&dir, &j)?;
        let now = pac(&service)?;
        ensure!(now.on && same_pac(&now, &j), "the automatic proxy was changed meanwhile: left as it is now");
        (j.pac, j.hosts) = (url, hosts);
        save(&dir, &j)?; // `doctor` compares it with what macOS has
        set_pac_url(&lock, &service, &j.pac)
    });
    match done.await {
        Ok(()) => (a.url, a.trouble) = (wanted, String::new()),
        Err(e) => {
            let trouble = format!("{e:#}");
            if trouble != a.trouble {
                crate::log::err(format!("the Simulator does not follow session {}'s new targets yet, so they go direct ({trouble}): trying again", a.session));
            }
            a.trouble = trouble;
        }
    }
}

/// From time to time: follow the session, or undo what a killed daemon's last command left after this one started.
pub async fn tick(shared: &Shared) {
    sync(shared).await;
    if shared.simulator.attached.lock().await.is_some() {
        shared.simulator.look_for_names().await; // another may have been started since
        return; // the journal is this daemon's own
    }
    let dir = shared.config.config_dir.clone();
    match blocking(move || recover(&dir, Duration::ZERO)).await {
        Ok(None) => {}
        Ok(Some(u)) => crate::log::err(format!("a Simulator route was left behind on {}: settings put back", u.service)),
        Err(e) => crate::log::err(format!("a Simulator route may have been left behind, and is NOT undone ({e:#}): zesty-fault-proxy restore")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_real_limit_is_ten_seconds() {
        assert_eq!(LIMIT, Duration::from_secs(10), "tests/simulator.rs sets a shorter one");
    }

    #[test]
    fn services_are_the_enabled_ones_with_their_devices() {
        let order = "An asterisk (*) denotes that a network service is disabled.\n(1) Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n(*) Old\n(Hardware Port: Wi-Fi, Device: en0)\n\n(3) Home Wi-Fi (5 GHz)\n(Hardware Port: Wi-Fi, Device: en0)\n\n(4) VPN\n(Hardware Port: com.example.vpn, Device: )\n";
        let named = |n: &str, d: &str| (n.to_string(), d.to_string());
        assert_eq!(parse_services(order), [named("Bridge", "bridge0"), named("Home Wi-Fi (5 GHz)", "en0"), named("VPN", "")]);
    }

    #[test]
    fn a_unit_test_never_reaches_the_real_tools() {
        for refused in [read(&["-listnetworkserviceorder"]).map(drop), primary_device().map(drop), pac("Wi-Fi").map(drop)] {
            assert!(refused.unwrap_err().to_string().contains("a unit test must not run"));
        }
    }

    #[test]
    fn a_setting_reads_as_on_or_off_or_an_error() {
        assert!(parse_on("Enabled: Yes\nServer: 10.0.0.1\nAuthenticated Proxy Enabled: 0\n").unwrap());
        assert!(!parse_on("URL: (null)\nEnabled: No\n").unwrap());
        assert!(parse_on("Auto Proxy Discovery: On\n").unwrap() && !parse_on("Auto Proxy Discovery: Off\n").unwrap());
        assert!(parse_on("** Error: The parameters were not valid.\n").is_err() && parse_on("Enabled: Maybe\n").is_err());
    }

    #[test]
    fn only_our_own_address_is_ours() {
        for yes in ["http://127.0.0.1:8790/fault-proxy.pac", "http://127.0.0.1:1/fault-proxy.pac?v=ab12"] {
            assert!(is_ours(yes), "{yes}");
        }
        for no in ["http://127.0.0.1:8790/other.pac", "http://127.0.0.1:8790/x/fault-proxy.pac", "http://pac.corp.test/fault-proxy.pac", "http://127.0.0.1:8790", ""] {
            assert!(!is_ours(no), "{no}");
        }
    }

    #[test]
    fn a_route_is_known_by_its_daemon_whatever_its_targets_are_now() {
        let at = |pac: &str| Pac { url: Some(pac.into()), on: true };
        let j = Journal { location: "Automatic".into(), service: "Wi-Fi".into(), device: "en0".into(), pac: "http://127.0.0.1:879/fault-proxy.pac?v=1".into(), session: "sim".into(), hosts: vec![], newest_flow: 0, previous: at("http://pac.corp.test/"), switched_off: vec![], restoring: false };
        assert!(j.goes_by("127.0.0.1:879".parse().unwrap()));
        assert!(!j.goes_by("127.0.0.1:8790".parse().unwrap()) && !j.goes_by("127.0.0.1:87".parse().unwrap()), "a longer or shorter port is another daemon");
        assert!(same_pac(&at("http://127.0.0.1:879/fault-proxy.pac?v=2"), &j));
        assert!(!same_pac(&at("http://127.0.0.1:8790/fault-proxy.pac?v=1"), &j) && !same_pac(&j.previous, &j) && !same_pac(&Pac { url: None, on: false }, &j));
    }

    #[tokio::test]
    async fn after_a_crash_that_breaks_the_sessions_the_route_stays() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(crate::ca::Ca::from_pem(&crate::ca::generate_pem("simulator test CA").unwrap()).unwrap());
        let sessions = crate::sessions::Sessions::new(&crate::rules::parse("version: 1\ntargets: [api.example.com]\n").unwrap(), 1, Instant::now()).unwrap();
        let config = crate::proxy::ProxyConfig { config_dir: dir.path().into(), ..Default::default() };
        let shared = Arc::new(Shared::new(sessions, ca, config, rama::graceful::Scope::new().clone_weak()));
        let held = Arc::new(lock(dir.path()).unwrap().unwrap());
        *shared.simulator.attached.lock().await = Some(Attached { session: "app".into(), instance: 0, proxy: "127.0.0.1:1".into(), url: String::new(), trouble: String::new(), since: Instant::now(), lock: held });
        let breaks = shared.clone();
        std::thread::spawn(move || {
            let _held = breaks.sessions.lock().unwrap();
            panic!("on purpose");
        })
        .join()
        .unwrap_err();
        sync(&shared).await;
        assert!(shared.simulator.attached().await.is_some(), "taken back, the Simulator would talk to the real API");
    }
}
