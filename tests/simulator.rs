//! The Simulator's route, through the real binary and a stand-in `networksetup` (`fake-networksetup.sh`). The binary's
//! PATH leaves out /usr/sbin, where the real one lives: no test can change this Mac's settings.
#![allow(clippy::unwrap_used)]

use std::io::{BufRead as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const WIFI: &str = "Home Wi-Fi (5 GHz)";
const OTHER: &str = "USB LAN";
const CORP: &str = "http://pac.corp.test/proxy.pac";
const RULES: &str = "version: 1\ntargets: [api.example.test, '*.Shop.test.']\n";

/// The settings a service may start with, as the stand-in keeps them; the last is what has to be switched off first.
const NOTHING: &[(&str, &str)] = &[];
const STORED: &[(&str, &str)] = &[("url", CORP), ("pac", "No")];
const PAC_ON: &[(&str, &str)] = &[("url", CORP), ("pac", "Yes")];
const ONE_PROXY: &[(&str, &str)] = &[("securewebproxy", "Yes")];
const MANUAL: &[(&str, &str)] = &[("webproxy", "Yes"), ("securewebproxy", "Yes")];
const ALL_ON: &[(&str, &str)] = &[("url", CORP), ("pac", "Yes"), ("webproxy", "Yes"), ("securewebproxy", "Yes"), ("socksfirewallproxy", "Yes")];

struct Mac {
    dir: PathBuf,
    before: String,
    /// The waits a debug build lets a test set.
    waits: &'static [(&'static str, &'static str)],
}

impl Drop for Mac {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Daemon {
    child: Child,
    /// Kept open: a daemon still printing its first lines must not find the pipe closed.
    _stdout: Box<dyn Iterator<Item = String>>,
    control: String,
}

impl Daemon {
    /// Its exit, soon: a daemon that should have stopped and didn't is a failure, not a hang.
    fn exited(&mut self) -> std::process::ExitStatus {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the daemon is still running");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Mac {
    fn new(settings: &[(&str, &str)]) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!("fp-sim-{}-{}", std::process::id(), NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        for service in [WIFI, OTHER] {
            std::fs::create_dir_all(bin.join("state").join(service)).unwrap();
        }
        for (key, value) in settings {
            std::fs::write(bin.join("state").join(WIFI).join(key), format!("{value}\n")).unwrap();
        }
        let order = format!("An asterisk (*) denotes that a network service is disabled.\n(*) Old\n(Hardware Port: Wi-Fi, Device: en0)\n\n(1) {OTHER}\n(Hardware Port: USB LAN, Device: en7)\n\n(2) {WIFI}\n(Hardware Port: Wi-Fi, Device: en0)\n");
        std::fs::write(bin.join("order"), order).unwrap();
        std::fs::write(bin.join("location"), "Automatic\n").unwrap();
        std::fs::write(bin.join("booted"), r#"{"devices": {"iOS": []}}"#).unwrap();
        for (name, text) in [("networksetup", include_str!("fake-networksetup.sh")), ("route", "#!/bin/sh\necho '   route to: default'\necho \"  interface: $(cat \"$(dirname \"$0\")/device\")\"\n"), ("xcrun", include_str!("fake-xcrun.sh"))] {
            std::fs::write(bin.join(name), text).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("rules.yaml"), RULES).unwrap();
        let mut mac = Self { dir, before: String::new(), waits: &[] };
        mac.primary("en0");
        mac.before = mac.settings();
        mac
    }

    fn bin(&self) -> PathBuf {
        self.dir.join("bin")
    }

    fn primary(&self, device: &str) {
        std::fs::write(self.bin().join("device"), device).unwrap();
    }

    fn command(&self, args: &[&str]) -> Command {
        for folder in ["/usr/bin", "/bin"] {
            assert!(!Path::new(folder).join("networksetup").exists(), "the real networksetup must be out of reach");
        }
        let mut c = Command::new(env!("CARGO_BIN_EXE_fault-proxy"));
        c.args(args).env_clear().env("PATH", format!("{}:/usr/bin:/bin", self.bin().display())).env("HOME", &self.dir).env("XDG_CONFIG_HOME", self.dir.join("config")).env("FAULT_PROXY_HOME", self.dir.join("home")).envs(self.waits.iter().copied());
        c
    }

    fn serve(&self) -> Daemon {
        let log = std::fs::OpenOptions::new().create(true).append(true).open(self.dir.join("log")).unwrap();
        let mut child = self.command(&["serve", "--port", "0", "--control-port", "0"]).stdout(Stdio::piped()).stderr(log).spawn().unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
        let control = lines.find_map(|l| l.trim().strip_prefix("control ").and_then(|r| r.split_whitespace().next().map(str::to_string))).unwrap();
        Daemon { child, _stdout: Box::new(lines), control }
    }

    /// A daemon with session `sim`, on a port of its own.
    fn ready(&self) -> Daemon {
        let d = self.serve();
        self.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", self.dir.join("rules.yaml").to_str().unwrap()]);
        d
    }

    fn run(&self, d: &Daemon, args: &[&str]) -> Output {
        self.command(args).env("FAULT_PROXY_CONTROL", &d.control).output().unwrap()
    }

    fn ok(&self, d: &Daemon, args: &[&str]) -> String {
        let out = self.run(d, args);
        assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    fn refused(&self, d: &Daemon, args: &[&str]) -> String {
        let out = self.run(d, args);
        assert!(!out.status.success(), "{args:?} went through: {}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout)
    }

    fn get(&self, key: &str) -> String {
        std::fs::read_to_string(self.bin().join("state").join(WIFI).join(key)).unwrap_or_default().trim().to_string()
    }

    /// Someone else changes a setting.
    fn set(&self, key: &str, value: &str) {
        std::fs::write(self.bin().join("state").join(WIFI).join(key), format!("{value}\n")).unwrap();
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    /// A rules file with no targets listed, so that the hosts its rules name are the targets. The rule's id is the host's.
    fn rule(&self, host: &str) -> String {
        let file = self.dir.join(format!("{host}.yaml"));
        std::fs::write(&file, format!("version: 1\nrules:\n  - {{ id: {}, match: {{ host: {host} }}, respond: {{ status: 503 }} }}\n", host.replace('.', "-"))).unwrap();
        file.to_str().unwrap().to_string()
    }

    /// Both services' settings: what is stored or on. An address left behind by fault-proxy, switched off, is nothing.
    fn settings(&self) -> String {
        let mut out = String::new();
        for service in [WIFI, OTHER] {
            let read = |key: &str| std::fs::read_to_string(self.bin().join("state").join(service).join(key)).unwrap_or_default().trim().to_string();
            let on = |key: &str| matches!(read(key).as_str(), "Yes" | "On");
            let url = Some(read("url")).filter(|u| on("pac") || !u.ends_with("/fault-proxy.pac") && !u.contains("/fault-proxy.pac?")).unwrap_or_default();
            out += &format!("{service}: {url} {} {} {} {} {}\n", on("pac"), on("webproxy"), on("securewebproxy"), on("socksfirewallproxy"), on("discovery"));
        }
        out
    }

    /// Straight to the daemon: `simulator detach` would finish the job itself when the daemon dies.
    fn ask_to_detach(&self, d: &Daemon) {
        let secret = std::fs::read_to_string(self.dir.join("home/control-secret")).unwrap();
        let mut s = std::net::TcpStream::connect(&d.control).unwrap();
        write!(s, "DELETE /v1/simulator HTTP/1.0\r\nAuthorization: Bearer {}\r\n\r\n", secret.trim()).unwrap();
        let _ = s.read_to_end(&mut Vec::new());
    }

    fn journaled(&self) -> bool {
        self.dir.join("home/simulator-journal.json").exists()
    }

    /// What goes wrong at the next change (counted from now); "" for nothing.
    fn plan(&self, plan: &str) {
        let _ = std::fs::remove_file(self.bin().join("changes"));
        std::fs::write(self.bin().join("plan"), plan).unwrap();
    }

    fn changes(&self) -> usize {
        // Empty for an instant while the stand-in rewrites it: not counted yet.
        std::fs::read_to_string(self.bin().join("changes")).ok().and_then(|n| n.trim().parse().ok()).unwrap_or(0)
    }

    fn assert_as_before(&self, what: &str) {
        assert_eq!(self.settings(), self.before, "{what}");
        assert!(!self.journaled(), "{what}: the journal is gone");
    }

    fn doctor(&self, d: &Daemon) -> Vec<(String, String)> {
        let out = self.run(d, &["doctor", "--json"]);
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let checks = v["checks"].as_array().unwrap().iter().filter(|c| c["name"] == "simulator route");
        checks.map(|c| (c["status"].as_str().unwrap().to_string(), format!("{} {}", c["detail"], c["fix"]))).collect()
    }
}

const ATTACH: &[&str] = &["--session", "sim", "simulator", "attach"];
const REPLACE: &[&str] = &["--session", "sim", "simulator", "attach", "--replace"];
const DETACH: &[&str] = &["simulator", "detach"];

/// GET without the secret, as macOS asks: the head and the body.
fn fetch(control: &str, path: &str) -> (String, String) {
    let mut s = std::net::TcpStream::connect(control).unwrap();
    write!(s, "GET {path} HTTP/1.0\r\nHost: {control}\r\n\r\n").unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    (head.to_string(), body.to_string())
}

fn pac(d: &Daemon) -> String {
    fetch(&d.control, "/fault-proxy.pac").1
}

#[test]
fn attach_and_detach_from_every_starting_point() {
    for (settings, needs_replace) in [(NOTHING, None), (STORED, None), (PAC_ON, Some("automatic proxy (PAC)")), (ONE_PROXY, Some("has its HTTPS proxy on")), (MANUAL, Some("HTTP proxy and HTTPS proxy")), (ALL_ON, Some("SOCKS proxy"))] {
        let mac = Mac::new(settings);
        let d = mac.ready();
        if let Some(named) = needs_replace {
            let why = mac.refused(&d, ATTACH);
            assert!(why.contains(named) && why.contains("--replace") && why.contains(WIFI), "{why}");
            assert_eq!(mac.changes(), 0, "{settings:?}: refused before anything changed");
            mac.assert_as_before("refused");
        }
        let said = mac.ok(&d, if needs_replace.is_some() { REPLACE } else { ATTACH });
        assert!(said.contains(WIFI) && said.contains("api.example.test") && said.contains("NO WRITE BLOCK") && said.contains("after a network change"), "{said}");
        let url = mac.get("url");
        assert!(url.starts_with(&format!("http://{}/fault-proxy.pac?v=", d.control)), "{url}");
        let now = mac.settings();
        assert!(now.starts_with(&format!("{WIFI}: {url} true false false false false\n")), "only the PAC is on: {now}");
        assert_eq!(now.lines().last(), mac.before.lines().last(), "the other service is not touched");
        let said = mac.ok(&d, DETACH);
        assert_eq!(said.contains("can't clear its address"), mac.get("url").contains("fault-proxy.pac"), "an address that stays is reported: {said}");
        mac.assert_as_before(&format!("{settings:?}"));
        assert!(mac.refused(&d, DETACH).contains("not attached"));
        // Again, now with our own address left behind: it is nobody else's setting.
        mac.ok(&d, if needs_replace.is_some() { REPLACE } else { ATTACH });
        mac.ok(&d, DETACH);
        mac.assert_as_before("the second time");
    }
}

#[test]
fn a_failure_at_any_step_of_attaching_is_undone_at_once() {
    for (settings, steps) in [(NOTHING, 1), (STORED, 1), (ALL_ON, 4)] {
        let mac = Mac::new(settings);
        let d = mac.ready();
        for how in ["fail", "ignore"] {
            for n in 1..=steps {
                mac.plan(&format!("{how} {n}"));
                let why = mac.refused(&d, REPLACE);
                assert!(why.contains("back as they were"), "{how} {n}: {why}");
                mac.assert_as_before(&format!("{settings:?}: {how} at {n}"));
            }
        }
        mac.plan(&format!("fail {}", steps + 1));
        mac.ok(&d, REPLACE); // no step was missed
        assert_eq!(mac.changes(), steps);
    }
}

#[test]
fn a_failure_at_any_step_of_detaching_can_be_tried_again() {
    for (settings, steps) in [(NOTHING, 1), (STORED, 2), (ALL_ON, 4)] {
        let mac = Mac::new(settings);
        let d = mac.ready();
        for how in ["fail", "ignore"] {
            for n in 1..=steps {
                mac.plan("");
                mac.ok(&d, REPLACE);
                mac.plan(&format!("{how} {n}"));
                mac.refused(&d, DETACH);
                assert!(mac.journaled(), "{settings:?}: {how} at {n} keeps the journal");
                mac.plan("");
                // `restore` asks the daemon that holds the route, as `detach` does.
                mac.ok(&d, if n % 2 == 0 { DETACH } else { &["restore"] });
                mac.assert_as_before(&format!("{settings:?}: {how} at {n}"));
            }
        }
        mac.plan("");
        mac.ok(&d, REPLACE);
        mac.plan("");
        mac.ok(&d, DETACH);
        assert_eq!(mac.changes(), steps, "no step was missed");
    }
}

#[test]
fn a_crash_at_any_step_is_undone_at_the_next_start_or_by_restore() {
    for (settings, attach_steps, detach_steps) in [(NOTHING, 1, 1), (STORED, 1, 2), (ALL_ON, 4, 4)] {
        for (when, attaching, steps) in [("before", true, attach_steps), ("after", true, attach_steps), ("before", false, detach_steps), ("after", false, detach_steps)] {
            for n in 1..=steps {
                let what = format!("{settings:?}: crash {when} change {n}, attaching: {attaching}");
                let mac = Mac::new(settings);
                let mut d = mac.ready();
                if !attaching {
                    mac.ok(&d, REPLACE);
                }
                mac.plan(&format!("crash-{when} {n}"));
                if attaching {
                    mac.refused(&d, REPLACE);
                } else {
                    mac.ask_to_detach(&d);
                }
                assert!(!d.exited().success(), "{what}: the daemon was killed");
                assert!(mac.journaled(), "{what}");
                mac.plan("");
                if n % 2 == 0 {
                    mac.ok(&d, &["restore"]); // no daemon needed
                    assert!(mac.ok(&d, &["restore"]).contains("nothing to restore"));
                } else {
                    let _next = mac.serve();
                    mac.assert_as_before(&what);
                }
                mac.assert_as_before(&what);
            }
        }
    }
}

#[test]
fn an_undo_that_fails_at_the_start_is_tried_again_by_itself() {
    let mac = Mac::new(PAC_ON);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    drop(d); // killed
    mac.plan("fail 1");
    let _next = mac.serve();
    let deadline = Instant::now() + Duration::from_secs(10);
    while mac.journaled() {
        assert!(Instant::now() < deadline, "left behind: {}", mac.log());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(mac.log().contains("is NOT undone"), "the first try failed: {}", mac.log());
    mac.assert_as_before("the second one, by the daemon alone");
}

#[test]
fn detach_finishes_what_a_daemon_that_dies_leaves() {
    let mac = Mac::new(ALL_ON);
    let mut d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.plan("crash-after 2");
    mac.ok(&d, DETACH);
    assert!(!d.exited().success());
    mac.assert_as_before("by the command itself");
}

#[test]
fn a_clean_exit_puts_the_settings_back() {
    for signal in ["-INT", "-TERM"] {
        let mac = Mac::new(ALL_ON);
        let mut d = mac.ready();
        mac.ok(&d, REPLACE);
        assert!(Command::new("kill").args([signal, &d.child.id().to_string()]).status().unwrap().success());
        assert!(d.exited().success(), "{signal} is a clean exit");
        mac.assert_as_before(signal);
    }
}

#[test]
fn ending_the_session_detaches_and_a_new_one_of_that_name_is_not_attached() {
    let mac = Mac::new(PAC_ON);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.ok(&d, &["session", "end", "sim"]);
    mac.assert_as_before("before `session end` returned");
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
    assert!(!pac(&d).contains("api.example.test"), "all direct until it is attached");
    mac.ok(&d, REPLACE);
}

#[test]
fn new_targets_get_a_new_address_and_a_setting_changed_meanwhile_is_left() {
    let mac = Mac::new(NOTHING);
    let d = mac.serve();
    let rule = |host: &str| mac.rule(host);
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", &rule("one.test")]);
    mac.ok(&d, ATTACH);
    let first = mac.get("url");
    mac.plan("");
    mac.ok(&d, &["--session", "sim", "summary"]);
    mac.ok(&d, &["--session", "sim", "mark"]);
    assert_eq!(mac.changes(), 0, "nothing to follow");
    mac.ok(&d, &["--session", "sim", "arm", &rule("two.test")]);
    let second = mac.get("url");
    assert_ne!(first, second, "macOS caches the script by address");
    assert_eq!(first.split('?').next(), second.split('?').next());
    assert!(pac(&d).contains("one.test") && pac(&d).contains("two.test"), "{}", pac(&d));
    let journal = std::fs::read_to_string(mac.dir.join("home/simulator-journal.json")).unwrap();
    let hosts = serde_json::from_str::<serde_json::Value>(&journal).unwrap()["hosts"].clone();
    assert_eq!(hosts, serde_json::json!(["one.test", "two.test"]), "`doctor` looks for these");
    mac.ok(&d, &["--session", "sim", "disarm", "two-test"]);
    assert_eq!(mac.get("url"), first, "the same targets, the same address");

    let wifi = mac.bin().join("state").join(WIFI);
    std::fs::write(wifi.join("url"), CORP).unwrap();
    mac.plan("");
    mac.ok(&d, &["--session", "sim", "arm", &rule("two.test")]);
    assert_eq!((mac.get("url").as_str(), mac.changes()), (CORP, 0), "theirs now");
    let said = mac.ok(&d, DETACH);
    assert!(said.contains("changed meanwhile"), "{said}");
    assert_eq!((mac.get("url").as_str(), mac.get("pac").as_str()), (CORP, "Yes"), "left as they set it");
    assert!(!mac.journaled());
}

#[test]
fn what_the_user_switched_off_stays_off_and_the_rest_is_put_back() {
    let mac = Mac::new(ALL_ON);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.set("pac", "No");
    let said = mac.ok(&d, DETACH);
    assert!(said.contains("switched off meanwhile"), "{said}");
    assert_eq!((mac.get("url").as_str(), mac.get("pac").as_str()), (CORP, "No"), "their address is not lost");
    assert_eq!([mac.get("webproxy"), mac.get("securewebproxy"), mac.get("socksfirewallproxy")], ["Yes"; 3]);

    // The same, where nothing was on before: off is what it goes back to.
    let mac = Mac::new(STORED);
    let d = mac.ready();
    mac.ok(&d, ATTACH);
    std::fs::write(mac.bin().join("state").join(WIFI).join("pac"), "No").unwrap();
    mac.ok(&d, DETACH);
    mac.assert_as_before("their address, off");

    // They put their own address back, and on: it was off before, but on is what they want now.
    mac.ok(&d, ATTACH);
    std::fs::write(mac.bin().join("state").join(WIFI).join("url"), CORP).unwrap();
    assert!(mac.ok(&d, DETACH).contains("changed meanwhile"));
    assert_eq!((mac.get("url").as_str(), mac.get("pac").as_str()), (CORP, "Yes"));
}

#[test]
fn one_session_at_a_time_across_daemons() {
    let mac = Mac::new(NOTHING);
    let first = mac.ready();
    mac.ok(&first, &["session", "new", "two", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
    mac.ok(&first, ATTACH);
    let attached = mac.settings();
    let why = mac.refused(&first, &["--session", "two", "simulator", "attach", "--replace"]);
    assert!(why.contains("attached to session sim"), "{why}");
    // A second daemon of the same home: starting it must not undo a route in use, nor may it take it over.
    let second = mac.ready();
    assert_eq!(mac.settings(), attached, "a live route is not a crash");
    assert!(mac.refused(&second, REPLACE).contains("another running fault-proxy"));
    drop(second);
    assert_eq!(mac.settings(), attached);
    mac.ok(&first, DETACH);
    mac.assert_as_before("the first one's detach");

    // Another home's PAC, on: refused even with --replace (it would be put back pointing at a daemon that may be gone).
    std::fs::write(mac.bin().join("state").join(WIFI).join("url"), "http://127.0.0.1:1/fault-proxy.pac?v=1").unwrap();
    std::fs::write(mac.bin().join("state").join(WIFI).join("pac"), "Yes").unwrap();
    assert!(mac.refused(&first, REPLACE).contains("already has a fault-proxy PAC on"));
}

#[test]
fn a_session_that_cannot_be_routed_is_refused_before_any_change() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    let rules = mac.dir.join("rules.yaml");
    mac.ok(&d, &["session", "new", "no-port", "--source", "10.1.1.1", "--rules", rules.to_str().unwrap()]);
    mac.ok(&d, &["session", "new", "no-hosts", "--port", "0"]);
    for (session, why) in [("no-port", "no port of its own"), ("no-hosts", "targets no hosts"), ("nobody", "no session nobody"), ("default", "targets no hosts")] {
        let said = mac.refused(&d, &["--session", session, "simulator", "attach"]);
        assert!(said.contains(why), "{session}: {said}");
    }
    mac.primary("utun4");
    let said = mac.refused(&d, ATTACH);
    assert!(said.contains("utun4"), "{said}");
    assert_eq!(mac.changes(), 0);
    mac.assert_as_before("refused");
}

#[test]
fn an_unreadable_journal_is_never_nothing_to_undo() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    std::fs::write(mac.dir.join("home/simulator-journal.json"), "{").unwrap();
    assert!(mac.refused(&d, ATTACH).contains("unreadable"));
    assert!(mac.refused(&d, DETACH).contains("unreadable"));
    assert!(mac.refused(&d, &["restore"]).contains("NOT restored"));
    assert_eq!(mac.run(&d, &["restore"]).status.code(), Some(3), "couldn't be done");
    assert_eq!(mac.doctor(&d)[0].0, "fail");
    // Nor is one that names a setting there is no such thing as.
    std::fs::write(mac.dir.join("home/simulator-journal.json"), format!(r#"{{"location":"Automatic","service":"{WIFI}","device":"en0","pac":"http://127.0.0.1:1/fault-proxy.pac","previous":{{"url":null,"on":false}},"session":"sim","hosts":[],"newest_flow":0,"switched_off":[{{"kind":"htp","server":"a","port":"1"}}],"restoring":false}}"#)).unwrap();
    assert!(mac.refused(&d, &["restore"]).contains("unreadable"));
    // Nor is one that can't be read at all.
    std::fs::remove_file(mac.dir.join("home/simulator-journal.json")).unwrap();
    std::fs::create_dir(mac.dir.join("home/simulator-journal.json")).unwrap();
    assert!(mac.refused(&d, &["restore"]).contains("NOT restored"));
    assert_eq!(mac.changes(), 0);
}

#[test]
fn the_pac_matches_hosts_as_the_engine_does_and_needs_no_secret() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    assert!(pac(&d).contains("var targets = [];"), "all direct while not attached");
    let said = mac.ok(&d, ATTACH);
    let port = said.split("→ 127.0.0.1:").nth(1).unwrap().split(' ').next().unwrap().to_string();
    let (head, script) = fetch(&d.control, mac.get("url").strip_prefix(&format!("http://{}", d.control)).unwrap());
    assert!(head.contains("200") && head.contains("application/x-ns-proxy-autoconfig"), "{head}");
    assert!(head.contains("cross-origin-resource-policy: same-origin"), "a web page can't load it: {head}");
    assert!(fetch(&d.control, "/v1/health").0.contains("401"), "the rest still needs the secret");

    let hosts = ["api.example.test", "API.Example.TEST", "x.api.example.test", "example.test", "xapi.example.test", "shop.test", "a.shop.test", "a.b.SHOP.test", "ashop.test", ".shop.test", "shop.test.evil.test", "api.example.test.", "a.shop.test.", "api.example.test..", "test", "*.shop.test", "localhost"];
    let js = format!("{script}\nfor (const h of {}) console.log(FindProxyForURL('https://' + h + '/', h));", serde_json::json!(hosts));
    let out = Command::new("node").args(["-e", &js]).output().expect("node runs the PAC");
    let answers = String::from_utf8(out.stdout).unwrap();
    assert_eq!(answers.lines().count(), hosts.len(), "{}", String::from_utf8_lossy(&out.stderr));
    let engine = fault_proxy::engine::Engine::new(&fault_proxy::rules::parse(RULES).unwrap(), 1, Instant::now()).unwrap();
    for (host, answer) in hosts.iter().zip(answers.lines()) {
        let expected = if engine.is_target(host) { format!("PROXY 127.0.0.1:{port}") } else { "DIRECT".to_string() };
        assert_eq!(answer, expected, "{host}");
    }
    assert!(answers.contains("PROXY") && answers.contains("DIRECT"));
}

#[test]
fn doctor_reports_a_route_in_use_one_with_no_daemon_and_an_address_left_behind() {
    let mac = Mac::new(NOTHING);
    let mut d = mac.ready();
    assert_eq!(mac.doctor(&d), [], "nothing of ours");
    mac.ok(&d, ATTACH);
    let report = mac.doctor(&d);
    assert!(report.len() == 1 && report[0].0 == "ok" && report[0].1.contains(WIFI), "{report:?}");
    mac.primary("en7");
    let report = mac.doctor(&d);
    assert!(report.len() == 1 && report[0].0 == "fail" && report[0].1.contains("another way"), "{report:?}");
    mac.primary("en0");
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    let report = mac.doctor(&d);
    assert!(report[0].0 == "fail" && report[0].1.contains("no write block") && report[0].1.contains("fault-proxy simulator detach"), "{report:?}");
    mac.ok(&d, &["restore"]);
    let report = mac.doctor(&d);
    assert!(report.len() == 1 && report[0].0 == "ok" && report[0].1.contains("still stored"), "{report:?}");
}

#[test]
fn a_proxy_that_would_cut_the_mac_off_is_not_switched_on_again() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    // The HTTP proxy is a tool on this Mac, the HTTPS one is elsewhere.
    let mac = Mac::new(&[("webproxy", "Yes"), ("webproxy.server", "127.0.0.1"), ("webproxy.port", &port), ("securewebproxy", "Yes")]);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.ok(&d, DETACH);
    mac.assert_as_before("the tool still runs");

    mac.ok(&d, REPLACE);
    drop(listener); // the user quits it
    let said = mac.ok(&d, DETACH);
    assert!(said.contains("the HTTP proxy stays off") && said.contains(&format!("127.0.0.1:{port}")), "{said}");
    assert_eq!([mac.get("webproxy"), mac.get("securewebproxy")], ["No", "Yes"]);
    assert!(!mac.journaled(), "settled: a later `serve` doesn't switch it on");

    // Another program pointed it elsewhere: that is not what was on.
    for (key, value) in [("securewebproxy.server", "10.9.9.9"), ("securewebproxy.port", "1")] {
        let mac = Mac::new(MANUAL);
        let d = mac.ready();
        mac.ok(&d, REPLACE);
        mac.set(key, value);
        let said = mac.ok(&d, DETACH);
        assert!(said.contains("the HTTPS proxy stays off: it was 10.0.0.1:3128"), "{said}");
        assert_eq!([mac.get("webproxy"), mac.get("securewebproxy")], ["Yes", "No"]);
    }
}

#[test]
fn proxies_are_put_back_even_when_the_pac_is_not() {
    let mac = Mac::new(ALL_ON);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.plan("fail 1");
    mac.refused(&d, DETACH);
    assert_eq!([mac.get("webproxy"), mac.get("securewebproxy"), mac.get("socksfirewallproxy")], ["Yes"; 3]);
    assert!(mac.journaled());
    mac.ok(&d, DETACH);
    mac.assert_as_before("the retry");
}

#[test]
fn a_change_a_killed_daemon_left_running_is_undone_too() {
    let mac = Mac::new(NOTHING);
    let mut d = mac.ready();
    mac.plan("slow 1");
    let mut attach = mac.command(ATTACH).env("FAULT_PROXY_CONTROL", &d.control).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while mac.changes() == 0 {
        assert!(Instant::now() < deadline, "the change never began");
        std::thread::sleep(Duration::from_millis(10));
    }
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    attach.wait().unwrap();
    assert_eq!(mac.get("pac"), "", "networksetup is still at it");
    let _next = mac.serve();
    mac.assert_as_before("the next start waited for it");
    drop(_next);

    // The same with `restore` and no new daemon: nobody answers where the journal says, so it waits as well.
    let mut d = mac.ready();
    mac.ok(&d, ATTACH);
    mac.plan("slow 1");
    let mut detach = mac.command(DETACH).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while mac.changes() == 0 {
        assert!(Instant::now() < deadline, "the change never began");
        std::thread::sleep(Duration::from_millis(10));
    }
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    mac.ok(&d, &["restore"]);
    mac.assert_as_before("restore waited for it");
    detach.wait().unwrap();
    std::thread::sleep(Duration::from_secs(2));
    mac.assert_as_before("and nothing came after");
}

#[test]
fn a_networksetup_that_hangs_stops_neither_the_pac_nor_the_exit() {
    let mut mac = Mac::new(PAC_ON);
    mac.waits = &[("FAULT_PROXY_TEST_NETWORKSETUP_MS", "3000")]; // longer than the PAC's answer may take below
    let mut d = mac.ready();
    mac.ok(&d, REPLACE);
    mac.plan("hang 1");
    let mut detach = mac.command(DETACH).env("FAULT_PROXY_CONTROL", &d.control).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let start = Instant::now();
    while mac.changes() == 0 {
        assert!(start.elapsed() < Duration::from_secs(10), "the change never began");
        std::thread::sleep(Duration::from_millis(10));
    }
    let asked = Instant::now();
    assert!(pac(&d).contains("api.example.test"));
    assert!(asked.elapsed() < Duration::from_secs(2), "macOS waits for this answer: {:?}", asked.elapsed());
    assert!(Command::new("kill").args(["-TERM", &d.child.id().to_string()]).status().unwrap().success());
    let deadline = Instant::now() + Duration::from_secs(25);
    let status = loop {
        if let Some(status) = d.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the daemon can't be stopped");
        std::thread::sleep(Duration::from_millis(50));
    };
    detach.wait().unwrap();
    assert!(status.success());
    mac.assert_as_before("the exit tried again");
}

#[test]
fn new_targets_macos_refused_are_tried_again_and_doctor_knows() {
    let mac = Mac::new(NOTHING);
    let d = mac.serve();
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", &mac.rule("one.test")]);
    mac.ok(&d, ATTACH);
    let first = mac.get("url");
    mac.plan("fail 1");
    mac.ok(&d, &["--session", "sim", "arm", &mac.rule("two.test")]);
    assert_eq!(mac.get("url"), first);
    assert!(pac(&d).contains("two.test"), "served, whenever macOS asks");
    assert!(mac.log().contains("does not follow session sim's new targets"), "{}", mac.log());
    let report = mac.doctor(&d);
    assert!(report[0].0 == "fail" && report[0].1.contains("new targets"), "{report:?}");
    mac.ok(&d, &["--session", "sim", "mark"]); // any call
    assert_ne!(mac.get("url"), first);
    assert_eq!(mac.doctor(&d)[0].0, "ok");

    for id in ["one-test", "two-test"] {
        assert!(!mac.log().contains("targets no hosts"));
        mac.ok(&d, &["--session", "sim", "disarm", id]);
    }
    assert!(mac.log().contains("session sim targets no hosts any more"), "{}", mac.log());
}

#[test]
fn a_renamed_service_is_found_and_a_missing_one_is_explained() {
    let mac = Mac::new(PAC_ON);
    let d = mac.ready();
    mac.ok(&d, REPLACE);
    let (state, order) = (mac.bin().join("state"), mac.bin().join("order"));
    let services = std::fs::read_to_string(&order).unwrap();
    std::fs::rename(state.join(WIFI), state.join("Renamed")).unwrap();
    std::fs::write(&order, services.replace(WIFI, "Renamed")).unwrap();
    assert_eq!(mac.doctor(&d)[0].0, "ok");
    let pac = std::fs::read(state.join("Renamed/url")).unwrap();
    // Not in this network location at all, for now.
    std::fs::rename(state.join("Renamed"), mac.dir.join("elsewhere")).unwrap();
    std::fs::write(&order, "").unwrap();
    let why = mac.refused(&d, DETACH);
    assert!(why.contains("no network service") && why.contains("simulator-journal.json") && mac.journaled(), "{why}");
    std::fs::rename(mac.dir.join("elsewhere"), state.join("Renamed")).unwrap();
    std::fs::write(&order, services.replace(WIFI, "Renamed")).unwrap();
    assert_eq!(std::fs::read(state.join("Renamed/url")).unwrap(), pac, "untouched");
    // A second service on that device, listed first, is not the one that was changed.
    std::fs::create_dir(state.join("Second")).unwrap();
    std::fs::write(&order, format!("(1) Second\n(Hardware Port: Wi-Fi, Device: en0)\n\n{}", services.replace(WIFI, "Renamed"))).unwrap();
    std::fs::rename(state.join("Renamed/url"), mac.dir.join("url")).unwrap();
    assert!(mac.refused(&d, DETACH).contains("no other on its device") && mac.journaled(), "neither has our PAC");
    std::fs::rename(mac.dir.join("url"), state.join("Renamed/url")).unwrap();
    assert!(mac.ok(&d, DETACH).contains("Renamed: settings put back"));
    assert_eq!(std::fs::read_dir(state.join("Second")).unwrap().count(), 0, "not touched");
    std::fs::rename(state.join("Renamed"), state.join(WIFI)).unwrap();
    mac.assert_as_before("under its new name");
}

#[test]
fn a_pac_on_with_no_address_is_nothing_to_put_back_and_auto_discovery_is_refused() {
    let mac = Mac::new(&[("pac", "Yes")]);
    let d = mac.ready();
    mac.ok(&d, ATTACH);
    mac.ok(&d, DETACH);
    assert_eq!(mac.get("pac"), "No", "never our PAC, on");

    let mac = Mac::new(&[("discovery", "On")]);
    let d = mac.ready();
    assert!(mac.refused(&d, REPLACE).contains("auto-discovery on"));
    assert_eq!(mac.changes(), 0);
    mac.assert_as_before("refused");
}

#[test]
fn a_page_that_points_its_own_name_here_learns_nothing() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    mac.ok(&d, ATTACH);
    for host in ["Host: evil.example\r\n".to_string(), format!("Host: evil.example:{}\r\n", d.control.rsplit(':').next().unwrap()), String::new()] {
        let mut s = std::net::TcpStream::connect(&d.control).unwrap();
        write!(s, "GET /fault-proxy.pac HTTP/1.0\r\n{host}\r\n").unwrap();
        let mut text = String::new();
        s.read_to_string(&mut text).unwrap();
        assert!(text.contains("404") && !text.contains("example.test"), "{host:?}: {text}");
    }
}

#[test]
fn detach_finds_the_daemon_without_being_told_its_port() {
    let mac = Mac::new(PAC_ON);
    let d = mac.ready();
    for undo in [DETACH, &["restore"]] {
        mac.ok(&d, REPLACE);
        let out = mac.command(undo).output().unwrap(); // no FAULT_PROXY_CONTROL
        assert!(out.status.success(), "{undo:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        mac.assert_as_before("undone");
    }
}

#[test]
fn closing_the_terminal_puts_the_settings_back_and_nohup_lives_on() {
    let mac = Mac::new(PAC_ON);
    // In a terminal of its own; `script` is spelt differently on Linux.
    let serve = format!("echo pid $$; exec '{}' serve --port 0 --control-port 0", env!("CARGO_BIN_EXE_fault-proxy"));
    let c = mac.command(&[]);
    let mut terminal = Command::new("script");
    if cfg!(target_os = "macos") { terminal.args(["-q", "/dev/null", "/bin/sh", "-c", &serve]) } else { terminal.args(["-qec", &serve, "/dev/null"]) };
    terminal.env_clear().envs(c.get_envs().filter_map(|(k, v)| Some((k, v?)))).stdin(Stdio::null()).stdout(Stdio::piped());
    let mut child = terminal.spawn().unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
    let mut after = |what: &str| lines.find_map(|l| l.split_once(what).map(|(_, r)| r.split_whitespace().next().unwrap().to_string())).unwrap();
    let pid = after("pid ");
    let control = after("control ");
    let mut d = Daemon { child, _stdout: Box::new(std::iter::empty()), control };
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
    mac.ok(&d, REPLACE);
    assert!(Command::new("kill").args(["-HUP", &pid]).status().unwrap().success());
    d.exited();
    mac.assert_as_before("the terminal closed");

    let log = std::fs::File::create(mac.dir.join("out")).unwrap();
    let c = mac.command(&["serve", "--port", "0", "--control-port", "0"]);
    let mut nohup = Command::new("nohup");
    nohup.arg(c.get_program()).args(c.get_args()).env_clear().envs(c.get_envs().filter_map(|(k, v)| Some((k, v?)))).stdin(Stdio::null()).stdout(log).stderr(Stdio::null());
    let mut d = Daemon { child: nohup.spawn().unwrap(), _stdout: Box::new(std::iter::empty()), control: String::new() };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(mac.dir.join("out")).unwrap().contains("control ") {
        assert!(Instant::now() < deadline, "not started");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(Command::new("kill").args(["-HUP", &d.child.id().to_string()]).status().unwrap().success());
    std::thread::sleep(Duration::from_millis(500));
    assert!(d.child.try_wait().unwrap().is_none(), "nohup means it stays");
}

#[test]
fn another_network_location_is_left_alone_until_the_mac_is_back() {
    let mac = Mac::new(PAC_ON);
    let mut d = mac.ready();
    mac.ok(&d, REPLACE);
    let (state, home) = (mac.bin().join("state"), mac.dir.join("home-location"));
    // Its own "Wi-Fi", with nothing set: that looks like "already back".
    std::fs::rename(&state, &home).unwrap();
    std::fs::create_dir_all(state.join(WIFI)).unwrap();
    std::fs::write(mac.bin().join("location"), "Office\n").unwrap();
    mac.plan("");
    let report = mac.doctor(&d);
    assert!(report.len() == 1 && report[0].0 == "fail" && report[0].1.contains("not on in this Mac's settings"), "{report:?}");
    for undo in [DETACH, &["restore"], &["session", "end", "sim"]] {
        let out = mac.run(&d, undo);
        let said = String::from_utf8_lossy(&out.stderr).into_owned() + &String::from_utf8_lossy(&out.stdout);
        assert!(mac.journaled(), "{undo:?}: {said}");
        assert!(undo[0] == "session" || said.contains("\"Automatic\"") && said.contains("\"Office\"") && said.contains("renamed or removed") && said.contains("simulator-journal.json"), "{undo:?}: {said}");
    }
    assert!(Command::new("kill").args(["-TERM", &d.child.id().to_string()]).status().unwrap().success());
    d.exited();
    let next = mac.serve();
    assert!(mac.journaled() && mac.changes() == 0, "nothing was changed there");
    std::fs::remove_dir_all(&state).unwrap();
    std::fs::rename(&home, &state).unwrap();
    std::fs::write(mac.bin().join("location"), "Automatic\n").unwrap();
    mac.ok(&next, &["restore"]);
    mac.assert_as_before("back where it was attached");
}

#[test]
fn a_second_ctrl_c_does_not_stop_the_undo() {
    use std::os::unix::process::CommandExt as _;
    for signal in ["-INT", "-TERM"] {
        let mac = Mac::new(PAC_ON);
        let mut c = mac.command(&["serve", "--port", "0", "--control-port", "0"]);
        // As in a terminal: a signal goes to the whole group.
        let mut child = c.process_group(0).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
        let control = lines.find_map(|l| l.trim().strip_prefix("control ").and_then(|r| r.split_whitespace().next().map(str::to_string))).unwrap();
        let mut d = Daemon { child, _stdout: Box::new(lines), control };
        mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
        mac.ok(&d, REPLACE);
        mac.plan("slow 1");
        let group = format!("-{}", d.child.id());
        let press = || assert!(Command::new("kill").args([signal, "--", &group]).status().unwrap().success());
        press();
        let deadline = Instant::now() + Duration::from_secs(10);
        while mac.changes() == 0 {
            assert!(Instant::now() < deadline, "the undo never began");
            std::thread::sleep(Duration::from_millis(10));
        }
        press();
        assert!(d.exited().success());
        mac.assert_as_before(signal);
    }
}

#[test]
fn a_closed_terminal_is_no_panic() {
    let mac = Mac::new(PAC_ON);
    let mut child = mac.command(&["serve", "--port", "0", "--control-port", "0"]).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
    let control = lines.find_map(|l| l.trim().strip_prefix("control ").and_then(|r| r.split_whitespace().next().map(str::to_string))).unwrap();
    let mut d = Daemon { child, _stdout: Box::new(lines), control };
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
    mac.ok(&d, REPLACE);
    drop(d.child.stderr.take()); // nobody reads what it prints any more
    assert!(Command::new("kill").args(["-TERM", &d.child.id().to_string()]).status().unwrap().success());
    assert_eq!(d.exited().code(), Some(0));
    mac.assert_as_before("and everything is back");
}

#[test]
fn web_pages_that_remember_an_http3_route_to_a_target_are_named() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    let data = mac.dir.join("Phone one/data");
    std::fs::write(mac.bin().join("booted"), serde_json::json!({"devices": {"iOS": [{"name": "Phone one", "dataPath": data}]}}).to_string()).unwrap();
    let home = data.join("Containers/Data/Application/0A1B");
    let store = |file: &str, rows: &[(&str, i32, &str)]| {
        let file = home.join(file);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        let rows: String = rows.iter().map(|(host, kind, until)| format!("insert into alt_services values('{host}', {kind}, strftime('%s', 'now', '{until}'));")).collect();
        // As a running app leaves it: the rows only in the log.
        let (live, log) = (mac.dir.join("live"), mac.dir.join("live-wal"));
        let take = format!(".shell cp '{}' '{}' && cp '{}' '{}-wal'", live.display(), file.display(), log.display(), file.display());
        let made = Command::new("sqlite3").arg(&live).arg(format!("pragma journal_mode = wal; create table alt_services(host text, type int, expires_time int); {rows}")).arg(take).output().unwrap();
        assert!(made.status.success() && file.exists(), "{made:?}");
        std::fs::remove_file(&live).unwrap();
    };
    let web = |app: &str| format!("Library/Caches/{app}/WebKit/AlternativeServices/AlternativeService.sqlite");
    store("Library/HTTPStorages/test.native/httpstorages.sqlite", &[("api.example.test", 1, "+1 day")]); // URLSession's: it obeys the PAC
    store(&web("test.other"), &[("a.shop.test", 1, "+1 day"), ("elsewhere.test", 1, "+1 day")]);
    store("Library/Caches/test.web/WebKit/AlternativeServices/AlternativeService.sqlite", &[("api.example.test", 1, "+1 day"), ("api.example.test", -2, "+1 day")]);
    store(&web("test.old"), &[("api.example.test", 1, "-1 day"), ("a.shop.test", -1, "+1 day")]);
    let all = || {
        let files = Command::new("find").arg(&data).args(["-type", "f", "-exec", "cksum", "{}", "+"]).output().unwrap().stdout;
        let mut lines: Vec<String> = String::from_utf8(files).unwrap().lines().map(str::to_string).collect();
        lines.sort();
        lines
    };
    let untouched = all();
    let out = mac.run(&d, ATTACH);
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "a warning, not a refusal: {said}");
    assert_eq!((all().len(), all()), (8, untouched), "the app's data is as it was, and nothing was added");
    assert_eq!(said.lines().count(), 2, "{said}");
    for named in ["test.other in Phone one: its web pages remember an HTTP/3 route to a.shop.test", "test.web in Phone one: its web pages remember an HTTP/3 route to api.example.test"] {
        assert!(said.contains(named), "{said}");
    }
    let doctor = |name: &str| {
        let v: serde_json::Value = serde_json::from_slice(&mac.run(&d, &["doctor", "--json"]).stdout).unwrap();
        v["checks"].as_array().unwrap().iter().filter(|c| c["name"] == name).map(|c| c["status"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert_eq!((doctor("simulator route"), doctor("simulator http/3")), (vec!["ok".to_string()], vec!["warn".to_string(); 2]));
    // The person's own settings for sqlite3 don't change what is found.
    std::fs::create_dir_all(mac.dir.join("config/sqlite3")).unwrap();
    for mode in ["box", "quote", "json"] {
        std::fs::write(mac.dir.join("config/sqlite3/sqliterc"), format!(".mode {mode}\n")).unwrap();
        assert_eq!(doctor("simulator http/3"), ["warn"; 2], ".mode {mode}");
    }
    // Not being able to look is said, never taken for "none".
    let broken = home.join(web("test.broken"));
    std::fs::create_dir_all(broken.parent().unwrap()).unwrap();
    std::fs::write(&broken, "not a database").unwrap();
    assert_eq!(doctor("simulator http/3"), ["warn"; 3], "and hides nothing else");
    // Many are counted, not listed: 3 so far.
    let shown = || String::from_utf8(mac.run(&d, &["doctor"]).stdout).unwrap();
    for n in 0..2 {
        store(&web(&format!("test.many{n}")), &[("api.example.test", 1, "+1 day")]);
    }
    assert!(doctor("simulator http/3").len() == 5 && !shown().contains("more like these"));
    for n in 2..9 {
        store(&web(&format!("test.many{n}")), &[("api.example.test", 1, "+1 day")]);
    }
    assert!(doctor("simulator http/3").len() == 6 && shown().contains("and 7 more like these"), "{}", shown());
    std::fs::write(mac.bin().join("booted"), "no json").unwrap();
    assert_eq!(doctor("simulator http/3"), ["warn"]);
    mac.ok(&d, DETACH);
    let out = mac.run(&d, ATTACH);
    assert!(out.status.success() && String::from_utf8_lossy(&out.stderr).contains("could not check"));
    mac.ok(&d, DETACH);
    assert_eq!(doctor("simulator http/3"), Vec::<String>::new(), "nothing attached, nothing to say");
}

#[test]
fn doctor_says_so_until_the_session_has_seen_a_decrypted_request() {
    let mac = Mac::new(NOTHING);
    let d = mac.serve();
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", &mac.rule("one.test")]);
    let doctor = || {
        let v: serde_json::Value = serde_json::from_slice(&mac.run(&d, &["doctor", "--json"]).stdout).unwrap();
        v["checks"].as_array().unwrap().iter().filter(|c| c["name"] == "simulator traffic").map(|c| c["status"].as_str().unwrap().to_string()).collect::<Vec<_>>()
    };
    assert!(doctor().is_empty(), "nothing attached");
    let said = mac.ok(&d, ATTACH);
    let port = said.split("→ 127.0.0.1:").nth(1).unwrap().split(' ').next().unwrap().to_string();
    let request = |url: &str| Command::new("curl").args(["-sk", "-m", "10", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{port}"), url]).output().unwrap();
    assert_eq!(doctor(), ["warn"]);
    request("https://127.0.0.1:1/"); // not a target: refused unread
    assert!(mac.ok(&d, &["--session", "sim", "flows"]).contains("refused"));
    assert_eq!(doctor(), ["warn"], "a connection that was not decrypted proves nothing");
    request("https://one.test/");
    assert!(doctor().is_empty());
    // Attached again: what came before proves nothing about this time.
    mac.ok(&d, DETACH);
    mac.ok(&d, ATTACH);
    assert_eq!(doctor(), ["warn"], "an older request");
    request("https://one.test/");
    assert!(doctor().is_empty());
}

#[test]
fn the_route_is_listed_as_one_device_while_attached() {
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    let listed = || serde_json::from_str::<serde_json::Value>(&mac.ok(&d, &["device", "list"])).unwrap()["devices"].as_array().unwrap().clone();
    assert!(listed().is_empty());
    mac.ok(&d, ATTACH);
    assert!(listed()[0].get("names").is_none(), "none runs");
    mac.ok(&d, DETACH);
    std::fs::write(mac.bin().join("booted"), r#"{"devices": {"iOS 27": [{"name": "Phone one"}], "iOS 26": [{"name": "Pad"}]}}"#).unwrap();
    mac.ok(&d, ATTACH);
    let now = listed();
    let mut names: Vec<_> = now[0]["names"].as_array().unwrap().iter().filter_map(|n| n.as_str()).collect();
    names.sort();
    assert_eq!(names, ["Pad", "Phone one"], "all of them: they share the route");
    assert!(now.len() == 1 && now[0]["id"] == "simulator" && now[0]["kind"] == "simulator" && now[0]["session"] == "sim" && now[0]["port"].is_u64(), "{now:?}");
    mac.ok(&d, DETACH);
    assert!(listed().is_empty());
}

#[test]
fn restore_puts_the_mac_back_before_it_asks_any_device() {
    use std::os::unix::fs::PermissionsExt as _;
    let mac = Mac::new(MANUAL);
    let mut d = mac.ready();
    mac.ok(&d, REPLACE);
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    // An adb that notes how the Mac was when it was asked, and then fails.
    let adb = mac.bin().join("adb");
    std::fs::write(&adb, "#!/bin/sh\nd=$(dirname \"$0\")\n[ -f \"$d/calls-then\" ] || cp \"$d/calls\" \"$d/calls-then\"\nexit 1\n").unwrap();
    std::fs::set_permissions(&adb, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(mac.dir.join("home/device-journal.json"), r#"[{"serial": "PHONE", "previous_proxy": "", "proxy": "127.0.0.1:1"}]"#).unwrap();
    assert!(mac.refused(&d, &["restore"]).contains("PHONE: NOT restored"));
    mac.assert_as_before("restore");
    let calls = |name: &str| std::fs::read_to_string(mac.bin().join(name)).unwrap();
    assert_eq!(calls("calls-then"), calls("calls"), "nothing of the Mac's was left to do");
}

#[test]
fn attaching_with_ca_trusts_the_certificate_and_never_the_key_in_each_running_simulator() {
    const WITH_CA: &[&str] = &["--session", "sim", "simulator", "attach", "--ca"];
    let mac = Mac::new(NOTHING);
    let d = mac.ready();
    let given = |id: &str| std::fs::read_to_string(mac.bin().join("trusted").join(id)).unwrap_or_default();
    // None runs: nobody could get it, so nothing is changed.
    let said = mac.refused(&d, WITH_CA);
    assert!(said.contains("No Simulator is running") && said.contains("without --ca"), "{said}");
    assert!(mac.changes() == 0 && !mac.journaled());

    std::fs::write(mac.bin().join("booted"), r#"{"devices": {"iOS 27": [{"name": "Phone one", "udid": "ID-1"}], "iOS 26": [{"name": "Pad", "udid": "ID-2"}]}}"#).unwrap();
    let said = mac.ok(&d, WITH_CA);
    assert!(said.contains("Phone one") && said.contains("Pad") && said.contains("detach leaves it there") && said.contains("PAC on"), "{said}");
    for id in ["ID-1", "ID-2"] {
        assert!(given(id).starts_with("-----BEGIN CERTIFICATE-----") && !given(id).contains("PRIVATE KEY"), "{id}");
    }
    mac.ok(&d, DETACH);

    // One that won't take it is named, and the others are of use.
    std::fs::write(mac.bin().join("untrusting"), "ID-2").unwrap();
    let out = mac.run(&d, WITH_CA);
    let (said, warned) = (String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(out.status.success() && said.contains("Phone one") && !said.contains("Pad") && warned.contains("Pad"), "{said}{warned}");
    mac.ok(&d, DETACH);
    let before = mac.changes();
    std::fs::write(mac.bin().join("booted"), r#"{"devices": {"iOS 26": [{"name": "Pad", "udid": "ID-2"}]}}"#).unwrap();
    assert!(mac.refused(&d, WITH_CA).contains("Pad"));
    assert!(mac.changes() == before && !mac.journaled(), "none took it: the Mac is left alone");
}

#[test]
fn running_out_of_files_takes_nothing_off() {
    let mac = Mac::new(MANUAL);
    let real = mac.command(&[]);
    let mut c = Command::new("/bin/sh");
    c.args(["-c", "ulimit -n 64 && exec \"$0\" serve --port 0 --control-port 0"]).arg(real.get_program()).env_clear().envs(real.get_envs().filter_map(|(k, v)| Some((k, v?))));
    let mut child = c.stdout(Stdio::piped()).stderr(std::fs::File::create(mac.dir.join("log")).unwrap()).spawn().unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
    let mut address = |of: &str| lines.find_map(|l| l.trim().strip_prefix(of).and_then(|r| r.split_whitespace().next().map(str::to_string))).unwrap();
    let (proxy, control) = (address("proxy "), address("control "));
    let mut d = Daemon { child, _stdout: Box::new(lines), control };
    mac.ok(&d, &["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]);
    mac.ok(&d, REPLACE);
    let attached = mac.settings();
    let open: Vec<_> = (0..100).filter_map(|_| std::net::TcpStream::connect(&proxy).ok()).collect();
    std::thread::sleep(Duration::from_millis(400));
    assert!(d.child.try_wait().unwrap().is_none(), "{}", mac.log());
    assert_eq!(mac.settings(), attached, "the route, and with it the write block, stays");
    drop(open);
    std::thread::sleep(Duration::from_millis(400));
    mac.ok(&d, DETACH);
    mac.assert_as_before("afterwards");
}

/// A daemon that `start` starts, at an address of its own. Gone when the test is.
struct Background<'a>(&'a Mac, String);

impl<'a> Background<'a> {
    fn new(mac: &'a Mac) -> Self {
        Self(mac, std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string())
    }

    /// Exit code, what was said, and what a person has to know.
    fn run(&self, args: &[&str]) -> (Option<i32>, String, String) {
        let out = self.0.command(args).env("FAULT_PROXY_CONTROL", &self.1).output().unwrap();
        (out.status.code(), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
    }

    fn attached(&self) {
        assert_eq!(self.run(&["start", "--port", "0"]).0, Some(0));
        assert_eq!(self.run(&["session", "new", "sim", "--port", "0", "--rules", self.0.dir.join("rules.yaml").to_str().unwrap()]).0, Some(0));
        let (code, _, err) = self.run(&["--session", "sim", "simulator", "attach"]);
        assert_eq!(code, Some(0), "{err}");
    }
}

impl Drop for Background<'_> {
    fn drop(&mut self) {
        let _ = self.run(&["stop", "--anyway"]);
    }
}

#[test]
fn start_says_what_became_of_a_route_that_a_dead_daemon_left_also_when_it_fails() {
    for (plan, start, exit, said) in [
        ("", &["start", "--port", "0"][..], Some(0), "undone and NOT set again"),
        ("", &["start", "--port", "0", "--target", "not a host"], Some(3), "undone and NOT set again"),
        // All of them: the new daemon tries it again by itself at once, and may be done before `start` looks.
        ("fail all", &["start", "--port", "0"], Some(0), "NOT undone: fault-proxy restore"),
    ] {
        let mac = Mac::new(NOTHING);
        let mut d = mac.ready();
        mac.ok(&d, &["--session", "sim", "simulator", "attach"]);
        // The route is a living one's: not a word, and it stays.
        let b = Background::new(&mac);
        let (_, _, err) = b.run(&["start", "--port", "0"]);
        assert!(!err.contains("Simulator") && mac.journaled(), "{err}");
        let (code, out, err) = b.run(&["stop"]);
        assert!(code == Some(0) && out.starts_with("Stopped.") && mac.journaled(), "nor to undo it: {out}{err}");
        d.child.kill().unwrap();
        d.child.wait().unwrap();

        mac.plan(plan);
        let (code, _, err) = b.run(start);
        assert_eq!(code, exit, "{err}");
        assert!(err.contains(said), "{plan} {start:?}: {err}");
        mac.plan("");
    }
}

#[test]
fn stop_names_the_simulator_and_says_when_its_route_stays() {
    let mac = Mac::new(PAC_ON);
    let b = Background::new(&mac);
    assert_eq!(b.run(&["start", "--port", "0"]).0, Some(0));
    assert_eq!(b.run(&["session", "new", "sim", "--port", "0", "--rules", mac.dir.join("rules.yaml").to_str().unwrap()]).0, Some(0));
    assert_eq!(b.run(&["--session", "sim", "simulator", "attach", "--replace"]).0, Some(0));
    let (code, _, err) = b.run(&["stop"]);
    assert!(code == Some(3) && err.contains("go straight to the real API then"), "{err}");
    let (code, out, err) = b.run(&["stop", "--anyway"]);
    assert!(code == Some(0) && out.starts_with("Stopped."), "{out}{err}");
    mac.assert_as_before("stopped");

    let mac = Mac::new(NOTHING);
    let b = Background::new(&mac);
    b.attached();
    mac.plan("fail 1");
    let (code, out, err) = b.run(&["stop", "--anyway"]);
    assert!(code == Some(3) && out.is_empty() && err.contains("has stopped, but the Simulator's route is NOT undone: fault-proxy restore"), "{out}{err}");
}
