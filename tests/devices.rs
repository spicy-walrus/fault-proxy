//! Devices and doctor, through the real binary with a stand-in `adb` (`fake-adb.sh`) and `networksetup`. The binary's
//! PATH holds neither real one: no test can reach a device or this machine's settings.
#![cfg(unix)] // its stand-ins are shell scripts and links
#![allow(clippy::unwrap_used)]

use std::io::{BufRead as _, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;

use serde_json::{Value, json};
use tokio_rustls::rustls::{self, pki_types::pem::PemObject as _};

mod common;

const RULES: &str = "version: 1\ntargets: [api.example.test]\nrules:\n  - id: r\n    match: { path: /x }\n    respond: { status: 200 }\n";
const SERIAL: &str = "PRIVATESERIAL1";

struct Bench {
    dir: PathBuf,
    /// The waits a debug build lets a test set. By default detach doesn't wait for Android to save: one test here has a stand-in
    /// that saves as late as Android does.
    waits: &'static [(&'static str, &'static str)],
}

struct Daemon {
    child: Child,
    _stdout: Box<dyn Iterator<Item = String>>,
    control: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Bench {
    fn new(tag: &str, serials: &[&str]) -> Self {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!("fp-devices-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        std::fs::create_dir_all(bin.join("adb-state")).unwrap();
        for serial in serials {
            std::fs::write(bin.join("adb-state").join(serial), "").unwrap();
        }
        for (name, text) in [("adb", include_str!("fake-adb.sh")), ("networksetup", "#!/bin/sh\nexit 4\n"), ("route", "#!/bin/sh\nexit 1\n")] {
            std::fs::write(bin.join(name), text).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        // What the shell on an Android device has and this machine's may not, or not in that form.
        std::fs::create_dir_all(bin.join("adb-files/data/misc/user/0")).unwrap();
        std::fs::create_dir_all(bin.join("adb-tools")).unwrap();
        for (name, text) in [
            ("chown", "#!/bin/sh\n[ -d \"$2\" ] && echo \"$1\" > \"$2.owner\"\nexit 0\n"),
            ("restorecon", "#!/bin/sh\n"),
            ("base64", "#!/bin/sh\n/usr/bin/base64 -i \"$1\" 2>/dev/null || /usr/bin/base64 \"$1\"\n"),
            // stat -c '%a %U:%G' FOLDER
            ("stat", "#!/bin/sh\necho \"$(/usr/bin/stat -c %a \"$3\" 2>/dev/null || /usr/bin/stat -f %Mp%Lp \"$3\") $(cat \"$3.owner\")\"\n"),
        ] {
            std::fs::write(bin.join("adb-tools").join(name), text).unwrap();
            std::fs::set_permissions(bin.join("adb-tools").join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(dir.join("rules.yaml"), RULES).unwrap();
        Self { dir, waits: &[("FAULT_PROXY_TEST_SAVED_MS", "0")] }
    }

    fn command(&self, args: &[&str]) -> Command {
        for real in ["adb", "networksetup"] {
            assert!(!Path::new("/usr/bin").join(real).exists() && !Path::new("/bin").join(real).exists(), "the real {real} must be out of reach");
        }
        let mut c = Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
        c.args(args).env_clear().env("PATH", format!("{}:/usr/bin:/bin", self.dir.join("bin").display())).env("HOME", &self.dir).env("FAULT_PROXY_HOME", self.dir.join("home")).envs(self.waits.iter().copied());
        c
    }

    fn serve(&self) -> Daemon {
        self.serve_on("0")
    }

    fn serve_on(&self, port: &str) -> Daemon {
        self.serve_with(port, std::fs::File::create(self.dir.join("log")).unwrap().into())
    }

    fn serve_with(&self, port: &str, stderr: Stdio) -> Daemon {
        self.start(self.command(&["serve", "--port", port, "--control-port", "0"]).stderr(stderr))
    }

    fn start(&self, serve: &mut Command) -> Daemon {
        let mut child = serve.stdout(Stdio::piped()).spawn().unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
        let control = lines.find_map(|l| l.trim().strip_prefix("control ").and_then(|r| r.split_whitespace().next().map(str::to_string))).unwrap();
        Daemon { child, _stdout: Box::new(lines), control }
    }

    /// A daemon whose shell set `ulimit` first.
    fn serve_limited(&self, ulimit: &str) -> Daemon {
        self.serve_limited_with(ulimit, std::fs::File::create(self.dir.join("log")).unwrap().into())
    }

    fn serve_limited_with(&self, ulimit: &str, stderr: Stdio) -> Daemon {
        let real = self.command(&[]);
        let mut c = Command::new("/bin/sh");
        c.args(["-c", &format!("ulimit {ulimit} && exec \"$0\" serve --port 0 --control-port 0")]).arg(real.get_program()).env_clear();
        c.envs(real.get_envs().filter_map(|(k, v)| Some((k, v?))));
        self.start(c.stderr(stderr))
    }

    fn run(&self, control: &str, args: &[&str]) -> Output {
        self.command(args).env("FAULT_PROXY_CONTROL", control).output().unwrap()
    }

    fn ok(&self, d: &Daemon, args: &[&str]) -> String {
        let out = self.run(&d.control, args);
        assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// Session `name` on a port of its own, with `serial` attached to it.
    fn attach(&self, d: &Daemon, name: &str, serial: &str) {
        self.ok(d, &["session", "new", name, "--port", "0", "--rules", self.dir.join("rules.yaml").to_str().unwrap()]);
        self.ok(d, &["device", "attach", serial, "--session", name]);
    }

    /// All that `zesty-fault-proxy mcp` answers to `devices_list`, as text and as data.
    fn agents_devices(&self, d: &Daemon) -> String {
        self.agent(d, "default", "devices_list")
    }

    /// All that `zesty-fault-proxy mcp` answers to a tool without arguments, in `session`.
    fn agent(&self, d: &Daemon, session: &str, tool: &str) -> String {
        let mut child = self.command(&["--session", session, "mcp"]).env("FAULT_PROXY_CONTROL", &d.control).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for m in [
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}}),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": {}}}),
        ] {
            writeln!(stdin, "{m}").unwrap();
        }
        let answer = std::io::BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok).find(|l| l.contains("\"id\":2")).unwrap();
        drop(stdin);
        child.wait().unwrap();
        answer
    }

    fn devices(&self, control: &str) -> Vec<Value> {
        let out = self.run(control, &["device", "list"]);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["devices"].as_array().unwrap().clone()
    }

    fn checks(&self, d: &Daemon, kind: &str) -> Vec<Value> {
        let out = self.run(&d.control, &["doctor", "--json"]);
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        for c in v["checks"].as_array().unwrap() {
            assert_eq!(c["status"] == "ok", c["problem"].is_null(), "a problem is said exactly when there is one: {c}");
            assert_eq!(c["status"] == "ok", c["fix"].is_null(), "{c}");
        }
        v["checks"].as_array().unwrap().iter().filter(|c| c["kind"] == kind).cloned().collect()
    }

    /// An emulator's user CA store: the folder's mode (without the file type), or None when there is no folder.
    fn ca_folder(&self) -> Option<u32> {
        std::fs::metadata(self.ca_store()).ok().map(|m| m.permissions().mode() & 0o7777)
    }

    fn ca_store(&self) -> PathBuf {
        self.dir.join("bin/adb-files/data/misc/user/0/cacerts-added")
    }

    fn ca_owner(&self) -> String {
        std::fs::read_to_string(self.ca_store().with_extension("owner")).unwrap_or_default().trim().to_string()
    }

    fn set_ca_folder(&self, mode: u32, owner: &str) {
        std::fs::create_dir_all(self.ca_store()).unwrap();
        std::fs::set_permissions(self.ca_store(), std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::write(self.ca_store().with_extension("owner"), owner).unwrap();
    }

    fn proxy_of(&self, serial: &str) -> String {
        std::fs::read_to_string(self.dir.join("bin/adb-state").join(serial)).unwrap().trim().to_string()
    }

    /// A TLS client's settings, trusting the CA.
    fn trusting(&self) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from_pem_file(self.dir.join("home/ca.pem")).unwrap()).unwrap();
        trusting(roots)
    }

    /// GET https://api.example.test/`path` by the session's port, trusting the CA.
    fn curl(&self, port: &Value, path: &str) -> bool {
        self.got(port, path).1
    }

    /// The same: the status, and whether all of the answer came.
    fn got(&self, port: &Value, path: &str) -> (String, bool) {
        let out = Command::new("/usr/bin/curl").env_clear().arg("--cacert").arg(self.dir.join("home/ca.pem")).args(["-sS", "--fail-early", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{port}"), &format!("https://api.example.test/{path}")]).output().unwrap();
        (String::from_utf8(out.stdout).unwrap(), out.status.success())
    }
}

/// Finishes a TLS handshake and leaves without a byte, as a browser's spare connection does. An error: what went wrong.
fn handshake(port: &Value, config: &Arc<rustls::ClientConfig>) -> std::io::Result<()> {
    handshake_for(port, config, std::time::Duration::ZERO)
}

/// The same, leaving only after `kept`.
fn handshake_for(port: &Value, config: &Arc<rustls::ClientConfig>, kept: std::time::Duration) -> std::io::Result<()> {
    let (mut sock, done) = shaken(port, config)?;
    std::thread::sleep(kept);
    sock.shutdown(std::net::Shutdown::Write)?;
    let _ = sock.read_to_end(&mut Vec::new()); // until the daemon has read it
    done.map(drop)
}

/// A TLS connection by the session's port, the handshake done or refused.
fn shaken(port: &Value, config: &Arc<rustls::ClientConfig>) -> std::io::Result<(std::net::TcpStream, std::io::Result<rustls::ClientConnection>)> {
    let mut sock = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    sock.write_all(b"CONNECT api.example.test:443 HTTP/1.1\r\n\r\n")?;
    sock.read_exact(&mut [0; 39])?;
    let mut tls = rustls::ClientConnection::new(config.clone(), "api.example.test".try_into().unwrap()).unwrap();
    let done = tls.complete_io(&mut sock).map(|_| tls);
    Ok((sock, done))
}

fn trusting(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    Arc::new(rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(roots).with_no_client_auth())
}

/// An app that trusts no CA of ours, and says so. Not curl: whether that sends an alert depends on its version.
fn refuse(port: &Value) {
    let refused = handshake(port, &trusting(rustls::RootCertStore::empty())).unwrap_err();
    assert!(refused.to_string().contains("UnknownIssuer"), "{refused}");
}

const EMULATOR: &str = "emulator-5554";

#[test]
fn the_ca_folder_is_made_as_android_makes_it_and_goes_when_detached() {
    let b = Bench::new("ca-new", &[EMULATOR]);
    let d = b.serve();
    b.ok(&d, &["session", "new", "a", "--port", "0"]);
    let attach = || b.ok(&d, &["device", "attach", EMULATOR, "--session", "a", "--ca"]);
    let detach = || b.ok(&d, &["device", "detach", EMULATOR]);
    attach();
    assert_eq!((b.ca_folder(), b.ca_owner().as_str()), (Some(0o755), "system:system"), "one Chrome can list");
    assert_eq!(std::fs::read_dir(b.ca_store()).unwrap().count(), 1);
    assert!(detach().contains("proxy back to :0"), "what it was set to, unquoted");
    assert_eq!(b.ca_folder(), None, "as it was found");

    // Nor does an attach that failed after making it leave it behind.
    let failing = b.dir.join("bin/adb-push-fails");
    std::fs::write(&failing, "").unwrap();
    assert!(!b.run(&d.control, &["device", "attach", EMULATOR, "--session", "a", "--ca"]).status.success());
    assert_eq!(b.ca_folder(), Some(0o755), "made, and still in the journal");
    std::fs::remove_file(&failing).unwrap();
    detach();
    assert_eq!(b.ca_folder(), None);

    // Someone else's CA came meanwhile: the folder stays, with it.
    attach();
    std::fs::write(b.ca_store().join("0.0"), "theirs").unwrap();
    detach();
    assert_eq!(std::fs::read_dir(b.ca_store()).unwrap().map(|f| f.unwrap().file_name()).collect::<Vec<_>>(), ["0.0"]);
}

#[test]
fn an_attach_cut_off_between_the_push_and_the_link_leaves_nothing_after_detach() {
    // The device goes away for a while, or only that one call fails.
    for how in ["dead", "once"] {
        let b = Bench::new(&format!("ca-cut-{how}"), &[EMULATOR]);
        let d = b.serve();
        b.ok(&d, &["session", "new", "a", "--port", "0"]);
        std::fs::write(b.dir.join("bin/adb-ln-fails"), how).unwrap();
        assert!(!b.run(&d.control, &["device", "attach", EMULATOR, "--session", "a", "--ca"]).status.success());
        let _ = std::fs::remove_file(b.dir.join("bin/adb-dead"));
        assert!(std::fs::read_dir(b.ca_store()).unwrap().next().unwrap().unwrap().file_name().to_string_lossy().contains("fault-proxy-new"), "{how}: pushed");
        b.ok(&d, &["device", "detach", EMULATOR]);
        assert_eq!(b.ca_folder(), None, "{how}");
    }
}

#[test]
fn a_ca_folder_an_earlier_version_made_is_repaired_and_any_other_is_left_alone() {
    let b = Bench::new("ca-old", &[EMULATOR]);
    let d = b.serve();
    b.ok(&d, &["session", "new", "a", "--port", "0"]);
    for (mode, owner, after) in [(0o1771, "system:misc", (0o755, "system:system")), (0o1775, "system:misc", (0o1775, "system:misc")), (0o1771, "root:root", (0o1771, "root:root"))] {
        b.set_ca_folder(mode, owner);
        std::fs::write(b.ca_store().join("0.0"), "theirs").unwrap();
        b.ok(&d, &["device", "attach", EMULATOR, "--session", "a", "--ca"]);
        assert_eq!((b.ca_folder().unwrap(), b.ca_owner().as_str()), after, "{mode:o} {owner}");
        b.ok(&d, &["device", "detach", EMULATOR]);
        assert_eq!(b.ca_folder(), Some(after.0), "the repair stays");
        assert_eq!(std::fs::read_to_string(b.ca_store().join("0.0")).unwrap(), "theirs");
        assert_eq!(std::fs::read_dir(b.ca_store()).unwrap().count(), 1);
    }
    // Not even an empty one goes: it was there before.
    std::fs::remove_file(b.ca_store().join("0.0")).unwrap();
    b.ok(&d, &["device", "attach", EMULATOR, "--session", "a", "--ca"]);
    b.ok(&d, &["device", "detach", EMULATOR]);
    assert!(b.ca_folder().is_some());
}

#[test]
fn a_refusal_on_a_device_that_holds_the_ca_does_not_say_to_install_it() {
    let b = Bench::new("ca-refused", &[EMULATOR]);
    let d = b.serve();
    b.ok(&d, &["session", "new", "a", "--port", "0", "--rules", b.dir.join("rules.yaml").to_str().unwrap()]);
    b.ok(&d, &["device", "attach", EMULATOR, "--session", "a", "--ca"]);
    refuse(&b.devices(&d.control)[0]["port"]);
    let c = b.checks(&d, "tls_handshake").remove(0);
    assert_eq!(c["problem"], "Our certificate was refused, though the CA is on this device.");
    assert!(!c["fix"].as_str().unwrap().contains("trust the CA on the device") && c["fix"].as_str().unwrap().contains("Chrome"), "{c}");
}

#[test]
fn a_proxy_is_seen_on_an_android_whose_dump_has_no_proxy_lines_and_none_is_never_guessed() {
    let b = Bench::new("no-lines", &[SERIAL]);
    let d = b.serve();
    let see = |setting: &str, dump: &str| {
        std::fs::write(b.dir.join("bin/adb-state").join(SERIAL), setting).unwrap();
        std::fs::create_dir_all(b.dir.join("bin/adb-dump")).unwrap();
        std::fs::write(b.dir.join("bin/adb-dump").join(SERIAL), dump).unwrap();
        b.checks(&d, "android_proxy").remove(0)
    };
    // Android 15's: the network in use, with its own proxy when it has one. Another network's is not in effect.
    let network = |id: u8, proxy: &str| format!("  NetworkAgentInfo{{network{{{id}}}  lp{{{{InterfaceName: wlan0 Routes: [ ]{proxy}}}}}  nc{{[ Transports: WIFI ]}}}}\n");
    let dump = |proxy: &str| format!("Active default network: 100\n{}{}", network(101, " HttpProxy: [192.0.2.1] 1 xl="), network(100, proxy));
    let stale = see("10.0.2.2:1\n", &dump(""));
    assert!(stale["status"] == "fail" && stale["detail"].as_str().unwrap().contains("10.0.2.2:1") && stale["fix"].as_str().unwrap().ends_with("http_proxy :0"), "{stale}");
    let wifi = see("null\n", &dump(" HttpProxy: [192.0.2.9] 9090 xl="));
    assert!(wifi["status"] == "fail" && wifi["detail"].as_str().unwrap().contains("192.0.2.9:9090") && wifi["fix"].as_str().unwrap().contains("Wi-Fi"), "{wifi}");
    assert_eq!(see(":0\n", &dump(""))["status"], "ok", "the network in use is there, and names none");
    // `settings delete` takes the setting away, not the proxy.
    std::fs::write(b.dir.join("bin/adb-effect"), "10.0.2.2\n1\n").unwrap();
    let deleted = see("null\n", &dump(""));
    assert!(deleted["status"] == "fail" && deleted["detail"].as_str().unwrap().contains("10.0.2.2:1") && deleted["fix"].as_str().unwrap().ends_with("http_proxy :0"), "{deleted}");
    std::fs::write(b.dir.join("bin/adb-effect"), "null\nnull\n").unwrap();
    assert_eq!(see("null\n", &dump(""))["status"], "ok", "never set");
    let half = format!("  Global proxy: none\n{}", dump(" HttpProxy: [192.0.2.9] 9090 xl="));
    assert_eq!(see("null\n", &half)["status"], "fail", "one line doesn't speak for the network's own");
    for unknown in ["", "Active default network: none\n", "Active default network: 100\n", &dump(" HttpProxy: PAC Script: x")] {
        let c = see(":0\n", unknown);
        assert!(c["status"] == "warn" && c["problem"] == "This device's proxy can't be read.", "{unknown}: {c}");
    }
}

#[test]
fn a_connection_kept_open_unused_is_no_refusal() {
    let b = Bench::new("kept", &[]);
    let d = b.serve();
    let [kept, slow, late] = ["kept", "slow", "late"].map(|name| serde_json::from_str::<Value>(&b.ok(&d, &["session", "new", name, "--port", "0", "--rules", b.dir.join("rules.yaml").to_str().unwrap()])).unwrap()["port"].clone());
    let failed = |port: &Value| b.devices(&d.control).into_iter().find(|seen| seen["port"] == *port).unwrap()["handshake_failed"].clone();
    // Side by side, each in a session of its own: they wait for real.
    std::thread::scope(|s| {
        s.spawn(|| {
            handshake_for(&kept, &b.trusting(), std::time::Duration::from_millis(5500)).unwrap();
            assert!(failed(&kept).is_null(), "{}", failed(&kept));
        });
        s.spawn(|| {
            handshake_for(&slow, &b.trusting(), std::time::Duration::from_millis(1500)).unwrap();
            assert_eq!(failed(&slow)["host"], "api.example.test", "a slow refusal still counts");
        });
        s.spawn(|| {
            // One that says what was wrong counts whenever it comes. Its alert follows a record it can't read.
            let (mut sock, tls) = shaken(&late, &b.trusting()).unwrap();
            let mut tls = tls.unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5500));
            tls.read_tls(&mut &[0x17, 3, 3, 0, 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..]).unwrap();
            tls.process_new_packets().unwrap_err();
            tls.write_tls(&mut sock).unwrap();
            sock.shutdown(std::net::Shutdown::Write).unwrap();
            let _ = sock.read_to_end(&mut Vec::new());
            assert!(failed(&late)["alert"].is_string(), "{}", failed(&late));
        });
    });
}

#[test]
fn spare_connections_never_fill_a_log_nobody_reads() {
    let b = Bench::new("spares", &[]);
    let d = b.serve_with("0", Stdio::piped()); // never read
    let made: Value = serde_json::from_str(&b.ok(&d, &["session", "new", "a", "--port", "0", "--rules", b.dir.join("rules.yaml").to_str().unwrap()])).unwrap();
    let port = &made["port"];
    assert!(port.is_u64(), "{made}");
    let config = b.trusting();
    // One line each would fill the pipe before the 900th.
    std::thread::scope(|s| {
        for _ in 0..10 {
            s.spawn(|| (0..150).try_for_each(|_| handshake(port, &config)).unwrap());
        }
    });
    assert!(b.curl(port, "x"), "still answering");
    assert_eq!(b.devices(&d.control)[0]["handshake_failed"]["host"], "api.example.test", "and they were seen");
}

#[test]
fn a_log_nobody_reads_never_stops_the_daemon_and_a_slow_reader_still_gets_its_end() {
    // Lines of up to 400 bytes; how long the reader waits after SIGTERM, and what it reads each 100 ms until the exit.
    let (soon, slow, after_exit) = ((300, u64::MAX), (0, 2048), (0, 0));
    let one = |(lines, (wait, pace)): (usize, (u64, u64))| {
        let case = format!("{lines}-{wait}-{pace}");
        let b = Bench::new(&format!("log-{case}"), &[]);
        // Every request but /x fails, with a line: nothing listens at its next proxy.
        let mut d = b.start(b.command(&["serve", "--port", "0", "--control-port", "0", "--upstream-proxy", "127.0.0.1:1"]).stderr(Stdio::piped()));
        let made: Value = serde_json::from_str(&b.ok(&d, &["session", "new", "a", "--port", "0", "--rules", b.dir.join("rules.yaml").to_str().unwrap()])).unwrap();
        let port = &made["port"];
        assert!(b.curl(port, &format!("y[1-{lines}]")), "{case}: failed requests are answered"); // over one connection
        assert!(b.curl(port, "x"), "{case}: the proxy answers");
        assert_eq!(b.devices(&d.control)[0]["decrypted"]["host"], "api.example.test", "{case}: and the control API");

        assert!(Command::new("kill").args(["-TERM", &d.child.id().to_string()]).status().unwrap().success());
        std::thread::sleep(std::time::Duration::from_millis(wait));
        let (mut pipe, mut said) = (d.child.stderr.take().unwrap(), vec![]);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while d.child.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "{case}: it never ended");
            (&mut pipe).take(pace).read_to_end(&mut said).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(d.child.wait().unwrap().code(), Some(0));
        pipe.read_to_end(&mut said).unwrap();
        let said = String::from_utf8(said).unwrap();
        let arrived = said.lines().filter(|l| l.starts_with("upstream GET api.example.test: ")).count();
        let dropped: usize = said.lines().filter_map(|l| l.strip_prefix('(')?.split_once(" line(s) dropped")?.0.parse::<usize>().ok()).sum();
        if (lines, pace) == (1000, 0) {
            assert!(said.len() > 60_000 && dropped == 0, "{case}: a full pipe takes no more, so its oldest lines are all there is: {arrived}, {dropped}");
        } else {
            assert_eq!(arrived + dropped, lines, "{case}: the last line arrived, and what is missing is counted");
        }
    };
    std::thread::scope(|s| {
        for case in [(1000, soon), (1000, slow), (100, after_exit), (1000, after_exit)] {
            s.spawn(move || one(case));
        }
    });
}

#[test]
fn a_daemon_starts_and_stops_when_its_output_is_stuck_or_closed() {
    let b = Bench::new("stuck", &[]);
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port().to_string();
    let serve = |port: &str| b.command(&["serve", "--port", "0", "--control-port", port]);
    let ends = |child: &mut Child| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while std::time::Instant::now() < deadline {
            if let Some(status) = child.try_wait().unwrap() {
                return status.code();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        child.kill().unwrap();
        panic!("it never ended");
    };
    let (_unread, full) = full_pipe();
    let mut taken = serve(&port(&free)).stdout(Stdio::null()).stderr(full.try_clone().unwrap()).spawn().unwrap();
    assert_eq!(ends(&mut taken), Some(3), "the control port is taken");

    let (gone, closed) = std::io::pipe().unwrap();
    drop(gone);
    for (what, stdout) in [("stuck", full), ("closed", closed)] {
        // It can't say which port it got, so it is given a free one.
        let port = common::free_port().to_string();
        let mut child = serve(&port).stdout(stdout.try_clone().unwrap()).stderr(Stdio::null()).spawn().unwrap();
        let answers = (0..200).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(50));
            child.try_wait().unwrap().is_none() && b.run(&format!("127.0.0.1:{port}"), &["status"]).status.success() // not `device list`: that answers without a daemon too
        });
        let _ = Command::new("kill").args(["-TERM", &child.id().to_string()]).status();
        assert_eq!((answers, ends(&mut child)), (true, Some(0)), "{what}");
    }
}

#[test]
fn a_spare_connection_hides_no_refusal_and_is_no_problem_beside_a_request_that_was_read() {
    let b = Bench::new("spare", &[SERIAL, "emulator-5554"]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    let port = b.devices(&d.control)[0]["port"].clone();
    let spare = || handshake(&port, &b.trusting()).unwrap();
    let problem = || b.checks(&d, "tls_handshake").first().map(|c| c["problem"].as_str().unwrap().to_string());
    let alert = || b.devices(&d.control)[0]["handshake_failed"]["alert"].clone();
    const REFUSED: &str = "An app refused our certificate.";

    refuse(&port);
    spare();
    assert_eq!((problem().as_deref(), alert()), (Some(REFUSED), json!("UnknownCA")));

    // The next device's own spare: the refusal before it was attached is not its own.
    b.ok(&d, &["device", "detach", SERIAL]);
    b.ok(&d, &["device", "attach", "emulator-5554", "--session", "a"]);
    assert_eq!(problem(), None);
    spare();
    assert_eq!((problem().as_deref(), alert()), (Some("A TLS connection ended before the app sent a request."), Value::Null));

    assert!(b.curl(&port, "x"));
    spare();
    assert_eq!(problem(), None, "an app that works leaves spares behind too");
    let seen = b.devices(&d.control).remove(0);
    assert!(seen["handshake_failed"]["ms_ago"].as_u64() < seen["decrypted"]["ms_ago"].as_u64(), "the row still shows it: {seen}");
    refuse(&port);
    assert_eq!(problem().as_deref(), Some(REFUSED), "a refusal is said all the same");
}

#[test]
fn a_device_in_use_is_fine_and_one_left_behind_is_detached_alone() {
    let b = Bench::new("left", &[SERIAL, "emulator-5554"]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    b.attach(&d, "b", "emulator-5554");
    let attached = b.checks(&d, "attached_device");
    assert_eq!(attached.iter().map(|c| c["status"].as_str().unwrap()).collect::<Vec<_>>(), ["ok", "ok"], "{attached:?}");
    assert!(b.checks(&d, "android_proxy").iter().all(|c| c["status"] == "ok"));

    b.ok(&d, &["session", "end", "a"]);
    let detach = json!(["zesty-fault-proxy", "device", "detach", "--", SERIAL]);
    let id = format!("android:{SERIAL}");
    let attached = b.checks(&d, "attached_device");
    assert_eq!((&attached[0]["status"], &attached[0]["run"], &attached[0]["device"]), (&json!("warn"), &detach, &json!(id)));
    assert_eq!(attached[1]["status"], "ok", "the other one is still in use");
    assert!(attached[1]["run"].is_null());
    let proxy = b.checks(&d, "android_proxy");
    let left = proxy.iter().find(|c| c["device"] == json!(id)).unwrap();
    assert_eq!((&left["status"], &left["run"]), (&json!("fail"), &detach), "undone by detaching, not by a bare adb command");
    assert!(left["undo"].is_null(), "detaching is the undo: {left}");
    assert!(b.devices(&d.control).iter().find(|x| x["id"] == json!(id)).unwrap()["session"].is_null(), "nothing listens there");

    // A person may write this machine as localhost. In use it is fine; left behind it points at a closed port, not elsewhere.
    let port = |serial: &str| b.proxy_of(serial).rsplit(':').next().unwrap().to_string();
    for (serial, status) in [("emulator-5554", "ok"), (SERIAL, "fail")] {
        let was = b.proxy_of(serial);
        let state = b.dir.join("bin/adb-state").join(serial);
        std::fs::write(&state, format!("localhost:{}", port(serial))).unwrap();
        let c = b.checks(&d, "android_proxy").into_iter().find(|c| c["device"] == json!(format!("android:{serial}"))).unwrap();
        assert!(c["status"] == status && !c.to_string().contains("another machine"), "{c}");
        std::fs::write(&state, was).unwrap();
    }

    // The fix as doctor gives it.
    b.ok(&d, &["device", "detach", SERIAL]);
    assert_eq!(b.proxy_of(SERIAL), ":0");
    assert!(b.proxy_of("emulator-5554").starts_with("10.0.2.2:"), "still attached");
    assert_eq!(b.checks(&d, "attached_device").len(), 1);
}

/// zesty is stopped, or an update has replaced it: nobody needs the daemon's word to know that this device has no network.
#[test]
fn a_device_that_points_to_a_zesty_that_is_gone_is_told_how_to_be_free() {
    let b = Bench::new("no-zesty", &[SERIAL, "PRIVATESERIAL2"]);
    let mut d = b.serve();
    b.attach(&d, "a", SERIAL);
    // Somebody's own proxy, on that phone: whether anybody listens at that port of this machine says nothing about it.
    std::fs::write(b.dir.join("bin/adb-state/PRIVATESERIAL2"), format!("127.0.0.1:{}", common::free_port())).unwrap();
    d.child.kill().unwrap();
    d.child.wait().unwrap();
    let out = b.run(&d.control, &["doctor", "--json"]);
    let checks = serde_json::from_slice::<Value>(&out.stdout).unwrap()["checks"].as_array().unwrap().clone();
    let of = |kind: &str, serial: &str| checks.iter().find(|c| c["kind"] == kind && c["device"] == format!("android:{serial}")).unwrap().clone();
    let theirs = of("android_proxy", "PRIVATESERIAL2");
    assert!(theirs["unknown"] == true && theirs.get("run").is_none(), "{theirs}");
    let (proxy, attached) = (of("android_proxy", SERIAL), of("attached_device", SERIAL));
    assert!(proxy["status"] == "fail" && proxy["problem"] == "This device points at a closed port, so its requests fail.", "{proxy}");
    assert!(attached["problem"] == "This device was left attached.", "{attached}");
    for c in [&proxy, &attached] {
        assert_eq!(c["run"], json!(["zesty-fault-proxy", "device", "detach", "--", SERIAL]), "{c}");
        assert!(c.get("unknown").is_none(), "{c}");
    }
    // And that works without a daemon.
    assert!(b.run(&d.control, &["device", "detach", "--", SERIAL]).status.success());
}

#[test]
fn a_doctor_that_cannot_ask_the_daemon_tells_nobody_to_detach_a_device_in_use() {
    let b = Bench::new("unasked", &[SERIAL]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    let doctor = |env: &[(&str, &str)]| -> Vec<Value> {
        let out = b.command(&["doctor", "--json"]).env("FAULT_PROXY_CONTROL", &d.control).envs(env.iter().copied()).output().unwrap();
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["checks"].as_array().unwrap().clone()
    };
    let of = |checks: &[Value], kind: &str| checks.iter().find(|c| c["kind"] == kind).unwrap().clone();
    // Another program there, which answers yes to everything.
    let other = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let elsewhere = other.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        while let Ok((mut sock, _)) = other.accept() {
            let _ = sock.read(&mut [0; 1024]);
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");
        }
    });
    let closed = "127.0.0.1:1".to_string();
    for (env, running, evidence) in [
        (("FAULT_PROXY_SECRET", "wrong"), true, "401"),
        (("FAULT_PROXY_CONTROL", elsewhere.as_str()), true, "doesn't look like zesty-fault-proxy"),
        (("FAULT_PROXY_CONTROL", "nonsense"), true, "FAULT_PROXY_CONTROL"),
        (("FAULT_PROXY_CONTROL", closed.as_str()), false, closed.as_str()),
    ] {
        let checks = doctor(&[env]);
        let daemon = of(&checks, "daemon");
        assert_eq!(daemon["status"], "fail");
        assert_eq!(daemon["problem"].as_str().unwrap().contains("isn't running"), !running, "{env:?}: {daemon}");
        assert!(daemon["detail"].as_str().unwrap().contains(evidence), "{env:?}: {daemon}");
        for kind in ["android_proxy", "attached_device"] {
            let c = of(&checks, kind);
            assert!(c["status"] == "warn" && c["problem"].as_str().unwrap().contains("can't tell"), "{env:?}: {c}");
            assert!(c["run"].is_null() && c["undo"].is_null() && !c["fix"].as_str().unwrap().contains("detach") && !c["fix"].as_str().unwrap().contains("adb"), "{env:?}: {c}");
        }
    }

    // However the proxy is written: this machine has more names than doctor knows.
    let set = |proxy: &str| std::fs::write(b.dir.join("bin/adb-state").join(SERIAL), proxy).unwrap();
    let was = b.proxy_of(SERIAL);
    let port = was.rsplit(':').next().unwrap();
    for host in ["localhost", "[::1]", "10.0.2.2", "10.0.3.2", "my-mac.local", "192.0.2.7"] {
        set(&format!("{host}:{port}"));
        let c = of(&doctor(&[("FAULT_PROXY_SECRET", "wrong")]), "android_proxy");
        assert!(c["status"] == "warn" && c["problem"].as_str().unwrap().contains("can't tell"), "{host}: {c}");
        assert!(c["run"].is_null() && c["undo"].is_null() && !c["fix"].as_str().unwrap().contains("adb"), "{host}: {c}");
    }
    set(&was);

    // A second home with a daemon of its own: the device is the first one's.
    let second = b.dir.join("second");
    let daemon = of(&doctor(&[("FAULT_PROXY_HOME", second.to_str().unwrap())]), "daemon");
    assert!(daemon["problem"].as_str().unwrap().contains("hasn't been started here yet"), "{daemon}");
    assert!(daemon["fix"].as_str().unwrap().starts_with("start it: zesty-fault-proxy start") && daemon["detail"].as_str().unwrap().contains(second.to_str().unwrap()), "{daemon}");
    let theirs = b.start(b.command(&["serve", "--port", "0", "--control-port", "0"]).env("FAULT_PROXY_HOME", &second));
    let checks = doctor(&[("FAULT_PROXY_HOME", second.to_str().unwrap()), ("FAULT_PROXY_CONTROL", &theirs.control)]);
    assert_eq!(of(&checks, "daemon")["status"], "ok");
    let c = of(&checks, "android_proxy");
    assert!(c["status"] == "warn" && c["detail"].as_str().unwrap().contains(b.dir.join("home").to_str().unwrap()), "{c}");
    assert!(c["run"].is_null() && c["undo"].is_null() && !c["fix"].as_str().unwrap().contains("adb"), "{c}");
}

#[test]
fn an_emulator_that_took_anothers_serial_is_left_alone_and_the_other_is_not_forgotten() {
    let b = Bench::new("reused", &[EMULATOR]);
    let d = b.serve();
    let names = b.dir.join("bin/adb-names");
    std::fs::create_dir_all(&names).unwrap();
    let becomes = |name: &str, proxy: &str| {
        std::fs::write(names.join(EMULATOR), name).unwrap();
        std::fs::write(b.dir.join("bin/adb-state").join(EMULATOR), proxy).unwrap();
    };
    becomes("Pixel_A", "");
    b.attach(&d, "a", EMULATOR);
    let a = b.proxy_of(EMULATOR);

    // A is shut down; B starts on the same port, with a proxy of its own.
    becomes("Pixel_B", "10.0.2.2:9");
    for undo in [&["device", "detach", EMULATOR][..], &["restore"]] {
        let out = b.run(&d.control, undo);
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert!(!out.status.success() && said.contains("Pixel_A") && said.contains("Pixel_B") && said.contains("5554"), "{undo:?}: {said}");
        assert_eq!(b.proxy_of(EMULATOR), "10.0.2.2:9", "{undo:?}: B's own setting");
    }
    let left = &b.checks(&d, "attached_device")[0];
    assert!(left["status"] == "warn" && left["detail"].as_str().unwrap().contains("Pixel_A") && left["run"].is_null(), "{left}");
    assert!(b.checks(&d, "android_proxy")[0]["run"].is_null(), "detaching doesn't undo what B has");

    // B can be used all the same, and goes back to its own.
    b.attach(&d, "b", EMULATOR);
    assert!(!b.run(&d.control, &["device", "attach", EMULATOR]).status.success(), "B is attached already");
    let listed = b.devices(&d.control);
    assert_eq!((listed.len(), &listed[0]["names"], &listed[0]["session"]), (1, &json!(["Pixel_B"]), &json!("b")), "{listed:?}");
    b.ok(&d, &["device", "detach", EMULATOR]);
    assert_eq!(b.proxy_of(EMULATOR), "10.0.2.2:9");

    // A comes back: still known, still ours to undo, and not for another home to attach.
    becomes("Pixel_A", &a);
    let elsewhere = |c: &mut Command| c.env("FAULT_PROXY_HOME", b.dir.join("home2")).output().unwrap();
    let other = b.start(b.command(&["serve", "--port", "0", "--control-port", "0"]).env("FAULT_PROXY_HOME", b.dir.join("home2")).stderr(Stdio::null()));
    let theirs = elsewhere(b.command(&["device", "attach", EMULATOR]).env("FAULT_PROXY_CONTROL", &other.control));
    assert!(!theirs.status.success() && String::from_utf8_lossy(&theirs.stderr).contains("attached from another zesty-fault-proxy home"), "{theirs:?}");
    b.ok(&d, &["device", "detach", EMULATOR]);
    assert_eq!(b.proxy_of(EMULATOR), ":0");
    assert!(b.devices(&d.control).is_empty());
}

#[test]
fn an_adb_that_never_answers_keeps_no_other_device_waiting_for_ever() {
    let mut b = Bench::new("hangs", &[SERIAL, EMULATOR]);
    b.waits = &[("FAULT_PROXY_TEST_SAVED_MS", "0"), ("FAULT_PROXY_TEST_ADB_MS", "2000")];
    let d = b.serve();
    b.attach(&d, "a", EMULATOR);
    b.attach(&d, "b", SERIAL);
    std::fs::write(b.dir.join("bin/adb-hangs"), EMULATOR).unwrap();
    let start = std::time::Instant::now();
    let out = b.run(&d.control, &["restore"]);
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(start.elapsed() < std::time::Duration::from_secs(20), "{said}");
    assert!(!out.status.success() && said.contains("did not answer") && said.contains("still in the journal"), "{said}");
    assert_eq!(b.proxy_of(SERIAL), ":0", "the other one is put back");
}

#[test]
fn an_emulator_killed_right_after_detach_comes_back_without_our_proxy() {
    let mut b = Bench::new("saved", &[EMULATOR]);
    b.waits = &[]; // the real one
    let d = b.serve();
    b.attach(&d, "a", EMULATOR);
    let saved = || std::fs::read_to_string(b.dir.join("bin/adb-saved").join(EMULATOR)).unwrap_or_default().trim().to_string();
    std::fs::create_dir_all(b.dir.join("bin/adb-saved")).unwrap();
    std::fs::write(b.dir.join("bin/adb-saved").join(EMULATOR), b.proxy_of(EMULATOR)).unwrap(); // long since
    b.ok(&d, &["device", "detach", EMULATOR]);
    assert_eq!(saved(), ":0", "what is on its disk when detach returns");
}

#[test]
fn a_connection_opened_before_a_device_was_attached_is_never_its_own() {
    let b = Bench::new("before", &[SERIAL, "emulator-5554"]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    let port = b.devices(&d.control)[0]["port"].clone();
    // Two requests on one connection, 4 seconds apart; the device changes hands in between.
    let curl = Command::new("/usr/bin/curl").env_clear().arg("--cacert").arg(b.dir.join("home/ca.pem")).args(["-sS", "--rate", "15/m", "-w", "%{num_connects} ", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{port}"), "https://api.example.test/x", "https://api.example.test/x"]).stdout(Stdio::piped()).spawn().unwrap();
    while b.devices(&d.control)[0]["decrypted"].is_null() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    b.ok(&d, &["device", "detach", SERIAL]);
    b.ok(&d, &["device", "attach", "emulator-5554", "--session", "a"]);
    let new = b.devices(&d.control).remove(0);
    assert!(new["id"] == "android:emulator-5554" && new["open_connections"] == 0, "the open connection is not its own: {new}");
    let connects = String::from_utf8(curl.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(connects, "1 0 ", "one connection, used again after the attach");
    let new = b.devices(&d.control).remove(0);
    assert!(new["decrypted"].is_null() && new["connected_ms_ago"].is_null(), "nor is its next request: {new}");
}

#[test]
fn a_phone_whose_reversed_port_is_gone_and_one_attached_by_an_earlier_run_are_not_passed_as_fine() {
    let b = Bench::new("gone", &[SERIAL]);
    let d = b.serve();
    b.ok(&d, &["device", "attach", SERIAL]);
    let port = b.devices(&d.control)[0]["port"].to_string();
    let attached = |d: &Daemon| b.checks(d, "attached_device").remove(0);
    let before = attached(&d);
    assert!(before["status"] == "ok" && !before["detail"].as_str().unwrap().contains("earlier run"), "{before}");

    drop(d); // a crash: nothing is detached
    let d = b.serve_on(&port);
    let after = attached(&d);
    assert!(after["status"] == "ok" && after["detail"].as_str().unwrap().contains("earlier run"), "{after}");
    assert_eq!(b.devices(&d.control)[0]["attached_earlier"], true);
    // The very moment the session began is not before it.
    let sessions: Value = serde_json::from_str(&b.ok(&d, &["session", "list"])).unwrap();
    let journal = b.dir.join("home/device-journal.json");
    let text = std::fs::read_to_string(&journal).unwrap();
    let mut entries: Value = serde_json::from_str(&text).unwrap();
    entries[0]["attached_unix_ms"] = sessions["sessions"][0]["started_ms"].clone();
    assert!(entries[0]["attached_unix_ms"].is_u64(), "{sessions}");
    std::fs::write(&journal, entries.to_string()).unwrap();
    assert_eq!(b.devices(&d.control)[0]["attached_earlier"], false);
    std::fs::write(&journal, text).unwrap();

    let state = b.dir.join("bin/adb-state").join(SERIAL);
    std::fs::rename(&state, b.dir.join("unplugged")).unwrap();
    let away = attached(&d);
    assert!(away["unknown"] == true && away["detail"].as_str().unwrap().contains("adb can't reach the phone"), "{away}");
    std::fs::remove_file(b.dir.join("bin/adb-reverse").join(SERIAL)).unwrap();
    std::fs::rename(b.dir.join("unplugged"), &state).unwrap();
    let back = attached(&d);
    assert!(back["status"] == "warn" && back["run"] == json!(["zesty-fault-proxy", "device", "detach", "--", SERIAL]), "{back}");
}

#[test]
fn text_from_a_device_never_ends_up_in_a_command_to_paste() {
    let (odd, hostile) = ("emulator-5554", "a$(touch P1)");
    let b = Bench::new("paste", &[odd, hostile]);
    let state = b.dir.join("bin/adb-state");
    std::fs::write(state.join(odd), "x;touch${IFS}P2;:80\n").unwrap();
    std::fs::write(state.join(hostile), "192.0.2.9:9090\n").unwrap();
    let d = b.serve();
    let proxies = b.checks(&d, "android_proxy");
    assert_eq!(proxies.len(), 2);
    b.ok(&d, &["session", "new", "a", "--port", "0"]);
    std::fs::write(state.join(hostile), "").unwrap();
    let said = b.ok(&d, &["device", "attach", hostile, "--session", "a"]);
    assert!(said.trim_end().ends_with("undo: zesty-fault-proxy device detach 'a$(touch P1)'"), "{said}");
    b.ok(&d, &["session", "end", "a"]);
    let left = b.checks(&d, "attached_device");
    assert_eq!(left[0]["run"][4], hostile, "a program can still run it, without a shell");
    for c in proxies.iter().chain(&left) {
        assert!(!c["fix"].as_str().unwrap().contains("touch") && !c["undo"].as_str().unwrap_or_default().contains("touch"), "{c}");
    }
}

#[test]
fn the_fix_works_for_a_serial_that_looks_like_an_option() {
    let b = Bench::new("option", &["-h"]);
    let d = b.serve();
    b.ok(&d, &["session", "new", "a", "--port", "0"]);
    let said = b.ok(&d, &["device", "attach", "--session", "a", "--", "-h"]);
    assert!(said.trim_end().ends_with("undo: zesty-fault-proxy device detach -- -h"), "{said}");
    b.ok(&d, &["session", "end", "a"]);
    let run: Vec<String> = serde_json::from_value(b.checks(&d, "attached_device")[0]["run"].clone()).unwrap();
    b.ok(&d, &run[1..].iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(b.proxy_of("-h"), ":0", "really detached");
    assert!(b.checks(&d, "attached_device").is_empty());
}

#[test]
fn a_proxy_someone_else_set_is_explained_and_never_offered_as_ours_to_run() {
    let b = Bench::new("foreign", &[SERIAL]);
    std::fs::write(b.dir.join("bin/adb-state").join(SERIAL), "192.0.2.9:9090\n").unwrap();
    let d = b.serve();
    let c = &b.checks(&d, "android_proxy")[0];
    assert!(c["status"] == "fail" && c["run"].is_null(), "{c}");
    assert!(c["undo"].as_str().unwrap().ends_with("http_proxy 192.0.2.9:9090"), "{c}");
    assert_eq!(b.proxy_of(SERIAL), "192.0.2.9:9090", "doctor changed nothing");
}

#[test]
fn traffic_is_a_devices_only_while_its_port_is_its_own() {
    let b = Bench::new("shared", &[SERIAL, "emulator-5554"]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    let one = b.devices(&d.control).remove(0);
    assert_eq!((&one["id"], &one["kind"], &one["session"], &one["shared"], &one["ca_placed"]), (&json!(format!("android:{SERIAL}")), &json!("android"), &json!("a"), &json!(false), &json!(false)));
    assert!(one["decrypted"].is_null() && one["connected_ms_ago"].is_null(), "attached is no proof of traffic: {one}");

    refuse(&one["port"]);
    let refused = &b.checks(&d, "tls_handshake")[0];
    assert!(refused["problem"] == "An app refused our certificate." && refused["detail"].as_str().unwrap().contains("UnknownCA"), "{refused}");
    assert!(b.curl(&one["port"], "x"));
    assert_eq!(b.checks(&d, "tls_handshake"), Vec::<Value>::new(), "a newer request was read");
    let all = b.devices(&d.control);
    assert!(all.len() == 1 && all[0]["decrypted"]["host"] == "api.example.test", "one row, not another for its port: {all:?}");

    // A second device on the same port: what was seen there could be either's.
    b.ok(&d, &["device", "attach", "emulator-5554", "--session", "a"]);
    let both = b.devices(&d.control);
    assert_eq!(both.len(), 2, "{both:?}");
    for one in &both {
        assert!(one["shared"] == true && one["decrypted"].is_null() && one["handshake_failed"].is_null() && one["connected_ms_ago"].is_null(), "{one}");
    }

    // The first one leaves: what came before the other was attached is not the other's.
    b.ok(&d, &["device", "detach", SERIAL]);
    let left = b.devices(&d.control).remove(0);
    assert!(left["shared"] == false && left["decrypted"].is_null(), "{left}");
    assert!(b.curl(&left["port"], "x"));
    assert_eq!(b.devices(&d.control)[0]["decrypted"]["host"], "api.example.test");
}

#[test]
fn without_a_daemon_the_attached_devices_are_still_listed_and_a_broken_journal_is_an_error() {
    let b = Bench::new("down", &[SERIAL]);
    let d = b.serve();
    b.attach(&d, "a", SERIAL);
    let control = d.control.clone();
    drop(d);
    let listed = b.devices(&control);
    assert!(listed.len() == 1 && listed[0]["id"] == json!(format!("android:{SERIAL}")) && listed[0]["session"].is_null(), "{listed:?}");
    std::fs::write(b.dir.join("home/device-journal.json"), "{").unwrap();
    let d = b.serve();
    for control in [&d.control, &control] {
        let out = b.run(control, &["device", "list"]);
        assert!(!out.status.success() && out.stdout.is_empty(), "never an empty list");
    }
    assert_eq!(b.checks(&d, "device_journal")[0]["status"], "fail");
}

#[test]
fn an_attached_device_is_called_what_it_calls_itself_or_nothing() {
    let b = Bench::new("names", &["named", "model", "silent", "emulator-5554"]);
    let say = |what: &str, serial: &str, text: &str| {
        std::fs::create_dir_all(b.dir.join("bin").join(what)).unwrap();
        std::fs::write(b.dir.join("bin").join(what).join(serial), text).unwrap();
    };
    say("adb-names", "named", "Jo’s phone\n");
    say("adb-models", "named", "SM-1\n");
    say("adb-models", "model", "SM-2\n");
    say("adb-names", "emulator-5554", "Pixel_9");
    let d = b.serve();
    for (session, serial) in [("a", "named"), ("b", "model"), ("c", "silent"), ("d", "emulator-5554")] {
        b.attach(&d, session, serial);
    }
    let names = |session: &str| b.devices(&d.control).into_iter().find(|x| x["session"] == session).unwrap().get("names").cloned();
    assert_eq!([names("a"), names("b"), names("c"), names("d")], [Some(json!(["Jo’s phone"])), Some(json!(["SM-2"])), None, Some(json!(["Pixel_9"]))]);
}

#[test]
fn a_server_that_hangs_up_gets_a_short_line_in_the_log() {
    let b = Bench::new("hangs-up", &[]);
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let to = server.local_addr().unwrap();
    std::thread::spawn(move || {
        // The first gets no answer, the next ones half of one.
        for (n, mut c) in server.incoming().map_while(Result::ok).enumerate() {
            let _ = c.read(&mut [0; 4096]);
            if n > 0 {
                let _ = c.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\nhalf");
            }
        }
    });
    let rules = b.dir.join("there.yaml");
    std::fs::write(&rules, format!("version: 1\ntargets: [api.example.test]\nrules:\n  - match: {{ path: /** }}\n    forward: {{ to: \"http://{to}\" }}\n")).unwrap();
    let d = b.serve();
    let made: Value = serde_json::from_str(&b.ok(&d, &["session", "new", "a", "--port", "0", "--rules", rules.to_str().unwrap()])).unwrap();
    assert_eq!(b.got(&made["port"], "PRIVATEPATH?token=PRIVATETOKEN"), ("502".into(), true));
    // The connection may end before the status is on its way: then curl says 000. Either way the app got no whole answer.
    let (status, whole) = b.got(&made["port"], "PRIVATEPATH?token=PRIVATETOKEN");
    assert!(!whole && ["200", "000"].contains(&status.as_str()), "broken off: {status}, whole: {whole}");
    let flows = b.ok(&d, &["--session", "a", "flows"]) + &b.ok(&d, &["--session", "a", "har"]) + &b.ok(&d, &["--session", "a", "status"]);
    assert!(flows.contains("upstream-error") && !flows.contains("PRIVATETOKEN"), "{flows}");
    // A request that is none ends its connection, and that has a line of its own.
    let (mut sock, tls) = shaken(&made["port"], &b.trusting()).unwrap();
    let mut tls = tls.unwrap();
    tls.writer().write_all(b"G\x01T /PRIVATEPATH HTTP/1.1\r\n\r\n").unwrap();
    tls.write_tls(&mut sock).unwrap();
    let _ = sock.read_to_end(&mut Vec::new());
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let log = loop {
        let log = std::fs::read_to_string(b.dir.join("log")).unwrap();
        if log.contains("\nconnection: ") {
            break log;
        }
        assert!(std::time::Instant::now() < deadline, "no line for it: {log}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let line = log.lines().find_map(|l| l.strip_prefix(&format!("upstream GET api.example.test (sent to http://{to}): "))).unwrap_or_default();
    assert!(!line.is_empty(), "it still says what went wrong: {log}");
    assert!(!log.contains("PRIVATE") && !log.contains(" | "), "nothing that the library adds: {log}");
}

/// Another proxy, and behind it the real API of the next test, with a CA in `ca`. What a request gets is the first part of its path. All that
/// it is sent goes into `sent`.
fn the_real_api(ca: &Path, sent: Arc<std::sync::Mutex<String>>) -> String {
    let pem = fault_proxy::ca::generate_pem("the API's").unwrap();
    std::fs::write(ca, &pem).unwrap();
    let certificate = Arc::new(fault_proxy::ca::Ca::from_pem(&pem).unwrap());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = Arc::new(rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_no_client_auth().with_cert_resolver(certificate));
    let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for mut sock in server.incoming().map_while(Result::ok) {
            let (sent, config) = (sent.clone(), config.clone());
            std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                let mut asked = Vec::new();
                while !asked.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if sock.read(&mut byte).unwrap_or(0) == 0 { return }
                    asked.push(byte[0]);
                }
                sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
                let mut c = rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), sock);
                let (mut asked, mut part) = (Vec::new(), [0; 4096]);
                while let Ok(n @ 1..) = c.read(&mut part) {
                    asked.extend_from_slice(&part[..n]);
                    // A GET ends with its head, and the body of a POST with a brace.
                    if asked.starts_with(b"GET") && asked.ends_with(b"\r\n\r\n") || asked.ends_with(b"}") {
                        break;
                    }
                }
                let asked = String::from_utf8_lossy(&asked).into_owned();
                let json = r#"{"note": "seen", "phone": "ANSWERMARK", "email": "ANSWERMARK"}"#;
                let whole = |status: &str| format!("HTTP/1.1 {status}\r\nset-cookie: s=ANSWERMARK\r\nx-anything: ANSWERMARK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{json}", json.len());
                let answer = match asked.split('/').nth(1).unwrap_or_default() {
                    "gone" => String::new(),
                    "half" => whole("200 OK").trim_end_matches("MARK\"}").into(),
                    "garbled" => "HTTP/9 what is this\r\n\r\n".into(),
                    "error" => whole("500 Oh"),
                    "slow" => { std::thread::sleep(std::time::Duration::from_secs(3)); String::new() }
                    _ => whole("200 OK"),
                };
                sent.lock().unwrap().push_str(&asked);
                let _ = c.write_all(answer.as_bytes()).and_then(|()| c.flush());
            });
        }
    });
    address
}

/// Each private part of a request, and of an answer, has a mark of its own, and goes every way that a request can end. Then all that is
/// written is searched. What may stand where is a promise: docs/spec/00-overview.md, safety model, 5.
#[test]
fn what_an_app_sends_is_written_only_where_the_docs_say() {
    let b = Bench::new("marks", &[]);
    let sent = Arc::<std::sync::Mutex<String>>::default();
    let ca = b.dir.join("api-ca.pem");
    let proxy = the_real_api(&ca, sent.clone());
    let rules = b.dir.join("ways.yaml");
    std::fs::write(&rules, "version: 1
targets: [api.example.test]
allow_writes: [{ method: POST, path: /ok/** }, { method: POST, path: /gone/** }]
rules:
  - { id: mock, match: { path: /mocked/** }, respond: { status: 503, body: { note: made up } } }
  - { id: reset, match: { path: /reset/** }, fail: { kind: reset } }
  - { id: change, match: { path: /changed/** }, forward: { rewrite: { merge: { note: changed } } } }
").unwrap();
    let log = std::fs::File::create(b.dir.join("log")).unwrap();
    let d = b.start(b.command(&["serve", "--port", "0", "--control-port", "0", "--upstream-proxy", &proxy, "--upstream-ca", ca.to_str().unwrap()]).stderr(log));
    let made: Value = serde_json::from_str(&b.ok(&d, &["session", "new", "a", "--port", "0", "--capture-bodies", "--save-run", "--rules", rules.to_str().unwrap()])).unwrap();
    // As a `Daemon`, so that it is gone when the test is, also a red one: by itself it waits for its zesty for ever.
    let follows = b.command(&["--session", "a", "flows", "--follow"]).env("FAULT_PROXY_CONTROL", &d.control).stdout(std::fs::File::create(b.dir.join("followed")).unwrap()).stderr(Stdio::null()).spawn().unwrap();
    let mut follows = Daemon { child: follows, _stdout: Box::new(std::iter::empty()), control: String::new() };
    let mut got = String::new(); // by the app
    for http in ["--http1.1", "--http2"] {
        for (way, post) in [("ok", false), ("ok", true), ("gone", false), ("gone", true), ("half", false), ("garbled", false), ("error", false), ("mocked", false), ("reset", false), ("changed", false), ("blocked", true), ("slow", false)] {
            let mut c = Command::new("/usr/bin/curl");
            c.env_clear().arg("--cacert").arg(b.dir.join("home/ca.pem")).args(["-sS", "-m", if way == "slow" { "1" } else { "10" }, http, "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{}", made["port"])]);
            for header in ["Authorization: Bearer HEADERMARK", "Cookie: c=HEADERMARK", "Referer: https://a.test/HEADERMARK", "X-Anything: HEADERMARK"] {
                c.args(["-H", header]);
            }
            if post {
                c.args(["-H", "Content-Type: application/json", "--data", r#"{"name": "BODYMARK"}"#]);
            }
            let out = c.arg(format!("https://api.example.test/{way}/71PATHMARK?token=QUERYMARK&q=QUERYMARK")).output().unwrap();
            got += &String::from_utf8_lossy(&out.stdout);
        }
    }
    // And one that is none.
    let (mut sock, tls) = shaken(&made["port"], &b.trusting()).unwrap();
    let mut tls = tls.unwrap();
    tls.writer().write_all(b"G\x01T /71PATHMARK?token=QUERYMARK HTTP/1.1\r\nCookie: HEADERMARK\r\n\r\n").unwrap();
    tls.write_tls(&mut sock).unwrap();
    let _ = sock.read_to_end(&mut Vec::new());

    // Each way has to end as it is called, or the marks went fewer ways than it seems. What the app left ends a moment later.
    let wanted = json!({"forwarded": 8, "upstream-error": 6, "served": 2, "failed:reset": 2, "rewritten": 2, "blocked": 2, "abandoned": 2});
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let flows = loop {
        let flows = b.ok(&d, &["--session", "a", "flows", "--json"]);
        let mut ended = std::collections::BTreeMap::<String, u64>::new();
        for f in serde_json::from_str::<Value>(&flows).unwrap()["flows"].as_array().unwrap() {
            *ended.entry(f["outcome"].as_str().unwrap().into()).or_default() += 1;
        }
        if json!(ended) == wanted {
            break flows;
        }
        assert!(std::time::Instant::now() < end, "{ended:?}: {flows}");
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let a = |args: &[&str]| b.ok(&d, &[&["--session", "a"], args].concat());
    let waited = b.run(&d.control, &["--session", "a", "wait-flow", "--status", "599", "--timeout-ms", "50"]);
    let doctor = b.run(&d.control, &["doctor", "--json"]).stdout;
    let run = made["run_id"].as_str().unwrap();
    // `true`: a path may stand there, and does.
    let mut written = vec![
        ("the flows".to_string(), flows, true),
        ("the HAR".into(), a(&["har"]), true),
        ("what a wait saw instead".into(), String::from_utf8(waited.stderr).unwrap(), true),
        ("an agent's flows".into(), b.agent(&d, "a", "flows_list"), true),
        ("the shared HAR".into(), a(&["har", "--share"]), false),
        ("the status".into(), a(&["status"]), false),
        ("an agent's devices".into(), b.agent(&d, "a", "devices_list"), false),
        ("the doctor".into(), String::from_utf8(doctor).unwrap(), false),
        ("the session's end".into(), b.ok(&d, &["session", "end", "a", "--run-id", run]), false),
        ("the runs".into(), b.ok(&d, &["runs", "list"]) + &b.ok(&d, &["runs", "show", run]), false),
    ];
    assert!(written[1].1.contains("[redacted]"), "an answer was kept: {}", written[1].1);
    assert!(follows.child.wait().unwrap().success(), "it ends with the session");
    drop(d);
    // And every file there is, whoever made it.
    let mut folders = vec![b.dir.clone()];
    while let Some(folder) = folders.pop() {
        for file in std::fs::read_dir(folder).unwrap().map(|f| f.unwrap().path()) {
            if file.is_dir() {
                folders.push(file);
            } else {
                written.push((file.strip_prefix(&b.dir).unwrap().display().to_string(), String::from_utf8_lossy(&std::fs::read(&file).unwrap()).into_owned(), file.ends_with("followed")));
            }
        }
    }
    let file = |name: &str| written.iter().find(|(what, ..)| what.ends_with(name)).map(|(_, text, _)| text.as_str()).unwrap_or_default();
    assert!(file("log").contains("upstream GET api.example.test: ") && file(&format!("{run}.json")).contains("\"flows\""), "the log and the run's file were searched");
    for (what, text, path) in &written {
        assert_eq!(text.contains("PATHMARK"), *path, "a path in {what}: {text}");
    }
    let sent = sent.lock().unwrap().clone();
    for mark in ["QUERYMARK", "HEADERMARK", "BODYMARK"] {
        assert!(sent.contains(mark), "{mark} went through: {sent}");
        assert!(!got.contains(mark), "{mark} in an answer to the app: {got}");
    }
    assert!(got.contains("ANSWERMARK"), "{got}");
    written.retain(|(_, text, _)| ["QUERYMARK", "HEADERMARK", "BODYMARK", "ANSWERMARK"].iter().any(|m| text.contains(m)));
    assert!(written.is_empty(), "{written:?}");
}

#[test]
fn a_devices_name_stays_out_of_the_log_the_har_and_the_saved_run() {
    let b = Bench::new("private", &[SERIAL]);
    std::fs::create_dir(b.dir.join("bin/adb-names")).unwrap();
    std::fs::write(b.dir.join("bin/adb-names").join(SERIAL), "PRIVATENAME").unwrap();
    b.command(&["wg", "peer", "add", "privatepeer", "--endpoint", "192.0.2.1"]).output().unwrap();
    let d = b.serve();
    let rules = b.dir.join("rules.yaml");
    let made = b.ok(&d, &["session", "new", "a", "--port", "0", "--save-run", "--rules", rules.to_str().unwrap()]);
    b.ok(&d, &["device", "attach", SERIAL, "--session", "a"]);
    let listed = b.devices(&d.control);
    assert!(listed.iter().any(|x| x["id"] == "wireguard:privatepeer" && x["session"].is_null() && x["names"] == json!(["privatepeer"])), "{listed:?}");
    assert!(listed.iter().any(|x| x["names"] == json!(["PRIVATENAME"])), "{listed:?}");
    let peer = &b.checks(&d, "wireguard_peer")[0];
    assert!(peer["status"] == "warn" && peer["device"] == "wireguard:privatepeer", "{peer}");
    let port = listed.iter().find(|x| x["kind"] == "android").unwrap()["port"].clone();
    refuse(&port);
    assert!(b.curl(&port, "x"));
    let agent = b.agents_devices(&d);
    assert!(agent.contains(SERIAL) && !agent.contains("PRIVATENAME") && !agent.contains("\"names\""), "what an agent reads leaves this machine: {agent}");
    let har = b.ok(&d, &["--session", "a", "har"]) + &b.ok(&d, &["--session", "a", "flows"]) + &b.ok(&d, &["--session", "a", "har", "--share"]);
    assert!(har.contains("api.example.test"), "{har}");
    let log = std::fs::read_to_string(b.dir.join("log")).unwrap();
    assert!(log.contains("UnknownCA"), "the refusal is logged: {log}");
    let run = serde_json::from_str::<Value>(&made).unwrap()["run_id"].as_str().unwrap().to_string();
    b.ok(&d, &["session", "end", "a", "--run-id", &run]);
    // The file itself, not only what `runs show` prints of it.
    let file = Command::new("find").arg(&b.dir).args(["-name", &format!("{run}*")]).output().unwrap().stdout;
    let saved = std::fs::read_to_string(String::from_utf8(file).unwrap().trim()).unwrap();
    assert!(serde_json::from_str::<Value>(&saved).unwrap()["flows"].as_array().unwrap().len() == 1, "{saved}");
    for text in [&har, &log, &saved] {
        assert!(!text.contains(SERIAL) && !text.contains("privatepeer") && !text.contains("PRIVATENAME"), "{text}");
    }
}

/// `n` connections to `port` that send nothing, given a moment to arrive.
fn idle(port: &Value, n: usize) -> Vec<std::net::TcpStream> {
    let port = port.as_u64().unwrap() as u16;
    let open = (0..n).filter_map(|_| std::net::TcpStream::connect(("127.0.0.1", port)).ok()).collect();
    std::thread::sleep(std::time::Duration::from_millis(400));
    open
}

/// A pipe that takes not one byte more: whoever writes to it waits, as long as the reader is there.
fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter) {
    let (reader, mut writer) = std::io::pipe().unwrap();
    rustix::io::ioctl_fionbio(&writer, true).unwrap();
    for size in [4096, 1] {
        let why = std::iter::repeat_with(|| writer.write_all(&vec![b'x'; size])).find_map(Result::err).unwrap();
        assert_eq!(why.kind(), std::io::ErrorKind::WouldBlock);
    }
    rustix::io::ioctl_fionbio(&writer, false).unwrap();
    (reader, writer)
}

fn ports(b: &Bench, d: &Daemon) -> [Value; 2] {
    let lane: Value = serde_json::from_str(&b.ok(d, &["session", "new", "lane", "--port", "0", "--rules", b.dir.join("rules.yaml").to_str().unwrap()])).unwrap();
    let status: Value = serde_json::from_str(&b.ok(d, &["status"])).unwrap();
    let main = status["health"]["proxy"].as_str().unwrap().rsplit_once(':').unwrap().1.parse::<u64>().unwrap();
    [lane["port"].clone(), json!(main)]
}

#[test]
fn running_out_of_files_ends_neither_the_daemon_nor_a_port() {
    let b = Bench::new("files", &[]);
    let mut d = b.serve_limited("-n 64"); // the hard limit too: it can't be raised
    let ports = ports(&b, &d);
    for port in &ports {
        let open = idle(port, 100);
        assert!(d.child.try_wait().unwrap().is_none(), "the daemon stopped: {}", std::fs::read_to_string(b.dir.join("log")).unwrap());
        drop(open);
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(b.curl(&ports[0], "x"), "the session's port answers again after a flood on {port}");
    }
    b.ok(&d, &["status"]);
    let log = std::fs::read_to_string(b.dir.join("log")).unwrap();
    assert!((1..=6).contains(&log.matches("Too many open files").count()), "said, not repeated: {log}");
}

#[test]
fn running_out_of_files_with_a_log_nobody_reads_stops_nothing() {
    let b = Bench::new("files-log", &[]);
    let (_unread, full) = full_pipe();
    let d = b.serve_limited_with("-n 64", full.into());
    let ports = ports(&b, &d);
    for port in &ports {
        drop(idle(port, 100));
        std::thread::sleep(std::time::Duration::from_millis(400));
        assert!(b.curl(&ports[0], "x"), "the daemon waits for no reader");
    }
}

#[test]
fn a_low_soft_limit_is_raised() {
    let b = Bench::new("raise", &[]);
    let d = b.serve_limited("-S -n 64");
    let ports = ports(&b, &d);
    let _open = idle(&ports[1], 100);
    let taken = || serde_json::from_str::<Value>(&b.ok(&d, &["status"])).unwrap()["health"]["open_connections"].as_u64().unwrap();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while taken() < 100 {
        assert!(std::time::Instant::now() < until, "more than the 64 files it began with: {}", taken());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(b.curl(&ports[0], "x"), "{}", std::fs::read_to_string(b.dir.join("log")).unwrap());
}
