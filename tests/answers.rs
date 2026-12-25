//! No command and no agents' tool takes a bad answer for "none", "stopped" or "all well" (docs/rust.md, the first rule).
//!
//! A real zesty answers each of them once, and that is kept. Then each is asked again, by a stand-in that gives the same answers:
//! all of them good, which has to say the same, and one of them bad, in every way below. A command that isn't in `ROWS` is red.
#![cfg(unix)] // its stand-ins are shell scripts and links
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

mod common;

/// What nobody may say after a bad answer, whichever command it is.
const NEVER: &[&str] = &[
    "nothing is armed", "reads: nothing", "nothing to restore", "no session ", "no such", "has no expectations", "has no port", "has no request line", "isn't running", "not attached",
    "hasn't been started", "Stopped", "settings put back", "the session ended", "has ended", "is gone",
];

struct Row {
    /// Command-line arguments, or `tool NAME JSON`. `{dir}` is a folder of its own, `{run}` the last saved run.
    ask: &'static str,
    /// What the good answer lets it say, and a bad one doesn't.
    says: &'static str,
    /// Fields that this rests on: the end of the request, and where in its answer. With `?`, null is an answer too; with `[]`, an empty list isn't; with `*`, whatever is there is.
    rests: &'static [(&'static str, &'static str)],
    /// Spoil only the request that ends so. Else each one in turn.
    about: &'static str,
    /// It does what it can without the answer, so it needn't fail: `doctor`, and `--follow`, which tries again.
    goes_on: bool,
    /// The answer, where getting a real one takes a server behind zesty.
    given: &'static str,
    /// Only to get to the next row: not asked again.
    step: bool,
}

const ROW: Row = Row { ask: "", says: "", rests: &[], about: "", goes_on: false, given: "", step: false };

const fn row(ask: &'static str) -> Row {
    Row { ask, ..ROW }
}

const fn step(ask: &'static str) -> Row {
    Row { ask, step: true, ..ROW }
}

const KEPT: &str = r#"{"host":"api.example.test","method":"GET","path":"/v1/bills","status":200,"body":{"bills":[]},"redacted":[]}"#;
const CHANGED: &str = r#"{"how":"next_answer","rule":{"id":"from-flow-1","match":{"host":"api.example.test"}}}"#;

/// Neither asks a daemon anything by itself: one is it, the other's tools are here one by one.
const APART: &[&str] = &["serve", "mcp"];

/// In this order, with one zesty that was started before and knows nothing yet.
const ROWS: &[Row] = &[
    Row { says: "nothing yet", rests: &[("/v1/health", "/version"), ("/v1/health", "/proxy"), ("/default", "/targets"), ("/v1/sessions", "/sessions"), ("/v1/sessions", "/sessions[]"), ("/v1/sessions", "/sessions/0/hosts")], ..row("start") },
    row("agents read-answers on"), // or the tools below have no answer to read
    Row { says: "nothing is armed", rests: &[("/default", "/rules")], ..row("rules armed") },
    Row { says: "rules: 0", rests: &[("/default", "/rules")], ..row("tool rule_list {}") },
    Row { says: "has no expectations", rests: &[("/verify", "/expectations")], ..row("verify") },
    Row { says: "expectations: 0", rests: &[("/verify", "/expectations")], ..row("tool verify {}") },
    Row { says: "no such request", rests: &[("/flows?limit=50", "/flows")], ..row("flows") },
    Row { says: "flows: 0", rests: &[("/flows?limit=20&path=/%2A%2A", "/flows"), ("/flows?limit=1000", "/flows")], ..row("tool flows_list {}") },
    row("status"),
    // Each part of it that isn't known stands under `not_known`, and the rest all the same.
    Row { goes_on: true, ..row("tool status {}") },
    row("summary"),
    row("mark"),
    row("tool flow_mark {}"),
    row("tool ca_info {}"),
    row("capture on"),
    row("capture off"),
    row(r#"tool capture_set {"on":false}"#),
    row("har"),
    row("har --out {dir}/a.har"),
    row(r#"tool har_export {"path":"{dir}/b.har"}"#),
    row("read api.example.test"),
    row("read api.example.test --stop --anyway"),
    // A session with a rule, a check that passes and a request.
    Row { rests: &[("/v1/sessions", "/name")], ..row("session new lane --port 0 --rules {dir}/rules.yaml") },
    Row { says: "current: default", rests: &[("/v1/sessions", "/sessions")], ..row("tool session_list {}") },
    row("session list"),
    Row { rests: &[("/v1/sessions", "/sessions")], ..row("session list --news x") },
    Row { rests: &[("/verify", "/expectations"), ("/verify", "/passed")], ..row("--session lane verify") },
    step("request"),
    row("--session lane flow 1"),
    Row { says: "curl", rests: &[("/flows/1", "/curl?")], ..row("--session lane flow 1 --curl") },
    Row { given: r#"{"flow":{"id":1,"outcome":"served"},"curl":null}"#, ..row(r#"tool flow_get {"flow":1}"#) },
    row("--session lane rules explain --flow 1"),
    Row { rests: &[("/wait", "/matched")], ..row("--session lane wait --path /x --timeout-ms 100") },
    Row { rests: &[("/flows/wait?path=/x&count=1&timeout_ms=100", "/flows")], ..row("--session lane wait-flow --path /x --timeout-ms 100") },
    row(r#"tool session_use {"name":"lane"}"#),
    Row { given: KEPT, rests: &[("/body", "/body*"), ("/body", "/redacted")], ..row("fixture from-flow 1 --out {dir}/kept.json") },
    Row { given: KEPT, rests: &[("/body", "/redacted")], ..row(r#"tool fixture_from_flow {"flow":1}"#) },
    Row { given: CHANGED, ..row("change 1 --status 503") },
    Row { given: CHANGED, ..row(r#"tool change_answer {"flow":1,"status":503}"#) },
    Row { given: r#"{"flow":{"id":1,"outcome":"cut"}}"#, ..row("cut 1") },
    Row { given: r#"{"flow":{"id":1,"outcome":"cut"}}"#, ..row(r#"tool websocket_cut {"flow":1}"#) },
    Row { given: "event: end\ndata: {}\n\n", says: "the session ended", goes_on: true, about: "/flows/stream", ..row("flows --follow") },
    // A bad line. This zesty serves no phone, so what a real one would say is given.
    Row { rests: &[("/network", "/line")], ..row("--session lane network") },
    Row { given: r#"{"line":"slow","left_secs":60}"#, says: "It ends by itself after 60 s", rests: &[("/network", "/line"), ("/network", "/left_secs")], ..row("--session lane network slow --for 60") },
    Row { given: r#"{"line":"off"}"#, rests: &[("/network", "/line")], ..row("--session lane network off") },
    Row { rests: &[("/network", "/line")], ..row("tool network {}") },
    // Devices, a phone and the Simulator.
    Row { rests: &[("/v1/sessions", "/sessions"), ("/v1/sessions", "/sessions/1/client")], ..row("device attach SERIAL1 --session lane") },
    row("device list"),
    row("tool devices_list {}"),
    Row { says: "running, proxy", rests: &[("/v1/health", "/proxy")], about: "/v1/health", goes_on: true, ..row("doctor") },
    Row { says: "ok    attached SERIAL1", rests: &[("/v1/sessions", "/sessions")], about: "/v1/sessions", goes_on: true, ..row("doctor") },
    Row { says: "running, proxy", rests: &[("/v1/health", "/proxy")], about: "/v1/health", goes_on: true, ..row("tool doctor {}") },
    row("device detach SERIAL1"),
    Row { rests: &[("/v1/health", "/proxy")], ..row("device attach SERIAL1") },
    // A field that zesty rightly leaves out: this session has no port.
    step("session new plain --target api.example.test"),
    Row { says: "session plain has no port of its own", rests: &[("/v1/sessions", "/sessions"), ("/v1/sessions", "/sessions/2/client")], ..row("device attach SERIAL1 --session plain") },
    step("session end plain"),
    row("wg peer add phone --endpoint 192.0.2.1"),
    row("wg peer config phone --endpoint 192.0.2.1"),
    row("wg peer list"),
    step("session new wired --peer phone --target api.example.test"),
    Row { says: "Session wired stays", rests: &[("/v1/sessions", "/sessions")], ..row("wg peer rm phone") },
    Row { says: "PAC on", rests: &[("/v1/simulator", "/service"), ("/v1/simulator", "/hosts"), ("/v1/simulator", "/proxy")], ..row("--session lane simulator attach") },
    Row { says: "settings put back", rests: &[("/v1/simulator", "/service")], ..row("simulator detach") },
    step("--session lane simulator attach"),
    Row { says: "settings put back", rests: &[("/v1/simulator", "/service")], ..row("restore") },
    // Rules, armed and undone.
    row("lint {dir}/rules.yaml"),
    row("rules explain {dir}/rules.yaml GET https://api.example.test/x"),
    row("arm {dir}/rules.yaml"),
    step("read api.example.test"),
    Row { rests: &[("/fail", "/id"), ("/fail", "/note")], ..row("fail GET /v1/bills 503 --id one") },
    Row { rests: &[("/rules/one?if_safe=1", "/now")], ..row("disarm one") },
    row("disarm --check never"),
    Row { rests: &[("/rules?if_safe=1", "/now")], ..row("disarm --all") },
    row(r#"tool rules_lint {"document":"version: 1"}"#),
    row(r#"tool scenario_arm {"document":"version: 1\ntargets: [api.example.test]"}"#),
    Row { rests: &[("/rules?behind_answers=1", "/id")], ..row(r#"tool rule_arm {"rule":{"id":"two","match":{"path":"/a"},"respond":{"status":503}}}"#) },
    Row { rests: &[("/rules/two?if_safe=1", "/now")], ..row(r#"tool rule_disarm {"id":"two"}"#) },
    Row { rests: &[("/fail", "/id")], ..row(r#"tool fail {"what":"error","status":500,"path":"/b","method":"GET"}"#) },
    Row { rests: &[("/rules?behind_answers=1", "/id")], ..row(r#"tool fault_flaky {"path":"/c","probability":0.5,"status":503}"#) },
    Row { rests: &[("/rules?behind_answers=1", "/id")], ..row(r#"tool mock_response {"path":"/d","status":503}"#) },
    Row { rests: &[("/rules?behind_answers=1", "/id")], ..row(r#"tool rewrite_response {"path":"/e","status":503}"#) },
    row(r#"tool expect_add {"expectations":[{"name":"n","match":{"path":"/f"},"count":0}]}"#),
    Row { given: r#"{"flows":[1],"matched":1,"rows":[{"id":1}]}"#, rests: &[("&timeout_ms=100", "/flows")], ..row(r#"tool wait_for_flow {"path":"/x","timeout_ms":100}"#) },
    row(r#"tool rule_disarm {"check":"n"}"#),
    Row { rests: &[("/rules?if_safe=1", "/now")], ..row("tool rule_disarm_all {}") },
    row("reset"),
    row(r#"tool show {"search":"/x"}"#),
    // Sessions that end, with a saved run and without.
    step("session new kept --save-run"),
    Row { rests: &[("run_id={run}", "/ended"), ("run_id={run}", "/flows/total"), ("run_id={run}", "/expectations"), ("run_id={run}", "/run")], ..row("session end kept --run-id {run}") },
    row("runs list"),
    row("tool runs_list {}"),
    row("runs show {run}"),
    row(r#"tool run_get {"id":"{run}"}"#),
    row("tool rules_explain {\"document\":\"version: 1\\ntargets: [api.example.test]\",\"method\":\"GET\",\"url\":\"https://api.example.test/x\"}"),
    row("runs delete {run}"),
    Row { rests: &[("/v1/sessions", "/name")], ..row(r#"tool session_create {"name":"agent"}"#) },
    row("--session agent tool session_reset {}"), // only in one that an agent made
    Row { rests: &[("/agent?if_safe=1", "/ended"), ("/agent?if_safe=1", "/flows/total"), ("/agent?if_safe=1", "/expectations")], ..row(r#"tool session_end {"name":"agent"}"#) },
    Row { rests: &[("/wired?", "/ended"), ("/wired?", "/expectations")], ..row("session end wired") },
    step("session end lane"),
    row("ca show"),
    row("agents allow-writes"),
    row("agents slow-phones"),
    row("ca export {dir}/ca.der"),
    Row { says: "Stopped", rests: &[("/v1/health", "/version"), ("/v1/health", "/started_by"), ("/v1/health", "/pid"), ("/v1/sessions", "/sessions"), ("/v1/sessions", "/sessions[]"), ("/v1/sessions", "/sessions/0/name"), ("/v1/sessions", "/sessions/0/armed")], ..row("stop") },
];

#[derive(Clone, Debug)]
enum Bad {
    Answer(u16, &'static str),
    Field(&'static str, Option<Value>),
    CutOff,
    HungUp,
    Silent,
    /// Its queue is full: nobody is let in at all.
    Full,
}

const WHOLE: &[Bad] = &[
    Bad::Answer(200, ""),
    Bad::Answer(200, "{}"),
    Bad::Answer(200, "[]"),
    Bad::Answer(200, "<html>Welcome</html>"),
    Bad::Answer(404, "<html>Not here</html>"),
    Bad::Answer(500, r#"{"detail":"broken"}"#),
    Bad::CutOff,
    Bad::HungUp,
    Bad::Silent,
];

/// A request, `GET /v1/health`, and what came back.
type Kept = Vec<(String, u16, String)>;

/// Everything that a command finds on its machine: stand-ins for the tools, the settings, a rules file.
struct Place(tempfile::TempDir);

impl Place {
    fn new() -> Self {
        let place = Self(tempfile::tempdir().unwrap());
        let bin = place.dir().join("bin");
        std::fs::create_dir_all(bin.join("adb-state")).unwrap();
        std::fs::write(bin.join("adb-state/SERIAL1"), "").unwrap();
        std::fs::create_dir_all(bin.join("state/Wi-Fi")).unwrap();
        for (name, text) in [("order", "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n"), ("location", "Automatic\n"), ("booted", r#"{"devices":{}}"#)] {
            std::fs::write(bin.join(name), text).unwrap();
        }
        for (name, text) in [("adb", include_str!("fake-adb.sh")), ("networksetup", include_str!("fake-networksetup.sh")), ("xcrun", include_str!("fake-xcrun.sh")), ("route", "#!/bin/sh\necho '  interface: en0'\n"), ("scutil", "#!/bin/sh\necho '<dictionary> {'\necho '  HTTPEnable : 0'\necho '}'\n")] {
            std::fs::write(bin.join(name), text).unwrap();
            std::fs::set_permissions(bin.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(place.dir().join("rules.yaml"), "version: 1\ntargets: [api.example.test]\nrules:\n  - { id: r, match: { path: /x }, respond: { status: 200 } }\nexpect:\n  - { name: never, match: { path: /never }, count: 0 }\n").unwrap();
        place
    }

    /// Another one just like it.
    fn copy(&self) -> Self {
        let copy = Self(tempfile::tempdir().unwrap());
        assert!(Command::new("cp").arg("-R").arg(self.dir().join(".")).arg(copy.dir()).status().unwrap().success());
        copy
    }

    fn dir(&self) -> &Path {
        self.0.path()
    }

    fn home(&self) -> PathBuf {
        self.dir().join("home")
    }

    fn command(&self, control: &str, args: &[String]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_zesty-fault-proxy"));
        c.args(args).env_clear().env("PATH", format!("{}:/usr/bin:/bin", self.dir().join("bin").display())).env("HOME", self.dir()).env("FAULT_PROXY_HOME", self.home());
        c.env("FAULT_PROXY_CONTROL", control).env("FAULT_PROXY_TEST_SAVED_MS", "0").current_dir(self.dir()).stdin(Stdio::null());
        c
    }
}

/// How it went: the exit code (for a tool 0 or 3, as a command would), all that was said. No code: it was still at it after `limit`.
struct Went {
    code: Option<i32>,
    said: String,
}

fn go(place: &Place, control: &str, ask: &str, limit: Duration, patience: &str) -> Went {
    let (session, asked) = ask.strip_prefix("--session ").and_then(|r| r.split_once(' ')).unwrap_or(("default", ask));
    let tool = asked.strip_prefix("tool ").map(|t| t.split_once(' ').unwrap());
    let args: Vec<String> = if tool.is_some() { vec!["--session".into(), session.into(), "mcp".into()] } else { ask.split(' ').map(str::to_string).collect() };
    let mut c = place.command(control, &args);
    if !patience.is_empty() {
        c.env("FAULT_PROXY_TEST_ANSWER_MS", patience);
    }
    let mut child = c.stdin(if tool.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take();
    if let (Some(to), Some((name, arguments))) = (&mut stdin, tool) {
        write!(to, "{}", messages("tools/call", json!({"name": name, "arguments": serde_json::from_str::<Value>(arguments).unwrap()}))).unwrap();
    }
    let (tell, told) = mpsc::channel();
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    let all = tell.clone();
    let errors = std::thread::spawn(move || { let mut s = String::new(); let _ = std::io::BufReader::new(err).read_to_string(&mut s); s });
    let answers = tool.is_some();
    std::thread::spawn(move || {
        use std::io::BufRead as _;
        let mut said = String::new();
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            said += &line;
            said.push('\n');
            if answers && line.contains("\"id\":2") {
                break;
            }
        }
        let _ = all.send(said);
    });
    let said = told.recv_timeout(limit);
    drop(stdin);
    if said.is_err() {
        let _ = child.kill();
    }
    let until = Instant::now() + Duration::from_secs(5);
    let code = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status.code(),
            None if Instant::now() > until => { let _ = child.kill(); }
            None => std::thread::sleep(Duration::from_millis(5)),
        }
    };
    let out = said.unwrap_or_default();
    let code = if answers {
        let answer: Value = out.lines().find(|l| l.contains("\"id\":2")).map_or(Value::Null, |l| serde_json::from_str(l).unwrap());
        if answer.is_null() { None } else { Some(if answer["error"].is_object() || answer["result"]["isError"] == true { 3 } else { 0 }) }
    } else {
        code
    };
    Went { code, said: out + &errors.join().unwrap() }
}

fn messages(method: &str, params: Value) -> String {
    let hello = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}});
    format!("{hello}\n{}\n{}\n", json!({"jsonrpc": "2.0", "method": "notifications/initialized"}), json!({"jsonrpc": "2.0", "id": 2, "method": method, "params": params}))
}

/// Answers each request with what `reply` gives for it. None: hangs up.
fn stand_in(reply: impl Fn(&str, &[u8]) -> Option<Vec<u8>> + Send + Sync + 'static) -> String {
    let there = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = there.local_addr().unwrap().to_string();
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for mut sock in there.incoming().map_while(Result::ok) {
            let reply = reply.clone();
            std::thread::spawn(move || {
                let (mut raw, mut piece) = (Vec::new(), [0; 4096]);
                let whole = |raw: &[u8]| {
                    let head = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
                    let length = String::from_utf8_lossy(&raw[..head]).lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").and_then(|n| n.parse::<usize>().ok())).unwrap_or(0);
                    Some(raw.len() >= head + 4 + length)
                };
                while whole(&raw) != Some(true) {
                    match sock.read(&mut piece) {
                        Ok(n @ 1..) => raw.extend_from_slice(&piece[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&raw).lines().next().unwrap().rsplit_once(' ').unwrap().0.to_string();
                if let Some(answer) = reply(&line, &raw) {
                    let _ = sock.write_all(&answer);
                }
            });
        }
    });
    address
}

fn answer(status: u16, body: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

/// The good answer with one field spoiled.
fn spoiled(body: &str, field: &str, by: Option<&Value>) -> String {
    let mut v: Value = serde_json::from_str(body).unwrap();
    let (parent, key) = field.rsplit_once('/').unwrap();
    let parent = v.pointer_mut(parent).unwrap_or_else(|| panic!("no {field} in {body}")).as_object_mut().unwrap();
    let was = parent.get_mut(key).unwrap_or_else(|| panic!("no {field} in {body}"));
    match by {
        // An object that lacks what is asked for may be right.
        Some(by) => *was = if was.is_object() { json!(true) } else { by.clone() },
        None => drop(parent.shift_remove(key)),
    }
    v.to_string()
}

/// Asks again, in a place like `place` was: the answers are those in `kept`, but for `bad` to the request `at`.
fn again(place: &Place, ask: &str, kept: &Kept, bad: Option<(&str, &Bad)>, full: &str, (real, pid): (&str, u64)) -> Went {
    let place = place.copy();
    let ask = ask.replace("{dir}", place.dir().to_str().unwrap());
    let silent = matches!(bad, Some((_, Bad::Silent | Bad::Full)));
    let own = Arc::new(std::sync::OnceLock::<(String, u32)>::new());
    let (kept, spoil) = (kept.clone(), bad.map(|(at, bad)| (at.to_string(), bad.clone())));
    let (me, was) = (own.clone(), (real.to_string(), format!("\"pid\":{pid}")));
    let address = if matches!(bad, Some((_, Bad::Full))) { full.to_string() } else {
        stand_in(move |line, _| {
            let (address, pid) = me.wait();
            let Some((_, status, body)) = kept.iter().rfind(|k| k.0 == line) else { return Some(answer(404, r#"{"detail":"not asked before"}"#)) };
            let body = body.replace(&was.0, address).replace(&was.1, &format!("\"pid\":{pid}"));
            match spoil.as_ref().filter(|(at, _)| at == line).map(|(_, bad)| bad) {
                None => Some(answer(*status, &body)),
                Some(Bad::Answer(status, body)) => Some(answer(*status, body)),
                Some(Bad::Field(field, by)) => Some(answer(*status, &spoiled(&body, field, by.as_ref()))),
                Some(Bad::CutOff) => Some(answer(*status, &body)).map(|a| a[..a.len() - body.len().div_ceil(2)].to_vec()),
                Some(Bad::HungUp) => None,
                Some(Bad::Silent | Bad::Full) => { std::thread::sleep(Duration::from_secs(60)); None }
            }
        })
    };
    // A route is held by the daemon that set it.
    let journal = place.home().join("simulator-journal.json");
    let _held = journal.exists().then(|| {
        std::fs::write(&journal, std::fs::read_to_string(&journal).unwrap().replace(real, &address)).unwrap();
        let lock = std::fs::File::create(place.home().join("simulator.lock")).unwrap();
        lock.lock().unwrap();
        lock
    });
    if ask != "stop" {
        own.set((address.clone(), 1)).unwrap();
        return go(&place, &address, &ask, Duration::from_secs(if ask.ends_with("--follow") { 3 } else { 20 }), if silent { "1500" } else { "" });
    }
    // What it would end: it waits for a line that never comes, under the command line that `start` gives.
    let mut daemon: Child = Command::new("/bin/sh").args(["-c", "read x", "zesty", "serve", "--background", "--control-port", address.rsplit(':').next().unwrap()]).stdin(Stdio::piped()).spawn().unwrap();
    own.set((address.clone(), daemon.id())).unwrap();
    let (done, over) = mpsc::channel::<()>();
    let collected = std::thread::spawn(move || loop {
        if daemon.try_wait().unwrap().is_some() {
            return true;
        }
        if over.recv_timeout(Duration::from_millis(5)) != Err(mpsc::RecvTimeoutError::Timeout) {
            // It may have ended since the last look: `stop` waits for that, not for this one.
            let ended = daemon.try_wait().unwrap().is_some();
            daemon.kill().unwrap();
            daemon.wait().unwrap();
            return ended;
        }
    });
    let went = go(&place, &address, &ask, Duration::from_secs(20), if silent { "1500" } else { "" });
    drop(done);
    assert_eq!(collected.join().unwrap(), went.said.contains("Stopped"), "{ask}, {bad:?}: it ended the process, or says so and didn't: {}", went.said);
    went
}

/// Every command that `--help` names, down to the last.
fn commands(place: &Place, above: &[String]) -> BTreeSet<String> {
    let said = place.command("127.0.0.1:1", &[above, &["--help".into()]].concat()).output().unwrap().stdout;
    let said = String::from_utf8(said).unwrap();
    let Some((_, below)) = said.split_once("\nCommands:\n") else { return [above.join(" ")].into() };
    let names = below.lines().take_while(|l| !l.is_empty()).filter_map(|l| l.strip_prefix("  ")?.split(' ').next()).filter(|n| !n.is_empty() && *n != "help");
    names.flat_map(|n| commands(place, &[above, &[n.to_string()]].concat())).collect()
}

/// Every tool, and whether it says that it only looks.
fn tools(place: &Place) -> std::collections::BTreeMap<String, bool> {
    let mut child = place.command("127.0.0.1:1", &["mcp".into()]).env("FAULT_PROXY_SECRET", "x").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let mut to = child.stdin.take().unwrap();
    write!(to, "{}", messages("tools/list", json!({}))).unwrap();
    let line = std::io::BufRead::lines(std::io::BufReader::new(child.stdout.take().unwrap())).map_while(Result::ok).find(|l| l.contains("\"id\":2")).unwrap();
    drop(to);
    child.wait().unwrap();
    serde_json::from_str::<Value>(&line).unwrap()["result"]["tools"].as_array().unwrap().iter().map(|t| (format!("tool {}", t["name"].as_str().unwrap()), t["annotations"]["readOnlyHint"] == true)).collect()
}

/// A listener whose queue is full, and what fills it.
fn full() -> (String, tokio::runtime::Runtime) {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
    let address = rt.block_on(async {
        let there = tokio::net::TcpSocket::new_v4().unwrap();
        there.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let there = there.listen(1).unwrap(); // and never accepts
        let at = there.local_addr().unwrap();
        let fill: Vec<_> = (0..20).map(|_| tokio::spawn(async move { let sock = tokio::net::TcpStream::connect(at).await; std::future::pending::<()>().await; drop(sock) })).collect();
        tokio::spawn(async move { let _there = there; std::future::pending::<()>().await });
        // Full once one more gets no answer.
        while tokio::time::timeout(Duration::from_millis(300), tokio::net::TcpStream::connect(at)).await.is_ok() {}
        assert!(fill.iter().all(|f| !f.is_finished()));
        at.to_string()
    });
    (address, rt)
}

#[test]
fn a_bad_answer_is_never_taken_for_none_stopped_or_all_well() {
    let place = Place::new();
    let all: BTreeSet<String> = commands(&place, &[]).into_iter().chain(tools(&place).into_keys()).collect();
    let named = |command: &str| APART.contains(&command) || ROWS.iter().any(|r| r.ask.trim_start_matches("--session lane ").trim_start_matches("--session agent ").strip_prefix(command).is_some_and(|rest| rest.is_empty() || rest.starts_with(' ')));
    let missing: Vec<_> = all.iter().filter(|c| !named(c)).collect();
    assert!(missing.is_empty(), "not in ROWS, so nobody knows what they make of a bad answer: {missing:?}");

    // One zesty for all, behind a stand-in that passes everything on and keeps it.
    let free = format!("127.0.0.1:{}", common::free_port());
    let started = place.command(&free, &["start".into(), "--port".into(), "0".into()]).output().unwrap();
    assert!(started.status.success(), "{started:?}");
    let _zesty = Zesty(&place, free.clone());
    let kept = Arc::new(Mutex::new((Kept::new(), "")));
    let (keep, real) = (kept.clone(), free.clone());
    let front = stand_in(move |line, raw| {
        let given = keep.lock().unwrap().1;
        let (status, body) = if given.is_empty() || line.ends_with("/v1/health") {
            let mut sock = TcpStream::connect(&real).unwrap();
            sock.write_all(raw).unwrap();
            let mut said = String::new();
            sock.read_to_string(&mut said).unwrap();
            let (head, body) = said.split_once("\r\n\r\n").unwrap();
            assert!(!head.to_ascii_lowercase().contains("chunked"), "{head}");
            (head.split(' ').nth(1).unwrap().parse().unwrap(), body.to_string())
        } else {
            (200, given.to_string())
        };
        let answer = answer(status, &body);
        keep.lock().unwrap().0.push((line.to_string(), status, body));
        Some(answer)
    });
    let pid = {
        let went = go(&place, &front, "status", Duration::from_secs(20), "");
        serde_json::from_str::<Value>(&went.said).unwrap()["health"]["pid"].as_u64().unwrap()
    };
    let (full, _filled) = full();
    let (mut run, mut port) = (String::new(), Value::Null);
    let looking = tools(&place);
    let mut asked = Vec::new();
    for row in ROWS {
        if row.ask == "request" {
            let went = Command::new("curl").arg("--cacert").arg(place.home().join("ca.pem")).args(["-sS", "-m", "10", "--noproxy", "", "--proxy", &format!("http://127.0.0.1:{port}"), "https://api.example.test/x"]).output().unwrap();
            assert!(went.status.success(), "{went:?}");
            continue;
        }
        let ask = row.ask.replace("{run}", &run);
        *kept.lock().unwrap() = (Kept::new(), row.given);
        // As it is before, for those that ask again.
        let before = place.copy();
        // `stop` ends only what was started at the address it asks. `doctor` asks the same two questions, by way of the stand-in.
        let stop = ask == "stop";
        if stop {
            go(&place, &front, "doctor", Duration::from_secs(20), "");
        }
        let went = go(&place, if stop { &free } else { &front }, &ask.replace("{dir}", place.dir().to_str().unwrap()), Duration::from_secs(20), "");
        let mut answers = kept.lock().unwrap().0.clone();
        answers.retain(|a| !stop || !a.0.ends_with("/v1/devices"));
        assert!(went.said.contains(row.says) && (went.code == Some(0) || !row.says.is_empty()), "{ask}: with good answers: {:?} {}\n{answers:?}", went.code, went.said);
        // What only looks sends no `agent=1`, so it may ask for nothing that takes anything away; all the others say whose they are.
        if let Some(looks) = ask.find("tool ").and_then(|at| ask[at..].split(' ').nth(1)).and_then(|name| looking.get(&format!("tool {name}"))) {
            for (line, ..) in answers.iter().filter(|a| !a.0.starts_with("GET ")) {
                let path = line.split('?').next().unwrap();
                let fine = if *looks { path.starts_with("POST ") && ["/mark", "/verify", "/wait", "/lint"].iter().any(|end| path.ends_with(end)) } else { line.ends_with("agent=1") };
                assert!(fine, "{ask}, which {}, asks for {line}", if *looks { "only looks" } else { "changes something" });
            }
        }
        for v in answers.iter().filter_map(|a| serde_json::from_str::<Value>(&a.2).ok()) {
            if let Some(id) = v["run_id"].as_str() { run = id.into() }
            if v["port"].is_u64() { port = v["port"].clone() }
        }
        if !row.step && !answers.is_empty() {
            asked.push((row, ask, before, answers, went));
        }
    }

    let mut trials: Vec<(usize, Option<(String, Bad)>)> = Vec::new();
    for (i, (row, _, _, answers, _)) in asked.iter().enumerate() {
        trials.push((i, None));
        let lines: BTreeSet<&String> = answers.iter().map(|a| &a.0).filter(|l| l.ends_with(row.about)).collect();
        trials.extend(lines.iter().flat_map(|line| WHOLE.iter().map(move |bad| (i, Some((line.to_string(), bad.clone()))))));
        trials.push((i, Some((String::new(), Bad::Full))));
        for (end, field) in row.rests {
            let end = end.replace("{run}", &run);
            let line = lines.iter().find(|l| l.strip_suffix("agent=1").map_or(l.as_str(), |l| &l[..l.len() - 1]).ends_with(&end)).unwrap_or_else(|| panic!("{}: nothing asked for {end}: {lines:?}", row.ask));
            if let Some(name) = field.strip_suffix('*') {
                trials.push((i, Some((line.to_string(), Bad::Field(name, None)))));
                continue;
            }
            let (name, more) = match (field.strip_suffix('?'), field.strip_suffix("[]")) {
                (Some(name), _) => (name, None),
                (_, Some(name)) => (name, Some(json!([]))),
                _ => (*field, Some(Value::Null)),
            };
            let field: &'static str = name;
            let ways = [None, Some(json!({"odd": 1}))].into_iter().chain(more.map(Some));
            trials.extend(ways.map(|by| (i, Some((line.to_string(), Bad::Field(field, by))))));
        }
    }
    let wrong = Mutex::new(Vec::new());
    let one = |(i, bad): &(usize, Option<(String, Bad)>)| {
        let (row, ask, before, answers, good) = &asked[*i];
        let went = again(before, ask, answers, bad.as_ref().map(|(at, bad)| (at.as_str(), bad)), &full, (&free, pid));
        let fine = match bad {
            None => went.code == good.code && went.said.contains(row.says),
            Some(_) => {
                let failed = went.code == Some(3) || row.goes_on;
                failed && (row.says.is_empty() || !went.said.contains(row.says)) && NEVER.iter().all(|n| !went.said.contains(n))
            }
        };
        if !fine {
            wrong.lock().unwrap().push(format!("{ask}\n    {bad:?}\n    exit {:?}: {}", went.code, went.said.trim().replace('\n', "\n    ")));
        }
    };
    let (waiting, quick): (Vec<_>, Vec<_>) = trials.iter().partition(|(_, bad)| matches!(bad, Some((_, Bad::Silent | Bad::Full))));
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for (list, workers) in [(&waiting, 48), (&quick, 8)] {
            let next = if workers == 8 { &next } else { &*Box::leak(Box::new(std::sync::atomic::AtomicUsize::new(0))) };
            for _ in 0..workers {
                s.spawn(|| while let Some(trial) = list.get(next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) { one(trial) });
            }
        }
    });
    let wrong = wrong.into_inner().unwrap();
    assert!(wrong.is_empty(), "{} of {} went wrong:\n\n{}", wrong.len(), trials.len(), wrong.join("\n\n"));
}

/// The same rule for what `doctor` asks this machine: a look that fails is neither "off", "no proxy" nor "bypassed".
#[test]
fn doctor_says_what_it_could_not_look_at() {
    let place = Place::new();
    let control = format!("127.0.0.1:{}", common::free_port());
    let run = |args: &str| place.command(&control, &args.split(' ').map(str::to_string).collect::<Vec<_>>()).output().unwrap();
    let _zesty = Zesty(&place, control.clone());
    for args in ["start --port 0", "session new lane --port 0 --target api.example.test", "device attach SERIAL1 --session lane", "--session lane simulator attach"] {
        let out = run(args);
        assert!(out.status.success(), "{args}: {out:?}");
    }
    // Its tools from `bin`, everything else as the daemon has it.
    let doctor = |bin: &Path| {
        let mut c = place.command(&control, &["doctor".into(), "--json".into()]);
        c.env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env("FAULT_PROXY_TEST_ADB_MS", "1000").env("FAULT_PROXY_TEST_NETWORKSETUP_MS", "1000");
        let out = c.output().unwrap();
        (out.status.code(), serde_json::from_slice::<Value>(&out.stdout).unwrap()["checks"].as_array().unwrap().clone())
    };
    let (code, all) = doctor(&place.dir().join("bin"));
    assert!(code == Some(0) && all.iter().all(|c| c.get("unknown").is_none()), "with every tool there: {code:?} {all:?}");
    let mac = if cfg!(target_os = "macos") { &[("scutil", "mac_proxy")][..] } else { &[] };
    for (tool, kind) in [("adb", "attached_device"), ("adb", "android_proxy"), ("networksetup", "simulator_route"), ("route", "simulator_route"), ("xcrun", "simulator_http3")].iter().chain(mac) {
        for way in ["exit 1", "echo hello", "sleep 30"] {
            let without = place.copy();
            let bin = without.dir().join("bin");
            std::fs::write(bin.join(tool), format!("#!/bin/sh\n{way}\n")).unwrap();
            let (code, all) = doctor(&bin);
            let about: Vec<&Value> = all.iter().filter(|c| c["kind"] == *kind).collect();
            // `adb` that says hello has said how a port is carried: not by what we asked for.
            let told = (kind, way) == (&"attached_device", "echo hello") || !about.is_empty() && about.iter().all(|c| c["unknown"] == true);
            assert!(code == Some(3) && told, "{tool}, {way}: {code:?} {about:?}");
        }
    }
    // A zesty that is frozen doesn't hold up everything else that there is to say.
    let frozen = stand_in(|_, _| { std::thread::sleep(Duration::from_secs(120)); None });
    let went = go(&place, &frozen, "doctor", Duration::from_secs(30), "");
    assert!(went.code == Some(1) && went.said.contains("it gave no answer in 5 s"), "{:?} {}", went.code, went.said);
}

/// Ends the zesty that the test started, also when it fails.
struct Zesty<'a>(&'a Place, String);

impl Drop for Zesty<'_> {
    fn drop(&mut self) {
        let _ = self.0.command(&self.1, &["stop".into(), "--anyway".into()]).output();
    }
}
