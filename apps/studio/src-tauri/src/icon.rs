//! The icon in the menu bar: what is so now, while another app is in front. It is never calm when it can't tell.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Error, ErrorKind};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fault_proxy::client::Client;
use fault_proxy::rules::host_matches;
use fault_proxy::simulator;
use serde_json::{Value, json};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager as _, Wry};

use crate::last::{Last, hung_up, say};
use crate::lines::{Fault, Line, Now, Press, Zesty, is_agent, lines};
use crate::picture::{Happens, Picture};
use crate::settings::{PLAIN, Settings};
use crate::worn::Worn;
use crate::{BadLine, Faults, Problem, Read, begin};

/// Managed once the icon is there: without it an app with no window could not be reached.
pub struct There;

#[derive(Default)]
struct Icon {
    seen: Mutex<Seen>,
    /// The menu has to be drawn again: macOS turns a check mark at a press by itself, whatever came of it.
    stale: AtomicBool,
    /// An agent changed something since the menu was opened or the window was in front.
    agent: AtomicBool,
    /// The window is in front.
    front: AtomicBool,
    menus: Mutex<Menus<Menu<Wry>>>,
    /// What it shows now, and why. The window's line shows the same, so there is one place that decides.
    now: Mutex<Option<(Shows, String)>>,
}

/// The menu as it is now, and the one that was opened last: a menu that nobody holds any more closes at once, under the person's finger.
struct Menus<M> {
    now: Option<M>,
    opened: Option<M>,
}

impl<M> Default for Menus<M> {
    fn default() -> Self {
        Self { now: None, opened: None }
    }
}

/// The menu is being opened. The one opened before has closed: there is only one at a time.
fn opens<M: Clone>(menus: &Mutex<Menus<M>>) {
    let mut menus = menus.lock().unwrap_or_else(PoisonError::into_inner);
    menus.opened = menus.now.clone();
}

/// `give` the menu bar a new menu if its lines have changed. `was`: those that it has taken, so that what it hasn't is tried again.
fn renew<M>(menus: &Mutex<Menus<M>>, was: &mut Option<Vec<Line>>, lines: Vec<Line>, give: impl FnOnce(&[Line]) -> Option<M>) {
    if was.as_ref() == Some(&lines) {
        return;
    }
    // Not under the lock: it waits for the thread on which the menu is opened.
    let new = give(&lines);
    *was = new.is_some().then_some(lines);
    if new.is_some() {
        menus.lock().unwrap_or_else(PoisonError::into_inner).now = new;
    }
}

impl Icon {
    fn seen(&self) -> MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> MutexGuard<'_, Option<(Shows, String)>> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the icon shows, for the line in the window. None: it hasn't looked yet, or there is no icon.
#[tauri::command]
pub fn look(app: tauri::AppHandle) -> Option<Value> {
    let icon = app.try_state::<Icon>()?;
    icon.now().as_ref().map(|(shows, words)| json!({"shows": shows.name(), "words": words}))
}

/// The window came to the front, or left it.
pub fn front(app: &tauri::AppHandle, is: bool) {
    if let Some(icon) = app.try_state::<Icon>() {
        icon.front.store(is, Ordering::Relaxed);
    }
}

/// The window in front, and `then` in its page.
pub fn open(app: &tauri::AppHandle, then: &str) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show().and(window.unminimize()).and(window.set_focus());
        if !then.is_empty() {
            let _ = window.eval(then);
        }
    }
}

/// The sheet in which each thing can be asked first (Now.svelte).
const SHEET: &str = "{ const s = document.getElementById('zesty-now'); if (s && !s.matches(':popover-open')) s.showPopover(); }";
const ADDRESS: &str = "document.querySelector('#zesty-now form input')?.focus();";

/// A line of the menu was pressed. Whether it was one of this menu.
pub fn pressed(app: &tauri::AppHandle, id: &str) -> bool {
    let Some(press) = Press::of(id) else { return false };
    match press {
        Press::Show => open(app, ""),
        Press::Flow { session, started, flow } => {
            app.state::<Settings>().show(session, started, flow);
            open(app, "");
        }
        Press::Sheet => open(app, SHEET),
        Press::Address => open(app, &format!("{SHEET} {ADDRESS}")),
        Press::Leave => app.state::<Icon>().seen().lost.clear(),
        Press::Set(id) => {
            let settings = app.state::<Settings>();
            if let Some(on) = settings.list().iter().find(|s| s.id == id).and_then(|s| s.on) {
                settings.set(id, !on);
            }
            app.state::<Icon>().stale.store(true, Ordering::Relaxed);
        }
        Press::Start | Press::Again | Press::Undo { .. } | Press::EndLine { .. } | Press::AgentsOff(_) => {
            let (app, id) = (app.clone(), id.to_string());
            tauri::async_runtime::spawn(async move {
                // Whatever isn't plainly done is asked, or told, in the window.
                if let Some(press) = Press::of(&id)
                    && let Some(then) = act(&app, press).await
                {
                    open(&app, &then);
                }
            });
        }
    }
    true
}

/// For the page (App.svelte): what came of a press here, as its own button has it for a start.
fn began(got: &begin::Pressed) -> String {
    format!("window.dispatchEvent(new CustomEvent('zesty-began', {{ detail: {} }}));", json!(got))
}

/// None: it is done, with nothing left to say. Else what the window has to do.
async fn act(app: &tauri::AppHandle, press: Press<'_>) -> Option<String> {
    let sheet = |done: bool| (!done).then(|| SHEET.to_string());
    let client = crate::client();
    match press {
        Press::Start => {
            let hosts = { let icon = app.state::<Icon>(); let seen = icon.seen(); seen.read.union(&seen.lost).cloned().collect() };
            let got = begin::start(hosts).await;
            (got != begin::Pressed::Done { said: String::new() }).then(|| began(&got))
        }
        Press::Again => {
            let lost = app.state::<Icon>().seen().lost.clone();
            let mut done = true;
            for host in lost {
                done &= matches!(crate::read_in(&client, "default", &host, false, None).await, Ok(Read::Done { .. }));
            }
            sheet(done)
        }
        Press::Undo { session, arm, rule } => {
            let faults = app.state::<Faults>();
            let own = faults.at(&client).iter().any(|e| e.session == session && e.id == rule && e.arm == arm);
            let stays = if own { crate::undo_in(&client, &faults, rule, false).await } else { crate::disarm_in(&client, session, rule, arm, false).await };
            sheet(matches!(stays, Ok(None) | Err(Problem::Ended)))
        }
        // One that isn't over yet stands in the menu as ending.
        Press::EndLine { session, id } => sheet(crate::end_line_in(&client, session, id).await.is_ok()),
        Press::AgentsOff(id) => {
            let why = crate::let_agents_in(&client, id, false).await.unwrap_or_else(|_| "zesty didn’t answer, so agents may still be allowed what you switched off. Look under “Running”.".into());
            // macOS has taken the check mark away by itself: the menu is made anew, as zesty says it is.
            app.state::<Icon>().stale.store(true, Ordering::Relaxed);
            (!why.is_empty()).then(|| began(&begin::Pressed::Done { said: why }))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Shows {
    Calm,
    /// How many faults and bad lines, in every session, whoever they are from.
    Armed(u64),
    /// Anybody on the network can use it. So many faults and bad lines there are.
    Open(u64),
    /// Nothing listens at zesty's address.
    Off,
    /// Nobody can say, nothing is read, or a host isn't any more: a write may be real.
    Unknown,
}

impl Shows {
    fn name(self) -> &'static str {
        match self {
            Self::Calm => "calm",
            Self::Armed(_) => "armed",
            Self::Open(_) => "open",
            Self::Off => "off",
            Self::Unknown => "unknown",
        }
    }
}

/// What was read, to know what a restart lost. Whether a host is read is asked each time, never taken from here.
#[derive(Default)]
struct Seen {
    /// The zesty that all this is of.
    at: Option<SocketAddr>,
    /// When the session `default` began: it lives as long as zesty, or until a reset, which loses no host.
    began: Option<u64>,
    read: BTreeSet<String>,
    lost: BTreeSet<String>,
    /// What the sessions of phones read. When one of them ends, its phone goes on in `default`; one with a port takes its
    /// way in along, and one that only the header names is ended by its own test.
    phones: BTreeMap<String, Vec<String>>,
}

impl Seen {
    /// The app may turn to another zesty, which never read what this one did.
    fn turn_to(&mut self, at: SocketAddr) {
        if self.at != Some(at) {
            *self = Self { at: Some(at), ..Self::default() };
        }
    }

    /// What the icon shows for what `ask` got, and the same in words. `route`: the Simulator is still sent to zesty.
    fn look(&mut self, got: &Result<Value, Shows>, route: bool) -> (Shows, String) {
        if *got == Err(Shows::Off) {
            return if route { (Shows::Unknown, "zesty isn’t running, and the Simulator goes straight to the real API".into()) } else { (Shows::Off, "zesty isn’t running".into()) };
        }
        let Some((sessions, proxy)) = got.as_ref().ok().and_then(|v| Some((v["sessions"].as_array()?, v["proxy"].as_str()?.parse::<SocketAddr>().ok()?))) else { return (Shows::Unknown, "zesty can’t be asked: writes may be real".into()) };
        let Some(hosts) = sessions.iter().map(|s| s["hosts"].as_array()).collect::<Option<Vec<_>>>() else {
            return (Shows::Unknown, "This zesty is too old to say what it reads".into());
        };
        let now: BTreeSet<String> = hosts.into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect();
        let began = sessions.iter().find(|s| s["name"] == "default").and_then(|s| s["started_ms"].as_u64());
        // In the same life of zesty somebody took the host away, and was told what that means.
        if self.began.is_some() && self.began != began {
            self.lost.append(&mut self.read);
        }
        let phones: BTreeMap<String, Vec<String>> = sessions
            .iter()
            .filter(|s| s["client"]["wireguard_peer"].is_string() || s["client"]["source"].is_string())
            .filter_map(|s| Some((s["name"].as_str()?.to_string(), s["hosts"].as_array()?.iter().filter_map(Value::as_str).map(str::to_string).collect())))
            .collect();
        let before = std::mem::replace(&mut self.phones, phones);
        self.lost.extend(before.into_iter().filter(|(name, _)| !self.phones.contains_key(name)).flat_map(|(_, hosts)| hosts));
        self.lost.retain(|host| !now.iter().any(|read| host_matches(read, host)));
        (self.began, self.read) = (began, now);
        if let Some(host) = self.lost.first() {
            let more = match self.lost.len() - 1 {
                0 => String::new(),
                n => format!(" and {n} more"),
            };
            return (Shows::Unknown, format!("zesty doesn’t read {host}{more} any more: writes may be real"));
        }
        let open = !proxy.ip().is_loopback();
        if self.read.is_empty() {
            return (Shows::Unknown, format!("{}zesty reads nothing yet: what gets through is real", if open { "Anybody on this network can use it, and " } else { "" }));
        }
        let Some(armed) = sessions.iter().map(|s| s["armed"].as_u64()).sum::<Option<u64>>() else { return (Shows::Unknown, "zesty didn’t say what is armed".into()) };
        let lines = got.as_ref().ok().and_then(|v| v["bad_lines"].as_array()).map_or(0, |all| all.len() as u64);
        let faults = if armed == 1 { "1 fault is armed".into() } else { format!("{armed} faults are armed") };
        let phones = if lines == 1 { "a phone’s line is bad on purpose".into() } else { format!("the lines of {lines} phones are bad on purpose") };
        let words = match (armed, lines) {
            (0, 0) => "Nothing is armed".into(),
            (_, 0) => faults,
            (0, _) => format!("Nothing is armed, but {phones}"),
            _ => format!("{faults}, and {phones}"),
        };
        // Both are something wrong on purpose, so they look the same. The words and the menu say which it is.
        match armed + lines {
            _ if open => (Shows::Open(armed + lines), format!("Anybody on this network can use zesty. {words}")),
            0 => (Shows::Calm, words),
            n => (Shows::Armed(n), words),
        }
    }
}

/// The version, where the proxy listens, and the sessions. None of it names a session, so asking keeps none alive.
async fn ask(client: &Client, limit: Duration) -> Result<Value, Shows> {
    let get = async |path| match tokio::time::timeout(limit, client.call("GET", path, None)).await {
        Ok(Ok((200, reply))) => Ok(reply),
        Ok(Err(e)) if e.downcast_ref::<Error>().is_some_and(|e| e.kind() == ErrorKind::ConnectionRefused) => Err(Shows::Off),
        _ => Err(Shows::Unknown),
    };
    let (health, list) = (get("/v1/health").await?, get("/v1/sessions").await?);
    Ok(json!({"version": health["version"], "proxy": health["proxy"], "bad_lines": health["bad_lines"], "agents": crate::agents_may(&health).filter(|(_, on)| *on).map(|(id, _)| id).collect::<Vec<_>>(), "sessions": list["sessions"]}))
}

/// For each question of a look: a session that hangs hides nothing that is known of another.
const LIMIT: Duration = Duration::from_secs(2);

/// What is armed in each session. A session is asked only when its rules have moved: to name it keeps it from expiring.
#[derive(Default)]
struct Armed(BTreeMap<String, (String, Vec<Fault>)>);

/// All at once, each with its own `limit`: one that hangs hides nothing of another, and if all of them hang it takes no longer.
pub(crate) async fn each<K: Send + 'static, T: Send + 'static>(limit: Duration, asks: impl IntoIterator<Item = (K, impl Future<Output = Result<T, Problem>> + Send + 'static)>) -> Vec<(K, Result<T, Problem>)> {
    let mut all = tokio::task::JoinSet::new();
    for (key, ask) in asks {
        all.spawn(async move { (key, tokio::time::timeout(limit, ask).await.unwrap_or(Err(Problem::Unsure))) });
    }
    all.join_all().await
}

impl Armed {
    /// The faults of all, and the sessions that didn't answer.
    async fn look(&mut self, client: &Client, sessions: &[Value], limit: Duration) -> (Vec<Fault>, Vec<String>) {
        let (mut silent, mut now, mut asks) = (BTreeSet::new(), BTreeMap::new(), Vec::new());
        for s in sessions.iter().filter(|s| s["armed"].as_u64().is_some_and(|n| n > 0)) {
            let Some(name) = s["name"].as_str() else { continue };
            let key = format!("{} {} {}", s["rules_rev"], s["armed"], s["started_ms"]);
            match self.0.remove(name).filter(|(was, _)| *was == key) {
                Some(known) => _ = now.insert(name.to_string(), known),
                None => {
                    let (client, session) = (client.clone(), name.to_string());
                    asks.push(((name.to_string(), key), async move { crate::armed_in(&client, &session).await }));
                }
            }
        }
        for ((name, key), got) in each(limit, asks).await {
            match got {
                Ok(rules) => {
                    let faults = rules.iter().filter_map(|rule| Fault::of(&name, rule)).collect();
                    now.insert(name, (key, faults));
                }
                Err(Problem::Ended) => {}
                Err(_) => _ = silent.insert(name),
            }
        }
        self.0 = now;
        (self.0.values().flat_map(|(_, faults)| faults).cloned().collect(), silent.into_iter().collect())
    }
}

/// The sessions that let writes through, each with what. And whether that is all: not if one didn't say, or there was no list, where at least
/// `default` would be.
fn let_through(sessions: &[Value]) -> (Vec<(String, String)>, bool) {
    let one = |s: &Value| Some((s["name"].as_str()?.to_string(), s["allow_writes"].as_array()?.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?.join(", ")));
    let said: Vec<_> = sessions.iter().filter_map(one).collect();
    let all = !sessions.is_empty() && said.len() == sessions.len();
    (said.into_iter().filter(|(_, what)| !what.is_empty()).collect(), all)
}

/// What agents have armed and let through, as they call themselves.
fn by_agents(faults: &[Fault], sessions: &[Value]) -> BTreeSet<String> {
    let through = sessions.iter().filter(|s| s["allowed_by"].as_str().is_some_and(|by| s["agent"] == true || is_agent(by))).map(|s| format!("through {} {}", s["name"], s["started_ms"]));
    faults.iter().filter_map(Fault::by_agent).chain(through).collect()
}

/// The picture for every menu bar. Each screen has one of its own, light or dark by what lies behind it and not by the system's setting, and macOS draws
/// the icon for each: so which of the two it needs is asked only then.
#[cfg(target_os = "macos")]
fn for_each_bar(picture: Picture) -> Option<objc2::rc::Retained<objc2_app_kit::NSImage>> {
    use objc2::{AnyThread as _, runtime::Bool};
    use objc2_app_kit::{NSAppearance, NSImage};
    use objc2_foundation::{NSData, NSRect, NSSize};
    let on = |dark| NSImage::initWithData(NSImage::alloc(), &NSData::from_vec(Picture { dark: Some(dark), ..picture }.png()?));
    let (light, dark) = (on(false)?, on(true)?);
    let draw = block2::RcBlock::new(move |place: NSRect| {
        let bar = NSAppearance::currentDrawingAppearance().name().to_string();
        if bar.contains("Dark") { dark.drawInRect(place) } else { light.drawInRect(place) }
        Bool::YES
    });
    let image = NSImage::imageWithSize_flipped_drawingHandler(NSSize::new(22.0, 22.0), false, &draw);
    image.setTemplate(picture.templated());
    Some(image)
}

#[cfg(target_os = "macos")]
fn hang(tray: &TrayIcon, picture: Picture) -> bool {
    let hung = tray.with_inner_tray_icon(move |tray| {
        let button = tray.ns_status_item()?.button(objc2::MainThreadMarker::new()?)?;
        button.setImage(Some(&*for_each_bar(picture)?));
        Some(())
    });
    matches!(hung, Ok(Some(())))
}

#[cfg(not(target_os = "macos"))]
fn hang(tray: &TrayIcon, picture: Picture) -> bool {
    tray.set_icon(Some(picture.drawn())).is_ok()
}

/// Whether the menu bar has taken it.
fn paint(tray: &TrayIcon, picture: Picture, words: &str) -> bool {
    let hung = hang(tray, picture);
    let title = tray.set_title(match picture.shows {
        Shows::Armed(n) | Shows::Open(n @ 1..) => Some(n.to_string()),
        Shows::Unknown => Some("?".into()),
        _ => None,
    });
    let news = picture.news();
    let words = if news.is_empty() { words.into() } else { format!("{words}. {news}") };
    hung && title.and(tray.set_tooltip(Some(words))).is_ok()
}

async fn devices(client: &Client) -> Vec<Value> {
    match crate::ask(client, "GET", "/v1/devices", None).await {
        Ok((200, v)) => v["devices"].as_array().into_iter().flatten().map(crate::place).collect(),
        _ => Vec::new(),
    }
}

/// The name of the device that has this session, else the session's own.
fn called(places: &[Value], session: &str) -> String {
    let name = places.iter().find(|p| p["session"] == session).and_then(|p| p["names"][0].as_str());
    name.unwrap_or(if session == "default" { "Everything else" } else { session }).into()
}

fn built(app: &tauri::AppHandle, lines: &[Line]) -> tauri::Result<Menu<Wry>> {
    let menu = Menu::new(app)?;
    for line in lines {
        match line {
            Line::Apart => menu.append(&PredefinedMenuItem::separator(app)?)?,
            Line::Words(words) => menu.append(&MenuItem::new(app, words, false, None::<&str>)?)?,
            Line::Press { id, text } => menu.append(&MenuItem::with_id(app, id, text, true, None::<&str>)?)?,
            Line::Switch { id, text, on } => menu.append(&CheckMenuItem::with_id(app, id, text, on.is_some(), *on == Some(true), None::<&str>)?)?,
        }
    }
    Ok(menu)
}

/// What was found out about one zesty, to ask less often.
struct Known {
    at: SocketAddr,
    armed: Armed,
    last: Last,
    /// The devices, and when they were asked for.
    places: Vec<Value>,
    placed: u64,
    turn: u8,
    happens: Happens,
}

impl Known {
    fn of(at: SocketAddr) -> Self {
        Self { at, armed: Armed::default(), last: Last::default(), places: Vec::new(), placed: 0, turn: 0, happens: Happens::new(millis()) }
    }

    /// The app may turn to another zesty, whose `default` is of other devices.
    fn turn_to(&mut self, at: SocketAddr) {
        if self.at != at {
            *self = Self::of(at);
        }
    }
}

fn millis() -> u64 {
    (crate::now() / 1000) as u64
}

/// It asks by itself, once a second: the page's clock runs slowly while its window is hidden.
pub fn show(app: &tauri::AppHandle) -> tauri::Result<()> {
    app.manage(Icon::default());
    let tray = TrayIconBuilder::with_id("zesty").icon_templated(Picture { shows: Shows::Unknown, event: None, agent: false, dark: None, plain: false, brand: [0; 3] }.drawn())
        // Any press on it opens the menu.
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button_state: MouseButtonState::Down, .. } = event {
                let icon = tray.app_handle().state::<Icon>();
                icon.agent.store(false, Ordering::Relaxed);
                opens(&icon.menus);
            }
        })
        .build(app)?;
    app.manage(There);
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        // `drawn_as` and `was`: what the menu bar has really taken. What it hasn't is tried again.
        let (mut known, mut drawn_as, mut was, mut event) = (Known::of(crate::client().addr), None, None, None);
        loop {
            let client = crate::client();
            known.turn_to(client.addr);
            let got = ask(&client, LIMIT).await;
            let route = simulator::journal(&begin::folder()).map_or(true, |j| j.is_some_and(|j| j.goes_by(client.addr)));
            let (shows, words, read, lost) = {
                let icon = app.state::<Icon>();
                let mut seen = icon.seen();
                seen.turn_to(client.addr);
                let (shows, words) = seen.look(&got, route);
                (shows, words, seen.read.iter().cloned().collect::<Vec<_>>(), seen.lost.iter().cloned().collect::<Vec<_>>())
            };
            // Before anything that a session may be slow to answer: this is what the window's line shows too.
            let now = Some((shows, words.clone()));
            app.state::<Icon>().now().clone_from(&now);
            let plain = app.state::<Settings>().list().iter().any(|s| s.id == PLAIN && s.on == Some(true));
            let brand = app.state::<Worn>().brand();
            let mut draw = |event| {
                let icon = app.state::<Icon>();
                if icon.front.load(Ordering::Relaxed) {
                    icon.agent.store(false, Ordering::Relaxed);
                }
                let picture = Picture { shows, event, agent: icon.agent.load(Ordering::Relaxed), dark: None, plain, brand };
                if drawn_as.as_ref() != Some(&(picture, words.clone())) {
                    drawn_as = paint(&tray, picture, &words).then(|| (picture, words.clone()));
                }
                picture.news()
            };
            draw(event);
            let zesty = match &got { Ok(_) => Zesty::Runs, Err(Shows::Off) => Zesty::Gone, Err(_) => Zesty::Unknown };
            let sessions = got.as_ref().ok().and_then(|v| v["sessions"].as_array()).cloned().unwrap_or_default();
            let (faults, silent) = known.armed.look(&client, &sessions, LIMIT).await;
            let did = known.last.look(&client, &sessions, LIMIT).await;
            // Who is called what, and who hung up: every fifth time is enough. How long a line stays bad, each time.
            let time = millis();
            let line = got.as_ref().is_ok_and(|v| v["bad_lines"].as_array().is_some_and(|all| !all.is_empty()));
            if zesty == Zesty::Runs && (known.turn == 0 || line) {
                (known.places, known.placed) = (tokio::time::timeout(LIMIT, devices(&client)).await.unwrap_or_default(), time);
            }
            known.turn = (known.turn + 1) % 5;
            let hung = hung_up(&known.places, known.placed);
            let bad: Vec<BadLine> = known.places.iter().filter(|_| line).filter_map(BadLine::of).collect();
            event = known.happens.event(known.last.newest(), time);
            if zesty == Zesty::Runs && known.happens.agent(by_agents(&faults, &sessions), silent.is_empty()) {
                app.state::<Icon>().agent.store(true, Ordering::Relaxed);
            }
            let news = draw(event);
            let did = say(did.as_ref(), hung.as_ref(), time, |session| called(&known.places, session));
            let (through, all_said) = let_through(&sessions);
            let may = got.as_ref().ok().cloned().unwrap_or_default();
            let agents: Vec<&str> = may["agents"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
            let version = got.ok().and_then(|v| v["version"].as_str().map(|v| format!("{v}{} ", if v.starts_with("0.") { " beta" } else { "" }))).unwrap_or_default();
            let which = format!("zesty {version}at {}", client.addr);
            let menu = lines(&Now { zesty, which: &which, words: &words, news: &news, read: &read, lost: &lost, armed: &faults, bad: &bad, last: &did, silent: &silent, settings: &app.state::<Settings>().list(), through: &through, all_said, agents: &agents });
            let icon = app.state::<Icon>();
            if icon.stale.swap(false, Ordering::Relaxed) {
                was = None;
            }
            renew(&icon.menus, &mut was, menu, |lines| built(&app, lines).and_then(|new| tray.set_menu(Some(new.clone())).map(|()| new)).ok());
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::tests::{answered, asked};

    /// One life of zesty, `began`, with these sessions: name, hosts, armed.
    fn lives(began: u64, sessions: &[(&str, &[&str], u64)]) -> Result<Value, Shows> {
        Ok(json!({"proxy": "127.0.0.1:8899", "sessions": sessions.iter().map(|(name, hosts, armed)| json!({"name": name, "started_ms": began, "hosts": hosts, "armed": armed})).collect::<Vec<_>>()}))
    }

    #[test]
    fn it_is_not_calm_when_a_session_does_not_say_what_is_armed() {
        let mut got = lives(1, &[("default", &["a.test"], 0), ("phone", &["a.test"], 0)]);
        got.as_mut().unwrap()["sessions"][1]["armed"] = Value::Null;
        assert_eq!(Seen::default().look(&got, false), (Shows::Unknown, "zesty didn’t say what is armed".into()));
    }

    #[test]
    fn it_names_the_sessions_that_let_writes_through() {
        let sessions = [json!({"name": "default", "allow_writes": []}), json!({"name": "lane", "allow_writes": ["POST /a on h.test", "PUT /b on h.test"]})];
        let lane = vec![("lane".to_string(), "POST /a on h.test, PUT /b on h.test".to_string())];
        assert_eq!(let_through(&sessions), (lane.clone(), true));
        assert_eq!(let_through(&sessions[..1]), (vec![], true));
        assert_eq!(let_through(&[sessions[1].clone(), json!({"name": "old"})]), (lane, false), "what the others said stands");
        for silent in [vec![], vec![json!({"name": "x", "allow_writes": [1]})]] {
            assert_eq!(let_through(&silent), (vec![], false), "{silent:?}");
        }
    }

    #[test]
    fn a_line_that_changes_leaves_the_open_menu_open_and_is_there_at_the_next_opening() {
        use std::sync::Arc;
        let lines = |text: &str| vec![Line::Words(text.into())];
        // As the menu bar has it: it lets go of its menu for a new one, and a menu that nobody holds closes.
        let (menus, mut was, bar) = (Mutex::new(Menus::default()), None, Mutex::new(None));
        let give = |lines: &[Line]| {
            let new = Arc::new(lines.to_vec());
            *bar.lock().unwrap() = Some(new.clone());
            Some(new)
        };
        let press = || {
            opens(&menus);
            Arc::downgrade(bar.lock().unwrap().as_ref().unwrap())
        };
        renew(&menus, &mut was, lines("nothing is armed"), give);
        let first = press();
        for text in ["a request was served", "a fault is armed", "and another"] {
            renew(&menus, &mut was, lines(text), give);
            assert_eq!(first.upgrade().as_deref(), Some(&lines("nothing is armed")), "{text}");
        }
        renew(&menus, &mut was, lines("and another"), |_| panic!("nothing changed"));
        let second = press();
        assert_eq!((first.upgrade(), second.upgrade().as_deref()), (None, Some(&lines("and another"))), "the first one is let go only now");
        renew(&menus, &mut was, lines("a third"), |_| None);
        assert!(was.is_none() && second.upgrade().is_some(), "not taken: it is tried again");
        renew(&menus, &mut was, lines("a third"), give);
        assert_eq!((second.upgrade().is_some(), press().upgrade().as_deref()), (true, Some(&lines("a third"))));
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[allow(deprecated)] // `lockFocus`: a canvas in memory, without anything on a screen
    fn each_menu_bar_gets_the_picture_that_is_seen_on_it() {
        use objc2::AnyThread as _;
        use objc2_app_kit::{NSAppearance, NSImage};
        use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
        let picture = Picture { shows: Shows::Open(0), event: None, agent: false, dark: None, plain: false, brand: [139, 209, 47] };
        let image = for_each_bar(picture).unwrap();
        // What macOS does for a bar: the one image, drawn under that bar's look.
        let drawn = |look: &str| {
            let look = NSAppearance::appearanceNamed(&NSString::from_str(look)).unwrap();
            let got = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let (image, into) = (image.clone(), got.clone());
            look.performAsCurrentDrawingAppearance(&block2::RcBlock::new(move || {
                let (all, canvas) = (NSSize::new(22.0, 22.0), NSImage::initWithSize(NSImage::alloc(), NSSize::new(22.0, 22.0)));
                canvas.lockFocus();
                image.drawInRect(NSRect::new(NSPoint::new(0.0, 0.0), all));
                canvas.unlockFocus();
                *into.borrow_mut() = canvas.TIFFRepresentation().unwrap().to_vec();
            }));
            got.take()
        };
        let (light, dark) = (drawn("NSAppearanceNameAqua"), drawn("NSAppearanceNameDarkAqua"));
        assert!(light != dark, "one image, two bars");
        assert_eq!((drawn("NSAppearanceNameVibrantLight"), drawn("NSAppearanceNameVibrantDark")), (light.clone(), dark.clone()), "the names that a bar has");
        assert_eq!(drawn("NSAppearanceNameAqua"), light, "asked anew each time");
        assert!(!image.isTemplate() && for_each_bar(Picture { shows: Shows::Unknown, ..picture }).unwrap().isTemplate(), "what macOS colours by itself");
    }

    #[test]
    fn it_knows_what_agents_did_from_what_people_and_scripts_did() {
        let rule = |arm: u64, by: Value| Fault::of("default", &json!({"id": "r", "arm": arm, "by": by})).unwrap();
        let faults = [rule(1, json!("claude-code")), rule(2, json!("command line")), rule(3, json!(crate::NAME)), rule(4, json!("npm")), rule(5, json!("rules file")), rule(6, Value::Null)];
        let sessions = [json!({"name": "lane", "started_ms": 7, "allowed_by": "codex"}), json!({"name": "mine", "started_ms": 8, "allowed_by": "command line"}), json!({"name": "default"})];
        assert_eq!(by_agents(&faults, &sessions).into_iter().collect::<Vec<_>>(), ["armed 1", "through \"lane\" 7"]);
        // zesty's own mark counts whatever the agent calls itself. Without it the name still does: tools from before 0.7 send none.
        let marked = |arm: u64, by: Value| Fault::of("default", &json!({"id": "r", "arm": arm, "by": by, "agent": true})).unwrap();
        let sessions = [json!({"name": "lane", "started_ms": 7, "allowed_by": "npm", "agent": true}), json!({"name": "calm", "started_ms": 9, "agent": true})];
        assert_eq!(by_agents(&[marked(1, json!("command line")), marked(2, Value::Null)], &sessions).into_iter().collect::<Vec<_>>(), ["armed 1", "armed 2", "through \"lane\" 7"]);
    }

    #[test]
    fn it_counts_what_anybody_armed_in_any_session() {
        let mut seen = Seen::default();
        assert_eq!(seen.look(&lives(1, &[("default", &["a.test"], 0)]), false), (Shows::Calm, "Nothing is armed".into()));
        assert_eq!(seen.look(&lives(1, &[("default", &["a.test"], 1), ("phone", &["a.test"], 2)]), false), (Shows::Armed(3), "3 faults are armed".into()));
    }

    #[test]
    fn a_bad_line_looks_like_an_armed_fault_and_is_told_in_words() {
        let look = |armed: u64, bad: &[&str], proxy: &str| {
            let mut got = lives(1, &[("default", &["a.test"], armed)]).unwrap();
            (got["bad_lines"], got["proxy"]) = (json!(bad), json!(proxy));
            Seen::default().look(&Ok(got), false)
        };
        let here = "127.0.0.1:8899";
        assert_eq!(look(0, &["p"], here), (Shows::Armed(1), "Nothing is armed, but a phone’s line is bad on purpose".into()));
        assert_eq!(look(1, &["p"], here), (Shows::Armed(2), "1 fault is armed, and a phone’s line is bad on purpose".into()));
        assert_eq!(look(2, &["p", "q"], here), (Shows::Armed(4), "2 faults are armed, and the lines of 2 phones are bad on purpose".into()));
        assert_eq!(look(0, &["p"], "0.0.0.0:8899").0, Shows::Open(1));
        assert_eq!(look(0, &[], here), (Shows::Calm, "Nothing is armed".into()));
    }

    #[test]
    fn it_is_never_calm_when_it_cannot_tell_or_nothing_is_read() {
        let mut seen = Seen::default();
        assert_eq!(seen.look(&Err(Shows::Off), false).0, Shows::Off);
        assert_eq!(seen.look(&Err(Shows::Off), true).0, Shows::Unknown, "the Simulator's route is still there");
        let bare = json!({"proxy": "127.0.0.1:8899", "sessions": [{"name": "default", "armed": 0}]});
        for got in [Err(Shows::Unknown), Ok(json!({})), Ok(bare), Ok(json!({"sessions": []})), lives(1, &[("default", &[], 0)])] {
            assert_eq!(seen.look(&got, false).0, Shows::Unknown, "{got:?}");
        }
    }

    #[test]
    fn open_to_the_network_is_not_calm_and_hides_no_fault() {
        let mut seen = Seen::default();
        for (proxy, armed, shows) in [("0.0.0.0:8899", 0, Shows::Open(0)), ("192.0.2.4:8899", 2, Shows::Open(2)), ("[::]:8899", 0, Shows::Open(0)), ("[::1]:8899", 0, Shows::Calm)] {
            let mut got = lives(1, &[("default", &["a.test"], armed)]).unwrap();
            got["proxy"] = json!(proxy);
            assert_eq!(seen.look(&Ok(got), false).0, shows, "{proxy}");
        }
    }

    #[test]
    fn a_session_that_hangs_hides_nothing_of_another() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(listener.local_addr().unwrap(), "secret".into());
        let answers = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let given = answers.clone();
        std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let mut open = Vec::new();
            for sock in listener.incoming() {
                let mut sock = sock.unwrap();
                let mut request = [0; 1024];
                let n = sock.read(&mut request).unwrap();
                if request[..n].starts_with(b"GET /v1/sessions/hangs") {
                    open.push(sock);
                } else {
                    given.fetch_add(1, Ordering::Relaxed);
                    let body = json!({"rules": [{"id": "r", "arm": 1, "says": "x"}]}).to_string();
                    sock.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
                }
            }
        });
        let mut armed = Armed::default();
        let hanging: Vec<String> = (1..=5).map(|n| format!("hangs-{n}")).collect();
        let list: Vec<Value> = hanging.iter().map(String::as_str).chain(["phone"]).map(|name| json!({"name": name, "armed": 1, "rules_rev": 1, "started_ms": 1})).collect();
        let known = (vec![Fault::of("phone", &json!({"id": "r", "arm": 1, "says": "x"})).unwrap()], hanging);
        let start = std::time::Instant::now();
        for _ in 0..2 {
            assert_eq!(tauri::async_runtime::block_on(armed.look(&client, &list, Duration::from_millis(300))), known);
        }
        assert!(start.elapsed() < Duration::from_millis(1500), "five that hang take as long as one, not 5 x 300 ms each time: {:?}", start.elapsed());
        assert_eq!(answers.load(Ordering::Relaxed), 1, "the other one is known, and not asked again");
    }

    #[test]
    fn a_session_is_called_after_its_device() {
        let places = [json!({"session": "own", "names": ["iPhone"]}), json!({"session": "port", "names": []})];
        assert_eq!(["own", "port", "default", "run"].map(|s| called(&places, s)), ["iPhone", "port", "Everything else", "run"]);
    }

    #[test]
    fn a_session_is_asked_for_its_faults_only_when_its_rules_have_moved() {
        let rules = |id: &str| json!({"rules": [{"id": id, "arm": 1, "says": id}, {"id": "old", "arm": 2, "spent": true}]});
        // Two answers, then one that is no answer.
        let ((), requests) = answered(vec![(200, rules("one")), (200, rules("two")), (500, json!({}))], async |client| {
            let mut armed = Armed::default();
            let mut look = async |rev: u64, n: u64| armed.look(&client, &[json!({"name": "phone", "armed": n, "rules_rev": rev, "started_ms": 1}), json!({"name": "idle", "armed": 0, "rules_rev": rev})], LIMIT).await;
            let fault = |id: &str| Fault::of("phone", &json!({"id": id, "arm": 1, "says": id})).unwrap();
            assert_eq!(look(1, 1).await, (vec![fault("one")], vec![]));
            assert_eq!(look(1, 1).await, (vec![fault("one")], vec![]), "not asked again");
            assert_eq!(look(2, 1).await, (vec![fault("two")], vec![]));
            assert_eq!(look(3, 1).await, (vec![], vec!["phone".to_string()]), "it says that it doesn't know, and shows nothing old");
            assert_eq!(look(3, 0).await, (vec![], vec![]));
        });
        assert_eq!(asked(&requests), ["GET /v1/sessions/phone"; 3]);
    }

    #[test]
    fn another_zesty_has_none_of_the_first_ones_devices() {
        let mut known = Known::of(([127, 0, 0, 1], 1).into());
        let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
        known.turn_to(at(1));
        (known.places, known.turn) = (vec![json!({"session": "default", "names": ["iPhone"]})], 3);
        known.turn_to(at(1));
        assert_eq!((called(&known.places, "default").as_str(), known.turn), ("iPhone", 3));
        known.turn_to(at(2));
        assert_eq!((called(&known.places, "default").as_str(), known.turn), ("Everything else", 0), "and asks for its own at once");
    }

    #[test]
    fn what_a_start_said_reaches_the_window_as_it_is() {
        let said = "port 8899 is taken by \"x\"\n</script>'";
        let js = began(&begin::Pressed::Done { said: said.into() });
        let detail = js.strip_prefix("window.dispatchEvent(new CustomEvent('zesty-began', { detail: ").unwrap().strip_suffix(" }));").unwrap();
        assert_eq!(serde_json::from_str::<Value>(detail).unwrap(), json!({"state": "done", "said": said}));
    }

    #[test]
    fn nothing_there_is_told_from_no_answer_and_from_a_refusal() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = Client::new(listener.local_addr().unwrap(), "secret".into());
        let asked = |limit| tauri::async_runtime::block_on(ask(&client, Duration::from_millis(limit)));
        assert_eq!(asked(200), Err(Shows::Unknown), "it listens and stays silent");
        let server = std::thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let _silent = listener.accept().unwrap();
            let (hangs_up, _) = listener.accept().unwrap();
            hangs_up.peek(&mut [0]).unwrap(); // closed with the request unread, it is reset
            drop(hangs_up);
            for reply in ["401 Unauthorized", "200 OK", "200 OK"] {
                let (mut sock, _) = listener.accept().unwrap();
                let n = sock.read(&mut [0; 1024]).unwrap();
                assert!(n > 0);
                let body = r#"{"version": "9.9.9", "proxy": "127.0.0.1:1", "bad_lines": ["p"], "sessions": []}"#;
                sock.write_all(format!("HTTP/1.1 {reply}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            }
        });
        assert_eq!(asked(5000), Err(Shows::Unknown), "it hangs up");
        assert_eq!(asked(5000), Err(Shows::Unknown), "another zesty");
        assert_eq!(asked(5000), Ok(json!({"version": "9.9.9", "proxy": "127.0.0.1:1", "bad_lines": ["p"], "agents": [], "sessions": []})));
        server.join().unwrap();
        assert_eq!(asked(5000), Err(Shows::Off));
    }

    #[test]
    fn a_restart_that_lost_a_host_is_not_calm_until_it_is_read_again() {
        let mut seen = Seen::default();
        let mut look = |got| seen.look(&got, false);
        look(lives(1, &[("default", &["a.test"], 0), ("phone", &["api.shop.test", "*.w.test"], 0)]));
        assert_eq!(look(Err(Shows::Off)).0, Shows::Off);
        let words = "zesty doesn’t read *.w.test and 1 more any more: writes may be real";
        assert_eq!(look(lives(2, &[("default", &["*.shop.test"], 1)])), (Shows::Unknown, words.into()), "the armed one doesn't hide it");
        assert_eq!(look(lives(3, &[("default", &["*.shop.test", "a.test"], 0)])).0, Shows::Unknown, "a second restart forgets nothing");
        assert_eq!(look(lives(3, &[("default", &["*.shop.test", "a.test", "*.w.test"], 0)])).0, Shows::Calm);
    }

    #[test]
    fn another_zesty_lost_nothing() {
        let (one, other) = ("127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap());
        let mut seen = Seen::default();
        for (at, began, host, shows) in [(one, 1, "a.test", Shows::Calm), (other, 2, "b.test", Shows::Calm), (other, 3, "c.test", Shows::Unknown)] {
            seen.turn_to(at);
            assert_eq!(seen.look(&lives(began, &[("default", &[host], 0)]), false).0, shows, "{host}");
        }
    }

    #[test]
    fn a_phone_goes_on_when_its_session_ends_so_its_hosts_are_lost() {
        let life = |phone: Option<(Value, &[&str])>| {
            let mut list = lives(1, &[("default", &["a.test"], 0)]).unwrap();
            if let Some((client, hosts)) = phone {
                list["sessions"].as_array_mut().unwrap().push(json!({"name": "own", "started_ms": 1, "hosts": hosts, "armed": 0, "client": client}));
            }
            Ok(list)
        };
        for (client, shows) in [(json!({"wireguard_peer": "phone"}), Shows::Unknown), (json!({"source": "192.0.2.7"}), Shows::Unknown), (json!({"port": 4711}), Shows::Calm), (json!({}), Shows::Calm)] {
            let mut seen = Seen::default();
            assert_eq!(seen.look(&life(Some((client.clone(), &["pay.test", "a.test"]))), false).0, Shows::Calm);
            assert_eq!(seen.look(&life(None), false).0, shows, "{client}");
        }
        let mut seen = Seen::default();
        seen.look(&life(Some((json!({"wireguard_peer": "phone"}), &["pay.test"]))), false);
        assert_eq!(seen.look(&life(Some((json!({"wireguard_peer": "phone"}), &[]))), false).0, Shows::Calm, "taken away while it goes on: somebody meant it");
    }

    #[test]
    fn a_reset_or_a_host_that_somebody_took_away_is_no_loss() {
        let mut seen = Seen::default();
        let mut look = |got| seen.look(&got, false).0;
        look(lives(1, &[("default", &["a.test"], 0), ("run", &["b.test"], 0)]));
        assert_eq!(look(lives(1, &[("default", &["a.test"], 0)])), Shows::Calm, "the session of a test has ended");
        assert_eq!(look(lives(2, &[("default", &["a.test"], 0)])), Shows::Calm, "a reset");
    }
}
