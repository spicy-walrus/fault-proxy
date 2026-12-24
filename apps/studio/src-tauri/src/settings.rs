//! What can be switched here: one list for the window and for the menu bar, which works with the window closed. Whoever draws it shows what `list` says,
//! never what was pressed.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use fault_proxy::follow::{self, Event};
use tauri::State;
use tauri::async_runtime::JoinHandle;
use tauri::ipc::Channel;

/// Whether agents may show things in the window.
pub const AGENTS: &str = "agents";
/// The icon in one colour.
pub const PLAIN: &str = "plain-icon";

#[derive(serde::Serialize, Clone, Debug, PartialEq)]
pub struct Setting {
    pub id: &'static str,
    pub name: &'static str,
    /// None: not known now.
    pub on: Option<bool>,
}

#[derive(Default)]
struct Now {
    /// Agents may not.
    off: bool,
    /// The page that is there. A reloaded one gives another.
    page: Option<Channel<Event>>,
    /// The stream of what agents show. Without it the daemon tells them that nobody is listening.
    stream: Option<JoinHandle<()>>,
}

pub struct Settings {
    /// There while agents may not: off stays off.
    no_agents: PathBuf,
    /// There while the icon is in one colour.
    plain: PathBuf,
    now: Mutex<Now>,
}

/// `file` is there, or not.
fn keep(file: &Path, there: bool) -> std::io::Result<()> {
    if there { file.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::write(file, "")) } else { std::fs::remove_file(file) }
}

impl Settings {
    pub fn open(folder: PathBuf) -> Self {
        let no_agents = folder.join("no-agents");
        Self { now: Mutex::new(Now { off: no_agents.exists(), ..Default::default() }), no_agents, plain: folder.join(PLAIN) }
    }

    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// As it is now. It asks nobody, so it may be called at any time.
    pub fn list(&self) -> Vec<Setting> {
        vec![Setting { id: AGENTS, name: "Agents may show things", on: Some(!self.now().off) }, Setting { id: PLAIN, name: "Icon like macOS’s own", on: Some(self.plain.exists()) }]
    }

    /// Switch `id`, and say how all of them are then.
    pub fn set(&self, id: &str, on: bool) -> Vec<Setting> {
        if id == AGENTS {
            let mut now = self.now();
            // Kept first, and off at once even if that fails: then it is on again after the next start of the app.
            let kept = keep(&self.no_agents, !on);
            if !on || kept.is_ok() || !self.no_agents.exists() {
                now.off = !on;
            }
            listen(&mut now);
        }
        if id == PLAIN {
            // What could not be kept isn't so, and the list says it.
            let _ = keep(&self.plain, on);
        }
        self.list()
    }
}

impl Settings {
    /// Bring up a request that the person picked outside the window. Agents have no part in it. Whether a page was there to hear it.
    pub fn show(&self, session: &str, started_ms: u64, flow: u64) -> bool {
        self.now().page.as_ref().is_some_and(|page| page.send(Event { event: "request".into(), data: serde_json::json!({"session": session, "started_ms": started_ms, "flow": flow}) }).is_ok())
    }
}

/// Follow what agents show, if they may and a page is there.
fn listen(now: &mut Now) {
    if let Some(last) = now.stream.take() {
        last.abort();
    }
    let Some(to) = now.page.clone().filter(|_| !now.off) else { return };
    now.stream = Some(tauri::async_runtime::spawn(async move { follow::relay(crate::client, "/v1/show/stream", crate::page(|e| to.send(e).is_ok()), follow::SILENCE, follow::RETRY).await }));
}

#[tauri::command]
pub fn settings(settings: State<'_, Settings>) -> Vec<Setting> {
    settings.list()
}

#[tauri::command]
pub fn set(id: &str, on: bool, settings: State<'_, Settings>) -> Vec<Setting> {
    settings.set(id, on)
}

/// Where the page hears what agents show, for as long as they may.
#[tauri::command]
pub fn agents(to: Channel<Event>, settings: State<'_, Settings>) {
    let mut now = settings.now();
    now.page = Some(to);
    listen(&mut now);
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn agents(settings: &[Setting]) -> Option<bool> {
        settings.iter().find(|s| s.id == AGENTS).unwrap().on
    }

    #[test]
    fn off_stays_off_after_the_app_is_opened_again() {
        let folder = std::env::temp_dir().join(format!("studio-settings-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let open = || Settings::open(folder.clone());
        assert_eq!(agents(&open().list()), Some(true), "at first they may, and there is no folder yet");
        assert_eq!(agents(&open().set(AGENTS, false)), Some(false));
        assert_eq!(agents(&open().list()), Some(false));
        assert_eq!(agents(&open().set("nothing", true)), Some(false), "an unknown one changes nothing");
        assert_eq!(agents(&open().set(AGENTS, true)), Some(true));
        assert_eq!(agents(&open().set(AGENTS, true)), Some(true), "again");
        assert_eq!(agents(&open().list()), Some(true));
        let plain = |settings: &[Setting]| settings.iter().find(|s| s.id == PLAIN).unwrap().on;
        assert_eq!(plain(&open().list()), Some(false), "the icon has its colours at first");
        assert_eq!((plain(&open().set(PLAIN, true)), plain(&open().list()), agents(&open().list())), (Some(true), Some(true), Some(true)));
        assert_eq!((plain(&open().set(PLAIN, false)), plain(&open().list())), (Some(false), Some(false)));
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn a_picked_request_reaches_the_page_also_when_agents_may_not_show_things() {
        let s = Settings::open(std::env::temp_dir().join(format!("studio-picked-{}", std::process::id())));
        assert!(!s.show("lane", 9, 3), "no page yet");
        let heard = std::sync::Arc::new(Mutex::new(String::new()));
        let ear = heard.clone();
        s.now().page = Some(Channel::new(move |body| {
            if let tauri::ipc::InvokeResponseBody::Json(json) = body {
                *ear.lock().unwrap() = json;
            }
            Ok(())
        }));
        s.now().off = true;
        assert!(s.show("lane", 9, 3));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&heard.lock().unwrap()).unwrap(), serde_json::json!({"event": "request", "data": {"session": "lane", "started_ms": 9, "flow": 3}}));
    }

    #[test]
    fn it_follows_only_while_they_may_and_a_page_is_there() {
        let folder = std::env::temp_dir().join(format!("studio-follows-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let s = Settings::open(folder.clone());
        let follows = || s.now().stream.is_some();
        s.set(AGENTS, true);
        assert!(!follows(), "no page yet");
        s.now().page = Some(Channel::new(|_| Ok(())));
        s.set(AGENTS, true);
        assert!(follows());
        s.set(AGENTS, false);
        assert!(!follows());
        let _ = std::fs::remove_dir_all(folder);
    }
}
