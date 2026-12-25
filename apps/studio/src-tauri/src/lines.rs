//! What stands in the menu bar's menu, as a list: `icon` draws it and does what is pressed. A line of macOS is one text, so each says by itself what a press does.

use fault_proxy::har::share_path;
use serde_json::Value;

use crate::BadLine;
use crate::last::Did;
use crate::settings::Setting;

/// How many faults have a line of their own. The window has them all.
const MOST: usize = 3;

#[derive(Clone, Debug, PartialEq)]
pub enum Line {
    Apart,
    Words(String),
    Press { id: String, text: String },
    Switch { id: String, text: String, on: Option<bool> },
}

fn press(id: impl Into<String>, text: impl Into<String>) -> Line {
    Line::Press { id: id.into(), text: text.into() }
}

/// What a press means. It says all of it itself: an open menu stands still while the rules don't.
#[derive(Debug, PartialEq)]
pub enum Press<'a> {
    Show,
    /// The window with its sheet, where everything can be asked first.
    Sheet,
    Address,
    Start,
    /// Read again what a restart lost, or leave it so.
    Again,
    Leave,
    Set(&'a str),
    /// Agents may not do this any more. Letting them needs the window, where it says what that means.
    AgentsOff(&'a str),
    Undo { session: &'a str, arm: u64, rule: &'a str },
    /// End a phone's bad line: this very one.
    EndLine { session: &'a str, id: u64 },
    Flow { session: &'a str, started: u64, flow: u64 },
}

impl<'a> Press<'a> {
    pub fn of(id: &'a str) -> Option<Self> {
        Some(match id {
            "show" => Self::Show,
            "sheet" => Self::Sheet,
            "address" => Self::Address,
            "start" => Self::Start,
            "again" => Self::Again,
            "leave" => Self::Leave,
            _ => match id.split_once(':')? {
                ("set", id) => Self::Set(id),
                ("agents-off", id) => Self::AgentsOff(id),
                ("flow", flow) => {
                    let mut parts = flow.splitn(3, ':');
                    Self::Flow { session: parts.next()?, started: parts.next()?.parse().ok()?, flow: parts.next()?.parse().ok()? }
                }
                ("undo", fault) => {
                    let mut parts = fault.splitn(3, ':');
                    let (session, arm, rule) = (parts.next()?, parts.next()?, parts.next()?);
                    Self::Undo { session, arm: arm.parse().ok()?, rule }
                }
                ("line", line) => {
                    let (session, id) = line.split_once(':')?;
                    Self::EndLine { session, id: id.parse().ok()? }
                }
                _ => return None,
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Fault {
    session: String,
    rule: String,
    arm: u64,
    says: String,
    by: Option<String>,
    /// zesty's own mark that an agent armed it.
    agent: bool,
}

/// Whether this label is what the program of an agent calls itself: none of ours. A script with a label of its own passes for one. zesty marks what
/// agents made since 0.7, but one whose tools are older sends no mark, and is not to be missed.
pub fn is_agent(by: &str) -> bool {
    !["command line", "rules file", "npm", crate::NAME].contains(&by)
}

impl Fault {
    /// This very arming, if an agent did it.
    pub fn by_agent(&self) -> Option<String> {
        (self.agent || self.by.as_deref().is_some_and(is_agent)).then(|| format!("armed {}", self.arm))
    }

    /// A rule of `GET /v1/sessions/{id}`. None: it is used up, or no rule.
    pub fn of(session: &str, rule: &Value) -> Option<Self> {
        let text = |key: &str| rule[key].as_str().map(str::to_string);
        let id = text("id")?;
        (rule["spent"] != true).then_some(())?;
        Some(Self { session: session.into(), arm: rule["arm"].as_u64()?, says: text("says").unwrap_or_else(|| format!("The rule {id}")), rule: id, by: text("by"), agent: rule["agent"] == true })
    }
}

/// How zesty is, for the menu.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Zesty {
    Runs,
    Gone,
    Unknown,
}

pub struct Now<'a> {
    pub zesty: Zesty,
    /// Which one it is, and how it stands.
    pub which: &'a str,
    pub words: &'a str,
    /// What just happened, as the icon shows it.
    pub news: &'a str,
    /// What it reads, or read when it was last seen.
    pub read: &'a [String],
    pub lost: &'a [String],
    pub armed: &'a [Fault],
    /// The phones whose line is bad on purpose.
    pub bad: &'a [BadLine],
    /// What zesty did last, or an app that hung up on it. Those with a request can be opened.
    pub last: &'a [(String, Option<Did>)],
    /// Sessions that didn't say what is armed in them.
    pub silent: &'a [String],
    pub settings: &'a [Setting],
    /// The sessions that let writes through to the real API, and which.
    pub through: &'a [(String, String)],
    /// Each session has said so.
    pub all_said: bool,
    /// What agents may, that is: is on.
    pub agents: &'a [&'a str],
}

/// Text from zesty on one short line. It stands at the top of the screen, maybe while somebody shares it, so ids in a path are left out. macOS
/// would take a single `&` for the mark of a key.
fn safe(text: &str) -> String {
    let words: Vec<String> = text.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).map(|w| if w.starts_with('/') { share_path(w) } else { w.into() }).collect();
    let line = words.join(" ");
    let short = if line.chars().count() > 90 { format!("{}…", line.chars().take(89).collect::<String>()) } else { line };
    short.replace('&', "&&")
}

fn and(hosts: &[String]) -> String {
    match hosts {
        [one] => one.clone(),
        [one, other] => format!("{one} and {other}"),
        [one, rest @ ..] => format!("{one} and {} more", rest.len()),
        [] => String::new(),
    }
}

/// Its time in whole minutes: a line that changes each second would have the menu made anew as often.
fn bad_line(l: &BadLine) -> Line {
    let how = match l.line.as_str() {
        "slow" => "slow",
        "lift" => "stopped",
        _ => return Line::Words(safe(&format!("{}’s line is off, and zesty still finishes what it had begun", l.name))),
    };
    let left = match l.left_secs {
        Some(60..) => format!(", {} min left", l.left_secs.unwrap_or_default().div_ceil(60)),
        Some(_) => ", less than a minute left".into(),
        None => String::new(),
    };
    let by = l.by.as_ref().filter(|by| *by != crate::NAME).map(|by| format!(" ({by})")).unwrap_or_default();
    press(format!("line:{}:{}", l.session, l.id), safe(&format!("End the bad line of {}: {how}{left}{by}", l.name)))
}

pub fn lines(now: &Now) -> Vec<Line> {
    let mut lines = vec![press("show", "Show zesty Studio"), Line::Apart, Line::Words(safe(now.which)), Line::Words(safe(now.words))];
    if !now.news.is_empty() {
        lines.push(Line::Words(now.news.into()));
    }
    if now.zesty == Zesty::Runs && !now.lost.is_empty() {
        lines.extend([press("again", if now.lost.len() == 1 { "Read it again" } else { "Read them again" }), press("leave", "Leave it so")]);
    }
    if now.zesty == Zesty::Gone {
        // Without a host to read, everything passes from the first moment: the window says so before it starts.
        lines.push(if now.read.is_empty() { press("sheet", "Start zesty…") } else { press("start", safe(&format!("Start zesty, reading {} again", and(now.read)))) });
    }
    if now.zesty == Zesty::Runs && !now.last.is_empty() {
        lines.push(Line::Apart);
        lines.extend(now.last.iter().map(|(text, did)| match did {
            Some(d) => press(format!("flow:{}:{}:{}", d.session, d.started, d.flow), safe(text)),
            None => Line::Words(safe(text)),
        }));
    }
    if now.zesty == Zesty::Runs && !(now.through.is_empty() && now.all_said) {
        lines.push(Line::Apart);
        if !now.all_said {
            lines.push(Line::Words("zesty didn’t say of every session which writes it lets through".into()));
        }
        lines.extend(now.through.iter().take(MOST).map(|(session, what)| Line::Words(safe(&format!("{session} lets through: {what}")))));
        if now.through.len() > MOST {
            lines.push(press("sheet", format!("{} more…", now.through.len() - MOST)));
        }
    }
    if now.zesty == Zesty::Runs && !(now.armed.is_empty() && now.silent.is_empty() && now.bad.is_empty()) {
        lines.push(Line::Apart);
        lines.extend(now.bad.iter().map(bad_line));
        for f in now.armed.iter().take(MOST) {
            let by = f.by.as_ref().filter(|by| *by != crate::NAME).map(|by| format!(" ({by})")).unwrap_or_default();
            lines.push(press(format!("undo:{}:{}:{}", f.session, f.arm, f.rule), format!("Undo: {}{}", safe(f.says.trim_end_matches('.')), safe(&by).replace('(', " ("))));
        }
        if now.armed.len() > MOST {
            lines.push(press("sheet", format!("{} more…", now.armed.len() - MOST)));
        }
        lines.extend(now.silent.iter().map(|session| press("sheet", format!("zesty didn’t say what is armed in {}…", safe(session)))));
    }
    lines.push(Line::Apart);
    lines.extend(now.settings.iter().map(|s| Line::Switch { id: format!("set:{}", s.id), text: s.name.into(), on: s.on }));
    if now.zesty == Zesty::Runs {
        lines.extend(crate::AGENTS_MAY.iter().filter(|(id, _)| now.agents.contains(id)).map(|(id, name)| Line::Switch { id: format!("agents-off:{id}"), text: (*name).into(), on: Some(true) }));
    }
    if now.zesty == Zesty::Runs {
        lines.extend([press("address", "Read an address…"), Line::Apart, press("sheet", "Stop…")]);
    } else {
        lines.push(Line::Apart);
    }
    lines.push(press(crate::QUIT, "Quit zesty Studio"));
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: Now = Now { zesty: Zesty::Runs, which: "zesty 0.6.0 beta at 127.0.0.1:8790", words: "Nothing is armed", news: "", read: &[], lost: &[], armed: &[], bad: &[], last: &[], silent: &[], settings: &[], through: &[], all_said: true, agents: &[] };

    fn texts(now: &Now) -> Vec<String> {
        lines(now).into_iter().map(|l| match l { Line::Apart => "-".into(), Line::Words(w) => format!("({w})"), Line::Press { text, .. } | Line::Switch { text, .. } => text }).collect()
    }

    fn fault(n: u64, by: &str) -> Fault {
        Fault::of("phone", &json!({"id": format!("r{n}"), "arm": n, "says": format!("The next GET /customers/483920/bills on a.test gets a 50{n}."), "by": by})).unwrap()
    }

    #[test]
    fn what_is_let_through_is_said_and_agents_can_only_be_stopped_here() {
        let through: Vec<_> = (0..4).map(|n| (format!("lane{n}"), format!("POST /accounts/12345678/pay{n} on h.test"))).collect();
        let shown = texts(&Now { through: &through, agents: &["allow_writes"], ..NOW });
        assert!(shown.contains(&"(lane0 lets through: POST /accounts/{id}/pay0 on h.test)".into()) && shown.contains(&"1 more…".into()), "{shown:?}");
        assert_eq!(shown.iter().filter(|l| l.starts_with("Agents may")).collect::<Vec<_>>(), ["Agents may let writes through"]);
        let off = texts(&NOW);
        assert!(!off.iter().any(|l| l.starts_with("Agents may")), "to let them needs the window: {off:?}");
        let half = |zesty| texts(&Now { zesty, through: &through[..1], all_said: false, ..NOW }).into_iter().filter(|l| l.contains("lets through") || l.contains("it lets")).count();
        assert_eq!([half(Zesty::Runs), half(Zesty::Gone)], [2, 0], "silence of one isn't none, and hides nothing of the others");
        let gone = texts(&Now { zesty: Zesty::Gone, through: &through, agents: &["allow_writes"], ..NOW });
        assert!(!gone.iter().any(|l| l.contains("lets through") || l.starts_with("Agents may")), "a zesty that is gone lets nothing through: {gone:?}");
    }

    #[test]
    fn nothing_armed_is_a_short_menu() {
        let settings = [Setting { id: "agents", name: "Agents may show things", on: Some(true) }];
        assert_eq!(
            texts(&Now { settings: &settings, ..NOW }),
            ["Show zesty Studio", "-", "(zesty 0.6.0 beta at 127.0.0.1:8790)", "(Nothing is armed)", "-", "Agents may show things", "Read an address…", "-", "Stop…", "Quit zesty Studio"]
        );
    }

    #[test]
    fn a_fault_is_undone_by_its_arming_and_names_who_armed_it_and_no_id() {
        let armed = [fault(1, crate::NAME), fault(2, "claude-code")];
        let now = Now { armed: &armed, ..NOW };
        assert_eq!(texts(&now)[5..7], ["Undo: The next GET /customers/{id}/bills on a.test gets a 501", "Undo: The next GET /customers/{id}/bills on a.test gets a 502 (claude-code)"]);
        let Line::Press { id, .. } = &lines(&now)[5] else { panic!() };
        assert_eq!(Press::of(id), Some(Press::Undo { session: "phone", arm: 1, rule: "r1" }));
        assert_eq!(Fault::of("phone", &json!({"id": "r", "arm": 1, "spent": true})), None);
    }

    #[test]
    fn a_bad_line_is_ended_from_here_by_its_number() {
        let line = |line: &str, left_secs, by: Option<&str>| BadLine { name: "my & iphone".into(), session: "phone".into(), id: 4, line: line.into(), left_secs, by: by.map(str::to_string) };
        let shown = |l: BadLine| texts(&Now { bad: &[l], ..NOW })[5].clone();
        assert_eq!(shown(line("slow", Some(241), Some("codex"))), "End the bad line of my && iphone: slow, 5 min left (codex)");
        assert_eq!(shown(line("slow", Some(59), None)), "End the bad line of my && iphone: slow, less than a minute left");
        assert_eq!(shown(line("slow", Some(60), Some("zesty Studio"))), "End the bad line of my && iphone: slow, 1 min left", "nor does an own fault say by whom");
        assert_eq!(shown(line("lift", None, None)), "End the bad line of my && iphone: stopped");
        assert_eq!(shown(line("ending", None, None)), "(my && iphone’s line is off, and zesty still finishes what it had begun)", "there is nothing left to press");
        let Line::Press { id, .. } = &lines(&Now { bad: &[line("slow", None, None)], ..NOW })[5] else { panic!() };
        assert_eq!(Press::of(id), Some(Press::EndLine { session: "phone", id: 4 }));
        assert!(!texts(&Now { zesty: Zesty::Gone, bad: &[line("slow", Some(9), None)], ..NOW }).iter().any(|l| l.contains("line")), "it went with zesty");
    }

    #[test]
    fn many_faults_and_a_silent_session_lead_to_the_window() {
        let armed: Vec<Fault> = (1..=5).map(|n| fault(n, "x")).collect();
        let shown = lines(&Now { armed: &armed, silent: &["run".into()], ..NOW });
        assert_eq!(shown.iter().filter(|l| matches!(l, Line::Press { id, .. } if id.starts_with("undo:"))).count(), 3);
        assert!(shown.contains(&press("sheet", "2 more…")));
        assert!(shown.contains(&press("sheet", "zesty didn’t say what is armed in run…")));
    }

    #[test]
    fn what_zesty_did_last_can_be_opened() {
        let did: Did = serde_json::from_value(json!({"at": 1, "session": "phone", "started": 2, "flow": 3, "what": ""})).unwrap();
        let shown = lines(&Now { last: &[("An app hung up".into(), None), ("phone: GET /a".into(), Some(did))], ..NOW });
        assert_eq!(shown[4..7], [Line::Apart, Line::Words("An app hung up".into()), press("flow:phone:2:3", "phone: GET /a")]);
        assert_eq!(Press::of("flow:phone:2:3"), Some(Press::Flow { session: "phone", started: 2, flow: 3 }));
    }

    #[test]
    fn a_stopped_zesty_starts_from_here_only_with_hosts_to_read() {
        let gone = Now { zesty: Zesty::Gone, ..NOW };
        assert!(lines(&gone).contains(&press("sheet", "Start zesty…")));
        let hosts = ["a.test".to_string(), "b.test".into(), "c.test".into()];
        let shown = lines(&Now { read: &hosts, armed: &[fault(1, "x")], lost: &hosts, ..gone });
        assert!(shown.contains(&press("start", "Start zesty, reading a.test and 2 more again")));
        assert!(!shown.iter().any(|l| matches!(l, Line::Press { id, .. } if id.starts_with("undo:") || id == "again" || id == "address")), "{shown:?}");
    }

    #[test]
    fn what_a_restart_lost_can_be_read_again_or_left() {
        let one = ["a.test".to_string()];
        assert_eq!(texts(&Now { lost: &one, ..NOW })[4..6], ["Read it again", "Leave it so"]);
    }

    #[test]
    fn text_from_zesty_is_one_short_line_without_a_mark_for_a_key() {
        assert_eq!(safe("a\n\tb & c /x/jo@test.dev/y"), "a b && c /x/{id}/y");
        assert_eq!(safe(&"x".repeat(200)).chars().count(), 90);
    }

    #[test]
    fn an_unknown_press_is_none() {
        for id in ["", "undo:a:b", "undo:a:x:r", "larger", "other:1", "line:a", "line:a:x"] {
            assert_eq!(Press::of(id), None, "{id}");
        }
        assert_eq!(Press::of("set:agents"), Some(Press::Set("agents")));
        assert_eq!(Press::of("agents-off:read_answers"), Some(Press::AgentsOff("read_answers")));
    }
}
