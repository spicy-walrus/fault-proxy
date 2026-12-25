//! What an armed rule still does, in one plain sentence: for the app, an agent and the command line alike, and the first
//! sentence of `fail`. It names headers and query keys, never their values, and nothing of a body.

use crate::rules::{Action, FailKind, Forward, Match, Methods, Respond, Rule, Throttle};

/// Why a rule does nothing any more.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Spent {
    UsedUp,
    Expired,
}

/// What its session does with the requests a rule is for, as far as that is certain.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum Writes {
    /// There is nothing to add: the rule answers them itself, or matches none.
    #[default]
    Fine,
    /// The rule needs the real API, and no entry of `allow_writes` can let a write it matches through.
    Blocked,
    /// One might.
    Perhaps,
}

/// How a rule stands now, beside what it is.
#[derive(Debug, Clone, Default)]
pub struct Now<'a> {
    /// How many more times it fires; None: any number.
    pub left: Option<u64>,
    /// How often it did.
    pub hits: u64,
    pub spent: Option<Spent>,
    /// Open WebSockets that it will cut.
    pub waiting: u64,
    pub writes: Writes,
    /// How often it matched: `after` counts these.
    pub matches: u64,
    /// The hosts it acts on: what its session reads of those it could mean. Empty: as the rule has it.
    pub hosts: Vec<&'a str>,
    /// The rules before it that may take a request it matches.
    pub before: Vec<String>,
    /// Why it never sees a request.
    pub unseen: Option<String>,
}

/// Never more than is certain: a person decides by it whether a write is real.
pub fn says(rule: &Rule, now: Now) -> String {
    let m = &rule.matcher;
    if let Some(spent) = now.spent {
        let what = format!("{} {}{}.", subject(m, "request", rule.limits.times, &now.hosts), does(&rule.action, rule.limits.times, 0), when(rule));
        return plain(&format!("{}: {what}", if spent == Spent::UsedUp { "Used up" } else { "Its time is over" }));
    }
    if let Some(why) = &now.unseen {
        return plain(&format!("Does nothing: {why}."));
    }
    let only_writes = only_writes(m);
    let to = match &rule.action {
        Action::Forward(Forward { to: Some(to), .. }) => Some(to),
        _ => None,
    };
    let does = does(&rule.action, now.left, now.hits);
    let reads = only_reads(m);
    let (m, noun, does) = match (now.writes, only_writes, to) {
        (Writes::Fine, ..) => (m, "request", does),
        (Writes::Blocked, true, None) => {
            let every = subject(m, "request", None, &now.hosts);
            return plain(&format!("Does nothing: this session blocks {}{}.", every[..1].to_lowercase(), &every[1..]));
        }
        (Writes::Blocked, true, Some(to)) => (m, "request", format!("gets a 403: no allow_writes entry names {to}")),
        (Writes::Blocked, false, Some(_)) => (m, "request", format!("{does}, but a write gets a 403")),
        (Writes::Blocked, false, None) => (&reads, "read", does),
        (Writes::Perhaps, true, _) => (m, "request", format!("{does}, if allow_writes lets it")),
        (Writes::Perhaps, false, _) => (m, "request", format!("{does}, a write only if allow_writes lets it")),
    };
    let still = rule.limits.after.saturating_sub(now.matches);
    let later = match still {
        0 => None,
        1 => Some("After one more".into()),
        n => Some(format!("After {n} more")),
    };
    let unless = (!now.before.is_empty()).then(|| format!("Unless {} takes it first", or(&now.before.iter().map(String::as_str).collect::<Vec<_>>())));
    let what = format!("{} {does}{}.", subject(m, noun, now.left, &now.hosts), when(rule));
    let waiting = match now.waiting {
        0 => String::new(),
        1 => " One is open now.".into(),
        n => format!(" {n} are open now."),
    };
    plain(&(unless.into_iter().chain(later).fold(what, |what, first| format!("{first}, {}{}", what[..1].to_lowercase(), &what[1..])) + &waiting))
}

fn only_writes(m: &Match) -> bool {
    m.method.as_ref().is_some_and(|ms| crate::engine::methods(ms).iter().all(|m| crate::engine::is_write(m)))
}

/// `m` without its writes: of GET and DELETE, the GET.
fn only_reads(m: &Match) -> Match {
    let method = m.method.as_ref().map(|ms| Methods::Many(crate::engine::methods(ms).iter().filter(|m| !crate::engine::is_write(m)).cloned().collect()));
    Match { method, ..m.clone() }
}

/// `a, b or c`.
fn or(names: &[&str]) -> String {
    match names {
        [first @ .., last] if !first.is_empty() => format!("{} or {last}", first.join(", ")),
        _ => names.concat(),
    }
}

/// A letter or digit that shows as one: some letters are blank, or look like a quote.
fn wordy(c: char) -> bool {
    c.is_alphanumeric() && !matches!(c, '\u{2b0}'..='\u{2ff}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{3164}' | '\u{ffa0}')
}

/// What a person or an app wrote, in quotes: words in it can't pass as ours.
pub fn quoted(text: &str) -> String {
    let inside: String = text.chars().map(|c| if matches!(c, '"' | '\\') { format!("\\{c}") } else { c.to_string() }).collect();
    plain(&format!("\"{inside}\""))
}

/// A path as it is, if it is plainly one: no spaces, so no words. Else in quotes.
pub fn path(text: &str) -> String {
    let whole = text.starts_with('/') && text.chars().all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\\' | '`'));
    if whole { text.into() } else { quoted(text) }
}

/// `text` on one line, and nothing in it that hides or turns around what a person reads: names in a rule may come from an app.
pub fn plain(text: &str) -> String {
    text.chars().map(|c| if c == ' ' || c.is_ascii_graphic() || wordy(c) { c.to_string() } else { c.escape_default().to_string() }).collect()
}

/// `The next GET /v1/bills on api.example.com`.
/// `noun`: for one without a method.
fn subject(m: &Match, noun: &str, times: Option<u64>, hosts: &[&str]) -> String {
    let method = match &m.method {
        None => noun.to_string(),
        Some(Methods::One(m)) => m.to_ascii_uppercase(),
        Some(Methods::Many(ms)) => ms.iter().map(|m| m.to_ascii_uppercase()).collect::<Vec<_>>().join(" or "),
    };
    let host = if hosts.is_empty() { m.host.clone() } else { Some(or(hosts)) };
    let on = host.as_ref().map(|h| format!(" on {h}")).unwrap_or_default();
    let to = match (&m.path, &m.path_regex) {
        (Some(p), _) if p != "/**" => format!("{method}{} {}{on}", if m.method.is_some() { "" } else { " for" }, path(p)),
        (_, Some(r)) => format!("{method} for a path like {}{on}", quoted(r)),
        _ => host.as_ref().map_or(method.clone(), |h| format!("{method} {} {h}", if noun == "read" { "on" } else { "to" })),
    };
    let named = |what: &str, names: Vec<&String>| match names.as_slice() {
        [] => None,
        [one] => Some(format!("the {what} {}", quoted(one))),
        many => Some(format!("the {what}s {}", many.iter().map(|n| quoted(n)).collect::<Vec<_>>().join(" and "))),
    };
    let only: Vec<String> = [named("query key", m.query.keys().collect()), named("header", m.headers.keys().collect()), (!m.body.is_empty()).then(|| "its body".into())].into_iter().flatten().collect();
    let only = if only.is_empty() { String::new() } else { format!(", if {} fit{},", only.join(" and "), if only.len() == 1 && m.query.len() + m.headers.len() < 2 { "s" } else { "" }) };
    match times {
        None => format!("Every {to}{only}"),
        Some(1) => format!("The next {to}{only}"),
        Some(n) => format!("Each of the next {n}: {to}{only}"),
    }
}

/// What the app gets, without the full stop. A row of answers: those still to come after `hits`, of which `left` are.
fn does(action: &Action, left: Option<u64>, hits: u64) -> String {
    let late = |ms: u64| if ms == 0 { String::new() } else { format!(" {} s late", ms as f64 / 1000.0) };
    match action {
        Action::Respond(Respond { answer, sequence }) if sequence.is_empty() => format!("gets a {} from zesty-fault-proxy{}", answer.status.unwrap_or(200), late(answer.delay_ms.unwrap_or(0))),
        Action::Respond(Respond { sequence, .. }) => {
            let last = sequence.len() - 1; // it repeats
            let ahead = &sequence[last.min(hits as usize)..];
            let ahead = &ahead[..ahead.len().min(left.map_or(usize::MAX, |n| n.max(1) as usize))];
            let one = |a: &crate::rules::Answer| (a.status.unwrap_or(200), a.delay_ms.unwrap_or(0));
            if let [only] = ahead {
                let (status, ms) = one(only);
                return format!("gets a {status} from zesty-fault-proxy{}", late(ms));
            }
            let mut words: Vec<String> = ahead.iter().map(one).map(|(status, ms)| if ms == 0 { status.to_string() } else { format!("{status} ({})", late(ms).trim()) }).collect();
            let end = words.pop().unwrap_or_default();
            let always = if left.is_none_or(|n| n > ahead.len() as u64) { "always " } else { "" };
            format!("gets from zesty-fault-proxy {}, then {always}{end}", words.join(", "))
        }
        Action::Block(b) => format!("gets a {} from zesty-fault-proxy", b.status.unwrap_or(403)),
        Action::Pass(_) => "goes on to the real API".into(),
        Action::Throttle(Throttle { latency_ms, up_kbps, down_kbps }) => {
            let speed: Vec<String> = [up_kbps.map(|k| format!("sent at {k} kbit/s")), down_kbps.map(|k| format!("received at {k} kbit/s"))].into_iter().flatten().collect();
            format!("gets its real answer{}{}", late(*latency_ms), if speed.is_empty() { String::new() } else { format!(", {}", speed.join(" and ")) })
        }
        Action::Fail(f) => match f.kind {
            FailKind::Reset | FailKind::Close => "is cut off without an answer".into(),
            FailKind::Hang => format!("gets no answer{}", f.for_ms.map(|ms| format!(" for {} s, and is then cut off", ms as f64 / 1000.0)).unwrap_or_default()),
            FailKind::Truncate => format!("gets the real answer, cut off after {} bytes", f.after_bytes.unwrap_or(0)),
            FailKind::SlowBody => format!("gets the real answer at {} bytes a second", f.bytes_per_sec.unwrap_or(1)),
            FailKind::Malformed => "gets a broken answer from zesty-fault-proxy".into(),
            FailKind::Cut => {
                let when = f.after_ms.filter(|ms| *ms > 0).map_or("as soon as it is open".into(), |ms| format!("{} s after it opens", ms as f64 / 1000.0));
                f.code.map_or(format!("is cut off {when}"), |code| format!("is closed with code {code} {when}"))
            }
        },
        Action::Forward(fw) => forwards(fw, late),
    }
}

fn forwards(fw: &Forward, late: impl Fn(u64) -> String) -> String {
    // Only where it goes: whose API is at that address, nobody here can know.
    let answer = match &fw.to {
        None => format!("gets the real answer{}", late(fw.delay_ms.saturating_add(fw.response_delay_ms))),
        Some(to) if fw.rewrite.is_none() && fw.response_delay_ms == 0 => format!("goes to {to}{}", late(fw.delay_ms)),
        Some(to) => format!("goes to {to}{}, and its answer comes back{}", late(fw.delay_ms), late(fw.response_delay_ms)),
    };
    let Some(rw) = &fw.rewrite else { return answer };
    let place = |pointer: &str| if pointer.is_empty() { "the list".to_string() } else { quoted(pointer.trim_start_matches('/')) };
    let mut with = Vec::new();
    if let ([only], None, None, true) = (rw.set.as_slice(), &rw.merge, rw.status, rw.headers.is_empty())
        && only.value.as_array().is_some_and(Vec::is_empty)
    {
        with.push(format!("nothing in {}", place(&only.pointer)));
    } else {
        with.extend(rw.status.map(|s| format!("the status {s}")));
        let mut changed: Vec<String> = rw.set.iter().map(|s| if s.pointer.is_empty() { "the whole body".into() } else { place(&s.pointer) }).collect();
        match rw.merge.as_ref().map(|m| m.as_object()) {
            Some(Some(m)) => changed.extend(m.keys().map(|k| quoted(k))),
            Some(None) => changed.push("the whole body".into()),
            None => {}
        }
        changed.extend(rw.headers.keys().map(|h| format!("header {}", quoted(h))));
        if !changed.is_empty() {
            with.push(format!("a changed {}", changed.join(", ")));
        }
    }
    let statuses: Vec<String> = rw.only_status.iter().map(|s| s.to_string()).collect();
    let more = if rw.only_if.is_empty() { "" } else { " and holds what the rule asks for" };
    format!("{answer} with {}, if that is a {}{more}", with.join(" and "), statuses.join(" or "))
}

/// The limits that nothing else tells.
fn when(rule: &Rule) -> String {
    let l = &rule.limits;
    let seconds = |ms: u64| ms as f64 / 1000.0;
    let all: Vec<String> = [
        l.probability.filter(|p| *p < 1.0).map(|p| {
            // Three figures of what it is away from 0 or from 100, whichever is nearer.
            let near = p.min(1.0 - p) * 100.0;
            let digits = (2.0 - near.log10().floor()).clamp(0.0, 17.0) as usize;
            let percent = format!("{:.digits$}", p * 100.0);
            format!("in {} % of cases, by chance", if percent.contains('.') { percent.trim_end_matches('0').trim_end_matches('.') } else { &percent })
        }),
        l.window_ms.map(|ms| format!("until {} s after it was armed", seconds(ms))),
    ].into_iter().flatten().collect();
    if all.is_empty() { String::new() } else { format!(", {}", all.join(", ")) }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_rule_is_one_plain_sentence() {
        for (rule, left, sentence) in [
            ("match: { host: h, method: get, path: /a }, respond: { status: 503, body: { x: hush } }", Some(1), "The next GET /a on h gets a 503 from zesty-fault-proxy."),
            ("match: { host: h, path: /a }, respond: { status: 503, delay_ms: 1500 }", None, "Every request for /a on h gets a 503 from zesty-fault-proxy 1.5 s late."),
            ("match: { path: '/**', method: [GET, HEAD] }, respond: { sequence: [{ status: 503 }, { body: hush }] }", Some(3), "Each of the next 3: GET or HEAD gets from zesty-fault-proxy 503, then always 200."),
            ("match: { host: h, path: '/**' }, fail: { kind: reset }", None, "Every request to h is cut off without an answer."),
            ("match: { host: h, path_regex: '/a/[0-9]+' }, fail: { kind: hang, for_ms: 2000 }", None, "Every request for a path like \"/a/[0-9]+\" on h gets no answer for 2 s, and is then cut off."),
            ("match: { path: /a }, fail: { kind: hang }", None, "Every request for /a gets no answer."),
            ("match: { path: /a }, fail: { kind: truncate, after_bytes: 10 }", None, "Every request for /a gets the real answer, cut off after 10 bytes."),
            ("match: { path: /a }, fail: { kind: slow_body, bytes_per_sec: 5 }", None, "Every request for /a gets the real answer at 5 bytes a second."),
            ("match: { path: /a }, fail: { kind: malformed }", None, "Every request for /a gets a broken answer from zesty-fault-proxy."),
            ("match: { path: /a, method: WEBSOCKET }, fail: { kind: cut }", None, "Every WEBSOCKET /a is cut off as soon as it is open."),
            ("match: { path: /a, method: WEBSOCKET }, fail: { kind: cut, after_ms: 0 }", None, "Every WEBSOCKET /a is cut off as soon as it is open."),
            ("match: { path: /a, method: WEBSOCKET }, fail: { kind: cut, after_ms: 1500, code: 1011 }", Some(1), "The next WEBSOCKET /a is closed with code 1011 1.5 s after it opens."),
            ("match: { path: /a }, throttle: { latency_ms: 300, up_kbps: 8, down_kbps: 64 }", None, "Every request for /a gets its real answer 0.3 s late, sent at 8 kbit/s and received at 64 kbit/s."),
            ("match: { path: /a }, block: {}", None, "Every request for /a gets a 403 from zesty-fault-proxy."),
            ("match: { path: /a }, pass: true", None, "Every request for /a goes on to the real API."),
            ("match: { path: /a }, block: {}, limits: { probability: 1 }", None, "Every request for /a gets a 403 from zesty-fault-proxy."), // no chance in it
            ("match: { path: /a }, block: {}, limits: { probability: 0.33333 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 33.3 % of cases, by chance."),
            ("match: { path: /a }, block: {}, limits: { probability: 0.9933333 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 99.333 % of cases, by chance."),
            ("match: { path: /a }, forward: { delay_ms: 1000, response_delay_ms: 500 }", None, "Every request for /a gets the real answer 1.5 s late."),
            ("match: { path: /a }, forward: { to: 'http://localhost:3000' }", None, "Every request for /a goes to http://localhost:3000."),
            ("match: { path: /a }, forward: { to: 'http://localhost:3000', delay_ms: 1000, rewrite: { status: 500 } }", None, "Every request for /a goes to http://localhost:3000 1 s late, and its answer comes back with the status 500, if that is a 200."),
            ("match: { path: /a }, forward: { to: 'http://localhost:3000', response_delay_ms: 5000 }", None, "Every request for /a goes to http://localhost:3000, and its answer comes back 5 s late."),
            ("match: { path: /a }, forward: { rewrite: { set: [{ pointer: /data/bills, value: [] }] } }", None, "Every request for /a gets the real answer with nothing in \"data/bills\", if that is a 200."),
            ("match: { path: /a }, forward: { rewrite: { status: 500, set: [{ pointer: /n, value: hush }], merge: { name: hush }, headers: { x-a: hush } } }", None, "Every request for /a gets the real answer with the status 500 and a changed \"n\", \"name\", header \"x-a\", if that is a 200."),
            ("match: { path: /a }, forward: { rewrite: { status: 502, only_status: [404, 410], only_if: [{ pointer: /x, exists: true }] } }", None, "Every request for /a gets the real answer with the status 502, if that is a 404 or 410 and holds what the rule asks for."),
            ("match: { path: /a }, block: {}, limits: { probability: 0.0001 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 0.01 % of cases, by chance."),
            ("match: { path: /a }, block: {}, limits: { probability: 0.9999 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 99.99 % of cases, by chance."),
            ("match: { path: /a }, block: {}, limits: { probability: 0.99999 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 99.999 % of cases, by chance."),
            ("match: { path: /a }, block: {}, limits: { probability: 0.333 }", None, "Every request for /a gets a 403 from zesty-fault-proxy, in 33.3 % of cases, by chance."),
            ("match: { path: /a, query: { q: hush }, headers: { x-key: hush }, body: [{ pointer: /p, equals: hush }] }, block: { status: 429 }", None, "Every request for /a, if the query key \"q\" and the header \"x-key\" and its body fit, gets a 429 from zesty-fault-proxy."),
            ("match: { path: /a, headers: { x-key: hush } }, block: {}, limits: { probability: 0.1, after: 2, window_ms: 5000 }", None, "After 2 more, every request for /a, if the header \"x-key\" fits, gets a 403 from zesty-fault-proxy, in 10 % of cases, by chance, until 5 s after it was armed."),
        ] {
            let doc = crate::rules::parse(&format!("version: 1\nrules: [{{ {rule} }}]\n")).unwrap_or_else(|e| panic!("{rule}: {e}"));
            assert_eq!(says(&doc.rules[0], Now { left, ..Default::default() }), sentence);
        }
        let of = |rule: &str, now: Now| says(&crate::rules::parse(&format!("version: 1\nrules: [{{ match: {{ path: /a }}, {rule} }}]\n")).unwrap().rules[0], now);
        let twice = "block: {}, limits: { times: 2, window_ms: 1000 }";
        const WHOLE: &str = "Each of the next 2: request for /a gets a 403 from zesty-fault-proxy, until 1 s after it was armed.";
        assert_eq!(of(twice, Now { left: Some(0), hits: 2, spent: Some(Spent::UsedUp), ..Default::default() }), format!("Used up: {WHOLE}"));
        assert_eq!(of(twice, Now { left: Some(1), hits: 1, spent: Some(Spent::Expired), ..Default::default() }), format!("Its time is over: {WHOLE}"));
        // Only what is still to come.
        let row = "respond: { sequence: [{ status: 503, delay_ms: 500 }, { status: 502 }, { status: 200 }] }";
        for (left, hits, sentence) in [
            (None, 0, "Every request for /a gets from zesty-fault-proxy 503 (0.5 s late), 502, then always 200."),
            (None, 1, "Every request for /a gets from zesty-fault-proxy 502, then always 200."),
            (None, 7, "Every request for /a gets a 200 from zesty-fault-proxy."),
            (Some(1), 1, "The next request for /a gets a 502 from zesty-fault-proxy."),
            (Some(2), 0, "Each of the next 2: request for /a gets from zesty-fault-proxy 503 (0.5 s late), then 502."),
        ] {
            assert_eq!(of(row, Now { left, hits, ..Default::default() }), sentence);
        }
    }
}
