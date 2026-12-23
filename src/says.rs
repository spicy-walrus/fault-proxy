//! What an armed rule still does, in one plain sentence: for the app, an agent and the command line alike, and the first
//! sentence of `fail`. It names headers and query keys, never their values, and nothing of a body.

use crate::rules::{Action, FailKind, Forward, Match, Methods, Respond, Rule, Throttle};

/// Why a rule does nothing any more.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Spent {
    UsedUp,
    Expired,
}

/// `left`: how many more times it fires; None: any number.
pub fn says(rule: &Rule, left: Option<u64>, spent: Option<Spent>) -> String {
    let what = |left| format!("{} {}{}.", subject(&rule.matcher, left), does(&rule.action), when(rule));
    match spent {
        None => what(left),
        Some(Spent::UsedUp) => format!("Used up: {}", what(rule.limits.times)),
        Some(Spent::Expired) => format!("Its time is over: {}", what(left)),
    }
}

/// `The next GET /v1/bills on api.example.com`.
pub fn subject(m: &Match, times: Option<u64>) -> String {
    let method = match &m.method {
        None => "request".into(),
        Some(Methods::One(m)) => m.to_ascii_uppercase(),
        Some(Methods::Many(ms)) => ms.iter().map(|m| m.to_ascii_uppercase()).collect::<Vec<_>>().join(" or "),
    };
    let on = m.host.as_ref().map(|h| format!(" on {h}")).unwrap_or_default();
    let to = match (&m.path, &m.path_regex) {
        (Some(p), _) if p != "/**" => format!("{method}{} {p}{on}", if m.method.is_some() { "" } else { " for" }),
        (_, Some(r)) => format!("{method} for a path like {r}{on}"),
        _ => m.host.as_ref().map_or(method.clone(), |h| format!("{method} to {h}")),
    };
    let named = |what: &str, names: Vec<&String>| match names.as_slice() {
        [] => None,
        [one] => Some(format!("the {what} {one}")),
        many => Some(format!("the {what}s {}", many.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(" and "))),
    };
    let only: Vec<String> = [named("query key", m.query.keys().collect()), named("header", m.headers.keys().collect()), (!m.body.is_empty()).then(|| "its body".into())].into_iter().flatten().collect();
    let only = if only.is_empty() { String::new() } else { format!(", if {} fit{},", only.join(" and "), if only.len() == 1 && m.query.len() + m.headers.len() < 2 { "s" } else { "" }) };
    match times {
        None => format!("Every {to}{only}"),
        Some(1) => format!("The next {to}{only}"),
        Some(n) => format!("Each of the next {n}: {to}{only}"),
    }
}

/// What the app gets, without the full stop.
pub fn does(action: &Action) -> String {
    let late = |ms: u64| if ms == 0 { String::new() } else { format!(" {} s late", ms as f64 / 1000.0) };
    match action {
        Action::Respond(Respond { answer, sequence }) if sequence.is_empty() => format!("gets a {} from fault-proxy{}", answer.status.unwrap_or(200), late(answer.delay_ms.unwrap_or(0))),
        Action::Respond(Respond { sequence, .. }) => format!("gets from fault-proxy, one after the other, {}", sequence.iter().map(|a| a.status.unwrap_or(200).to_string()).collect::<Vec<_>>().join(", ")),
        Action::Block(b) => format!("gets a {} from fault-proxy", b.status.unwrap_or(403)),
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
            FailKind::Malformed => "gets a broken answer from fault-proxy".into(),
        },
        Action::Forward(fw) => forwards(fw, late),
    }
}

fn forwards(fw: &Forward, late: impl Fn(u64) -> String) -> String {
    let answer = fw.to.as_ref().map_or("gets the real answer".into(), |to| format!("goes to {to}, not to the real API,"));
    let answer = format!("{answer}{}", late(fw.delay_ms.saturating_add(fw.response_delay_ms)));
    let Some(rw) = &fw.rewrite else { return answer.trim_end_matches(',').into() };
    let place = |pointer: &str| if pointer.is_empty() { "the list".to_string() } else { pointer.trim_start_matches('/').to_string() };
    let mut with = Vec::new();
    if let ([only], None, None, true) = (rw.set.as_slice(), &rw.merge, rw.status, rw.headers.is_empty())
        && only.value.as_array().is_some_and(Vec::is_empty)
    {
        with.push(format!("nothing in {}", place(&only.pointer)));
    } else {
        with.extend(rw.status.map(|s| format!("the status {s}")));
        let mut changed: Vec<String> = rw.set.iter().map(|s| if s.pointer.is_empty() { "the whole body".into() } else { place(&s.pointer) }).collect();
        match rw.merge.as_ref().map(|m| m.as_object()) {
            Some(Some(m)) => changed.extend(m.keys().cloned()),
            Some(None) => changed.push("the whole body".into()),
            None => {}
        }
        changed.extend(rw.headers.keys().map(|h| format!("header {h}")));
        if !changed.is_empty() {
            with.push(format!("a changed {}", changed.join(", ")));
        }
    }
    format!("{answer} with {}", with.join(" and "))
}

/// The limits that `left` doesn't tell.
fn when(rule: &Rule) -> String {
    let l = &rule.limits;
    let seconds = |ms: u64| ms as f64 / 1000.0;
    let all: Vec<String> = [
        l.probability.filter(|p| *p < 1.0).map(|p| format!("in {} % of cases, by chance", (p * 1000.0).round() / 10.0)),
        (l.after > 0).then(|| format!("after the first {}", l.after)),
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
            ("match: { host: h, method: get, path: /a }, respond: { status: 503, body: { x: hush } }", Some(1), "The next GET /a on h gets a 503 from fault-proxy."),
            ("match: { host: h, path: /a }, respond: { status: 503, delay_ms: 1500 }", None, "Every request for /a on h gets a 503 from fault-proxy 1.5 s late."),
            ("match: { path: '/**', method: [GET, HEAD] }, respond: { sequence: [{ status: 503 }, { body: hush }] }", Some(3), "Each of the next 3: GET or HEAD gets from fault-proxy, one after the other, 503, 200."),
            ("match: { host: h, path: '/**' }, fail: { kind: reset }", None, "Every request to h is cut off without an answer."),
            ("match: { host: h, path_regex: '/a/[0-9]+' }, fail: { kind: hang, for_ms: 2000 }", None, "Every request for a path like /a/[0-9]+ on h gets no answer for 2 s, and is then cut off."),
            ("match: { path: /a }, fail: { kind: hang }", None, "Every request for /a gets no answer."),
            ("match: { path: /a }, fail: { kind: truncate, after_bytes: 10 }", None, "Every request for /a gets the real answer, cut off after 10 bytes."),
            ("match: { path: /a }, fail: { kind: slow_body, bytes_per_sec: 5 }", None, "Every request for /a gets the real answer at 5 bytes a second."),
            ("match: { path: /a }, fail: { kind: malformed }", None, "Every request for /a gets a broken answer from fault-proxy."),
            ("match: { path: /a }, throttle: { latency_ms: 300, up_kbps: 8, down_kbps: 64 }", None, "Every request for /a gets its real answer 0.3 s late, sent at 8 kbit/s and received at 64 kbit/s."),
            ("match: { path: /a }, block: {}", None, "Every request for /a gets a 403 from fault-proxy."),
            ("match: { path: /a }, pass: true", None, "Every request for /a goes on to the real API."),
            ("match: { path: /a }, block: {}, limits: { probability: 1 }", None, "Every request for /a gets a 403 from fault-proxy."), // no chance in it
            ("match: { path: /a }, forward: { delay_ms: 1000, response_delay_ms: 500 }", None, "Every request for /a gets the real answer 1.5 s late."),
            ("match: { path: /a }, forward: { to: 'http://localhost:3000' }", None, "Every request for /a goes to http://localhost:3000, not to the real API."),
            ("match: { path: /a }, forward: { rewrite: { set: [{ pointer: /data/bills, value: [] }] } }", None, "Every request for /a gets the real answer with nothing in data/bills."),
            ("match: { path: /a }, forward: { rewrite: { status: 500, set: [{ pointer: /n, value: hush }], merge: { name: hush }, headers: { x-a: hush } } }", None, "Every request for /a gets the real answer with the status 500 and a changed n, name, header x-a."),
            ("match: { path: /a, query: { q: hush }, headers: { x-key: hush }, body: [{ pointer: /p, equals: hush }] }, block: { status: 429 }", None, "Every request for /a, if the query key q and the header x-key and its body fit, gets a 429 from fault-proxy."),
            ("match: { path: /a, headers: { x-key: hush } }, block: {}, limits: { probability: 0.1, after: 2, window_ms: 5000 }", None, "Every request for /a, if the header x-key fits, gets a 403 from fault-proxy, in 10 % of cases, by chance, after the first 2, until 5 s after it was armed."),
        ] {
            let doc = crate::rules::parse(&format!("version: 1\nrules: [{{ {rule} }}]\n")).unwrap_or_else(|e| panic!("{rule}: {e}"));
            assert_eq!(says(&doc.rules[0], left, None), sentence);
        }
        let once = crate::rules::parse("version: 1\nrules: [{ match: { path: /a }, block: {}, limits: { times: 2, window_ms: 1000 } }]\n").unwrap();
        assert_eq!(says(&once.rules[0], Some(0), Some(Spent::UsedUp)), "Used up: Each of the next 2: request for /a gets a 403 from fault-proxy, until 1 s after it was armed.");
        assert!(says(&once.rules[0], Some(2), Some(Spent::Expired)).starts_with("Its time is over: Each"));
    }
}
