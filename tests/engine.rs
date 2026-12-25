#![allow(clippy::unwrap_used)] // tests panic on purpose
//! Contract cases from docs/spec/06-contract-tests.md that the engine owns (numbers in brackets).

use std::time::{Duration, Instant};

use fault_proxy::engine::{Counter, Decision, Engine, Explained, Request};
use fault_proxy::flows::{Flow, FlowLog, NewFlow};
use fault_proxy::rules::{self, Action};
use serde_json::json;

fn engine(yaml: &str) -> (Engine, Instant) {
    let now = Instant::now();
    (Engine::new(&rules::parse(yaml).expect("valid rules"), 42, now).expect("engine"), now)
}

fn get(path: &str) -> Request<'_> {
    Request { host: "api.example.com", method: "GET", path, ..Default::default() }
}

fn rule_id(d: &Decision) -> Option<&str> {
    match d {
        Decision::Rule { rule_id, .. } => Some(rule_id),
        _ => None,
    }
}

fn status(d: &Decision) -> Option<u16> {
    match d {
        Decision::Rule { action: Action::Respond(r), .. } => r.answer.status,
        _ => None,
    }
}

#[test]
fn a_rule_that_never_applies_is_named_as_the_list_of_rules_names_it() {
    let (e, _) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - { match: { path: /a }, block: {} }\n  - { match: { host: b.test }, block: {} }\n");
    let idle = e.idle_rules();
    assert!(idle.len() == 1 && idle[0].starts_with(&format!("{}: host b.test", e.rules()[1].id)), "{idle:?}");
}

#[test]
fn the_parser_agrees_with_the_schema_on_the_shared_corpus() {
    // The same files scripts/check_schema.py checks against the JSON Schema: examples and valid/ parse,
    // each file in invalid/ (one problem each, mostly) is refused.
    let yaml = |dir: &str| -> Vec<std::path::PathBuf> {
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|e| e == "yaml")).collect();
        files.sort();
        files
    };
    for path in yaml("examples").into_iter().chain(yaml("tests/rules-corpus/valid")) {
        rules::parse(&std::fs::read_to_string(&path).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    let (valid, invalid) = (yaml("tests/rules-corpus/valid"), yaml("tests/rules-corpus/invalid"));
    assert!(valid.len() >= 4 && invalid.len() >= 12, "the corpus is there: {} valid, {} invalid", valid.len(), invalid.len());
    // Each invalid file says why it must be refused (`# rejects: ...`): refused for another reason doesn't count.
    for path in invalid {
        let text = std::fs::read_to_string(&path).unwrap();
        let reason = text.lines().next().and_then(|l| l.strip_prefix("# rejects: ")).unwrap_or_else(|| panic!("{}: no # rejects line", path.display()));
        let err = rules::parse(&text).err().map(|e| e.to_string()).unwrap_or_else(|| panic!("{} should be refused", path.display()));
        assert!(err.contains(reason), "{} refused, but not for {reason:?}: {err}", path.display());
    }
}

#[test]
fn the_parser_and_the_schema_judge_the_same_cases_alike() {
    // scripts/check_schema.py asks the schema about the same file.
    let cases: serde_json::Value = serde_saphyr::from_str(&std::fs::read_to_string("tests/rules-corpus/cases.yaml").unwrap()).unwrap();
    let mut wrong = Vec::new();
    for (kind, list) in cases.as_object().unwrap().iter().filter(|(kind, _)| *kind != "spelling") {
        for case in list.as_array().unwrap() {
            let doc = case.get("doc").cloned().unwrap_or_else(|| serde_json::json!({"version": 1, "rules": [case["rule"]]})).to_string();
            match (kind.as_str(), rules::parse(&doc)) {
                ("valid", Ok(_)) => {}
                ("invalid", Err(e)) if e.to_string().contains(case["rejects"].as_str().unwrap()) => {}
                ("invalid", Ok(_)) => wrong.push(format!("accepted: {doc}")),
                (_, Err(e)) => wrong.push(format!("{kind}: {doc}\n    says: {e}")),
                other => panic!("{other:?}"),
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// The body a one-rule document answers with, `body` being its lines in YAML.
fn body_of(body: &str) -> Result<serde_json::Value, String> {
    let doc = rules::parse(&format!("version: 1\nrules:\n  - match: {{}}\n    respond:\n      status: 200\n      body:\n{body}")).map_err(|e| e.to_string())?;
    let Action::Respond(r) = &doc.rules[0].action else { panic!("it responds") };
    Ok(r.answer.body.clone().unwrap_or_default())
}

#[test]
fn an_unquoted_value_arrives_as_it_was_written_or_is_refused() {
    let cases: serde_json::Value = serde_saphyr::from_str(&std::fs::read_to_string("tests/rules-corpus/cases.yaml").unwrap()).unwrap();
    let mut wrong = Vec::new();
    for case in cases["spelling"].as_array().unwrap() {
        for written in case["written"].as_array().unwrap().iter().map(|w| w.as_str().unwrap()) {
            // The same inside braces, where a comma ends a value.
            let got = if written.contains(',') { body_of(&format!("        v: {written}\n")) } else { body_of(&format!("        {{ a: 1, v: {written} }}\n")) };
            let block = body_of(&format!("        v: {written}\n")).map(|b| b["v"].clone());
            let right = match (case.get("arrives").and_then(|a| a.as_str()), case.get("refused").and_then(|r| r.as_str())) {
                (Some("text"), _) => block.as_ref().is_ok_and(|v| v == written),
                (Some("same"), _) => block.as_ref().is_ok_and(|v| !v.is_string() && serde_json::to_string(v).unwrap() == written),
                (Some("nothing"), _) => block.as_ref().is_ok_and(|v| v.is_null()),
                _ if case.get("warned").is_some() => {
                    let sent = written.trim_end_matches('0');
                    let sent = if sent.ends_with('.') { format!("{sent}0") } else { sent.to_string() };
                    let said = fault_proxy::yaml::warnings(&format!("a:\n  v: {written}\n"));
                    block.as_ref().is_ok_and(|v| serde_json::to_string(v).unwrap() == sent) && said == [format!("line 2: {written} is sent as {sent}; for text, put it in quotes")]
                }
                (_, Some(why)) => fault_proxy::yaml::warnings(&format!("v: {written}\n")).is_empty() && block.as_ref().is_err_and(|e| e.contains(why)),
                other => panic!("{other:?}"),
            };
            if !right || block.is_ok() != got.is_ok() {
                wrong.push(format!("{written:?}: {block:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

#[test]
fn what_is_quoted_a_key_or_json_is_left_alone() {
    let read = |body: &str| body_of(body).unwrap();
    assert_eq!(read("        a: \"0x10\"\n        b: '1.50'\n        c: |-\n          1e3\n        d: !!str 0x10\n"), json!({"a": "0x10", "b": "1.50", "c": "1e3", "d": "0x10"}));
    assert_eq!(read("        no: 1\n        on: 2\n        Null_: 3\n"), json!({"no": 1, "on": 2, "Null_": 3}));
    // An answer pasted from the API is JSON, and its numbers are JSON's.
    assert_eq!(read("        {\"price\": 12.50, \"all\": [1.10, 1e3, {\"deep\": 2.00}], \"ok\": true}\n"), json!({"price": 12.5, "all": [1.1, 1000.0, {"deep": 2.0}], "ok": true}));
    assert!(body_of("        {\"price\": 0x10}\n").unwrap_err().contains("would become 16"), "which JSON doesn't have");
    let warned = |text: &str| fault_proxy::yaml::warnings(text).len();
    assert_eq!((warned("a: {\"price\": 12.50}\n"), warned("a: {price: 12.50}\n"), warned("a: '12.50'\n"), warned("12.50: a\n")), (0, 1, 0, 0));
    // Where zesty reads the number itself, the zero can't matter. The same words in an answer are the app's.
    assert_eq!(warned("rules: [{ match: {}, pass: true, limits: { probability: 0.50 } }]\n"), 0);
    assert_eq!(warned("rules: [{ match: {}, respond: { status: 200, body: { limits: { probability: 0.50 } } } }]\n"), 1);
    assert_eq!(rules::parse("version: 1\nrules: [{ match: {}, pass: true, limits: { probability: 0.50 } }]\n").unwrap().rules[0].limits.probability, Some(0.5));
    // A whole document in JSON is read as before.
    for number in ["12.50", "1e3", "1E+2", "0.12345678901234567890"] {
        let doc = rules::parse(&format!(r#"{{"version": 1, "rules": [{{"match": {{}}, "respond": {{"status": 200, "body": [{number}, "NO", true, null]}}}}]}}"#)).unwrap();
        let Action::Respond(r) = &doc.rules[0].action else { panic!("it responds") };
        assert_eq!(r.answer.body, Some(json!([number.parse::<f64>().unwrap(), "NO", true, null])), "{number}");
    }
    // Every problem is named, and each once, though an alias repeats it.
    let why = body_of("        a: &x [0x10, True]\n        b: *x\n        c: 1_000\n").unwrap_err();
    assert_eq!(why.lines().count(), 3, "{why}");
    assert!(why.contains("line 7: True would become true: write true, or \"True\" in quotes") && why.contains("line 9: 1_000"), "{why}");
}

#[test]
fn a_null_key_or_one_after_an_alias_is_still_a_key() {
    assert_eq!(body_of("        a: &x hi\n        b: *x\n        True: 1\n").map_err(|e| e.contains("would become")), Err(false), "a key is not a value: the reader says what it thinks of it");
    let why = body_of("        a: &x hi\n        b: *x\n        c: True\n").unwrap_err();
    assert!(why.contains("line 9: True would become true"), "{why}");
}

#[test]
fn words_reach_every_part_of_a_rule_as_written() {
    let doc = rules::parse("version: 1\nredact: [no, y]\nrules:\n  - id: off\n    match: { headers: { x: on, y: 0123 }, query: { q: no }, body: [{ pointer: /c, equals: NO }] }\n    respond: { status: 200, headers: { x-a: yes, x-b: 0123 } }\nexpect: [{ name: n, match: {}, count: 0 }]\n").unwrap();
    let r = serde_json::to_value(&doc.rules[0]).unwrap();
    assert_eq!((&r["id"], &r["match"]["headers"], &r["match"]["query"]["q"], &r["match"]["body"][0]["equals"]), (&json!("off"), &json!({"x": "on", "y": "0123"}), &json!("no"), &json!("NO")));
    assert_eq!((&r["respond"]["headers"], &doc.redact, doc.expect[0].name.as_str()), (&json!({"x-a": "yes", "x-b": "0123"}), &vec!["no".to_string(), "y".into()], "n"));
    let why = rules::parse("version: 1\nrules: [{ match: {}, pass: yes }]\n").unwrap_err().to_string();
    assert!(why.contains("line 2") && why.contains("bool"), "a yes is no true: {why}");
}

#[test]
fn validation_names_the_rule_and_the_problem() {
    let err = rules::parse(
        "version: 1\nrules:\n  - id: mid-star\n    match: { path: \"/v1/**/x\" }\n    respond: { status: 503 }\n  - id: cut\n    match: { path: /x }\n    fail: { kind: truncate }\n  - id: escape\n    match: { path: /y }\n    respond: { status: 200, body_file: ../../etc/passwd }\n",
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("mid-star: ** is only allowed at the end"), "{err}");
    assert!(err.contains("cut: fail.kind truncate needs after_bytes"), "{err}");
    assert!(err.contains("escape: body_file must stay inside the rules folder"), "{err}");
}

#[test]
fn first_match_wins_and_an_armed_rule_can_go_first() {
    // [6]
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: broad\n    match: { path: /v1/** }\n    respond: { status: 500 }\n  - id: narrow\n    match: { path: /v1/bills }\n    respond: { status: 503 }\n",
    );
    assert_eq!(rule_id(&e.decide(&get("/v1/bills"), now)), Some("broad"));
    let step: rules::Rule = serde_json::from_value(json!({"id": "step", "match": {"path": "/v1/bills"}, "respond": {"status": 429}})).unwrap();
    e.arm(step, true, now).unwrap();
    assert_eq!(status(&e.decide(&get("/v1/bills"), now)), Some(429));
    assert!(e.disarm("step"));
    assert_eq!(rule_id(&e.decide(&get("/v1/bills"), now)), Some("broad"));
}

#[test]
fn path_patterns_and_query() {
    // [7]
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: one-segment\n    match: { path: \"/v1/accounts/{id}/bills\" }\n    respond: { status: 503 }\n  - id: rest\n    match: { path: /v2/** }\n    respond: { status: 500 }\n  - id: by-query\n    match: { path: /v3/search, query: { page: \"2\", debug: { absent: true } } }\n    respond: { status: 418 }\n",
    );
    assert_eq!(rule_id(&e.decide(&get("/v1/accounts/123/bills"), now)), Some("one-segment"));
    assert_eq!(e.decide(&get("/v1/accounts/1/2/bills"), now), Decision::Forward, "{{id}} is exactly one segment");
    assert_eq!(e.decide(&get("/v1/accounts//bills"), now), Decision::Forward, "{{id}} is not empty");
    assert_eq!(rule_id(&e.decide(&get("/v2"), now)), Some("rest"));
    assert_eq!(rule_id(&e.decide(&get("/v2/a/b/c"), now)), Some("rest"));
    let q = |query| Request { query: Some(query), ..get("/v3/search") };
    assert_eq!(rule_id(&e.decide(&q("page=2&sort=asc"), now)), Some("by-query"), "query is ignored unless matched");
    assert_eq!(e.decide(&q("page=2&debug=1"), now), Decision::Forward);
    assert_eq!(e.decide(&q("page=3"), now), Decision::Forward);
}

#[test]
fn times_after_and_window() {
    // [8]
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: once\n    match: { path: /a }\n    respond: { status: 503 }\n    limits: { times: 1 }\n  - id: second-on\n    match: { path: /b }\n    respond: { status: 503 }\n    limits: { after: 1 }\n  - id: brief\n    match: { path: /c }\n    respond: { status: 503 }\n    limits: { window_ms: 1000 }\n",
    );
    assert_eq!(rule_id(&e.decide(&get("/a"), now)), Some("once"));
    assert_eq!(e.decide(&get("/a"), now), Decision::Forward, "exhausted rules stop matching");
    assert_eq!(e.decide(&get("/b"), now), Decision::Forward, "after: 1 skips the first match");
    assert_eq!(rule_id(&e.decide(&get("/b"), now)), Some("second-on"));
    assert_eq!(rule_id(&e.decide(&get("/c"), now + Duration::from_millis(900))), Some("brief"));
    assert_eq!(e.decide(&get("/c"), now + Duration::from_millis(1100)), Decision::Forward);
    let once = e.rules().into_iter().find(|r| r.id == "once").unwrap();
    assert_eq!((once.hits, once.remaining), (1, Some(0)));
}

#[test]
fn sequences_answer_in_order_and_repeat_the_last() {
    // [9]
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: flaky\n    match: { path: /a }\n    respond:\n      sequence:\n        - { status: 503 }\n        - { status: 500 }\n        - { status: 200, body: { ok: true } }\n",
    );
    let got: Vec<_> = (0..5).map(|_| status(&e.decide(&get("/a"), now)).unwrap()).collect();
    assert_eq!(got, [503, 500, 200, 200, 200]);
}

#[test]
fn probability_is_reproducible_with_the_same_seed() {
    // [10]
    let yaml = "version: 1\nrules:\n  - id: chaos\n    match: { path: /a }\n    fail: { kind: reset }\n    limits: { probability: 0.3 }\n";
    let pattern = |seed| {
        let now = Instant::now();
        let mut e = Engine::new(&rules::parse(yaml).unwrap(), seed, now).unwrap();
        (0..200).map(|_| e.decide(&get("/a"), now) != Decision::Forward).collect::<Vec<_>>()
    };
    assert_eq!(pattern(7), pattern(7));
    assert_ne!(pattern(7), pattern(8));
    let hits = pattern(7).iter().filter(|h| **h).count();
    assert!((35..=85).contains(&hits), "about 30% of 200, got {hits}");
}

#[test]
fn a_rule_that_would_send_a_write_upstream_obeys_the_write_block_and_local_answers_do_not() {
    let rule = |id: &str, action: &str| format!("  - id: {id}\n    match: {{ path: /{id} }}\n    {action}\n    limits: {{ times: 1 }}\n");
    let mut yaml = "version: 1\ntargets: [api.example.com]\nallow_writes:\n  - { method: POST, path: /allowed }\nrules:\n".to_string();
    for (id, action) in [
        ("respond", "respond: { status: 200 }"),
        ("block", "block: { status: 418 }"),
        ("reset", "fail: { kind: reset }"),
        ("forward", "forward: { delay_ms: 1 }"),
        ("throttle", "throttle: { latency_ms: 1 }"),
        ("pass", "pass: true"),
        ("truncate", "fail: { kind: truncate, after_bytes: 1 }"),
        ("slow", "fail: { kind: slow_body, bytes_per_sec: 1 }"),
        ("allowed", "throttle: { latency_ms: 1 }"),
    ] {
        yaml.push_str(&rule(id, action));
    }
    let (mut e, now) = engine(&yaml);
    let write = |path| Request { host: "api.example.com", method: "POST", path, ..Default::default() };
    for local in ["/respond", "/block", "/reset"] {
        assert!(rule_id(&e.decide(&write(local), now)).is_some(), "{local}: a local answer still applies to a write");
    }
    for upstream in ["/forward", "/throttle", "/pass", "/truncate", "/slow"] {
        assert_eq!(e.decide(&write(upstream), now), Decision::Blocked, "{upstream}: would send the write upstream");
        assert!(rule_id(&e.decide(&get(upstream), now)).is_some(), "{upstream}: a read still matches, and the blocked write did not use up times: 1");
    }
    assert_eq!(rule_id(&e.decide(&write("/allowed"), now)), Some("allowed"), "allow_writes lets the rule forward it");
}

#[test]
fn a_write_naming_another_host_is_held_without_using_up_a_rule() {
    let doc = rules::parse("version: 1\ntargets: [a.example]\nallow_writes: [{ method: [POST], path: /pay }]\nrules:\n  - { id: slow, match: { path: /pay }, throttle: { latency_ms: 1 }, limits: { times: 1 } }\n").unwrap();
    let mut e = Engine::new(&doc, 1, Instant::now()).unwrap();
    let mut post = |hosts: &[&str]| {
        let headers: Vec<(String, String)> = hosts.iter().map(|h| ("host".into(), h.to_string())).collect();
        e.decide(&Request { host: "a.example", method: "POST", path: "/pay", query: None, headers: &headers, body: None, body_len: 0 }, Instant::now())
    };
    for hosts in [&["b.example"][..], &["b.example:443"], &["a.example", "b.example"], &[""], &["a.example:x"]] {
        assert!(matches!(post(hosts), Decision::Blocked), "{hosts:?}");
    }
    assert!(matches!(post(&["A.example.:8443"]), Decision::Rule { .. }), "the rule still has its one use");
    assert!(matches!(post(&[]), Decision::Forward), "and now it hasn't");
}

#[test]
fn a_trailing_dot_names_the_same_host() {
    for (pattern, host, same) in [("a.example.com", "A.example.com.", true), ("*.example.com", "a.example.com.", true), ("*.example.com", "example.com.", false), ("a.example.com", "a.example.com..", false), ("a.example.com.", "a.example.com", true), ("*.example.com.", "a.example.com.", true)] {
        assert_eq!(rules::host_matches(pattern, host), same, "{pattern} {host}");
    }
}

#[test]
fn an_allowed_path_never_covers_one_that_climbs_out_of_it() {
    let doc = rules::parse("version: 1\ntargets: [api.example.com]\nallow_writes:\n  - { method: [POST], path: /pay/** }\n  - { method: [POST], path: \"/x/{id}\" }\n").unwrap();
    let mut e = Engine::new(&doc, 1, Instant::now()).unwrap();
    let mut post = |path: &str| {
        let req = Request { host: "api.example.com", method: "POST", path, query: None, headers: &[], body: None, body_len: 0 };
        matches!(e.decide(&req, Instant::now()), Decision::Forward)
    };
    for sent in ["/pay/1", "/pay/a..b", "/pay/.well-known", "/pay/...", "/pay/1%2f2", "/pay/100%25", "/x/7"] {
        assert!(post(sent), "{sent}");
    }
    for held in ["/pay/../admin", "/pay/./1", "/pay/%2e%2E/admin", "/pay/.%2e/a", "/pay/..%2fadmin", "/pay/..%5Cadmin", "/pay/..\\admin", "/pay/..;x/a", "/pay/..%3Bx/a", "/pay/%252e%252e/a", "/pay/%25%32%65%25%32%65/admin", "/pay/%2525252525252e%2525252525252e/a", "/x/..", "/x/..%2f..%2fadmin"] {
        assert!(!post(held), "{held}");
    }
}

#[test]
fn writes_to_targets_are_blocked_unless_answered_or_allowed() {
    // [14]
    let (mut e, now) = engine(
        "version: 1\ntargets: [api.example.com]\nallow_writes:\n  - { method: POST, path: /v1/feedback }\nrules:\n  - id: local-submit\n    match: { method: POST, path: /v1/readings }\n    respond: { status: 200 }\n",
    );
    let post = |host, path| Request { host, method: "POST", path, ..Default::default() };
    assert_eq!(e.decide(&post("api.example.com", "/v1/payments"), now), Decision::Blocked);
    assert_eq!(rule_id(&e.decide(&post("api.example.com", "/v1/readings"), now)), Some("local-submit"));
    assert_eq!(e.decide(&post("api.example.com", "/v1/feedback"), now), Decision::Forward);
    assert_eq!(e.decide(&post("other.example.com", "/v1/payments"), now), Decision::Forward, "non-targets are not ours");
    assert_eq!(e.decide(&get("/v1/payments"), now), Decision::Forward, "reads pass");
    e.write_block = false;
    assert_eq!(e.decide(&post("api.example.com", "/v1/payments"), now), Decision::Forward);
}

#[test]
fn body_and_header_matching() {
    let (mut e, now) = engine(
        "version: 1\ntargets: [api.example.com]\nrules:\n  - id: big-reading\n    match: { method: POST, path: /r, body: [{ pointer: /reading, exists: true }, { pointer: /unit, equals: kWh }], headers: { x-app-version: { regex: \"^26\\\\.\" } } }\n    respond: { status: 422 }\n",
    );
    let headers = vec![("x-app-version".to_string(), "26.50.0".to_string())];
    let body = json!({"reading": 123, "unit": "kWh"});
    let req = Request { host: "api.example.com", method: "POST", path: "/r", headers: &headers, body: Some(&body), query: None, body_len: 0 };
    assert_eq!(rule_id(&e.decide(&req, now)), Some("big-reading"));
    let wrong_unit = json!({"reading": 123, "unit": "MJ"});
    assert_eq!(e.decide(&Request { body: Some(&wrong_unit), ..req.clone() }, now), Decision::Blocked, "no rule, and writes are blocked by default");
    let old = vec![("x-app-version".to_string(), "25.1".to_string())];
    assert_eq!(e.decide(&Request { headers: &old, ..req }, now), Decision::Blocked);
}

#[test]
fn expectations_count_matches_and_check_body_keys() {
    // [20]
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: ok\n    match: { method: POST, path: /v1/readings }\n    respond: { status: 200 }\nexpect:\n  - name: submitted once with the right shape\n    match: { method: POST, path: /v1/readings }\n    count: 1\n    body_keys: [reading, date]\n  - name: no retry storm\n    match: { path: /v1/** }\n    count: { max: 2 }\n",
    );
    let body = json!({"reading": 1, "date": "2026-12-20"});
    let post = Request { host: "api.example.com", method: "POST", path: "/v1/readings", body: Some(&body), ..Default::default() };
    e.decide(&post, now);
    let results = e.verify();
    assert!(results.iter().all(|r| r.passed), "{results:?}");
    e.decide(&get("/v1/bills"), now);
    e.decide(&get("/v1/bills"), now);
    let storm = e.verify().into_iter().find(|r| r.name == "no retry storm").unwrap();
    assert_eq!((storm.count, storm.passed), (3, false));
    e.reset(now);
    assert!(e.verify().iter().all(|r| r.count == 0));
}

#[test]
fn actions_carry_through() {
    let (mut e, now) = engine("version: 1\nrules:\n  - id: drip\n    match: { path: /a }\n    fail: { kind: slow_body, bytes_per_sec: 512 }\n");
    match e.decide(&get("/a"), now) {
        Decision::Rule { action: Action::Fail(f), .. } => assert_eq!(f.bytes_per_sec, Some(512)),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_rule_without_a_name_gets_an_id_that_nobody_has_or_had() {
    let (mut e, now) = engine("version: 1\n");
    let doc = rules::parse("version: 1\nrules:\n  - match: { path: /x }\n    respond: { status: 503 }\n").unwrap();
    let a = e.arm(doc.rules[0].clone(), false, now).unwrap();
    let b = e.arm(doc.rules[0].clone(), false, now).unwrap();
    assert_ne!(a, b);
    e.disarm_all(false);
    assert!(e.rules().is_empty());
    let c = e.arm(doc.rules[0].clone(), false, now).unwrap();
    assert!(c != a && c != b, "ids aren't reused after a disarm: {a} {b} {c}");
    let mut named = doc.rules[0].clone();
    named.id = Some(format!("r{}", c[1..].parse::<u64>().unwrap() + 1)); // the id the next unnamed rule would get
    let taken = e.arm(named, false, now).unwrap();
    let d = e.arm(doc.rules[0].clone(), false, now).unwrap();
    assert_ne!(d, taken, "an unnamed rule skips an id a user chose");
    e.disarm_all(false);
    assert_eq!(e.decide(&get("/x"), now), Decision::Forward, "and with all disarmed, none is left");
}

#[test]
fn a_window_and_within_ms_include_their_last_millisecond() {
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: brief\n    match: { path: /c }\n    respond: { status: 503 }\n    limits: { window_ms: 1000 }\nexpect:\n  - name: soon\n    match: { path: /c }\n    count: 2\n    within_ms: 1000\n",
    );
    assert_eq!(rule_id(&e.decide(&get("/c"), now + Duration::from_millis(1000))), Some("brief"));
    e.decide(&get("/c"), now + Duration::from_millis(1001));
    e.decide(&get("/c"), now);
    let soon = e.verify().into_iter().next().unwrap();
    assert_eq!((soon.count, soon.passed), (2, true), "the 1001 ms request is outside within_ms");
}

#[test]
fn a_rule_matches_only_when_each_field_it_names_does() {
    let (mut e, now) = engine(
        "version: 1\nrules:\n  - id: host\n    match: { host: api.example.com, path: /h }\n    respond: { status: 503 }\n  - id: re\n    match: { path_regex: \"^/r/[0-9]+$\" }\n    respond: { status: 503 }\n  - id: q\n    match: { path: /q, query: { a: { present: true } } }\n    respond: { status: 503 }\n  - id: hdr\n    match: { path: /k, headers: { x-k: v } }\n    respond: { status: 503 }\n  - id: post\n    match: { method: POST, path: /m }\n    respond: { status: 503 }\n",
    );
    assert_eq!(rule_id(&e.decide(&get("/h"), now)), Some("host"));
    assert_eq!(e.decide(&Request { host: "other.example.com", ..get("/h") }, now), Decision::Forward);
    assert_eq!(rule_id(&e.decide(&get("/r/12"), now)), Some("re"));
    assert_eq!(e.decide(&get("/r/ab"), now), Decision::Forward);
    assert_eq!(rule_id(&e.decide(&Request { query: Some("a=1"), ..get("/q") }, now)), Some("q"));
    assert_eq!(e.decide(&Request { query: Some("b=1"), ..get("/q") }, now), Decision::Forward);
    let good = vec![("X-K".to_string(), "v".to_string())];
    let bad = vec![("x-k".to_string(), "w".to_string())];
    assert_eq!(rule_id(&e.decide(&Request { headers: &good, ..get("/k") }, now)), Some("hdr"));
    assert_eq!(e.decide(&Request { headers: &bad, ..get("/k") }, now), Decision::Forward);
    assert_eq!(e.decide(&get("/m"), now), Decision::Forward, "method must match");
}

#[test]
fn limits_and_speeds_that_make_no_sense_are_refused() {
    let err = |y: &str| rules::parse(&format!("version: 1\nrules:\n  - id: x\n    match: {{ path: /x }}\n{y}")).err().map(|e| e.to_string());
    assert!(err("    pass: false\n").unwrap().contains("pass must be true"));
    assert!(err("    respond: { status: 503 }\n    limits: { probability: 1.5 }\n").is_some());
    assert!(err("    respond: { status: 503 }\n    limits: { probability: 0 }\n").is_some());
    assert!(err("    respond: { status: 503 }\n    limits: { probability: 1 }\n").is_none());
    assert!(err("    respond: { status: 200, delay_ms: 600000 }\n").is_none());
    assert!(err("    respond: { status: 200, delay_ms: 600001 }\n").is_some());
    assert!(err("    throttle: { latency_ms: 300, down_kbps: 256, up_kbps: 64 }\n").is_none());
    for field in ["loss_pct: 5", "loss_pct: 0", "loss_pct: null"] {
        let msg = err(&format!("    throttle: {{ latency_ms: 1, {field} }}\n")).unwrap_or_else(|| panic!("{field} accepted"));
        assert!(msg.contains("loss_pct"), "{field}: refused by name: {msg}");
    }
    for field in ["down_kbps: 0", "up_kbps: 0"] {
        let msg = err(&format!("    throttle: {{ {field} }}\n")).unwrap_or_else(|| panic!("{field} accepted"));
        assert!(msg.contains("at least 1"), "{field}: {msg}");
    }
}

#[test]
fn transfer_times_round_up_and_neither_overflow_nor_divide_by_zero() {
    assert_eq!(fault_proxy::rules::transfer_ms(1000, 8), 1000, "8000 bits at 8 kbps is a second");
    assert_eq!(fault_proxy::rules::transfer_ms(1, 3), 3, "rounds up: 8 bits at 3 kbps");
    assert_eq!(fault_proxy::rules::transfer_ms(0, 64), 0);
    assert_eq!(fault_proxy::rules::transfer_ms(10, 0), 80, "0 kbps is treated as 1, never a divide by zero");
    assert_eq!(fault_proxy::rules::kbps_to_bytes_per_sec(256), 32_000);
    assert_eq!(fault_proxy::rules::bytes_us(1, 1), 1_000_000, "1 byte at 1 B/s is a second");
    assert_eq!(fault_proxy::rules::bytes_us(13, 125), 104_000, "13 bytes at 1 kbps");
    assert_eq!(fault_proxy::rules::bytes_us(1, 3), 333_334, "rounds up");
    assert_eq!(fault_proxy::rules::bytes_us(1, 1_000_000), 1, "a byte at 1 MB/s: a microsecond, not a millisecond");
    assert_eq!(fault_proxy::rules::bytes_us(5, 0), 5_000_000, "0 B/s is treated as 1");
    assert_eq!(fault_proxy::rules::kbps_to_bytes_per_sec(20_000_000_000_000_000), 2_500_000_000_000_000_000, "exact when it fits");
    assert_eq!(fault_proxy::rules::kbps_to_bytes_per_sec(u64::MAX), u64::MAX, "saturates, never overflows");
    assert_eq!(fault_proxy::rules::transfer_ms(u64::MAX as usize / 4, 1), u64::MAX, "saturates, never overflows");
}

#[test]
fn a_count_without_an_upper_end_takes_any_number_from_its_lower_one() {
    use fault_proxy::rules::Count;
    assert!(Count::Range { min: Some(1), max: None }.accepts(1));
    assert!(!Count::Range { min: Some(1), max: None }.accepts(0));
    assert_eq!(Count::Exactly(2).describe(), "2");
    assert_eq!(Count::Range { min: Some(1), max: None }.describe(), "1..");
}

#[test]
fn only_a_whole_segment_in_braces_stands_for_another() {
    use fault_proxy::rules::PathPattern;
    assert!(PathPattern::parse("/a/{}").is_err() && PathPattern::parse("/a/{x").is_err() && PathPattern::parse("/a/x}").is_err());
    assert!(PathPattern::parse("/a/{x}").unwrap().matches("/a/y"));
    assert!(!PathPattern::parse("/a/b/**").unwrap().matches("/a"), "a shorter path never matches");
}

#[test]
fn the_history_for_wait_is_capped_but_expectations_count_every_request() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\nexpect:\n  - { name: all, match: { path: /x }, count: { min: 0 } }\n");
    for _ in 0..10_005 {
        e.decide(&get("/x"), now);
    }
    let m = serde_json::from_value(json!({"path": "/x"})).unwrap();
    assert_eq!(e.count_matching(&m, now).unwrap(), 10_000, "wait sees only the newest 10,000 requests");
    assert_eq!(e.verify()[0].count, 10_005, "an expectation counted each as it happened");
}

/// Behind a rule that lets each request go on: every read ends there, so none is left for the next rule. A write that the session blocks passes it by.
#[test]
fn a_rule_that_lets_requests_go_on_takes_every_read_and_leaves_the_writes() {
    let (e, now) = engine("version: 1\ntargets: [api.example.com]\nrules: [{ id: on, match: { path: /a }, pass: true }]\n");
    for (m, all) in [
        (json!({"path": "/a", "method": "GET"}), true),
        (json!({"path": "/a", "method": ["GET", "HEAD"]}), true),
        (json!({"path": "/a", "method": "POST"}), false),
        (json!({"path": "/a", "method": ["GET", "POST"]}), false),
        (json!({"path": "/a"}), false),
    ] {
        let said = e.ahead(&serde_json::from_value(m.clone()).unwrap(), 1, now);
        assert_eq!((said.0.len(), said.1), (1, all), "{m}: {said:?}");
    }
}

/// A rule that names a method takes all of that one, and leaves those that it doesn't name.
#[test]
fn a_rule_for_one_method_takes_all_requests_of_that_method_and_no_other() {
    let (e, now) = engine("version: 1\ntargets: [api.example.com]\nrules: [{ id: gets, match: { path: /a, method: GET }, respond: { status: 503 } }]\n");
    for (m, words, none_left) in [
        (json!({"path": "/a", "method": "GET"}), 1, true),
        (json!({"path": "/a", "method": ["GET", "HEAD"]}), 1, false),
        (json!({"path": "/a"}), 1, false),
        (json!({"path": "/a", "method": "POST"}), 0, false),
    ] {
        let said = e.ahead(&serde_json::from_value(m.clone()).unwrap(), 1, now);
        assert_eq!((said.0.len(), said.1), (words, none_left), "{m}: {said:?}");
    }
}

/// `wait --since` can reach back over a reset: what came before it ends no wait of the run after it.
#[test]
fn a_reset_forgets_what_came_before_it_however_far_back_a_wait_looks() {
    let (mut e, start) = engine("version: 1\ntargets: [api.example.com]\n");
    let count = |e: &Engine, m: serde_json::Value| e.count_matching(&serde_json::from_value(m).unwrap(), start).unwrap();
    let both = |e: &Engine| [count(e, json!({"path": "/x"})), count(e, json!({"method": "WEBSOCKET", "path": "/live"}))];
    // Eight fill the history to its last byte (host 15 + method 3 + path 2 + body): forgotten too, or only one request would fit after the reset.
    let big = json!({"blob": "x"});
    for _ in 0..8 {
        e.decide(&Request { body: Some(&big), body_len: fault_proxy::engine::SEEN_BUDGET / 8 - 20, ..get("/x") }, start);
    }
    e.decide(&opening("/live"), start);
    assert_eq!(both(&e), [8, 1]);
    e.reset(start + Duration::from_secs(1));
    assert_eq!(both(&e), [0, 0]);
    for _ in 0..2 {
        e.decide(&get("/x"), start + Duration::from_secs(2));
    }
    assert_eq!(both(&e), [2, 0], "and goes on counting");
}

/// Openings of WebSockets have an eighth of the history's bytes, beside the requests: an app that opens one after the other takes no more.
#[test]
fn the_openings_of_websockets_are_kept_within_an_eighth_of_the_bytes() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    // Four fill it to the last byte: host 15 + method 9 + path 5 + query.
    let long = "q".repeat(fault_proxy::engine::SEEN_BUDGET / 32 - 29);
    for _ in 0..6 {
        e.decide(&Request { query: Some(&long), ..opening("/live") }, now);
    }
    let m = serde_json::from_value(json!({"method": "WEBSOCKET", "path": "/live"})).unwrap();
    assert_eq!(e.count_matching(&m, now), Ok(4));
}

#[test]
fn the_request_history_keeps_no_credentials_and_stays_within_its_byte_budget() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    let headers = vec![("Authorization".to_string(), "Bearer secret-1".to_string()), ("Cookie".to_string(), "sid=abc".to_string()), ("X-Trace".to_string(), "t-1".to_string())];
    e.decide(&Request { host: "api.example.com", method: "GET", path: "/me", headers: &headers, ..Default::default() }, now);
    let count = |e: &Engine, m: serde_json::Value| e.count_matching(&serde_json::from_value(m).unwrap(), now).unwrap();
    let refused = |m: serde_json::Value| e.count_matching(&serde_json::from_value(m).unwrap(), now).unwrap_err();
    // A value match on a header whose value is not kept would always count 0: it is refused with the way out.
    assert!(refused(json!({"path": "/me", "headers": {"authorization": "Bearer secret-1"}})).contains("regex"));
    assert!(refused(json!({"path": "/me", "headers": {"Cookie": "sid=abc"}})).contains("not kept"), "any case");
    assert_eq!(count(&e, json!({"path": "/me", "headers": {"authorization": {"regex": ".+"}}})), 1, "that it was sent still counts");
    assert!(refused(json!({"path": "/me", "headers": {"authorization": {"regex": "secret"}}})).contains("not kept"), "a pattern would test the placeholder, so it is refused too");
    let token = rules::parse("version: 1\ntargets: [api.example.com]\nexpect:\n  - name: e\n    match: { headers: { authorization: Bearer secret-1 } }\n    count: 1\n").unwrap();
    let (mut live, _) = engine("version: 1\ntargets: [api.example.com]\n");
    live.arm_all(vec![], token.expect, now).unwrap();
    live.decide(&Request { host: "api.example.com", method: "GET", path: "/me", headers: &headers, ..Default::default() }, now);
    assert!(live.verify()[0].passed, "an expectation sees the live request, value and all");
    assert_eq!(count(&e, json!({"path": "/me", "headers": {"x-trace": "t-1"}})), 1, "other headers are kept");

    // The budget counts raw bytes: host 15 + method 4 + path 10 + query 3 + header 8 + body. Eight such requests fill
    // 8 MiB exactly; one byte more each and only seven fit. The oldest go first.
    let meta = 15 + 4 + 10 + 3 + 8;
    let trace = vec![("x-trace".to_string(), "t".to_string())];
    let kept_of = |body_len: usize| {
        let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
        let big = json!({"blob": "x"});
        for i in 0..12 {
            let path = format!("/upload/{i:02}");
            e.decide(&Request { host: "api.example.com", method: "POST", path: &path, query: Some("q=1"), headers: &trace, body: Some(&big), body_len }, now);
        }
        let n = |m| e.count_matching(&serde_json::from_value(m).unwrap(), now).unwrap();
        (n(json!({"path": "/upload/**"})), n(json!({"path": "/upload/11"})), n(json!({"path": "/upload/00"})))
    };
    assert_eq!(fault_proxy::engine::SEEN_BUDGET, 8 * 1024 * 1024, "the documented 8 MB");
    let exact = fault_proxy::engine::SEEN_BUDGET / 8 - meta;
    assert_eq!(kept_of(exact), (8, 1, 0), "eight fill it exactly; the newest kept, the oldest gone");
    assert_eq!(kept_of(exact + 1), (7, 1, 0), "one byte over each: seven");
}

#[test]
fn verify_counts_requests_as_they_happen_so_history_loss_cannot_hide_a_violation() {
    let doc = "version: 1\ntargets: [api.example.com]\nallow_writes:\n  - { method: POST, path: /upload/** }\nexpect:\n  - name: no-deletes\n    match: { method: DELETE }\n    count: 0\n";
    let (mut e, now) = engine(doc);
    e.decide(&Request { host: "api.example.com", method: "DELETE", path: "/x", ..Default::default() }, now);
    // Newer traffic pushes the DELETE out of the history used by wait.
    let big = json!({"blob": "x"});
    for i in 0..12 {
        let path = format!("/upload/{i}");
        e.decide(&Request { host: "api.example.com", method: "POST", path: &path, body: Some(&big), body_len: 1024 * 1024, ..Default::default() }, now);
    }
    let m = |v| serde_json::from_value(v).unwrap();
    assert_eq!(e.count_matching(&m(json!({"method": "DELETE"})), now).unwrap(), 0, "gone from the history");
    let r = &e.verify()[0];
    assert_eq!((r.count, r.passed), (1, false), "but the expectation counted it when it happened");
}

#[test]
fn a_request_before_an_expectation_was_armed_does_not_count() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    e.decide(&get("/bills"), now);
    let later = now + std::time::Duration::from_millis(5);
    let doc = rules::parse("version: 1\nexpect:\n  - name: one-bill\n    match: { path: /bills }\n    count: 1\n").unwrap();
    e.arm_all(vec![], doc.expect, later).unwrap();
    assert_eq!(e.verify()[0].count, 0, "the earlier request is not this expectation's");
    e.decide(&get("/bills"), later);
    assert_eq!((e.verify()[0].count, e.verify()[0].passed), (1, true));
    e.reset(later);
    assert_eq!(e.verify()[0].count, 0, "a reset starts the count again");
}

#[test]
fn custom_credential_headers_are_kept_as_presence_only() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    let headers = vec![("x-api-key".to_string(), "k-123".to_string()), ("x-request-id".to_string(), "r-1".to_string())];
    e.decide(&Request { headers: &headers, ..get("/me") }, now);
    let n = |m| e.count_matching(&serde_json::from_value(m).unwrap(), now);
    assert!(n(json!({"headers": {"x-api-key": "k-123"}})).is_err(), "a value match on it is refused");
    assert!(n(json!({"headers": {"x-api-key": {"regex": "k-"}}})).is_err(), "nor a pattern on it");
    assert!(n(json!({"headers": {"x-access-key": "a"}})).is_err(), "any *key* header");
    assert_eq!(n(json!({"headers": {"x-api-key": {"regex": ".+"}}})).unwrap(), 1, "that it was sent is");
    assert_eq!(n(json!({"headers": {"x-request-id": "r-1"}})).unwrap(), 1, "an ordinary header keeps its value");
}

#[test]
fn a_request_that_started_before_the_arm_does_not_count_even_if_decided_after() {
    let (mut e, start) = engine("version: 1\ntargets: [api.example.com]\n");
    let armed = start + std::time::Duration::from_millis(50);
    let doc = rules::parse("version: 1\nexpect:\n  - name: one-put\n    match: { method: PUT }\n    count: 1\n    within_ms: 10\n").unwrap();
    e.arm_all(vec![], doc.expect, armed).unwrap();
    // A slow upload that began before the arm reaches the engine now, carrying its start time.
    e.decide(&Request { host: "api.example.com", method: "PUT", path: "/x", ..Default::default() }, start);
    assert_eq!(e.verify()[0].count, 0, "not this expectation's request");
}

#[test]
fn a_dropped_body_never_answers_a_body_check_in_wait() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\nallow_writes:\n  - { method: POST, path: /reading }\n");
    let body = json!({"reading": 1});
    e.decide(&Request { host: "api.example.com", method: "POST", path: "/reading", body: Some(&body), body_len: 2 * 1024 * 1024, ..Default::default() }, now);
    let n = |m| e.count_matching(&serde_json::from_value(m).unwrap(), now).unwrap();
    assert_eq!(n(json!({"path": "/reading"})), 1, "the request is in the history");
    assert_eq!(n(json!({"path": "/reading", "body": [{"pointer": "/reading", "exists": false}]})), 0, "its body is unknown, not absent");
    assert_eq!(n(json!({"path": "/reading", "body": [{"pointer": "/reading", "exists": true}]})), 0, "nor present");
    let small = json!({"reading": 2});
    e.decide(&Request { host: "api.example.com", method: "POST", path: "/reading", body: Some(&small), body_len: 12, ..Default::default() }, now);
    let kept = e.count_matching(&serde_json::from_value(json!({"path": "/reading", "body": [{"pointer": "/reading", "equals": 2}]})).unwrap(), now).unwrap();
    assert_eq!(kept, 1, "a kept body still answers");
}

#[test]
fn rule_ids_use_one_url_safe_set_of_characters() {
    assert!(rules::parse("version: 1\nrules:\n  - id: bills-503.v2_a\n    match: { path: /x }\n    block: {}\n").is_ok());
    for bad in ["\"bills down\"", "\"a/b\"", "\"50%\"", "\"\"", "\".\"", "\"..\"", "\"-x\"", &"a".repeat(65)] {
        let doc = format!("version: 1\nrules:\n  - id: {bad}\n    match: {{ path: /x }}\n    block: {{}}\n");
        assert!(rules::parse(&doc).is_err(), "{bad}");
    }
}

#[test]
fn the_history_keeps_no_value_of_a_header_named_like_a_secret() {
    for name in ["x-jwt", "x-otp", "x-pwd", "passcode", "x-csrf", "bearer", "x-signature", "Set-Cookie", "Proxy-Authorization"] {
        let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
        let headers = vec![(name.to_string(), "PRIVATE".to_string())];
        e.decide(&Request { headers: &headers, ..get("/a") }, now);
        let n = |h: serde_json::Value| e.count_matching(&serde_json::from_value(json!({"headers": {name: h}})).unwrap(), now);
        assert!(n(json!("PRIVATE")).is_err(), "{name}: its value can't be asked for");
        assert_eq!(n(json!({"regex": ".+"})), Ok(1), "{name}: that it was sent can");
    }
}

#[test]
fn arming_into_a_running_session_says_what_it_wont_do() {
    let (e, _) = engine("version: 1\ntargets: [api.example.com]\n");
    let doc = rules::parse("version: 1\ntargets: [api.example.com, other.example.com]\nallow_writes:\n  - { method: POST, path: /x }\nredact: [email]\nrules:\n  - id: here\n    match: { host: api.example.com, path: /a }\n    block: {}\n  - id: elsewhere\n    match: { host: cdn.example.net, path: /b }\n    block: {}\n").unwrap();
    let w = e.arm_warnings(&doc, "lane").join("\n");
    assert!(w.contains("other.example.com") && !w.contains("[\"api.example.com\""), "only the new target: {w}");
    assert!(w.contains("`zesty-fault-proxy --session=lane read HOST`"), "in this session, not in default: {w}");
    assert!(w.contains("allow_writes not applied") && !w.contains("redact"), "{w}");
    assert!(w.contains("elsewhere: host cdn.example.net") && !w.lines().any(|l| l.starts_with("here:")), "{w}");
    let (empty, _) = engine("version: 1\n");
    let path_only = rules::parse("version: 1\nrules:\n  - id: p\n    match: { path: /a }\n    block: {}\n").unwrap();
    assert!(empty.arm_warnings(&path_only, "lane").iter().any(|x| x.contains("never see a request")));
    let with_a_host = rules::parse("version: 1\nrules:\n  - id: p\n    match: { path: /a }\n    block: {}\n  - id: h\n    match: { host: api.example.com, path: /b }\n    block: {}\n").unwrap();
    assert!(empty.arm_warnings(&with_a_host, "lane").is_empty(), "a sibling names a host, so the path-only rule sees it");
    let clean = rules::parse("version: 1\nrules:\n  - id: ok\n    match: { host: api.example.com, path: /a }\n    block: {}\n").unwrap();
    assert!(e.arm_warnings(&clean, "lane").is_empty(), "nothing to say");
    // A wildcard on either side covers the other.
    let (wild, _) = engine("version: 1
targets: [\"*.example.com\"]
");
    assert!(wild.arm_warnings(&clean, "lane").is_empty(), "a rule under a wildcard target");
    let under = rules::parse("version: 1
rules:
  - id: w
    match: { host: \"*.example.com\", path: /a }
    block: {}
").unwrap();
    assert!(e.arm_warnings(&under, "lane").iter().all(|w| !w.contains("never applies")), "a wildcard rule over a target");
}

#[test]
fn a_fault_that_needs_the_backend_warns_when_its_write_may_never_go_there() {
    let base = "version: 1\ntargets: [api.example.com]\n";
    let allow = "allow_writes:\n  - { host: api.example.com, method: POST, path: \"/v1/{id}/pay\" }\n  - { host: localhost, method: PUT, path: /to }\n";
    let warned = |doc: &str, matcher: &str, action: &str| {
        let rules = rules::parse(&format!("version: 1\nrules:\n  - id: r\n    match: {{ {matcher} }}\n    {action}\n")).unwrap().rules;
        engine(doc).0.rule_warnings(&rules).iter().any(|w| w.starts_with("r: ") && w.contains("allow_writes"))
    };
    for action in ["forward: { delay_ms: 10 }", "fail: { kind: truncate, after_bytes: 1 }", "forward: { rewrite: { status: 500 } }", "throttle: { latency_ms: 1 }", "pass: true"] {
        assert!(warned(base, "method: POST, path: /pay", action), "{action}");
    }
    for action in ["respond: { status: 402 }", "fail: { kind: reset }", "block: {}"] {
        assert!(!warned(base, "method: POST, path: /pay", action), "answered here: {action}");
    }
    let slow = "forward: { delay_ms: 10 }";
    assert!(warned(base, "method: [PUT, POST], path: /pay", slow), "a list of writes only");
    assert!(!warned(base, "path: /pay", slow) && !warned(base, "method: [GET, POST], path: /pay", slow), "it can still see a read");
    let allowed = format!("version: 1\ntargets: [api.example.com, other.example.com]\n{allow}");
    for (matcher, warns) in [
        ("method: POST, path: /v1/7/pay", false), ("method: [PUT, POST], path: \"/v1/**\"", false), ("method: POST, path_regex: \"/v1/.*\"", false), ("method: POST, path: \"/{a}/{b}/{c}\"", false),
        ("host: \"*.example.com\", method: POST, path: /v1/7/pay", false),
        ("method: PUT, path: /v1/7/pay", true), ("method: [PUT, DELETE], path: /v1/7/pay", true), ("method: POST, path: /v2/7/pay", true), ("method: POST, path: /v1/7", true), ("method: POST, path: /v1/7/pay/now", true), ("method: POST, path: \"/v2/**\"", true),
        ("host: other.example.com, method: POST, path: /v1/7/pay", true),
    ] {
        assert_eq!(warned(&allowed, matcher, slow), warns, "{matcher}");
    }
    // Another server needs an entry that names it.
    assert!(!warned(&allowed, "method: PUT, path: /to", "forward: { to: \"http://localhost:3000\" }"));
    assert!(warned(&allowed, "method: POST, path: /v1/7/pay", "forward: { to: \"http://localhost:3000\" }"));
}

#[test]
fn explain_names_the_rule_and_why_the_others_dont_match() {
    let (e, now) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - id: bills\n    match: { method: GET, path: /v2/bills }\n    respond: { status: 503 }\n    limits: { times: 1, after: 0 }\n  - id: post-only\n    match: { method: POST, path: /v2/bills }\n    block: {}\n");
    let x = e.explain(&get("/v2/bills"), now);
    assert_eq!(x["result"], "handled by bills");
    assert_eq!(x["rules"][0]["verdict"], "matches (at most 1 times)");
    assert_eq!(x["rules"][1]["verdict"], "no match: method (rule POST, request GET)");
    let w = e.explain(&Request { host: "api.example.com", method: "PUT", path: "/v2/bills", ..Default::default() }, now);
    assert!(w["write_blocked"] == true && w["result"].as_str().unwrap().starts_with("blocked"), "{w}");
    let t = e.explain(&Request { host: "cdn.example.net", method: "GET", path: "/x", ..Default::default() }, now);
    assert!(t["result"].as_str().unwrap().starts_with("tunnelled"), "{t}");
    // A rule that reaches the backend only skips a write; a read it handles, and its limits are spelled out.
    let (e, now) = engine("version: 1
targets: [api.example.com]
rules:
  - id: slow
    match: { path: /v2/bills }
    throttle: { latency_ms: 1 }
    limits: { after: 2 }
");
    let x = e.explain(&get("/v2/bills"), now);
    let v = x["rules"][0]["verdict"].as_str().unwrap();
    assert!(!v.contains("skipped") && v.contains("skips its first 2 matches"), "{x}");
}

#[test]
fn explain_reads_the_host_from_any_url_form() {
    let doc = rules::parse("version: 1\ntargets: [api.example.com]\nrules:\n  - id: bills\n    match: { path: /v2/bills }\n    block: {}\n").unwrap();
    for url in ["https://api.example.com/v2/bills", "https://user:pw@api.example.com:8443/v2/bills?x=1", "http://API.example.com/v2/bills", "https://api.example.com/v2/bills#top"] {
        let x = fault_proxy::engine::explain_request(&doc, "GET", url, &[], None).unwrap();
        assert_eq!(x["result"], "handled by bills", "{url}: {x}");
    }
    let v6 = fault_proxy::engine::explain_request(&doc, "GET", "https://[::1]:443/v2/bills", &[], None).unwrap();
    assert_eq!(v6["decrypted"], false, "a different host, read as one: {v6}");
    assert!(fault_proxy::engine::explain_request(&doc, "GET", "https://[::1]/v2/bills", &[], None).is_ok(), "a v6 host without a port");
    let root = fault_proxy::engine::explain_request(&doc, "GET", "https://api.example.com?x=1", &[], None).unwrap();
    assert_eq!(root["decrypted"], true, "a query on the root is not part of the host: {root}");
    for bad in ["https://api.example.com:0/x", "ftp://api.example.com/x", "https://api.example.com:http/x", "https://:443/x", "https://[::1/x", "https://api.example.com::443/x", "https://[::1]443/x"] {
        assert!(fault_proxy::engine::explain_request(&doc, "GET", bad, &[], None).is_err(), "{bad}");
    }
    assert!(fault_proxy::engine::is_write("post") && !fault_proxy::engine::is_write("Head"));
}

/// The flow row the proxy records for `req`, decided by `e` at `at`.
fn seen(e: &mut Engine, req: &Request<'_>, at: Instant) -> Flow {
    e.decide(req, at);
    row(req, at)
}

fn row(req: &Request<'_>, at: Instant) -> Flow {
    let mut log = FlowLog::default();
    let id = log.record(NewFlow { host: req.host.into(), method: Some(req.method.into()), path: Some(req.path.into()), outcome: "forwarded".into(), ..Default::default() }, at);
    log.get(id).unwrap()
}

fn verdicts(x: &Explained) -> Vec<&str> {
    x.rules.iter().map(|r| r.verdict.as_str()).collect()
}

const API: &str = "version: 1\ntargets: [api.example.com]\n";

#[test]
fn a_dry_run_judges_the_kept_request_by_the_rules_armed_now() {
    let (mut e, now) = engine(API);
    let headers = [("X-Plan".to_string(), "gold".to_string())];
    let body = json!({"kind": "gas"});
    let req = Request { method: "PUT", query: Some("page=2"), headers: &headers, body: Some(&body), body_len: 14, ..get("/bills") };
    let f = seen(&mut e, &req, now);
    let x = e.explain_flow(&f, now).unwrap();
    assert!(x.decrypted && x.write_blocked && x.result.starts_with("blocked"), "nothing is armed, and it is a write: {x:?}");
    let rule = "version: 1\nrules:\n  - id: all\n    match: { path: /bills, method: PUT, query: { page: '2' }, headers: { x-plan: gold }, body: [{ pointer: /kind, equals: gas }] }\n    respond: { status: 503 }\n";
    e.arm_all(rules::parse(rule).unwrap().rules, vec![], now).unwrap();
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "handled by all", "query, header and body are the kept ones");
    e.disarm_all(false);
    e.arm_all(rules::parse(&rule.replace("gas", "power")).unwrap().rules, vec![], now).unwrap();
    assert_eq!(verdicts(&e.explain_flow(&f, now).unwrap()), ["no match: body"]);
}

#[test]
fn a_dry_run_says_cant_tell_instead_of_guessing_at_what_is_not_kept() {
    let doc = "rules:
  - { id: sent, match: { path: /sent, headers: { authorization: { regex: '.+' } } }, block: {} }
  - { id: token, match: { path: /pay, headers: { Authorization: Bearer abc } }, block: {} }
  - { id: any, match: { path: /pay }, respond: { status: 500 } }
";
    let (mut e, now) = engine(&format!("{API}{doc}"));
    let auth = |v: &str| [("authorization".to_string(), v.to_string())];
    let token = auth("Bearer abc");
    let f = seen(&mut e, &Request { headers: &token, ..get("/pay") }, now);
    let x = e.explain_flow(&f, now).unwrap();
    assert_eq!(x.result, "can't tell: rule token could handle it, but matches on header Authorization, which is not kept");
    assert_eq!(verdicts(&x), ["no match: path (rule /sent, request /pay)", "can't tell: it matches on header Authorization, which is not kept", "matches"]);
    assert!(!json!(x).to_string().contains("Bearer"), "no value in the reply");
    // It was sent: that much is kept. So is that it was not, or was empty.
    let f = seen(&mut e, &Request { headers: &token, ..get("/sent") }, now + Duration::from_millis(1));
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "handled by sent");
    let f = seen(&mut e, &get("/pay"), now + Duration::from_millis(2));
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "handled by any", "no such header, so the token rule can't match");
    let cookie = [("cookie".to_string(), "a=b".to_string())];
    let f = seen(&mut e, &Request { headers: &cookie, ..get("/pay") }, now + Duration::from_micros(2500));
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "handled by any", "another header's hidden value says nothing about this one");
    let empty = auth("");
    let f = seen(&mut e, &Request { headers: &empty, ..get("/sent") }, now + Duration::from_millis(3));
    assert!(e.explain_flow(&f, now).unwrap().result.starts_with("forwarded"), "an empty value doesn't match .+");
    // A rule that decides first makes the unknown one irrelevant.
    let first = rules::parse("version: 1\nrules:\n  - { id: first, match: { path: /pay }, respond: { status: 200 } }\n").unwrap().rules.remove(0);
    e.arm(first, true, now).unwrap();
    let f = seen(&mut e, &Request { headers: &token, ..get("/pay") }, now + Duration::from_millis(4));
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "handled by first");
}

#[test]
fn a_dry_run_cant_tell_about_a_body_too_big_to_keep() {
    let (mut e, now) = engine(&format!("{API}rules:\n  - {{ id: b, match: {{ path: /big, body: [{{ pointer: /a, equals: 1 }}] }}, block: {{}} }}\n"));
    let body = json!({"a": 2});
    let post = |path, body_len| Request { method: "POST", body: Some(&body), body_len, ..get(path) };
    let f = seen(&mut e, &post("/big", 1024 * 1024 + 1), now);
    assert_eq!(e.explain_flow(&f, now).unwrap().result, "can't tell: rule b could handle it, but matches on the body, which is not kept");
    let f = seen(&mut e, &post("/other", 1024 * 1024 + 1), now + Duration::from_millis(1));
    assert_eq!(verdicts(&e.explain_flow(&f, now).unwrap()), ["no match: path (rule /big, request /other)"], "another part already says no");
    let f = seen(&mut e, &post("/big", 7), now + Duration::from_millis(2));
    assert_eq!(verdicts(&e.explain_flow(&f, now).unwrap()), ["no match: body"], "a kept body is read");
    // No JSON, in a body the proxy could read whole: known. One byte more, and nobody knows what it was.
    for (ms, len, says) in [(3, 8 * 1024 * 1024, "no match: body"), (4, 8 * 1024 * 1024 + 1, "can't tell: it matches on the body, which is not kept")] {
        let f = seen(&mut e, &Request { body: None, ..post("/big", len) }, now + Duration::from_millis(ms));
        assert_eq!(verdicts(&e.explain_flow(&f, now).unwrap()), [says], "{len}");
    }
}

#[test]
fn a_dry_run_reads_the_counts_and_moves_none() {
    let doc = "rules:
  - { id: once, match: { path: /a }, block: {}, limits: { times: 1 } }
  - { id: later, match: { path: /a }, block: {}, limits: { after: 2 } }
  - { id: brief, match: { path: /a }, block: {}, limits: { window_ms: 50 } }
expect:
  - { name: a, match: { path: /a }, count: 1 }
";
    let (mut e, now) = engine(&format!("{API}{doc}"));
    let f = seen(&mut e, &get("/a"), now); // uses up `once`
    let before = (e.rules(), e.verify());
    for _ in 0..3 {
        let x = e.explain_flow(&f, now).unwrap();
        assert_eq!(verdicts(&x)[..2], ["passed over: used up (1 of 1)", "passed over: skips its first 2 matches (0 so far)"]);
        assert_eq!(x.result, "handled by brief");
    }
    assert_eq!(e.explain_flow(&f, now + Duration::from_millis(50)).unwrap().result, "handled by brief", "the window's last moment");
    let x = e.explain_flow(&f, now + Duration::from_millis(51)).unwrap();
    assert_eq!((verdicts(&x)[2], x.result.starts_with("forwarded")), ("passed over: its window_ms is over", true), "judged by the time now");
    assert_eq!((e.rules(), e.verify()), before);
    assert_eq!(e.count_matching(&rules::parse("version: 1\nrules: [{ match: { path: /a }, block: {} }]").unwrap().rules[0].matcher, now).unwrap(), 1, "still one request seen");
    // The next real requests go as if nobody had looked: `later` starts on its third match.
    let later: Vec<_> = (0..3).map(|_| e.decide(&get("/a"), now + Duration::from_secs(1))).map(|d| rule_id(&d).map(str::to_string)).collect();
    assert_eq!(later, [None, None, Some("later".into())]);
}

#[test]
fn a_dry_run_never_promises_a_draw_and_never_takes_one() {
    let doc = "rules:
  - { id: maybe, match: { path: /a }, block: {}, limits: { probability: 0.5 } }
  - { id: sure, match: { path: /a }, respond: { status: 500 }, limits: { probability: 1.0 } }
  - { id: after, match: { path: /a }, block: {}, limits: { probability: 0.5 } }
";
    let run = |look: bool| {
        let (mut e, now) = engine(&format!("{API}{doc}"));
        let mut out = Vec::new();
        for i in 0..20 {
            let at = now + Duration::from_millis(i);
            let d = e.decide(&get("/a"), at);
            out.push(rule_id(&d).map(str::to_string));
            if look {
                assert_eq!(e.explain_flow(&row(&get("/a"), at), now).unwrap().result, "may be handled by maybe (by chance); otherwise handled by sure");
            }
        }
        out
    };
    let plain = run(false);
    assert!(plain.contains(&Some("maybe".into())) && plain.contains(&Some("sure".into())), "the draw goes both ways: {plain:?}");
    assert_eq!(run(true), plain, "looking takes no draw");
}

#[test]
fn a_dry_run_shows_whether_allow_writes_lets_a_write_through() {
    let (mut e, now) = engine(&format!("{API}allow_writes: [{{ method: POST, path: /ok }}]\nrules:\n  - {{ id: slow, match: {{ path: '/{{x}}' }}, throttle: {{ latency_ms: 1 }} }}\n"));
    let post = |path| Request { method: "POST", ..get(path) };
    let f = seen(&mut e, &post("/ok"), now);
    let x = e.explain_flow(&f, now).unwrap();
    assert_eq!((x.write_blocked, x.result.as_str()), (false, "handled by slow"));
    let f = seen(&mut e, &post("/no"), now + Duration::from_millis(1));
    let x = e.explain_flow(&f, now).unwrap();
    assert!(x.write_blocked && x.result.starts_with("blocked") && x.rules[0].verdict.contains("allow_writes"), "{x:?}");
}

#[test]
fn a_dry_run_refuses_a_request_it_does_not_have() {
    let (mut e, now) = engine(API);
    let req = get("/a");
    let f = seen(&mut e, &req, now);
    assert!(e.explain_flow(&f, now).is_ok());
    let tunnelled = Flow { method: None, path: None, ..f.clone() };
    assert!(e.explain_flow(&tunnelled, now).unwrap_err().contains("is a target now"), "it wasn't then");
    // Never another request's: each part of the link has to fit.
    for other in [row(&req, now + Duration::from_nanos(1)), row(&Request { method: "HEAD", ..req.clone() }, now), row(&Request { host: "x.example.com", ..req.clone() }, now), row(&get("/b"), now)] {
        assert!(e.explain_flow(&other, now).unwrap_err().contains("not kept"), "{other:?}");
    }
    // Two that can't be told apart: neither.
    seen(&mut e, &Request { query: Some("x=1"), ..req.clone() }, now);
    assert!(e.explain_flow(&f, now).is_err());
    let (mut e, now) = engine(API);
    let f = seen(&mut e, &req, now);
    for i in 1..=10_000 {
        e.decide(&req, now + Duration::from_millis(i));
    }
    assert!(e.explain_flow(&f, now).unwrap_err().contains("too old"), "pushed out by newer ones");
}

// ---- forward.to: another server ----

fn rerouting(to: &str, allow_writes: &str) -> Engine {
    engine(&format!("version: 1\ntargets: [api.example.com]\nallow_writes: [{allow_writes}]\nrules:\n  - {{ id: dev, match: {{ path: '/v2/**' }}, forward: {{ to: '{to}' }} }}\n  - {{ id: next, match: {{}}, forward: {{ delay_ms: 1 }} }}\n")).0
}

#[test]
fn a_write_to_another_server_needs_an_entry_that_names_it() {
    let to = "http://localhost:3000";
    let named = "{ host: localhost, method: POST, path: /v2/orders }";
    let real = "{ host: api.example.com, method: POST, path: /v2/orders }";
    let any = "{ method: POST, path: /v2/orders }";
    let post = |path: &'static str| Request { method: "POST", ..get(path) };
    let now = Instant::now();
    let refused = |d: Decision| matches!(d, Decision::NotAllowedThere { rule_id, host, .. } if rule_id == "dev" && host == "localhost");
    assert_eq!(rule_id(&rerouting(to, named).decide(&post("/v2/orders"), now)), Some("dev"));
    // The rule after it would send the write to the real API, which `real` and `any` allow: it must not be reached.
    for entry in [real, any, "", "{ host: other.example.com, method: POST, path: /v2/orders }", "{ host: localhost, method: PUT, path: /v2/orders }"] {
        assert!(refused(rerouting(to, entry).decide(&post("/v2/orders"), now)), "{entry}");
    }
    assert!(refused(rerouting(to, named).decide(&post("/v2/refunds"), now)), "another path");
    assert!(refused(rerouting(to, "{ host: localhost, method: POST, path: '/v2/**' }").decide(&post("/v2/orders/../refunds"), now)), "a path that climbs");
    assert_eq!(rule_id(&rerouting(to, "").decide(&get("/v2/orders"), now)), Some("dev"), "a read needs no entry");
    // A wildcard was written for some other host of that name: it could let a later rule write to production.
    let wild = rerouting("https://prod.example.com", "{ host: '*.example.com', method: POST, path: /v2/orders }").decide(&post("/v2/orders"), now);
    assert!(matches!(wild, Decision::NotAllowedThere { .. }), "{wild:?}");
    // Without the block, which only a test can have, a write goes there as a read does.
    let mut open = rerouting(to, "");
    open.write_block = false;
    assert_eq!(rule_id(&open.decide(&post("/v2/orders"), now)), Some("dev"));
    // A refused write does not use the rule up.
    let mut e = rerouting(to, "");
    e.decide(&post("/v2/orders"), now);
    assert_eq!(e.rules()[0].hits, 0);
}

#[test]
fn explain_says_where_a_request_goes_and_why_a_write_stops() {
    let now = Instant::now();
    let read = rerouting("http://localhost:3000", "").explain(&get("/v2/orders"), now);
    assert_eq!(read["rules"][0]["verdict"], "matches (sends it to http://localhost:3000)");
    assert_eq!(read["result"], "handled by dev");
    let write = rerouting("http://localhost:3000", "").explain(&Request { method: "POST", ..get("/v2/orders") }, now);
    assert!(write["rules"][0]["verdict"].as_str().unwrap().contains("no allow_writes entry names localhost"), "{write}");
    assert!(write["result"].as_str().unwrap().starts_with("blocked by dev"), "{write}");
    let allowed = rerouting("http://localhost:3000", "{ host: localhost, method: POST, path: /v2/orders }").explain(&Request { method: "POST", ..get("/v2/orders") }, now);
    assert_eq!(allowed["result"], "handled by dev", "{allowed}");
    // Limits come first, as in the decision: a rule that skips this request does not stop it.
    let later = engine("version: 1\ntargets: [api.example.com]\nallow_writes: [{ host: api.example.com, method: POST, path: /v2/orders }]\nrules:\n  - { id: dev, match: {}, forward: { to: 'http://localhost:3000' }, limits: { after: 1 } }\n").0.explain(&Request { method: "POST", ..get("/v2/orders") }, now);
    assert_eq!(later["result"], "forwarded unchanged: no rule handles it");
    let verdict = later["rules"][0]["verdict"].as_str().unwrap();
    assert!(verdict.starts_with("matches (") && verdict.contains("skips its first 1 matches") && verdict.contains("once it applies") && !verdict.contains("later rules are not tried"), "{verdict}");
}

#[test]
fn a_destination_is_a_scheme_a_host_and_a_port_and_plain_http_stays_near() {
    let read = |to: &str| rules::destination(to).map(|d| (d.to_string(), d.host.clone(), d.port, d.is_loopback()));
    for (to, shown, host, port, loopback) in [
        ("http://localhost:3000", "http://localhost:3000", "localhost", 3000, true),
        ("http://LOCALHOST", "http://localhost", "localhost", 80, true),
        ("http://127.0.0.2:80", "http://127.0.0.2", "127.0.0.2", 80, true),
        ("http://[::1]:3000", "http://[::1]:3000", "::1", 3000, true),
        ("http://[fd00::5]", "http://[fd00::5]", "fd00::5", 80, false),
        ("http://10.1.2.3:8080", "http://10.1.2.3:8080", "10.1.2.3", 8080, false),
        ("http://172.31.0.1", "http://172.31.0.1", "172.31.0.1", 80, false),
        ("https://Staging.example.com:443", "https://staging.example.com", "staging.example.com", 443, false),
        ("https://93.184.216.34:80", "https://93.184.216.34:80", "93.184.216.34", 80, false),
    ] {
        assert_eq!(read(to), Ok((shown.into(), host.into(), port, loopback)), "{to}");
    }
    for far in ["http://staging.example.com", "http://93.184.216.34", "http://172.32.0.1", "http://169.254.169.254", "http://0.0.0.0:3000", "http://[2001:db8::1]", "http://localhost.example.com", "http://127.1"] {
        assert!(rules::destination(far).unwrap_err().contains("http only to"), "{far}");
    }
    for bad in ["localhost:3000", "ftp://localhost", "http://", "http://localhost:3000/", "http://localhost/v1", "http://localhost?x", "http://user:pw@localhost", "http://localhost:0", "http://localhost:99999", "http://::1:3000", "HTTP://localhost"] {
        let why = rules::destination(bad).unwrap_err();
        assert!(why.contains("expected http://host:port") && !why.contains("pw"), "{bad}: {why}");
    }
}

#[test]
fn a_flow_explains_the_destination_write_check_only_when_the_rule_can_fire() {
    let (mut e, now) = engine(&format!("{API}rules:\n  - {{ id: dev, match: {{}}, forward: {{ to: 'http://localhost:3000' }}, limits: {{ after: 1, window_ms: 10 }} }}\n  - {{ id: next, match: {{}}, respond: {{ status: 200 }} }}\n"));
    let request = Request { method: "POST", ..get("/orders") };
    assert_eq!(e.explain(&request, now)["result"], "handled by next");
    let flow = seen(&mut e, &request, now);
    assert!(e.explain_flow(&flow, now).unwrap().result.starts_with("blocked by dev"));
    assert_eq!(e.explain_flow(&flow, now + Duration::from_millis(11)).unwrap().result, "handled by next");
    assert!(matches!(e.decide(&request, now), Decision::NotAllowedThere { .. }));
}

#[test]
fn explain_lists_every_failed_field_once_even_with_several_patterns() {
    let (e, now) = engine(&format!("{API}rules:
  - id: many
    match:
      host: other.example.com
      method: PUT
      path_regex: '/orders/[0-9]+'
      headers: {{ x-plan: {{ regex: '^gold$' }}, x-tier: {{ regex: '^1$' }} }}
      query: {{ a: '1', b: '2' }}
      body: [{{ pointer: /a, exists: true }}, {{ pointer: /b, exists: true }}]
    block: {{}}
"));
    let x = e.explain(&get("/other"), now);
    assert_eq!(x["rules"][0]["verdict"], "no match: body, headers, host (rule other.example.com, request api.example.com), method (rule PUT, request GET), path_regex (rule /orders/[0-9]+, request /other), query");
}

#[test]
fn a_wait_looks_at_each_request_once_and_keeps_what_it_counted() {
    let (mut e, now) = engine(API);
    let body = |n: u64| json!({"n": n});
    let see = |e: &mut Engine, n: u64| {
        let b = body(n);
        e.decide(&Request { host: "api.example.com", method: "POST", path: "/track", body: Some(&b), body_len: 1_000_000, ..Default::default() }, now);
    };
    let count = |m: serde_json::Value| Counter::new(&serde_json::from_value(m).unwrap(), now).unwrap();
    let (mut ones, mut all) = (count(json!({"body": [{"pointer": "/n", "equals": 1}]})), count(json!({"path": "/track"})));
    see(&mut e, 1);
    see(&mut e, 2);
    for _ in 0..2 {
        ones.look(&e);
        all.look(&e);
        assert_eq!((ones.matched(), all.matched()), (1, 2), "asking again counts nothing twice");
    }
    see(&mut e, 1);
    ones.look(&e);
    assert_eq!(ones.matched(), 2);
    for _ in 0..8 {
        see(&mut e, 1); // drops the three before
    }
    ones.look(&e);
    all.look(&e);
    assert_eq!((ones.matched(), all.matched()), (10, 10), "what was dropped since is still counted, and only what came between two looks can be missed");
}

#[test]
fn an_address_written_another_way_is_refused_as_hosts_are_compared_as_text() {
    // The schema can't tell, so this is not among the shared cases.
    for (typed, right) in [("0:0:0:0:0:0:0:1", "::1"), ("2001:0db8::1", "2001:db8::1"), ("[2001:db8::1]", "2001:db8::1")] {
        let why = rules::parse(&format!("version: 1\ntargets: ['{typed}']\n")).unwrap_err().to_string();
        assert!(why.contains(&format!("write {right}, without")), "{typed}: {why}");
    }
    assert!(rules::parse("version: 1\ntargets: ['2001:DB8::1']\n").is_ok(), "case doesn't matter");
    let said = rules::parse("version: 1\ntargets: ['https://user:hunter2@api.example.com:443/x?y']\n").unwrap_err().to_string();
    assert!(said.contains("write api.example.com, without") && !said.contains("hunter2"), "{said}");
    assert!(rules::parse(&format!("version: 1\ntargets: ['{}.com', '{}']\n", "a".repeat(63), vec!["a".repeat(49); 5].join("."))).is_ok());
    assert!(rules::parse(&format!("version: 1\ntargets: ['{}.com']\n", "a".repeat(64))).is_err());
    assert!(rules::parse(&format!("version: 1\ntargets: ['{}']\n", vec!["a".repeat(50); 5].join("."))).is_err());
}

#[test]
fn an_unknown_method_is_only_refused_when_it_is_a_slip_of_a_common_one() {
    let says = |m: &str| rules::parse(&format!("version: 1\nallow_writes: [{{ method: '{m}', path: / }}]\nrules: [{{ match: {{ method: '{m}' }}, pass: true }}]\n")).map_err(|e| e.to_string());
    // Near a common one, some of them, and real: 0.3.0 let their writes through.
    for real in ["PURGE", "MKCALENDAR", "LINK", "UNLINK", "PUSH", "PULL", "LIST", "SET", "MGET", "POLL", "SEND", "VERSION-CONTROL", "M-SEARCH", "purge", "X_1"] {
        assert!(says(real).is_ok(), "{real}: {:?}", says(real));
    }
    // The schema accepts these: a pattern for every slip would say nothing to a reader.
    for (slip, meant) in [("GETT", "GET"), ("PSOT", "POST"), ("PTU", "PUT"), ("DELET", "DELETE"), ("eDLETE", "DELETE"), ("pacth", "PATCH"), ("HEEAD", "HEAD"), ("OPTION", "OPTIONS")] {
        let why = says(slip).unwrap_err();
        assert_eq!(why.matches(&format!("no such method {slip:?}: did you mean {meant:?}?")).count(), 2, "{slip}: {why}");
    }
}

#[test]
fn only_near_words_are_suggested() {
    let says = |key: &str| rules::parse(&format!("version: 1\nrules: [{{ match: {{}}, pass: true, {key}: 1 }}]\n")).unwrap_err().to_string();
    for (typed, meant) in [("limist", "limits"), ("ilmits", "limits"), ("Limits", "limits"), ("dis", "id"), ("ids", "id"), ("abclimits", "limits"), ("lim", "limits"), ("discription", "description"), ("machttt", "match"), ("throtle", "throttle")] {
        let near = says(typed).contains(&format!("did you mean {meant:?}?"));
        assert_eq!(near, !["dis", "ids", "abclimits", "lim", "machttt"].contains(&typed), "{typed}: {}", says(typed));
    }
}

#[test]
fn a_change_holds_its_request_however_the_host_is_written() {
    // [93] A rule matches `api.example.com.` and `API.example.com` as it does `api.example.com`.
    let (mut e, now) = engine("version: 1\n");
    let change = |id: &str, host: &str, path: &str| rules::parse(&format!("version: 1\nrules: [{{ id: {id}, match: {{ host: {host}, method: GET, path: {path} }}, respond: {{ status: 500 }}, limits: {{ times: 1 }} }}]")).unwrap().rules.remove(0);
    e.arm_from_flow(change("ann", "api.example.com", "/a"), now).unwrap();
    for host in ["api.example.com.", "API.example.com"] {
        assert!(e.arm_from_flow(change("bob", host, "/a"), now).unwrap_err().contains("ann"), "{host}");
    }
    e.arm_from_flow(change("bob", "other.example.com", "/a"), now).unwrap();
    e.arm_from_flow(change("cat", "api.example.com", "/b"), now).unwrap();
    assert_eq!(e.arm_from_flow(change("ann", "api.example.com.", "/a"), now).unwrap().as_deref(), Some("ann"));
    assert_eq!(e.rules().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["ann", "cat", "bob"]);
}

/// Of the used-up changes that a new one would clear away, an agent is stopped by a person's: one for the same request, or with the same id.
#[test]
fn a_persons_used_up_change_is_named_to_the_agent_that_would_clear_it() {
    let (mut e, now) = engine("version: 1\n");
    let change = |id: &str, path: &str| rules::parse(&format!("version: 1\nrules: [{{ id: {id}, match: {{ host: api.example.com, method: GET, path: {path} }}, respond: {{ status: 500 }}, limits: {{ times: 1 }} }}]")).unwrap().rules.remove(0);
    for (id, path) in [("ann", "/a"), ("bot", "/b")] {
        e.arm_from_flow(change(id, path), now).unwrap();
        assert_eq!(rule_id(&e.decide(&get(path), now)), Some(id));
    }
    e.armed_by(&["bot".into()], 0, None, true);
    for (id, path, clears) in [("new", "/a", Some("ann")), ("ann", "/c", Some("ann")), ("new", "/c", None), ("new", "/b", None), ("bot", "/c", None)] {
        assert_eq!(e.clears_no_agents(&change(id, path), now), clears, "{id} {path}");
    }
}

#[test]
fn a_used_up_rule_that_somebody_wrote_is_never_removed_for_a_change() {
    // [95]
    let (mut e, now) = engine("version: 1\nrules: [{ id: mine, match: { host: api.example.com, path: /a }, respond: { status: 503 }, limits: { times: 1 } }]");
    assert_eq!(rule_id(&e.decide(&get("/a"), now)), Some("mine"));
    let change = rules::parse("version: 1\nrules: [{ id: mine, match: { host: api.example.com, path: /a }, respond: { status: 500 } }]").unwrap().rules.remove(0);
    assert!(e.arm_from_flow(change, now).unwrap_err().contains("mine is already armed"));
    assert_eq!(e.rules().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["mine"]);
}

#[test]
fn a_body_check_counts_fields_and_can_ask_for_null() {
    let holds = |check: serde_json::Value, body: serde_json::Value| serde_json::from_value::<rules::BodyCheck>(check).unwrap().holds(Some(&body));
    let two = json!({"o": {"a": 1, "b": null}, "l": [1, 2], "none": null});
    assert_eq!([1, 2, 3].map(|n| holds(json!({"pointer": "/o", "fields": n}), two.clone())), [false, true, false]);
    assert!(!holds(json!({"pointer": "/l", "fields": 2}), two.clone()), "a list has items, not fields");
    assert!(!holds(json!({"pointer": "/gone", "fields": 0}), two.clone()));
    assert_eq!(["/none", "/o/b", "/o/a", "/gone"].map(|p| holds(json!({"pointer": p, "equals": null}), two.clone())), [true, true, false, false]);
    // Read back, it is the same check.
    for check in [json!({"pointer": "/o", "equals": null}), json!({"pointer": "/o", "fields": 2}), json!({"pointer": "/o", "exists": true})] {
        assert_eq!(serde_json::to_value(serde_json::from_value::<rules::BodyCheck>(check.clone()).unwrap()).unwrap(), check);
    }
}

#[test]
fn a_dry_run_of_an_unread_connection_says_that_its_host_is_no_target() {
    let (e, now) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - id: down\n    match: { path: /a }\n    respond: { status: 503 }\n");
    let unread = Flow { method: None, path: None, ..row(&Request { host: "other.example.com", ..get("/a") }, now) };
    let x = e.explain_flow(&unread, now).unwrap();
    assert!(!x.decrypted && !x.write_blocked && x.result.starts_with("not read: other.example.com is not a target of this session"), "{x:?}");
    assert_eq!(verdicts(&x), ["can't tell: the request was not read"]);
    // What the flow itself says comes first, and sending it again wouldn't help then.
    for host in ["other.example.com", "api.example.com"] {
        let closed = Flow { host: host.into(), reason: Some("plain http is closed: use https".into()), ..unread.clone() };
        let x = e.explain_flow(&closed, now).unwrap();
        assert_eq!((x.decrypted, x.result.as_str()), (host == "api.example.com", "not read: plain http is closed: use https"));
    }
}

#[test]
fn a_method_list_is_named_whole_and_an_armed_id_says_what_to_do() {
    let (mut e, now) = engine(&format!("{API}rules:\n  - id: many\n    match: {{ method: [PUT, POST], path: '/a/{{id}}' }}\n    block: {{}}\n"));
    assert_eq!(e.explain(&get("/b"), now)["rules"][0]["verdict"], "no match: method (rule PUT or POST, request GET), path (rule /a/{id}, request /b)");
    let again = rules::parse("version: 1\nrules: [{ id: many, match: { path: /x }, block: {} }]\n").unwrap();
    assert_eq!(e.arm_all(again.rules, vec![], now).unwrap_err(), "a rule with id many is already armed: disarm it first, or choose another id");
}

#[test]
fn an_unknown_key_in_an_answer_is_named_with_those_there_are() {
    let of = |answer: &str| rules::parse(&format!("version: 1\nrules: [{{ match: {{ path: /x }}, respond: {{ {answer} }} }}]\n")).unwrap_err().to_string();
    let said = of("status: 200, text: hi");
    assert!(said.contains("rules[0].respond: unknown key \"text\"") && said.contains("body_text"), "{said}");
    assert!(of("status: 200, boddy: hi").contains("did you mean \"body\"?"));
}

#[test]
fn only_a_reset_starts_a_new_run() {
    let (mut e, t0) = engine("version: 1\ntargets: [api.example.com]\nexpect:\n  - { name: seen, match: { path: /a }, count: 1 }\n");
    let at = |ms| t0 + Duration::from_millis(ms);
    assert!(!e.before_reset(t0), "no reset yet");
    e.reset(at(10));
    assert_eq!([9, 10, 11].map(|ms| e.before_reset(at(ms))), [true, false, false]);
    e.arm_all(Vec::new(), Vec::new(), at(20)).unwrap();
    assert!(!e.before_reset(at(15)), "arming starts none");
    let a = Request { host: "api.example.com", method: "GET", path: "/a", ..Default::default() };
    e.note(&a, at(9));
    assert_eq!((e.requests(), e.verify()[0].count), (0, 0), "of the run before");
    e.note(&a, at(15));
    assert_eq!((e.requests(), e.verify()[0].count), (1, 1));
}

/// A browser asks before a POST to `path` whether the page may send it.
fn question<'a>(path: &'a str, headers: &'a [(String, String)]) -> Request<'a> {
    Request { host: "api.example.com", method: "OPTIONS", path, headers, ..Default::default() }
}

fn asking(method: &str) -> Vec<(String, String)> {
    [("origin", "https://app.test"), ("access-control-request-method", method), ("access-control-request-headers", "content-type")].map(|(k, v)| (k.into(), v.into())).to_vec()
}

#[test]
fn a_browsers_question_is_answered_where_the_request_would_be_and_uses_nothing_up() {
    let post = asking("POST");
    let (here, api) = (Decision::Question { method: "POST".into() }, Decision::Forward);
    let allowed = "allow_writes: [{ method: POST, path: /** }]\n";
    for (rules, open, expected) in [
        ("", "", &here), // the write block answers
        ("", allowed, &api),
        ("{ id: r, match: { path: /x }, respond: { status: 401 } }", allowed, &here),
        ("{ id: r, match: { path: /x }, block: {} }", allowed, &here),
        ("{ id: r, match: { path: /x }, fail: { kind: reset } }", allowed, &here),
        ("{ id: r, match: { path: /x, method: GET }, respond: { status: 401 } }", allowed, &api),
        ("{ id: r, match: { path: /y }, respond: { status: 401 } }", allowed, &api),
        // These ask the server, so the question goes there too: at once, and unchanged.
        ("{ id: r, match: { path: /x }, pass: true }", allowed, &api),
        ("{ id: r, match: { path: /x }, throttle: { latency_ms: 500 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, forward: { rewrite: { status: 500 } } }", allowed, &api),
        ("{ id: r, match: { path: /x }, fail: { kind: truncate, after_bytes: 1 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, throttle: { latency_ms: 500 } }", "", &here), // skipped for a blocked write
        // What the question can't show leaves it open, unless every way ends here.
        ("{ id: r, match: { path: /x, headers: { a: b } }, respond: { status: 401 } }", allowed, &api),
        ("{ id: r, match: { path: /x, body: [{ pointer: /a, exists: true }] }, respond: { status: 401 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { probability: 0.5 } }", allowed, &api),
        ("{ id: r, match: { path: /x, headers: { a: b } }, respond: { status: 401 } }", "", &here),
        ("{ id: r, match: { path: /x, headers: { a: b } }, respond: { status: 401 } }, { id: s, match: { path: /x }, block: {} }", allowed, &here),
        ("{ id: r, match: { path: /x, headers: { a: b } }, pass: true }, { id: s, match: { path: /x }, block: {} }", allowed, &api),
        ("{ id: r, match: { path: /x }, pass: true }, { id: s, match: { path: /x }, block: {} }", allowed, &api),
        // Limits as they stand.
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { after: 1 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { probability: 1 } }", allowed, &here),
        // A rule that can run out may be gone when the request comes.
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { times: 9 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { window_ms: 60000 } }", allowed, &api),
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { times: 9 } }", "", &here),
        ("{ id: r, match: { path: /x }, respond: { status: 401 }, limits: { times: 9 } }, { id: s, match: { path: /x }, block: {} }", allowed, &here),
        // No allow_writes entry names the other server, so the write stops here.
        ("{ id: r, match: { path: /x }, forward: { to: 'http://localhost:3000' } }", "", &here),
    ] {
        let (mut e, now) = engine(&format!("{API}{open}rules: [{rules}]\n"));
        for _ in 0..3 {
            assert_eq!(e.decide(&question("/x", &post), now), *expected, "{rules} {open}");
        }
        assert!(e.rules().iter().all(|r| (r.matches, r.hits) == (0, 0)), "{rules}: {:?}", e.rules());
    }
}

#[test]
fn a_yes_never_outlives_the_fault_it_was_given_for() {
    let post = asking("POST");
    let send = Request { method: "POST", ..question("/x", &[]) };
    let is_fault = |d: Decision| matches!(d, Decision::Rule { .. });
    // Two writes at once: both questions come before either write. The fault has one answer, so the second write is real, and
    // the server has the word on whether a page may send it.
    let once = |open: &str| engine(&format!("{API}{open}rules: [{{ id: once, match: {{ path: /x }}, respond: {{ status: 402 }}, limits: {{ times: 1 }} }}]\n"));
    let (mut e, now) = once("allow_writes: [{ method: POST, path: /x }]\n");
    assert_eq!([e.decide(&question("/x", &post), now), e.decide(&question("/x", &post), now)], [Decision::Forward, Decision::Forward]);
    assert!(is_fault(e.decide(&send, now)), "neither question used it up");
    assert_eq!(e.decide(&send, now), Decision::Forward);
    // A write that nothing allows ends here with the fault and without it.
    let (mut e, now) = once("");
    let yes = Decision::Question { method: "POST".into() };
    assert_eq!([e.decide(&question("/x", &post), now), e.decide(&question("/x", &post), now)], [yes.clone(), yes]);
    assert!(is_fault(e.decide(&send, now)));
    assert_eq!(e.decide(&send, now), Decision::Blocked);
}

#[test]
fn a_question_whose_address_names_a_write_stays_here() {
    let there = "allow_writes: [{ host: localhost, method: [POST, DELETE], path: /** }]\nrules: [{ match: { path: /x, headers: { a: b } }, forward: { to: 'http://localhost:1' } }]\n";
    for (doc, asks, expected) in [
        ("rules: [{ match: { path: /x }, respond: { status: 200 } }]\n", "POST", Decision::Question { method: "POST".into() }),
        ("", "POST", Decision::Question { method: "POST".into() }),
        ("", "GET", Decision::Question { method: "GET".into() }), // the GET itself is kept back
        ("allow_writes: [{ method: DELETE, path: /** }]\n", "GET", Decision::Forward),
        (there, "POST", Decision::Blocked), // the request may go to the other server, the question to the real one may not
    ] {
        let (mut engine, now) = engine(&format!("version: 1\ntargets: [api.example.com]\n{doc}"));
        let headers = asking(asks);
        assert_eq!(engine.decide(&Request { query: Some("_method=DELETE"), ..question("/x", &headers) }, now), expected, "{doc}{asks}");
    }
}

#[test]
fn a_question_goes_to_the_server_its_request_would_go_to() {
    let (mut e, now) = engine(&format!("{API}allow_writes: [{{ host: localhost, method: POST, path: /x }}]\nrules: [{{ id: dev, match: {{ path: /x }}, forward: {{ to: 'http://localhost:3000', delay_ms: 900 }} }}]\n"));
    let Decision::Rule { rule_id, action: Action::Forward(fw), .. } = e.decide(&question("/x", &asking("POST")), now) else { panic!("it is sent on") };
    assert_eq!((rule_id.as_str(), fw.to.as_deref(), fw.delay_ms), ("dev", Some("http://localhost:3000"), 0));
    assert_eq!(e.rules()[0].hits, 0);
}

#[test]
fn an_earlier_rule_that_may_answer_sends_the_question_to_the_real_server() {
    let dev = "{ id: dev, match: { path: /x }, forward: { to: 'http://localhost:3000' } }";
    let (mut e, now) = engine(&format!("{API}allow_writes: [{{ method: POST, path: /x }}, {{ host: localhost, method: POST, path: /x }}]\nrules: [{{ id: maybe, match: {{ path: /x, headers: {{ a: b }} }}, respond: {{ status: 401 }} }}, {dev}]\n"));
    assert_eq!(e.decide(&question("/x", &asking("POST")), now), Decision::Forward);
}

#[test]
fn a_question_about_a_host_another_session_targets_is_answered_only_for_what_this_one_stops() {
    let (e, _) = engine("version: 1\ntargets: [other.example.com]\nallow_writes: [{ host: api.example.com, method: POST, path: /ok }]\n");
    for (path, method, expected) in [("/x", "POST", Decision::Question { method: "POST".into() }), ("/ok", "POST", Decision::Forward), ("/x", "GET", Decision::Forward)] {
        assert_eq!(e.unjudged(&question(path, &asking(method))), expected, "{method} {path}");
    }
    assert_eq!(e.unjudged(&question("/x", &[])), Decision::Forward, "no question");
}

#[test]
fn a_question_counts_only_where_options_is_named() {
    let (mut e, now) = engine(&format!("{API}rules: [{{ id: any, match: {{ path: /x }}, respond: {{ status: 401 }} }}, {{ id: own, match: {{ path: /x, method: [OPTIONS] }}, respond: {{ status: 204 }} }}]\nexpect:\n  - {{ name: once, match: {{ path: /x }}, count: 1 }}\n  - {{ name: asked, match: {{ path: /x, method: options }}, count: 1 }}\n"));
    let post = asking("POST");
    assert!(matches!(e.decide(&question("/x", &post), now), Decision::Rule { rule_id, .. } if rule_id == "own"), "a rule that names it wins");
    assert!(matches!(e.decide(&Request { method: "POST", ..question("/x", &[]) }, now), Decision::Rule { rule_id, .. } if rule_id == "any"));
    assert!(e.verify().iter().all(|r| r.passed && r.count == 1), "{:?}", e.verify());
    let count = |m: serde_json::Value| e.count_matching(&serde_json::from_value(m).unwrap(), now).unwrap();
    assert_eq!((count(json!({"path": "/x"})), count(json!({"path": "/x", "method": "OPTIONS"})), e.requests()), (1, 1, 2), "a wait too; that the page was there is still known");
    // An OPTIONS request that asks nothing is a request like any other.
    for headers in [vec![], asking("POST")[..1].to_vec(), asking("POST")[1..].to_vec()] {
        assert!(matches!(e.decide(&question("/x", &headers), now), Decision::Rule { rule_id, .. } if rule_id == "any"), "{headers:?}");
    }
    let get = e.decide(&Request { method: "GET", ..question("/x", &post) }, now);
    assert!(matches!(get, Decision::Rule { rule_id, .. } if rule_id == "any"));
}

#[test]
fn a_dry_run_of_a_question_says_who_answers_it() {
    let (e, now) = engine(&format!("{API}rules: [{{ id: any, match: {{ path: /x }}, respond: {{ status: 401 }} }}]\n"));
    let said = e.explain(&question("/x", &asking("POST")), now);
    assert_eq!(said["result"], "a browser's question before a POST: answered here with a yes, as the POST itself would be answered here", "{said}");
    assert_eq!(said["rules"][0]["verdict"], "not asked: a browser's question meets only rules that name OPTIONS");
    let said = e.explain(&question("/y", &asking("GET")), now);
    assert_eq!(said["result"], "a browser's question before a GET: it goes to the server the GET would go to", "{said}");
}

#[test]
fn a_query_is_compared_as_the_app_meant_it() {
    let matches = |query: &str, sent: &str| {
        let (mut e, t) = engine(&format!("version: 1\ntargets: [api.example.com]\nrules:\n  - {{ id: r, match: {{ path: /a, query: {{ {query} }} }}, respond: {{ status: 500 }} }}\n"));
        matches!(e.decide(&Request { query: Some(sent), ..get("/a") }, t), Decision::Rule { .. })
    };
    for (query, sent) in [
        ("q: hello world", "q=hello%20world"),
        ("q: hello world", "q=hello+world"),
        ("\"filter[status]\": open", "filter%5Bstatus%5D=open"),
        ("email: \"a+b@c.example\"", "email=a%2Bb%40c.example"),
        ("q: é", "q=%C3%A9"),
        ("\"a b\": { present: true }", "a%20b"),
        // Written as it is sent, as before.
        ("q: hello%20world", "q=hello%20world"),
        ("q: a+b", "q=a+b"),
        ("q: 100%", "q=100%"),
        ("q: \"%zz\"", "q=%zz"),
    ] {
        assert!(matches(query, sent), "{query} is {sent}");
    }
    for (query, sent) in [("q: hello world", "q=hello"), ("q: \"1\"", "q=2&q=1"), ("q: { absent: true }", "%71=1"), ("q: a b", "q=a%252Bb")] {
        assert!(!matches(query, sent), "{query} is not {sent}");
    }
}

#[test]
fn a_path_that_no_request_can_have_is_refused() {
    let read = |path: &str| rules::parse(&format!("version: 1\nrules:\n  - {{ match: {{ path: \"{path}\" }}, pass: true }}\n")).map(|_| ()).map_err(|e| e.to_string());
    for (path, says) in [
        ("/items/{id}.json", "path_regex"), ("/items/{id}:cancel", "path_regex"), ("/v{n}/x", "path_regex"), ("/items/{}", "path_regex"), ("/a}", "path_regex"),
        ("/a b", "write /a%20b"), ("/müller/{id}", "write /m%C3%BCller/{id}"),
    ] {
        assert!(read(path).as_ref().is_err_and(|e| e.contains(says)), "{path}: {:?}", read(path));
    }
    for path in ["/items/{id}", "/items/{item id}", "/a%20b", "/a-b_c.~!$&'()+,;=:@", "/", "/**"] {
        assert_eq!(read(path), Ok(()), "{path}");
    }
}

#[test]
fn a_limit_left_empty_is_refused() {
    for (key, rest) in [("times", ""), ("window_ms", ""), ("probability", ""), ("times", ", after: 1")] {
        let e = rules::parse(&format!("version: 1\nrules:\n  - {{ id: r, match: {{ path: /a }}, limits: {{ {key}: {rest} }}, pass: true }}\n")).unwrap_err().to_string();
        assert!(e.contains(&format!("r.limits: {key} is empty")), "{e}");
    }
    let e = rules::parse("version: 1\nexpect:\n  - { name: once, match: { path: /a }, count: 1, within_ms: }\n").unwrap_err().to_string();
    assert!(e.contains("expect once: within_ms is empty"), "{e}");
    assert!(rules::parse_rule(serde_json::json!({"match": {"path": "/a"}, "limits": {"times": null}, "pass": true})).is_err(), "as JSON too");
}

#[test]
fn a_number_is_the_same_however_it_is_written() {
    let holds = |want: &str, got: &str| rules::BodyCheck { equals: Some(serde_json::from_str(want).unwrap()), ..Default::default() }.holds(Some(&serde_json::from_str(got).unwrap()));
    for (a, b) in [("10", "10.0"), ("-0.0", "0"), ("[1, {\"n\": 2.0}]", "[1.0, {\"n\": 2}]"), ("9007199254740993", "9007199254740993")] {
        assert!(holds(a, b) && holds(b, a), "{a} is {b}");
    }
    for (a, b) in [("10", "10.5"), ("10", "\"10\""), ("9007199254740993", "9007199254740992"), ("[1]", "[1, 1]"), ("{\"a\": 1}", "{\"b\": 1}"), ("{\"a\": 1}", "{\"a\": 1, \"b\": 1}")] {
        assert!(!holds(a, b) && !holds(b, a), "{a} is not {b}");
    }
}

#[test]
fn chance_repeats_after_a_reset() {
    let (mut e, t) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - { id: r, match: { path: /a }, limits: { probability: 0.5 }, respond: { status: 500 } }\n");
    let run = |e: &mut Engine| (0..40).map(|_| matches!(e.decide(&get("/a"), t), Decision::Rule { .. })).collect::<Vec<_>>();
    let first = run(&mut e);
    assert_ne!(run(&mut e), first, "it goes on");
    e.reset(t);
    assert_eq!(run(&mut e), first);
}

#[test]
fn a_turn_is_given_back_once_and_not_to_the_next_run() {
    let (mut e, t0) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - { id: other, match: { path: /b }, respond: { status: 500 } }\n  - { id: r, match: { path: /a }, limits: { times: 1 }, respond: { status: 500 } }\n");
    let hits = |e: &Engine| e.rules().iter().map(|r| r.hits).collect::<Vec<_>>();
    let arm = e.arm_of("r").unwrap();
    e.decide(&get("/b"), t0);
    e.decide(&get("/a"), t0);
    assert_eq!(hits(&e), [1, 1]);
    e.give_back(arm, t0);
    assert_eq!(hits(&e), [1, 0], "its own, and nobody else's");
    e.give_back(arm, t0);
    assert_eq!(hits(&e), [1, 0], "never below none");
    let t1 = t0 + Duration::from_millis(10);
    e.reset(t1);
    e.decide(&get("/a"), t1);
    e.give_back(arm, t0);
    assert_eq!(hits(&e), [0, 1], "a late answer from the run before");
}

/// What each rule of a session says, by its id, with what undoing it does.
fn said(yaml: &str) -> std::collections::BTreeMap<String, (String, bool, Option<String>)> {
    let (e, _) = engine(&format!("version: 1\n{yaml}"));
    e.rules().into_iter().map(|r| (r.id, (r.says, r.real_after, r.if_undone))).collect()
}

#[test]
fn a_sentence_promises_only_what_the_session_does() {
    const ON: &str = "targets: [api.example.com]\n";
    let grant = "allow_writes: [{ method: POST, path: /pay }]\n";
    for (yaml, id, sentence) in [
        // Blocked: the rule is passed over.
        (format!("{ON}rules: [{{ id: a, match: {{ host: api.example.com, method: POST, path: /pay }}, pass: true }}]"), "a", "Does nothing: this session blocks every POST /pay on api.example.com."),
        (format!("{ON}rules: [{{ id: a, match: {{ path: /pay }}, pass: true }}]"), "a", "Every read for /pay on api.example.com goes on to the real API."),
        (format!("{ON}rules: [{{ id: a, match: {{ path: '/**' }}, throttle: {{ latency_ms: 500 }} }}]"), "a", "Every read on api.example.com gets its real answer 0.5 s late."),
        (format!("{ON}rules: [{{ id: a, match: {{ method: GET, path: /pay }}, pass: true }}]"), "a", "Every GET /pay on api.example.com goes on to the real API."),
        // Let through perhaps: an entry may name less than the rule does.
        (format!("{ON}{grant}rules: [{{ id: a, match: {{ method: POST, path: /pay }}, pass: true }}]"), "a", "Every POST /pay on api.example.com goes on to the real API, if allow_writes lets it."),
        (format!("{ON}{grant}rules: [{{ id: a, match: {{ path: /pay }}, pass: true }}]"), "a", "Every request for /pay on api.example.com goes on to the real API, a write only if allow_writes lets it."),
        // The method that is left when the session blocks the writes.
        (format!("{ON}rules: [{{ id: a, match: {{ method: [GET, DELETE], path: /pay }}, pass: true }}]"), "a", "Every GET /pay on api.example.com goes on to the real API."),
        // Wider than what is read: it names what is.
        (format!("{ON}rules: [{{ id: a, match: {{ host: '*.example.com', method: POST, path: /pay }}, respond: {{ status: 402 }} }}]"), "a", "Every POST /pay on api.example.com gets a 402 from zesty-fault-proxy."),
        (format!("{ON}rules: [{{ id: a, match: {{ host: '*.example.com', method: POST, path: /pay }}, pass: true }}]"), "a", "Does nothing: this session blocks every POST /pay on api.example.com."),
        ("targets: ['*.example.com', b.example, a.example]\nrules: [{ id: a, match: { path: '/**' }, block: {} }]".into(), "a", "Every request to *.example.com, a.example or b.example gets a 403 from zesty-fault-proxy."),
        ("rules: [{ id: a, match: { method: POST, path: /pay }, block: {} }, { id: b, match: { host: api.example.com, path: /b }, block: {} }]".into(), "a", "Every POST /pay on api.example.com gets a 403 from zesty-fault-proxy."),
        // To another server: without an entry for that one the write stops here.
        (format!("{ON}rules: [{{ id: a, match: {{ method: POST, path: /pay }}, forward: {{ to: 'http://localhost:1' }} }}]"), "a", "Every POST /pay on api.example.com gets a 403: no allow_writes entry names http://localhost:1."),
        (format!("{ON}rules: [{{ id: a, match: {{ path: /pay }}, forward: {{ to: 'http://localhost:1' }} }}]"), "a", "Every request for /pay on api.example.com goes to http://localhost:1, but a write gets a 403."),
        // Another rule may come first.
        (format!("{ON}rules: [{{ id: a, match: {{ method: GET, path: /seq }}, block: {{ status: 409 }} }}, {{ id: b, match: {{ method: GET, path: '/{{x}}' }}, block: {{ status: 418 }} }}]"), "b", "Unless a takes it first, every GET /{x} on api.example.com gets a 418 from zesty-fault-proxy."),
        (format!("{ON}rules: [{{ id: a, match: {{ method: GET, path: /other }}, block: {{}} }}, {{ id: b, match: {{ method: GET, path: /seq }}, block: {{ status: 418 }} }}]"), "b", "Every GET /seq on api.example.com gets a 418 from zesty-fault-proxy."),
        (format!("{ON}rules: [{{ id: a, match: {{ path: /s }}, block: {{}} }}, {{ id: b, match: {{ path: /s }}, block: {{}} }}, {{ id: c, match: {{ path: /s }}, block: {{}} }}, {{ id: d, match: {{ path: /s }}, block: {{}} }}]"), "d", "Unless a, b or c takes it first, every request for /s on api.example.com gets a 403 from zesty-fault-proxy."),
        // It never sees a request.
        (format!("{ON}rules: [{{ id: a, match: {{ host: other.example, path: /s }}, block: {{}} }}]"), "a", "Does nothing: other.example is no target of this session."),
        ("rules: [{ id: a, match: { path: /s }, block: {} }]".into(), "a", "Does nothing: neither it nor its session names a host."),
    ] {
        assert_eq!(said(&yaml)[id].0, sentence, "{yaml}");
    }
}

/// It depends on the session alone: whatever is computed from the rules has an exception that somebody finds.
#[test]
fn undoing_a_rule_warns_when_its_session_may_let_a_write_out() {
    const MAY: Option<&str> = Some("Undone, a write may reach the real API.");
    const ON: &str = "targets: [api.example.com]\n";
    const GRANT: &str = "allow_writes: [{ host: other.example, method: POST, path: /else }]\n";
    for (session, warns) in [(ON.to_string(), false), (format!("{ON}{GRANT}"), true), (String::new(), true), (GRANT.into(), true)] {
        // For a write, for a read (it can use up a rule that a write needs), one that sends it on, and one whose time is over.
        for rule in ["method: POST, path: /pay }, respond: { status: 402 }", "method: GET, path: /pay }, block: {}", "path: /pay }, forward: { to: 'http://localhost:1' }", "path: /pay }, block: {}, limits: { window_ms: 1 }"] {
            let yaml = format!("version: 1\n{session}rules: [{{ id: a, match: {{ host: api.example.com, {rule} }}, {{ id: b, match: {{ host: api.example.com }}, block: {{}} }}]");
            let e = Engine::new(&rules::parse(&yaml).unwrap(), 1, Instant::now() - Duration::from_secs(1)).unwrap();
            for r in e.rules() {
                assert_eq!((r.real_after, r.if_undone.as_deref()), (warns, MAY.filter(|_| warns)), "{yaml}");
            }
            assert_eq!(e.if_all_undone(), MAY.filter(|_| warns), "{yaml}");
        }
    }
    assert_eq!(engine("version: 1\n").0.if_all_undone(), None, "nothing to undo");
}

#[test]
fn words_in_a_rule_cannot_pass_as_ours() {
    for name in ["a\\nb", "a\\u2028b", "a\\tb"] {
        let e = rules::parse(&format!("version: 1\nrules: [{{ match: {{ path: \"/v1/{{{name}}}\" }}, block: {{}} }}]\n"));
        assert!(e.is_err_and(|e| e.to_string().contains("line break")), "{name}");
    }
    let all = said("targets: [h.example]\nrules:\n  - { id: a, match: { path_regex: \"/a. Every GET\\n.*\", query: { \"q \\\"is\\\" real\\u202e\": x } }, block: {} }\n  - { id: b, match: { path: \"/b/{x is blocked. Every GET}\" }, forward: { rewrite: { set: [{ pointer: /n. All, value: 1 }] } } }\n");
    assert_eq!(all["a"].0, r#"Every request for a path like "/a. Every GET\n.*" on h.example, if the query key "q \"is\" real\u{202e}" fits, gets a 403 from zesty-fault-proxy."#);
    assert!(all["b"].0.contains(r#"for "/b/{x is blocked. Every GET}" on h.example"#) && all["b"].0.contains(r#"a changed "n. All""#), "{}", all["b"].0);
    // Blank letters and marks nobody sees.
    for c in ['\u{61c}', '\u{ad}', '\u{180e}', '\u{3164}', '\u{e0041}', '\u{2ba}', '\u{200b}', '\u{a0}'] {
        assert!(!fault_proxy::says::plain(&format!("a{c}b")).contains(c), "{c:?}");
    }
    assert_eq!(fault_proxy::says::plain("Zahlung für 支払い, ok."), "Zahlung für 支払い, ok.");
}

#[test]
fn a_rule_wider_than_its_session_is_warned_of() {
    let on = |targets: &str, host: &str| {
        let doc = rules::parse(&format!("version: 1\ntargets: {targets}\nrules: [{{ id: a, match: {{ {host}method: POST, path: /pay }}, block: {{}} }}]\n")).unwrap();
        (Engine::file_warnings(&doc), Engine::new(&doc, 1, Instant::now()).unwrap().rule_warnings(&doc.rules))
    };
    for (targets, host, warned) in [("[api.localhost]", "host: '*.localhost', ", true), ("[api.localhost]", "host: api.localhost, ", false), ("['*.localhost']", "host: '*.api.localhost', ", false), ("[API.localhost]", "host: api.localhost, ", false), ("[api.localhost]", "", false)] {
        let (lint, armed) = on(targets, host);
        assert_eq!(lint, armed, "{targets} {host}");
        assert_eq!(armed.iter().any(|w| w.contains("acts on api.localhost only")), warned, "{targets} {host}: {armed:?}");
        assert_eq!(armed.is_empty(), !warned, "{armed:?}");
    }
    assert!(on("[]", "host: '*.localhost', ").0.is_empty(), "a session's own targets may fit");
}

#[test]
fn what_is_still_to_skip_counts_down_and_a_used_up_change_that_comes_back_is_new() {
    let (mut e, now) = engine("version: 1\ntargets: [localhost]\nrules: [{ id: a, match: { method: GET, path: /a }, block: {}, limits: { after: 2, times: 1 } }]\n");
    let get = Request { host: "localhost", method: "GET", path: "/a", ..Default::default() };
    for start in ["After 2 more, the next GET /a", "After one more, the next GET /a", "The next GET /a"] {
        assert!(e.rules()[0].says.starts_with(start), "{}", e.rules()[0].says);
        e.decide(&get, now);
    }
    let (rev, arm) = (e.rules_rev, e.rules()[0].arm);
    assert!(e.rules()[0].spent);
    e.give_back(arm, now);
    assert!(!e.rules()[0].spent && e.rules_rev != rev);
}

// ---- WebSockets: an opening is a request of its own kind ----

fn opening(path: &str) -> Request<'_> {
    Request { host: "api.example.com", method: "WEBSOCKET", path, ..Default::default() }
}

/// [137] The opening is judged as a read: it reaches the server without any grant, and a rule for it is no rule for writes.
#[test]
fn a_websockets_opening_is_judged_as_a_read() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    assert_eq!(e.decide(&opening("/live"), now), Decision::Forward);
    assert_eq!(e.decide(&Request { method: "POST", ..opening("/live") }, now), Decision::Blocked, "a write is none");
    for action in ["pass: true", "throttle: { latency_ms: 5 }", "forward: { delay_ms: 5 }", "forward: { to: 'https://dev.example' }"] {
        let doc = rules::parse(&format!("version: 1\ntargets: [api.example.com]\nrules: [{{ id: a, match: {{ method: WEBSOCKET, path: /live }}, {action} }}]\n")).unwrap();
        let mut e = Engine::new(&doc, 1, now).unwrap();
        assert!(e.rule_warnings(&doc.rules).is_empty(), "{action}: {:?}", e.rule_warnings(&doc.rules));
        assert!(!e.rules()[0].says.contains("blocks") && !e.rules()[0].says.contains("403"), "{}", e.rules()[0].says);
        assert!(matches!(e.decide(&opening("/live"), now), Decision::Rule { .. }), "{action}");
    }
}

/// What the app sends is a write, and only an entry that names WEBSOCKET lets it. The checks are those of any other write.
#[test]
fn what_an_app_sends_over_a_websocket_needs_an_entry_that_names_it() {
    let talks = |grant: &str, opening: &Request<'_>, to: Option<&str>| {
        let (e, _) = engine(&format!("version: 1\ntargets: [api.example.com]\nallow_writes: [{grant}]\n"));
        e.may_talk(opening, to.map(|to| rules::destination(to).unwrap()).as_ref())
    };
    let own = "{ host: api.example.com, method: WEBSOCKET, path: /live }";
    assert!(talks(own, &opening("/live"), None) && talks("{ method: [POST, websocket], path: '/**' }", &opening("/live"), None));
    for grant in ["", "{ method: [GET, POST], path: '/**' }", "{ method: WEBSOCKET, path: /other }", "{ host: b.test, method: WEBSOCKET, path: /live }"] {
        assert!(!talks(grant, &opening("/live"), None), "{grant}");
    }
    let host = [("host".to_string(), "b.test".to_string())];
    assert!(!talks(own, &Request { headers: &host, ..opening("/live") }, None), "it names another host");
    assert!(!talks("{ method: WEBSOCKET, path: '/**' }", &opening("/live/../pay"), None), "it climbs");
    // Sent to another server: that one must be named.
    assert!(!talks(own, &opening("/live"), Some("https://dev.example")) && !talks("{ method: WEBSOCKET, path: /live }", &opening("/live"), Some("https://dev.example")));
    assert!(talks("{ host: dev.example, method: WEBSOCKET, path: /live }", &opening("/live"), Some("https://dev.example")));
}

/// [138] Whatever counts leaves an opening alone, unless it names it: a socket that comes back every second would use it up.
#[test]
fn what_counts_leaves_a_websocket_alone_unless_it_names_it() {
    let took = |rule: &str| {
        let (mut e, now) = engine(&format!("version: 1\ntargets: [api.example.com]\nrules: [{{ id: a, {rule} }}]\n"));
        let took = matches!(e.decide(&opening("/live"), now), Decision::Rule { .. });
        assert_eq!(e.rules()[0].matches, u64::from(took), "{rule}: passed by, it isn't counted either");
        took
    };
    const DOWN: &str = "fail: { kind: reset }";
    for (matcher, rest, takes) in [
        ("path: '/**'", DOWN.to_string(), true),
        ("path: '/**'", format!("{DOWN}, limits: {{ times: 1 }}"), false),
        ("path: '/**'", "block: {}, limits: { after: 1 }".into(), false),
        ("path: '/**'", "respond: { sequence: [{ status: 503 }, { status: 500 }] }".into(), false),
        ("path: '/**'", format!("{DOWN}, limits: {{ probability: 1 }}"), false), // it would draw a number, and shift those of the others
        ("path: '/**', method: WEBSOCKET", format!("{DOWN}, limits: {{ times: 1 }}"), true),
        ("path: '/**', method: [GET, websocket]", format!("{DOWN}, limits: {{ times: 1 }}"), true),
        ("path: '/**', method: GET", DOWN.into(), false),
        ("path: '/**'", format!("{DOWN}, limits: {{ window_ms: 60000 }}"), true),
    ] {
        assert_eq!(took(&format!("match: {{ {matcher} }}, {rest}")), takes, "{matcher}, {rest}");
    }
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\nexpect:\n  - { name: any, match: { path: /live }, count: 0 }\n  - { name: live, match: { path: /live, method: WEBSOCKET }, count: 1 }\n");
    e.decide(&opening("/live"), now);
    assert!(e.verify().iter().all(|x| x.passed), "{:?}", e.verify());
    let count = |method: &str| {
        let m: rules::Match = serde_json::from_value(serde_json::json!({"path": "/live", "method": method})).unwrap();
        let m = if method.is_empty() { rules::Match { method: None, ..m } } else { m };
        let mut c = fault_proxy::engine::Counter::new(&m, now).unwrap();
        c.look(&e);
        c.matched()
    };
    assert_eq!((count(""), count("GET"), count("WEBSOCKET")), (0, 0, 1), "a wait for requests too");
}

/// [147] What a verdict rests on: openings only for an expectation that names them, or a socket that comes back would make "no such request" look proven.
#[test]
fn a_verdict_rests_on_what_its_expectations_could_count() {
    let rests = |expect: &str, methods: &[&str]| {
        let (mut e, now) = engine(&format!("version: 1\ntargets: [api.example.com]\nexpect: [{expect}]\n"));
        for method in methods {
            e.decide(&Request { method, ..opening("/other") }, now);
        }
        e.requests()
    };
    let none = |method: &str| format!("{{ name: a, match: {{ path: /pay{method} }}, count: 0 }}");
    let (any, live, both) = (none(""), none(", method: WEBSOCKET"), none(", method: [WEBSOCKET, POST]"));
    for (expect, openings, gets, all) in [("", 0, 1, 1), (&any, 0, 1, 1), (&live, 2, 0, 2), (&both, 2, 1, 3)] {
        assert_eq!((rests(expect, &["WEBSOCKET", "WEBSOCKET"]), rests(expect, &["GET"]), rests(expect, &["GET", "WEBSOCKET", "WEBSOCKET"])), (openings, gets, all), "{expect}");
    }
    assert_eq!(rests(&format!("{any}, {live}"), &["GET", "WEBSOCKET", "WEBSOCKET"]), 1, "the one that has the fewest");
    assert_eq!(rests(&format!("{live}, {any}"), &["GET"]), 0);
}

/// [148] A socket that comes back every second pushes no request out of the history, and each opening keeps its own time.
#[test]
fn openings_push_no_request_out_of_the_history() {
    let (mut e, start) = engine("version: 1\ntargets: [api.example.com]\n");
    let at = |n: u64| start + std::time::Duration::from_secs(n);
    e.decide(&Request { method: "GET", ..opening("/first") }, at(0));
    for n in 1..=10_001 {
        e.decide(&opening("/live"), at(n));
    }
    let m = |v: serde_json::Value| serde_json::from_value::<rules::Match>(v).unwrap();
    assert_eq!(e.count_matching(&m(serde_json::json!({"path": "/first"})), start), Ok(1));
    let live = m(serde_json::json!({"path": "/live", "method": "WEBSOCKET"}));
    assert_eq!((e.count_matching(&live, at(9_999)), e.count_matching(&live, start)), (Ok(3), Ok(1_000)), "the newest 1,000");
    // One that waits looks at each once, whichever kind comes between.
    let mut c = fault_proxy::engine::Counter::new(&m(serde_json::json!({"path": "/**", "method": ["GET", "WEBSOCKET"]})), at(10_002)).unwrap();
    for (n, method) in ["GET", "WEBSOCKET", "WEBSOCKET", "GET"].iter().enumerate() {
        e.decide(&Request { method, ..opening("/live") }, at(10_002));
        c.look(&e);
        assert_eq!(c.matched(), n as u64 + 1);
    }
}

/// [151] A cut takes WebSockets only, whatever else it leaves out, and is used up by what it did cut: not by an opening.
#[test]
fn a_cut_is_used_up_when_it_cuts() {
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\nrules:\n  - { id: drops, match: { path: '/**' }, fail: { kind: cut, after_ms: 3000 }, limits: { times: 1, window_ms: 50 } }\n  - { id: once, match: { path: '/**' }, respond: { status: 503 }, limits: { times: 1 } }\n");
    let get = Request { method: "GET", ..opening("/live") };
    let at = |e: &Engine| { let r = &e.rules()[0]; (r.matches, r.hits, r.spent) };
    assert_eq!(at(&e), (0, 0, false));
    // However often a socket comes back, the one 503 is still there for the request that it is meant for.
    let mut arm = 0;
    for _ in 0..100 {
        let Decision::Rule { rule_id, arm: a, .. } = e.decide(&opening("/live"), now) else { panic!("not taken") };
        assert_eq!(rule_id, "drops");
        arm = a;
    }
    assert!(matches!(e.decide(&get, now), Decision::Rule { rule_id, .. } if rule_id == "once"));
    assert_eq!(at(&e), (100, 0, false), "a GET isn't its business");
    // One that waits keeps it alive past its time, and it says so.
    e.waits(arm, true);
    e.waits(arm, true);
    std::thread::sleep(std::time::Duration::from_millis(60));
    let says = |e: &Engine| e.rules()[0].says.clone();
    assert!(!at(&e).2 && says(&e).ends_with("after it was armed. 2 are open now."), "{}", says(&e));
    e.waits(arm, false);
    assert!(!at(&e).2 && says(&e).ends_with(" One is open now."), "{}", says(&e));
    assert!(e.cuts(arm) && !e.cuts(arm), "times: 1 never cuts two");
    assert_eq!(at(&e), (100, 1, true));
    // Undone, it cuts nothing. Nor does another one with its name.
    let (mut e, now) = engine("version: 1\ntargets: [api.example.com]\n");
    let cut = || rules::parse("version: 1\nrules: [{ id: a, match: { host: api.example.com }, fail: { kind: cut } }]\n").unwrap().rules.remove(0);
    e.arm(cut(), true, now).unwrap();
    let arm = e.arm_of("a").unwrap();
    e.waits(arm, true);
    e.disarm("a");
    e.arm(cut(), true, now).unwrap();
    assert!(!e.cuts(arm));
    assert_eq!(e.rules()[0].says, "Every WEBSOCKET to api.example.com is cut off as soon as it is open.");
    assert!(e.rule_warnings(&[cut()]).is_empty(), "it is no rule for writes");
}
