//! HAR 1.2 export of a session's flows, for evidence and for opening a run in any HAR viewer.
//!
//! Built only from what zesty-fault-proxy keeps (spec 00, safety model §5): method, URL, status, outcome, rule and
//! timing per flow, and the redacted JSON body of a captured response. No header values and no request bodies,
//! so nothing in the file was not already redacted. Connection-only flows (tunnelled, refused) have no request
//! line and are left out.

use serde_json::{Value, json};

use crate::capture::Captures;
use crate::flows::Flow;

/// A HAR document for `flows` (oldest first), whose `at_ms` count from `started_unix_ms`. Captured bodies get the
/// session's current `redact` keys applied again on the way out.
/// With `share`, the HAR is meant to leave the machine: id-like path segments become `{id}` and no bodies are kept.
pub fn build(flows: &[Flow], started_unix_ms: u64, captures: &Captures, redact: &[String], share: bool) -> Value {
    let entries: Vec<Value> = flows.iter().filter_map(|f| entry(f, started_unix_ms, captures, redact, share)).collect();
    json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "fault-proxy", "version": env!("CARGO_PKG_VERSION")},
            // Clients asking for a share-safe HAR check this: a daemon that ignored the request returns a full one.
            "_shared": share,
            "pages": [],
            "entries": entries,
        }
    })
}

fn entry(f: &Flow, started_unix_ms: u64, captures: &Captures, redact: &[String], share: bool) -> Option<Value> {
    let method = f.method.as_deref()?;
    let method = if method == crate::engine::WEBSOCKET { "GET" } else { method }; // as browsers write it
    let shared_flow;
    let f = if share {
        shared_flow = Flow { path: f.path.as_deref().map(share_path), to: None, ..f.clone() };
        &shared_flow
    } else {
        f
    };
    let content = match captures.get(f.id).filter(|_| !share) {
        Some(c) => {
            let text = c.redacted_again(redact).body.text().to_string();
            json!({"size": text.len(), "mimeType": "application/json", "text": text})
        }
        None => json!({"size": -1, "mimeType": ""}),
    };
    let mut entry = json!({
        "startedDateTime": iso8601(started_unix_ms + f.at_ms),
        "time": f.duration_ms,
        "request": {
            "method": method,
            "url": f.url()?,
            "httpVersion": "",
            "cookies": [], "headers": [], "queryString": [],
            "headersSize": -1, "bodySize": -1,
        },
        "response": {
            "status": f.status.unwrap_or(0),
            "statusText": "",
            "httpVersion": "",
            "cookies": [], "headers": [],
            "content": content,
            "redirectURL": "",
            "headersSize": -1, "bodySize": -1,
        },
        "cache": {},
        // A streamed body's sending time is `receive`; the time to the headers is `wait`.
        "timings": {"send": 0, "wait": f.duration_ms - f.receive_ms.unwrap_or(0).min(f.duration_ms), "receive": f.receive_ms.unwrap_or(0)},
        "_flowId": f.id,
        "_outcome": f.outcome,
        "_rule": f.rule,
    });
    if let Some(talk) = &f.websocket {
        entry["_websocket"] = json!(talk);
    }
    if let Some(to) = &f.to {
        entry["_to"] = json!(to);
    }
    if let Some(reached) = f.reached {
        entry["_reached"] = json!(reached);
    }
    if let Some(network) = f.network {
        entry["_network"] = json!(network);
    }
    Some(entry)
}

/// A path with segments that look like identifiers replaced by `{id}`: all digits; a UUID shape (any hex, with or
/// without digits); 16+ letters, digits, `-` or `_` with a digit in them (tokens, long refs); two or more digits in
/// 6+ characters (account refs); anything with `@` or `%` (an email, or something encoded). Words with at most a
/// version digit (`bills`, `v2`, `usageDetailsV2`) stay. Review the result: names can remain.
pub fn share_path(path: &str) -> String {
    let id_like = |seg: &str| {
        let digits = seg.chars().filter(char::is_ascii_digit).count();
        let uuid = seg.len() == 36
            && seg.char_indices().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
        let token = seg.len() >= 16 && digits > 0 && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
        seg.contains(['@', '%']) || (digits > 0 && digits == seg.len()) || uuid || token || (digits >= 2 && seg.len() >= 6)
    };
    path.split('/').map(|seg| if id_like(seg) { "{id}" } else { seg }).collect::<Vec<_>>().join("/")
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` (HAR's ISO 8601) for milliseconds since the Unix epoch.
fn iso8601(unix_ms: u64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(unix_ms) * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::capture::Captured;

    fn flow(id: u64) -> Flow {
        Flow {
            id,
            at_ms: 1_500,
            host: "api.example.com".into(),
            port: None,
            method: Some("GET".into()),
            path: Some("/v1/bills".into()),
            status: Some(503),
            outcome: "served".into(),
            rule: Some("bills-down".into()),
            to: None,
            reached: None,
            duration_ms: 42,
            network: None,
            phone: false,
            arm: None,
            reason: None,
            started: None,
            to_allow: None,
            websocket: None,
            receive_ms: None,
            change: 0,
        }
    }

    #[test]
    fn entries_carry_url_status_timing_and_outcome_and_skip_connection_only_flows() {
        let tunnelled = Flow { method: None, path: None, status: None, outcome: "tunnelled".into(), ..flow(2) };
        let har = build(&[flow(1), tunnelled], 1_766_275_200_000, &Captures::default(), &[], false);
        let entries = har["log"]["entries"].as_array().unwrap();
        assert_eq!(har["log"]["version"], "1.2");
        assert_eq!(entries.len(), 1, "the tunnelled flow has no request line");
        let e = &entries[0];
        assert_eq!(e["startedDateTime"], "2025-12-21T00:00:01.500Z");
        assert_eq!(e["request"]["url"], "https://api.example.com/v1/bills", "flows keep the path only, never the query");
        assert_eq!((e["request"]["method"].as_str(), e["response"]["status"].as_u64()), (Some("GET"), Some(503)));
        assert_eq!((e["time"].as_u64(), e["timings"]["wait"].as_u64()), (Some(42), Some(42)));
        assert_eq!((e["_outcome"].as_str(), e["_rule"].as_str(), e["_flowId"].as_u64()), (Some("served"), Some("bills-down"), Some(1)));
        assert_eq!(e["response"]["content"], json!({"size": -1, "mimeType": ""}), "no body without a capture");
        assert!(e.get("_network").is_none());
        let bad = Flow { network: Some(crate::network::Kind::Lift), ..flow(3) };
        assert_eq!(build(&[bad], 0, &Captures::default(), &[], true)["log"]["entries"][0]["_network"], "lift");
        let no_status = Flow { status: None, ..flow(3) };
        assert_eq!(build(&[no_status], 0, &Captures::default(), &[], false)["log"]["entries"][0]["response"]["status"], 0);
        for (method, written) in [("POST", "POST"), (crate::engine::WEBSOCKET, "GET")] {
            let har = build(&[Flow { method: Some(method.into()), ..flow(4) }], 0, &Captures::default(), &[], false);
            assert_eq!(har["log"]["entries"][0]["request"]["method"], written, "{method}: as the app sent it, and an opening as browsers write it");
        }
    }

    #[test]
    fn a_captured_body_becomes_the_response_content() {
        let mut captures = Captures::default();
        let body = json!({"amount": 12, "email": "[redacted]"});
        captures.push(Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: body.clone().into(), redacted: vec!["email".into()] });
        let content = &build(&[flow(1)], 0, &captures, &[], false)["log"]["entries"][0]["response"]["content"];
        assert_eq!(content["mimeType"], "application/json");
        assert_eq!(content["text"], body.to_string());
        assert_eq!(content["size"].as_u64(), Some(body.to_string().len() as u64));
    }

    #[test]
    fn a_key_added_after_capture_is_still_masked_on_export() {
        let mut captures = Captures::default();
        captures.push(Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: json!({"customerRef": "C-123", "ok": true}).into(), redacted: vec![] });
        let text = |keys: &[String]| build(&[flow(1)], 0, &captures, keys, false)["log"]["entries"][0]["response"]["content"]["text"].as_str().unwrap().to_string();
        assert!(text(&[]).contains("C-123"), "nothing asked: the stored body as it is");
        let masked = text(&["CustomerRef".to_string()]);
        assert!(!masked.contains("C-123") && masked.contains("[redacted]") && masked.contains("\"ok\":true"), "{masked}");
    }

    #[test]
    fn a_shared_har_has_id_like_segments_templated_and_no_bodies() {
        assert_eq!(share_path("/v2/accounts/1234567/bills"), "/v2/accounts/{id}/bills");
        assert_eq!(share_path("/v2/cards/3f2a1b4c-9d8e-4f7a-8b6c-1a2b3c4d5e6f"), "/v2/cards/{id}");
        assert_eq!(share_path("/v1/tokens/AbC123dEf456GhI789"), "/v1/tokens/{id}");
        assert_eq!(share_path("/users/alice@example.test/x/%61bc"), "/users/{id}/x/{id}", "an email, something encoded");
        assert_eq!(share_path("/v2/9/acct_42abcd/ab12c/oauth2"), "/v2/{id}/{id}/ab12c/oauth2", "two digits in six characters");
        assert_eq!(share_path("/objects/aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa"), "/objects/{id}", "a UUID with one digit");
        assert_eq!(share_path("/objects/abcdefab-cdef-abcd-efab-cdefabcdefab"), "/objects/{id}", "a UUID shape with none");
        assert_eq!(share_path("/accounts/abcdefghijklmnop1"), "/accounts/{id}", "a long ref with one digit");
        assert_eq!(share_path("/a_b-c/abcdefghijklmnopq"), "/a_b-c/abcdefghijklmnopq", "a long word with no digit stays");
        assert_eq!(share_path("/t/abcd-efgh-ijkl-m1/abcd_efgh_ijkl_m1"), "/t/{id}/{id}", "long refs with - or _ and one digit");
        assert_eq!(share_path("/t/abcd.efgh.ijkl.m1"), "/t/abcd.efgh.ijkl.m1", "a dotted name isn't a token");
        assert_eq!(share_path("/v2/private/usage/electricity/basic/usageDetailsV2"), "/v2/private/usage/electricity/basic/usageDetailsV2", "words stay");
        assert_eq!(share_path("/"), "/");
        let mut captures = Captures::default();
        captures.push(Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: json!({"ok": true}).into(), redacted: vec![] });
        let with_id = Flow { path: Some("/v1/accounts/987654".into()), ..flow(1) };
        let shared = build(std::slice::from_ref(&with_id), 0, &captures, &[], true);
        assert_eq!(shared["log"]["_shared"], true, "marked, so a client can tell");
        let e = &shared["log"]["entries"][0];
        assert_eq!(e["request"]["url"], "https://api.example.com/v1/accounts/{id}");
        assert_eq!(e["response"]["content"], json!({"size": -1, "mimeType": ""}), "no body when shared");
        let full = &build(&[with_id], 0, &captures, &[], false)["log"]["entries"][0];
        assert_eq!(full["request"]["url"], "https://api.example.com/v1/accounts/987654", "the full HAR keeps the path");
        assert_eq!(full["response"]["content"]["mimeType"], "application/json");
    }

    #[test]
    fn timestamps_are_utc_iso_8601_with_milliseconds() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(1_766_275_261_007), "2025-12-21T00:01:01.007Z");
    }
}
