//! HAR 1.2 export of a session's flows, for evidence and for opening a run in any HAR viewer.
//!
//! Built only from what fault-proxy keeps (spec 00, safety model §5): method, URL, status, outcome, rule and
//! timing per flow, and the redacted JSON body of a captured response. No header values and no request bodies,
//! so nothing in the file was not already redacted. Connection-only flows (tunnelled, refused) have no request
//! line and are left out.

use serde_json::{Value, json};

use crate::capture::Captures;
use crate::flows::Flow;

/// A HAR document for `flows` (oldest first), whose `at_ms` count from `started_unix_ms`. Captured bodies get the
/// session's current `redact` keys applied again on the way out.
pub fn build(flows: &[Flow], started_unix_ms: u64, captures: &Captures, redact: &[String]) -> Value {
    let entries: Vec<Value> = flows.iter().filter_map(|f| entry(f, started_unix_ms, captures, redact)).collect();
    json!({
        "log": {
            "version": "1.2",
            "creator": {"name": "fault-proxy", "version": env!("CARGO_PKG_VERSION")},
            "pages": [],
            "entries": entries,
        }
    })
}

fn entry(f: &Flow, started_unix_ms: u64, captures: &Captures, redact: &[String]) -> Option<Value> {
    let method = f.method.as_deref()?;
    let content = match captures.get(f.id) {
        Some(c) => {
            let text = c.redacted_again(redact).body.to_string();
            json!({"size": text.len(), "mimeType": "application/json", "text": text})
        }
        None => json!({"size": -1, "mimeType": ""}),
    };
    Some(json!({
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
        "timings": {"send": 0, "wait": f.duration_ms, "receive": 0},
        "_flowId": f.id,
        "_outcome": f.outcome,
        "_rule": f.rule,
    }))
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
            duration_ms: 42,
        }
    }

    #[test]
    fn entries_carry_url_status_timing_and_outcome_and_skip_connection_only_flows() {
        let tunnelled = Flow { method: None, path: None, status: None, outcome: "tunnelled".into(), ..flow(2) };
        let har = build(&[flow(1), tunnelled], 1_766_275_200_000, &Captures::default(), &[]);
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
        let no_status = Flow { status: None, ..flow(3) };
        assert_eq!(build(&[no_status], 0, &Captures::default(), &[])["log"]["entries"][0]["response"]["status"], 0);
    }

    #[test]
    fn a_captured_body_becomes_the_response_content() {
        let mut captures = Captures::default();
        let body = json!({"amount": 12, "email": "[redacted]"});
        captures.push(Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: body.clone(), redacted: vec!["email".into()] });
        let content = &build(&[flow(1)], 0, &captures, &[])["log"]["entries"][0]["response"]["content"];
        assert_eq!(content["mimeType"], "application/json");
        assert_eq!(content["text"], body.to_string());
        assert_eq!(content["size"].as_u64(), Some(body.to_string().len() as u64));
    }

    #[test]
    fn a_key_added_after_capture_is_still_masked_on_export() {
        let mut captures = Captures::default();
        captures.push(Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: json!({"customerRef": "C-123", "ok": true}), redacted: vec![] });
        let text = |keys: &[String]| build(&[flow(1)], 0, &captures, keys)["log"]["entries"][0]["response"]["content"]["text"].as_str().unwrap().to_string();
        assert!(text(&[]).contains("C-123"), "nothing asked: the stored body as it is");
        let masked = text(&["CustomerRef".to_string()]);
        assert!(!masked.contains("C-123") && masked.contains("[redacted]") && masked.contains("\"ok\":true"), "{masked}");
    }

    #[test]
    fn timestamps_are_utc_iso_8601_with_milliseconds() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(1_766_275_261_007), "2025-12-21T00:01:01.007Z");
    }
}
