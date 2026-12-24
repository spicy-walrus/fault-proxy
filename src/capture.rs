//! Opt-in body capture for turning a real response into a fixture (`fixture from-flow`). Off by default; per
//! session; JSON only; capped; redacted when captured, so raw values are never stored.

use std::collections::VecDeque;

use serde::Serialize;
use serde_json::Value;

/// Personal data masked in every session, beside the credentials `secret_field` recognises. Matched case-insensitively
/// anywhere in the name, like the keys a session adds.
pub const DEFAULT_REDACT: &[&str] =
    &["email", "phone", "address", "birth", "dob", "account_number", "accountnumber", "card", "iban", "sort_code"];
/// What a masked value reads as.
pub const REDACTED: &str = "[redacted]";
pub const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_BODIES: usize = 50;

/// The keys a session redacts: the defaults and `more`, never `more` in their place (asking for one more key must not
/// unmask emails).
pub fn redact_keys(more: &[String]) -> Vec<String> {
    let mut keys = DEFAULT_REDACT.iter().map(|s| s.to_string()).collect();
    add_keys(&mut keys, more.iter().cloned());
    keys
}

/// A body with its private values masked, as text: parsed, it takes 15 times the memory. Only the masking makes one, so nothing else can be
/// kept.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Masked(Box<str>);

impl Masked {
    pub fn text(&self) -> &str {
        &self.0
    }

    pub fn value(&self) -> Value {
        serde_json::from_str(&self.0).unwrap_or_default()
    }
}

impl Serialize for Masked {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.value().serialize(s)
    }
}

#[cfg(test)]
impl From<Value> for Masked {
    fn from(v: Value) -> Self {
        Self(v.to_string().into())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Captured {
    pub flow: u64,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub body: Masked,
    /// Keys whose values were replaced with "[redacted]".
    pub redacted: Vec<String>,
}

/// The last MAX_BODIES captures of a session. Shared, not copied: a HAR or a body read takes a snapshot of the
/// list under the sessions lock (every proxied request needs that lock), which then costs pointers, not bodies.
#[derive(Debug, Default, Clone)]
pub struct Captures(VecDeque<std::sync::Arc<Captured>>);

impl Captures {
    pub fn push(&mut self, c: Captured) {
        if self.0.len() == MAX_BODIES {
            self.0.pop_front();
        }
        self.0.push_back(std::sync::Arc::new(c));
    }
    pub fn get(&self, flow: u64) -> Option<&std::sync::Arc<Captured>> {
        self.0.iter().find(|c| c.flow == flow)
    }
    /// The newest one that `like` says yes to.
    pub fn newest(&self, like: impl Fn(&Captured) -> bool) -> Option<&std::sync::Arc<Captured>> {
        self.0.iter().rev().find(|c| like(c))
    }
    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// Buffer this response to capture it? Only what may be JSON (or says nothing about its type) and can fit; anything
/// else streams through untouched (a large download must not sit in memory or lose its streaming). Chunked bodies
/// have no length and are buffered.
pub fn worth_buffering(headers: &rama::http::HeaderMap) -> bool {
    let json = headers.get(rama::http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_none_or(|t| t.to_ascii_lowercase().contains("json"));
    let length = headers.get(rama::http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    json && length.is_none_or(|n| n <= MAX_BODY_BYTES)
}

/// Parse and redact a JSON body. None if it isn't JSON (only JSON is captured: free text can't be redacted safely).
pub fn redact_json(bytes: &[u8], keys: &[String]) -> Option<(Masked, Vec<String>)> {
    Some(masked(serde_json::from_slice(bytes).ok()?, keys))
}

fn masked(v: Value, keys: &[String]) -> (Masked, Vec<String>) {
    let (v, hit) = redact_value(v, keys);
    (Masked(v.to_string().into()), hit)
}

/// Redact an already-parsed body, by name: credentials always, and `keys`. Returns the names hit, sorted and once each.
pub fn redact_value(mut v: Value, keys: &[String]) -> (Value, Vec<String>) {
    let mut hit = Vec::new();
    walk(&mut v, &keys.iter().map(|k| k.to_ascii_lowercase()).collect::<Vec<_>>(), &mut hit);
    hit.sort();
    hit.dedup();
    (v, hit)
}

impl Captured {
    /// This capture with `keys` applied on top: a key added after it was stored (a later scenario's `redact`)
    /// still masks it when it is read or exported.
    pub fn redacted_again(&self, keys: &[String]) -> Captured {
        let (body, mut hit) = masked(self.body.value(), keys);
        hit.extend(self.redacted.iter().cloned());
        hit.sort();
        hit.dedup();
        Captured { body, redacted: hit, ..self.clone() }
    }
}

/// Add `more` to a redaction list, skipping any key it already has (case-insensitively).
pub fn add_keys(list: &mut Vec<String>, more: impl IntoIterator<Item = String>) {
    for k in more {
        if !list.iter().any(|have| have.eq_ignore_ascii_case(&k)) {
            list.push(k);
        }
    }
}

fn walk(v: &mut Value, keys: &[String], hit: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let lk = k.to_ascii_lowercase();
                if crate::rules::secret_field(k) || keys.iter().any(|r| lk.contains(r.as_str())) {
                    *val = Value::String(REDACTED.into());
                    hit.push(k.clone());
                } else {
                    walk(val, keys, hit);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|x| walk(x, keys, hit)),
        _ => {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn redacts_nested_keys_case_insensitively_and_refuses_non_json() {
        let body = br#"{"accounts":[{"id":7,"Email":"a@b.c","balance":12.5,"contact":{"mobilePhone":"021"}}],"accessToken":"x"}"#;
        let (kept, hit) = redact_json(body, &redact_keys(&[])).unwrap();
        assert!(["a@b.c", "021", "\"x\""].iter().all(|private| !kept.text().contains(private)), "in no byte that is kept: {}", kept.text());
        let v = kept.value();
        assert_eq!(v["accounts"][0]["Email"], "[redacted]");
        assert_eq!(v["accounts"][0]["contact"]["mobilePhone"], "[redacted]");
        assert_eq!(v["accessToken"], "[redacted]");
        assert_eq!(v["accounts"][0]["balance"], 12.5, "ordinary values stay");
        assert_eq!(hit, vec!["Email", "accessToken", "mobilePhone"]);
        let (v, hit) = redact_json(br#"{"api_key":"x","sessionid":1,"author":"Kim","key":"sort","secretary":"Lee"}"#, &[]).unwrap();
        let v = v.value();
        assert_eq!((v["author"].as_str(), v["key"].as_str(), v["secretary"].as_str()), (Some("Kim"), Some("sort"), Some("Lee")), "ordinary names stay");
        assert_eq!(hit, vec!["api_key", "sessionid"], "credentials are masked whatever the session's keys");
        assert!(redact_json(b"plain text with an email a@b.c", &redact_keys(&[])).is_none());
    }

    #[test]
    fn a_number_stays_as_the_server_sent_it_however_often_it_is_read() {
        let body = r#"{"at":[95.09363854146333,157.00571173257723,6.477856523538339e55,0.1,100.0,12.5],"id":18446744073709551615}"#;
        let (kept, _) = redact_json(body.as_bytes(), &[]).unwrap();
        assert_eq!(kept.text(), body.replace("e55", "e+55"));
        assert_eq!(serde_json::from_str::<Value>(&kept.value().to_string()).unwrap().to_string(), kept.text());
    }

    #[test]
    fn only_json_that_can_fit_is_buffered() {
        let h = |pairs: &[(&'static str, &str)]| {
            let mut m = rama::http::HeaderMap::new();
            for (k, v) in pairs {
                m.insert(*k, v.parse().unwrap());
            }
            m
        };
        assert!(worth_buffering(&h(&[("content-type", "application/json; charset=utf-8")])), "chunked JSON");
        assert!(worth_buffering(&h(&[("content-type", "application/vnd.api+JSON"), ("content-length", "262144")])));
        assert!(!worth_buffering(&h(&[("content-type", "application/json"), ("content-length", "262145")])), "too big to keep");
        assert!(!worth_buffering(&h(&[("content-type", "video/mp4")])));
        assert!(worth_buffering(&h(&[])), "no type, no length: try it");
        assert!(!worth_buffering(&h(&[("content-length", "300000000")])));
    }

    #[test]
    fn keeps_only_the_last_bodies() {
        let mut c = Captures::default();
        for i in 0..(MAX_BODIES as u64 + 5) {
            c.push(Captured { flow: i, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: Masked::default(), redacted: vec![] });
        }
        assert!(c.get(4).is_none());
        assert!(c.get(5).is_some(), "exactly the last MAX_BODIES stay");
        assert!(c.get(MAX_BODIES as u64 + 4).is_some());
        c.clear();
        assert!(c.get(MAX_BODIES as u64 + 4).is_none());
        assert_eq!(MAX_BODY_BYTES, 262_144, "256 KB, as documented");
    }

    #[test]
    fn keys_are_added_once_case_insensitively_and_applied_again_on_read() {
        let mut list = vec!["email".to_string()];
        add_keys(&mut list, ["Email".to_string(), "customerRef".into(), "customerref".into()]);
        assert_eq!(list, ["email", "customerRef"]);
        let c = Captured { flow: 1, host: "h".into(), method: "GET".into(), path: "/".into(), status: 200, body: serde_json::json!({"a": {"customerRef": 1}, "email": "[redacted]"}).into(), redacted: vec!["email".into()] };
        let again = c.redacted_again(&list);
        assert_eq!(again.body.value()["a"]["customerRef"], "[redacted]");
        assert_eq!(again.redacted, ["customerRef", "email"], "old and new hits, sorted, once each");
        assert_eq!(c.redacted_again(&[]).body, c.body, "no keys: unchanged");
    }
}
