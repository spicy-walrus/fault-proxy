//! A session's `no_cache` option (Charles calls it "No Caching"): the app can't answer a request from its cache
//! or turn it into a `304`, so every request reaches zesty-fault-proxy and a rule meant for it can match.

use rama::http::{HeaderMap, HeaderValue, header};

/// For a read (GET or HEAD): drop the validators that make a server answer `304 Not Modified`, and ask every
/// cache on the way not to answer. Writes keep theirs: on a PUT, `If-None-Match: *` is a precondition.
pub fn request(method: &str, h: &mut HeaderMap) {
    if method != "GET" && method != "HEAD" {
        return;
    }
    revalidate(method, h);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// For a read: get the whole answer, not a `304`, which has nothing in it to change.
pub fn revalidate(method: &str, h: &mut HeaderMap) {
    if method == "GET" || method == "HEAD" {
        h.remove(header::IF_NONE_MATCH);
        h.remove(header::IF_MODIFIED_SINCE);
    }
}

/// Make a response (forwarded or served by a rule) one the app won't keep or revalidate.
pub fn response(h: &mut HeaderMap) {
    h.remove(header::ETAG);
    h.remove(header::LAST_MODIFIED);
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::EXPIRES, HeaderValue::from_static("0"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(header::HeaderName, &'static str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (k.clone(), HeaderValue::from_static(v))).collect()
    }

    #[test]
    fn requests_lose_their_validators_and_ask_for_a_fresh_answer() {
        let mut h = map(&[(header::IF_NONE_MATCH, "\"abc\""), (header::IF_MODIFIED_SINCE, "Sun, 21 Dec 2026 00:00:00 GMT"), (header::CACHE_CONTROL, "max-age=60"), (header::ACCEPT, "application/json")]);
        let untouched = h.clone();
        for write in ["PUT", "POST", "DELETE", "PATCH"] {
            let mut w = untouched.clone();
            request(write, &mut w);
            assert_eq!(w, untouched, "{write} keeps its preconditions");
        }
        let mut head = untouched.clone();
        request("HEAD", &mut head);
        assert!(!head.contains_key(header::IF_NONE_MATCH), "HEAD is a read too");
        request("GET", &mut h);
        assert!(!h.contains_key(header::IF_NONE_MATCH) && !h.contains_key(header::IF_MODIFIED_SINCE));
        assert_eq!(h[header::CACHE_CONTROL], "no-cache");
        assert_eq!(h[header::PRAGMA], "no-cache");
        assert_eq!(h[header::ACCEPT], "application/json", "other headers stay");
    }

    #[test]
    fn responses_become_uncacheable() {
        let mut h = map(&[(header::ETAG, "\"abc\""), (header::LAST_MODIFIED, "Sun, 21 Dec 2026 00:00:00 GMT"), (header::CACHE_CONTROL, "public, max-age=3600"), (header::EXPIRES, "Mon, 22 Dec 2026 00:00:00 GMT"), (header::CONTENT_TYPE, "application/json")]);
        response(&mut h);
        assert!(!h.contains_key(header::ETAG) && !h.contains_key(header::LAST_MODIFIED));
        assert_eq!(h[header::CACHE_CONTROL], "no-store");
        assert_eq!(h[header::EXPIRES], "0");
        assert_eq!(h[header::PRAGMA], "no-cache");
        assert_eq!(h[header::CONTENT_TYPE], "application/json", "other headers stay");
    }
}
