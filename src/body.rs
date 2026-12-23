//! Response bodies as they stream through: pacing (throttle, slow_body), a bounded copy for capture, and the
//! bounded read a body rewrite needs. No sockets here, so the timing is tested with paused time.

use std::time::Duration;

use bytes::Bytes;
use futures_util::stream;
use rama::error::BoxError;
use rama::http::Body;

/// Runs `f(complete)` once: when told, or when dropped (complete only if every promised byte went out).
struct Progress<F: FnOnce(bool)> {
    done: Option<F>,
    sent: u64,
    expected: Option<u64>,
}

impl<F: FnOnce(bool)> Progress<F> {
    fn finish(&mut self, complete: bool) {
        if let Some(f) = self.done.take() {
            f(complete);
        }
    }
}

impl<F: FnOnce(bool)> Drop for Progress<F> {
    fn drop(&mut self) {
        // Dropped before the end (the server may stop polling once Content-Length bytes are out, or the client left).
        let complete = self.expected == Some(self.sent);
        self.finish(complete);
    }
}

/// After a pause longer than this (slow origin or slow reader), pacing starts again from now: no burst to catch up.
const STALL: Duration = Duration::from_millis(100);

/// `body` at about `bytes_per_sec`, streamed: a frame is read only when the last one has gone out, the first slice
/// waits `first_delay`, and each slice goes out when the bytes before it would have taken that long at the rate
/// (measured in microseconds from an anchor, so small upstream frames don't add rounding). Trailers pass through.
/// `done(complete)` runs once: at the end of the stream (complete unless fewer than `expected` bytes came), on an
/// error (incomplete), or when the body is dropped early.
pub fn pace(body: Body, bytes_per_sec: u64, first_delay: Duration, expected: Option<u64>, done: impl FnOnce(bool) + Send + 'static) -> Body {
    use futures_util::StreamExt as _;
    use rama::http::body::Frame;
    let rate = bytes_per_sec.max(1);
    let slice = (rate as usize).div_ceil(10).max(1);
    let anchor = tokio::time::Instant::now() + first_delay;
    let state = (rama::http::body::util::BodyStream::new(body), Bytes::new(), anchor, 0u64, Progress { done: Some(done), sent: 0, expected });
    Body::from_frame_stream(stream::unfold(state, move |(mut inner, mut pending, mut anchor, mut since, mut progress)| async move {
        while pending.is_empty() {
            match inner.next().await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => pending = data,
                    Err(trailers) => return Some((Ok(trailers), (inner, pending, anchor, since, progress))),
                },
                Some(Err(e)) => {
                    progress.finish(false);
                    return Some((Err::<Frame<Bytes>, BoxError>(e), (inner, pending, anchor, since, progress)));
                }
                None => {
                    let complete = progress.expected.is_none_or(|n| n == progress.sent);
                    progress.finish(complete);
                    return None;
                }
            }
        }
        let piece = pending.split_to(slice.min(pending.len()));
        let at = anchor + Duration::from_micros(crate::rules::bytes_us(since, rate));
        tokio::time::sleep_until(at).await;
        // Woken late (a busy runtime, or a reader that stopped asking): pace from now, so the slices after it don't
        // go out together to catch up.
        let woke = tokio::time::Instant::now();
        if woke > at + STALL {
            (anchor, since) = (woke, 0);
        }
        since += piece.len() as u64;
        progress.sent += piece.len() as u64;
        Some((Ok(Frame::data(piece)), (inner, pending, anchor, since, progress)))
    }))
}

/// `body` passed through unchanged, frame by frame, while a copy of at most `cap` bytes is kept. `store(copy)` runs
/// once the whole body is in the copy: at the end of the stream, or as soon as it holds `expected` (Content-Length)
/// bytes, since the server may stop polling then. An overflow, an error or an early drop keeps nothing.
pub fn tee(body: Body, cap: usize, expected: Option<u64>, store: impl FnOnce(Bytes) + Send + 'static) -> Body {
    use futures_util::StreamExt as _;
    let state = (rama::http::body::util::BodyStream::new(body), Some(Vec::new()), Some(store));
    Body::from_frame_stream(stream::unfold(state, move |(mut inner, mut copy, mut store)| async move {
        match inner.next().await {
            Some(Ok(frame)) => {
                if let (Some(buf), Some(data)) = (copy.as_mut(), frame.data_ref()) {
                    if buf.len() + data.len() > cap {
                        copy = None; // too big to keep: stop copying, keep streaming
                    } else {
                        buf.extend_from_slice(data);
                        if expected == Some(buf.len() as u64)
                            && let (Some(whole), Some(f)) = (copy.take(), store.take())
                        {
                            f(Bytes::from(whole));
                        }
                    }
                }
                Some((Ok::<_, BoxError>(frame), (inner, copy, store)))
            }
            Some(Err(e)) => Some((Err(e), (inner, None, store))),
            None => {
                // A clean end short of the declared length is a cut-off body: nothing kept.
                if let (Some(buf), Some(f)) = (copy.filter(|b| expected.is_none_or(|n| n == b.len() as u64)), store.take()) {
                    f(Bytes::from(buf));
                }
                None
            }
        }
    }))
}

/// How long a body rewrite may spend reading the body before it gives up and passes it on unchanged.
pub const REWRITE_READ_LIMIT: Duration = Duration::from_secs(30);

/// What `read_up_to` got: `whole` when the body ended cleanly within the cap and the time limit (then `data` is all
/// of it and `trailers` its trailers); otherwise `rest` holds what is still to come (none after an error).
pub struct Read {
    pub data: Bytes,
    pub trailers: Option<rama::http::HeaderMap>,
    pub rest: Option<Body>,
    pub whole: bool,
}

impl Read {
    /// The body as it came: what was read, then the rest, then the trailers. A read that failed ends with an error.
    pub fn into_body(self) -> Body {
        use futures_util::StreamExt as _;
        use rama::http::body::Frame;
        let failed = !self.whole && self.rest.is_none();
        let head = stream::iter([Ok::<_, BoxError>(Frame::data(self.data))].into_iter().chain(self.trailers.map(|t| Ok(Frame::trailers(t)))));
        match self.rest {
            Some(rest) => Body::from_frame_stream(head.chain(rama::http::body::util::BodyStream::new(rest))),
            None if failed => Body::from_frame_stream(head.chain(stream::once(async { Err::<Frame<Bytes>, BoxError>("upstream body ended with an error".into()) }))),
            None => Body::from_frame_stream(head),
        }
    }
}

/// Read `body` until it ends, holds more than `cap` bytes, `limit` has passed, or nothing came for `quiet`. Nothing is lost:
/// what wasn't read is left in `rest`.
pub async fn read_up_to(body: Body, cap: usize, limit: Duration, quiet: Duration) -> Read {
    use futures_util::StreamExt as _;
    let deadline = tokio::time::Instant::now() + limit;
    let mut frames = rama::http::body::util::BodyStream::new(body);
    let mut data = Vec::new();
    let mut trailers = None;
    let mut tail = None; // the part of a frame past the cap: not copied, sent on ahead of the rest
    while data.len() <= cap {
        match tokio::time::timeout_at(deadline.min(tokio::time::Instant::now() + quiet), frames.next()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(mut d) => {
                    let room = cap + 1 - data.len(); // one byte past the cap is enough to know it's too big
                    if d.len() > room {
                        tail = Some(d.split_off(room));
                    }
                    data.extend_from_slice(&d);
                }
                Err(f) => trailers = f.into_trailers().ok(),
            },
            Ok(Some(Err(_))) => return Read { data: Bytes::from(data), trailers, rest: None, whole: false },
            Ok(None) => return Read { data: Bytes::from(data), trailers, rest: None, whole: true },
            Err(_) => break, // too slow: give up, keep the rest
        }
    }
    let rest = stream::iter(tail.map(|t| Ok::<_, BoxError>(rama::http::body::Frame::data(t)))).chain(frames);
    Read { data: Bytes::from(data), trailers, rest: Some(Body::from_frame_stream(rest)), whole: false }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use rama::http::HeaderValue;
    use futures_util::StreamExt as _;
    use rama::http::body::Frame;
    use std::sync::{Arc, Mutex};

    type Frames = Vec<Result<Frame<Bytes>, BoxError>>;

    fn body(frames: Frames) -> Body {
        Body::from_frame_stream(stream::iter(frames))
    }

    /// Each frame that comes out, with the (paused) time it arrived.
    async fn drain(b: Body) -> Vec<(Duration, Result<Frame<Bytes>, String>)> {
        let t = tokio::time::Instant::now();
        let mut s = rama::http::body::util::BodyStream::new(b);
        let mut out = Vec::new();
        while let Some(f) = s.next().await {
            out.push((t.elapsed(), f.map_err(|e| e.to_string())));
        }
        out
    }

    fn outcome() -> (Arc<Mutex<Vec<bool>>>, impl FnOnce(bool) + Send + 'static) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        (seen, move |c| s.lock().unwrap().push(c))
    }

    #[tokio::test(start_paused = true)]
    async fn a_one_byte_a_second_drip_keeps_its_pace_and_its_trailers() {
        let mut trailers = rama::http::HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        let (done, f) = outcome();
        let out = drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abc"))), Ok(Frame::trailers(trailers))]), 1, Duration::from_millis(100), Some(3), f)).await;
        let at: Vec<u128> = out.iter().map(|(t, _)| t.as_millis()).collect();
        assert_eq!(at, [100, 1100, 2100, 2100], "a byte a second after the first delay; trailers at the end");
        let data: Vec<u8> = out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect();
        assert_eq!(data, b"abc");
        assert!(out.last().unwrap().1.as_ref().unwrap().trailers_ref().is_some_and(|t| t["grpc-status"] == "0"), "trailers pass through");
        assert_eq!(*done.lock().unwrap(), [true]);
    }

    #[tokio::test(start_paused = true)]
    async fn after_a_stall_the_pace_restarts_instead_of_bursting() {
        let (_, f) = outcome();
        let mut s = rama::http::body::util::BodyStream::new(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abcd")))]), 10, Duration::ZERO, None, f));
        s.next().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await; // a slow reader
        let t = tokio::time::Instant::now();
        s.next().await.unwrap().unwrap();
        s.next().await.unwrap().unwrap();
        assert!(t.elapsed() >= Duration::from_millis(100), "the next two bytes are still 100 ms apart, not owed and sent at once: {:?}", t.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_exactly_one_stall_late_keeps_the_pace_and_one_more_restarts_it() {
        // 10 B/s, one byte a slice: byte 1 is due at 100 ms. Read it at 200 ms (exactly STALL late), then the rest.
        let times = |late: Duration| async move {
            let (_, f) = outcome();
            let t = tokio::time::Instant::now();
            let mut s = rama::http::body::util::BodyStream::new(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abcd")))]), 10, Duration::ZERO, None, f));
            s.next().await.unwrap().unwrap();
            tokio::time::sleep(Duration::from_millis(100) + late).await;
            let mut at = Vec::new();
            while let Some(f) = s.next().await {
                f.unwrap();
                at.push(t.elapsed().as_millis());
            }
            at
        };
        assert_eq!(times(STALL).await, [200, 200, 300], "not late enough to restart: byte 2 was already due");
        assert_eq!(times(STALL + Duration::from_millis(1)).await, [201, 301, 401], "later than that: paced from the late read");
    }

    #[tokio::test(start_paused = true)]
    async fn the_pace_is_kept_from_one_anchor_not_restarted_each_slice() {
        // 3 B/s: a byte every 333.33 ms. Timers wake on whole milliseconds, so restarting from each wake would drift
        // (334, 668, 1002); one anchor stays on time.
        let (_, f) = outcome();
        let out = drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"abcd")))]), 3, Duration::ZERO, None, f)).await;
        let at: Vec<u128> = out.iter().map(|(t, _)| t.as_millis()).collect();
        assert_eq!(at, [0, 334, 667, 1000]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_or_a_short_body_is_incomplete() {
        let (done, f) = outcome();
        let out = drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab"))), Err("upstream died".into())]), 1000, Duration::ZERO, Some(10), f)).await;
        assert!(out.last().unwrap().1.is_err());
        assert_eq!(*done.lock().unwrap(), [false], "an error ends it as incomplete");
        let (done, f) = outcome();
        drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab")))]), 1000, Duration::ZERO, Some(10), f)).await;
        assert_eq!(*done.lock().unwrap(), [false], "a clean end short of Content-Length is incomplete");
        let (done, f) = outcome();
        drain(pace(body(vec![Ok(Frame::data(Bytes::from_static(b"ab")))]), 1000, Duration::ZERO, Some(2), f)).await;
        assert_eq!(*done.lock().unwrap(), [true]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rewrite_read_keeps_everything_it_does_not_use() {
        let mut trailers = rama::http::HeaderMap::new();
        trailers.insert("x-checksum", HeaderValue::from_static("abc"));
        let data_of = |out: &[(Duration, Result<Frame<Bytes>, String>)]| -> Vec<u8> { out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect() };
        // Whole, with trailers: both kept, and passed on unchanged as a skip.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"not json"))), Ok(Frame::trailers(trailers.clone()))]), 100, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert!(r.whole && r.trailers.is_some());
        let out = drain(r.into_body()).await;
        assert_eq!(data_of(&out), b"not json");
        assert!(out.last().unwrap().1.as_ref().unwrap().trailers_ref().is_some_and(|t| t["x-checksum"] == "abc"), "trailers kept on a skip");
        // Over the cap: what was read, then the rest, nothing lost; a large frame is split, not copied whole.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"abcdef"))), Ok(Frame::data(Bytes::from_static(b"ghi")))]), 4, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert!(!r.whole && r.rest.is_some());
        assert_eq!(&r.data[..], b"abcde", "cap + 1 bytes copied, not the whole frame");
        assert_eq!(data_of(&drain(r.into_body()).await), b"abcdefghi");
        // A stream that stalls: given up on at the limit, the rest still flows.
        let slow = Body::from_frame_stream(stream::unfold(0u8, |n| async move {
            match n {
                0 => Some((Ok::<_, BoxError>(Frame::data(Bytes::from_static(b"first"))), 1)),
                1 => {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    Some((Ok(Frame::data(Bytes::from_static(b"-late"))), 2))
                }
                _ => None,
            }
        }));
        let t = tokio::time::Instant::now();
        let r = read_up_to(slow, 100, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert_eq!(t.elapsed(), Duration::from_secs(30), "gave up at the limit");
        assert!(!r.whole);
        assert_eq!(data_of(&drain(r.into_body()).await), b"first-late");
        // An error mid-read: what was read, then the error.
        let r = read_up_to(body(vec![Ok(Frame::data(Bytes::from_static(b"ab"))), Err("died".into())]), 100, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert!(!r.whole && r.rest.is_none());
        assert!(drain(r.into_body()).await.last().unwrap().1.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn a_rewrite_read_stops_one_byte_past_the_cap_and_forwards_the_rest_as_it_came() {
        let rest = |r: Read| async move {
            let frames = drain(r.rest.unwrap()).await;
            frames.into_iter().map(|(_, f)| f.unwrap().into_data().unwrap().to_vec()).collect::<Vec<_>>()
        };
        let d = |s: &'static [u8]| Ok(Frame::data(Bytes::from_static(s)));
        // A frame that crosses the cap is split one byte past it, after what was already read.
        let r = read_up_to(body(vec![d(b"abc"), d(b"defgh")]), 5, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert_eq!(&r.data[..], b"abcdef");
        assert_eq!(rest(r).await, [b"gh".to_vec()]);
        // A frame that ends exactly one past the cap leaves no empty frame behind.
        let r = read_up_to(body(vec![d(b"abc"), d(b"def"), d(b"gh")]), 5, Duration::from_secs(30), Duration::from_secs(30)).await;
        assert_eq!(&r.data[..], b"abcdef");
        assert_eq!(rest(r).await, [b"gh".to_vec()]);
    }

    #[tokio::test]
    async fn the_capture_copy_is_kept_only_when_whole_and_within_the_cap() {
        let kept = |frames: Frames, cap: usize, expected: Option<u64>| async move {
            let store = Arc::new(Mutex::new(None));
            let s = store.clone();
            let out = drain(tee(body(frames), cap, expected, move |b| *s.lock().unwrap() = Some(b))).await;
            let passed: Vec<u8> = out.iter().filter_map(|(_, f)| f.as_ref().ok()?.data_ref().map(|d| d.to_vec())).flatten().collect();
            (passed, store.lock().unwrap().take())
        };
        let two = || vec![Ok(Frame::data(Bytes::from_static(b"{\"a\""))), Ok(Frame::data(Bytes::from_static(b":1}")))];
        assert_eq!(kept(two(), 100, None).await, (b"{\"a\":1}".to_vec(), Some(Bytes::from_static(b"{\"a\":1}"))));
        assert_eq!(kept(two(), 5, None).await, (b"{\"a\":1}".to_vec(), None), "over the cap: passed on whole, nothing kept");
        assert_eq!(kept(two(), 7, None).await.1, Some(Bytes::from_static(b"{\"a\":1}")), "exactly the cap is kept");
        assert_eq!(kept(vec![Ok(Frame::data(Bytes::from_static(b"1234567")))], 5, None).await.1, None, "one frame over the cap");
        assert_eq!(kept(two(), 100, Some(20)).await.1, None, "ended short of its Content-Length: nothing kept");
        let mut never_ends = two();
        never_ends.push(Err("never finishes cleanly".into()));
        assert_eq!(kept(never_ends, 100, Some(7)).await.1, Some(Bytes::from_static(b"{\"a\":1}")), "kept as soon as Content-Length bytes are in");
    }
}
