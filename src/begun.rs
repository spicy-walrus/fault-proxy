//! What a phone had begun while its line was bad. Before anything changes rules or ends a session, all of it has to be judged by
//! the rules it was sent under. "All" is a number, not a time: every TCP packet says how far the phone has sent, and a connection
//! is done when its reader has come that far and each request it read is judged.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until, timeout_at};

/// A phone's connection: its port, and the server.
pub type Key = (u16, SocketAddrV4);

/// What was held is often only the way to a write: a name, a greeting, a `GET` for a token. What the phone begins in this time after
/// its line has let go counts as begun before. As long may a new connection take to ask for something.
pub const GRACE: Duration = Duration::from_secs(5);
/// For what still has to come after that.
const REST: Duration = Duration::from_secs(10);
/// A phone gives up on a connection that nobody answers.
const GIVEN_UP: Duration = Duration::from_secs(120);

#[derive(Default)]
pub struct Begun {
    all: Mutex<HashMap<Key, Stand>>,
    changed: Notify,
}

/// How a connection stands.
struct Stand {
    /// The number of its first byte. It tells apart two that use one port after another.
    first: u32,
    since: Instant,
    /// So far the phone has sent, as its packets say.
    sent: u32,
    /// So far it was read. None: its first packet was seen, and it isn't here yet.
    read: Option<u32>,
    /// The reader has taken all that came, and waits for more.
    waits: bool,
    /// Requests that were read and aren't judged.
    asks: usize,
    /// It has had a request that was judged, or passes unread.
    known: bool,
    /// It passes unread, so nobody waits for it.
    unread: bool,
    /// Requests that went on to their server and have no answer yet.
    passed: usize,
    /// It has to be read up to here. None: nobody waits for it, or not any more.
    goal: Option<u32>,
    /// True: it is to end now.
    closing: watch::Sender<bool>,
}

impl Stand {
    fn new(first: u32) -> Self {
        Self { first, since: Instant::now(), sent: first, read: None, waits: false, asks: 0, known: false, unread: false, passed: 0, goal: None, closing: watch::Sender::new(false) }
    }

    /// Done once, it stays so: what the phone sends later isn't waited for.
    fn look(&mut self) {
        let far = self.goal.is_some_and(|goal| self.read.is_some_and(|read| !before(read, goal)));
        if self.unread || far && self.waits && self.asks == 0 && (self.known || self.since.elapsed() >= GRACE) {
            self.goal = None;
        }
    }
}

/// Whether `a` comes before `b` in a stream whose numbers begin anew after 4 GB.
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

impl Begun {
    fn all(&self) -> MutexGuard<'_, HashMap<Key, Stand>> {
        self.all.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A packet of the phone, held, dropped or handed on. One of a connection that nobody knows is no beginning: phones send late farewells.
    pub fn packet(&self, packet: &[u8]) {
        let Some(Tcp { key, first, end, .. }) = tcp(packet) else { return };
        if key.1.port() == 53 {
            return; // zesty answers these itself, and nothing is judged
        }
        let mut all = self.all();
        if first {
            all.entry(key).and_modify(|s| if s.first != end { *s = Stand::new(end) }).or_insert_with(|| Stand::new(end));
        } else if let Some(s) = all.get_mut(&key)
            && before(s.sent, end)
        {
            s.sent = end;
        }
    }

    /// A connection is here. `first` is the number of the first byte that the phone sends on it.
    pub fn opened(self: &Arc<Self>, key: Key, first: u32) -> Open {
        let mut all = self.all();
        // One that is there with another number began after this.
        let s = all.entry(key).or_insert_with(|| Stand::new(first));
        if s.first == first {
            s.read = Some(first);
        }
        // One that was given up before it came is over at once: `stepped` sees it.
        let closing = if s.first == first { s.closing.subscribe() } else { watch::Sender::new(false).subscribe() };
        Open { begun: self.clone(), key, first, dry: AtomicBool::new(false), closing }
    }

    /// How many requests went on to their server and have no answer yet.
    #[cfg(test)]
    pub fn on_their_way(&self) -> usize {
        self.all().values().map(|s| s.passed).sum()
    }

    /// Waits until all that the phone had begun is judged. `led_on`: when its line last let something go that it had delayed. The
    /// `GRACE` counts from there. Err: so many connections still have something under way.
    pub async fn judged(&self, led_on: Option<Instant>) -> Result<(), usize> {
        self.settle(led_on, false).await
    }

    /// The same, but a connection that isn't done in time is closed: what hasn't come was never judged, and dies with it. Not one with a
    /// request that went on to its server: an app that gets no answer may send it again, and it would be done twice. Err: so many of those.
    pub async fn judged_or_closed(&self, led_on: Option<Instant>) -> Result<(), usize> {
        self.settle(led_on, true).await
    }

    async fn settle(&self, led_on: Option<Instant>, close: bool) -> Result<(), usize> {
        let over = Instant::now() + GRACE + REST;
        if let Some(at) = led_on {
            sleep_until(at + GRACE).await;
        }
        for s in self.all().values_mut().filter(|s| !*s.closing.borrow()) {
            s.goal = Some(s.sent);
        }
        loop {
            let changed = self.changed.notified();
            let (left, next) = {
                let mut all = self.all();
                all.values_mut().for_each(Stand::look);
                all.retain(|_, s| s.read.is_some() || s.since.elapsed() < GIVEN_UP);
                let left = all.values().filter(|s| s.goal.is_some());
                // The clock alone can make one done that has asked nothing yet.
                (left.clone().count(), left.map(|s| s.since + GRACE).filter(|t| *t > Instant::now()).min().unwrap_or(over).min(over))
            };
            if left == 0 {
                return Ok(());
            }
            if Instant::now() >= over {
                let mut stay = 0;
                for s in self.all().values_mut().filter(|s| s.goal.is_some()) {
                    s.goal = None;
                    if close && s.passed == 0 {
                        s.closing.send_replace(true);
                    } else {
                        stay += 1;
                    }
                }
                if stay > 0 {
                    return Err(stay);
                }
                return self.gone().await;
            }
            let _ = timeout_at(next, changed).await;
        }
    }
}

impl Begun {
    /// Waits until those that were closed are: one could still judge a request in its last step. Err: so many go on after a second.
    async fn gone(&self) -> Result<(), usize> {
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            let changed = self.changed.notified();
            let left = self.all().values().filter(|s| s.read.is_some() && *s.closing.borrow()).count();
            if left == 0 {
                return Ok(());
            }
            if timeout_at(until, changed).await.is_err() {
                return Err(left);
            }
        }
    }
}

/// A connection that is open. Dropped, it is over, and nothing on it can still come.
pub struct Open {
    begun: Arc<Begun>,
    key: Key,
    first: u32,
    /// The last time that somebody read, nothing was there.
    dry: AtomicBool,
    closing: watch::Receiver<bool>,
}

/// Does `work`, which is all that happens on a connection, and says after each step whether it waits for more. None: it was closed
/// before it was done (`judged_or_closed`).
pub async fn stepped<T>(open: Arc<Open>, work: impl Future<Output = T>) -> Option<T> {
    let mut closing = open.closing.clone();
    let closed = async {
        if closing.wait_for(|c| *c).await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    let mut work = std::pin::pin!(work);
    let steps = std::future::poll_fn(|cx| {
        let done = work.as_mut().poll(cx);
        if done.is_pending() && open.dry.load(Ordering::Relaxed) {
            open.waits();
        }
        done
    });
    tokio::select! {
        biased;
        () = closed => None,
        done = steps => Some(done),
    }
}

impl Open {
    fn with(&self, change: impl FnOnce(&mut Stand)) {
        if let Some(s) = self.begun.all().get_mut(&self.key).filter(|s| s.first == self.first) {
            change(s);
            s.look();
        }
        self.begun.changed.notify_waiters();
    }

    /// Somebody wanted to read, and there was nothing.
    pub fn dry(&self) {
        self.dry.store(true, Ordering::Relaxed);
    }

    /// So many bytes were read.
    pub fn read(&self, bytes: usize) {
        self.dry.store(false, Ordering::Relaxed);
        self.with(|s| {
            s.waits = false;
            s.read = s.read.map(|r| r.wrapping_add(bytes as u32));
        });
    }

    /// The whole connection has had its step, and waits for more (`stepped`). Not to be said in the middle of one: a request may be
    /// read there and not counted yet.
    fn waits(&self) {
        self.with(|s| s.waits = true);
    }

    /// It passes unread: nothing on it is ever judged.
    pub fn unread(&self) {
        self.with(|s| s.unread = true);
    }

    /// A request goes on to its server. Until the result is dropped, with the answer, the connection isn't closed.
    pub fn passes(self: &Arc<Self>) -> Passed {
        self.with(|s| s.passed += 1);
        Passed(self.clone())
    }

    /// A request was read. It is judged, or never will be, when the result is dropped.
    pub fn asks(self: &Arc<Self>) -> Asked {
        self.with(|s| s.asks += 1);
        Asked(self.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.begun.all().retain(|key, s| *key != self.key || s.first != self.first);
        self.begun.changed.notify_waiters();
    }
}

pub struct Asked(Arc<Open>);

impl Asked {
    /// Its connection, for what goes on there in a task of its own: that has to be `stepped` too.
    pub fn connection(&self) -> Arc<Open> {
        self.0.clone()
    }
}

pub struct Passed(Arc<Open>);

impl Drop for Passed {
    fn drop(&mut self) {
        self.0.with(|s| s.passed -= 1);
    }
}

impl Drop for Asked {
    fn drop(&mut self) {
        self.0.with(|s| (s.asks, s.known) = (s.asks - 1, true));
    }
}

/// Whether a packet can lead the phone, or the app on it, to its next step. A bare acknowledgement can't.
pub fn leads_on(packet: &[u8]) -> bool {
    packet.get(9) == Some(&17) || tcp(packet).is_some_and(|t| t.first || t.data > 0)
}

struct Tcp {
    key: Key,
    /// It begins a connection.
    first: bool,
    data: usize,
    /// The number after its last byte.
    end: u32,
}

/// What an IPv4 packet with TCP in it says.
fn tcp(p: &[u8]) -> Option<Tcp> {
    let ip = usize::from(p.first()? & 0xf) * 4;
    let t = p.get(ip..)?;
    if p[0] >> 4 != 4 || *p.get(9)? != 6 || t.len() < 20 {
        return None;
    }
    let two = |b: &[u8], at: usize| u16::from_be_bytes([b[at], b[at + 1]]);
    let to = SocketAddrV4::new(Ipv4Addr::new(p[16], p[17], p[18], p[19]), two(t, 2));
    let data = usize::from(two(p, 2)).saturating_sub(ip + usize::from(t[12] >> 4) * 4);
    let (syn, reset) = (t[13] & 0x02 != 0, t[13] & 0x04 != 0);
    let end = u32::from_be_bytes([t[4], t[5], t[6], t[7]]).wrapping_add(data as u32 + u32::from(syn));
    (!reset).then_some(Tcp { key: (two(t, 0), to), first: syn, data, end })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    const SYN: u8 = 0x02;
    const ACK: u8 = 0x10;

    fn key(port: u16) -> Key {
        (port, "192.0.2.1:443".parse().unwrap())
    }

    fn packet(port: u16, flags: u8, seq: u32, data: usize) -> Vec<u8> {
        let mut p = vec![0; 40 + data];
        (p[0], p[9], p[32], p[33]) = (0x45, 6, 0x50, flags);
        p[2..4].copy_from_slice(&(40 + data as u16).to_be_bytes());
        p[16..20].copy_from_slice(&[192, 0, 2, 1]);
        p[20..22].copy_from_slice(&port.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p
    }

    /// A connection that has had a request, read up to number 1.
    fn used(b: &Arc<Begun>, port: u16) -> Arc<Open> {
        let c = Arc::new(b.opened(key(port), 1));
        drop(c.asks());
        c.waits();
        c
    }

    fn now<F: Future>(f: std::pin::Pin<&mut F>) -> Option<F::Output> {
        match f.poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(r) => Some(r),
            Poll::Pending => None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn with_nothing_under_way_nobody_waits() {
        let b = Arc::new(Begun::default());
        let start = Instant::now();
        assert_eq!(b.judged(None).await, Ok(()));
        let _c = used(&b, 1);
        b.packet(&packet(1, ACK, 1, 0));
        b.packet(&packet(9, ACK, 77, 5)); // of a connection that has long ended
        assert_eq!((b.judged(None).await, start.elapsed()), (Ok(()), Duration::ZERO));
    }

    /// A write that arrives, step by step: it is done at the last one and at none before.
    #[tokio::test(start_paused = true)]
    async fn a_connection_is_done_when_all_that_was_sent_is_read_and_judged() {
        let b = Arc::new(Begun::default());
        let c = used(&b, 1);
        b.packet(&packet(1, ACK, 1, 100));
        b.packet(&packet(1, ACK, 101, 50));
        b.packet(&packet(1, ACK, 1, 100)); // sent again: no step back
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none(), "nothing has arrived");
        c.read(100);
        c.waits();
        assert!(now(judged.as_mut()).is_none(), "the rest is still on its way");
        c.read(50);
        assert!(now(judged.as_mut()).is_none(), "in the middle of a step: a request may be read and not counted");
        let ask = c.asks();
        c.waits();
        assert!(now(judged.as_mut()).is_none(), "it isn't judged");
        drop(ask);
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    /// It has read, and stops at something else than an empty line: there may be a request in it that isn't counted yet.
    #[tokio::test(start_paused = true)]
    async fn a_step_that_has_not_read_to_the_end_does_not_say_that_it_waits() {
        let b = Arc::new(Begun::default());
        let c = used(&b, 1);
        b.packet(&packet(1, ACK, 1, 10));
        let mut step = std::pin::pin!(stepped(c.clone(), async {
            c.read(10);
            std::future::pending::<()>().await
        }));
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none() && now(step.as_mut()).is_none());
        assert!(now(judged.as_mut()).is_none(), "all of it is read, and nothing of it judged");
        c.dry();
        assert!(now(step.as_mut()).is_none());
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    /// A lost packet shows in the next acknowledgement, which has no data of its own.
    #[tokio::test(start_paused = true)]
    async fn an_acknowledgement_alone_tells_what_the_phone_has_sent() {
        let b = Arc::new(Begun::default());
        let c = used(&b, 1);
        b.packet(&packet(1, ACK, 101, 0));
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none());
        c.read(100);
        c.waits();
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    /// An app that never rests, or HTTP/2 with its signs of life: one moment is enough, even if nobody looks just then.
    #[tokio::test(start_paused = true)]
    async fn what_is_sent_afterwards_is_not_waited_for() {
        let b = Arc::new(Begun::default());
        let c = used(&b, 1);
        b.packet(&packet(1, ACK, 1, 10));
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none());
        b.packet(&packet(1, ACK, 11, 500));
        c.read(10);
        c.waits();
        let _later = c.asks();
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    #[tokio::test(start_paused = true)]
    async fn numbers_begin_anew_after_4_gb() {
        let b = Arc::new(Begun::default());
        let c = Arc::new(b.opened(key(1), u32::MAX - 9));
        drop(c.asks());
        b.packet(&packet(1, ACK, u32::MAX - 9, 30));
        c.read(20);
        c.waits();
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none());
        c.read(10);
        c.waits();
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    /// Held at its question for a name: when the line lets go there is no connection, and 4.8 s later it begins.
    #[tokio::test(start_paused = true)]
    async fn what_begins_in_the_grace_is_waited_for() {
        let b = Arc::new(Begun::default());
        let start = Instant::now();
        let app = async {
            tokio::time::sleep(Duration::from_millis(4800)).await;
            b.packet(&packet(1, SYN, 0, 0));
            let c = Arc::new(b.opened(key(1), 1));
            c.waits(); // greeted, and no request yet
            tokio::time::sleep(Duration::from_secs(1)).await;
            b.packet(&packet(1, ACK, 1, 10));
            c.read(10);
            let ask = c.asks();
            c.waits();
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(ask);
            (start.elapsed(), c)
        };
        let ((judged, _c), done) = tokio::join!(app, async { b.judged(Some(Instant::now())).await.unwrap(); start.elapsed() });
        assert_eq!((judged.as_millis(), done >= judged), (6800, true), "{done:?}");
        assert!(done < judged + Duration::from_millis(5), "{done:?}");
    }

    /// The phone may be thinking about an answer that it got a moment ago.
    #[tokio::test(start_paused = true)]
    async fn the_grace_counts_from_what_was_last_let_go() {
        let b = Begun::default();
        let start = Instant::now();
        tokio::time::sleep(Duration::from_secs(3)).await;
        b.judged(Some(start)).await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 5);
        tokio::time::sleep(Duration::from_secs(1)).await;
        b.judged(Some(start)).await.unwrap();
        assert_eq!(start.elapsed().as_secs(), 6, "long ago");
    }

    #[tokio::test(start_paused = true)]
    async fn one_that_never_asks_is_done_after_the_grace_and_one_unread_at_once() {
        let b = Arc::new(Begun::default());
        let c = Arc::new(b.opened(key(1), 1));
        c.waits();
        let start = Instant::now();
        b.judged(None).await.unwrap();
        assert!(start.elapsed() >= GRACE && start.elapsed() < GRACE + Duration::from_millis(5), "{:?}", start.elapsed());
        let d = Arc::new(b.opened(key(2), 1));
        d.unread();
        b.packet(&packet(2, ACK, 50, 5)); // more is on its way: that is nobody's concern here
        let start = Instant::now();
        b.judged(None).await.unwrap();
        assert_eq!(start.elapsed(), Duration::ZERO);
    }

    /// The phone fell asleep in the middle of a request: the rest never comes.
    #[tokio::test(start_paused = true)]
    async fn what_never_comes_is_closed_and_one_that_waits_for_its_answer_is_not() {
        let b = Arc::new(Begun::default());
        let asleep = used(&b, 1);
        b.packet(&packet(1, ACK, 9, 5)); // what came before it was lost
        let ends = tokio::spawn(stepped(asleep, std::future::pending::<()>()));
        let start = Instant::now();
        assert_eq!(b.judged(None).await, Err(1), "an ordinary change closes nothing");
        assert_eq!(b.judged_or_closed(None).await, Ok(()));
        assert_eq!((start.elapsed().as_secs(), ends.await.unwrap(), b.all().len()), (30, None, 0));
        // The same, but a payment on it has reached the server: closed, the app would pay again.
        let paid = used(&b, 2);
        b.packet(&packet(2, ACK, 9, 5));
        let answer = paid.passes();
        let ends = tokio::spawn(stepped(paid.clone(), std::future::pending::<()>()));
        drop(paid);
        assert_eq!((b.judged_or_closed(None).await, ends.is_finished()), (Err(1), false));
        drop(answer);
        assert_eq!((b.judged_or_closed(None).await, ends.await.unwrap()), (Ok(()), None));
        // One whose first packet was seen and that comes only now: it was begun under the old rules, and is over as it comes.
        b.packet(&packet(3, SYN, 0, 0));
        assert_eq!(b.judged_or_closed(None).await, Ok(()));
        let late = Arc::new(b.opened(key(3), 1));
        assert_eq!(stepped(late, std::future::ready(())).await, None);
    }

    /// A last step that is still under way could judge a request by the new rules.
    #[tokio::test(start_paused = true)]
    async fn closed_means_that_its_work_has_ended() {
        let b = Arc::new(Begun::default());
        let open = used(&b, 1);
        b.packet(&packet(1, ACK, 9, 5));
        let start = Instant::now();
        assert_eq!((b.judged_or_closed(None).await, start.elapsed().as_secs()), (Err(1), 16), "somebody still has it");
        drop(open);
        assert_eq!(b.judged_or_closed(None).await, Ok(()));
    }

    /// Its first packet was dropped or is still on its way in here.
    #[tokio::test(start_paused = true)]
    async fn a_beginning_is_waited_for_until_the_phone_has_given_up() {
        let b = Arc::new(Begun::default());
        b.packet(&packet(1, SYN, 0, 0));
        let start = Instant::now();
        assert_eq!(b.judged(None).await, Err(1));
        assert_eq!(start.elapsed().as_secs(), 15);
        tokio::time::sleep(GIVEN_UP).await;
        assert_eq!(b.judged(None).await, Ok(()));
        assert!(b.all().is_empty());
        // Here at last, and gone again.
        b.packet(&packet(2, SYN, 0, 0));
        let c = b.opened(key(2), 1);
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none());
        drop(c);
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    #[tokio::test(start_paused = true)]
    async fn a_port_used_again_is_another_connection() {
        let b = Arc::new(Begun::default());
        let old = used(&b, 1);
        b.packet(&packet(1, SYN, 4999, 0));
        b.packet(&packet(1, ACK, 5000, 10));
        b.packet(&packet(1, SYN, 4999, 0)); // sent again: nothing begins anew
        old.read(5000);
        old.waits();
        let mut judged = std::pin::pin!(b.judged(None));
        assert!(now(judged.as_mut()).is_none());
        let new = Arc::new(b.opened(key(1), 5000));
        drop(new.asks());
        new.waits();
        old.read(10);
        old.waits();
        assert!(now(judged.as_mut()).is_none(), "its 10 bytes aren't read, whatever the old one reads");
        drop(old);
        assert!(now(judged.as_mut()).is_none(), "nor is it over with the old one");
        new.read(10);
        new.waits();
        assert_eq!(now(judged.as_mut()), Some(Ok(())));
    }

    #[test]
    fn only_tcp_of_a_whole_packet_is_read() {
        let p = packet(7, ACK, 5, 3);
        let tcp = |p: &[u8]| tcp(p).map(|t| (t.key, t.first, t.data, t.end));
        assert_eq!(tcp(&p), Some((key(7), false, 3, 8)));
        assert_eq!(tcp(&packet(7, SYN, u32::MAX, 0)), Some((key(7), true, 0, 0)));
        assert_eq!(tcp(&packet(7, 0x04, 5, 0)), None, "a reset sends nothing");
        let mut name = p.clone();
        name[9] = 17;
        assert_eq!([&p, &packet(7, SYN, 0, 0), &packet(7, ACK, 5, 0), &name].map(|p| leads_on(p)), [true, true, false, true]);
        for cut in 0..40 {
            assert_eq!(tcp(&p[..cut]), None, "{cut}");
        }
        for (at, other) in [(0, 0x65), (9, 17)] {
            let mut p = p.clone();
            p[at] = other;
            assert_eq!(tcp(&p), None);
        }
    }
}
