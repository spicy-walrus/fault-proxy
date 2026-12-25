//! A phone's line that is bad on purpose, over WireGuard. Every phone has one, and it is off: then nothing here holds or
//! changes anything. It neither loses packets nor mixes them up: the TCP library is weak there, and a tester would see that
//! instead of their app.
//!
//! Two places make it. In the tunnel each packet waits (`Line::pass`), DNS and a connection's first ones too. Before the TCP
//! library, all connections of the phone share one narrow place each way (`Narrowed`), so that nothing piles up inside it.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::{Instant, Sleep, sleep_until};

use crate::begun::{Begun, Open, leads_on};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Off,
    /// 1.6 Mbit/s down, 0.75 up, and 150 ms there and back: Lighthouse's mobile preset.
    Slow,
    /// Nothing passes.
    Stopped,
}

/// To the phone, or from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    Down,
    Up,
}

impl Way {
    /// `slow`, in bits a second.
    fn rate(self) -> f64 {
        match self {
            Way::Down => 1_600_000.0,
            Way::Up => 750_000.0,
        }
    }
}

/// How long a packet of a slow line is on its way.
const FAR: Duration = Duration::from_millis(75);
/// What may wait in the tunnel, for each way. Many connections don't fill it, only a phone gone wild.
const HELD_MAX: usize = 4 * 1024 * 1024;
/// What fits in a packet of the tunnel. The narrow place is shared by the packet.
const PIECE: usize = 1368;
/// How many pieces wait for the narrow place on their way down, as in a router. Without a limit a small answer is far too late.
const PLACES: usize = 50;
/// What may be on its way to a phone, on each connection. The TCP library doesn't adapt to a narrow line, so it is little. On a
/// slow line our narrow place comes first, and with so little a download takes a third too long.
pub const ON_ITS_WAY: u32 = 32 * 1024;
const ON_A_SLOW_WAY: u32 = 128 * 1024;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One phone's line.
pub struct Line {
    state: watch::Sender<State>,
    down: Arc<Mutex<Held>>,
    up: Arc<Mutex<Held>>,
    narrow: Arc<Narrow>,
    begun: Arc<Begun>,
    /// From when the line goes on until all that was begun is judged: what the phone sends is noted.
    noting: AtomicBool,
}

/// The packets that wait, the oldest first.
#[derive(Default)]
struct Held {
    packets: VecDeque<(Instant, Vec<u8>)>,
    bytes: usize,
    /// Somebody lets them go, one by one. Until the last has gone, a new one waits behind it.
    going: bool,
    /// The log has said that it is full.
    told: bool,
    /// When the last one went that can lead the phone to its next step.
    led_on: Option<Instant>,
}

struct Narrow {
    /// When the last piece is through, for each way.
    free: [Mutex<Option<Instant>>; 2],
    /// Given out in the order they were asked for, so that no connection takes them all.
    places: Arc<Semaphore>,
}

impl Default for Line {
    fn default() -> Self {
        let narrow = Narrow { free: Default::default(), places: Arc::new(Semaphore::new(PLACES)) };
        Self { state: watch::Sender::default(), down: Arc::default(), up: Arc::default(), narrow: Arc::new(narrow), begun: Arc::default(), noting: AtomicBool::new(false) }
    }
}

impl Line {
    pub fn set(&self, state: State) {
        if state != State::Off {
            self.noting.store(true, Ordering::SeqCst);
        }
        self.state.send_replace(state);
    }

    #[cfg(test)]
    pub fn state(&self) -> State {
        *self.state.borrow()
    }

    /// The line goes off and lets go of everything. Waits until all that the phone had begun is judged. Err: so many connections still
    /// have something under way.
    pub async fn over(&self) -> Result<(), usize> {
        let led_on = self.off();
        self.begun.judged(led_on).await?;
        self.noting.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// The same for good: a connection on which not all has come in time is closed (`judged_or_closed`).
    pub async fn end(&self) -> Result<(), usize> {
        let led_on = self.off();
        self.begun.judged_or_closed(led_on).await?;
        self.noting.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Off. When it last let something go that it had delayed.
    fn off(&self) -> Option<Instant> {
        // Both at once with the state: nothing can come between.
        let (down, up) = (lock(&self.down), lock(&self.up));
        let now = Instant::now();
        let held = [&down, &up].iter().any(|h| h.packets.iter().any(|(_, p)| leads_on(p))) || self.narrow.free.iter().any(|f| lock(f).is_some_and(|f| f > now));
        self.state.send_replace(State::Off);
        if held { Some(now) } else { down.led_on.max(up.led_on) }
    }

    /// A connection of this phone has come. `first`: the number of the first byte that the phone sends on it.
    pub fn opened(&self, key: crate::begun::Key, first: u32) -> Arc<Open> {
        Arc::new(self.begun.opened(key, first))
    }

    /// Gives a packet back that may go on at once. Any other waits its time and goes to `on`, in order.
    pub fn pass<F>(&self, way: Way, packet: Vec<u8>, on: impl Fn(Vec<u8>) -> F + Send + 'static) -> Option<Vec<u8>>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        if way == Way::Up && self.noting.load(Ordering::SeqCst) {
            self.begun.packet(&packet); // one that is dropped below too: the phone sends it again
        }
        let queue = if way == Way::Down { &self.down } else { &self.up };
        let mut held = lock(queue);
        if !held.going && *self.state.borrow() == State::Off {
            return Some(packet);
        }
        if held.bytes + packet.len() > HELD_MAX {
            if !std::mem::replace(&mut held.told, true) {
                crate::log::err(format!("wireguard: {} MB wait on a phone's line, the most it holds: what comes now is dropped", HELD_MAX / 1024 / 1024));
            }
            return None;
        }
        held.bytes += packet.len();
        held.packets.push_back((Instant::now(), packet));
        if !std::mem::replace(&mut held.going, true) {
            tokio::spawn(let_go(queue.clone(), self.state.subscribe(), on));
        }
        None
    }

    /// A connection of this phone, on its narrow place. `allow` tells the TCP library how much may be on its way.
    pub fn narrowed<S>(&self, io: S, open: Arc<Open>, allow: fn(&S, u32)) -> Narrowed<S> {
        Narrowed { io, open, state: self.state.subscribe(), narrow: self.narrow.clone(), allow, allowed: ON_ITS_WAY, going: VecDeque::new(), due: None, place: None, came: Vec::new(), read: None }
    }
}

/// Hands on what waits, until nothing does. The phone's line goes with the phone, and what it held goes with it.
async fn let_go<F: Future<Output = ()>>(queue: Arc<Mutex<Held>>, mut state: watch::Receiver<State>, on: impl Fn(Vec<u8>) -> F) {
    loop {
        let Some(since) = ({
            let mut held = lock(&queue);
            let since = held.packets.front().map(|p| p.0);
            if since.is_none() {
                (held.going, held.told) = (false, false);
            }
            since
        }) else {
            return;
        };
        loop {
            let now = *state.borrow_and_update();
            let changed = match now {
                State::Off => break,
                State::Stopped => state.changed().await,
                State::Slow => tokio::select! {
                    biased;
                    changed = state.changed() => changed,
                    () = sleep_until(since + FAR) => break,
                },
            };
            if changed.is_err() {
                return;
            }
        }
        let packet = {
            let mut held = lock(&queue);
            let packet = held.packets.pop_front().map(|p| p.1).unwrap_or_default();
            held.bytes -= packet.len();
            if leads_on(&packet) {
                held.led_on = Some(Instant::now());
            }
            packet
        };
        on(packet).await;
    }
}

impl Narrow {
    /// When a piece of so many bytes is through, after all that came before it.
    fn through(&self, way: Way, bytes: usize) -> Instant {
        let mut free = lock(&self.free[way as usize]);
        let now = Instant::now();
        // A twentieth more, for the headers.
        let at = free.unwrap_or(now).max(now) + Duration::from_secs_f64(bytes as f64 * 1.05 * 8.0 / way.rate());
        *free = Some(at);
        at
    }
}

type Place = Pin<Box<dyn Future<Output = Option<OwnedSemaphorePermit>> + Send>>;

/// A connection of a phone, on the narrow place that it shares with the phone's others.
/// shortcut: one task reads and writes it. Split between two, a reader could take the wake-up that the writer waits for.
pub struct Narrowed<S> {
    io: S,
    open: Arc<Open>,
    state: watch::Receiver<State>,
    narrow: Arc<Narrow>,
    allow: fn(&S, u32),
    allowed: u32,
    /// To the phone: each piece, and when it is through.
    going: VecDeque<(Instant, Vec<u8>)>,
    due: Option<Pin<Box<Sleep>>>,
    /// Waiting for one of the `PLACES`.
    /// shortcut: a write that is given up while its connection stays open keeps this one place. Nobody here does that.
    place: Option<Place>,
    /// From the phone: a piece that isn't through yet.
    came: Vec<u8>,
    read: Option<Pin<Box<Sleep>>>,
}

impl<S> crate::proxy::Linger for Narrowed<S> {
    fn open(&self) -> Option<Arc<Open>> {
        Some(self.open.clone())
    }
}

impl<S> Narrowed<S> {
    fn slow(&mut self) -> bool {
        let slow = *self.state.borrow() == State::Slow;
        let allowed = if slow { ON_A_SLOW_WAY } else { ON_ITS_WAY };
        if std::mem::replace(&mut self.allowed, allowed) != allowed {
            (self.allow)(&self.io, allowed);
        }
        slow
    }
}

impl<S: AsyncWrite + Unpin> Narrowed<S> {
    /// Hands on what is through. Ready: all of it.
    fn drive(&mut self, slow: bool, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while let Some((through, piece)) = self.going.front_mut() {
            if slow && *through > Instant::now() {
                let through = *through;
                ready!(self.due.get_or_insert_with(|| Box::pin(sleep_until(through))).as_mut().poll(cx));
            }
            self.due = None;
            let n = ready!(Pin::new(&mut self.io).poll_write(cx, piece))?;
            piece.drain(..n);
            if piece.is_empty() {
                self.going.pop_front();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Narrowed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let done = self.read(cx, buf);
        match &done {
            Poll::Pending => self.open.dry(),
            Poll::Ready(_) => self.open.read(buf.filled().len() - before),
        }
        done
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Narrowed<S> {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let me = self;
        let slow = me.slow();
        let _ = me.drive(slow, cx); // whoever only reads now has written before. An error comes with the next write
        if me.came.is_empty() {
            if !slow {
                return Pin::new(&mut me.io).poll_read(cx, buf);
            }
            let mut piece = [0; PIECE];
            let mut piece = ReadBuf::new(&mut piece);
            ready!(Pin::new(&mut me.io).poll_read(cx, &mut piece))?;
            if piece.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            me.came = piece.filled().to_vec();
            me.read = Some(Box::pin(sleep_until(me.narrow.through(Way::Up, me.came.len()))));
        }
        if slow && let Some(read) = &mut me.read {
            ready!(read.as_mut().poll(cx));
        }
        me.read = None;
        let n = me.came.len().min(buf.remaining());
        buf.put_slice(&me.came[..n]);
        me.came.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Narrowed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let me = &mut *self;
        let slow = me.slow();
        let done = me.drive(slow, cx)?;
        if !slow {
            me.place = None;
            ready!(done);
            return Pin::new(&mut me.io).poll_write(cx, buf);
        }
        // The TCP library takes no more: what is through waits here, and nothing new goes in.
        if me.going.front().is_some_and(|g| g.0 <= Instant::now()) {
            return Poll::Pending;
        }
        let places = &me.narrow.places;
        let place = ready!(me.place.get_or_insert_with(|| { let places = places.clone(); Box::pin(async { places.acquire_owned().await.ok() }) }).as_mut().poll(cx));
        me.place = None;
        let n = buf.len().min(PIECE);
        let through = me.narrow.through(Way::Down, n);
        // Given back by the clock, whatever becomes of this connection.
        tokio::spawn(async move {
            sleep_until(through).await;
            drop(place);
        });
        me.going.push_back((through, buf[..n].to_vec()));
        let _ = me.drive(slow, cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let slow = self.slow();
        ready!(self.drive(slow, cx))?;
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let slow = self.slow();
        ready!(self.drive(slow, cx))?;
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream, duplex};
    use tokio::sync::mpsc;

    type Came = mpsc::UnboundedReceiver<(Instant, Vec<u8>)>;

    /// Where packets go on to, each with when it came.
    fn exit() -> (impl Fn(Vec<u8>) -> std::future::Ready<()> + Clone + Send + 'static, Came) {
        let (tx, rx) = mpsc::unbounded_channel();
        (move |p| { let _ = tx.send((Instant::now(), p)); std::future::ready(()) }, rx)
    }

    /// All tasks do what they can, and no time passes.
    async fn settled() {
        for _ in 0..10_000 {
            tokio::task::yield_now().await;
        }
    }

    fn came(rx: &mut Came) -> Vec<u8> {
        std::iter::from_fn(|| rx.try_recv().ok()).map(|(_, p)| p[0]).collect()
    }

    /// A piece that is still in the narrow place is held as a packet is: what it brings the phone may lead it to its next step.
    #[tokio::test(start_paused = true)]
    async fn off_counts_what_is_still_in_the_narrow_place() {
        for way in 0..2 {
            let line = Line::default();
            let now = Instant::now();
            assert_eq!(line.off(), None, "nothing was held");
            *lock(&line.narrow.free[way]) = Some(now + Duration::from_secs(1));
            assert_eq!(line.off(), Some(now));
            sleep_until(now + Duration::from_secs(1)).await;
            assert_eq!(line.off(), None, "it is through");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn each_packet_of_a_slow_line_waits_its_own_time_in_order() {
        let line = Line::default();
        let (on, mut rx) = exit();
        assert_eq!(line.pass(Way::Up, vec![0], on.clone()), Some(vec![0]), "off: at once, and nobody else touches it");
        line.set(State::Slow);
        let start = Instant::now();
        for i in 1..=3 {
            assert_eq!(line.pass(Way::Up, vec![i], on.clone()), None);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        for i in 1..=3u8 {
            let (at, packet) = rx.recv().await.unwrap();
            assert_eq!(packet, [i]);
            // Tokio's clock goes by whole milliseconds, upwards.
            let took = (at - start).as_millis() as u64;
            assert!((75..=77).contains(&(took - 20 * u64::from(i - 1))), "packet {i} after {took} ms");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_holds_everything_and_lets_it_go_in_order_with_what_comes_meanwhile_behind_it() {
        let line = Line::default();
        let (went, mut rx) = mpsc::channel(1); // it takes one at a time, so that the others still wait
        let on = move |p: Vec<u8>| { let went = went.clone(); async move { went.send(p[0]).await.unwrap() } };
        line.set(State::Slow);
        line.pass(Way::Down, vec![1], on.clone());
        line.set(State::Stopped);
        for i in 2..=5 {
            assert_eq!(line.pass(Way::Down, vec![i], on.clone()), None);
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert!(rx.try_recv().is_err());
        line.set(State::Off);
        assert_eq!(rx.recv().await, Some(1));
        assert_eq!(line.pass(Way::Down, vec![6], on.clone()), None, "off, but others still wait");
        for i in 2..=6 {
            assert_eq!(rx.recv().await, Some(i));
        }
        settled().await;
        assert_eq!(line.pass(Way::Down, vec![7], on), Some(vec![7]));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_holds_4_mb_for_each_way_of_a_phone_and_then_drops_the_newest() {
        let (line, other) = (Line::default(), Line::default());
        let (on, mut rx) = exit();
        line.set(State::Stopped);
        for i in 0..4 {
            line.pass(Way::Up, vec![i; 1024 * 1024], on.clone());
        }
        line.pass(Way::Up, vec![9], on.clone());
        assert_eq!(lock(&line.up).bytes, HELD_MAX);
        line.pass(Way::Down, vec![8], on.clone());
        assert_eq!(lock(&line.down).bytes, 1, "the other way has room of its own");
        assert_eq!(other.pass(Way::Up, vec![7], on.clone()), Some(vec![7]), "and so has another phone");
        line.set(State::Off);
        settled().await;
        let mut all = came(&mut rx);
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3, 8]);
        assert_eq!(lock(&line.up).bytes, 0);
        line.set(State::Stopped);
        line.pass(Way::Up, vec![5], on);
        line.set(State::Off);
        settled().await;
        assert_eq!(came(&mut rx), [5], "there is room again");
    }

    /// What has gone makes room for as much again, and what still waits counts.
    #[tokio::test(start_paused = true)]
    async fn what_went_on_makes_just_its_own_room() {
        let line = Line::default();
        let (on, mut rx) = exit();
        line.set(State::Slow);
        line.pass(Way::Up, vec![1; 100], on.clone());
        tokio::time::sleep(Duration::from_millis(20)).await;
        line.pass(Way::Up, vec![2; 300], on);
        assert_eq!(lock(&line.up).bytes, 400);
        assert_eq!(rx.recv().await.unwrap().1, [1; 100]);
        assert_eq!(lock(&line.up).bytes, 300);
    }

    /// What came down leads the phone on as well as what went up.
    #[tokio::test(start_paused = true)]
    async fn an_answer_that_was_delayed_gives_the_phone_its_time() {
        for way in [Way::Down, Way::Up] {
            let line = Line::default();
            let (on, _rx) = exit();
            line.set(State::Slow);
            let mut name = vec![0; 40];
            name[9] = 17;
            line.pass(way, name, on);
            let start = Instant::now();
            tokio::time::sleep(Duration::from_secs(3)).await;
            line.over().await.unwrap();
            assert_eq!(start.elapsed().as_secs(), 5, "{way:?}");
        }
    }

    /// The phone sends it again, perhaps long after the line has let go.
    #[tokio::test(start_paused = true)]
    async fn a_first_packet_that_was_dropped_is_waited_for() {
        let line = Line::default();
        let (on, _rx) = exit();
        line.set(State::Stopped);
        line.pass(Way::Up, vec![0; HELD_MAX], on.clone());
        let mut syn = vec![0; 40];
        (syn[0], syn[3], syn[9], syn[21], syn[32], syn[33]) = (0x45, 40, 6, 1, 0x50, 0x02);
        syn[16..20].copy_from_slice(&[192, 0, 2, 1]);
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        line.pass(Way::Up, syn, on);
        assert_eq!(lock(&line.up).packets.len(), 1, "dropped");
        let begins = async {
            tokio::time::sleep(Duration::from_secs(7)).await;
            let c = open(&line);
            drop(c.asks());
            crate::begun::stepped(c.clone(), async { c.dry(); tokio::time::sleep(Duration::from_secs(1)).await }).await;
        };
        let start = Instant::now();
        let (over, ()) = tokio::join!(async { (line.over().await, start.elapsed().as_secs()) }, begins);
        assert_eq!(over, (Ok(()), 7));
    }

    #[tokio::test(start_paused = true)]
    async fn what_a_line_holds_goes_with_its_phone() {
        for state in [State::Slow, State::Stopped] {
            let line = Line::default();
            let (on, mut rx) = exit();
            line.set(state);
            line.pass(Way::Up, vec![1], on);
            settled().await;
            drop(line);
            tokio::time::sleep(Duration::from_secs(60)).await;
            assert!(rx.recv().await.is_none(), "nothing came, and nobody holds it any more");
        }
    }

    fn open(line: &Line) -> Arc<Open> {
        line.opened((1, "192.0.2.1:443".parse().unwrap()), 1)
    }

    /// A connection on `line`, and the TCP library's side of it. `allow` isn't asked.
    fn connection(line: &Line) -> (Narrowed<DuplexStream>, DuplexStream) {
        let (io, phone) = duplex(16 * 1024 * 1024);
        (line.narrowed(io, open(line), |_, _| {}), phone)
    }

    /// Sends so much, and says when the last of it had come to the TCP library.
    async fn sent(line: &Line, bytes: usize) -> Instant {
        let (mut io, mut phone) = connection(line);
        let send = async { io.write_all(&vec![7; bytes]).await.unwrap(); io.flush().await.unwrap() };
        let mut got = vec![0; bytes];
        tokio::join!(send, async { phone.read_exact(&mut got).await.unwrap(); Instant::now() }).1
    }

    fn near(took: Duration, bytes: usize, way: Way) -> bool {
        (took.as_secs_f64() / (bytes as f64 * 1.05 * 8.0 / way.rate()) - 1.0).abs() < 0.03
    }

    /// How long the narrow place needs for one piece down.
    fn piece() -> Duration {
        Duration::from_secs_f64(PIECE as f64 * 1.05 * 8.0 / Way::Down.rate())
    }

    #[tokio::test(start_paused = true)]
    async fn all_connections_of_a_phone_share_one_narrow_place_and_another_phone_has_its_own() {
        const N: usize = 400_000;
        let (line, other) = (Line::default(), Line::default());
        let start = Instant::now();
        assert_eq!(sent(&line, N).await, start, "off: no time passes");
        line.set(State::Slow);
        other.set(State::Slow);
        let (one, two, elsewhere) = tokio::join!(sent(&line, N), sent(&line, N), sent(&other, N));
        assert!(near(one.max(two) - start, 2 * N, Way::Down), "{:?}", one.max(two) - start);
        assert!(one.max(two) - one.min(two) <= piece() * (PLACES as u32 + 1), "in turn: the first is ahead by the places it found empty, and no more: {one:?} {two:?}");
        assert!(near(elsewhere - start, N, Way::Down), "{:?}", elsewhere - start);
    }

    #[tokio::test(start_paused = true)]
    async fn a_phones_uploads_share_one_narrow_place_too() {
        const N: usize = 200_000;
        let line = Line::default();
        line.set(State::Slow);
        let start = Instant::now();
        let upload = async || {
            let (mut io, mut phone) = connection(&line);
            phone.write_all(&vec![7; N]).await.unwrap();
            phone.shutdown().await.unwrap();
            let mut got = Vec::new();
            io.read_to_end(&mut got).await.unwrap();
            assert_eq!(got.len(), N);
            start.elapsed()
        };
        let (one, two) = tokio::join!(upload(), upload());
        assert!(near(one, 2 * N, Way::Up) && near(two, 2 * N, Way::Up), "{one:?} {two:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_answer_beside_a_big_one_waits_for_the_places_and_no_longer() {
        let line = Line::default();
        line.set(State::Slow);
        let start = Instant::now();
        let small = async { tokio::time::sleep(Duration::from_secs(1)).await; sent(&line, 1000).await - Duration::from_secs(1) };
        let (big, small) = tokio::join!(sent(&line, 1_000_000), small);
        let waited = small - start;
        assert!(waited > piece() * (PLACES as u32 - 2) && waited < piece() * (PLACES as u32 + 3), "{waited:?}");
        assert!(big - start > Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn places_come_back_by_the_clock_and_from_a_connection_that_ends() {
        let line = Line::default();
        line.set(State::Slow);
        let mut asleep = Vec::new();
        for _ in 0..3 {
            let (mut io, phone) = connection(&line);
            let _ = tokio::time::timeout(Duration::ZERO, io.write_all(&vec![7; 1_000_000])).await; // and never polled again
            asleep.push((io, phone));
        }
        assert_eq!(line.narrow.places.available_permits(), 0);
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(line.narrow.places.available_permits(), PLACES - 3, "only the one that each still waits for");
        asleep.clear();
        assert_eq!(line.narrow.places.available_permits(), PLACES);
    }

    #[tokio::test(start_paused = true)]
    async fn switched_off_in_the_middle_the_rest_comes_at_once_and_in_order() {
        let line = Line::default();
        line.set(State::Slow);
        let text: Vec<u8> = (0..500_000u32).map(|i| (i % 251) as u8).collect();
        let (mut io, mut phone) = connection(&line);
        let start = Instant::now();
        let send = async { io.write_all(&text).await.unwrap(); io.shutdown().await.unwrap() };
        let off = async { tokio::time::sleep(Duration::from_secs(1)).await; line.set(State::Off) };
        let mut got = Vec::new();
        let _ = tokio::join!(send, off, async { phone.read_to_end(&mut got).await.unwrap() });
        assert!(got == text);
        assert!(start.elapsed() < Duration::from_secs(1) + piece() * 2, "with the next piece that is through: {:?}", start.elapsed());
    }

    /// As with a socket, some write and then only read, without a flush.
    #[tokio::test(start_paused = true)]
    async fn who_only_reads_after_a_write_still_sends_it() {
        let line = Line::default();
        line.set(State::Slow);
        let (mut io, mut phone) = connection(&line);
        let asks = async { io.write_all(b"ready").await.unwrap(); let mut b = [0; 2]; io.read_exact(&mut b).await.unwrap(); b };
        let answers = async { let mut b = [0; 5]; phone.read_exact(&mut b).await.unwrap(); phone.write_all(b"go").await.unwrap(); b };
        let both = tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(asks, answers) }).await;
        assert_eq!(both.unwrap(), (*b"go", *b"ready"));
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_connection_may_have_more_on_its_way_while_its_line_is_slow() {
        static ALLOWED: Mutex<Vec<u32>> = Mutex::new(Vec::new());
        let line = Line::default();
        let mut io = line.narrowed(tokio::io::join(tokio::io::empty(), tokio::io::sink()), open(&line), |_, n| lock(&ALLOWED).push(n));
        for state in [State::Off, State::Slow, State::Slow, State::Stopped, State::Off] {
            line.set(state);
            io.write_all(b"x").await.unwrap();
        }
        assert_eq!(*lock(&ALLOWED), [128 * 1024, 32 * 1024]);
    }
}
