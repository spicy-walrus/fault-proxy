//! Carries one WebSocket between the app and a server, once both ends are open. It knows neither sessions nor rules: a `Keeper`
//! says whether the app may send, and a future closes it from outside.
//!
//! What the app writes reaches the server in one place, after `Keeper::may_send` said yes. Its pings, its pongs and its closing words
//! are text of its own choice too: the first two go on empty, and the last only with leave.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use rama::extensions::ExtensionsRef;
use rama::http::ws::protocol::{CloseFrame, Role, WebSocketConfig, frame::coding::CloseCode};
use rama::http::ws::{AsyncWebSocket, Message, ProtocolError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::rules::Destination;

/// The most one message may hold, either way.
pub const MAX_MESSAGE: usize = 8 << 20;
/// How long both ends may take for the closing. Then the connections just end.
const GOODBYE: Duration = Duration::from_secs(5);
/// The most that the words of a close can hold (RFC 6455, 5.5).
const WORDS: usize = 123;

/// Whether the app may send a message on.
#[derive(Debug, Clone, PartialEq)]
pub enum Leave {
    Yes,
    /// What to tell the app.
    No(String),
    /// Its session has ended or was reset.
    Over,
}

/// Why it is closed from outside.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Stop {
    /// With this code, or without a word, as when a network is lost.
    Rule(Option<u16>),
    /// Somebody wants it cut now: without a word.
    Hand,
    Session,
    /// Nothing has moved for a long time.
    Silence,
    Daemon,
}

/// Who closed it, or broke it off.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(rename = "WebSocketClosedBy")]
pub enum By {
    App,
    Server,
    Rule,
    Hand, // somebody, or an agent, by `cut`
    Block,
    Session,
    Silence,
    Daemon,
}

/// What is known of a socket that is over. Nothing of what was said in it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Closed {
    /// Messages of the app that were sent on.
    pub up: u64,
    /// Messages of the server that the app got. One that waited for the app may still reach it with the closing, uncounted.
    pub down: u64,
    pub by: By,
    /// Absent when it broke off, or was closed without one.
    pub code: Option<u16>,
}

/// Messages sent on so far, either way: as in `Closed`.
#[derive(Debug, Default)]
pub struct Counts {
    pub up: AtomicU64,
    pub down: AtomicU64,
}

pub trait Keeper: Sync {
    /// Asked for each message right before it is sent. `to`: the server that this socket goes to, whatever has become of the
    /// rule that sent it there.
    fn may_send(&self, to: &Destination) -> Leave;
    /// A message, a ping, a pong or the close of either end has come: the socket is in use.
    fn used(&self);
    /// Where the relay counts, so that whoever ends it from outside knows them too.
    fn counts(&self) -> &Counts;
    /// It is over. Called once, before either end hears of it, so that whoever sees it close can already read why. Also when the
    /// relay itself is dropped, once it has begun.
    fn closed(&self, how: &Closed);
}

/// A socket that is open, and the one place that tells of its end.
struct Open<'a, K: Keeper> {
    keeper: &'a K,
    told: bool,
}

impl<K: Keeper> Open<'_, K> {
    fn over(&mut self, by: By, code: Option<u16>) {
        if !std::mem::replace(&mut self.told, true) {
            let Counts { up, down } = self.keeper.counts();
            self.keeper.closed(&Closed { up: up.load(Relaxed), down: down.load(Relaxed), by, code });
        }
    }
}

impl<K: Keeper> Drop for Open<'_, K> {
    fn drop(&mut self) {
        self.over(By::Daemon, None);
    }
}

/// How it ended.
enum End {
    Broke(By),
    /// By the app or the server, in its own words.
    Said(By, Option<CloseFrame>),
    TooBig(By),
    Blocked(String),
    Stopped(Stop),
}

/// What is left to say to one end.
enum Last {
    Nothing,
    /// It closed: the library has the answer ready.
    Answer,
    Close(Option<CloseFrame>),
}

fn words(code: u16, text: &str) -> Last {
    Last::Close(Some(CloseFrame { code: CloseCode::from(code), reason: text[..text.floor_char_boundary(WORDS)].to_string().into() }))
}

const TOO_BIG: &str = "zesty carries at most 8 MB in one message";

impl End {
    fn how(&self) -> (By, Option<u16>) {
        match self {
            Self::Broke(by) => (*by, None),
            Self::Said(by, frame) => (*by, frame.as_ref().map(|f| f.code.into())),
            Self::TooBig(by) => (*by, Some(1009)),
            Self::Blocked(_) => (By::Block, Some(1008)),
            Self::Stopped(Stop::Rule(code)) => (By::Rule, *code),
            Self::Stopped(Stop::Hand) => (By::Hand, None),
            Self::Stopped(Stop::Session) => (By::Session, Some(1001)),
            Self::Stopped(Stop::Silence) => (By::Silence, Some(1001)),
            Self::Stopped(Stop::Daemon) => (By::Daemon, Some(1001)),
        }
    }

    fn to_app(&self) -> Last {
        match self {
            Self::Broke(_) | Self::Stopped(Stop::Rule(None) | Stop::Hand) => Last::Nothing,
            Self::Said(By::App, _) => Last::Answer,
            Self::Said(_, frame) => Last::Close(frame.clone()),
            Self::TooBig(_) => words(1009, TOO_BIG),
            Self::Blocked(why) => words(1008, why),
            Self::Stopped(Stop::Rule(Some(code))) => words(*code, "closed by a rule"),
            Self::Stopped(Stop::Session) => words(1001, "zesty: this session is over"),
            Self::Stopped(Stop::Silence) => words(1001, "zesty: nothing moved for 30 minutes"),
            Self::Stopped(Stop::Daemon) => words(1001, "zesty is stopping"),
        }
    }

    /// `leave`: whether the app may send, now that it closes.
    fn to_server(&self, leave: bool) -> Last {
        match self {
            Self::Broke(_) | Self::Stopped(Stop::Rule(None) | Stop::Hand) => Last::Nothing,
            Self::Said(By::App, frame) if leave => Last::Close(frame.clone()),
            Self::Said(By::App, _) => words(1000, ""),
            Self::Said(..) => Last::Answer,
            Self::TooBig(By::Server) => words(1009, TOO_BIG),
            _ => words(1001, ""),
        }
    }
}

/// Carries messages until one end closes, `stop` comes, or the app sends without leave. `app` and `server` are past the opening.
///
/// Each message is read whole and written whole before the next of that direction is read: an end that doesn't read holds up the
/// other, and at most one message for each direction is in memory.
pub async fn relay<A, S>(app: A, server: S, to: Destination, keeper: &impl Keeper, stop: impl Future<Output = Stop>)
where
    A: AsyncRead + AsyncWrite + ExtensionsRef + Send + Unpin + 'static,
    S: AsyncRead + AsyncWrite + ExtensionsRef + Send + Unpin + 'static,
{
    let config = WebSocketConfig::default().with_max_message_size(MAX_MESSAGE).with_max_frame_size(MAX_MESSAGE);
    let (mut to_app, mut from_app) = AsyncWebSocket::from_raw_socket(app, Role::Server, Some(config)).await.split();
    let (mut to_server, mut from_server) = AsyncWebSocket::from_raw_socket(server, Role::Client, Some(config)).await.split();
    let mut open = Open { keeper, told: false };
    // A message of the app that the server hasn't taken yet. It waits in a buffer, and any further word would push it out.
    let unsent = AtomicBool::new(false);

    let upwards = async {
        loop {
            let message = next(&mut from_app, By::App).await;
            keeper.used();
            let message = match message {
                Ok(Message::Ping(_)) => Message::Ping(Default::default()),
                Ok(Message::Pong(_)) => Message::Pong(Default::default()),
                Ok(message) => {
                    match keeper.may_send(&to) {
                        Leave::Yes => {}
                        Leave::No(why) => return End::Blocked(why),
                        Leave::Over => return End::Stopped(Stop::Session),
                    }
                    unsent.store(true, Relaxed);
                    message
                }
                Err(end) => return end,
            };
            let counts = !(message.is_ping() || message.is_pong());
            if let Err(end) = put(&mut to_server, message, By::Server).await {
                return end;
            }
            unsent.store(false, Relaxed);
            keeper.counts().up.fetch_add(counts.into(), Relaxed);
        }
    };
    let downwards = async {
        loop {
            let message = next(&mut from_server, By::Server).await;
            keeper.used();
            let message = match message {
                Ok(Message::Ping(_)) => Message::Ping(Default::default()),
                Ok(Message::Pong(_)) => Message::Pong(Default::default()),
                Ok(message) => message,
                Err(end) => return end,
            };
            let counts = !(message.is_ping() || message.is_pong());
            if let Err(end) = put(&mut to_app, message, By::App).await {
                return end;
            }
            keeper.counts().down.fetch_add(counts.into(), Relaxed);
        }
    };
    let carried = async { tokio::select! { end = upwards => end, end = downwards => end } };
    let end = tokio::select! { biased; why = stop => End::Stopped(why), end = carried => end };

    let (by, code) = end.how();
    open.over(by, code);
    let leave = matches!(end, End::Said(By::App, _)) && keeper.may_send(&to) == Leave::Yes;
    let to_the_server = if unsent.into_inner() { Last::Nothing } else { end.to_server(leave) };
    let both = async {
        tokio::join!(
            goodbye(to_app, from_app, end.to_app(), matches!(end, End::TooBig(By::App))),
            goodbye(to_server, from_server, to_the_server, matches!(end, End::TooBig(By::Server))),
        )
    };
    let _ = tokio::time::timeout(GOODBYE, both).await;
}

/// The next message of `by`, or a ping or pong. The library has answered a ping already. A pong that nobody asked for is a sign of
/// life, and some apps give no other.
async fn next<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(from: &mut SplitStream<AsyncWebSocket<S>>, by: By) -> Result<Message, End> {
    match from.next().await {
        Some(Ok(Message::Close(frame))) => Err(End::Said(by, frame)),
        Some(Ok(message)) => Ok(message),
        Some(Err(ProtocolError::MessageTooLong { .. })) => Err(End::TooBig(by)),
        Some(Err(_)) | None => Err(End::Broke(by)),
    }
}

/// Sends `message` to `by`, and waits until it is out.
async fn put<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(to: &mut SplitSink<AsyncWebSocket<S>, Message>, message: Message, by: By) -> Result<(), End> {
    match to.send(message).await {
        // It has closed just now: whoever reads from it has its words, and ends this.
        Err(ProtocolError::SendAfterClosing) => std::future::pending().await,
        sent => sent.map_err(|_| End::Broke(by)),
    }
}

/// The last words to one end, and its answer. `more`: it is still sending a message that was too big. That is thrown away, as an end
/// whose bytes nobody reads may be cut off before it has read why.
async fn goodbye<S: AsyncRead + AsyncWrite + Send + Unpin + 'static>(mut to: SplitSink<AsyncWebSocket<S>, Message>, mut from: SplitStream<AsyncWebSocket<S>>, last: Last, more: bool) {
    match last {
        Last::Nothing => return,
        Last::Answer => {}
        Last::Close(frame) => drop(to.send(Message::Close(frame)).await),
    }
    while let Some(Ok(_)) = from.next().await {}
    if more && let Ok(mut socket) = from.reunite(to) {
        // Our side is done: an app that has read why waits for this before it calls the socket closed.
        let _ = socket.get_mut().shutdown().await;
        let mut waste = vec![0; 64 << 10];
        while socket.get_mut().read(&mut waste).await.is_ok_and(|n| n > 0) {}
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::sync::Mutex;

    use rama::ServiceInput;
    use tokio::io::DuplexStream;
    use tokio::sync::oneshot;

    use super::*;

    type End = AsyncWebSocket<ServiceInput<DuplexStream>>;

    const NO: &str = "zesty blocks what an app sends. To allow it: allow_writes, method WEBSOCKET, path /live";

    struct Asked {
        counts: Counts,
        /// What is said to each question in turn, the last one again and again.
        says: Vec<Leave>,
        to: Mutex<Vec<String>>,
        closed: Mutex<Option<Closed>>,
        used: AtomicU64,
    }

    impl Keeper for Asked {
        fn may_send(&self, to: &Destination) -> Leave {
            let mut asked = self.to.lock().unwrap();
            asked.push(to.to_string());
            self.says[(asked.len() - 1).min(self.says.len() - 1)].clone()
        }

        fn used(&self) {
            self.used.fetch_add(1, Relaxed);
        }

        fn counts(&self) -> &Counts {
            &self.counts
        }

        fn closed(&self, how: &Closed) {
            assert!(self.closed.lock().unwrap().replace(*how).is_none(), "told once");
        }
    }

    struct Bench {
        app: End,
        server: End,
        stop: Option<oneshot::Sender<Stop>>,
        keeper: &'static Asked,
        relay: tokio::task::JoinHandle<()>,
    }

    /// An app and a server with the relay between them. `room`: how many bytes wait in each line before its writer has to.
    async fn bench(room: usize, says: &[Leave]) -> Bench {
        let ((app, near), (far, server)) = (tokio::io::duplex(room), tokio::io::duplex(room));
        let keeper: &Asked = Box::leak(Box::new(Asked { counts: Counts::default(), says: says.to_vec(), to: Mutex::default(), closed: Mutex::default(), used: AtomicU64::new(0) }));
        let (stop, stopped) = oneshot::channel();
        let to = crate::rules::destination("https://dev.example:8443").unwrap();
        let relay = tokio::spawn(async move {
            let stop = async { if let Ok(why) = stopped.await { why } else { std::future::pending().await } };
            relay(ServiceInput::new(near), ServiceInput::new(far), to, keeper, stop).await;
        });
        let big = Some(WebSocketConfig::default().with_max_frame_size(64 << 20));
        Bench {
            app: AsyncWebSocket::from_raw_socket(ServiceInput::new(app), Role::Client, big).await,
            server: AsyncWebSocket::from_raw_socket(ServiceInput::new(server), Role::Server, big).await,
            stop: Some(stop),
            keeper,
            relay,
        }
    }

    impl Bench {
        fn stop(&mut self, why: Stop) {
            self.stop.take().unwrap().send(why).unwrap();
        }

        fn closed(&self) -> Closed {
            self.keeper.closed.lock().unwrap().expect("told before the ends hear of it")
        }
    }

    fn close(code: u16, text: &str) -> Message {
        Message::Close(Some(CloseFrame { code: code.into(), reason: text.to_string().into() }))
    }

    /// The next message, whatever it is.
    async fn got(end: &mut End) -> Message {
        let next = tokio::time::timeout(Duration::from_secs(600), end.next()).await;
        next.expect("something comes").expect("it is still open").unwrap()
    }

    /// Whether it ends without a close.
    async fn breaks(end: &mut End) -> bool {
        matches!(end.next().await, Some(Err(_)))
    }

    #[tokio::test(start_paused = true)]
    async fn messages_pass_both_ways_and_a_close_with_its_words() {
        let mut b = bench(1 << 20, &[Leave::Yes]).await;
        for message in [Message::text("hello"), Message::binary(vec![0, 255, 7]), Message::text("")] {
            b.app.send(message.clone()).await.unwrap();
            assert_eq!(got(&mut b.server).await, message);
            b.server.send(message.clone()).await.unwrap();
            assert_eq!(got(&mut b.app).await, message);
        }
        b.app.send(close(4001, "signed out")).await.unwrap();
        assert_eq!(got(&mut b.server).await, close(4001, "signed out"));
        assert_eq!(b.closed(), Closed { up: 3, down: 3, by: By::App, code: Some(4001) });
        assert!(b.server.next().await.is_none(), "an orderly end");
        assert_eq!(got(&mut b.app).await, close(4001, "signed out"), "its own words, as the answer");
        assert_eq!(*b.keeper.to.lock().unwrap(), ["https://dev.example:8443"; 4], "for the server it goes to, each time and at the close");
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_closes_in_its_own_words_or_without_any() {
        for (said, code) in [(close(4002, "maintenance"), Some(4002)), (Message::Close(None), None)] {
            let mut b = bench(1 << 20, &[Leave::No(NO.into())]).await;
            b.server.send(said.clone()).await.unwrap();
            assert_eq!(got(&mut b.app).await, said);
            assert_eq!(b.closed(), Closed { up: 0, down: 0, by: By::Server, code });
            assert_eq!(got(&mut b.server).await, said, "answered");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_leave_nothing_of_the_app_goes_on() {
        let mut b = bench(1 << 20, &[Leave::No(NO.into())]).await;
        b.server.send(Message::text("news")).await.unwrap();
        assert_eq!(got(&mut b.app).await, Message::text("news"), "what the server sends passes");
        b.app.send(Message::Ping("secret".into())).await.unwrap();
        assert_eq!(got(&mut b.app).await, Message::Pong("secret".into()));
        assert_eq!(got(&mut b.server).await, Message::Ping(Default::default()), "a ping is one, without the app's bytes");
        b.app.send(Message::Pong("secret".into())).await.unwrap();
        assert_eq!(got(&mut b.server).await, Message::Pong(Default::default()), "and so is a pong that nobody asked for");
        b.app.send(Message::text("secret")).await.unwrap();
        assert_eq!(got(&mut b.app).await, Message::Pong(Default::default()), "the server's own answer to the ping: one more than it asked for");
        assert_eq!(got(&mut b.app).await, close(1008, NO));
        assert_eq!(b.closed(), Closed { up: 0, down: 1, by: By::Block, code: Some(1008) });
        assert_eq!(got(&mut b.server).await, close(1001, ""));
        // The words of a close are the app's own too.
        let mut b = bench(1 << 20, &[Leave::No(NO.into())]).await;
        b.app.send(close(4999, "secret")).await.unwrap();
        assert_eq!(got(&mut b.server).await, close(1000, ""));
        assert_eq!(b.closed(), Closed { up: 0, down: 0, by: By::App, code: Some(4999) });
    }

    #[tokio::test(start_paused = true)]
    async fn leave_is_asked_for_each_message() {
        for (then, code, by) in [(Leave::No(NO.into()), 1008, By::Block), (Leave::Over, 1001, By::Session)] {
            let mut b = bench(1 << 20, &[Leave::Yes, then]).await;
            b.app.send(Message::text("one")).await.unwrap();
            b.app.send(Message::text("two")).await.unwrap();
            assert_eq!(got(&mut b.server).await, Message::text("one"));
            assert_eq!(got(&mut b.server).await, close(1001, ""), "and never the second");
            assert_eq!((b.closed().up, b.closed().by, b.closed().code), (1, by, Some(code)));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn words_that_are_too_long_are_cut_between_letters() {
        let mut b = bench(1 << 20, &[Leave::No(format!("x{}", "é".repeat(100)))]).await;
        b.app.send(Message::text("hello")).await.unwrap();
        assert_eq!(got(&mut b.app).await, close(1008, &format!("x{}", "é".repeat(61))), "123 bytes");
    }

    #[tokio::test(start_paused = true)]
    async fn a_ping_goes_on_either_way_and_a_pong_too() {
        const EMPTY: bytes::Bytes = bytes::Bytes::new();
        let mut b = bench(1 << 20, &[Leave::Yes]).await;
        b.server.send(Message::Ping("beat".into())).await.unwrap();
        assert_eq!(got(&mut b.app).await, Message::Ping(EMPTY));
        b.app.flush().await.unwrap(); // its answer
        assert_eq!([got(&mut b.server).await, got(&mut b.server).await], [Message::Pong("beat".into()), Message::Pong(EMPTY)], "ours, and the app's");
        b.app.send(Message::Ping("beat".into())).await.unwrap();
        assert_eq!(got(&mut b.server).await, Message::Ping(EMPTY));
        // Some apps keep a socket alive by this alone.
        b.app.send(Message::Pong("here".into())).await.unwrap();
        assert_eq!(got(&mut b.server).await, Message::Pong(EMPTY));
        assert_eq!(b.keeper.used.load(Relaxed), 5, "two pings, the app's answer to one, the server's to the other, and a sign of life: in use, and that keeps its session");
        b.stop(Stop::Rule(None));
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!((b.closed().up, b.closed().down), (0, 0), "no messages");
    }

    /// Once it is closing, for whatever reason, nothing more of the app goes on, and nobody is asked about it.
    #[tokio::test(start_paused = true)]
    async fn nothing_goes_on_once_it_is_closing() {
        let mut b = bench(1 << 20, &[Leave::No(NO.into()), Leave::Yes]).await;
        for message in ["one", "two", "three"] {
            b.app.send(Message::text(message)).await.unwrap();
        }
        assert_eq!(got(&mut b.server).await, close(1001, ""));
        assert!(b.server.next().await.is_none());
        assert_eq!(b.keeper.to.lock().unwrap().len(), 1);
        // An end and a message at the same moment: the end wins, each time.
        for _ in 0..20 {
            let mut b = bench(1 << 20, &[Leave::Yes]).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            b.app.send(Message::text("late")).await.unwrap();
            b.stop(Stop::Session);
            assert_eq!(got(&mut b.server).await, close(1001, ""));
            assert_eq!(b.closed().up, 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_is_closed_from_outside() {
        for (why, to_app, to_server, by, code) in [
            (Stop::Session, Some(close(1001, "zesty: this session is over")), Some(close(1001, "")), By::Session, Some(1001)),
            (Stop::Silence, Some(close(1001, "zesty: nothing moved for 30 minutes")), Some(close(1001, "")), By::Silence, Some(1001)),
            (Stop::Daemon, Some(close(1001, "zesty is stopping")), Some(close(1001, "")), By::Daemon, Some(1001)),
            (Stop::Rule(Some(1011)), Some(close(1011, "closed by a rule")), Some(close(1001, "")), By::Rule, Some(1011)),
            (Stop::Rule(None), None, None, By::Rule, None),
        ] {
            let mut b = bench(1 << 20, &[Leave::Yes]).await;
            b.stop(why);
            for (end, said) in [(&mut b.app, to_app), (&mut b.server, to_server)] {
                match said {
                    Some(said) => assert_eq!(got(end).await, said, "{why:?}"),
                    None => assert!(breaks(end).await, "{why:?}: like a network that is gone"),
                }
            }
            assert_eq!(b.closed(), Closed { up: 0, down: 0, by, code });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_end_that_is_gone_breaks_the_other() {
        let b = bench(1 << 20, &[Leave::Yes]).await;
        let (mut app, server) = (b.app, b.server);
        drop(server);
        assert!(breaks(&mut app).await);
        assert_eq!(b.keeper.closed.lock().unwrap().unwrap(), Closed { up: 0, down: 0, by: By::Server, code: None });
        let b = bench(1 << 20, &[Leave::Yes]).await;
        let (app, mut server) = (b.app, b.server);
        drop(app);
        assert!(breaks(&mut server).await);
        assert_eq!(b.keeper.closed.lock().unwrap().unwrap(), Closed { up: 0, down: 0, by: By::App, code: None });
    }

    /// zesty ends, or whatever runs the relay: nobody closes it, and its row must not stay open.
    #[tokio::test(start_paused = true)]
    async fn a_relay_that_is_dropped_tells_that_too() {
        let mut b = bench(1 << 20, &[Leave::Yes]).await;
        b.app.send(Message::text("one")).await.unwrap();
        assert_eq!(got(&mut b.server).await, Message::text("one"));
        b.relay.abort();
        assert!(breaks(&mut b.app).await && breaks(&mut b.server).await);
        assert_eq!(b.closed(), Closed { up: 1, down: 0, by: By::Daemon, code: None });
        assert_eq!(b.keeper.used.load(Relaxed), 1);
    }

    /// The line holds 64 KB, so whoever sends too much is still sending when it is refused: it must get all of it out, and then read why.
    #[tokio::test(start_paused = true)]
    async fn eight_megabytes_pass_and_one_byte_more_does_not() {
        let mut b = bench(64 << 10, &[Leave::Yes]).await;
        let whole = Message::binary(vec![7; MAX_MESSAGE]);
        let (sent, there) = tokio::join!(b.app.send(whole.clone()), got(&mut b.server));
        assert!(sent.is_ok() && there == whole);
        let (sent, there) = tokio::join!(b.server.send(whole.clone()), got(&mut b.app));
        assert!(sent.is_ok() && there == whole);
        let more = Message::binary(vec![7; MAX_MESSAGE + 1]);
        b.app.send(more.clone()).await.unwrap();
        assert_eq!(got(&mut b.app).await, close(1009, TOO_BIG));
        assert_eq!(got(&mut b.server).await, close(1001, ""));
        assert_eq!(b.closed(), Closed { up: 1, down: 1, by: By::App, code: Some(1009) });
        let start = tokio::time::Instant::now();
        assert!(b.app.next().await.is_none() && start.elapsed() < Duration::from_secs(1), "it is over at once for the app, and not after {GOODBYE:?}");
        let mut b = bench(64 << 10, &[Leave::Yes]).await;
        b.server.send(more).await.unwrap();
        assert_eq!(got(&mut b.server).await, close(1009, TOO_BIG));
        assert_eq!(got(&mut b.app).await, close(1009, TOO_BIG));
        assert_eq!(b.closed(), Closed { up: 0, down: 0, by: By::Server, code: Some(1009) });
    }

    /// In parts, none of them too big, it is too big all the same.
    #[tokio::test(start_paused = true)]
    async fn a_message_in_parts_is_measured_whole() {
        use rama::http::ws::protocol::frame::{Frame, coding::{OpCode, OpCodeData}};
        let mut b = bench(16 << 20, &[Leave::Yes]).await;
        for (kind, last) in [(OpCodeData::Binary, false), (OpCodeData::Continue, true)] {
            b.app.send(Message::Frame(Frame::message(vec![7; MAX_MESSAGE / 2 + 1], OpCode::Data(kind), last))).await.unwrap();
        }
        assert_eq!(got(&mut b.app).await, close(1009, TOO_BIG));
        assert_eq!(got(&mut b.server).await, close(1001, ""), "none of it went on");
    }

    /// An end that doesn't read holds up the sender, and nothing piles up here. It can still be closed.
    #[tokio::test(start_paused = true)]
    async fn an_end_that_does_not_read_holds_the_other_up() {
        for app_sends in [true, false] {
            let mut b = bench(1 << 10, &[Leave::Yes]).await;
            let (sender, reader) = if app_sends { (&mut b.app, &mut b.server) } else { (&mut b.server, &mut b.app) };
            let mut out = 0;
            while tokio::time::timeout(Duration::from_secs(60), sender.send(Message::binary(vec![7; 10_000]))).await.is_ok() {
                out += 1;
                assert!(out < 10, "it takes one message after another, and nobody reads them");
            }
            // The reader goes on, and so does all that waited.
            for _ in 0..=out {
                let (_, message) = tokio::join!(sender.flush(), got(reader));
                assert_eq!(message.len(), 10_000);
            }
        }
    }

    /// The last thing a session's end may do is push out what it was to stop.
    #[tokio::test(start_paused = true)]
    async fn a_message_that_waits_for_the_server_does_not_get_out_by_the_closing() {
        for why in [Stop::Session, Stop::Daemon, Stop::Rule(Some(1011)), Stop::Rule(None)] {
            let mut b = bench(1 << 10, &[Leave::Yes]).await;
            b.app.send(Message::binary(vec![7; 10_000])).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await; // nothing moves any more: the server's line is full
            assert_eq!(b.keeper.to.lock().unwrap().len(), 1, "it had leave, and is on its way");
            b.stop(why);
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(breaks(&mut b.server).await, "{why:?}: a part of it at most, and no message");
            assert_eq!(b.closed().up, 0, "it was never sent on");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ends_that_never_answer_hold_nothing_for_long() {
        let mut b = bench(1 << 10, &[Leave::Yes]).await;
        let start = tokio::time::Instant::now();
        b.stop(Stop::Session);
        (&mut b.relay).await.unwrap();
        assert_eq!(start.elapsed(), GOODBYE);
    }
}
