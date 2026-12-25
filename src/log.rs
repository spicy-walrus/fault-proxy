//! What the daemon prints. A line is queued and a thread writes it, so output nobody reads never stops the daemon.
//! Not a non-blocking descriptor: the parent's terminal shares it, and would become non-blocking too.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::collections::VecDeque;
use std::io::Write;
use std::panic::PanicHookInfo;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Text kept for a slow reader, in bytes.
const KEPT: usize = 262_144;

/// Text kept when the daemon stops. A full pipe has only the room its reader makes in LAST_WAIT: this much gets through
/// at 8 KB a second.
const KEPT_AT_THE_END: usize = 8_192;

/// How long a stopping daemon waits for a reader, for each stream.
const LAST_WAIT: Duration = Duration::from_secs(1);

// One queue each, so that an unread stderr can't hold back the ports on stdout.
static OUT: LazyLock<Queue> = LazyLock::new(|| Queue::new(std::io::stdout()));
static ERR: LazyLock<Queue> = LazyLock::new(|| Queue::new(std::io::stderr()));

/// Print a line on stdout, without waiting.
pub fn out(line: String) {
    OUT.say(line);
}

/// Print a line on stderr, without waiting.
pub fn err(line: String) {
    ERR.say(line);
}

/// Gives what stderr was told so far a moment to be written. Whether it is.
pub fn warned() -> bool {
    ERR.written(LAST_WAIT)
}

/// The daemon's panic hook: Rust's own waits for the reader.
pub fn panicked(info: &PanicHookInfo<'_>) {
    let trace = Backtrace::capture();
    err(if trace.status() == BacktraceStatus::Captured { format!("{info}\n{trace}") } else { info.to_string() });
}

/// When dropped, gives the last lines a moment to be written. Hold it around the daemon's whole run, so a panic counts too.
pub struct LastLines;

impl Drop for LastLines {
    fn drop(&mut self) {
        OUT.finish(LAST_WAIT);
        ERR.finish(LAST_WAIT);
    }
}

#[derive(Default)]
struct State {
    lines: VecDeque<String>,
    bytes: usize,
    dropped: u64,
    writing: bool,
}

impl State {
    /// Only the newest `kept` bytes stay: whoever reads again wants the last words. The last line always does.
    fn cut(&mut self, kept: usize) {
        while self.bytes > kept && self.lines.len() > 1 {
            self.bytes -= self.lines.pop_front().map_or(0, |l| l.len());
            self.dropped += 1;
        }
    }
}

/// `text` with its control characters written out: names in it come from apps, and must not steer the terminal.
pub fn tame(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { c.escape_unicode().to_string() } else { c.to_string() }).collect()
}

struct Queue(Arc<(Mutex<State>, Condvar)>);

impl Queue {
    fn new(to: impl Write + Send + 'static) -> Self {
        let shared = Arc::<(Mutex<State>, Condvar)>::default();
        let writer = shared.clone();
        // Without a thread to spare the lines are lost, and the daemon runs on.
        let _ = std::thread::Builder::new().name("log".into()).spawn(move || write(&writer, to));
        Self(shared)
    }

    fn say(&self, line: String) {
        let line = line.split('\n').map(tame).collect::<Vec<_>>().join("\n");
        let mut s = lock(&self.0.0);
        s.bytes += line.len();
        s.lines.push_back(line);
        s.cut(KEPT);
        self.0.1.notify_all();
    }

    /// Wait until the last lines are written, for `limit` at most.
    fn finish(&self, limit: Duration) {
        lock(&self.0.0).cut(KEPT_AT_THE_END);
        self.written(limit);
    }

    fn written(&self, limit: Duration) -> bool {
        self.0.1.wait_timeout_while(lock(&self.0.0), limit, |s| s.writing || !s.lines.is_empty()).is_ok_and(|(_, waited)| !waited.timed_out())
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write((state, changed): &(Mutex<State>, Condvar), mut to: impl Write) {
    let mut half = false; // a failed write left a line unfinished
    let mut s = lock(state);
    loop {
        let Some(line) = s.lines.pop_front() else {
            s = changed.wait(s).unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        s.bytes -= line.len();
        s.writing = true;
        let dropped = std::mem::take(&mut s.dropped);
        drop(s); // never held while writing
        std::thread::sleep(crate::device::wait(Duration::ZERO, "FAULT_PROXY_TEST_LOG_MS"));
        let mut text = if half { "\n".to_string() } else { String::new() };
        if dropped > 0 {
            text += &format!("({dropped} line(s) dropped: not read in time, or not writable)\n");
        }
        let told = text.len();
        text += &line;
        text.push('\n');
        let written = put(&mut to, text.as_bytes());
        if let Some(last) = text.as_bytes()[..written].last() {
            half = *last != b'\n';
        }
        s = lock(state);
        if written < text.len() {
            // A closed terminal or a full disk: say so if it works again.
            s.dropped += 1 + if written < told { dropped } else { 0 };
        }
        s.writing = false;
        changed.notify_all();
    }
}

/// Write what can be written: how many bytes that was.
fn put(to: &mut impl Write, text: &[u8]) -> usize {
    let mut written = 0;
    while written < text.len() {
        match to.write(&text[written..]) {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    let _ = to.flush(); // what stdout couldn't pass on it keeps, and tries again first
    written
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Hands over each write, then waits to be told how much of it worked.
    struct Reader(Sender<String>, Receiver<std::io::Result<usize>>);
    const ALL: std::io::Result<usize> = Ok(usize::MAX);
    const FULL: std::io::Result<usize> = Ok(0); // no room

    impl Write for Reader {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.send(String::from_utf8(text.to_vec()).unwrap()).unwrap();
            self.1.recv().unwrap_or(ALL).map(|n| n.min(text.len()))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn queue() -> (Queue, Receiver<String>, Sender<std::io::Result<usize>>) {
        let ((said, reads), (works, worked)) = (channel(), channel());
        (Queue::new(Reader(said, worked)), reads, works)
    }

    fn next(reads: &Receiver<String>) -> String {
        reads.recv_timeout(Duration::from_secs(10)).unwrap()
    }

    #[test]
    fn a_full_queue_drops_the_oldest_lines_and_says_how_many_where_they_were() {
        let (q, reads, works) = queue();
        q.say("first".into());
        assert_eq!(next(&reads), "first\n"); // and now the writer is stuck
        let long = "x".repeat(KEPT / 4 - 1);
        for n in 0..7 {
            q.say(format!("{n}{long}"));
        }
        assert_eq!(lock(&q.0.0).bytes, KEPT, "full, and no fuller");
        works.send(ALL).unwrap();
        assert_eq!(next(&reads), format!("(3 line(s) dropped: not read in time, or not writable)\n3{long}\n"));
        for n in 4..7 {
            works.send(ALL).unwrap();
            assert_eq!(next(&reads), format!("{n}{long}\n"), "in order, and the gap is told once");
        }
        q.say("y".repeat(KEPT + 1));
        works.send(ALL).unwrap();
        assert_eq!(next(&reads).len(), KEPT + 2, "a line longer than the queue is still said");
        works.send(ALL).unwrap();
        q.finish(Duration::from_secs(10));
        assert_eq!(lock(&q.0.0).bytes, 0);
    }

    #[test]
    fn a_name_in_a_line_never_steers_the_terminal() {
        let (q, reads, _works) = queue();
        q.say("to \u{1b}[31ma\u{7}\u{9b}.example.com: closed\n  at b".into());
        assert_eq!(next(&reads), "to \\u{1b}[31ma\\u{7}\\u{9b}.example.com: closed\n  at b\n");
    }

    #[test]
    fn lines_that_could_not_be_written_are_counted_once_it_works_again() {
        let (q, reads, works) = queue();
        for (line, works_or_not, said) in [("a", FULL, "a\n"), ("b", FULL, "(1 line(s) dropped: not read in time, or not writable)\nb\n"), ("c", ALL, "(2 line(s) dropped: not read in time, or not writable)\nc\n"), ("d", ALL, "d\n")] {
            q.say(line.into());
            assert_eq!(next(&reads), said);
            works.send(works_or_not).unwrap();
        }
    }

    #[test]
    fn a_line_after_a_half_written_one_starts_on_its_own() {
        let (q, reads, works) = queue();
        let marker = |n: u32| format!("({n} line(s) dropped: not read in time, or not writable)\n");
        let interrupted = Err(std::io::ErrorKind::Interrupted.into());
        // Each line, and what happens to it: what is offered, how much of that is taken.
        let story = [
            ("first", vec![("first\n".into(), Ok(2)), ("rst\n".into(), FULL)]),
            ("second", vec![(format!("\n{}second\n", marker(1)), Err(std::io::ErrorKind::StorageFull.into()))]),
            ("third", vec![(format!("\n{}third\n", marker(2)), Ok(1 + marker(2).len())), ("third\n".into(), Ok(0))]),
            ("fourth", vec![(format!("{}fourth\n", marker(1)), interrupted), (format!("{}fourth\n", marker(1)), Ok(4)), (format!("{}fourth\n", &marker(1)[4..]), ALL)]),
            ("fifth", vec![("fifth\n".into(), ALL)]),
        ];
        for (line, writes) in story {
            q.say(line.into());
            for (offered, taken) in writes {
                assert_eq!(next(&reads), offered);
                works.send(taken).unwrap();
            }
        }
    }

    #[test]
    fn stopping_keeps_only_the_last_lines() {
        let (q, reads, works) = queue();
        q.say("old".into());
        next(&reads);
        let long = "x".repeat(KEPT_AT_THE_END / 2 - 1);
        for n in 0..5 {
            q.say(format!("{n}{long}"));
        }
        q.finish(Duration::ZERO);
        works.send(ALL).unwrap();
        assert_eq!(next(&reads), format!("(3 line(s) dropped: not read in time, or not writable)\n3{long}\n"));
        works.send(ALL).unwrap();
        assert_eq!(next(&reads), format!("4{long}\n"));
    }

    #[test]
    fn a_panic_is_said_through_the_queue_before_the_end() {
        if std::env::var_os("LOG_TEST_PANICS").is_some() {
            std::panic::set_hook(Box::new(panicked));
            let _last = LastLines;
            let _ = std::thread::spawn(|| panic!("oh no")).join();
            return;
        }
        for trace in ["0", "1"] {
            // The test harness hides what Rust's own hook prints, not what goes straight to stderr.
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "log::tests::a_panic_is_said_through_the_queue_before_the_end"])
                .env("LOG_TEST_PANICS", "1").env("RUST_BACKTRACE", trace).output().unwrap();
            let said = String::from_utf8(out.stderr).unwrap();
            assert!(said.contains(concat!("panicked at ", file!())) && said.contains("oh no"), "{said}");
            assert_eq!(said.contains("begin_unwind") || said.contains("panic_fmt"), trace == "1", "{said}");
        }
    }

    #[test]
    fn finishing_waits_for_the_last_line_but_not_for_ever() {
        let (q, reads, works) = queue();
        q.say("last".into());
        next(&reads);
        let t = std::time::Instant::now();
        assert!(!q.written(Duration::from_millis(200)) && t.elapsed() >= Duration::from_millis(200), "still being written");
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            works.send(ALL).unwrap();
            std::mem::forget(works);
        });
        q.finish(Duration::from_secs(60));
        assert!(t.elapsed() < Duration::from_secs(30), "no longer than it takes");
        assert!(!lock(&q.0.0).writing && q.written(Duration::ZERO));
    }
}
