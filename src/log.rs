//! What the daemon prints. A line is queued and a thread writes it, so output nobody reads never stops the daemon.
//! Not a non-blocking descriptor: the parent's terminal shares it, and would become non-blocking too.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::collections::VecDeque;
use std::io::Write;
use std::panic::PanicHookInfo;
use std::sync::{Arc, Condvar, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

/// Text kept for a slow reader, in bytes.
const KEPT: usize = 256 * 1024;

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
        let mut s = lock(&self.0.0);
        s.bytes += line.len();
        s.lines.push_back(line);
        // The oldest go: whoever reads again after stopping the daemon wants its last words.
        while s.bytes > KEPT && s.lines.len() > 1 {
            s.bytes -= s.lines.pop_front().map_or(0, |l| l.len());
            s.dropped += 1;
        }
        self.0.1.notify_all();
    }

    /// Wait until everything is written, for `limit` at most.
    fn finish(&self, limit: Duration) {
        let _ = self.0.1.wait_timeout_while(lock(&self.0.0), limit, |s| s.writing || !s.lines.is_empty());
    }
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn write((state, changed): &(Mutex<State>, Condvar), mut to: impl Write) {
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
        let gap = if dropped > 0 { format!("({dropped} line(s) dropped: nobody read this output in time)\n") } else { String::new() };
        let written = to.write_all(format!("{gap}{line}\n").as_bytes()).and_then(|()| to.flush());
        s = lock(state);
        if written.is_err() {
            s.dropped += dropped + 1; // a closed terminal or a full disk: say so if it works again
        }
        s.writing = false;
        changed.notify_all();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// Hands over each write, then waits to be told whether it worked.
    struct Reader(Sender<String>, Receiver<bool>);

    impl Write for Reader {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.send(String::from_utf8(text.to_vec()).unwrap()).unwrap();
            if self.1.recv().unwrap_or(true) { Ok(text.len()) } else { Err(std::io::ErrorKind::StorageFull.into()) }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn queue() -> (Queue, Receiver<String>, Sender<bool>) {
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
        works.send(true).unwrap();
        assert_eq!(next(&reads), format!("(3 line(s) dropped: nobody read this output in time)\n3{long}\n"));
        for n in 4..7 {
            works.send(true).unwrap();
            assert_eq!(next(&reads), format!("{n}{long}\n"), "in order, and the gap is told once");
        }
        q.say("y".repeat(KEPT + 1));
        works.send(true).unwrap();
        assert_eq!(next(&reads).len(), KEPT + 2, "a line longer than the queue is still said");
        works.send(true).unwrap();
        q.finish(Duration::from_secs(10));
        assert_eq!(lock(&q.0.0).bytes, 0);
    }

    #[test]
    fn lines_that_could_not_be_written_are_counted_once_it_works_again() {
        let (q, reads, works) = queue();
        for (line, ok, said) in [("a", false, "a\n"), ("b", false, "(1 line(s) dropped: nobody read this output in time)\nb\n"), ("c", true, "(2 line(s) dropped: nobody read this output in time)\nc\n"), ("d", true, "d\n")] {
            q.say(line.into());
            assert_eq!(next(&reads), said);
            works.send(ok).unwrap();
        }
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
            assert!(said.contains("panicked at src/log.rs") && said.contains("oh no"), "{said}");
            assert_eq!(said.contains("begin_unwind") || said.contains("panic_fmt"), trace == "1", "{said}");
        }
    }

    #[test]
    fn finishing_waits_for_the_last_line_but_not_for_ever() {
        let (q, reads, works) = queue();
        q.say("last".into());
        next(&reads);
        let t = std::time::Instant::now();
        q.finish(Duration::from_millis(200));
        assert!(t.elapsed() >= Duration::from_millis(200), "still being written");
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            works.send(true).unwrap();
            std::mem::forget(works);
        });
        q.finish(Duration::from_secs(60));
        assert!(t.elapsed() < Duration::from_secs(30), "no longer than it takes");
        assert!(!lock(&q.0.0).writing);
    }
}
