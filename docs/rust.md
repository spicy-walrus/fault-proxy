# How we write Rust here

For people and agents. Only rules that we follow, each with what holds it: **CI** fails, or a **review** asks. Taken from [Microsoft's Pragmatic Rust Guidelines](https://microsoft.github.io/rust-guidelines/), the
[Rust API Guidelines](https://rust-lang.github.io/api-guidelines/) and [ANSSI's Secure Rust Guidelines](https://anssi-fr.github.io/rust-guide/), and from what went wrong here.

## What it says and knows

| Rule | Held by |
|---|---|
| Say only what is known. "Can't tell" is not "none", "refused" or "gone", for people as well as in JSON | [tests/answers.rs](../tests/answers.rs): each command and each agents' tool gets every bad answer. A new one that isn't in its list is red. Review for the app |
| Check what comes in where it comes in. A field that is missing or of the wrong type is an error, unless an older version leaves it out: then a comment says which | Review, and the same test |
| Count while it happens. What is still kept is a sample as soon as something is thrown away | Review. A test with more than is kept |
| What can go wrong is a `Result` with its cause. `expect` is for what can't happen, and says why | CI: `unwrap_used`. Review for `expect` and indexing |
| A write, rename or removal that fails is told, and what was there before is still there | Review of each `let _ =`. A test with a destination that is taken |

## What it does at the same time

| Rule | Held by |
|---|---|
| Nothing slow on an async thread: new code that reads files or waits for a process does it in `spawn_blocking` | Review. A test with a stand-in that doesn't answer, beside a request that must |
| Hold a lock for a moment and never across an `await`. Every request needs the one of the sessions | CI: `await_holding_lock`, for the locks of `std`. Review for tokio's, and for work under a lock |
| Say what a length, a rate or a deadline does at 0, at its most and one beyond | Review: a test for each of the three |
| Make it quicker only when a measurement says where, with the spread and the same thing measured beside itself | Review |

## Tests

| Rule | Held by |
|---|---|
| See a new test fail first, and for the reason it is there. One that fails in its setup has shown nothing | The review asks for the failing line. After a merge the [mutation run](../.github/workflows/mutants.yml) breaks the changed lines |
| A new test asks for the order, not for the clock (older ones still `sleep`). Wait for the event, with a limit only against hanging. Rules about time run on paused time | Review of each `sleep` in a test |
| Write one for a promise, or for a fault that happened. Delete one that repeats a constant, or that always fails together with another for the same reason | Review |
| A test ends only what it started, and leaves nothing on the machine | Review |

## The code

| Rule | Held by |
|---|---|
| No `unsafe`, but for the few calls to Windows in [win/](../win/src/lib.rs), each with its reason. [Our copy of ipstack](../vendor/README.md) is reviewed by itself | CI: `unsafe_code = "forbid"` in both crates, `undocumented_unsafe_blocks = "deny"` in win/ |
| No warnings, in both crates and their tests. An exception stands at its line, with the reason | CI: `cargo clippy --workspace --all-targets --locked -- -D warnings`. Review for the reason |
| One line for each surprising edge: why, not what. A shortcut says when it is no longer enough | Review |
| A new dependency is for something that is hard to write right. Its licence, source and known faults are checked | CI: `cargo deny`. Review of the lock file |
| What a user types or sees changes together with its spec, and a rule's format together with its schema | CI: `scripts/check_schema.py` for the schema. Review for the rest |

**What we leave out.** zesty is a program, and its library is for its own app and tests. So no builders, no traits for everything and no documentation for each type that nobody else uses; `anyhow` is fine where a caller only
passes an error on. No allocator, no processor flags and no split into many crates without a measurement that asks for it.
