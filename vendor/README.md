# Code that isn't ours

## ipstack

A phone's TCP over WireGuard, by Narrowlink, under the Apache License 2.0 ([its licence](ipstack/LICENSE)).

- **Version:** 1.1.1, commit [`3ebb250`](https://github.com/narrowlink/ipstack/commit/3ebb2507cc6ce58f009beed54d98218ebce814e8). The first commit here has its files unchanged, so `git log -p vendor/ipstack` shows what
  we did. Its examples, scripts and workflows are left out.
- **What we changed,** in `src/stream/tcb.rs` and `src/stream/tcp.rs`, with tests:
  1. *After a stop, all that was lost comes back at once.* As published, it resends one lost packet for each timer, and the timer doubles: 1, 2, 4, 8 seconds. With the line gone
     for 5 seconds, most downloads never finished. When the answers were only late, it notices by the first that comes sooner than a round trip, and stops: else up to
     the whole download would be sent twice.
     That needs little on its way at a time: we use 32 KB (`max_unacked_bytes`). The library doesn't adapt to a narrow line.
  2. *A gap in an upload no longer shrinks the window.* As published, it refuses packets it had allowed, and a phone can't tell from the answers that one is missing. So it waits
     for its own timer.
- **Used through** `[patch.crates-io]` in `Cargo.toml`, also by `cargo install` from git. The desktop app has a `Cargo.toml` of its own without it: it opens no tunnel.
- **Its tests:** `cargo test --locked --lib --manifest-path vendor/ipstack/Cargo.toml`. CI runs them.
- **Known faults:** `cargo deny` says nothing about a crate from a folder (tried). The app's lock file still names the original, so CI checks the advisories there as well.

**To go back to the original,** once a version has both fixes: take out `[patch.crates-io]` and this folder, set the new version, run `cargo update ipstack`, and leave our tests in
`tests/wireguard.rs` as they are. `what_a_stop_lost_comes_back_at_once_and_not_one_packet_for_each_timer` and `a_gap_in_an_upload_changes_nothing_in_the_answers` fail while either fault is there.
