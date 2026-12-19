# Spike steps 2–3 — relay and a first rule

Throwaway code for [the WireGuard spike](../../docs/spec/05-wireguard-spike.md), building on
[`wg-hello`](../wg-hello/) (same keys, same phone tunnel config).

- **Userspace TCP/IP:** decrypted packets go into [ipstack](https://crates.io/crates/ipstack) through an
  in-memory device, which yields ordinary TCP and UDP streams. No OS tunnel interface, no root.
- **DNS** (UDP 53) is forwarded to `1.1.1.1`; `_dns.resolver.arpa` gets NXDOMAIN so phones don't upgrade to
  encrypted DNS; TCP 853 (DNS over TLS) is refused so they fall back fast. Other UDP (QUIC) is dropped, so
  apps fall back to TCP.
- **TCP** is relayed to the real destination after a peek at the first bytes: a `CONNECT` request (a phone
  that still has a Wi-Fi HTTP proxy set) is answered as if we were that proxy, and the TLS ClientHello's SNI
  names the host.
- **Rule:** hosts listed in `~/.config/fault-proxy/spike-wg/fault-hosts` (and their subdomains) have their
  TLS connections reset. The file is re-read per connection, so faults switch on and off mid-run.

```sh
cargo test                                          # SNI, CONNECT, DNS and fault-list helpers
cargo run --release -- "$(ipconfig getifaddr en0)"  # needs keys from wg-hello
echo api.example.com > ~/.config/fault-proxy/spike-wg/fault-hosts   # fault on
: > ~/.config/fault-proxy/spike-wg/fault-hosts                      # fault off
```

## Results — 20 Dec 2026

**Real iPhone (iOS 27.3):**

- The phone worked normally through the tunnel: system services and the app under test loaded, including its
  sign-in host. DNS answered, connections relayed with their SNI.
- **Rule served:** with the app's API host on the fault list, every connection to it was reset while
  everything else passed; the app showed its own "couldn't load this information — Try again" screen.
  Clearing the list and tapping *Try again* recovered it. This is the first fault served to a real phone
  through fault-proxy's own path — no Proxyman, no mitmproxy, no certificate trust needed.

**Real Android phone (Android 15):**

- Worked normally through the tunnel (8.6 MB in a short session), including IPv6 destinations, the app's API
  host and its sign-in pages. DoT on 853 was refused and the phone fell back to plain DNS as planned.
- The rule fired on a cold start (API connections reset). The app was signed out and goes straight to its
  sign-in page, so the error state wasn't visible without signing in.
- One connection to the phone's stale Wi-Fi proxy address sent neither `CONNECT` nor a ClientHello within
  1.5 s, so it couldn't be routed. Likely a plain-HTTP proxy request (`GET http://…`) or a slow first write;
  the real build should handle absolute-URI proxy requests too, and wait longer before giving up.

## What this means for the build

- WireGuard + a userspace stack is a working capture route for real phones, including apps that ignore the
  system proxy. Connection-level faults need no certificate on the phone.
- HTTP-level rules (status codes, fixtures, rewrites) still need TLS interception, so the phone has to trust
  fault-proxy's CA: next step is handing these streams to Rama's TLS MITM instead of relaying them.
- Per-device peers (keys) are needed; the replay check rejects a second phone sharing a key.
- macOS's application firewall must allow the binary; it asks again after each rebuild of an unsigned
  binary. `doctor` should check this, and release builds should be signed.
