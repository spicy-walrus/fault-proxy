# Spike steps 2–4 — relay, connection faults and HTTP rules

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

## Step 4 — HTTP rules through TLS interception (Rama)

Hosts named in `~/.config/fault-proxy/spike-wg/http-rules` are decrypted; everything else is still relayed
untouched. One rule per line, `host METHOD path-prefix status` (`*` for any method or path), first match wins,
re-read for every request:

```
api.example.com GET /v2/public/status 503
```

- TLS is terminated with Rama's rustls acceptor and HTTP server. Rama 0.5's rustls backend has no CA-based
  issuer (its BoringSSL backend does), so `src/mitm.rs` plugs a `ResolvesServerCert` into the rustls config
  that issues and caches a leaf per SNI with rcgen (ECDSA P-256, serverAuth, 30-day validity — Apple rejects
  long-lived server certs).
- Matching requests get the rule's status with `{"error":"injected-fault","by":"fault-proxy"}`; the rest go
  upstream through Rama's `EasyHttpWebClient`, which verifies the real server's certificate.
- The relay creates its own CA on first run (`ca.pem`, key + certificate, mode 0600) and serves the public
  certificate at `http://10.66.0.1/ca.crt` inside the tunnel, so a phone installs it with one Safari visit.
  `FP_CA` points at another CA (same one-file layout as mitmproxy's).
- `tests/mitm.rs` runs the whole path offline: a TLS client that trusts only a throwaway CA connects over an
  in-memory pipe and receives the rule's 503.
- Build note: rustls's `aws-lc` backend needs `cmake` to build.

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

**Step 4, real iPhone:**

- With an existing third-party CA that the phone did *not* trust, interception engaged but every handshake was
  dropped and Safari showed "This Connection Is Not Private" — trust is per CA, and a phone that trusts one
  debugging tool's CA does not trust another's.
- After installing and trusting the relay's own CA (one Safari download, profile install, Certificate Trust
  Settings), the app's API traffic was readable: method, path and status of each request.
- **HTTP rule served:** `GET` on the app's system-status endpoint answered 503 by rule while its other request
  was forwarded; the app showed its "couldn't load this information" screen. With the rule removed, *Try again*
  got a 200 from the real server and the app recovered.

That completes the spike's question for real devices: WireGuard + a userspace stack + Rama interception gives
connection-level and HTTP-level faults on real iPhones and Android phones, with no Proxyman or mitmproxy in
the path. Remaining for the real build: per-device peers, the control API instead of files, `doctor` checks
(firewall, stale Wi-Fi proxy, CA trust via a canary request), and absolute-URI proxy requests.

**Step 4, real Android phone (Android 15):** after installing the relay's CA as a user certificate (Settings →
Security → Install from device storage → CA certificate; the app's debug build trusts user CAs), the app's API
traffic was readable and a 503 rule on its system-status call was served. Signed out, this app goes straight to
its sign-in page whatever that call returns — unlike the iOS build, which showed an error screen for the same
fault — so seeing the Android error state needs a signed-in session.
