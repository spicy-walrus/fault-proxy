# 0004 · Real devices: userspace WireGuard with boringtun + ipstack

**Status:** accepted, 20 Dec 2026 (from the [WireGuard spike](../spec/05-wireguard-spike.md))

**Context.** Real phones need a capture route that (a) doesn't touch the Mac's network settings, (b) catches
apps that ignore the system HTTP proxy, and (c) needs no root on the Mac. The spike compared mitmproxy's Rust
core (`mitmproxy_rs`, not published on crates.io, API shaped for Python bindings) with building on the
underlying libraries.

**Decision.** boringtun 0.7 terminates WireGuard in userspace; decrypted packets go into ipstack 1.1 through
an in-memory device, which yields ordinary async TCP and UDP streams. No `mitmproxy_rs` dependency.

**Evidence** ([`spikes/wg-hello`](https://github.com/spicy-walrus/zesty-fault-proxy/tree/435a442/spikes/wg-hello), [`spikes/wg-relay`](https://github.com/spicy-walrus/zesty-fault-proxy/tree/435a442/spikes/wg-relay)): a real iPhone and a real Android phone, using the official
WireGuard apps, ran normally through the relay (DNS, IPv4 and IPv6, several MB); an app known to ignore the
Wi-Fi proxy sent its traffic through the tunnel; connection resets and HTTP-level rules were served to it.

**Since 23 Dec 2026** ipstack is [our own copy](https://github.com/spicy-walrus/zesty-fault-proxy/blob/main/vendor/README.md), with two faults mended.

**Consequences.**
- One WireGuard peer (key) per device: the replay check (`WrongTai64nTimestamp`) rejects a second phone that
  shares a key with one whose clock runs ahead.
- The resolver must refuse DNS-over-TLS (853) fast and answer `_dns.resolver.arpa` with NXDOMAIN so phones stay
  on plain DNS through the tunnel; QUIC (UDP 443) is dropped so apps fall back to TCP.
- A Wi-Fi HTTP proxy configured on the phone still applies inside the tunnel: connections to it must be
  handled as explicit-proxy traffic (`CONNECT` and absolute-URI requests), and `doctor` flags stale ones.
- An app may send requests for a target on its HTTP/2 connection to another host, if both have the same address and certificate (tried with OkHttp 4.12 and 5.5). So the
  resolver gives each host an address of its own and fault-proxy dials by name, as proxy apps do with a "fake IP". All hosts, not only targets: a host can become one while the app still has its real address, and
  Chromium goes on sharing a connection without looking the name up again.
- macOS's application firewall must allow the binary (it asks again for each new unsigned build, and
  the releases aren't signed either); `doctor` checks the firewall entry.
