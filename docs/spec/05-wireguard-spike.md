# 05 · WireGuard spike

> **Outcome (20 Dec 2026): done — option B.** boringtun + ipstack carried real iPhone and Android traffic;
> connection resets and HTTP rules (via Rama, see [0005](../decisions/0005-tls-interception-rustls-resolver.md))
> were served to a real app. Decision: [0004](../decisions/0004-wireguard-boringtun-ipstack.md). Code and
> results: [`spikes/wg-hello`](https://github.com/spicy-walrus/zesty-fault-proxy/tree/435a442/spikes/wg-hello), [`spikes/wg-relay`](https://github.com/spicy-walrus/zesty-fault-proxy/tree/435a442/spikes/wg-relay), no longer
> kept in the repository.

**Question:** can zesty-fault-proxy terminate WireGuard itself, so real phones send all their traffic through it
with no proxy settings — including apps that ignore the system proxy?

**Timebox:** 3 focused days. **Output:** a throwaway binary, a short report, and a decision record.

## Why it matters

- Real iPhones: one app was seen ignoring the Wi-Fi proxy entirely. A VPN tunnel can't be ignored that way.
- Device scope by design: only the phone running the tunnel is affected; the Mac's own settings never change.
- Packet-level access: UDP is visible, so HTTP/3 (QUIC) can be blocked to force TCP, and `dns_fail` and
  `loss_pct` become possible.

## Options to compare

| Option | How | Risks |
|---|---|---|
| A. mitmproxy's Rust core | Git dependency on `mitmproxy_rs` (`src/packet_sources/wireguard.rs`, boringtun + smoltcp), take its TCP/UDP streams and hand them to Rama | Not published on crates.io as far as checked; API is shaped for Python bindings; must pin a commit |
| B. boringtun + smoltcp directly | Our own small packet source: WireGuard decrypt (boringtun) → userspace TCP/IP (smoltcp) → streams | More code; we own TCP edge cases |
| C. Kernel WireGuard + transparent redirect | macOS `wg` interface + pf redirect into the proxy | Needs root and Mac-wide changes. Rejected unless A and B both fail |

## Steps

1. **Hello tunnel (B first, it shows the moving parts):** generate keys, serve one peer, decrypt packets,
   log the 5-tuples of new flows. Phone: official WireGuard app, config from a QR code.
2. **TCP to Rama:** turn smoltcp TCP sockets into async streams and hand them to Rama's existing TLS
   interception for one target host; tunnel all other hosts unread.
3. **DNS:** answer the peer's DNS through a tiny resolver in the tunnel, so `dns_fail` is possible and
   SNI-less traffic can still be attributed to a host.
4. **UDP/443:** drop it for target hosts and confirm the app falls back to TCP.
5. **Try option A** with the same harness: how much of steps 1–4 does it replace, and how stable is its API?
6. **Android control:** confirm the tunnel can stay on with Android's *Always-on VPN* (WireGuard's own
   broadcast controls need a `CONTROL_TUNNELS` permission that `adb shell` doesn't hold). On the emulator,
   test whether `adb root` + `am broadcast` works.
7. **iPhone control:** WireGuard's on-demand rule for a dedicated test Wi-Fi network, so the tunnel comes up
   by itself on that network.

## Measure

- Throughput and added latency for a 5 MB download and 100 small API calls (tunnel vs. explicit proxy).
- Reconnect after the phone sleeps; behaviour when the Mac's IP changes.
- CPU on the Mac at idle with one peer connected.

## Success criteria

- A real iPhone and a real Android phone load an HTTPS target through the tunnel, a `respond` rule is served,
  and a non-target host is tunnelled unread.
- UDP/443 to the target is blocked and the app still works over TCP.
- The spike report recommends A or B with the evidence above.

## Out of scope for the spike

Multiple peers per session, throttling, IPv6 (note what breaks), Windows/Linux.
