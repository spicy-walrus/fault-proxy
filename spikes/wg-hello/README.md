# Spike step 1 — hello tunnel

Throwaway code for [the WireGuard spike](../../docs/spec/05-wireguard-spike.md). A userspace WireGuard server
(boringtun) that decrypts one phone's traffic and prints each new flow: DNS names, and TCP/UDP destinations.
**There is no forwarding yet**, so the phone has no internet while the tunnel is on.

```sh
cargo test                                          # in-memory: a second boringtun plays the phone
cargo run --release -- "$(ipconfig getifaddr en0)"  # prints a QR code, then logs flows
```

On the phone: install the official **WireGuard** app → **+** → **Create from QR code** → scan → switch it on.
Open any app; its DNS lookups and connections appear in the terminal. Switch the tunnel off afterwards.

Keys live in `~/.config/fault-proxy/spike-wg/` (mode 0600). The QR code contains the phone's private key —
don't screenshot or share it. Delete that folder to start fresh.

If nothing arrives: allow incoming connections when macOS asks, check the phone is on the same Wi-Fi, and
check no VPN (Tailscale, Proxyman's on-device VPN) is already active on the phone.

## Results

**20 Dec 2026 — real Android phone (Android 15), official WireGuard app 1.0.20260315.**

- Handshake completed and traffic decrypted: the phone's DNS lookups were readable, including a
  production-style app's own API host, its crash reporting and analytics hosts, and the OS's own services.
  Step 1 works on a real device.
- **Android tries encrypted DNS first** (`tcp 10.66.0.1:853`, plus a `_dns.resolver.arpa` discovery lookup),
  then falls back to plain DNS on port 53 when 853 gets no answer. Step 3's resolver must refuse 853 quickly
  (RST) so the fallback is fast, or later answer DoT itself.
- **A Wi-Fi HTTP proxy still applies inside the tunnel.** The phone had a (stale) Wi-Fi proxy set, and apps
  sent traffic to that proxy address through the tunnel. WireGuard mode must either treat connections to the
  configured proxy address as explicit-proxy traffic (CONNECT) or require the Wi-Fi proxy to be cleared;
  `doctor` should flag it.
- No TCP sessions beyond the first SYNs, as expected: nothing answers DNS or forwards yet (step 2 and 3).
- macOS's application firewall silently drops incoming UDP for an unsigned binary until it is allowed
  ("Allow incoming connections" prompt). `doctor` should check this; rebuilding the binary may need re-allowing.

**20 Dec 2026 — real iPhone (iOS 27.3), official WireGuard app 1.0.16.**

- Handshake completed and the phone's DNS was readable (Apple services, push, iCloud).
- **The deciding result:** an app that had been seen *ignoring* the system Wi-Fi HTTP proxy sent its traffic
  into the tunnel — its own API host, crash reporting, analytics and remote config lookups all appeared.
  For apps that opt out of the system proxy, WireGuard mode is the route that works.
- **Replay protection bites when phones share a peer key.** After the Android phone had handshaked, the
  iPhone's initiations were rejected (`WrongTai64nTimestamp`) because its clock was slightly behind. Fix in
  the real build: one peer (key) per device; `wg peer add` per phone.
- Creating the tunnel by QR needs the camera, which iOS turns off while the screen is mirrored; creating it
  by hand in the app worked (or import a `.conf` from Files).
- Both phones also try `_dns.resolver.arpa` (DNS resolver discovery) — the resolver in step 3 should
  answer it with "no designated resolvers" so phones keep using plain DNS through the tunnel.

**Next (step 2 and 3):** answer DNS in the tunnel, terminate TCP with smoltcp and hand streams to Rama, so a
rule can be served to a real phone.
