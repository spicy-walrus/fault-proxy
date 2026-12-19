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
