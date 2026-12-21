# 04 · CLI

One binary, `fault-proxy`. Every command that talks to a running daemon uses the control API.

| Command | Purpose |
|---|---|
| `fault-proxy serve [--port 8899] [--bind 127.0.0.1] [--rules file] [--wireguard [--wg-port 51820]] [--upstream-proxy host:port [--upstream-ca ca.pem]]` | Run the daemon in the foreground (targets come from the rules document; planned: `--mode`, `--targets`). `--upstream-proxy` sends forwarded requests and tunnels on through another HTTP proxy (tunnels CONNECT to the address fault-proxy checked); `--upstream-ca` trusts that proxy's CA when it decrypts too: it is added to the trust store for every forwarded TLS connection, since the upstream sits in front of all of them |
| `fault-proxy mcp` | MCP server on stdio (starts the daemon if needed) |
| `fault-proxy status` | Health, ports, sessions, counters |
| `fault-proxy har [--out run.har] [--share]` | The session's flows as HAR 1.2: method, URL, status, timing, outcome and rule; captured (redacted) bodies only; no header values. `--share`: id-like path segments as `{id}`, no bodies |
| `fault-proxy arm <rule.yaml \| --scenario name> [--session s]` | Arm rules |
| `fault-proxy disarm [rule-id \| --all] [--session s]` | Disarm |
| `fault-proxy lint <file>` | Validate a rules document (planned: overlap and unreachable-rule warnings) |
| `fault-proxy rules explain <file> <METHOD> <url>` | Planned: which rule would match, and why the others don't |
| `fault-proxy flows [--session s] [--path P] [--method M] [--status N] [--rule R] [--since ID] [--limit N]` | Flows, newest first (redacted); with `--since`, the oldest page after that id, so polling skips nothing still kept (the newest 10,000 per session; a paced flow changes in place, re-read it by id). Planned: `--follow` |
| `fault-proxy summary [--session s] [--json \| --junit file]` | Run summary; JUnit output for CI |
| `fault-proxy wait --path P [--method M] [--count n] [--timeout-ms 30000]` | Block until traffic matches (counted from the last arm) |
| `fault-proxy record start\|stop` / `fault-proxy fixture from-flow <id>` | Recording and fixtures |
| `fault-proxy ca show \| export <file>` | CA fingerprint; the certificate as DER for a device. Emulators: `device attach --ca` |
| `fault-proxy device list \| attach <id> --route <r> \| detach <id>` | Device routing (journaled) |
| `fault-proxy wg peer add <name> [--qr] \| peer rm <name>` | WireGuard peers |
| `fault-proxy restore` | Undo every journaled device change |
| `fault-proxy doctor [--device id]` | Pre-flight checks |

## `doctor` checks

Each check prints `ok`, `warn` or `fail`, with a one-line fix; `--json` for tools, exit 1 on any fail. It only reads.

**Built (Dec 2026):** 1 (daemon), 2 (CA and secret modes, CA expiry), 3, 4 and 7 together (each adb device's
*effective* proxy — global or Wi-Fi — must be empty or a live fault-proxy port on this machine; the fix names which
setting to change), 11, and WireGuard peer configs still pointing at this machine's current address (DHCP drift).
10 (unrestored `device attach` journal entries) is built too. **Deferred:** 5, 6, 8, 9 (needs live peer status from the daemon), 12.

`device attach SERIAL [--session S] [--ca]` sets an Android device's global proxy to a session's port (emulators via
`10.0.2.2`, USB phones via `adb reverse`), and `--ca` adds the CA to an emulator's user store. Each change is journaled
in `<config>/device-journal.json` before it is made; `device detach SERIAL` and `restore` put things back and flush.
`session end NAME --har FILE [--share]` saves the HAR from the same step that ends the session. The file is written
next to its target and moved into place only when complete, so an existing file is never left half-written; the
command exits 1 if an expectation failed or the HAR could not be written.

1. Daemon reachable; ports free or owned by fault-proxy.
2. CA exists, permissions `0600` on the key, fingerprint printed.
3. **Mac proxy state**: the Mac's own HTTP/HTTPS proxy is off (or points where expected), so runs stay device-scoped.
4. **Android emulator**: `settings get global http_proxy` matches what a session expects — and is `:0`/empty when
   no session is attached (a leftover proxy breaks later runs in confusing ways).
5. **Android CA**: the fingerprint is in the device's user or system store.
6. **Real device reachability**: a canary request through the route (`/fault-proxy/canary` on a target host is
   answered locally) proves the device reaches the proxy *and* trusts the CA.
7. **Stale Wi-Fi proxy**: when a phone's proxy points at a LAN address, check it is still this Mac's current address.
8. **iOS Simulator chain**: Proxyman reachable, External Proxy points at fault-proxy, include list holds only the
   targets, Network Extension state (read through `proxyman-cli` when installed).
9. **WireGuard**: peers' last handshake times; warn when a peer has not connected.
10. **Journal**: no unrestored entries from a previous run.
11. **macOS application firewall**: the binary is allowed to accept incoming connections (UDP for WireGuard,
    TCP for the proxy port). Without it, phones send handshakes and get nothing back.
12. **Phone Wi-Fi proxy inside the tunnel**: a WireGuard peer whose traffic goes to an HTTP proxy address that no
    longer answers (a stale proxy setting) is reported with the address to remove.
