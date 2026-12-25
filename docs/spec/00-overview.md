# 00 · Overview

## Goals

1. Fault and mock the HTTPS traffic of **real, unmodified app builds** on Android emulators, real Android
   phones, real iPhones, the iOS Simulator and browsers.
2. Let tests **arm and disarm faults per step** through a local API, and let AI agents do the same over MCP.
3. Support **connection-level faults** (reset, close, hang, truncate, slow drip),
   not just status codes.
4. One **declarative rule format** (YAML or JSON) shared by every client, validated by a JSON Schema.
5. **Evidence**: a machine-readable summary per run (matches, serves, pass-throughs, blocked writes,
   expectation results), plus optional HAR capture.
6. **Safe defaults**: block writes to target hosts unless allowed; never decrypt non-target hosts; change
   Mac-wide network settings only for the Simulator, only when asked, and only for the target hosts
   ([0006](../decisions/0006-scoped-pac-for-the-simulator.md)); restore any setting it changed, even after a crash.
   What can do harm is off until a person allows it ([0007](../decisions/0007-harm-is-off-until-allowed.md)).

## Non-goals

- A full traffic inspector. The [desktop app](../design/desktop-app.md), being built, lists what the flow log keeps;
  zesty-fault-proxy may forward to a viewer such as Proxyman for the rest (see Modes).
- Defeating certificate pinning, or making release builds trust user CAs.
- Its own macOS Network Extension, for now (needs a paid Apple Developer ID; see
  [0006](../decisions/0006-scoped-pac-for-the-simulator.md)).
- Load testing.

## Architecture

How a device's traffic gets through:

```mermaid
flowchart TD
  D1[Emulator, phone<br/>or browser] -->|proxy setting| P
  D2[iPhone or<br/>Android phone] -->|WireGuard| P
  S[iOS Simulator] -->|PAC on the Mac| P
  S --> X[Proxyman] -->|External Proxy| P
  P[zesty-fault-proxy<br/>serve] --> U[Real API]
  P -.->|optional| V[Another proxy,<br/>such as Proxyman] -.-> U
```

Who controls it. The MCP server is a client of the control API, like the CLI:

```mermaid
flowchart TD
  T[Test runner,<br/>Maestro or CLI] -->|HTTP| API
  A[AI agent] -->|stdio| MCP[zesty-fault-proxy<br/>mcp] -->|HTTP| API
  subgraph daemon[zesty-fault-proxy serve]
    API[Control API,<br/>127.0.0.1] -->|arms| E[Rule engine]
    API -->|reads| F[Flow log]
    P[Proxy core] -->|asks| E
    P -->|records| F
  end
```

The main flows, one picture each: [How it works, in diagrams](../flows.md).

## Modes

| Mode | Listener | Who uses it |
|---|---|---|
| `explicit` | HTTP CONNECT proxy on a port | Emulators, phones with a proxy setting, browsers, Proxyman External Proxy |
| `wireguard` | Userspace WireGuard server (boringtun + ipstack, [0004](../decisions/0004-wireguard-boringtun-ipstack.md)); one peer per device, client config as file and QR | Real phones, including apps that ignore proxy settings |

Planned, not built: a SOCKS5 listener, a `reverse` mode (a plain HTTPS listener standing in for one host),
HTTP/3, and the MCP HTTP transport.

**Upstream forwarding.** Any mode can forward its outbound traffic to another proxy, such as Proxyman, so a
person can watch a run in Proxyman's window while zesty-fault-proxy does the faulting.

**Inside the WireGuard tunnel** zesty-fault-proxy also answers DNS (forwarding to this machine's resolver, the first `nameserver` in
`/etc/resolv.conf` at that moment, so phones follow this machine to another network, else 1.1.1.1; a DNS connection over TCP that is already open
keeps the one it began with; refusing DNS-over-TLS on
853 and answering resolver discovery with NXDOMAIN so phones stay on plain DNS), drops QUIC so apps fall back to
TCP, gives each host that a phone looks up an address of its own (from 198.18.0.0/15, for 10 seconds; only an answer with an IPv4 address that isn't the phone itself is replaced) and dials the host
by name (any other address as it is), treats connections to a phone's configured Wi-Fi proxy as explicit-proxy traffic, and serves its CA
certificate at `http://10.66.0.1/ca.crt` so a phone can install it.

## Core concepts

- **Target hosts**: hosts the proxy decrypts. Everything else is tunnelled without decryption.
- **Session**: a named scope for one test or device. Holds armed rules, counters and the flow log. Sessions are
  isolated by client: its own proxy port, WireGuard peer, source address, or an explicit `X-Fault-Session` header for browsers
  (a client with a port or peer of its own can't pick another).
- **Rule**: match → action, with limits. See [01 Rules](01-rules.md).
- **Scenario**: a named, versioned bundle of rules loaded from a file and armed together.
- **Expectation**: an assertion about traffic ("POST /x happened once with keys a, b"), checked on demand or at
  session end.
- **Flow**: one request/response (or connection) record. Bodies are not stored unless capture is turned on.

## Safety model

1. **Write block.** Every method but GET, HEAD and OPTIONS to target hosts gets `403 blocked-by-fault-proxy`
   unless a rule answers them locally or an `allow_writes` entry permits it. The `reason` in it says first that it was not sent anywhere, then that zesty-fault-proxy stopped it and why, and last how to allow it. GET, HEAD and OPTIONS pass, also with a body, and so does a WebSocket's opening: an API that changes something
   on a GET isn't held back, such as GraphQL that takes a mutation over `GET` (its specification forbids that).
   A method that a header names (`X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`) counts as well: a `GET` that names `DELETE` needs an entry for `DELETE`. So does `_method=DELETE` in the query. In a body it isn't looked at:
   `POST` has to be allowed there anyway. A path that a header names (`X-Original-URL`, `X-Rewrite-URL`) counts as well, as some servers take it for the request's own: a write needs an entry for each. Rules don't look at it: one that answers `/pay` doesn't answer a request for `/login` whose header names `/pay`.
   What an app sends over a WebSocket is a write. While any session targets a host, that
   holds in every session, each with its own `allow_writes`. An entry never matches a path with a `.` or `..` segment,
   encoded or not, nor a request whose `Host` names another host. There is no switch to turn the block off, and a
   blocked write is in the flow log as `blocked`.
   A rule that sends requests to another server (`forward.to`) needs an entry with that server's host written out,
   not a wildcard, for a write. Without one the write stops there with a 403.
   **Start the session before the app when you can.** Targeting a host closes existing unread tunnels to it.
   A request under way fails, but a write may already have reached the API and the app may send it again.
   A later 403 only describes that attempt. If no data has passed yet, the proxy decrypts the connection instead.
   A new connection can still carry writes unread if no session targets its host or the app connects to an IP address and its TLS hello names no target.
   Over HTTP/2 an app may send requests for several hosts on one connection, if they share an address and a certificate. Over WireGuard no two hosts share one, so a target's requests come on a connection of their own.
   That doesn't hold for an app that has its addresses from elsewhere (DNS over HTTPS, written into the app), nor for one that lets a server name further hosts for a connection (HTTP/2's ORIGIN frame; Firefox does).
   Over WireGuard, a target's plain `http` is closed (`refused`, with the reason), also when a later request on the same connection names it, and DNS gives phones no IPv6 addresses and
   no keys for Encrypted Client Hello, which would hide the name. An app that looks names up itself over HTTPS can still get
   such keys: its connections then show the provider's name, such as `cloudflare-ech.com`, and pass unread.
   However late a phone's first bytes come over WireGuard, none goes on before they are read for a target's name. Half a TLS hello
   or CONNECT is waited for, up to 30 s, and then closed (`refused`, with the reason).
   Only a session with nothing but a port of its own ends when idle, unless you set a limit: its port closes. Once any other has
   ended, its device's or browser's traffic goes on in `default`: stop the app, or turn the tunnel off, first.
   A browser sends a request again by itself when a used connection breaks (seen in Chromium). So `fail: { kind: reset }` with `times: 1` is used up
   without the page noticing, and if `allow_writes` lets the write through, **the second one is real**. Leave out `times` and remove the rule afterwards.
2. **No blind decryption.** Only `targets` are decrypted. Tunnels to other hosts go to public addresses only
   (never loopback, link-local or private ranges, nor a public address of this machine itself), and resolved addresses are re-checked
   to stop DNS rebinding.
   Any page open in a browser that goes through zesty-fault-proxy can read [zesty-fault-proxy's own answers](01-rules.md#respond--answer-locally-never-contact-the-backend), a rule's
   fixture and the session's name in a 403 included. Use a browser of its own for tests.
3. **Loopback-only control.** The control API binds to `127.0.0.1` and needs a bearer
   secret from a `0600` file. The proxy listener binds to loopback unless a LAN or WireGuard mode is chosen.
   `serve --bind 0.0.0.0` has no password: anybody on the network can send traffic through this machine, under its address. For phones, use WireGuard.
4. **Device changes are journaled.** Anything changed on a device (proxy setting, `adb reverse`, installed CA)
   is written to a journal before it happens. `zesty-fault-proxy restore` replays the journal after a crash.
5. **Redaction.** Flow logs keep method, host, path (as sent), status and outcome: never the query, header values
   or request bodies. Response bodies are only stored when capture is turned on for that session, with
   credentials, personal data and the session's own keys [masked by name](02-control-api.md#what-is-masked) (at capture and again when read or exported). Expectations are counted as each
   request is decided, so nothing they saw can be lost. For `wait`, a targeted session keeps its newest decrypted
   requests in memory (at most 10,000 and about 8 MB of raw request bytes, oldest dropped first; a body over 1 MB
   is kept without its body, and bodies stay text until a `wait` asks about them), and nothing is written out. Credential headers keep only that they were sent, never
   their value: any whose name contains `auth` (as in `Authorization`), `cookie`, `token`, `secret`, `password`, `passwd`,
   `passcode`, `pwd`, `otp`, `key`, `session`, `signature`, `credential`, `jwt`, `csrf` or `bearer`. It goes by name: a
   secret under any other name is kept. A `wait` can only ask that such a
   header was sent (`{ regex: ".+" }`); any other value or pattern on it is refused. A body check in a `wait`
   never matches a request whose body was too big to keep. A HAR is full local evidence (file mode `0600`); `har --share` writes
   one meant to leave the machine: id-like path segments as `{id}`, no bodies, marked `_shared` so clients refuse
   an older daemon's full HAR. Rule names, hosts and word-like path segments remain: review it before sending.
   Each request uses the session matched when it arrives, so a later request on the same connection can use a replacement session’s write grants.
   If the original session ends before the decision, a read goes through without rules and a write gets 403.
   The proxy checks writes again after a rule delay and once the upstream connection is ready, just before dispatch.
   If the session has ended or was reset, the proxy returns 403 without sending the write. It counts the orphan in
   `orphaned_flows` in `/v1/health`. A write already handed to the connection, such as one waiting for an
   HTTP/2 stream, can still go out after the session ends or is reset. The proxy finishes sending a body already in progress.
   A streamed flow still going when its session ends keeps the row the summary
   and HAR were built from (`throttled-pending`); its completion, with no session left, is counted there too.
6. **One CA per home folder**, stored there with `0600` permissions, never in a repository. Its SHA-256
   fingerprint is shown by `zesty-fault-proxy ca show` so trust can be checked on each device. Each new CA gets its own
   name, so on Android it gets its own user-CA file; `device attach --ca` refuses a file that already holds a
   different CA (one certificate with the same DER bytes; Android's own binary DER files are read too) instead of
   replacing it, and installs by hard link so a slot taken meanwhile is never overwritten. Each attached device has
   an owner record under `~/.local/state/fault-proxy/devices`: a second config home can't attach it until the
   first detaches, and attach, detach and restore hold a per-device lock there (per user). A journal entry for a
   device another home has attached since is stale: detach and restore drop it without touching the device. An
   unreadable journal stops attach, detach and restore instead of reading as "nothing to undo". A CA install is
   pending until its link into the slot is confirmed: a pending one, or a file that isn't provably ours, is left in
   place on undo, and `detach`/`restore` say so and exit 1 (`restore` 3 if anything could not be put back). shortcut: journals written before this (no
   `ca_placed` field) count as confirmed, as they did then; an install that crashed before its link under such a
   version can be removed by undo.

## Stages

1. **Spec** (this document set).
2. **MVP**: explicit mode, CA, rules (respond, delay, rewrite, block, connection faults), control API,
   **MCP server** (it is a thin layer over the same engine, and agents are first-class users), run summary,
   `adb` helpers, CLI.
3. **WireGuard mode** (after the [spike](05-wireguard-spike.md)).
4. Throttling, random faults with seeds, HTTP/2 and HTTP/3 specifics, HAR record/replay.
5. Adapters: npm package with a Mobilewright/Playwright fixture, Maestro snippets.
6. iOS Simulator: a scoped PAC (built: `simulator attach`), or Proxyman chaining.
7. **Agent skills** (built: `skills/zesty-fault-proxy/SKILL.md`): packaged instructions (Claude Code / Codex `SKILL.md`) that teach an agent the loop: start the
   daemon, one session per device, `fail`, drive the app, `wait_for_flow`, check the UI, `verify`, clean up.
