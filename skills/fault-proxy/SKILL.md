---
name: fault-proxy
description: Make chosen HTTPS requests from a phone, emulator, simulator, browser or cloud device fail, slow down, hang, reset or return fixtures, to test an app's error and recovery states, using fault-proxy (CLI, MCP server or the npm/Maestro adapters). Use when asked to test what an app does when the API is down, slow, flaky or returns something odd; to mock or rewrite an endpoint on a real device; to run several devices with different faults at once; or when a device behind fault-proxy gets no traffic. Not for load testing or for capturing other people's traffic.
---

# fault-proxy

A local HTTPS proxy with a rule engine. Devices reach it as an HTTP proxy or over WireGuard; it decrypts only the
**target** hosts (its own CA, trusted on the device) and tunnels everything else untouched. Rules decide what a
matching request gets. Everything is scoped to a **session**: one per device or test.

## The loop

1. **Check first**: `fault-proxy doctor` (MCP: `doctor`). Fix every `FAIL` before driving a device — a stale
   Wi-Fi proxy, a firewall block or a moved Mac IP all look like "the app is broken" otherwise.
2. **One session per device** (below). Never arm faults in `default` when more than one device is attached.
3. **Arm the smallest fault**: one rule with an `id`, `limits: { times: 1 }`, matching one method and path on one
   host. Not sure it will match? `rules_explain` (CLI `rules explain`) says which rule would handle a request.
   For one the app already made: `fault-proxy rules explain --flow ID` (nothing is sent or counted).
4. **Drive the app** to the screen that makes the call.
5. **Prove the fault was served** before looking at the UI: `wait_for_flow` with that rule's `rule` id and the
   `status` it answers (CLI `wait-flow --rule ID --status 503`, npm `waitForFlow`). A plain `wait_for` only proves
   a request arrived: it may have been forwarded after the rule ran out, or hit a different rule. For a `hang`, or a delay
   longer than the app waits, ask for `outcome: abandoned`: the app gave up, and `duration_ms` says after how long.
6. **Check the UI**, then the recovery: with `times: 1` the retry is forwarded. Take a mark right before the retry
   (`flow_mark`; CLI `mark`; npm `mark()`), then `wait_for_flow` with `after` that mark, the host, method and path,
   `outcome: forwarded` and `status: 200`: only a request started after the mark counts (a background refresh
   already in flight can't, however late it finishes). It proves a matching request started after the mark, not
   that the tap sent it (a refresh starting between mark and tap would count too), so take the mark as close to the
   tap as you can, and check the app shows its recovered state, not only that the error went away.
7. **`verify`**, then **clean up**: `session end` (or `rule_disarm` the rule you armed), and switch device tunnels
   or proxies back off. A `verify` with no expectations proves nothing (`passed` is null), nor does a `count: 0` when `requests` is 0: add one (`expect_add`) for what the test
   claims, such as "the bills call was made twice".

A fault whose rule id never shows up in a served flow did not happen: say so rather than reporting the UI result.

## Routing a device into its own session

| Device | How it reaches fault-proxy | Session |
|---|---|---|
| Real phone (any app, ignores proxies too) | WireGuard: `fault-proxy wg peer add NAME --endpoint <mac-ip>`, import on the phone, `serve --wireguard` | `session new S --peer NAME` |
| Android emulator or USB phone | `fault-proxy device attach SERIAL --session S [--ca]` (journaled; `device detach` before ending the session) | `session new S --port 0` |
| Browser (Playwright) | context `proxy: { server: session.proxy }` | `createSession(S, { port: 0 })` |
| BrowserStack App Automate | one BrowserStack Local per lane: `--force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port <port>`, CA via `customCertificates` | `session new S --port <port>` |
| Machine on the LAN | its proxy set to `<mac-ip>:8899`, with the daemon started as `serve --bind 0.0.0.0` (it listens on loopback otherwise) | `session new S --source <ip>` |
| iOS Simulator | shares the Mac's network, one at a time: `fault-proxy --session S simulator attach` (changes a Mac setting: ask first; `simulator detach` after stopping the app), or Proxyman's External Proxy | `session new S --port 0` |

The device must trust the fault-proxy CA (through the proxy: `http://fault-proxy.test/`; over WireGuard,
`http://10.66.0.1/ca.crt`; as a file: `fault-proxy ca export ca.der`, or `--pem` for curl/Node/Python).
**Installing a root CA on someone's device is their decision** — ask; never do it on a personal phone unprompted.

**Simulator:** Safari, and perhaps web views in apps, can skip the route over HTTP/3 without a word: heed the warnings of `simulator attach`, and see one
of the app's requests in `flows` first. If the daemon dies while attached, macOS sends the target hosts straight to the real API, past the faults
and the write block. Stop the app then, and trust no result without a `wait_for_flow`.

## Rules (YAML or JSON; first match wins; one rule armed alone goes first, a document's rules go after those already armed)

```yaml
version: 1
targets: [api.example.com]            # only these hosts are decrypted; everything else is tunnelled
rules:
  - id: bills-down
    match: { host: api.example.com, method: GET, path: /v2/bills }   # "{id}" = one segment, ** = rest (at end)
    respond: { status: 503, body: { error: maintenance } }            # answer locally
    limits: { times: 1 }
expect:
  - name: bills requested twice (the fault, then the retry)
    match: { path: /v2/bills }
    count: 2
```

Actions (exactly one per rule): `respond` (status, body / body_text / body_file, `sequence` of answers),
`forward` (`delay_ms`, `response_delay_ms`, `rewrite: { status, merge, set, headers }`, `to: http://localhost:3000` for another
server: its flows read `rerouted`, and a write needs an `allow_writes` entry with that `host`), `fail` (`kind: reset |
close | hang | truncate | slow_body | malformed`; `tls_alert`, `h2_rst_stream` and `dns_fail` close the connection
for now), `throttle` (`latency_ms`, `up_kbps`, `down_kbps`), `block`, `pass`. Limits:
`times`, `after`, `probability` (seeded, reproducible), `window_ms`. Always `fault-proxy lint FILE` before arming.

To mock with real data, create the session with `capture_bodies` (redacted JSON copies only), drive the app once,
then `fixture_from_flow` (MCP) or `fault-proxy fixture from-flow ID --out f.json` gives a ready `respond` rule. To change one real answer once, edit that file and run `fault-proxy change ID --body f.json`: values it
masks stay real. `fault-proxy capture on` starts keeping answers in a running session. In a session others use too, add `--id NAME`: nobody's change then replaces yours.

MCP shortcuts arm one rule and return exactly what they armed: `fault_status`, `fault_delay`, `fault_connection`,
`fault_flaky`, `mock_response`, `rewrite_response`. Each returns an `id` for `rule_disarm`.

## Safety

- **Start the session before the app when you can.** Targeting a host closes its unread tunnels. A request
  under way fails, but a write may already have reached the API and the app may send it again.
- Decrypted writes get 403 unless their session answers locally or grants `allow_writes`. On shared test
  accounts target the host and use `respond` to answer locally. Neither `forward` nor `throttle` grants permission.
- Arming a document into a running session doesn't change its `targets` or `allow_writes`: read the `warnings`
  it returns, and create the session with the document when you need them.
- Keep `targets` to the hosts under test. Never add identity providers, payment or third-party hosts to make a
  test pass.
- The control secret (`~/.config/fault-proxy/control-secret`) and the CA key are credentials: never print, commit
  or pass them on a command line others can see (Maestro: `export MAESTRO_FAULT_PROXY_SECRET`, not `-e`). Flows
  never hold bodies or header values; keep it that way. A HAR to share: `har_export` with `share: true`, and look
  at it first (names and hosts remain).
- Two parallel lanes must never sign in as the same test account.

## When nothing arrives

Run `doctor`. Then: is the device's proxy/tunnel actually on? Is the host in `targets` (else it is only tunnelled
— `flows` shows `tunnelled`)? Did the request land in another session (`session list`, `--session S flows`)? A
TLS failure right after arming means the device doesn't trust the CA. An app that ignores the system proxy needs
WireGuard.
