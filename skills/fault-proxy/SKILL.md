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
3. **Arm the smallest fault**: one rule, `limits: { times: 1 }`, matching one method and path on one host.
4. **Drive the app** to the screen that makes the call.
5. **`wait`** for the request (CLI `wait --path`, MCP `wait_for`, npm `session.wait`) before looking at the UI —
   it proves the fault was actually served, so a passing UI check isn't a coincidence.
6. **Check the UI**, then the recovery: with `times: 1` the retry is forwarded, so "fails once, then recovers"
   needs no disarm.
7. **`verify`** expectations, read `summary` (hits per rule, outcomes), then **clean up**: `session end` (or
   `disarm --all` / `rule_disarm_all`), and switch device tunnels or proxies back off.

A fault that never shows up in `summary`'s `by_rule` did not happen: say so rather than reporting the UI result.

## Routing a device into its own session

| Device | How it reaches fault-proxy | Session |
|---|---|---|
| Real phone (any app, ignores proxies too) | WireGuard: `fault-proxy wg peer add NAME --endpoint <mac-ip>`, import on the phone, `serve --wireguard` | `session new S --peer NAME` |
| Android emulator | `adb -s <serial> shell settings put global http_proxy 10.0.2.2:<port>` | `session new S --port <port>` |
| Browser (Playwright) | context `proxy: { server: session.proxy }` | `createSession(S, { port: 0 })` |
| BrowserStack App Automate | one BrowserStack Local per lane: `--force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port <port>`, CA via `customCertificates` | `session new S --port <port>` |
| Machine on the LAN | its proxy set to `<mac-ip>:8899` | `session new S --source <ip>` |
| iOS Simulator | shares the Mac's network: one at a time per Mac | `default`, or a port via Proxyman External Proxy |

The device must trust the fault-proxy CA (`fault-proxy ca export ca.der`; over WireGuard, `http://10.66.0.1/ca.crt`).
**Installing a root CA on someone's device is their decision** — ask; never do it on a personal phone unprompted.

## Rules (YAML or JSON; first match wins; API-armed rules go first)

```yaml
version: 1
targets: [api.example.com]            # only these hosts are decrypted; everything else is tunnelled
rules:
  - id: bills-down
    match: { host: api.example.com, method: GET, path: /v2/bills }   # "{id}" = one segment, ** = rest (at end)
    respond: { status: 503, body: { error: maintenance } }            # answer locally
    limits: { times: 1 }
expect:
  - name: bills requested once
    match: { path: /v2/bills }
    count: 1
```

Actions (exactly one per rule): `respond` (status, body / body_text / body_file, `sequence` of answers),
`forward` (`delay_ms`, `response_delay_ms`, `rewrite: { status, merge, set, headers }`), `fail` (`kind: reset |
close | hang | truncate | slow_body | malformed | tls_alert | dns_fail`), `throttle`, `block`, `pass`. Limits:
`times`, `after`, `probability` (seeded, reproducible), `window_ms`. Always `fault-proxy lint FILE` before arming.

To mock with real data, create the session with `capture_bodies` (redacted JSON copies only), drive the app once,
then `fixture_from_flow` (MCP) or `fault-proxy fixture from-flow ID --out f.json` gives a ready `respond` rule.

MCP shortcuts arm one rule and return exactly what they armed: `fault_status`, `fault_delay`, `fault_connection`,
`fault_flaky`, `mock_response`, `rewrite_response`. Each returns an `id` for `rule_disarm`.

## Safety

- **Writes to target hosts are blocked** (403 from fault-proxy) unless a rule answers them. Keep it that way on
  shared test accounts: a fault test must not change real data. Answer a write with `respond` instead.
- Keep `targets` to the hosts under test. Never add identity providers, payment or third-party hosts to make a
  test pass.
- The control secret (`~/.config/fault-proxy/control-secret`) and the CA key are credentials: never print, commit
  or pass them on a command line others can see. Flows never hold bodies or header values; keep it that way.
- Two parallel lanes must never sign in as the same test account.

## When nothing arrives

Run `doctor`. Then: is the device's proxy/tunnel actually on? Is the host in `targets` (else it is only tunnelled
— `flows` shows `tunnelled`)? Did the request land in another session (`session list`, `--session S flows`)? A
TLS failure right after arming means the device doesn't trust the CA. An app that ignores the system proxy needs
WireGuard.
