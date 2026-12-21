# zesty-fault-proxy

A programmable HTTPS proxy for testing what apps do when the network misbehaves. Point a phone, emulator, browser
or cloud device at it, then tell it — from a test, a Maestro flow, the command line or an AI agent — which requests
should fail, slow down, hang, reset or come back with a fixture. The binary is `fault-proxy`.

> **Status: early, working.** Every stage of the [spec](docs/spec/) has a first version and has run on real devices
> ([verification](docs/verification.md)): two phones at once over WireGuard, two emulators on one Mac, and two
> BrowserStack App Automate lanes in parallel.

## Install

Download a binary for macOS (Apple silicon) or Linux (x86_64) from
[Releases](https://github.com/spicy-walrus/zesty-fault-proxy/releases) (each with a `.sha256`), or build it:

```sh
cargo install --git https://github.com/spicy-walrus/zesty-fault-proxy fault-proxy   # needs cmake (aws-lc)
```

## Quick start

```sh
fault-proxy serve --rules examples/bills-error-then-recover.yaml   # proxy :8899, control API :8790 (loopback)
fault-proxy ca export ca.der                                       # install and trust this on the device
fault-proxy doctor                                                 # stale proxies, firewall, CA, peers
fault-proxy summary                                                # what matched, was served, was forwarded
```

Rules are YAML or JSON ([format](docs/spec/01-rules.md), [schema](schema/rules.schema.json),
[examples](examples/)): match a host, method and path, then `respond`, `forward` (delay, rewrite), `fail` (reset,
close, hang, truncate, slow body, malformed, TLS alert), `throttle`, `block` or `pass`, with limits such as
`times: 1`. Only `targets` hosts are decrypted; everything else is tunnelled unread. `fault-proxy lint FILE`
checks a file; `arm`, `disarm`, `wait`, `flows` and `verify` work on a running daemon.

To mock with real data: `session new S --capture-bodies` keeps *redacted* copies of forwarded JSON responses
(passwords, tokens, emails, phones and similar keys replaced; 256 KB, last 50), then
`fault-proxy --session S fixture from-flow ID --out bills.json` writes the fixture and prints a `respond` rule for it.

## Devices and sessions

Each device or test gets a **session** with its own rules, counters, expectations and flows. Traffic no session
claims goes to `default`.

| Device | Route | Session |
|---|---|---|
| Real phone, any app | WireGuard: `fault-proxy wg peer add NAME --endpoint <mac-ip>`, import the QR or `.conf`, `serve --wireguard`; CA from `http://10.66.0.1/ca.crt` | `session new S --peer NAME` |
| Android emulator or USB phone | `fault-proxy device attach SERIAL --session S [--ca]` (emulators via `10.0.2.2`, USB phones via `adb reverse`; journaled, undo with `device detach` or `restore`) | `session new S --port 0` |
| Browser (Playwright) | the context's proxy set to the session's port | `--port 0` (any free port) |
| BrowserStack App Automate | one BrowserStack Local per lane with `--force-local --force-proxy` to the session's port; CA via `customCertificates` | `--port <port>` |
| Machine on the LAN | its proxy set to `<mac-ip>:8899` (`serve --bind 0.0.0.0`) | `--source <ip>` |
| iOS Simulator | shares the Mac's network: one per Mac (Proxyman External Proxy into fault-proxy) | `default` or a port |

```sh
fault-proxy session new iphone --peer iphone --rules iphone-faults.yaml
fault-proxy --session iphone summary          # or FAULT_PROXY_SESSION=iphone
fault-proxy session end iphone                # final summary; exits 1 if an expectation failed
```

Browsers sharing one port can also pick a session per request with an `X-Fault-Session: NAME` header, removed
before forwarding.

To watch a run in another proxy's window (Proxyman, Charles, mitmproxy), start `serve --upstream-proxy
127.0.0.1:9090 --upstream-ca that-proxys-ca.pem`: fault-proxy still answers its rules locally and sends
everything else on through it. For evidence, `fault-proxy har --out run.har` writes the session's flows as a
HAR file any viewer opens (or `session end S --har run.har` on the way out); `flows` takes `--path`,
`--method`, `--status`, `--rule` and `--since` filters. A device with its proxy set to fault-proxy gets the CA
from `http://fault-proxy.test/`; [making an app testable](docs/testable-apps.md) covers the app side. To stop
an app's cache hiding requests from the rules, give the session its targets and `--no-cache`
(`session new S --port 0 --rules faults.yaml --no-cache`), route the app to its port, and start the app with an
empty cache. `session end S --har` gets the HAR in the same step that ends the session, from the same flows as the
final summary (the HAR leaves out tunnelled and refused connections, which have no request to show, and keeps
the newest 10,000).

## From tests

- **TypeScript** — [`adapters/npm`](adapters/npm/): a zero-dependency client and a Playwright-style fixture
  (`test.extend(faultProxyFixtures)`) whose `faultSession` is the runner's lane (`FAULT_PROXY_SESSION`) or a
  per-test session on its own port. Not published to npm yet.

  ```ts
  const s = await (await FaultProxy.connect()).createSession("bills-error", { port: 0 });
  await s.arm({ match: { path: "/v2/bills" }, respond: { status: 503 }, limits: { times: 1 } });
  await s.wait({ path: "/v2/bills" });
  ```

- **Maestro** — [`adapters/maestro/fault-proxy.js`](adapters/maestro/fault-proxy.js), one `runScript` file
  (`ACTION: arm | wait | verify | disarm-all`); see [`example-flow.yaml`](adapters/maestro/example-flow.yaml).
- **Anything else** — the [control API](docs/spec/02-control-api.md): HTTP on loopback with a bearer secret.

## For AI agents

- **MCP server**: `{ "mcpServers": { "fault-proxy": { "command": "fault-proxy", "args": ["mcp"] } } }` with the
  daemon running. 26 tools: `doctor`, status, sessions, rules, scenarios, flows, `wait_for`, expectations and
  `verify`, CA info, and shortcuts (`fault_status`, `fault_delay`, `fault_connection`, `fault_flaky`,
  `mock_response`, `rewrite_response`) that return exactly the rule they armed, and `fixture_from_flow`. Each connection works in its own
  current session ([details](docs/spec/03-mcp.md)).
- **Skill**: [`skills/fault-proxy/SKILL.md`](skills/fault-proxy/SKILL.md) teaches the loop — `doctor`, one session
  per device, arm one fault with `times: 1`, drive the app, `wait`, check the UI, `verify`, clean up — and the
  safety rules. Copy the folder into your agent's skills directory.

## Safety

- Writes (anything but GET, HEAD, OPTIONS) to target hosts are **blocked** unless a rule answers them locally or
  `allow_writes` lets them through, so a fault test can't change real data on a shared test account. A rule that
  would send the write on (`forward`, `throttle`, `pass`) does not override the block.
- The control API listens on loopback only and needs the bearer secret. The CA key, the secret and WireGuard keys
  live in `~/.config/fault-proxy/` (mode 0600; `FAULT_PROXY_HOME` overrides). Never commit them.
- Flows record host, method, path (as sent: an id in a path stays), status and outcome; never the query, header
  values or request bodies. With capture on, a response body keeps everything except keys on the redaction list,
  so check a HAR before sharing it. Evidence files (`har`, `session end --har`) are written owner-only (0600).
- For `wait` and `verify`, each targeted session keeps its newest 10,000 decrypted requests in memory (with
  headers, query and JSON body). They are never written to disk or returned by the API, and go when the session
  ends.
- Installing the CA on a device is that device owner's decision. See [SECURITY.md](SECURITY.md).

## Docs

Formatting is not enforced (no `cargo fmt --check` in CI); `cargo clippy -- -D warnings` is.

[Spec](docs/spec/) (overview, rules, control API, MCP, CLI, contract tests) · [Decisions](docs/decisions/) ·
[Verification on real devices](docs/verification.md). Built on [Rama](https://ramaproxy.org) (proxy and TLS
interception), [rmcp](https://docs.rs/rmcp) (MCP) and boringtun + ipstack (userspace WireGuard).

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Contributions are
accepted under the same terms.
