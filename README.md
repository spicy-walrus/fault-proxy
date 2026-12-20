# fault-proxy

A programmable HTTPS proxy for testing what apps do when the network misbehaves. Point a phone, emulator,
simulator or browser at it, then tell it — from a test, a Maestro flow, the command line or an AI agent —
which requests should fail, slow down, hang, reset or come back with a fixture.

> **Status: early.** Explicit-proxy and WireGuard modes, TLS interception, the rule engine, the control API, the
> CLI, the MCP server, sessions per device, `doctor`, the npm/Maestro adapters and an agent skill work.
> The spec lives in [`docs/spec/`](docs/spec/).

## Quick start

```sh
cargo build --release
./target/release/fault-proxy serve --rules examples/bills-error-then-recover.yaml   # proxy :8899, control :8790
./target/release/fault-proxy ca export ca.der        # install and trust this on the device or browser
curl -x http://127.0.0.1:8899 --cacert <(openssl x509 -inform der -in ca.der) https://api.example.com/...
./target/release/fault-proxy summary                 # what matched, what was served, what was forwarded
./target/release/fault-proxy doctor                  # when a device gets nothing: stale proxies, firewall, CA, peers
```

### Real phones (WireGuard)

```sh
fault-proxy wg peer add my-iphone --endpoint "$(ipconfig getifaddr en0)"   # prints a QR code for the WireGuard app
fault-proxy serve --wireguard --rules my-rules.yaml                         # UDP 51820 + the proxy and control API
```

On the phone: WireGuard app → add tunnel from the QR code → switch it on. Install the CA from
`http://10.66.0.1/ca.crt` (through the tunnel) and trust it. One peer per device. macOS asks once to allow
incoming connections for the binary.

### Several devices at once (sessions)

```sh
fault-proxy session new iphone --peer my-iphone --rules iphone-faults.yaml   # claims that peer's traffic
fault-proxy session new emu-1 --port 8901                                    # or a proxy port of its own
fault-proxy session new lab --source 192.168.1.40                            # or a source address
fault-proxy --session iphone summary                                         # or FAULT_PROXY_SESSION=iphone
fault-proxy session end iphone                                               # final summary; exit 1 if an expectation failed
```

Each session has its own rules, counters, expectations and flows. Traffic nobody claims goes to `default`.
Devices behind one address (emulators on one Mac, a cloud farm's tunnel) each get a port: point the emulator at it
(`emulator -http-proxy http://127.0.0.1:8901`, or `adb shell settings put global http_proxy 10.0.2.2:8901`).
Browsers sharing one proxy pick a session per request with an `X-Fault-Session: NAME` header (never forwarded).

### From tests (npm, Maestro)

[`adapters/npm`](adapters/npm/) is a zero-dependency TypeScript client and a Playwright-style fixture
(`test.extend(faultProxyFixtures)`): `faultSession` is the lane's session when the runner set `FAULT_PROXY_SESSION`,
otherwise a per-test session on its own port (point the browser context's proxy at `faultSession.proxy`). Not on npm
yet.

```ts
const s = await (await FaultProxy.connect()).createSession("bills-error", { port: 0 });
await s.arm({ match: { path: "/v2/bills" }, respond: { status: 503 }, limits: { times: 1 } });
await s.wait({ path: "/v2/bills" });
```

[`adapters/maestro/fault-proxy.js`](adapters/maestro/fault-proxy.js) is one `runScript` file for flows
(`ACTION: arm | wait | verify | disarm-all`); see [`example-flow.yaml`](adapters/maestro/example-flow.yaml).

### For AI agents (MCP and a skill)

[`skills/fault-proxy/SKILL.md`](skills/fault-proxy/SKILL.md) teaches an agent (Claude Code, Codex) the loop:
`doctor`, one session per device, arm one fault with `times: 1`, drive the app, `wait`, check the UI, `verify`,
clean up — plus routing per device kind and the safety rules. Copy the folder into your agent's skills directory.

With `fault-proxy serve` running, add the MCP server to your agent:

```json
{ "mcpServers": { "fault-proxy": { "command": "fault-proxy", "args": ["mcp"] } } }
```

25 tools so far: status, `doctor`, lint, sessions (`session_create`/`use`/`list`/`end`), arm/list/disarm rules,
scenarios, flows, `wait_for`, expectations and `verify`, CA info, and shortcuts (`fault_status`, `fault_delay`, `fault_connection`, `fault_flaky`, `mock_response`,
`rewrite_response`) that return exactly the rule they armed. Tools act on the connection's current session:
`fault-proxy mcp --session NAME` starts there, `session_create` switches to the new one. The full set is in [03 MCP](docs/spec/03-mcp.md).

The CA and the control secret live in `~/.config/fault-proxy/` (mode 0600; override with `FAULT_PROXY_HOME`).
Building needs `cmake` (for the aws-lc crypto backend).

## Why

Mocking at the network edge tests the real app build, unchanged. Existing tools are either built for people
(Proxyman, Charles) or general-purpose (mitmproxy). This one is built for automated tests:

- **Armed per test step** through a local API, not by restarting with new settings.
- **Connection-level faults**, not just status codes: resets, hangs, truncated bodies, slow drip, TLS failures.
- **One rule format** for Android, iOS, web and agents, with a JSON Schema and a linter.
- **Evidence by default**: every run writes a summary of what matched, what was served and what passed through.
- **Safe by default**: writes to the target host are blocked unless a rule allows them; other hosts pass through unread.

## How devices reach it

| Target | Route |
|---|---|
| Android emulator | Explicit proxy set over `adb`, or WireGuard |
| Real Android | `adb reverse` + device proxy, or WireGuard |
| Real iPhone | WireGuard (official app), or the Wi-Fi proxy |
| iOS Simulator | Proxyman's Network Extension with External Proxy chained into fault-proxy |
| Browsers (Playwright) | The browser's proxy setting |

## Spec

| Doc | What it covers |
|---|---|
| [00 Overview](docs/spec/00-overview.md) | Goals, non-goals, architecture, modes, safety |
| [01 Rules](docs/spec/01-rules.md) | Rule format: matching, actions, faults, limits, expectations ([schema](schema/rules.schema.json)) |
| [02 Control API](docs/spec/02-control-api.md) | Local HTTP API for tests and adapters |
| [03 MCP server](docs/spec/03-mcp.md) | Tools, resources and prompts for AI agents |
| [04 CLI](docs/spec/04-cli.md) | Commands |
| [05 WireGuard spike](docs/spec/05-wireguard-spike.md) | Plan for the real-device capture spike |
| [06 Contract tests](docs/spec/06-contract-tests.md) | Behaviour every build must keep |
| [Verification](docs/verification.md) | What has been checked on real phones |

Decisions are recorded in [`docs/decisions/`](docs/decisions/).

Check the schema against the examples: `uvx --with jsonschema --with pyyaml python scripts/check_schema.py`.

## Built on

[Rama](https://ramaproxy.org) (proxy, TLS interception, HTTP/1.1, HTTP/2, HTTP/3), [rmcp](https://docs.rs/rmcp)
(MCP server), and a userspace WireGuard stack (see the spike).

## Security

See [SECURITY.md](SECURITY.md). Never commit a CA key, a control secret or a WireGuard config; the ignore files
block the usual names.

## Licence

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. Contributions are
accepted under the same terms.
