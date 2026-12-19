# fault-proxy

A programmable HTTPS proxy for testing what apps do when the network misbehaves. Point a phone, emulator,
simulator or browser at it, then tell it — from a test, a Maestro flow, the command line or an AI agent —
which requests should fail, slow down, hang, reset or come back with a fixture.

> **Status: stage 1 — specification only.** No code yet. The spec lives in [`docs/spec/`](docs/spec/).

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
