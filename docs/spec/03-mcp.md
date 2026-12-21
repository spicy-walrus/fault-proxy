# 03 · MCP server

AI agents are first-class users. The MCP server exposes everything the control API can do, plus shortcuts
that turn common intentions ("make the bills call fail once") into correct rules, and read tools that let an
agent learn an app's traffic before it writes rules.

Built with [rmcp](https://docs.rs/rmcp) (`#[tool_router]`, `#[tool]` with annotations, structured output).

## Transports

| Transport | Command | Notes |
|---|---|---|
| stdio | `fault-proxy mcp` | Connects to the running daemon (start it first: `fault-proxy serve`). Reads the control secret itself |
| Streamable HTTP | `http://127.0.0.1:8790/mcp` | Same port as the control API, same bearer secret |

Client config example (Claude Code / Codex):

```json
{ "mcpServers": { "fault-proxy": { "command": "fault-proxy", "args": ["mcp"] } } }
```

## Conventions

- **Names** are `snake_case`, grouped by prefix. Every tool returns `structuredContent` plus a one-line text
  summary, so agents that read only text still get the gist.
- **Annotations**: `read_only_hint` on every read; `destructive_hint` on tools that change devices, allow real
  writes, or undo state; `idempotent_hint` where repeating is harmless; `open_world_hint: false` throughout
  (the server only touches the local machine and attached devices).
- **Undo**: every mutating tool returns what undoes it (`rule_id`, `journal_id`, `peer`).
- **Paging and size caps**: list tools take `limit` (default 50, max 500) and `cursor`. Text fields are
  truncated at 4 KB with a `truncated: true` flag.
- **Redaction**: outputs never contain the control secret, the CA private key, `Authorization`/`Cookie`
  values, or keys on the redaction list. Response bodies only appear when the session captures bodies, through
  `fixture_from_flow` and `har_export` (planned: `include_body` on `flow_get`).
- **Current session**: each MCP connection (one agent) has one; every tool acts on it. It starts as `--session`,
  `FAULT_PROXY_SESSION` or `default`; `session_create` and `session_use` change it.

## Tools

### Status and setup

| Tool | Hints | Purpose |
|---|---|---|
| `status` | read-only | Version, listening modes and ports, targets, CA fingerprint, sessions with counters |
| `doctor` | read-only | Every check from `fault-proxy doctor`, each with `ok`, `detail` and a `fix` hint |
| `listen` | — | Start or stop a mode: `{mode: explicit\|wireguard\|reverse, port?, bind?, upstream_proxy?}` |
| `targets_set` | idempotent | Replace the decrypted host list. Hosts on the policy deny list are refused |
| `targets_add` / `targets_remove` | idempotent | Edit the list |

### Sessions

| Tool | Hints | Purpose |
|---|---|---|
| `session_create` | — | `{name, wireguard_peer?, source?, document?, use?: true}`; switches to it unless `use: false` |
| `session_use` | idempotent | Make every other tool act on this session |
| `session_list` | read-only | Sessions with rule and flow counts, and which one this connection uses |
| `session_summary` | read-only | Counts per rule and outcome, expectation results, blocked writes |
| `session_reset` | idempotent | Clear counters and flows, keep rules |
| `session_end` | destructive | Disarm everything in it and return the final summary; `har_path` (+ `har_share`) also writes its HAR to a new file, and a failed write keeps the summary with `har_error` |

### Rules and scenarios

| Tool | Hints | Purpose |
|---|---|---|
| `rule_arm` | — | Arm a full rule ([01 Rules](01-rules.md)); `position: first\|last` |
| `rule_list` | read-only | Armed rules with hits and remaining limits |
| `rule_disarm` | idempotent | By `rule_id` |
| `rule_disarm_all` | destructive, idempotent | Every rule in the session |
| `scenario_list` | read-only | Scenarios found in the configured folders, with descriptions |
| `scenario_arm` | — | Arm a scenario by name or path |
| `rules_lint` | read-only | Validate a rules document; returns schema errors and overlap warnings |
| `rules_explain` | read-only | For a sample request `{method, url, headers?}`, say which rule would match and why the others did not |

### Fault shortcuts

Each builds a rule, arms it, and returns the rule so the agent can see exactly what was armed.
All take `match` (at least `path` or `path_regex`) and optional `limits`.

| Tool | Purpose |
|---|---|
| `fault_status` | Answer with a status code and optional body: `{status, body?}` |
| `fault_delay` | Hold the request or response: `{ms, phase: request\|response}` |
| `fault_connection` | `{kind: reset\|close\|hang\|truncate\|slow_body\|malformed\|tls_alert\|h2_rst_stream, ...}` |
| `fault_offline` | Every request to the targets (or given hosts) resets — the app sees no network |
| `fault_flaky` | Random failures with a seed: `{probability, kind\|status, seed?}` |
| `throttle` | Network profile: `{profile: 3g\|edge\|slow_wifi\|lossy\|custom, ...}` |
| `mock_response` | Local answer from JSON or a fixture file, optionally a `sequence` |
| `rewrite_response` | Forward, then merge-patch or set JSON Pointer values in the real response |
| `allow_write` | destructive — let one method+path reach the real backend for this session (refused if the policy forbids) |

### Traffic

| Tool | Hints | Purpose |
|---|---|---|
| `flows_list` | read-only | Filter by host, path, method, status, outcome, rule, since; with `since`, the oldest page after it |
| `flow_get` | read-only | One flow and a cURL command for its method and URL (no headers, body or query are kept). Planned: `include_body` |
| `traffic_summary` | read-only | Top endpoints, status mix, errors, slowest calls, for a time window |
| `endpoints_discover` | read-only | Distinct `method + path template` seen (ids collapsed to `{id}`), with counts, statuses and a structure-only body shape — the starting point for writing rules |
| `har_export` | writes a new file | Write a redacted HAR to a new local file (an existing one is refused); `share: true` for a share-safe one (refused if the daemon ignored it); returns the path and entry count. Shared or not, review a HAR before it leaves the machine: names and hosts remain |

### Synchronising and asserting

| Tool | Hints | Purpose |
|---|---|---|
| `wait_for` | read-only | Block until `count` requests match, or time out (max 120 s). Sends MCP progress notifications |
| `expect_add` | — | Add expectations ([01 Rules](01-rules.md#expectations)) |
| `verify` | read-only | Check expectations now; counts and pass/fail only |
| `assert_no_unexpected_errors` | read-only | Fail if any forwarded call returned 5xx or failed, other than flows served by fault rules |

### Recording and fixtures

| Tool | Hints | Purpose |
|---|---|---|
| `record_start` / `record_stop` | — | Capture bodies of matching flows to a local folder |
| `fixture_from_flow` | — | Make a `respond` rule and fixture file from a captured flow, redaction applied |
| `fixture_shape` | read-only | Keys and types of a captured body, no values |
| `har_replay` | — | Arm `respond` rules from a HAR file (each entry once, or as sequences) |

### Devices and certificates

| Tool | Hints | Purpose |
|---|---|---|
| `devices_list` | read-only | adb devices, booted simulators, WireGuard peers; proxy, CA and tunnel state for each |
| `device_attach` | destructive | Route a device (`adb-proxy`, `adb-reverse`, `wireguard`, `simctl-ca`); journaled; refused for real devices unless policy allows |
| `device_detach` | destructive | Undo, read back, report anything left behind |
| `restore` | destructive | Replay the whole journal (after a crash or an interrupted run) |
| `ca_info` | read-only | Fingerprint and public certificate path |
| `ca_install` | destructive | Emulator (`adb root`) or simulator (`simctl keychain`) only; for real devices returns the manual steps |
| `wireguard_peer_create` | — | Client config text plus a QR code as image content |
| `wireguard_peer_revoke` | destructive | Remove a peer |
| `proxyman_chain_settings` | read-only | The exact External Proxy values (host, port, include hosts) for the iOS Simulator lane. fault-proxy never changes Proxyman itself; an agent with the Proxyman MCP applies them |

## Resources

| URI | Content |
|---|---|
| `fault-proxy://state` | Same as `status` (subscribable) |
| `fault-proxy://schema/rules` | The rules JSON Schema |
| `fault-proxy://docs/rules` | The rules reference (this spec's 01) |
| `fault-proxy://scenarios/{name}` | A scenario file |
| `fault-proxy://sessions/{id}/summary` | Session summary (subscribable: updates as flows arrive) |
| `fault-proxy://sessions/{id}/flows/{flow}` | One flow, redacted |
| `fault-proxy://ca/cert.pem` | Public CA certificate |

## Prompts

| Prompt | Arguments | Guides the agent to |
|---|---|---|
| `test_error_state` | `endpoint, failure, expected_ui` | Arm one fault with `times: 1`, drive the app, `wait_for` the call, check the UI, `verify`, disarm |
| `explore_app_traffic` | `duration_s` | Capture while the app is driven, then `endpoints_discover` and propose a scenario file |
| `chaos_run` | `seed, probability, duration_s` | `fault_flaky` on all GET endpoints, drive the app, report crashes and stuck screens with the seed to reproduce |
| `triage_red_run` | `session` | Read the summary; decide whether the proxy, the rules, the device route or the app caused the failure |
| `make_fixture` | `endpoint` | Record one real response, make a fixture with redaction, arm it, confirm it is served |

## Agent policy

`~/.config/fault-proxy/agent-policy.yaml` is enforced by the server for MCP calls (the CLI and API ignore it
unless `--policy` is given):

```yaml
deny_targets: [login.example.com]   # never decrypt these (e.g. sign-in hosts)
allow_writes: never                 # never | ask | always
real_devices: read-only             # read-only | attach
max_probability: 0.5
max_wait_ms: 120000
```

When a call needs a human decision (`allow_writes: ask`), the server uses MCP elicitation where the client
supports it, and refuses otherwise.

Every MCP tool call is appended to `~/.local/state/fault-proxy/audit.jsonl` (tool, arguments with values
redacted, result status, time).
