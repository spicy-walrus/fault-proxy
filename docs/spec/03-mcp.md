# 03 · MCP server

AI agents are first-class users. The MCP server exposes everything the control API can do, plus shortcuts
that turn common intentions ("make the bills call fail once") into correct rules, and read tools that let an
agent learn an app's traffic before it writes rules.

Built with [rmcp](https://docs.rs/rmcp) (`#[tool_router]`, `#[tool]` with annotations, structured output).

## Transports

| Transport | Command | Notes |
|---|---|---|
| stdio | `fault-proxy mcp` | Connects to the running daemon (start it first: `fault-proxy serve`). Reads the control secret itself |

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
- **Undo**: rule tools return the rule `id`, for `rule_disarm`.
- **Paging**: `flows_list` takes `limit` (default 50, max 1000) and `since` (a flow id) to page.
- **Redaction**: outputs never contain the control secret or the CA private key. Arming returns a summary of the
  rule (match host, method and path; header and query names; the action and its status; limits), never header
  values or bodies, and an error returns the daemon's reason without the rule. Response bodies only appear when the session captures bodies, through
  `fixture_from_flow` and `har_export` (planned: `include_body` on `flow_get`).
- **Current session**: each MCP connection (one agent) has one; every tool acts on it. It starts as `--session`,
  `FAULT_PROXY_SESSION` or `default`; `session_create` and `session_use` change it.

## Tools

### Status and setup

| Tool | Hints | Purpose |
|---|---|---|
| `status` | read-only | The daemon's health (version, proxy address, CA fingerprint, sessions) and this session's summary |
| `doctor` | read-only | Every check from `fault-proxy doctor`, each with its `status`, the `problem`, the evidence (`detail`) and a `fix` hint |

### Sessions

| Tool | Hints | Purpose |
|---|---|---|
| `session_create` | — | `{name, wireguard_peer?, source?, document?, use?: true}`; switches to it unless `use: false` |
| `session_use` | idempotent | Make every other tool act on this session |
| `session_list` | read-only | Sessions with rule and flow counts, and which one this connection uses |
| `session_summary` | read-only | Counts per rule and outcome, expectation results, blocked writes |
| `session_reset` | idempotent | Clear counters and flows, keep rules |
| `session_end` | destructive | Disarm everything in it and return the final summary; `har_path` (+ `har_share`) also writes its HAR to a new file, and a failed write keeps the summary with `har_error`. It can't end a session that records a [saved run](02-control-api.md#saved-runs): use the CLI |

### Rules and scenarios

| Tool | Hints | Purpose |
|---|---|---|
| `rule_arm` | — | Arm a full rule ([01 Rules](01-rules.md)); `position: first\|last` |
| `rule_list` | read-only | Armed rules with hits and remaining limits. Not the rule itself: its fixtures can be large or private, and don't belong in an agent's context. The [control API](02-control-api.md#reading-a-rule-back) returns it |
| `rule_disarm` | idempotent | By `id` |
| `rule_disarm_all` | destructive, idempotent | Every rule in the session |
| `scenario_arm` | — | Arm a rules document given as text `{document}` → the armed ids and `warnings` (what it won't do in this running session) |
| `rules_lint` | read-only | Validate a rules document given as text: its problems, or valid with rule and expectation counts |
| `rules_explain` | read-only | Offline, for `{document, method, url, headers?, body?}`: which rule would handle it, and why the others don't (the failing part of each match, the write policy, whether the host is decrypted). |

### Fault shortcuts

Each builds a rule, arms it, and returns its `id` and a summary of what was armed. All take `path` (`{id}` for one
segment, a trailing `**`), and optionally `method`, `host` and `times`; probabilities use the session's seed.

| Tool | Purpose |
|---|---|
| `fault_status` | Answer with a status code and optional body: `{status, body?}` |
| `fault_delay` | Hold the request or response: `{ms, phase: request\|response}` |
| `fault_connection` | `{kind: reset\|close\|hang\|truncate\|slow_body\|malformed\|tls_alert\|h2_rst_stream, ...}` |
| `fault_flaky` | Random failures, reproducible with the session's seed: `{probability, kind\|status}` |
| `mock_response` | Local answer from JSON: `{status?, body?, sequence?}` |
| `rewrite_response` | Forward, then merge-patch or set JSON Pointer values in the real response |

### Traffic

| Tool | Hints | Purpose |
|---|---|---|
| `flows_list` | read-only | Filter by host, path, method, status, outcome, rule, since; `limit` 50 by default (max 1000); with `since`, the oldest page after it |
| `flow_get` | read-only | One flow and a cURL command for its method and URL (no headers, body or query are kept). Planned: `include_body` |
| `har_export` | writes a new file | Write a redacted HAR to a new local file (an existing one is refused); `share: true` for a share-safe one (refused if the daemon ignored it); returns the path and entry count. Shared or not, review a HAR before it leaves the machine: names and hosts remain |

### Synchronising and asserting

| Tool | Hints | Purpose |
|---|---|---|
| `flow_mark` | read-only | A mark in the session's time: take it right before an action, then pass it as `after` to `wait_for_flow` |
| `wait_for_flow` | read-only | Block until flows with a final outcome match `{rule?, host?, status?, outcome?, path?, method?, since?, after?, count?, timeout_ms?}` (`after`: only requests started after a `flow_mark`): the fault was served by that rule, or the retry forwarded. Counts from the last arm or reset. Prefer it to `wait_for` before describing the UI |
| `wait_for` | read-only | Block until `count` requests arrive that match, or time out (max 120 s). Only arrival: use `wait_for_flow` to know what they got |
| `expect_add` | — | Add expectations ([01 Rules](01-rules.md#expectations)) |
| `verify` | read-only | Check expectations now; counts and pass/fail only. `passed` is null without any |

### Recording and fixtures

| Tool | Hints | Purpose |
|---|---|---|
| `fixture_from_flow` | read-only | A captured flow's response as a ready `respond` rule with the (redacted) body inline, to arm with `rule_arm`. Its match holds the real host and path, which a saved run stores as written |

### Devices and certificates

| Tool | Hints | Purpose |
|---|---|---|
| `ca_info` | read-only | The CA's SHA-256 fingerprint and certificate (DER, base64) |

## Trust boundary

The MCP server is a client of the local control API with the same rights as the CLI: whoever can run it can create
sessions (including a document's `allow_writes`), arm any rule and end sessions. It adds no policy of its own yet;
the write block, targets and the session model are the protections. Run it only for agents you would let use the
CLI on this machine.

## Planned (not built yet)

Listed so the shape stays in view; none of these exist yet, and none is promised. Also planned: the
Streamable HTTP transport (`http://127.0.0.1:8790/mcp`) and truncating long text fields with `truncated: true`.

- `listen`: reverse, port?, bind?, upstream_proxy?}`
- `targets_set`: Replace the decrypted host list. Hosts on the policy deny list are refused
- `scenario_list`: Scenarios found in the configured folders, with descriptions
- `fault_offline`: Every request to the targets (or given hosts) resets — the app sees no network
- `throttle`: custom, ...}`
- `allow_write`: destructive — let one method+path reach the real backend for this session (refused if the policy forbids)
- `traffic_summary`: Top endpoints, status mix, errors, slowest calls, for a time window
- `endpoints_discover`: Distinct `method + path template` seen (ids collapsed to `{id}`), with counts, statuses and a structure-only body shape — the starting point for writing rules
- `assert_no_unexpected_errors`: Fail if any forwarded call returned 5xx or failed, other than flows served by fault rules
- `fixture_shape`: Keys and types of a captured body, no values
- `har_replay`: Arm `respond` rules from a HAR file (each entry once, or as sequences)
- `devices_list`: adb devices, booted simulators, WireGuard peers; proxy, CA and tunnel state for each
- `device_attach`: Route a device (`adb-proxy`, `adb-reverse`, `wireguard`, `simctl-ca`); journaled; refused for real devices unless policy allows
- `device_detach`: Undo, read back, report anything left behind
- `restore`: Replay the whole journal (after a crash or an interrupted run)
- `ca_install`: Emulator (`adb root`) or simulator (`simctl keychain`) only; for real devices returns the manual steps
- `wireguard_peer_create`: Client config text plus a QR code as image content
- `wireguard_peer_revoke`: Remove a peer
- `proxyman_chain_settings`: The exact External Proxy values (host, port, include hosts) for the iOS Simulator lane. fault-proxy never changes Proxyman itself; an agent with the Proxyman MCP applies them
- `test_error_state`: Arm one fault with `times: 1`, drive the app, `wait_for` the call, check the UI, `verify`, disarm
- `explore_app_traffic`: Capture while the app is driven, then `endpoints_discover` and propose a scenario file
- `chaos_run`: `fault_flaky` on all GET endpoints, drive the app, report crashes and stuck screens with the seed to reproduce
- `triage_red_run`: Read the summary; decide whether the proxy, the rules, the device route or the app caused the failure
- `make_fixture`: Record one real response, make a fixture with redaction, arm it, confirm it is served
- Resources (`fault-proxy://state`, `.../schema/rules`, `.../sessions/{id}/summary`, a flow, the CA certificate) and
  prompts.
- An agent policy file (`~/.config/fault-proxy/agent-policy.yaml`: `deny_targets`, `allow_writes: never | ask |
  always` with MCP elicitation for `ask`, `real_devices`, `max_probability`, `max_wait_ms`) and an audit log of
  every tool call (`~/.local/state/fault-proxy/audit.jsonl`).
- `targets_add` / `targets_remove`, `record_start` / `record_stop`, MCP progress notifications from `wait_for`.
