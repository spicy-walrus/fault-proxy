# 03 · MCP server

AI agents are first-class users. The MCP server gives them the control API's rules, sessions, traffic and saved runs, and shortcuts
that turn common intentions ("make the bills call fail once") into correct rules. Attaching a device, WireGuard peers and deleting a saved run
stay with the [CLI](04-cli.md). An agent reads the [skill](../../skills/zesty-fault-proxy/SKILL.md) for how to go about a test.

Built with [rmcp](https://docs.rs/rmcp) (`#[tool_router]`, `#[tool]` with annotations, structured output).

## Transports

| Transport | Command | Notes |
|---|---|---|
| stdio | `zesty-fault-proxy mcp` | Connects to the running daemon (start it first: `zesty-fault-proxy start`). Reads the control secret itself |

Client config example (Claude Code / Codex):

```json
{ "mcpServers": { "zesty-fault-proxy": { "command": "zesty-fault-proxy", "args": ["mcp"] } } }
```

## Conventions

- **Names** are `snake_case`, grouped by prefix. Every tool returns `structuredContent`, and one line
  of text with its short values, the length of its lists and any warnings, not the same JSON again. Every tool's text is sent to the agent in every session, so it is kept short.
- **Annotations**: `read_only_hint` on every read; `destructive_hint` on tools that end a session, disarm everything or drop kept
  answers; `idempotent_hint` where repeating is harmless; `open_world_hint: false` throughout (the server only talks to the
  local daemon, and `doctor` to local tools).
- **Arguments** a tool doesn't have, and those that exclude each other, are refused, and nothing is done: a misspelt `times` would arm a fault that never stops.
- **Errors** are the tool's own answer (`isError`), always `{detail, status?}`: `detail` says why, `status` is the control API's.
- **Gone**: `wait_for`, `session_summary`, `fault_status`, `fault_delay` and `fault_connection`. A call to one is an error that names the tool to use instead.
- **Undo**: rule tools return the rule `id`, for `rule_disarm`, the `session` it is armed in, and `warnings` when it will never be served there. `session_create` says the same of its document, and, like
  `status`, when the daemon is of another version than this server.
- **Paging**: `flows_list` takes `limit` (default 20, max 1000) and `since` (a flow id) to page.
- **Redaction**: outputs never contain the control secret or the CA private key. Arming returns a summary of the
  rule (match host, method and path; header and query names; the action and its status; limits), never header
  values or bodies, and an error returns the daemon's reason without the rule. Response bodies only appear when the session keeps answers, masked by name, through
  `flow_get` with `include_body`, `fixture_from_flow` and `har_export`.
- **Current session**: each MCP connection (one agent) has one; every tool acts on it. It starts as `--session`,
  `FAULT_PROXY_SESSION` or `default`; `session_create` and `session_use` change it.

## Tools

### Status and setup

| Tool | Hints | Purpose |
|---|---|---|
| `status` | read-only | Start here. The `sessions` (what each reads, and `allow_writes`), the `devices` and which session each is in, and of this session the `rules`, the newest 5 `flows`, those `waiting` and `unread`, and the `summary`: counts per rule and outcome, checks. Also the daemon's version and proxy address, and [what agents may do](#what-only-a-person-can-allow). More than ten sessions: `sessions_left_out` counts the rest, all with nothing armed, recorded or let through. `not_known` names what couldn't be asked. It names no session but its own, so it keeps no other alive |
| `doctor` | read-only | Every check from `zesty-fault-proxy doctor`, each with its `status`, the `problem`, the evidence (`detail`) and a `fix` hint |

### Sessions

| Tool | Hints | Purpose |
|---|---|---|
| `session_create` | — | `{name, wireguard_peer?, source?, port?, document?, ttl_secs?, capture_bodies?, no_cache?, save_run?, label?, use?: true}`; switches to it unless `use: false`. With `save_run`, keep the `run_id` it returns; with `capture_bodies`, the `capture_turn` |
| `session_use` | idempotent | Make every other tool act on this session. The reply names its `targets`, rules and checks |
| `session_list` | read-only | Sessions with rule and flow counts, and which one this connection uses (`current`, null with a `note` once that one has ended) |
| `session_reset` | idempotent | Clear counters and flows, keep rules, in a session [that an agent made](#only-what-agents-made). Elsewhere take a `flow_mark`. Requests that began before it count for nothing afterwards |
| `session_end` | destructive | Only one [that an agent made](#only-what-agents-made). Disarm everything in it and return the final summary; `har_path` (+ `har_share`) also writes its HAR to a new file, and a failed write keeps the summary with `detail` saying why. [Refused where a write could get out](#what-only-a-person-can-allow). `note`: a write may reach the real API from now on. A session that records a [saved run](02-control-api.md#saved-runs) needs its `run_id`; `run` then says whether it was saved |
| `runs_list` | read-only | Saved runs on this machine, newest first: `{limit?: 20}` → `{runs, skipped, left_out}` |
| `run_get` | read-only | One saved run: header, rules and checks. `flows: N` adds its newest N; `flows_left_out` counts the rest |

### Rules and scenarios

| Tool | Hints | Purpose |
|---|---|---|
| `rule_arm` | — | Arm a full rule ([01 Rules](01-rules.md)); `position: first\|last` |
| `rule_list` | read-only | Armed rules in the order they are tried: what each still does in a sentence, who armed it, its hits and remaining uses ([the fields](02-control-api.md#what-each-rule-does-and-whose-it-is)). No values of headers and no bodies: those can be large or private, and don't belong in an agent's context. The [control API](02-control-api.md#reading-a-rule-back) returns it |
| `rule_disarm` | idempotent | A rule by its `id` (and `arm`, the number that came with it: then never one that somebody has put in its place), or the checks of a name: `{check}` → `count`. Only [what an agent made](#only-what-agents-made). [Refused where a write could get out](#what-only-a-person-can-allow). A `note` in the reply says when a write can reach the real API now, else `now` says what holds. A session that records a saved run keeps its checks |
| `rule_disarm_all` | destructive, idempotent | Every rule that agents armed in the session, other agents' too → `count`, `stay` (the ids of a person's), and how many `checks` stay, with `note` or `now`. `checks: true` takes them back as well. Refused as `rule_disarm` is |
| `scenario_arm` | — | Arm a rules document given as text `{document}` → the armed ids and `warnings` (what it won't do in this running session) |
| `rules_lint` | read-only | Validate a rules document given as text: its problems, or valid with rule and expectation counts, and `warnings`. With problems, or for an empty document, also `format`: a document that shows all there is |
| `rules_explain` | read-only | Which rule would handle a request, and why the others don't (the failing part of each match, the write policy, whether the host is decrypted). For `{flow}`: a [flow already seen](02-control-api.md#dry-run-of-a-flow), by the rules armed now. For `{document, method, url, headers?, body?}`: offline, by that document |

### Fault shortcuts

Each builds a rule, arms it, and returns its `id` and a summary of what was armed. All take `path` (`{id}` for one
segment, a trailing `**`), and optionally `method`, `host` and `times`; probabilities use the session's seed.

| Tool | Purpose |
|---|---|
| `fail` | [One fault from a few words](02-control-api.md#one-fault-from-a-few-words): `{what: error\|slow\|no-connection\|cut\|payment\|login\|empty-list, method?, path?, status?, seconds?, list?, ...}` → `note`, `until_undone`, `outcome`, the `id` that undoes it. `arm: false` only says what would happen; with `guess: true` also what is missing |
| `fault_flaky` | Random failures, reproducible with the session's seed: `{probability, kind\|status}` |
| `mock_response` | A made-up answer: `{status?, body?, sequence?}` |
| `rewrite_response` | Every real answer, changed the same way: merge-patch, JSON Pointer values, status |

To edit one real answer you have seen: `change_answer`. To give a real answer again and again: `fixture_from_flow`, then `rule_arm`.

### Traffic

| Tool | Hints | Purpose |
|---|---|---|
| `flows_list` | read-only | The requests that were read; with `all: true` also connections that passed by unread. `waiting`: requests without an answer yet, and the rule that may hold them. Filter by host, path, method, status, outcome, rule, since; `limit` 20 by default (max 1000), empty fields left out; with `since`, the oldest page after it |
| `flow_get` | read-only | One flow and a cURL command for its method and URL (no headers, body or query are kept). `include_body` adds `answer: {status, body, redacted}`, or null and `no_answer` with the reason. Where agents may not read answers it has `fields` instead of `body`: names and sizes |
| `capture_set` | destructive | `{on, turn?}`: keep the session's JSON answers from now on, or stop and drop them. Turning it on returns a `turn`; turning it off with that `turn` leaves it on for anyone else who asked. Without a `turn` it stops for agents, never for a person |
| `network` | — | `{line?: slow\|lift\|off, for_secs?: 60}`: [a bad line](02-control-api.md#a-bad-line) for the phone of a session that this agent made. [Refused until a person allows it](#what-only-a-person-can-allow). `tell_the_person_now`: what they have to heed on the phone; `in_flows`, for a `lift`: how the requests that waited in it look. `off` ends an agent's, never a person's. Without `line`: how it is now, and who made it so |
| `websocket_cut` | — | Cut one open WebSocket, by its `flow`, now and without a word; gives the flow as it then reads |
| `change_answer` | — | `{flow, body?, status?, id?, arm?: true}`: [change that flow's answer](02-control-api.md#changing-an-answer) for the app's next request like it → `how`, `until_undone`, `note`, the `id` that undoes it and a summary of the rule. `arm: false` returns the rule itself, to keep |
| `har_export` | writes a new file | Write a redacted HAR to a new local file (an existing one is refused); `share: true` for a share-safe one (refused if the daemon ignored it); returns the path and entry count. Shared or not, review a HAR before it leaves the machine: names and hosts remain |

### Synchronising and asserting

| Tool | Hints | Purpose |
|---|---|---|
| `flow_mark` | read-only | A mark in the session's time: take it right before an action, then pass it as `after` to `wait_for_flow` |
| `wait_for_flow` | read-only | Block until flows with a final outcome match `{rule?, host?, status?, outcome?, path?, method?, since?, after?, count?, timeout_ms?}` (`after`: only requests started after a `flow_mark`): the fault was served by that rule, or the retry forwarded. Counts from the last arm or reset. Gives their rows (the newest 20, also when `matched` is more), and on a time-out what came instead. Do this before describing the UI. With `{match, count?, timeout_ms?}` instead: until such requests have arrived, also ones still held or unanswered; `match` is as in [rules](01-rules.md#match), so it can look at headers, query and body |
| `expect_add` | — | Add expectations ([01 Rules](01-rules.md#expectations)). They count from now on, and pass or fail only in `verify`; `rule_disarm` takes one back |
| `verify` | read-only | Check expectations now; counts and pass/fail only. `passed` is null without any |

### Recording and fixtures

| Tool | Hints | Purpose |
|---|---|---|
| `fixture_from_flow` | read-only | A captured flow's response as a ready `respond` rule with the (redacted) body inline, to arm with `rule_arm`. Its match holds the real host and path, which a saved run stores as written |

### Devices and certificates

| Tool | Hints | Purpose |
|---|---|---|
| `devices_list` | read-only | [The devices](02-control-api.md#devices) the daemon knows, and what their traffic has shown. It holds serials, peer names and addresses, but not `names`: a phone is often named after its owner |
| `show` | — | Bring the current session, one `flow` or a `search` up in zesty Studio beside the agent, if its person allows that ([how](02-control-api.md#showing-something-in-zesty-studio)). `listening: 0`: nobody got it |
| `ca_info` | read-only | The CA's SHA-256 fingerprint. The certificate itself is at `http://fault-proxy.test/` through the proxy, or `zesty-fault-proxy ca export` |

## Trust boundary

The MCP server is a client of the local control API: whoever can run it can create sessions, arm any rule and end sessions. The write block,
targets and the session model are the protections, and three things need a person's word: letting writes through, reading whole answers, and making a phone's line bad.

### What only a person can allow

All three are off until a person turns them on, and stay as they were set. In zesty Studio, under Running, or on the command line. No tool changes them.

| | Off, as at first | On |
|---|---|---|
| **Agents may let writes through**<br/>`zesty-fault-proxy agents allow-writes on` | No session with `allow_writes`. In a session where a person gave leave, a rule that holds a write back stays: undoing it, or ending the session, is refused with the reason, and a rule that lets requests go on is armed behind it. `change_answer` is refused where it would take that rule's place. The refusal says what would get out, and names the command that the person can run. An agent can't pass on that they said yes: nobody would know. What it armed or started itself it takes back without asking. A blocked write comes without the `allow_writes` line that lets it through (`to_allow`): the answer says whose decision that is | All of it, without a question. The answer has `lets_through`: what may reach the real API now. `allowed_by` in the list of sessions says who made one that lets writes through |
| **Agents may read whole answers**<br/>`zesty-fault-proxy agents read-answers on` | Paths, statuses, and the names and sizes of the fields; names that look like an id or an address are only counted, by length. A name that is a person's, `{"Ada Example": 1}`, looks like any other and is shown. `fixture_from_flow`, `change_answer` with `arm: false`, and a HAR with bodies are refused | The values too, masked by name. They leave this computer with it, for whoever runs the agent |
| **Agents may make a phone's line bad**<br/>`zesty-fault-proxy agents slow-phones on` | Refused, and nothing goes on, not for a moment. The whole phone has such a line: an app on it that gives up on a payment and sends it again can pay twice, also on hosts that zesty doesn't read, and so without any leave for writes. Looking works | `slow`, 60 seconds unless it says otherwise, and `lift`, without a question each time: only in a session that this agent made, and in one with leave for writes only with the first switch on too. It is seen in `doctor`, the list of devices and beside each request, with who did it. **Turned off again, a line that an agent made bad is over** within about a second; a person's goes on |

### Only what agents made

**Agents undo, reset and end only what agents made over MCP;** that is always so, and no switch lifts it. What another agent made, or this one before its program was started again, can go too, but only where
no write could get out by it: else a person has to allow it, as [above](#what-only-a-person-can-allow). Ending a session often could, so an agent should end its own before it stops. A person's rule, check, changed answer, session or bad line stays, and the refusal
names the command with which they can do it themselves. Arming in a person's session works, in front of their rules too: their rule then says what it waits behind. What an agent did with the commands counts as a person's: it ends that the way it made it.

**With a zesty from before 0.7 still running,** an agent can add, and undo what it armed itself; for the rest the tools say to restart it. **After an update, start your agents again too:** tools from before 0.7 don't say that they are an agent's.

**With a zesty from before 0.6 still running,** as after an update, none of them can be turned on, and what it can't refuse beforehand isn't done: `session_end`, and in a session with leave `rule_disarm_all` and `change_answer`. The tools say to restart it.

**A write can still be real** where a person gave leave for it and no rule holds it (`session_reset` starts a rule's `after` and `times` again), and to any host that no session reads: `session_create` warns when it names none.

**This stops an agent's mistake, not an agent that wants to:** one with a terminal needs no switch at all. `session new --rules` with `allow_writes` and `disarm --anyway` work
for it as for you, and it can read the control secret. There its own program has to ask you first. A session that runs keeps what it has when you turn it off.

## Planned (not built yet)

None of these is promised:

- `scenario_list`: scenarios found in the configured folders, with descriptions.
- `endpoints_discover`: the methods and path patterns seen, with counts and statuses, as a start for writing rules.
- `har_replay`: arm `respond` rules from a HAR file.
- An agent policy file (which targets, writes, probabilities and waits an agent may ask for) and an audit log of every call.
- Resources (the rules schema, a session's summary, a flow, the CA certificate), prompts, and the Streamable HTTP transport.
- Truncating long text fields, marked `truncated: true`.
