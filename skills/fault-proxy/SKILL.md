---
name: fault-proxy
description: Make chosen HTTPS requests from a phone, emulator, simulator, browser or cloud device fail, slow down, hang, reset or return other answers, to test an app's error and recovery states, using fault-proxy (MCP server, CLI, or the npm/Maestro adapters). Use when asked to test what an app does when the API is down, slow, flaky or returns something odd; to mock, change or rewrite an endpoint's answer on a real device; to run several devices with different faults at once; or when a device behind fault-proxy gets no traffic. Not for load testing or for capturing other people's traffic.
---

# fault-proxy

This describes **0.5.1**: check `fault-proxy --version`. An older one lacks some of it: `fault-proxy --help` says what it has.

It is a local HTTPS proxy with rules. A device reaches it as its HTTP proxy or over WireGuard. It decrypts only the **target** hosts (the device
must trust its CA) and passes everything else on unread. Rules belong to a **session**: one per device or test.

## Which tool for which job

The MCP tool first, then the command. Commands act on `--session S`, MCP tools on the session you made or chose last.

| Job | MCP | Command |
|---|---|---|
| Is everything ready? | `doctor` | `fault-proxy doctor` |
| Start a session, **with its targets** | `session_create` with `port: 0` and a `document` | `fault-proxy session new S --port 0 --rules app.yaml`, or `--target api.example.com` without a file |
| Read a host in a session that runs already | none: ask the person, as it changes the session for everybody in it | `fault-proxy --session S read api.example.com` |
| An error | `fail` with `what: error` | `fault-proxy fail GET /v1/bills 503` |
| Slow | `fail` with `what: slow` | `fault-proxy fail GET /v1/bills slow 3` |
| No connection | `fail` with `what: no-connection` | `fault-proxy fail no-connection` |
| A failed payment, an ended login, an empty list | `fail` with `what: payment`, `login` or `empty-list` | `fault-proxy fail payment /v1/payments`, `fault-proxy fail login`, `fault-proxy fail empty-list /v1/bills bills` |
| A made-up answer | `mock_response` | `fault-proxy arm FILE`, with `respond` |
| Empty a list, or change a value, in the real answer. Wait for `outcome: rewritten`; no copy of the changed answer is kept: the screen and that flow are the proof | `rewrite_response` with `set` | the same: `forward: { rewrite: { set: [{ pointer: /bills, value: [] }] } }` |
| Edit one real answer you have seen | `flow_get` with `include_body`, edit it, `change_answer` | `fault-proxy fixture from-flow ID --out f.json`, edit it, `fault-proxy change ID --body f.json`. Others in the session? Give it an `id` (`--id NAME`), and nobody's change replaces yours |
| Keep answers for that, before the app asks | `capture_set` | `fault-proxy capture on` |
| What did the app ask? | `flows_list` | `fault-proxy flows`, or live: `fault-proxy flows --follow` |
| Was my fault served? | `wait_for_flow` with the `id` and `outcome` that `fail` gave | `fault-proxy wait-flow --rule ID --status 503` |
| Why did a rule (not) match? | `rules_explain` with `flow` | `fault-proxy rules explain --flow ID` |
| Undo one, or all (a check: `rule_disarm` with `check`, `fault-proxy disarm --check NAME`) | `rule_disarm`, `rule_disarm_all` | `fault-proxy disarm ID`, `fault-proxy disarm --all` |
| What is armed, by whom, and may a write be real once it is undone (`if_undone`)? | `rule_list` | `fault-proxy rules armed` |
| Show the person something in the desktop app | `show` with a `flow` or a `search` | |
| Is a device getting through? | `devices_list` | `fault-proxy device list` |
| Finish | `verify`, `session_end` | `fault-proxy verify`, `fault-proxy session end S` |
| Keep a record of the run | `session_create` with `save_run`, `session_end` with its `run_id`; `runs_list`, `run_get` | `fault-proxy session new S --save-run`, `fault-proxy session end S --run-id ID`; `fault-proxy runs list` |

## The loop

1. **`doctor` first** (no daemon? `fault-proxy start --target api.example.com` puts it in the background; go by its last line, what it reads now). Fix every `fail` before driving a device: a stale proxy setting looks just like a broken app.
2. **Has the device a session already?** `devices_list` says so: `session_use` it, which names its targets. **Else make one with its targets. No target, no fault:** `session_create` with `document: "version: 1\ntargets: [api.example.com]"`. When you
   arm something, read the `warnings`: a rule can be armed and never be served. Slow, cut short or rewritten needs the real answer: for a write, only with `allow_writes`.
3. **Arm the smallest fault,** with `fail` if one of its words fits: one method, and the path exactly as the app asks it (with a wrong one, a write that is allowed goes through for real). It says in `note` what will happen and how long it holds: pass that on. **A read by its path fails
   once, and a path alone means a GET. A write, or a fault for the whole host, holds until you undo it,** because the app's next try would be real. Something missing? `guess: true` with `arm: false`
   shows what it would be: check it, then arm it with every value named. For a rule of your own: `times: 1`, and to correct it, disarm the old id first.
   **If you want a count, add it now, before the app runs:** `expect_add`, or `expect:` in the document. It counts only what comes after it.
   Then drive the app to the screen that makes the call.
4. **Prove it was served before you look at the screen:** `wait_for_flow` with the rule's id and outcome (or status). With `match` it only shows that a request came. If
   the fault makes the app wait, ask for `outcome: abandoned`: the app gave up, after `duration_ms`. An app sent to the background reads the same.
   A fault with no served flow did not happen: say so, and don't report the screen as its result.
5. **Then the recovery.** If the app tries again by itself: `wait_for_flow` with `outcome: forwarded`, `status: 200`. If you tap: `flow_mark` (`fault-proxy mark`; `--after` takes what it prints) right before the retry, then the same with `after`,
   the host, method and path. That proves that a request started after the mark, not that your tap sent it. Check the screen too.
6. **`verify`, then clean up:** disarm or end the session, and detach the device. `verify` without expectations proves nothing (`passed` is null,
   and the command exits 1), nor does a `count: 0` when `requests` is 0. An expectation added after the app ran counts 0. For a count you need afterwards, count the flows.

**Is something sent twice?** Fail the write yourself, so that nothing reaches the API, and count the flows of one tap. Try each kind of trouble, and undo it before the next:
an error (`fail` with `what: error`), a cut connection (`what: no-connection`), and no answer (`rule_arm` with `fail: { kind: hang }`). Apps often retry after the last two only. Then check for an idempotency key with a header match.

## Getting a device into its session

| Device | Do |
|---|---|
| Android emulator | `fault-proxy device attach SERIAL --session S --ca`. Close Chrome fully if it was open. `fault-proxy device detach SERIAL` before the session ends |
| Android phone on USB | The same without `--ca`: a person installs the CA |
| Any phone, also apps that ignore a proxy | `fault-proxy wg peer add NAME --endpoint IP`, `fault-proxy start --wireguard --target HOST` (after a restart the phone is back before its session is: without the host its writes are real), `fault-proxy session new S --peer NAME`. A config from before 0.4.0 must be imported again: `fault-proxy wg peer config NAME --endpoint IP` |
| iOS Simulator | `fault-proxy --session S simulator attach --ca`, with the Simulator running. It changes a setting of the Mac: ask first |
| Browser in a test | Its proxy set to the session's port |
| Cloud devices, the CA per platform | `docs/testable-apps.md` in the repository |

The CA: `http://fault-proxy.test/` through the proxy, `http://10.66.0.1/ca.crt` over WireGuard, or `fault-proxy ca export FILE`. **Trusting it on a device is its
owner's decision:** ask, and never do it on a personal phone unprompted. On Android, an app's debug build must also allow user CAs.

## Rules

YAML or JSON. The first match wins. A rule armed alone goes first; a document's go after those already armed.

```yaml
version: 1
targets: [api.example.com]            # names only: no https://, port or path
rules:
  - id: bills-down
    match: { host: api.example.com, method: GET, path: "/v2/accounts/{id}/bills" }   # {id}: one segment; /** at the end: the rest
    respond: { status: 503, body: { error: maintenance } }
    limits: { times: 1 }
expect:
  - { name: asked again after the error, match: { path: "/v2/accounts/{id}/bills" }, count: 2 }
```

`match` also takes `headers: { Idempotency-Key: { regex: ".+" } }` and `body: [{ pointer: /key, exists: true }]`. Flows never show header values, but a rule or an
expectation with such a match shows whether one was sent.

One action per rule: `respond` (or a `sequence` of answers), `forward` (`delay_ms`, `rewrite`, `to` another server), `fail: { kind: reset }` (or `close`,
`hang`, `malformed`; `truncate` needs `after_bytes`, `slow_body` needs `bytes_per_sec`), `throttle`, `block`, `pass`. Limits: `times`, `after`, `probability`, `window_ms`. All of it: `docs/spec/01-rules.md`.
Check a document with `rules_lint` (`fault-proxy lint FILE`). Since 0.4.0 it refuses what can't mean what it says: an unknown key, a method that
doesn't exist, `times: 0`, a rewrite that changes nothing, a pointer without its `/`.

## Safety

- **Writes to a target get a 403** unless a rule answers them or the session's `allow_writes` lets them through. For a write that is
  allowed, a rule of your own with `times: 1` is not enough: the app's second try is real. `fail` and `change_answer` hold until you undo them.
- **Before you undo a rule or end a session, look at `rule_list`.** `if_undone` says that a write could reach the real API then: ask the person first, also before `rule_disarm_all`. Without
  `targets`, a host is read only while a rule names it.
- **A browser sends a request again by itself when a used connection breaks** (seen in Chromium). So `fail: { kind: reset }` with `times: 1` is used up without the page
  noticing, and if `allow_writes` lets the write through, the second one is real. Leave out `times`, as `fail` does, and undo it afterwards.
- **Start the session before the app.** A request already under way fails, but a write may have reached the API, and the app may send it again.
- **`allow_writes` is fixed when the session is made,** and arming a document later changes neither it nor `targets`: read its `warnings`. Only a person adds a host to a session that runs, with `read`.
- **A session with only a port ends after 30 idle minutes,** and its port closes. One with a peer or a source stays until you end it. Stop the app first:
  its traffic then goes on in `default`, without your rules.
- Never add sign-in, payment or other companies' hosts to `targets` just to make a test pass. Two lanes never share a test account.
- Never print, commit or pass on the control secret or the CA key. To share a HAR: `har_export` with `share: true`, and look at it first.

## When nothing arrives

Run `doctor`, then `devices_list`. Is the proxy or tunnel on? Is the host a target? If not, `flows_list` shows `tunnelled`, or
`refused` for one on this machine or a private network, and `rules_explain` can't say more. Did it land in another session (`session_list`)? A refused certificate: the device or the app doesn't trust the CA, or the app pins its own, and then it can't be read. Over
WireGuard, plain `http` to a target is closed. WebSockets on a target don't work yet.
