---
name: zesty-fault-proxy
description: Make chosen HTTPS requests from a phone, emulator, simulator, browser or cloud device fail, slow down, hang, reset or return other answers, to test an app's error and recovery states, using zesty-fault-proxy (MCP server, CLI, or the npm/Maestro adapters). Use when asked to test what an app does when the API is down, slow, flaky or returns something odd; to mock, change or rewrite an endpoint's answer on a real device; to run several devices with different faults at once; or when a device behind zesty-fault-proxy gets no traffic. Not for load testing or for capturing other people's traffic.
---

# zesty-fault-proxy

This describes **0.7.0**: check `zesty-fault-proxy --version`. An older one lacks some of it: `zesty-fault-proxy --help` says what it has.

It is a local HTTPS proxy with rules. A device reaches it as its HTTP proxy or over WireGuard. It decrypts only the **target** hosts (the device
must trust its CA) and passes everything else on unread. Over WireGuard, with an app that looks names up
by itself (DNS over HTTPS), target all hosts of the company (`*.example.com`): it may send requests for one on another's connection. Rules belong to a **session**: one per device or test.

## Which tool for which job

The MCP tool first, then the command. Commands act on `--session S`, MCP tools on the session you made or chose last.

| Job | MCP | Command |
|---|---|---|
| What is going on? One look: sessions, devices, what is armed, the newest requests | `status` | `zesty-fault-proxy status`, `zesty-fault-proxy session list`, `zesty-fault-proxy flows` |
| Is everything ready? | `doctor` | `zesty-fault-proxy doctor` |
| Start a session, **with its targets** | `session_create` with `port: 0` and a `document` | `zesty-fault-proxy session new S --port 0 --rules app.yaml`, or `--target api.example.com` without a file |
| Read a host in a session that runs already | none: ask the person, as it changes the session for everybody in it | `zesty-fault-proxy --session S read api.example.com` |
| An error | `fail` with `what: error` | `zesty-fault-proxy fail GET /v1/bills 503` |
| Slow | `fail` with `what: slow` | `zesty-fault-proxy fail GET /v1/bills slow 3` |
| No connection | `fail` with `what: no-connection` | `zesty-fault-proxy fail no-connection` |
| The whole phone on a bad network (from 0.7, over WireGuard) | `network`, in a session you made for that phone, once the person lets agents do that. Its reply says what to tell the person: do, at once. Arm before it; then `flows_list`, `verify` | `zesty-fault-proxy --session S network slow`, `zesty-fault-proxy --session S network lift` |
| A lost WebSocket (from 0.6) | `fail` with `what: cut`, or `websocket_cut` for one that is open now | `zesty-fault-proxy fail /live cut 3`, `zesty-fault-proxy cut ID` |
| A failed payment, an ended login, an empty list | `fail` with `what: payment`, `login` or `empty-list` | `zesty-fault-proxy fail payment /v1/payments`, `zesty-fault-proxy fail login`, `zesty-fault-proxy fail empty-list /v1/bills bills` |
| A made-up answer | `mock_response` | `zesty-fault-proxy arm FILE`, with `respond` |
| Empty a list, or change a value, in the real answer. Wait for `outcome: rewritten`; no copy of the changed answer is kept: the screen and that flow are the proof | `rewrite_response` with `set` | the same: `forward: { rewrite: { set: [{ pointer: /bills, value: [] }] } }` |
| Edit one real answer you have seen | `flow_get` with `include_body`, edit it, `change_answer` | `zesty-fault-proxy fixture from-flow ID --out f.json`, edit it, `zesty-fault-proxy change ID --body f.json`. Others in the session? Give it an `id` (`--id NAME`), and nobody's change replaces yours |
| Keep answers for that, before the app asks | `capture_set` | `zesty-fault-proxy capture on` |
| What did the app ask? | `flows_list` | `zesty-fault-proxy flows`, or live: `zesty-fault-proxy flows --follow` |
| Was my fault served? | `wait_for_flow` with the id that `fail` gave as `rule`, and its `outcome` | `zesty-fault-proxy wait-flow --rule ID --status 503` |
| What would the rules armed now do with a request, and why? Which one answered it stands in the flow | `rules_explain` with `flow` | `zesty-fault-proxy rules explain --flow ID` |
| Undo one, or all (a check: `rule_disarm` with `check`, `zesty-fault-proxy disarm --check NAME`) | `rule_disarm`, `rule_disarm_all` | `zesty-fault-proxy disarm ID`, `zesty-fault-proxy disarm --all`. Refused where a write may be real afterwards: give the person the command with `--anyway`, to run themselves |
| What is armed, by whom, and may a write be real once it is undone (`if_undone`)? | `rule_list` | `zesty-fault-proxy rules armed` |
| Show the person something in the desktop app | `show` with a `flow` or a `search` | |
| Is a device getting through? | `devices_list` | `zesty-fault-proxy device list` |
| Finish | `verify`, `session_end` | `zesty-fault-proxy verify`, `zesty-fault-proxy session end S` |
| Keep a record of the run | `session_create` with `save_run`, `session_end` with its `run_id`; `runs_list`, `run_get` | `zesty-fault-proxy session new S --save-run`, `zesty-fault-proxy session end S --run-id ID`; `zesty-fault-proxy runs list` |

**Three things only the person can allow, and all are off at first:** letting a write through to the real API (`allow_writes`, or undoing what holds one back),
reading the values in an app's answers, and making a phone's line bad (`network`). A tool that refuses says what to tell them. Never turn it on yourself (`zesty-fault-proxy agents`), nor run the command that it names for them.
**You undo, reset and end only what agents made over MCP.** A person's rule, check or session is refused: tell them, with the command it names. To count from now on in their session, take a `flow_mark`.
What you made with a command counts as a person's: end it the way you made it. The commands would take away anything, so look at `by` first.
**The commands here don't ask: the same holds for you there.** A session with `allow_writes`, `--anyway` and a kept answer are for the person: give them the command.
To see what an app does when a write fails or its answer is lost, none of them is needed: `fail` ends it before the API.

## The loop

1. **`doctor` first** (no daemon? `zesty-fault-proxy start --target api.example.com` puts it in the background; go by its last line, what it reads now). Fix every `fail` before driving a device: a stale proxy setting looks just like a broken app.
2. **Has the device a session already?** `status` says so: `session_use` it, which names its targets. **Else make one with its targets. No target, no fault:** `session_create` with `document: "version: 1\ntargets: [api.example.com]"`. When you
   arm something, read the `warnings`: a rule can be armed and never be served. Slow, cut short or rewritten needs the real answer: for a write, only with `allow_writes`.
3. **Arm the smallest fault,** with `fail` if one of its words fits: one method, and the path exactly as the app asks it (with a wrong one, a write that is allowed goes through for real). It says in `note` what will happen and how long it holds: pass that on. **A read by its path fails
   once, and a path alone means a GET. A write, or a fault for the whole host, holds until you undo it,** because the app's next try would be real. Something missing? `guess: true` with `arm: false`
   shows what it would be: check it, then arm it with every value named. For a rule of your own: `times: 1`, and to correct it, disarm the old id first.
   **If you want a count, add it now, before the app runs:** `expect_add`, or `expect:` in the document. It counts only what comes after it.
   Then drive the app to the screen that makes the call.
4. **Prove it was served before you look at the screen:** `wait_for_flow` with the rule's id and outcome (or status). With `match` it only shows that a request came. If
   the fault makes the app wait, ask for `outcome: abandoned`: the app gave up, after `duration_ms`. An app sent to the background reads the same.
   A fault with no served flow did not happen: say so, and don't report the screen as its result.
5. **Then the recovery.** If the app tries again by itself: `wait_for_flow` with `outcome: forwarded`, `status: 200`. If you tap: `flow_mark` (`zesty-fault-proxy mark`; `--after` takes what it prints) right before the retry, then the same with `after`,
   the host, method and path. That proves that a request started after the mark, not that your tap sent it. Check the screen too.
6. **`verify`, then clean up:** disarm or end the session, and detach the device. `verify` without expectations proves nothing (`passed` is null,
   and the command exits 1), nor does a `count: 0` when `requests` is 0. An expectation added after the app ran counts 0. For a count you need afterwards, count the flows.

**Is something sent twice?** Fail the write yourself, so that nothing reaches the API, and count the flows of one tap. Try each kind of trouble, and undo it before the next:
an error (`fail` with `what: error`), a cut connection (`what: no-connection`), and no answer (`rule_arm` with `fail: { kind: hang }`). Apps often retry after the last two only. Then check for an idempotency key with a header match.

## Getting a device into its session

| Device | Do |
|---|---|
| Android emulator | `zesty-fault-proxy device attach SERIAL --session S --ca`. Close Chrome fully if it was open. `zesty-fault-proxy device detach SERIAL` before the session ends |
| Android phone on USB | The same without `--ca`: a person installs the CA |
| Any phone, also apps that ignore a proxy | `zesty-fault-proxy wg peer add NAME --endpoint IP`, `zesty-fault-proxy start --wireguard --target HOST` (after a restart the phone is back before its session is: without the host its writes are real), `zesty-fault-proxy session new S --peer NAME`. A config from before 0.4.0 must be imported again: `zesty-fault-proxy wg peer config NAME --endpoint IP` |
| iOS Simulator | `zesty-fault-proxy --session S simulator attach --ca`, with the Simulator running. It changes a setting of the Mac: ask first |
| Browser in a test | Its proxy set to the session's port |
| Cloud devices, the CA per platform | `docs/testable-apps.md` in the repository |

The CA: `http://fault-proxy.test/` through the proxy, `http://10.66.0.1/ca.crt` over WireGuard, or `zesty-fault-proxy ca export FILE`. All three are DER, for devices; curl, Node and Python want PEM: `zesty-fault-proxy ca export --pem FILE`. **Trusting it on a device is its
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
Check a document with `rules_lint` (`zesty-fault-proxy lint FILE`). Since 0.4.0 it refuses what can't mean what it says: an unknown key, a method that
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
WireGuard, plain `http` to a target is closed.

From 0.6 a WebSocket on a target is one flow with the method `WEBSOCKET`. The server's messages arrive; the app's first one is `blocked` unless `allow_writes` has
an entry with `method: WEBSOCKET` and its path (the flow's `reason` has the line). No expectation sees what is sent over it: `verify` then says so in `unchecked`, which you pass on. From 0.7 on it also says there when the phone's line was bad on purpose in this run.
**To prove that the app comes back** after a cut, take a `flow_mark`, make the app open its socket, and wait twice with that mark as `after`: for the outcome `failed:cut`, then for
`websocket-open`. The second one must be a newer flow than the first: compare the ids. An app that is `blocked` and comes back stays one flow, with `tries`.
