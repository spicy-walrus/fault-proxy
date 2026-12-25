# 02 · Control API

A JSON HTTP API on `127.0.0.1:<control-port>` (default `8790`), versioned under `/v1`. Every request but the PAC below needs
`Authorization: Bearer <secret>`; the secret is generated at first start into
`~/.config/fault-proxy/control-secret` (mode `0600`; a folder that zesty-fault-proxy makes is `0700`, and the usual one always). Clients read it from that file or from
`FAULT_PROXY_SECRET`. Errors use `application/problem+json` (RFC 9457).

The CLI and the MCP server are clients of this API. They cover most of it, with their own names and defaults
(04 and 03 list theirs), and every unknown or misspelled query parameter, and option in a request body, is refused: 400, or 422 inside a rule.

## Health and state

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/health` | `version`, `proxy` (its address), `ca_sha256`, `sessions` (names), `orphaned_flows` (requests and stream completions whose session had ended, and writes that were held back when it was reset; recorded nowhere), `features` (what this daemon can do, for clients that must check first: `har_share`, before ending a session with a share-safe HAR; `flow_stream`, the [flow stream](#following-flows); `saved_runs_v1`, [saved runs](#saved-runs); `devices`, the [devices](#devices); `agents_own`, [what agents made](#what-agents-made); `change_answer`, [changing an answer](#changing-an-answer); `fail`, [one fault from a few words](#one-fault-from-a-few-words); `disarm_if_safe`, `?if_safe=1` when [undoing a rule](#rules-and-scenarios); `targets_change`, [changing the targets](#changing-the-targets)), `started_by` (the `serve --started-by` label, `cli` without one, `start` for a daemon that `zesty-fault-proxy start` started), `pid` (its process, on the machine or in the container it runs in), `wireguard_port` (open to the network for phones with a key; absent without a tunnel), `upstream_proxy` (the other proxy that everything goes on through; absent without one), `open_connections` (proxy connections open now), `active_sessions` (names of the sessions used lately), `bad_lines` (names of the sessions whose phone has [a bad line](#a-bad-line) now) |
| POST | `/v1/agents` | What agents may do over MCP: `{allow_writes: true}`, `{read_answers: true}` or `{slow_phones: true}`, or `false`; one at a time (400 for more) → `{allow_writes, read_answers, slow_phones}`, as they are now. [Only for a person](03-mcp.md#what-only-a-person-can-allow) |
| POST | `/v1/stop` | Only on Windows, which has no signal that asks a program to end: ends the daemon as SIGTERM does elsewhere → 202 `{stopping: true}`. 409 for one that `start` didn't start. It waits for no [bad line](#a-bad-line). 404 on macOS and Linux |

`active_sessions` lists the sessions used within their ttl (30 minutes for `default`; with ttl 0, until ended). Use is
creating the session, any API call on it that isn't a GET, or a recorded request, timed from when the request began.
`open_connections` counts every proxy connection, over WireGuard too, including one whose session has ended: it is still
served. Reading changes neither, so polling `/v1/health` never makes the daemon look busy or keeps a session alive. An open
[flow stream](#following-flows) changes neither too, but its session doesn't expire, so it stays in `sessions`.

**Before stopping a daemon,** a program should be sure it started that process itself (`started_by` is a label, not proof),
and ask its user if `open_connections` isn't 0, `active_sessions` isn't empty, or `sessions` has any name but `default`.
Even with none of those, someone may be only watching, or a device may be set to use the proxy and quiet for now: these
fields give reasons to ask, never proof that it is safe. A daemon too old to send them is unknown, not idle.

## The Simulator's route

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/simulator` | Attach the iOS Simulator to a session: `{session, replace?}` → `{service, session, proxy, hosts, warnings}` (`warnings`: apps in running Simulators whose web pages may skip the PAC over HTTP/3). Sets a PAC on this Mac's primary network service. 409 with the reason if it can't: another session is attached, the session has no port or no targets, or a proxy is already on and `replace` isn't true, or proxy auto-discovery is on |
| DELETE | `/v1/simulator` | Put the settings back → `{service, notes}` (a note says what was left as it is). 404 if not attached; 409 if it failed: the change stays journaled, so try again |
| GET | `/fault-proxy.pac` | The PAC. The one route that needs no secret, since macOS can't send it: it shows the attached session's target hosts and port to any program on this Mac, but not to a web page: it answers only a `Host` that is the control address itself. All `DIRECT` when nothing is attached |

Ending the attached session, or its expiry, detaches it. When its targets change (rules name them, if the session lists
none), the PAC gets a new `?v=`, because macOS caches the script by address. If macOS refuses it, the daemon tries again on the next
call and every 30 seconds.

## Devices

`GET /v1/devices` → `{devices: [...]}`: every way in the daemon can tell apart, and what its traffic has proved. A device
here is a way in, not a piece of hardware.

| `id` | Listed | Its traffic is recognised by |
|---|---|---|
| `wireguard:NAME` | Until the peer is removed | Its key |
| `android:SERIAL` | From `device attach` to `detach`, even if unplugged | Its proxy port, which anything on this machine could use |
| `simulator` | While attached | Its proxy port, which every Simulator and Mac app shares |
| `address:IP:PORT` | Until 30 minutes after its last connection closed, or its port closed | Its address, which may be another device's tomorrow |
| `port:PORT` | The same | Its proxy port: a browser, a test or a tunnel on this machine |

| Field | Meaning |
|---|---|
| `kind`, `port` | `wireguard`, `android`, `simulator`, `address` or `port`; the proxy port it uses (absent over WireGuard) |
| `names` | What people call it: the peer's name, an emulator's AVD, an Android phone's own name or else its model (read at `device attach`), or every Simulator running now, looked up at attach and every 30 seconds. Absent when not known. Personal data: the MCP server leaves it out |
| `session` | Where its next connection goes. Absent: nothing receives it, because its port is closed or the daemon doesn't serve the peer (no `--wireguard`, or its file can't be read) |
| `shared` | Another device uses the same port. What was seen there could be either's, so neither shows it: give each a session with a port of its own |
| `ca_placed` | `device attach --ca` put the CA in the emulator's user store |
| `attached_earlier` | It was attached before the session on its port began, or before the daemon started for the main port: perhaps left by an earlier run |
| `open_connections`, `connected_ms_ago` | Connections open now, and when the newest was opened. This shows the route works, not that the app under test uses it |
| `handshake_ms_ago` | The last WireGuard handshake |
| `decrypted` | The newest request read inside TLS, `{host, ms_ago}`: the app that sent it accepted the certificate |
| `handshake_failed` | The newest TLS connection that ended before the client sent anything in it, during the handshake or right after, `{host, ms_ago, alert?}`. The `alert` is what the app answered. `UnknownCA`, `BadCertificate`, `CertificateUnknown`, `CertificateExpired`, `CertificateRevoked`, `UnsupportedCertificate` and `AccessDenied` mean it refused the certificate: it doesn't trust the CA, or pins its own. Any other alert means something else went wrong. Without one the reason is unknown: some apps refuse that way, often those that pin their own certificate, and an app that cancels a request, soon closes a connection it didn't use, or offers no TLS version or cipher the daemon has looks the same. A connection kept open unused for 5 seconds that ends without an alert is no failure, and isn't here. So an end without an alert never takes the place of an alert for the same host, and `doctor` doesn't warn about it when the newest request read was for the same host: an app that pins its certificate, beside one that works with that host, gets no warning |
| `old_address` | A phone over WireGuard that has not connected since the daemon started, and whose settings as saved here lead to an address this machine doesn't have: `{was, now}`, the saved `Endpoint` and what to put there. The phone's own may have been changed since |
| `network` | This phone's line is [bad on purpose](#a-bad-line) now, `{line, left_secs?, by?}` as `/v1/sessions/{id}/network` has it. Absent: it isn't, or the daemon is older |

For an attached device and the Simulator, only connections opened after it was attached count, however recently an older one was used.

Nothing here says "this device trusts the CA": on Android each app decides that. What was seen is held in memory for the
newest 256 ways in and forgotten when the daemon stops. With more than 256 in use at once, a device that is connected can show nothing until it
opens a new connection. A field with nothing to show is absent. A journal or peer file that can't be
read is a 500 with the reason, never an empty list. The list holds serials, names and addresses; flows, HAR files, saved runs and the daemon's log don't.

## Showing something in zesty Studio

An agent beside a person can bring a session, one request or a search up in the app's window. It can't arm, undo, close or write anything there.

| Method | Path | Does |
|---|---|---|
| POST | `/v1/show` | `{session, flow? or search?}` → `{listening, note}`. `search` is 1 to 100 characters on one line. 404 for a session or flow that isn't there, 429 within 3 seconds of the last one that was sent |
| GET | `/v1/show/stream` | Server-sent events, `show`, with `{session, started_ms, flow?, search?}`, from now on. `started_ms` tells the session from a later one of the same name, whose flows count from 1 again. A window listens only while its person lets agents show things |

`listening` is how many read that stream, which any client with the secret can. **It never says that anybody looked:** a window in use only offers what is shown. Nothing is kept for a window that opens later. A daemon that has
this lists `show` in `/v1/health`'s `features`.

## What agents may do

`GET /v1/health` has `agents_allow_writes`, `agents_read_answers` and `agents_slow_phones`, all false until a person turns them on ([what they mean](03-mcp.md#what-only-a-person-can-allow)). `POST /v1/agents`
with `{allow_writes}`, `{read_answers}` or `{slow_phones}`, one at a time, changes it and answers how all are then. They are kept in the settings folder. For a program that a person
operates: the MCP server has no tool for it. One that can't be read is off.

### What agents made

The MCP server puts `agent=1` into the query of everything that changes something. What is made that way is marked: a session, a rule and an expectation
have `agent: true`. **With `agent=1` a call takes away only what has that mark,** no matter which agent made it: a rule, an expectation, a changed answer that
still waits, a session with all that is in it, its counts and flows (`reset`), a bad line. Anything else is a 409 that says whose it is, as far as they said, and the
command for the person. `DELETE .../rules` undoes what agents armed, and lists the others in `stay`. Adding is free, in a person's session too, and in front of a
person's rule: that rule then says so, "Unless fail-3 (an agent's) takes it first".

- No mark counts as a person's: the command line, npm, a rules file, zesty Studio.
- A route that `agent=1` isn't meant for refuses it (400), such as the targets and what agents may do.
- **It is what a caller says of itself, not a lock.** It stops a slip, not an agent that wants to: one with a terminal is "the command line".

## Sessions

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/sessions` | List: `name`, `client`, `rules` (all of them, used-up ones too), `armed` (those that can still handle a request), `flows`, `unread` (those of them that nothing was read of), [`faults_served`](#counts-and-clocks), `hosts` (those it reads: its targets, or without any those that its rules name; `[]` while it reads none), `allow_writes` (what it lets through to the real API, as `POST /v1/login on api.example.com`; `[]`: nothing) and `allowed_by` (who made one that does, as they call themselves: a label, no proof), [`rules_rev`, `flows_rev`](#counts-and-clocks), [`started_ms`](#counts-and-clocks), `ttl_secs`, `run_id` when recording. Reading it keeps no session alive |
| POST | `/v1/sessions` | Create `{name, client?: {wireguard_peer?, source?, port?}, seed?, document?, ttl_secs?, save_run?, label?, capture_bodies?, no_cache?, redact?}`; `port` opens a proxy listener for the session (0 = any free port, returned), closed when it ends; `seed` is at most 2^53 - 1, so every JSON client sends it exactly; `ttl_secs` ends it after that long idle: no traffic, and no call to `/v1/sessions/{id}` or below, a GET included; a wait and an open [stream](#following-flows) count for as long as they run (0 = never; default 1800 for a session with only a `port`, which closes, else never), and a device or browser still connected then goes on in `default`, without its rules and write block; `capture_bodies` keeps masked JSON answers, `no_cache` stops the app from caching a target's answers, `redact` lists more names to mask; 409 if the name, client or port is taken. → `{name, port, run_id?, capture_turn?, warnings?}` (`warnings`: about the document, as in `scenarios`) |
| GET | `/v1/sessions/{id}` | Its `targets` and `targets_rev`, rule counts, expectation status, `started_ms`, `run_id` when recording, `write_block`, `no_cache`, `capture_bodies` |
| DELETE | `/v1/sessions/{id}` | `?if_safe=1`: refused (409) where there would be a `note`. `?instance=`: only the very session that creating it gave this for. `?agent=1`: only one [that an agent made](#what-agents-made). End: returns the session summary, with `passed`, `requests` and `unchecked` as in [`verify`](#waiting-and-asserting), and disarms its rules. `note`: "Ended, a write may reach the real API.", if a host of its own is read by no other session, or any other session has `allow_writes`: its app may go on there. The 404 of every route for a session that ended so, by its ttl or by hand, says it too: "no session S. Ended, a write may reach the real API." The daemon remembers the last 100 names, until one is used again. `?har=1` adds `har`, built in the same step from the same flow log: the summary counts every flow since the session was created or last reset, the HAR holds the request flows still kept (the newest 10,000; connection-only ones have no request line). `&share=1` makes it share-safe as for `/har`. A paced flow still streaming at the end shows as `throttled-pending` |
| POST | `/v1/sessions/{id}/targets` | Read one host more from now on, `default` included: `{host}`, no wildcard (422) → `{targets, targets_rev, hosts, added, warnings, note?}`. See [changing the targets](#changing-the-targets) |
| DELETE | `/v1/sessions/{id}/targets/{host}` | Stop reading one of `targets` → the same without `added`, always with a `note`. 404 if it isn't one: only the list counts, not a wildcard that covers it |
| POST | `/v1/sessions/{id}/network` | A bad line for the session's phone: `{line: "slow" or "lift", for_secs?}` → 201 `{line, id, left_secs, warnings?}`. `?if_safe=1`: refused (409) in a session that lets writes through. `?agent=1`: an agent asks; refused (409) unless [a person lets agents do that](#what-agents-may-do), and over as soon as they no longer do. `?instance=`: only for the very session that creating it gave this for. See [a bad line](#a-bad-line) |
| GET | `/v1/sessions/{id}/network` | `{line, id?, left_secs?, by?, ended_early?}`: `line` is `off`, `slow`, `lift` or `ending`. `by`: who switched it on, as their `Armed-By` header says: a label, no proof |
| DELETE | `/v1/sessions/{id}/network` | Switch it off → the same. It takes up to 15 seconds, and then may say `ending`. `?id=`: only the line that got this number when it was switched on; if another one is on, that goes on, and the reply is about it |
| POST | `/v1/sessions/{id}/reset` | Clear counters and flows, keep rules. With `?agent=1` only in a session [that an agent made](#what-agents-made). A request that began before it touches no rule and no count of the new run, and gets no row: a read goes on, a write that is still arriving, or held back by a rule, gets a 403 and is not sent |

A default session (`default`) always exists for clients that never create one, and can't be ended. Routing: own proxy
port, then WireGuard peer (by name: a new phone under an old name gets its session, `allow_writes` included), then an `X-Fault-Session: NAME` request header that names an existing session (browsers), then source address. The header
is stripped before forwarding. On a port or a phone with a session of its own, one that names another session is a 403, `blocked` with a `reason`, and nothing is sent. A host is decrypted if any session targets it; a session that doesn't target it
forwards the request unchanged, unless it is a write: those need that session's own `allow_writes`.

### Changing the targets

- **With the first target a session takes in every host that its rules name,** used-up and expired rules too, in the same step. It read them only because of those rules, and
  with a list of its own it reads no other. `added` names them all; it is empty if the host was there. A rule armed later for a host outside the list is never served, and says so.
- **Adding can let a write out too, if the session has any `allow_writes`:** a rule for any host may send the write on, or be used up by a request to the new host. Then
  `note` says "Added, a write may reach the real API." Without `allow_writes` it never does.
- **Taking one away always warns:** "Undone, a write may reach the real API." With the last one gone the session reads what its rules name again: `hosts` shows it.
  New connections to that host go by unread. On one that is open, and for an upload under way, the session's rules no longer count, and a write gets a 403 or, if `allow_writes` covers it, is real.
- `?if_safe=1`: refused where there would be a `note`, a 409 with that sentence as its `detail`, and nothing changes. `?rev=N`: only if `targets_rev` is still N, else a
  409. It moves when a target is added or taken away and when a rule is armed or undone. So a yes that somebody gave is for what they saw, and never for another session of that name.
- **No MCP tool adds a target:** it would stay for everybody who uses the session. An agent names the hosts of a session of its own when it makes it. In a session without `targets` a rule still makes
  its host read while it is armed, an agent's too, and the first target takes that host in for good: `warnings` names each such host.
- `warnings`: the hosts that came along with the first target, and the session's rules that are never served as things are, and why. The list isn't saved: after a restart it is what `serve` was given.

### A bad line

Only over WireGuard, and only for a session with a phone of its own (`client.wireguard_peer`), else a 422. It slows the **whole** phone, other apps too. `slow`: 1.6 Mbit/s down, 0.75 up, 150 ms there
and back, for `for_secs` (1 to 600, 600 without it). `lift`: nothing passes for 10 seconds, then all of it. Nothing is lost, so a `lift` shows how an app bears the 10 seconds, not how slowly a transfer gets going
after a real one. It ends with its time, its session, its phone and the daemon.

- **A write that the line holds is judged by the rules it was sent under.** So while any line is on, every call that can change that waits first: making or ending a session, a reset, arming, undoing, adding or taking away a
  target. The lines go off, let go of what they hold, and the change is made when all that the phones had begun is judged. What a phone begins within 5 seconds of the last thing that its line delayed counts as begun: a payment
  often comes a moment after the answer to something else. Then `slow` goes on. A `lift` stays over: its session's `ended_early` says after how long and by whose change, and the change's own reply says it in `warnings`.
- **`verify`, `summary` and a `wait` don't wait for the line.** While it is on or ending, they say too that a request may still wait in it.
- **Every verdict says that the line was bad:** "This phone's line was bad on purpose for 10 s of this run: 0 of 0 requests met it." It stands in `unchecked` of `verify`, `summary` and the session's end, and in the 408 of `wait` and
  `flows/wait`, also when the line has long been good again. An app that gave up before its first packet came has made no request, and then "no payment was sent" may only be the line. It changes neither `passed` nor an exit code.
- **After 15 seconds the call gives up:** a 409 with `busy`, by which a program can tell it from others: nothing was changed, and so many connections still have something under way, such as those of a phone that fell asleep in the middle of a request. A session whose
  `ttl_secs` have passed ends at a later turn.
- **Switching it off waits in the same way, and is the way out.** What hasn't come after 15 seconds never was judged: its connection is closed, and an `abandoned` row says why. So it is at the end of the line's time. Only a
  connection with a request that has reached its server and waits for the answer stays: closed, the app might send it again. Until that answer the line reads `ending`, and changes go on waiting.
- **Undoing goes on when whoever asked hangs up:** an app that quits, or Ctrl+C. That is so for a rule, for all rules, and for switching off; never for arming.
- **It reaches the phone's other apps too, on hosts that nobody reads:** one that gives up on a payment and sends it again can pay twice, as on any bad network, and no `allow_writes` has a say in that.
- **Another session's own rules don't wait:** arming, undoing, `fail`, a changed answer and a reset, where that session names its `targets`. They never judge this phone's requests.
- **What the wait can't help:** a rule that runs out by itself while a write is held, by its `window_ms` or because another request used it up. In a session with `allow_writes` that write is then real.
- **There a write can also be real twice:** the app gives up on the one that the line holds and sends it again, and both are let through. That is so if it leaves its first connection as it is; one that hangs up takes the first one back. `warnings`
  says both when the line goes on.
- An app that needs longer than those 5 seconds sends its write under the new rules. So does one that sends an HTTP/1 request before the last one is answered.

**Which requests it met:** a flow has `network`, `slow` or `lift`, if the phone's line was bad at some moment between its beginning and its end; of two lines the one that lasted longer there. That doesn't say that the line slowed it:
nobody can tell. So it is there also while a change holds the line off for a few seconds, and until all is judged after the line was switched off. An open WebSocket gets it when the line goes on. A connection that passes unread has
its row from the moment it opens, so a line that comes later isn't in it. Only the phone itself crosses its line: whoever else names its session in a header has no `network`. The summary's `on_bad_line` counts these requests.
An older daemon has neither field, and that is no word about the line: ask `features` first.

**Where else it is seen:** `/v1/health` has `bad_lines`, `/v1/devices` a `network` for the phone, `doctor` a warning with the command that ends it (exit code 0: nothing is broken), and the daemon's log a line when it goes on and when it is over.

A daemon that has this lists `network` in `/v1/health`'s `features`.

### Counts and clocks

- **`armed`** leaves out a rule whose `times` are used up or whose `window_ms` has passed. A reset arms it again.
- **`faults_served`** counts the requests a rule answered, changed, slowed or failed since the session was created or
  last reset. A block rule counts. A missing write grant, a plain pass-through, a reroute on its own or a backend
  failure does not count. A delayed reroute counts because the rule slowed it down, and so
  does a request the app abandoned (or that was dropped) once a rule had held it back.
- **`rules_rev` and `flows_rev`** say whether there is something new, so that a program can watch many sessions with this one list. Compare them for
  different, not greater. `rules_rev` changes when a rule is armed, disarmed or matched, when a target is added or taken away (whether an undo asks can depend on it), and at a reset; not when a `window_ms` runs out by itself. `flows_rev`
  changes when a flow is recorded or finished, and at a reset; not for a request that has no answer yet.
- **`started_ms`** is when the session started, in milliseconds since the Unix epoch. `at_ms` in a flow and in a mark
  counts from it, so `started_ms + at_ms` is the clock time. A reset doesn't move it. shortcut: `at_ms` follows the
  machine's steady clock, so after a sleep or a clock change the sum can be off by that much; compare `at_ms` values.

## Saved runs

Check health for `saved_runs_v1` before opting in. Set `save_run: true` at creation and keep the
`run_id` returned alongside `name` and `port`. If you lost the create reply, find the ID in
`GET /v1/sessions` (CLI: `session list`). Check that this is still your session before ending it with
`DELETE /v1/sessions/{id}?run_id=ID`. The ID is 32 lowercase hexadecimal digits. A missing or
mismatched ID on a recording session, or an ID for an ordinary session, returns 409 before ending. A missing session returns 404.
Recording sessions cannot reset. End and create another instead. The default session cannot
record. A session that never ends explicitly is never saved, including on idle expiry or shutdown. The
daemon's log then names the run that is lost.

The usual end summary includes `run` with `id`, `state` and `verdict` for recording sessions.
States are `saved`, `failed` before publication and `uncertain` when durability cannot be confirmed. In each case the session ended.
After a lost response check the ID. Do not retry by session name. Final expectations alone determine
`pass` or `fail`. No expectations gives JSON null. Live summaries and optional explicit HAR exports
retain their existing behavior and may contain more detail than a saved run.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/runs` | `{runs: [...headers], skipped: 0}`, newest commit first |
| GET | `/v1/runs/{run_id}` | The complete saved record |
| DELETE | `/v1/runs/{run_id}` | Remove that one record and return `{deleted: run_id}` |

The daemon stores one private JSON file per run under `~/Library/Application Support/zesty/runs`
on macOS or `~/.local/share/zesty/runs` on Linux, or, when it was started with `FAULT_PROXY_HOME`, in `runs` in that folder.
All daemons with the same folder share this history, and so do all of one OS user that have no folder of their own. A control bearer grants read and delete
access. Keep it private. Directories for zesty and runs are 0700, files 0600. Linked paths below
your home or the named folder are refused. If you version your home directory, exclude this folder. Publication is atomic. One request
uses the store at a time. While it is busy, creating a recording session or reading history waits two
seconds, then returns 503. Ending a recording session waits up to 30 seconds, since the session is
already gone, then returns `failed` alongside its summary.

**Whatever you put in rule IDs, check names, match patterns or the optional label is stored as written.**
Keep secrets out of them. Set `label` at creation only with `save_run: true` (1–80 characters,
nonblank, no control characters). Host, path, path regex and methods come from the tester.
A rule made from a captured flow
(`fixture from-flow`) holds that request's real host and path: put `{id}` in place of an id before arming it.
Header, query and body conditions are flags only. Their keys and values stay out of the file.

The header includes daemon version, session start and save times in Unix milliseconds, commit
order, verdict, flow total and `unread`: how many of these zesty read nothing of, as they passed by or were refused. A write in one
is in no check. Runs from before 0.5.2 don't have it. `talked`: over how many WebSockets the app sent something it was allowed to, which no check sees either. `on_bad_line`: during how many requests the phone's line was [bad on purpose](#a-bad-line); each of them has `network`; and `bad_line_secs`: for how long, absent when it never was. Runs from before 0.7 have none of these. A rule with a `sequence` has no `status`. Active rules appear in final priority order, followed by disarmed
rules. Each flow's `rule` is a one-based position in that list, so reused IDs remain distinct.
Checks record expected and observed counts, the time limit if given, and the result.
The newest 10,000 flows include unfinished streams and connections. A WebSocket's flow keeps its message counts, as no check sees what is sent over one. The header's `total` counts earlier
ones too. `at_ms` is relative to session start. Traffic hosts and paths use aliases within this run.
No headers, queries, bodies, screenshots, marks or HAR copy are saved. Explicit HAR export is separate.

Listing creates no folders. It reads each file's header and checks its ending. `skipped` counts the files
that failed. Show reads the whole record, so a listed run damaged in the middle returns 503. Delete goes
by name alone and also removes a damaged run, or one from a newer version, if you know its ID. The
file names are the IDs.
After publication the daemon prunes readable runs oldest first at 30 days, over 2,000,000,000
bytes or over 1,000 runs. A future timestamp defers aging only that run. Cleanup is best effort
and recurs on the next save. A write cut short by a crash is removed the next time the history is read or
saved to. Skipped files stay on disk outside these limits. Nothing can be pinned yet.

## Rules and scenarios

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/sessions/{id}/rules` | Arm one rule (body = a rule from [01](01-rules.md)); `?position=first\|last` (absent: first, but behind a [`fail`](#one-fault-from-a-few-words) for such a request, if it would let that go on; with `?behind_answers=1` such a rule goes behind every rule that holds a write back, also when asked to be first) → `{id, arm, warnings}` (`arm`: this arming's token, for `DELETE ...?arm=`; `warnings`: why it will never be served in this session, when it won't: its host is no target, or it needs the backend for a write that `allow_writes` doesn't cover) |
| GET | `/v1/sessions/{id}/rules` | List with hit counts, remaining limits and [the rule itself](#reading-a-rule-back) |
| DELETE | `/v1/sessions/{id}/rules/{rule}` | Disarm one. `?arm=N` (the token arming returned): only that arming, so a rule someone re-armed since under the same id is left alone (404). `?if_safe=1`: refused if undoing it could let a write reach the real API, as far as this session shows (`real_after`): a 409 with the sentence of [`if_undone`](#what-each-rule-does-and-whose-it-is) as its `detail`, and nothing changes. Looked at and removed in one step, for a program that undoes without asking. A daemon that can do it lists `disarm_if_safe` in `/v1/health`; 0.4 refuses the parameter with a 400 and undoes nothing. → `{disarmed, note}` or `{disarmed, now}`: `note` is a warning, a write can reach the real API now; without one, `now` says: "Undone, this session still lets no write to its targets through." |
| DELETE | `/v1/sessions/{id}/rules` | Disarm all; `?if_safe=1` as for one; `?checks=1` takes the expectations along, in one step → `{disarmed: "all", count, checks}`: how many there were, and how many expectations stay; `note` or `now` as for one, unless nothing was armed |
| POST | `/v1/sessions/{id}/fail` | Arm one fault from a few words, and say what will happen: see [One fault from a few words](#one-fault-from-a-few-words) |
| POST | `/v1/sessions/{id}/scenarios` | Arm a rules document (its rules, expectations and redact keys) → `{armed: [ids], arms: [tokens], warnings: [...]}` (`arms[i]` is `armed[i]`'s token, for `DELETE ...?arm=`): what it won't do in a running session (its targets and allow_writes stay as the session was created; a rule that will never see a request) |
| POST | `/v1/lint` | Validate a rules document without arming it. `warnings`: rules that never see a request, or act on fewer hosts than they name (only for a document with `targets`) |

### What each rule does, and whose it is

Every rule in a reply (`GET /v1/sessions/{id}`, `.../rules`, the summary) has its counts and:

| Field | Meaning |
|---|---|
| `says` | What it still does, in one sentence for a person: "The next GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy." It names headers and query keys, never their values, and nothing of a body. What the rule's author wrote is in quotes, unless it is plainly a path. It promises no more than is certain: "Unless pay takes it first, ..." when another rule comes before it, the hosts that are really read when the rule means more, "if allow_writes lets it" when an entry might, and "Does nothing: ..." when the session blocks all it is for |
| `by` | Who armed it: `command line`, `rules file`, `npm`, or what the program of an agent calls itself. A client says so in the header `Armed-By` (40 printable characters at most), or with `--by` on the command line. **It is a label, not proof,** and may be a person's name: it is in no flow, HAR or saved run. Absent when unknown |
| `agent` | `true`: an agent armed it, over MCP. Absent for everybody else. [Agents undo only such](#what-agents-made) |
| `spent` | `true` when it does nothing any more: its `times` are used up, or its `window_ms` is over |
| `real_after` | `true` when a write may reach the real API once this rule is undone. **Ask before you undo it.** It rests on the session alone, so it is the same for all its rules, for reads, used-up and expired ones too: `true` if the session has any `allow_writes`, or no `targets` of its own (its rules then name the hosts it reads). With `targets` and without `allow_writes` it is never there: that session lets no write to its targets through, whatever is undone. It warns more often than needed, on purpose: rules share their counts among methods, and an upload is judged by the time it began |
| `if_undone` | With `real_after`: a sentence to ask with: "Undone, a write may reach the real API." |

The session's reply also has `if_all_undone`, the same for disarming all of them at once. Disarming one or all gives the sentence as `note`.

### Reading a rule back

Each entry of `GET .../rules` has the `rule` as it was armed, to show, copy or arm again, and `withheld`: JSON Pointers to
the values in it that a note replaces. **Arm it again only when `withheld` is empty**, or the note is what gets served.
Anyone with the control secret can read this, so these stay in the daemon:

| Withheld | Why |
|---|---|
| The value of a header, a query field or a JSON field, wherever it is in the rule, whose name looks like a credential or is a redaction key | It may be a real token, or personal data |
| Text: `body_text`, and a string given as a whole `body`, `merge`, `set` value or body check | Text can't be checked |
| JSON too large for the reply | Below |

[What is masked by name](#what-is-masked) is the same as in captured bodies. Names, paths, patterns and descriptions are
returned as written: keep secrets out of them.

**One reply holds at most 64 KB of rules.** They are filled in from the first. A body that doesn't fit is withheld; if the rest of
its rule doesn't fit either, `rule` is absent and `withheld` is `[""]`, the whole rule. Its id and counts are always there.

A generated `id` is beside the rule, not in it. `body_file` is the path as written, never the file's contents. The rule is in no
other reply: not the summary, a HAR, a saved run or [an MCP tool's](03-mcp.md).

### What is masked

In rules read back and in captured bodies, and so in a HAR with bodies and in a fixture made from a flow. **It goes by name.**

| Name of | Masked when |
|---|---|
| A header or query field | It contains `auth`, `token`, `secret`, `password`, `passwd`, `passcode`, `pwd`, `otp`, `key`, `session`, `cookie`, `signature`, `credential`, `jwt`, `csrf` or `bearer` anywhere, even in `author`. Marks don't count: `Pass-Word` is masked |
| A JSON field | It contains `token`, `secret` or `session` anywhere, except in `secretary`, `tokenized` and words like them. Or one of its words says so, split at marks and capitals: `basicAuth` and `otp_code` are masked, `author` and `hotpink` are not. `pass_word` counts too |
| A JSON field with `key` | It also says what the key opens: `api`, `access`, `private`, `secret`, `signing`, `encryption`, `client`, `session`, `auth`, `master`, `shared`, `hmac`, `ssh` or `webhook`. So `api_key`, `apikey` and `privateKey` are masked; `key`, `sort_key` and `publicKey` are not |
| Any of these | It contains `email`, `phone`, `address`, `birth`, `dob`, `account_number`, `accountnumber`, `card`, `iban` or `sort_code`, or one of the session's own `redact` keys, whether or not the session captures bodies |

A secret under any other name stays visible. So does one inside a longer string, or in a pair such as
`{name: password, value: ...}`. Add a name to `redact` to mask it. Captured bodies have no headers or query.

## Flows and evidence

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/sessions/{id}/flows` | Newest first. `limit` (default 100, max 1000), `host` (as in rules, so `*.example.com` too), `outcome`, `path` (rules path syntax), `method`, `status`, `rule`, `since` (flow id, exclusive). With `since`, the page is the oldest `limit` matches after it, so polling with the newest id seen skips nothing among the flows still kept (the newest 10,000 per session). Values are percent-decoded, `+` as a space (send a literal plus as `%2B`); a bad value is a 400. `waiting`, when there are any: the requests that have no answer yet, whatever the filter (100 at most): `{method, host, path, rule?, waiting_ms}`. `rule` is the one a request met, which may hold it back; without one it waits for the API. A paced flow changes outcome in place (`throttled-pending` to `throttled` or `throttled-incomplete`, `failed:slow_body-pending` to `failed:slow_body`, or `failed:slow_body-incomplete` if the app or the API broke it off): a `since` cursor passes it while pending, so re-read pending ids by id, or follow the stream below |
| GET | `/v1/sessions/{id}/flows/stream` | The same flows as they happen, including paced completions and tunnel closures, as server-sent events: see [Following flows](#following-flows) |
| GET | `/v1/sessions/{id}/flows/{flow}` | One flow, plus `curl`: a cURL command for its method and URL (null for a connection-only flow) |
| GET | `/v1/sessions/{id}/flows/{flow}/explain` | What the rules armed now would do with that request: see [Dry run of a flow](#dry-run-of-a-flow) |
| GET | `/v1/sessions/{id}/flows/{flow}/body` | The captured JSON body of an answer the API gave, also of one that came late by `latency_ms` or a `forward` delay, [masked by name](#what-is-masked) (sessions with `capture_bodies` on, optional `redact` key list). The body streams to the client unchanged while a copy is kept: JSON up to 256 KB, the last 50 per session. An answer asked for before capture was turned off is not kept, also when it was turned on again. Nor is one of another server (`to`), or one slowed by `down_kbps`: uncompressed it would be longer, and later than at that speed. The backend is asked for an uncompressed reply (`Accept-Encoding: identity`), whatever the app asked for: a compressed one can't be kept. A HEAD or a request for a range is left as it is |
| POST | `/v1/sessions/{id}/flows/{flow}/change` | `?if_safe=1`: refused (409, with the `rule`) where it would replace a rule that holds back a write the session lets through. Give the app a changed answer to its next request like this one: see [Changing an answer](#changing-an-answer) |
| POST | `/v1/sessions/{id}/capture` | `{on: true}` keeps answers from now on, `{on: false, turn?}` stops and drops the kept ones → `{capture_bodies, turn?}`. Each time it is turned on gives a `turn`. Give it back when you turn it off: answers are kept until everyone who asked is done, and `capture_bodies` says whether they still are. Without a `turn` they stop for all, with `?agent=1` for all agents. Creating a session with `capture_bodies: true` gives one too, `capture_turn` |
| — | `http://fault-proxy.test/` through the proxy | The CA certificate as a download, for a device whose proxy is set to zesty-fault-proxy (`.test` never resolves elsewhere). Over WireGuard, `http://<gateway>/` or `/ca.crt` (GET or HEAD; anything else there is a 404) |
| POST | `/v1/sessions/{id}/flows/{flow}/cut` | Cut an open WebSocket now, without a word → `{flow}`, as it reads once it is cut: `failed:cut`, `closed_by: hand`. No rule is used up, and it is no served fault. 409 if the flow is no open WebSocket |
| GET | `/v1/sessions/{id}/har` | HAR 1.2 export: method, URL (path only, never the query), status, timing (a throttled flow's time runs to the end of its paced body), `_outcome`, `_rule`, `_websocket` for a WebSocket that is over and, where there was no answer, `_reached` per request, `_network` when [the phone's line was bad](#a-bad-line) meanwhile, and `_to` when a rule sent it to another server (connection-only flows left out); response content only for captured bodies (already redacted); no header values or request bodies. `?share=1`: id-like path segments (all digits, a UUID, or 16+ letters-and-digits with a digit) become `{id}`, and no bodies or `_to` are included |
| GET | `/v1/sessions/{id}/summary` | Counts per rule and outcome, `on_bad_line` ([requests during a bad line](#a-bad-line)), expectation results, and `unchecked` as in [`verify`](#waiting-and-asserting) |

A WebSocket's flow has the method `WEBSOCKET` and changes when it is over: `websocket: {up, down, closed_by, code?, tries?}` (`up` and `down`: messages sent on), with `closed_by` one of `app`, `server`,
`rule`, `hand` (somebody cut it), `block`, `silence`, `session` and `daemon`. [One that is blocked and comes back](01-rules.md#identity-and-evidence) stays one flow: a listing has its `tries` at once, a stream within 5 seconds.
A blocked one has `to_allow`, if an entry can allow it: the `allow_writes` line for the rules file of a new session. So has a blocked write. When a session ends, its last rows say so of the sockets it closes.

When a session targets a host, the proxy closes existing unread tunnels to it. On WireGuard either
the CONNECT name or the TLS name can trigger this. The original session’s row changes from `tunnelled`
to `tunnelled-closed` with the same id and the full `duration_ms`. Its summary count moves with it.
While a row says `tunnelled`, its `duration_ms` is the time to the first byte, not how long the connection has been open.
Re-read the row by id or follow the stream. A `since` cursor past the id skips updates. Neither outcome
has a request line, so both are omitted from HAR. If no data has passed, the proxy decrypts instead.

### Forwarding and timings

A connection to a proxy port that hasn't sent its whole `CONNECT` within 30 seconds is closed. After that a
whole request head must come within 60 seconds: a browser may keep a spare connection open unused, which [isn't a failed handshake](#devices) once it has lasted 5 seconds,
and a phone may lose its Wi-Fi in the middle. A connection closed for that is a line in the daemon's log, not a flow. Between two requests one may rest for
90 seconds. The TLS handshake must be done in 60 seconds too. The body of a request may take its time, but when nothing comes of it for
3 minutes, the connection is closed: a line in the log, and an `abandoned` flow.

**Silence:** a connection that is passed on unread is closed when nothing has moved on it for 30 minutes, in either direction, and so is every connection of a phone over WireGuard.
A late answer starts the time again, also when the app has closed its side. TCP keep-alives don't: nothing moves with them. On a proxy port the app sees an ordinary end, not an error.
The reason is only in the daemon's log, as the row stays `tunnelled`.

Ordinary GET, HEAD and OPTIONS requests, including pass-through matches and `forward: {}`, can reuse an
upstream HTTP/1.1 or HTTP/2 connection within the same session instance, origin, route and HTTP version.
The daemon owns the proxy and TLS trust settings. A decrypted target can be on loopback or a private
network. A chained HTTP proxy receives its hostname in CONNECT. Tunnels to other hosts still use a
checked address and refuse private destinations by default.

A bodyless GET, HEAD or OPTIONS on a reused connection gets at most one retry, on a fresh
connection. The proxy retries if the send fails without any incoming bytes, if Rama reports
that the request was never processed (including an HTTP/2 refusal or a GOAWAY excluding the
stream), or if the server returns 408 with `Connection: close`. A GET may reach the server twice
when the first reply is lost. The flow log records it once.

A fresh connection failure or a partial HTTP/1.1 response header gives a 502. A body interrupted
after headers stays incomplete. Writes, upgrades, throttles, failures and modified forwards use
dedicated connections when they reach the upstream and are never retried.

Each upstream connection serves one request at a time, including on HTTP/2, so a stalled
download cannot hold up another stream on that connection. Overlapping requests can open
more connections. The pool keeps at most 32 idle connections and checks for five seconds
of inactivity on checkout. A longer pause can cost another TLS handshake. This narrows the
window for reusing a silently lost connection. It does not set a request deadline.
The pool retires every 30 seconds from first use. Active response bodies can finish.
The health endpoint counts incoming proxy connections only.

Flow and HAR timings include any retry in the same request. An ordinary forward is timed
through receipt of the response headers. Reuse saves TCP and TLS setup, so a warm request can appear
faster even when the backend takes just as long. Paced downloads still run through body completion.

### Dry run of a flow

`GET /v1/sessions/{id}/flows/{flow}/explain` answers "what would the rules armed now do with this request?" without
driving the app again. Nothing is sent, counted or recorded: rule limits, expectations, `wait`, the summary, the HAR and
a saved run stay as they were. The reply is `{flow, decrypted, write_blocked, rules: [{id, verdict}], result}`, with no
header value or body in it. `result` says which rule would handle the request, whether the proxy would forward
it unchanged, block it or tunnel it unread. A write refused at a rule's `forward.to` destination reads `blocked by ID`.

If the outcome depends on a sign-in header's value or a body over 1 MB, `result` contains `can't tell`. This can come
after a rule that fires by chance, as in `may be handled by ID (by chance); otherwise can't tell: ...`. The proxy
remembers whether a sign-in header was present.

Rules are judged with their counts and windows as they are now. The request comes from the history that `wait` reads (the
newest 10,000 requests, about 8 MB). 404 if it is no longer there, or if the session did not target the host at the time.
A connection that was never read, to a host that is still no target, gets an answer: `result` says so, and each verdict is `can't tell`.
Where the flow has a `reason`, such as a target's plain http, `result` gives that instead.

A verdict names both sides of a host, method or path that differs: `no match: path (rule /v1/bill, request /v1/bills)`. A query, header
or body is only named.

### Changing an answer

`POST /v1/sessions/{id}/flows/{flow}/change` takes `{body?, status?, id?, arm?}` and arms a rule, ahead of all others, for the app's next
request with that method, host and path. `body` is an edited copy of what `.../body` returned. Health lists it as `change_answer`.

- **A read** (GET, HEAD, OPTIONS) gets the API's next answer with only the edited places changed (`how: next_answer`). Values masked
  in the copy and left alone stay real. If that answer has another status than this one had, it passes unchanged, with the
  `reason` in its row, **and the change waits for the next:** after a 401 and a new token, the app gets it. If an edited place is no longer
  there, it passes too, as `rewrite-skipped` with the `reason`, and the change is used up. So is one whose request the app gave up on: its row reads `abandoned` with the change as its `rule`, and the next answer is unchanged. The
  request loses `If-None-Match` and `If-Modified-Since`: a 304 has nothing in it to change.
  A new field also needs its parent to be an object still. That is not in the rule as it reads back: arm it again from there, and only `exists` is asked.
- **In a list, a change lands on the item that was edited or on none.** The answer must have as many items, and each edited item
  must still show what the copy shows, the old value of the edited field too, with the same fields and no more. If the API added an order on top meanwhile, the answer
  passes as `rewrite-skipped`. Two items that look the same in every visible field can't be told apart.
- **A write** is answered with the edited copy and not sent (`how: instead`). **The next one like it is sent**, if `allow_writes` allows it.
  Changed to a status of 400 or more, it stays so for every later request like it, until you undo it (`until_undone: true`): an app may
  try again by itself, and that would be a real write.
- **A masked value is never served as if it were real.** Where the change would need to send one, it is a 422 that names the places to
  fill in: in a write, and in a list whose length changed or an item whose fields did. An emptied list is fine. Rows with
  masked values can't be reordered or copied either: each would be shown with another one's. Edits that look like that are
  refused too: change one row at a time. A row copied over another and then edited further is not noticed: it would be shown with the
  hidden values of the row it replaced.
- The answer keeps the order of its keys; a new key comes last. It comes on one line, whatever the API's text looked like.
- Whatever was edited, a key that is there twice in one object becomes one with the last value, and a whole number above 64 bits is rounded.
- Numbers count as edited only when their value changed: an editor in JavaScript may write 10.0 as 10, and rounds integers past 2^53.
- Without a kept copy only `status` can be changed: the session keeps no answers (409: turn `capture` on and make the app ask again), or
  the answer was not JSON, over 256 KB, compressed anyway, sent at a set speed (`down_kbps`), or came from another server or a rule.
- With only `status`, a read keeps the API's body. A write gets `{}` for a status of 400 or more, else the kept body, or an empty one when
  there is none. With a masked value in the kept one that is a 422: send a `body` with that filled in too.
- The query is not kept and the rule can't name a port, so a change meant for page 1 can reach page 2, or the same path on another port.
- A session that lists other `targets` gets a 422: none of its rules would see this host.

The reply is `{how, until_undone, note, rule, id, arm, replaced?}`; `note` says in words what happens next. Undo it with `DELETE .../rules/{id}?arm=`.

**Two changes for the same method, host and path.** Send an `id` of your own (a rule id, unlike anyone else's) and nobody replaces your
change by accident. It also lets you find the change again if the reply was lost.

| Waiting now | A new change | Result |
|---|---|---|
| Any | With the same id | Replaces it |
| With an id of its own | With another id, or none | 409, which names the id that holds it. Nothing changes |
| Without one (`change-flow-N`) | With an id | The same 409 |
| Without one | Without one | Replaces it: the daemon can't tell whose it was |

`replaced` is the id of the change it took the place of. One that is used up holds neither its request nor its id. It is removed when a change
for the same request, or with the same id, is armed. An id that starts with `change-flow-` counts as none. An id that is waiting for another request, or that any other rule has, is a 409 too.

With `arm: false` nothing is armed: `rule` is then one to keep, for any number of requests, with id-like parts of the path as
`{id}`; in a list it goes by position. Its id is yours or `from-flow-N`, so it can be armed beside a change of the same flow. In a saved run the armed rule shows its id, `change-flow-N` or yours as written, but no host or path: they are real traffic.

### One fault from a few words

`POST /v1/sessions/{id}/fail` makes the rule, arms it ahead of all others and says in words what will happen. The command line, MCP, the npm client and
the app all use it, so they do and say the same. Health lists it as `fail`.

| `what` | The app gets | Needs | Holds |
|---|---|---|---|
| `error` | `status` | `path`, `status` (400 to 599) | A read once, a write until undone. No `method`: GET, or a 422 that asks for it when the session lets some writes through |
| `slow` | The real answer, `seconds` late | `seconds` (at most 600) | Once with a `path`, else until undone |
| `no-connection` | Its connection cut | | Until undone |
| `cut` | Its WebSocket cut off, `seconds` after it opens (at most 3600; absent: at once). Only sockets that open from now on | | Once with a `path`, else until undone |
| `payment` | 402, or `status` | `path` | Until undone |
| `login` | 401, or `status`, for every request, also the one that would refresh the login | | Until undone |
| `empty-list` | The real answer with nothing in `list` | `path`, `list` | Once |

- **Also:** `method` (absent: every one; `error` and `slow` with a `path`: GET; `payment`: POST; `empty-list`: GET), `path` as in a rule (absent, where it isn't needed: the whole host), `host` (needed with more
  than one target), `times`, `until_undone: true`, `id`.
- **`list`** is a name such as `bills`, or a JSON pointer, `""` when the answer itself is the list. It is checked against the newest kept answer to that path, if there is one.
- **A write that fails stays failed until it is undone.** An app, a browser or a person tries again, and that would be real. For a write that `allow_writes` lets through,
  `times` is refused unless `then_real: true` says that this is meant.
- **What it says holds.** A `slow` or a `cut` goes behind any other fault that `fail` made, and behind a rule armed by hand that answers such a write, or such a socket's opening, itself. `note` names it: "fail-1 still answers POST /v1/payments itself." If that rule takes every such request, `note` begins with "Nothing is cut" or "Nothing is slowed". A rule
  armed by hand later goes behind a `fail` too if it would let the request go on, with a warning; `?position=first` puts it ahead, with another.
- **`guess: true`** fills in a missing payment path or list from the newest requests, and says so in `guessed`. It only works with `arm: false`: look at it, then arm it with every value named.
  Without `guess`, a missing value is a 422 that names what it could be.
- **422 too** for what can't work, with the way out: a session without targets, a host that is none, a delay for a write the session blocks.

The reply is `{note, until_undone, outcome, guessed?, matching, warnings?, rule, id, arm}`. `note` is the sentence for the person. `outcome` is what a request it was served to reads, so what to
[wait for](#waiting-and-asserting). `matching` is `{count, of}`: how many of the newest 40 requests it would have been for. `arm: false` arms nothing and has no `id`. Undo it with `DELETE .../rules/{id}?arm=`.

### Following flows

`GET /v1/sessions/{id}/flows/stream` stays open and sends every change in the session: first what is still kept, then
each flow as it is recorded and again when a paced body finishes or a tunnel closes because its host became a target. Each event's `data` is JSON.

| Event | `data` | Meaning |
|---|---|---|
| `flows` | `{flows: [...]}` | New and changed flows, oldest change first, at most 1,000. One with an `id` you already hold replaces it. The only event with an SSE `id` |
| `reset` | `{}` | The rows you hold are not this session's any more: drop them. Sent when the session is reset, or when the cursor you resumed with is older than this session's last reset (a new session of the same name, a restarted daemon). A cursor from another session that is still live can't be told apart: keep a cursor with its session. The stream goes on |
| `gap` | `{}` | Changes you had not seen were dropped to make room (the newest 10,000 flows are kept). What follows is what is left |
| `end` | `{}` | The session ended, and you have its last flows. The response ends (over HTTP/1.1 the connection may stay open) |

- **Resuming:** the SSE `id` is a change number, not a flow id. Send the last one back as `Last-Event-ID` (or `?since=`,
  which the header overrides) and the stream continues after it, with nothing missed or repeated. Without one, or with
  `since=0`, it starts from the oldest flow kept. `reset` and `gap` are always followed by a `flows` event carrying the
  new `id`, even if it has no rows. After `end`, don't reconnect: a session of that name made later is a different one.
- **`batch_ms`** (default 16, at most 1000): how long to gather changes before sending them as one event. A backlog
  is sent at once, in events of 1,000 flows.
- A slow client is never queued for: it gets larger events, or a `gap` once it falls 10,000 flows behind. Read events as
  they arrive and do the slow work on all of them at once, not once per event.
- An open stream counts as activity, so a watched session doesn't expire; its idle time starts when the stream closes. A
  viewer should stream only the session on screen, or a crashed test's session and port stay for as long as it is open. A
  comment line every 15 seconds keeps a quiet connection open.
- A daemon that has the stream lists `flow_stream` in `/v1/health`'s `features`. Check that first: an older one answers
  404, as a missing session does.
- A browser's `EventSource` can't send the `Authorization` header; use `fetch` and read the body.

## Waiting and asserting

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/sessions/{id}/mark` | `{mark, at_ms}`: a point in the session's time (`at_ms`: the same moment as a flow's `at_ms` counts it). Take it right before an action; `flows/wait?after=MARK` then counts only requests that started after it, so a request already in flight (a background refresh) can't stand in, however late it finishes. It shows a request started after the mark, not that the action sent it. A mark is daemon time, not tied to one session: hold the same session from the mark to the wait (a replacement started in between isn't refused until the wait begins). Arming tokens likewise hold for one daemon's life |
| POST | `/v1/sessions/{id}/flows/wait` | Block until `count` (default 1, at least 1) flows with a final outcome ([`abandoned`](01-rules.md#identity-and-evidence) included: add `status` or `outcome` to tell it from an answered one) match the flow filters (`rule`, `status`, `outcome`, `path`, `method`, `host`; query string) → `{matched, flows: [ids], rows: [the newest 20 of them]}`, or 408, which says what came instead; `timeout_ms` (default 5000, max 120000). Only flows of this run: requests that started at or after the last arm or reset (exact times) and, with `since`, after that flow id too (a log position); with `after`, only requests started after that mark (see `mark`). 409 if the session ends, is replaced or is reset meanwhile. "The fault was served", where `wait` is "a request arrived" |
| POST | `/v1/sessions/{id}/wait` | Block until `count` requests match: `{match, count?: 1, timeout_ms?: 5000}` (max 120000) → `{matched}`, or 408. Counts requests since the session's last arm or reset; `?since=<ms>` reaches that far back instead. A `count` of 0 is refused, as no wait can show that nothing came: use an expectation with `count: 0` |
| POST | `/v1/sessions/{id}/expect` | Add expectations |
| DELETE | `/v1/sessions/{id}/expect?name=NAME` | Take back those with that name → `{dropped, count, expectations}`: every one of that name goes, and `count` says how many. 404 without one; 409 in a session that records a saved run, whose verdict rests on them |
| POST | `/v1/sessions/{id}/verify` | Check expectations now → `{passed, expectations: [{name, count, wanted, passed}], requests}`. `wanted` is the expectation's own `count`: a number, or `{min?, max?}`. `passed` is null without expectations. `requests`: how many the session's targets got since it began or was reset; with 0, a `count: 0` holds though the app may never have used the proxy. A WebSocket's opening is among them only for an expectation that names `WEBSOCKET`; with several expectations it is the number for the one that has the fewest. `unchecked`, only when there is something to say: that the app sent something over an allowed WebSocket, which no expectation checks, and that the phone's line was [bad on purpose](#a-bad-line) in this run |

`wait` is how a test synchronises with the app ("wait until the app has called /bills, then check the UI"). A call the app
made before the test armed its fault doesn't count, so arm first, then drive the app, then wait. `wait` reads the
request history (the newest 10,000 requests, about 8 MB, and the newest 1,000 openings of WebSockets); expectations don't, they count each request as it is
decided, from when they were armed or last reset (a request that started before then doesn't count). A `wait` on
the value of a credential header, by value or by pattern, is refused (those values are never kept): ask only that
it was sent, `{ regex: ".+" }`.

## CA

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/ca` | `sha256` and `der_base64`: the public certificate (never the key) |

## Client snippets

**Maestro** (`runScript`, runs on the host):

```js
// arm-fault.js — env passed by the flow: RULE (JSON text), SESSION, FAULT_PROXY_SECRET
const res = http.post(`http://127.0.0.1:8790/v1/sessions/${SESSION}/rules`, {
  headers: { Authorization: `Bearer ${FAULT_PROXY_SECRET}`, "Content-Type": "application/json" },
  body: RULE,
});
if (!res.ok) throw new Error(`zesty-fault-proxy refused the rule: ${res.status} ${res.body}`);
```

**TypeScript** ([npm adapter](../../adapters/npm/)):

```ts
const fp = await FaultProxy.connect();
const s = await fp.createSession("bills-error", { port: 0 }); // point the app or browser at s.proxy
await s.arm({ id: "bills-503", match: { host: "api.example.com", path: "/v2/bills" }, respond: { status: 503 }, limits: { times: 1 } });
await s.expect([{ name: "bills, then the retry", match: { path: "/v2/bills" }, count: 2 }]);
// ...drive the app
await s.waitForFlow({ rule: "bills-503", status: 503 });                  // the fault was served
const mark = await s.mark();
// ...tap "Try again"
await s.waitForFlow({ after: mark, host: "api.example.com", method: "GET", path: "/v2/bills", outcome: "forwarded", status: 200 }); // a retry got through
const ended = await s.end();
expect(ended.passed).toBe(true); // null, so no pass, if nothing was expected
```

## Planned (not built yet)

Attaching devices, fixtures and restore exist in the CLI (`device`, `fixture`, `restore`), not as routes yet.

- `GET /v1/state`: Targets, sessions, armed rules, counters
- More events on the [flow stream](#following-flows): `rule-exhausted`, `expectation`, `device`
- `POST /v1/sessions/{id}/record`: Start capturing bodies for matching flows to a local folder
- `DELETE /v1/sessions/{id}/record`: Stop; returns the files written
- `POST /v1/fixtures/from-flow`: Turn a captured flow into a `respond` rule + fixture file, with redaction applied
- `POST /v1/fixtures/shape`: Structure-only copy of a captured body (keys and types, no values)
- `POST /v1/devices/{id}/attach`: Route a device: `{route: adb-proxy \
- `POST /v1/devices/{id}/detach`: Undo what attach did, then read back and report
- `GET /v1/wireguard/peers/{name}/config`: Client config and QR (PNG) for one peer
- `POST /v1/restore`: Replay the journal: undo every recorded device change
