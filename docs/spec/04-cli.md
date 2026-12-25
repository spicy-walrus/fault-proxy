# 04 · CLI

One binary, `zesty-fault-proxy`. Every command that talks to a running daemon uses the control API.

| Command | Purpose |
|---|---|
| `zesty-fault-proxy serve [--port 8899] [--bind 127.0.0.1] [--control-port 8790] [--rules file \| --target HOST...] [--seed N] [--wireguard [--wg-port 51820]] [--upstream-proxy host:port [--upstream-ca ca.pem]] [--started-by LABEL]` | Run the daemon in the foreground. With another `--control-port`, every other command needs `FAULT_PROXY_CONTROL=127.0.0.1:PORT`. `--target HOST`, repeated for more, names the hosts that the session `default` reads, without a rules file: their writes are blocked, and undoing a rule there doesn't ask, as long as it has one of them. `--started-by` (1 to 32 letters, digits, `-` or `_`; default `cli`) is shown in its health; it is a label, not proof of who started it. `--upstream-proxy` sends forwarded requests and tunnels on through another HTTP proxy (tunnels CONNECT to the address zesty-fault-proxy checked); `--upstream-ca` trusts that proxy's CA when it decrypts too: it is added to the trust store for every forwarded TLS connection, since the upstream sits in front of all of them |
| `zesty-fault-proxy start [options of serve]` | Start `serve` in the background, unless it runs already, and say what it [reads](#start-and-stop). Its address is `FAULT_PROXY_CONTROL`, so there is no `--control-port`, and its `started_by` is `start` |
| `zesty-fault-proxy stop [--anyway]` | End what `start` started, and nothing else. In use, it says what would be lost and stops nothing: exit 3 |
| `zesty-fault-proxy mcp` | MCP server on stdio; needs a running daemon |
| `zesty-fault-proxy status` | Health, CA fingerprint and the session summary |
| `zesty-fault-proxy session new NAME [--save-run [--label LABEL]] [--port 0] [--peer P] [--source IP] [--rules file \| --target HOST...] [--seed N] [--ttl SECS] [--capture-bodies] [--no-cache] / list / end NAME... [--run-id ID] [--har file [--share]]` | Sessions: one per device or test. `--target HOST`, repeated for more, names the hosts to read, without a rules file. `--ttl` ends an idle session: no traffic, and no command that names it, also one that only looks (`session list` doesn't count; a wait counts for as long as it runs) (default 1800 s with only `--port`, which closes, else never): a device or browser still connected then carries on without its rules and write block. `end` saves the HAR from the same step, staged so an existing file is never left half-written; exits 1 if an expectation failed, 3 if a session could not be ended or the HAR not written |
| `zesty-fault-proxy session list --news MARK [--wait 30]` | For a program that shows the sessions: waits until the list is another than the one with that `mark`, prints it with its new `mark` and ends; after `--wait` seconds in any case. Any other word gives the list, and a first `mark`, at once. A zesty that gives no answer for 2 seconds is an error (3), not calm |
| `zesty-fault-proxy runs list` / `runs show ID` / `runs delete ID` | Manage [private runs](02-control-api.md#saved-runs). Use the ID from `session new --save-run` with `session end NAME --run-id ID`. An unconfirmed save exits 3 after printing the summary. |
| `zesty-fault-proxy fail [METHOD] [PATH] FAULT [--method M] [--host H] [--times N \| --until-undone] [--then-real] [--id NAME] [--by NAME] [--print \| --json]` | Make a request [fail or be slow](#fail) without a file |
| `zesty-fault-proxy arm FILE [--by NAME]` / `disarm ID [--arm N] [--anyway] \| --all [--anyway] \| --check NAME` | Arm a rules document into the session (warnings say what it won't do in a running session); disarm. `--arm`: only if it is still that arming (`arm` in `rules armed --json`), as an id can be given out again. Where a write may reach the real API afterwards nothing is undone (exit 3), until `--anyway` says that it may. `--check` takes back an expectation |
| `zesty-fault-proxy read HOST` / `read --stop --anyway HOST` | Read this host too from now on, in a session that runs, `default` included: its requests can fail, and its writes are blocked unless the session allows them. One at a time, no wildcard. `--stop` takes it away: a write may always reach the real API then, so without `--anyway` it does nothing (exit 3). `read` warns when a write may get out by it. [All of it](02-control-api.md#changing-the-targets) |
| `zesty-fault-proxy lint FILE` | Validate a rules document, fixtures included (no daemon). A mistake in its form is shown with its place in the file (inside a rule often the rule's first line), here and in `arm`, `session new` and `rules explain` |
| `zesty-fault-proxy rules armed [--json]` | What is armed in the session, in the order it is tried: one line for each rule, with what it still does, its id, who armed it (a label, no proof) and how often it was used. `--json`: `{rules: [...], if_all_undone?}`, as the [session](02-control-api.md#sessions) has them |
| `zesty-fault-proxy rules explain FILE METHOD URL [--header 'Name: value']... [--body JSON]` | Which rule would handle that request, and why the others don't (no daemon, no counters) |
| `zesty-fault-proxy rules explain --flow ID` | What the session's armed rules would do now with a request already seen. [Nothing is sent or counted](02-control-api.md#dry-run-of-a-flow) |
| `zesty-fault-proxy flows [--path P] [--method M] [--status N] [--rule R] [--outcome O] [--since ID] [--limit N] [--json]` / `flow ID [--curl]` | Flows, newest first (redacted), a line each as [below](#flows---follow), or JSON with `--json`; stderr says when the limit was reached, and which requests have no answer yet; with `--since`, the oldest page after that id, so polling skips nothing still kept (the newest 10,000 per session; a paced flow changes in place, re-read it by id) |
| `zesty-fault-proxy flows --follow [filters] [--since ID] [--json]` | A line per request as it happens, after those still kept: see [Following](#flows---follow) |
| `zesty-fault-proxy wait --path P [--method M] [--count n] [--timeout-ms 30000]` | Until requests matching arrive (from the last arm or reset) |
| `zesty-fault-proxy reset` | Start a new run in the session: its [requests and counts](02-control-api.md#sessions) go, its rules stay, and one that was used up is armed again |
| `zesty-fault-proxy mark` | A mark in the session's time, to take right before an action |
| `zesty-fault-proxy wait-flow [--rule R] [--host H] [--status N] [--outcome O] [--path P] [--method M] [--since ID] [--after MARK] [--count n] [--timeout-ms 30000]` | Until flows with a final outcome match: the fault was served by that rule, the retry forwarded. `--after MARK`: only requests started after the mark (its number, or all that `mark` printed: `--after "$(zesty-fault-proxy mark)"`) |
| `zesty-fault-proxy summary` / `verify` | Counts per outcome and rule, expectation results; `verify` exits 1 if one fails or there is none, and warns when the session saw no request |
| `zesty-fault-proxy har [--out run.har] [--share]` | The session's flows as HAR 1.2: method, URL, status, timing, outcome and rule; captured (redacted) bodies only; no header values. `--share`: id-like path segments as `{id}`, no bodies |
| `zesty-fault-proxy capture on \| off [--turn N]` | Keep the session's JSON answers from now on (redacted), or stop and drop them. `on` prints a `turn`; with it, `off` leaves it on while somebody else still wants them |
| `zesty-fault-proxy cut ID` | Cut an open WebSocket now, without a word, as when a network is lost. `flows --outcome websocket-open` lists them |
| `zesty-fault-proxy network slow [--for SECONDS]` / `network lift` / `network off` / `network` | [A bad line](02-control-api.md#a-bad-line) for the `--session`'s phone, over WireGuard only. `slow` lasts 600 seconds without `--for`, `lift` 10. It returns at once, and the line ends by itself. Before the line goes on stderr says what to heed, and so does `network --help`: WireGuard stays on, mobile data off, and nothing is paid or sent with the phone's other apps, as it can arrive twice. `off` takes up to 15 seconds; without a word it says how the line is now |
| `zesty-fault-proxy change ID [--body edited.json] [--status N] [--id NAME] [--print]` | [Change that flow's answer](02-control-api.md#changing-an-answer) for the app's next request: edit the file `fixture from-flow` wrote. A write changed to an error stays so until `disarm change-flow-ID`. `--id` gives it a name of your own, which no other change replaces. `--print` prints a rules document to keep instead |
| `zesty-fault-proxy fixture from-flow ID --out f.json` | A captured (redacted) response as a new fixture file (one already there is refused), and a rules document that serves it, to save beside it. The rule's match holds the real host and path: put `{id}` in place of an id before arming it in a session you save |
| `zesty-fault-proxy ca show \| export [--pem] FILE` | CA fingerprint; the certificate as DER (phones) or PEM (curl, Node, Python), never the key |
| `zesty-fault-proxy device attach SERIAL [--session S] [--ca] / detach SERIAL / list` | Android routing over adb, journaled (emulators via `10.0.2.2`, USB phones via `adb reverse`). `list`: [the devices](02-control-api.md#devices) the daemon knows, as JSON; with no daemon, the attached ones |
| `zesty-fault-proxy simulator attach [--replace] [--ca]` / `detach` | The iOS Simulator: a PAC on this Mac's primary network service sends the `--session`'s targets to its port, everything else direct. Journaled; one session at a time. `--replace` switches off a proxy or PAC something else turned on, and puts it back afterwards. `--ca` first trusts the certificate in each running Simulator and names them; with none it changes nothing (exit 3), and `detach` leaves the certificate there ([guide](../testable-apps.md#the-simulators-route)) |
| `zesty-fault-proxy restore` | Undo every journaled change: devices, and this Mac's PAC (through the daemon while it runs) |
| `zesty-fault-proxy wg peer add NAME --endpoint IP / config NAME --endpoint IP / list / rm NAME` | WireGuard peers (the endpoint is checked before anything is written). A running daemon takes in what was added or removed within a second; a removed phone's open connections end, `rm` names a session that stays for the next phone of that name, and its tunnel address goes to nobody else until all the others have had their turn |
| `zesty-fault-proxy doctor [--json]` | Pre-flight checks |
| `zesty-fault-proxy agents allow-writes [on\|off]`, `agents read-answers [on\|off]`, `agents slow-phones [on\|off]` | [What agents may do](03-mcp.md#what-only-a-person-can-allow) over MCP. Yours to decide; without a word it says how it stands |

The global `--session S` (or `FAULT_PROXY_SESSION`) picks the session commands act on; `default` otherwise. An empty `flows` names that session on stderr.

Exit codes: 1 when a check said no (an expectation failed or there was none, a wait ran out, `lint` or `doctor` found something), 2 when
the command line is wrong, 3 when it couldn't be done (no daemon, no such session or file).
A rules file with mistakes is a no from `lint` (1), and something `arm`, `session new` and `rules explain` can't do (3). `serve` that
can't start is a 3 too. `session end` gives 1 if any expectation failed, whatever else went wrong. A `device detach` or `restore` that leaves something to look at exits 1, and
a `restore` that couldn't put everything back 3. `wg peer rm` of a name there is not says so and exits 0, so that a script can clean up twice.

`FAULT_PROXY_CONTROL=127.0.0.1:PORT` tells the commands where the daemon is when `serve` got another `--control-port`, and
`FAULT_PROXY_HOME` moves the folder of the CA, the control secret and saved runs, for `serve` and the commands alike. An API with a
private certificate needs no upstream proxy: start `serve` with `SSL_CERT_EXTRA_FILE=ca.pem`, which adds to
the system's certificates (`SSL_CERT_FILE` would replace them).

`session end` takes several names, and one that can't be ended doesn't keep the others open; `--har` and `--run-id` are for one at a time.

Planned, not built: `summary --junit`, `record start|stop`, lint warnings for overlapping or
unreachable rules, `doctor --device`.

## What `serve` prints

The addresses go to stdout, problems to stderr. A program that starts `serve` may leave either unread: a line never holds the
daemon up. Up to 256 KB of text waits for each; past that the oldest lines go, and `(N line(s) dropped: ...)` stands where
they were, also for lines that could not be written (a full disk). When it stops, `serve` keeps only the last 8 KB of what
still waits, and gives each stream up to a second to take it: a slow reader gets the end. One that starts to read after the
exit gets what the pipe held, and if that was full (about 64 KB), those are its oldest lines.

## `fail`

```
$ zesty-fault-proxy --session app fail GET /v1/bills 503
The next GET /v1/bills on api.example.com gets a 503 from zesty-fault-proxy. The real API is not called. The one after that gets the real answer.
Undo: zesty-fault-proxy --session app disarm fail-1
```

| Say | The app gets |
|---|---|
| `fail GET /v1/bills 503` | That status |
| `fail GET /v1/bills slow 3` | The real answer, 3 seconds late. In `flows` it reads `throttled`. `fail slow 3`: every answer |
| `fail no-connection` | Its connections cut. With a method and path: only those |
| `fail /live cut 3` | Its WebSocket there cut off, 3 seconds after it opens. `fail cut`: every one, at once. For one that is open now: `cut ID` |
| `fail payment /v1/payments` | 402 for a POST there |
| `fail login` | 401 for everything, also the request that would refresh the login |
| `fail empty-list /v1/bills bills` | The real answer with nothing in `bills` |

- **A read with a path fails once,** and a path alone means a GET. If the session lets some writes through, it asks which method, as the app's own request could be a real one. A write, no connection and a whole host hold until you undo it: the next try would be real. `--times` and `--until-undone` change that. For a write the
  session lets through, `--times` needs `--then-real`.
- **A path or list that is missing** is guessed from the newest requests only when you are at a terminal, and armed only when you say yes. In a script it is an error.
- **A program names the method with `--method`,** and starts the path with `/`. Among the words, a method called `login`, `payment`, `error`, `slow` or `cut` would be the fault of that name.
- `--print` prints a rules document to keep, for `arm`. `--json` prints [the daemon's reply](02-control-api.md#one-fault-from-a-few-words).

## `flows --follow`

```
   12  served               GET     503      12 ms  api.example.com/v1/bills
```

Id, outcome, method, status, time taken, address. `(slow line)` or `(line stopped, as in a lift)` behind it: the phone's line was [bad on purpose](02-control-api.md#a-bad-line) meanwhile. A slowed reply and a tunnel are shown when they start and get a second line, with the
same id, when they end. The filters are those of `flows`; `--limit` is refused.

- Missed requests, a reset, a lost connection and the session's end are said on stderr. The command connects again by itself and goes on where it was.
- `--json`: each line is a flow, as `flows` prints it. `{"event": "gap"}` (requests are missing here; also said at the start of a session with more than 10,000, whatever `--since` is), `{"event": "reset"}` (a new run: ids may start
  again) and `{"event": "end"}` stand between them.
- Exit 0 when the session ends, on Ctrl+C, and when the reader of the output has gone (noticed at the next line). Exit 3 without such a session, or when the daemon no longer accepts the secret.
- While the daemon is stopped it keeps trying. In a CI job that runs it in the background, end the session first (`session end` is enough) or stop the command.
- Like any [stream](02-control-api.md#following-flows), it keeps its session from expiring for as long as it runs.

## `start` and `stop`

`start` returns once the daemon answers, after about 10 s at most, waiting for another start included. Its last line is what is read **now**, asked from the daemon:
go by that, not by the exit code. stdout has what went well, stderr what a person has to know.

| It finds | It does | Exit |
|---|---|---|
| Nothing at the address | Starts it: a process group of its own, with its output in `start.log` in the config folder (that of the last one that ran is `start.log.old`) | 0 |
| This daemon | Starts nothing. Options that were given are named as not applied, but for a host that `default` reads already and the port that it has | 0, with options 3 |
| A daemon with another config folder, or another program | Starts nothing, and says so | 3 |
| It ends at once, such as when a port is taken | Shows its last words | 3 |

- **While it is gone, an app that uses its main port has no connection. As soon as it runs again, that app's requests pass, and a write it kept trying
  is real,** unless the daemon reads its host from the first moment: `zesty-fault-proxy start --target api.example.com`.
- A daemon that died with the iOS Simulator attached left the Mac's route behind. The next start undoes it, also when it fails afterwards, and says so. It
  doesn't set it again: the Simulator goes straight to the real API until `simulator attach`.
- What the daemon warns of at its start, such as writes that a rules file lets through, `start` says on stderr. If it can't read that in time, it says so, and where the log is.
- Without a rules file, a `body_file` is looked up in `files` in the config folder.
- In a script that has opened other descriptors, close them for `start`: `zesty-fault-proxy start 3>&-`. The daemon keeps what it is given, so a reader of the other end
  waits for as long as it runs.
- `stop` looks at the process before it ends it: only one with the command line that `start` gives it, for this address. One that can't be looked at isn't ended.
  On Windows it looks at no process: it asks the daemon by its API, and only if that daemon holds the lock (`running-PORT.lock` in the config folder) that one which `start` started there has as long as it lives.
- `stop` counts as in use: a session besides `default` (a run being recorded in it is not saved), an armed rule, and the Simulator's route.

## `doctor` checks

Each check prints `ok`, `warn` or `fail`, what is wrong, why, and a one-line fix; exit 1 on any fail. What couldn't be looked at prints `?`, never `ok`: exit 3, if nothing failed. It changes no device and no
setting, though `adb devices` starts adb's own server if none runs. It can take a while (5 s for each phone that doesn't answer).

`--json` is for tools. Each check has `kind` (a fixed word), `name`, `status` and `detail` (the evidence), and where they apply: `device` (its
`id` in `/v1/devices`), `unknown` (true: it couldn't be looked at; `status` is `warn` then), `problem` (a sentence), `fix` (text for a person, never to be run), `run` and `undo`. `run` is the fix as a
program's arguments, given only when it undoes a change zesty-fault-proxy made: run it without a shell, and only when a person asks.
`undo` says how to reverse the fix, when it can be.

| It looks at | And is content when |
|---|---|
| The daemon | It answers. "Isn't running" only when nothing listens |
| The CA and the control secret | They are there, whole, readable by you alone (`0600`), and the CA has 30 days or more left |
| This Mac's own HTTP proxy | It is off, so that a test touches only its devices |
| The macOS firewall | It lets devices and WireGuard reach this program. Left out when the daemon is reached from this machine alone |
| Each Android device's proxy, global or Wi-Fi | It is empty, or a live zesty-fault-proxy port on this machine. One that can't be read is never `ok`. Without `adb` here nothing is said |
| Each device that `device attach` changed | Its port is still live and, for a USB phone, `adb reverse` still carries it. The fix detaches only that one, since others may be in use |
| Each WireGuard phone | It is connected (a handshake in the last 3 minutes), or its settings as saved here name an address this machine has now (it may have several). They take IPv6 into the tunnel, the daemon serves it, and it has connected |
| Each device's newest TLS handshake | It didn't fail |
| The Simulator's route | Below |

When the daemon can't be asked (a wrong address or secret, or none there), or another `FAULT_PROXY_HOME` attached the device,
`doctor` says that it can't tell and offers nothing to undo. But if nobody listens at the port that the device points to, its requests fail whoever set that, and `doctor` gives the command that undoes it.

It doesn't look whether a device has the CA, whether a phone's Wi-Fi proxy inside the tunnel still answers, or at Proxyman's settings.

`device attach SERIAL [--session S] [--ca]` sets an Android device's global proxy to a session's port (emulators via
`10.0.2.2`, USB phones via `adb reverse`), and `--ca` adds the CA to an emulator's user store. If that folder is missing it is made as Android makes it, and removed again
on detach unless another CA is in it. One an earlier version left, which Chrome can't read, is repaired
for good, so Chrome then sees any CA another tool put in it as well. Each change is journaled
in `<config>/device-journal.json` before it is made; `device detach SERIAL` and `restore` put things back and flush. For an
emulator they first wait 2.5 seconds, as Android saves a setting that late: it can be killed as soon as the command is done.
An emulator's serial is only its port. When another emulator (by its AVD's name) has the serial now, neither touches it, the journal keeps the first one, and the
message says how to undo that. The new one can be attached meanwhile. An `adb` command that takes over 15 seconds is stopped, and `restore` puts this Mac's settings back before it asks a device.

`simulator attach` asks the daemon, which journals the settings in `<config>/simulator-journal.json`, changes them, and
reads each one back; a failure at any step is undone at once. The daemon holds `<config>/simulator.lock` while attached,
so a journal nobody holds was left by a crash: the next `serve` undoes it. `serve` also undoes it on Ctrl+C and
SIGTERM, and when its terminal closes (not under `nohup`). A `networksetup` that takes over 10 seconds is stopped. `detach`
and `restore` find the daemon by the journal, whatever its port. `doctor` fails when zesty-fault-proxy's PAC is on with no
daemon behind it, on a service that no longer carries the Mac's traffic, with an older target list than the
session's, or not on at all while attached, and mentions an address left behind but off. While attached, it
warns about each app whose web pages remember an HTTP/3 route to a target, and until the session has seen a decrypted request since attaching.

`session end NAME --har FILE [--share]` saves the HAR from the same step that ends the session. The file is written
next to its target and moved into place only when complete, so an existing file is never left half-written; the
command exits 1 if an expectation failed, and otherwise 3 if the HAR could not be written.
