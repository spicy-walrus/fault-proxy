# 01 · Rules

A rules file is YAML or JSON, validated by [`schema/rules.schema.json`](../../schema/rules.schema.json)
(JSON Schema 2020-12); the daemon and `lint` refuse the same files. `zesty-fault-proxy lint <file>` validates it, fixtures included; `zesty-fault-proxy rules explain <file>
<METHOD> <url>` says which rule would handle a request (overlap and unreachable-rule warnings are planned).
Examples live in [`examples/`](../../examples/).

## File shape

```yaml
version: 1
name: billing-errors            # scenario name, used to arm it as a whole
targets: [api.example.com]      # hosts to decrypt, without https:// or a port; everything else is tunnelled unread
allow_writes: []                # host + method + path patterns of writes allowed to leave (an entry without host is for every target; an empty host: is refused)
redact: [accountNumber, email]  # extra names to mask in captured bodies and in rules read back
rules: [...]
expect: [...]                   # optional expectations, checked at session end or on demand
```

**An unquoted value arrives as it is written, or the file is refused** with its line and what to write instead. `NO`, `on` and `yes` are text; only
`true` and `false` are not. `0123`, `12:30` and `2026-12-23` are text too. Refused are values that YAML would change: `0x10` (16), `1_000`,
`+64211234`, `1e3`, `.5` and `True`. Write the number plainly, or put it in quotes. A number that only loses zeros at its end, such as `12.50`, is sent
as `12.5` with a warning from `lint` and when it is armed, in case it is text, such as a version `1.10`. Nothing changes for JSON, whether it is the whole file
or an answer pasted into it with its quoted keys. **One exception:** beside or below a key in double quotes, a number such as
`1.10` or `1e3` is still changed, without a word. Quote such a number too.

**In a mock file** (`body_file`), `serve --rules` sends every number as written. `arm` and `session new` send the file's JSON along, where `12.50` becomes
`12.5` and an id of more than 19 digits may become another one: they warn, and so does `lint`.

**List the hosts in `targets`,** or without a file: `--target HOST` on `serve` and `session new`, `zesty-fault-proxy read HOST` while it runs. In a session without any, a host counts as a target only while a rule that names it is armed: before and after that its
requests go by unread, past the write block too. A rule that will never see a request is armed all the same, with a warning in the reply.

## Evaluation

- Rules are evaluated **in file order; the first match wins**. Rules armed later through the API are
  inserted **before** file rules unless `position` says otherwise, so a test step can override a scenario. One that would let a request go on
  to its real backend goes behind a [`fail`](02-control-api.md#one-fault-from-a-few-words) for that request, unless `position` is `first`.
- A rule with exhausted `limits` no longer matches; evaluation moves on to the next rule.
- If nothing matches: safe methods are forwarded; non-safe methods hit the write block (see overview).
- The write block comes before rules that would reach the real backend: a write to a target host skips any
  `forward`, `throttle`, `pass`, or `fail` of kind `truncate` / `slow_body` unless an `allow_writes` entry
  permits it (the rule is not used up). A session takes its `allow_writes` only when it is made, from the document of
  `session new` or `serve --rules`: neither `arm` nor `fail` adds one. A `forward` with [`to`](#to--another-server) is the exception: it stops the
  write there. Rules that answer locally (`respond`, `block`, other `fail` kinds)
  apply to writes as usual.
- **Leave is for a path, not for what is sent there.** `POST /graphql` lets every mutation through, `POST /batch` every call inside it, a `DELETE` too.

## Match

All present fields must match (AND). A key that doesn't exist is refused, here and anywhere else in a rule. So is `host`, `method`, `path` or
`path_regex` without a value: it would match everything. Leave the line out if that is what you want. Strings are exact unless marked otherwise.

| Field | Meaning |
|---|---|
| `host` | Exact host, `*.example.com` (its subdomains) or an IP address. A URL or a port is refused: no host would ever equal it |
| `method` | One method or a list, in any case. Any word is allowed, but a slip such as `GETT` is refused. Default: any |
| `path` | Exact path, as it is sent: `/a%20b`. `{name}` matches one whole segment (as it is sent: `7%2Frefund` and `7%5Crefund` are one too, which some servers read as `7/refund`), `**` matches the rest (only at the end). A path no request can have is refused: a space or `ü` as such, or `{id}.json`, for which there is `path_regex` |
| `path_regex` | Alternative to `path`; anchored |
| `query` | Map of name → exact value, as you read it (`hello world` matches `hello%20world` and `hello+world`) or as it is sent, or `{present: true}` / `{absent: true}` |
| `headers` | Map of lowercase name → exact value or `{regex: ...}` |
| `body` | List of JSON Pointer checks: `{pointer: /items/0/id, equals: ...}` (`null` is a value too, and 10 equals 10.0), `{pointer: ..., exists: true}` or `{pointer: ..., fields: 3}` (an object with exactly three fields) |

In YAML, quote any path that contains `{name}` (`path: "/v1/accounts/{id}/bills"`); unquoted braces start a map.

## Actions

Exactly one action per rule.

### `respond` — answer locally, never contact the backend

```yaml
respond:
  status: 503
  headers: { content-type: application/json }
  body: { error: unavailable }   # or body_text, or body_file (path under the rules folder)
  delay_ms: 4000                 # optional: answer late (a slow backend), up to 600000
  sequence:                      # optional: successive matches get successive answers; the last repeats
    - { status: 503 }
    - { status: 200, body_file: fixtures/bills.json }
```

A `body` that is a text goes out as JSON, in quotes. With a `content-type` of your own that isn't JSON, such as `text/html`, it goes out as it is.

A missing `body_file` is an error when the rules are read: `serve --rules`, `arm`, `session new` and `lint` name it. If an answer
can't be made later, because its file was moved, the app gets a 500 with the outcome `answer-failed`, and the flow's `reason` says why.

**In a web page.** A browser hides an answer from a page of another address unless the answer allows that page; the page then sees only a
network error. So zesty-fault-proxy's own answers (`respond`, `block`, `malformed`, the write block, a 413) allow the page that asked,
cookies included, when the request has an `Origin`. A rule that sets `Access-Control-Allow-Origin` itself is left as it is, and real answers are
never touched, also when a rule changed them. Nor is the 502 for a server that can't be reached: that is a network error to a page, so it stays one.

**The real API may be stricter.** Many gateways send their own 429, 502 and 503 without these headers, so in production the page may see only a network
error where it reads our answer here. To test that, let the rule allow nobody: `headers: { access-control-allow-origin: "https://nobody.invalid" }`.

**The question before a request.** Before a JSON write, and others that need it, a browser first asks the server with an `OPTIONS` request whether the
page may send it. That is no request of the app's, so it uses up no rule and no `times`, and counts for no expectation or `wait`, except those that name
`OPTIONS`.

- **If the request itself would be answered here** (by `respond`, `block`, a connection fault or the write block), zesty-fault-proxy answers the question too,
  with a yes. No server is asked. The flow reads `served`, 204, without a rule and with a `reason`.
- **If it would go to a server, that server is asked**, without the rule's delay or change. Also when zesty-fault-proxy can't know: the question doesn't show
  the request's headers and body, so a rule that matches on them, or has a `probability`, leaves it open. So does one with `times` or `window_ms`, which
  may have run out when the request comes. Nothing changes for a page whose API allows it. If the API says no, the page sees a network error: arm the
  fault until undone, without `times`. For an API that doesn't exist yet, leave all of these out, or add a rule for `OPTIONS`.
  With `forward.to`, the question goes to that server only if none of these is in the rule; otherwise the real API is asked.
- **A rule that names `OPTIONS`** answers it as any other request.

### `forward` — send to the backend, optionally changing things

```yaml
forward:
  delay_ms: 4000                 # before sending upstream
  response_delay_ms: 0           # after the response arrives, before returning it
  rewrite:
    status: 500                  # replace status
    merge: { data: { balance: 0 } }      # JSON merge patch (RFC 7386) on the body
    set: [{ pointer: /data/items, value: [] }]
    headers: { x-debug: zesty-fault-proxy }
    only_status: [200]           # only rewrite when upstream returned one of these (default: 200)
    only_if: [{ pointer: /data/id, equals: 7 }]   # only when the real body passes these checks, as in match.body
```

A rewrite of `status` or `headers` only never reads the body: it streams through as it comes, however big or
long-lived. A `merge` or `set` needs the whole body, up to 8 MB. If it can't be done (the body isn't JSON, a
pointer is missing, the body is over 8 MB or ends with an error), the original is passed on whole (what was read
first, then the rest) and the flow is marked `rewrite-skipped`; the rule's `on_error: fail` turns that into a 502.
A body that fails `only_if` is passed on the same way.
The flow's `reason` says why. For a `merge` or `set`, the backend is asked for an uncompressed reply
(`Accept-Encoding: identity`), whatever the app asked for. The new body keeps the order of its keys, on one
line. If it compresses anyway, the rewrite can't be done.
A request with a `Range` keeps the app's own `Accept-Encoding`, or a resumed download would join two different files. A HEAD
reply has no body, so only `status` and `headers` apply.

Every reply passed on from a backend, with a rule or without, loses its `Alt-Svc` header: it invites the app to HTTP/3,
which goes past the proxy. One that a rule sets stays.

#### `to` — another server

```yaml
targets: [api.example.com]
allow_writes: [{ host: localhost, method: POST, path: /v2/orders }]   # only if writes should go there too
rules:
  - match: { host: api.example.com, path: "/v2/**" }
    forward: { to: "http://localhost:3000" }
```

Sends matching requests to that address, such as a server you are developing. `to` is a scheme, a host and a port; the path and
query stay as the app sent them. `delay_ms`, `response_delay_ms` and `rewrite` work as usual.

**Whose API is at that address, zesty-fault-proxy can't know.** With the API's own address there, or another name for it, an allowed write is real.

- **`http` only goes to `localhost` or a loopback or private IP address.** Any other host needs `https`, and its certificate is
  checked. `localhost` is the machine zesty-fault-proxy runs on, not the phone. With `--upstream-proxy` these requests go through that
  proxy too, so `localhost` is then the proxy's machine.
- **A write needs an `allow_writes` entry whose `host` names this server.** One for the real host, without a `host`, or
  with a wildcard doesn't count: it may be older than the rule and meant for another server. Without it the write gets a 403 at this rule: later rules are not tried, since one could send it to the real API. An
  entry covers every port on its host. What the other server then does with a write is up to that server.
- **The app's login stays on this machine.** `Authorization`, cookies and other headers whose name says they hold a secret are
  removed (also `Idempotency-Key`, whose name holds `key`) unless `to` is `localhost` or a loopback address, and any `--upstream-proxy` is too. A secret in a body, a query or another header still goes.
- The server gets its own name as `Host`. Its answer goes back as it is, cookies included, so a cookie it sets can replace the
  app's real login: use a test account. A redirect to that server itself is changed to name the real host; others stay.
- **If it can't be reached, the app gets a 502 (`upstream-error`).** The request is not sent to the host that the app asked instead. A rule used up by its `limits`
  stops applying, as any rule does: the next request then goes to the real API.
- A flow it answered reads `rerouted`, not `forwarded`, and carries `to`.

### `fail` — connection-level faults

| `fail.kind` | Effect |
|---|---|
| `reset` | TCP RST right after the request arrives |
| `close` | Clean close with no response |
| `hang` | Accept and never answer; `for_ms` bounds it (default: until the client gives up, at most 10 minutes). The outcome is `abandoned` if the client gives up first, `failed:hang` if it was still waiting at the end |
| `truncate` | Send headers and `after_bytes` (at most 8 MB) of the real or fixture body, then close. Reads only up to the cut, so a large or endless body is cut at once; promises the upstream's length, or one byte past the cut. The app has the headers and those bytes before the reply breaks off (over HTTP/2, a stream error). The backend is asked for an uncompressed reply, so `after_bytes` counts bytes of the text (not for a `Range`). A reply that ends before the cut, or to a HEAD, arrives whole: the outcome is `forwarded`, with a `reason`. If the real API breaks off before the cut, that is no fault of yours: a 502 and `upstream-error` |
| `slow_body` | Drip the body at `bytes_per_sec`. Its flow reads `failed:slow_body-pending` until the body has ended, and `failed:slow_body-incomplete` if it was broken off |
| `malformed` | Valid headers, body replaced with invalid JSON (or `body_text`) |
| `cut` | Only for a [WebSocket](#identity-and-evidence): it opens, and `after_ms` later (at most an hour; without it at once) it breaks off without a word, as when a network is lost. With `code: 1011` it is closed properly instead, which some apps never come back from. It takes no other request, so `method` can be left out. **It is used up when it cuts, not when a socket opens:** one that ends by itself first uses up nothing, and `times: 1` never cuts two. Undone while it waits, it doesn't cut. Ahead of a rule that answers the socket itself, such as with a 503, it lets the opening go to the real server: arm it behind that one, as `fail … cut` does. It takes sockets that open after it was armed; [one that is open](02-control-api.md#flows-and-evidence) can be cut at once. The outcome is `failed:cut` |

An option that its `kind` doesn't use is refused: `for_ms` is only for `hang`, `after_bytes` for `truncate`, `bytes_per_sec` for `slow_body`, `body_text` for
`malformed`, `after_ms` and `code` for `cut`.

### `throttle`

`throttle: { latency_ms: 300, up_kbps: 64, down_kbps: 256 }`: waits `latency_ms`, holds the request for as
long as its body takes to upload at `up_kbps`, forwards it, then streams the response body at `down_kbps` as it
arrives (kilobits a second; each at least 1, both optional: absent or `null` leaves that direction unpaced), so a
long-lived stream such as server-sent events still flows. HEAD and bodyless responses are not paced. A paced flow
reads `throttled-pending` until its body ends, then `throttled`, or `throttled-incomplete` if it ended early (the
client left, or the upstream failed mid-body), in the flow and the summary; re-read it by id to see the change.
Its time runs to the end of the body (`receive_ms` is the part after the headers). shortcut: "complete" means
every byte was handed to the connection, not that the client acknowledged the last one. The rate counts
bytes as sent, so compressed ones if the reply is compressed; `slow_body` too. HTTP trailers pass through. `fail: slow_body`
drips the real body as it streams in, never buffering it. Packet loss (`loss_pct`) is refused: a proxy sees requests,
not packets. For a share of failed requests use `fail` with `limits.probability`.

### `block`

`block: { status: 403 }` — answer locally with a fixed body naming zesty-fault-proxy. Used for explicit denies.

### `pass`

Forward unchanged. Useful to carve an exception above a broader rule.

## Limits

```yaml
limits:
  times: 2            # stop matching after 2 hits
  after: 1            # skip the first match, start on the second
  probability: 0.3    # random faults; reproducible with the session seed, again from the start after a reset
  window_ms: 60000    # only match within this long after arming
```

A limit without a value (`times:`) is refused: it would mean no limit.

A browser sends a request again by itself when a used connection breaks (seen in Chromium). So `fail: { kind: reset }` with `times: 1` is used up
without the page noticing, and if `allow_writes` lets the write through, **the second one is real**. Leave out `times` and remove the rule afterwards.

## Expectations

```yaml
expect:
  - name: submit sent once with the right shape
    match: { method: POST, path: /v2/meter-reads }
    count: 1                       # or { min: 1, max: 3 }
    body_keys: [reading, date]     # keys must exist; values are never logged
    within_ms: 10000
  - name: no retries storm
    match: { path: /v2/bills/** }
    count: { max: 5 }
```

Without expectations nothing was checked: `passed` is `null`, and `zesty-fault-proxy verify` fails. A `count: 0` also holds when the app never
reached the proxy, so results carry `requests`, how many the session saw, and the CLI warns when that is 0. A WebSocket's opening is in that number only
when an expectation names `WEBSOCKET`.

Expectation results report counts and pass/fail only. Values never appear in results or logs.

## Identity and evidence

Each rule may have an `id` (generated if absent), used once in a document. Every flow records the rule `id` that handled it and the
outcome: `served`, `answer-failed` (a `respond` whose answer could not be made), `forwarded` (to the real host, also for `pass`), `rerouted` (to a rule's `to`), `rewritten`, `rewrite-skipped`, `rewrite-failed`, `throttled-pending`, `throttled`, `throttled-incomplete`,
`failed:<kind>`, `blocked`, `tunnelled`, `refused`, `upstream-error`, `abandoned`, `dropped`, `websocket-open`, `websocket-closed`. Flows keep the path, never the query. The
run summary aggregates these per rule and per session.

**A request with a body over 8 MB is answered with 413** and `blocked`, with a `reason`, whatever the rules and `allow_writes` say: zesty-fault-proxy
reads a request whole before it decides, and 8 MB is the most it reads. It counts for expectations and `wait`, except those that check its body.
While 256 requests from one address are still sending their body, one more with a body gets a 503 in the same way. That bounds the memory for half-sent bodies of each address, and nothing else.
This machine's own addresses have no such limit. To a daemon in a container, everything on the machine it runs on is one address, and not its own.

**A WebSocket is one flow, from open to close.** What the server sends arrives. What the app sends is blocked until `allow_writes` names it: its first
message closes the socket with code 1008, and never reaches the server. Leave is for all that the app sends over that path, whatever it says:

```yaml
allow_writes:
  - { host: api.example.com, method: WEBSOCKET, path: /live }
```

- **Its opening is a request of its own kind,** with the method `WEBSOCKET` in flows, `match`, filters and `allow_writes`, though it is a `GET` on the wire. It
  is a read, and reaches the server. An entry for `GET` or `POST` gives a socket no leave, and a rule with `method: GET` passes one by.
- **What counts leaves it alone, unless it names `method: WEBSOCKET`:** a rule with `times`, `after`, a `probability` or a `sequence`, an expectation, a
  `wait`. A socket that comes back every second would use them up. A rule that counts nothing and names no method takes sockets too.
- **No expectation sees what is sent over a socket.** `POST /pay`, `count: 0` holds, whatever an allowed socket carried. The
  verdict then has a sentence of its own, `unchecked`, and the socket's flow says how many messages.
- A rule that sends it elsewhere (`forward: { to }`) needs an entry with that host, as for other writes. The socket keeps its server when the rule is undone. Another
  machine gets no `Authorization` or cookie of the app's, **but `Sec-WebSocket-Protocol` goes along, and some apps put a token there**: `reason` says so. A
  rule that would change, cut or slow the answer doesn't: the socket opens unchanged, and `reason` says so.
- The outcome is `websocket-open`, then `websocket-closed`, `failed:cut` or `blocked`. A blocked one has status 101, as its opening did reach the server.
  `websocket` holds `up` and `down` (messages carried), `closed_by` and the `code`; never what was said.
- **One that is blocked and comes back stays one flow,** with `tries` and the time of the latest. One that then only listens gets a flow of its own after 5 seconds.
- Socket.IO starts with `POST`, so it needs an entry for `POST` too.
- One message holds at most 8 MB, either way. When nothing has moved for 30 minutes, not even a ping, the socket closes. It also closes when its session
  ends or is reset, with code 1001. **An app then comes back at once, and no session of its own protects it: stop the app first.**
- A server that speaks only HTTP/2 isn't supported (`upstream-error`). A request that itself has the method `WEBSOCKET` is no opening but a write, and reads `WEBSOCKET?`.

**`abandoned`: the app left before it had an answer.** Its own time-out ran out, it cancelled, it closed its sending side, or the device cut it off, during a delay, a `hang` or
while the server was still answering. `duration_ms` is how long it waited, and `status` is null. This row answers "did my slow fault make the
app give up?", while the app stays on the screen: Android cuts the network of one sent to the background within seconds, and that reads the same. `reached` says how far the request had got, which matters most for a write:

| `reached` | Known |
|---|---|
| `not_sent` | It was sent to no server |
| `sent` | It was handed to a connection to the server. The server may or may not have received it and acted on it |
| `answered` | The server had answered, so it did receive it. The app never saw that answer |

The rule's hit stays counted, so a rule with `times: 1` is used up and a retry gets the next rule or the real answer. An app that leaves
once the answer has begun is not `abandoned`: a slowed body then ends as `throttled-incomplete`, and any other keeps its outcome. A
request cancelled while still being uploaded is `abandoned` and `not_sent`, without a rule: it reached none, and counts for no expectation or `wait`.

`dropped` is the same, but not the app's doing: a fault on another request closed the HTTP/2 connection the two shared.
