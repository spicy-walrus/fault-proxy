# The next version (draft)

**Make one request fail with one command,** no rules file. Phones come and go without a restart, and web pages can read the answers fault-proxy makes.

## Before you update: rule files that are now refused

`fault-proxy lint app.yaml` finds each of these and says what to write. `serve --rules` doesn't start with such a file.

- **`fail` with `tls_alert`, `h2_rst_stream` or `dns_fail`:** write `close`. They only ever closed the connection, though the results said something else. Their options
  `alert`, `error_code` and `dns_answer` never did anything: take them out.
- **An option that its `kind` doesn't use,** such as `reset` with `after_bytes`.
- **A path that no request can have:** `/items/{id}.json` or `/x/{a}-{b}` (use `path_regex`), `/a b` or `/müller` (write `/a%20b`, `/m%C3%BCller`).
- **A limit left empty,** such as `times:`. It meant no limit, so a fault meant for once went on. In JSON, `"times": null` is refused too.

## Upgrading

From 0.4.0 or 0.4.1: check your rule files as above, then end your sessions, stop the daemon, [replace the program](../install.md#updating) and start it with the same options. Restart any agent
that uses `fault-proxy mcp`: [three of its tools have a new name](#what-changed).

## New

- **`fault-proxy fail`.** `fail GET /v1/bills 503`, `fail GET /v1/bills slow 3`, `fail payment /v1/payments`, `fail login`, `fail no-connection` or
  `fail empty-list /v1/bills bills`. It says what will happen and how to undo it. A read with a path fails once. A write, a login or a cut connection fails until
  you undo it, because the app's next try would be real. [All of it](../spec/04-cli.md#fail)
- **The same for agents and for tests:** the MCP tool `fail`, and `session.fail("payment", { path })` in the npm client.
- **Phones without a restart.** `wg peer add` lets a phone in within a second, and `wg peer rm` puts it out and ends its connections.
- **Web pages can read fault-proxy's own answers.** A browser used to show the page only a network error. It also asks first whether it may send some requests; where
  the request would be answered here, so is that question. [How](../spec/01-rules.md#respond--answer-locally-never-contact-the-backend)
- **`simulator attach --ca`** also trusts the certificate in every running Simulator, so one command is enough. `detach` leaves it there.
- **The app** (built from source) lists the iOS Simulator on its first screen, and calls a session after its device.

## What changed

- **MCP:** `fault_status`, `fault_delay` and `fault_connection` are gone; `fail` takes their place, `mock_response` and `rule_arm` do the rest. A call to an old one is an error that
  says so.
- **A rule by hand that lets requests go on** is placed behind a `fail` for the same requests, unless `position` is `first` (in the API and the MCP tools). The reply says so.
- **A browser's question before a request** (`OPTIONS`) uses up no rule and counts for no expectation or `wait`, except those that name `OPTIONS`.
- **A removed phone's address** in the tunnel goes to another only after all the others have had their turn.
- **`probability` starts again after a `reset`,** so a run can be repeated. A script that resets to get other draws gets the same ones now: give the session another `seed`.
- **`query`** compares what the app meant: `hello world` matches `hello%20world` and `hello+world`. A value written as it is sent still matches. Names are read the same way, so
  `q: { absent: true }` doesn't match a request with `%71=1` any more.
- **A phone or a proxy port with a session of its own can't use another session.** A request there whose `X-Fault-Session` header names a different one gets a 403, isn't sent,
  and is `blocked` with the reason in `flows`. It used to run under the other session's rules and `allow_writes`. Browsers that share the main port still pick by the header.
- **`truncate` when the API breaks off first** is `upstream-error`, and the app gets a 502. It used to read `failed:truncate`, a fault that was never served.
- **`serve --bind`** to more than this machine says at the start that anybody on the network can use the proxy, without a password.
- **Maestro:** `disarm` takes back every rule the flow has armed. Before, it took back only the last one. If your flow arms two rules and drops one of them in the
  middle, name it: `RULE_ID: status-503-once`. A rule that somebody else has armed since under the same id stays.
- **Playwright:** the session made for a test has a name that ends in 8 random characters. The same test can run twice at once, or again after a killed run.

## Fixed

- **The app names your own server** when a rule sent the request there and it was down. It used to blame the real API.
- **A mock file's numbers:** `lint`, `arm` and `session new` say when one changes on the way, such as `12.50` to `12.5` or a very long id. `serve --rules` sends them as written.
- **npm:** `session.warnings` also says when a rule armed on its own can never be served. The warning used to be dropped.
- **Saved runs** work when your home folder is behind a link.
- **On a Mac, `wg peer rm phone`** no longer removes `Phone`.
- **A target can be an IP address,** IPv4 or IPv6. No such target worked before.
- **A phone's DNS question** is answered only by the resolver that was asked.
- **A change to an answer waits** when the next answer has another status, such as a 401 before a new token, and the row in `flows` says why. It used to be used up. Another page of
  the same list still uses it up: the query doesn't count.
- **`equals: 10`** matches `10.0`. Long ids are still compared exactly.
- **`flows --host`** no longer minds capitals and takes `*.example.com`, as in rules.
<!-- list B: one line for each branch as it is merged -->
