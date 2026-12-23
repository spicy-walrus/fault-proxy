# The next version (draft)

**Make one request fail with one command,** no rules file. Phones come and go without a restart, and web pages can read the answers fault-proxy makes.

## Before you update: rule files that are now refused

`fault-proxy lint app.yaml` finds these and says what to write. Run it again after a correction: some show only then. `serve --rules` doesn't start with such a file.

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
- **An agent can show you something in the app:** the MCP tool `show` brings up a session, one request or a search. While you are doing something there it only offers, and it can't
  arm, undo or change anything. "Stop agents" in the window ends it. [How](../spec/02-control-api.md#showing-something-in-zesty-studio)
- **See what is armed, by whom, and undo it:** "armed" in the app, or `fault-proxy rules armed`. The app asks before it undoes a rule from a file or from somebody else, and both say when a
  write may reach the real API then. `disarm ID --arm N` undoes only that arming. Requests that still wait for an answer stand above the list, with the rule that holds them.
  A fault of the app's own that keeps writes in stays armed when the app ends without being able to ask, as on logging out; the next start asks about it.
- **`fault-proxy reset`** starts a new run in a session: its requests and counts go, its rules stay. The API, the MCP tools and the npm client could do that already.
- **`simulator attach --ca`** also trusts the certificate in every running Simulator, so one command is enough. `detach` leaves it there.
- **The app** (built from source) has a list at the side to switch devices, also with Command-1 to Command-9. Its first screen asks what you are testing, an iOS Simulator,
  an Android emulator, an iPhone, an Android phone, a browser or BrowserStack, and gives the steps. The buttons are new, and a session is called after its device.
- **Phones over WireGuard are about twice as fast,** and a download goes on when the Wi-Fi was gone for a while; it often used to hang. In our lab, with 20 ms there and back: 2 MB down in 1.4 instead of
  3 seconds, and 60 of 60 downloads finished though the line was gone for 5 seconds. 1 MB up over busy Wi-Fi takes 1.1 instead of 2.9. Six downloads at once over a narrow line (20 Mbit/s) take about 5 % longer.
  For this, fault-proxy brings its own copy of a library, with [two faults mended](https://github.com/spicy-walrus/zesty-fault-proxy/blob/main/vendor/README.md).

## What changed

- **For agents, after two of them tried the MCP tools for the first time:** `fail` for an error or a delay with a path alone means a GET, once, and asks for everything that is missing in one go. A check can be taken back
  (`rule_disarm` with `check`; on the command line `disarm --check`). `wait_for_flow` gives the rows, and on a time-out says what came instead. `rule_list` says what each rule matches and does,
  `status` is shorter, `flows_list` leaves out what passed by unread unless asked with `all`, and `rules_lint` can show the whole format of a rules document. A script that reads `flows` as
  numbers from `wait_for_flow` must read `flows[].id` now. The API keeps the numbers, with `rows` beside them.
- **`fail` with an error or `slow`, a path and no method** used to hold for every method until undone. It is for the next GET now; where the session lets some writes through, it asks for the method.
- **Every armed rule says what it still does,** in one sentence, who armed it, and whether a write can reach the real API once it is undone, in the API and in `rule_list`. It names the hosts that are really read.
- **Undoing says what holds from now on:** `now`, such as "every POST /pay on api.example.com gets a 403 again: this session blocks it", or the warning in `note`.
- **A blocked write's row has a `reason`,** and the 403 speaks of odd paths and `Host` headers only where that is why.
- **`fail no-connection`** says that a browser tries again by itself, and what reads get once it is undone.
- **A rule for more hosts than the session reads** (`*.example.com`, with only `api.example.com` in `targets`) gets a warning, when it is armed and from `lint`: a write to any other host goes to the real API.
- **`session end`** says which writes can reach the real API then, because nothing reads their host any more or because the app goes on in a session that lets them through: `note` in the reply, a line on the command line, and in the daemon's log when a session ran out by itself.
- **`rules_rev` and `flows_rev`** in the list of sessions tell a program when there is something new, without keeping a session alive. `hosts` there names what each session reads.
- **A path with a line break or another control character** is refused, also between `{` and `}`.
- **A request without an answer yet** shows: `waiting` in the API and in `flows_list`, a line from `flows` on the command line.
- **`fail --method M`,** for programs that build the command: among the words, a method called `login` is the fault of that name. `fail` and `arm` take `--by NAME`, which stands beside the rule instead of `command line`.
- **`slow_body` counts as served when its body has ended.** Until then it reads `failed:slow_body-pending`, so a `wait-flow` returns later than before. One that was broken off reads `failed:slow_body-incomplete`.
- **A `body` that is a text, with a `content-type` that isn't JSON,** goes out as it is. It used to arrive in quotes.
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
- **`restore`** puts this Mac's own settings back first, and gives each device at most 15 seconds. A frozen emulator used to hold up everything.
- **`restore` exits with 3,** no longer 1, when it couldn't put everything back, as the help has said since 0.4.0. It still exits with 1 when all is back but a person should look.
- **`device detach` takes about 3 seconds longer for an emulator:** it waits until Android has saved the change. An emulator closed right after it used to start again with our proxy, and
  without a network.
- **`spikes/`,** finished experiments, is no longer in the download.
- **Maestro:** `disarm` takes back every rule the flow has armed. Before, it took back only the last one. If your flow arms two rules and drops one of them in the
  middle, name it: `RULE_ID: status-503-once`. A rule that somebody else has armed since under the same id stays.
- **Playwright:** the session made for a test has a name that ends in 8 random characters. The same test can run twice at once, or again after a killed run.

## Fixed

- **Over WireGuard, an answer that took longer than 60 seconds never arrived,** whether a rule delayed it or the real API was slow. Rules may ask for up to 10 minutes.
- **A request could get lost when the line stopped for more than 10 seconds just as it began,** most likely an upload: fault-proxy closed the connection, without a flow or a word in the log. It
  waits 60 seconds now, and says so in the log.
- **Whoever begins and then falls silent is let go:** a TLS handshake after 60 seconds, an upload of which nothing comes after 3 minutes. Both used to stay for ever and held memory.
- **Over WireGuard, a connection may be quiet for 21 minutes** before it is reset, not 1.
- **A `wait` or `wait-flow` keeps its session** for as long as it runs. One that was longer than the session's `--ttl` used to lose it half-way.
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
- **`device detach` and `restore`** no longer change an emulator that only got the serial of the one you attached. They say how to undo the first one.
- **`doctor`** accepts any address this machine has, such as Wi-Fi and a cable at once, and knows `localhost` as this machine.
