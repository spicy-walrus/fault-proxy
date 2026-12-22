# The next version (draft)

**Make one request fail with one command,** no rules file. Phones come and go without a restart, and web pages can read the answers fault-proxy makes.

## Upgrading

From 0.4.0 or 0.4.1: end your sessions, stop the daemon, [replace the program](../install.md#updating) and start it with the same options. Restart any agent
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

## Fixed

- **The app names your own server** when a rule sent the request there and it was down. It used to blame the real API.
<!-- list B: one line for each branch as it is merged -->
