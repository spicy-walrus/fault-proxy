# zesty-fault-proxy

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/mark.svg">
  <img src="docs/assets/mark-listening.svg" alt="The zesty mark: half an orange, half a network, in an orange ring" width="128" align="right">
</picture>

Make the first HTTPS request fail and the retry succeed. `fault-proxy` lets you test how a browser or mobile app handles errors, slow connections and unexpected responses. It runs on its own. Each test can have its own proxy port, rules and request log.

[Download a release](https://github.com/spicy-walrus/zesty-fault-proxy/releases) for Apple silicon macOS or x86_64 Linux (glibc 2.39 or later, such as Ubuntu 24.04 or Debian 13), or build from a checkout with Rust and CMake (on Linux, libclang too) using `cargo install --locked --path .`. For CI and services in containers, there is an image, `ghcr.io/spicy-walrus/zesty-fault-proxy:0.4.0`: see [the Docker guide](docs/containers.md).

With Homebrew:

```sh
brew install spicy-walrus/tap/fault-proxy
```

Or by hand, on a Mac:

```sh
v=v0.4.0; n=fault-proxy-$v-aarch64-apple-darwin
u=https://github.com/spicy-walrus/zesty-fault-proxy/releases/download/$v/$n.tar.gz
curl -fsSLO $u -O $u.sha256
shasum -a 256 -c $n.tar.gz.sha256 && tar -xzf $n.tar.gz
```

Then put `$n/fault-proxy` in a folder on your `PATH`. On Linux, use `n=fault-proxy-$v-x86_64-unknown-linux-gnu`. macOS stops a copy downloaded with a
browser, because the program isn't signed.

Coming from 0.3.0? [Five steps](docs/releases/0.4.0.md), and what changed.

## Try a retry

In one terminal, start the proxy. Leave it running.

```sh
fault-proxy serve
```

In a second terminal, use an empty directory. This example needs curl and a free port 8901. Both responses come from the proxy, so you can try it without a backend or a device.

```sh
cat > retry.yaml <<'YAML'
version: 1
targets: [api.example.test]
rules:
  - id: retry
    match: { method: GET, path: /status }
    respond:
      sequence:
        - { status: 503 }
        - { status: 200 }
YAML

fault-proxy session new demo --port 8901 --rules retry.yaml
fault-proxy ca export --pem demo-ca.pem

for attempt in 1 2
do
  curl --noproxy '' --proxy http://127.0.0.1:8901 --cacert demo-ca.pem \
    -sS -o /dev/null -w '%{http_code}\n' https://api.example.test/status
done
```

Expect `503` followed by `200`. Only these curl calls use the exported test certificate. Inspect the failed request, then close the session and export a shared HAR.

```sh
fault-proxy --session demo wait-flow --rule retry --status 200   # the retry was answered too
fault-proxy --session demo flows --status 503
fault-proxy --session demo flow 1 --curl
fault-proxy session end demo --har retry.har --share
```

The cURL command shows the method and URL without the query, headers or body. Use `fault-proxy --session demo har --share --out snapshot.har` **before ending** if you want to keep testing. Stop the server with Ctrl+C when done.

## One fault in one line

With a session that lists your API's host in `targets`:

```sh
fault-proxy --session app fail GET /v1/bills 503        # once, then the real answer
fault-proxy --session app fail payment /v1/payments     # 402 until you undo it: nothing is charged
fault-proxy --session app fail login                    # 401 for everything, the refresh too
```

Each says what will happen and prints the command that undoes it. Also `slow 3`, `no-connection` and `empty-list /v1/bills bills`: see [`fail`](docs/spec/04-cli.md#fail).

## Test your app

Put your API hosts in `targets`, then add [rules](docs/spec/01-rules.md): return fixtures, reset connections,
slow a real response with `throttle: { down_kbps: 256 }`, or send requests to a server you are developing with
`forward: { to: "http://localhost:3000" }`. See the [examples](examples/). `fault-proxy lint
app.yaml` checks a file; `fault-proxy rules explain app.yaml GET https://api.example.com/v2/bills` says which rule
would handle a request and why the others don't. `fault-proxy rules explain --flow 42` asks the same about a request
already seen, by the rules armed now. It sends nothing.

**An Android emulator or a USB phone** (`app.yaml` with your API host in `targets` and a rule, say `id: bills-503`)

```sh
fault-proxy session new app --port 0 --rules app.yaml --no-cache
fault-proxy device attach SERIAL --session app --ca   # an emulator (SERIAL like emulator-5554): proxy and CA
# or, a USB phone: fault-proxy device attach SERIAL --session app   (proxy only; install the CA by hand)
# drive the app, then:
fault-proxy --session app wait-flow --rule bills-503 --status 503   # the fault was really served
fault-proxy device detach SERIAL && fault-proxy session end app       # detach first: the device keeps the port
```

**A phone on Wi-Fi** (any app, even ones that ignore the proxy): WireGuard, with the session bound to the
phone's peer instead of a port. Start the daemon with `fault-proxy serve --wireguard`. [Step by step](docs/testable-apps.md#wireguard-a-phone-on-wi-fi).

**A browser**: the [TypeScript client and Playwright fixture](adapters/npm/) give each test its own session and
port, and fail the test on unmet expectations.

On the device, trust the CA: open `http://fault-proxy.test/` through the proxy and compare the fingerprint with
`fault-proxy ca show` ([per platform](docs/testable-apps.md)). Certificate pinning still applies. Failed
expectations make `session end` exit 1. Maestro: [example flow](adapters/maestro/example-flow.yaml). Agents: run
`fault-proxy mcp` with the daemon running ([agent guide](skills/fault-proxy/SKILL.md)). An
[upstream proxy](docs/spec/04-cli.md) is optional: chain to Proxyman or Charles for a traffic UI (with
`--upstream-ca`, its CA is trusted for every forwarded TLS connection). [Passive security checks with ZAP](docs/zap.md) work the same way.

A [desktop app for macOS](docs/design/desktop-app.md) that lists a session's requests as they happen, and can make the next one fail, is being built.

Not built, on purpose: persistent raw recording, and packet loss (a proxy sees requests,
not packets: use `limits.probability` for a share of failed requests).

## Saved runs

For a private record, use `fault-proxy session new demo --port 0 --rules retry.yaml --save-run --label "Retry build 42"`.
Keep the returned `run_id` and use `fault-proxy session end demo --run-id ID` after the test.
Check `run.state` in the end summary. A verdict covers final proxy expectations only. With no
expectations the verdict is null, even when the command succeeds.

Use `fault-proxy runs list`, `fault-proxy runs show ID` and `fault-proxy runs delete ID`.
The daemon stores rule IDs, check names, host and path patterns and labels as written. Keep
secrets out of them, and replace ids in a rule made with `fixture from-flow`: it holds the real path.
Traffic uses host and path aliases. Bodies and screenshots stay out of the file.
Only explicitly ended sessions are saved. Idle expiry, shutdown and crashes before publication
leave no saved run. On each save the daemon prunes runs at 30 days, 2 GB or 1,000 runs, oldest first.
Nothing can be pinned yet. See [storage, privacy and failure states](docs/spec/02-control-api.md#saved-runs).

## Before using real traffic

- Use test accounts. On decrypted connections, each session blocks methods other than GET, HEAD and OPTIONS unless it answers locally or grants `allow_writes`. Unread tunnels can carry writes.
- WebSockets don't work on a target yet: the connection opens and carries nothing. The flow says so.
- Start the session before the app when you can. Targeting a host closes its open tunnels. A request under way fails, but a write may already have reached the API and the app may send it again.
- Keep the CA private key, control secret and WireGuard keys private. The [control API](docs/spec/02-control-api.md) listens on loopback port 8790.
- `wait` uses recent requests held in memory, including queries, header values and JSON bodies (credential-like headers, by name, keep only that they were sent: `Authorization`, `Cookie`, and names with `auth`, `token`, `key`, `secret`, `session` and the like; a custom name outside that list keeps its value); that history rolls over at 10,000 requests or roughly 8 MiB per session. Expectations (`verify`) count each request as it happens, so nothing rolls out of them.
- Regular HAR files include literal paths and can include captured JSON when `--capture-bodies` is enabled. Redaction masks matching keys. `--share` omits bodies and masks likely IDs in paths. Review names, paths and rule IDs before sharing.

[How it works, in diagrams](docs/flows.md) · [Device results](docs/verification.md) · [Security](SECURITY.md) · [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option. Contributions use the same terms.
