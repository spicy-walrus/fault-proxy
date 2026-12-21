# zesty-fault-proxy

<img src="docs/assets/trickle.svg" alt="Trickle: an hourglass with an orange slice on top, letting the juice through one drop at a time" width="128" align="right">

Make the first HTTPS request fail and the retry succeed. `fault-proxy` lets you test how a browser or mobile app handles errors, slow connections and unexpected responses. It runs on its own. Each test can have its own proxy port, rules and request log.

[Download a release](https://github.com/spicy-walrus/zesty-fault-proxy/releases) for Apple silicon macOS or x86_64 Linux, or build from a checkout with Rust and CMake using `cargo install --locked --path .`.

## Try a retry

In one terminal, start the proxy. Leave it running.

```sh
fault-proxy serve
```

In a second terminal, use an empty directory. This example needs curl, OpenSSL and a free port 8901. Both responses come from the proxy, so you can try it without a backend or a device.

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
fault-proxy ca export demo-ca.der
openssl x509 -inform DER -in demo-ca.der -out demo-ca.pem

for attempt in 1 2
do
  curl --noproxy '' --proxy http://127.0.0.1:8901 --cacert demo-ca.pem \
    -sS -o /dev/null -w '%{http_code}\n' https://api.example.test/status
done
```

Expect `503` followed by `200`. Only these curl calls use the exported test certificate. Inspect the failed request, then close the session and save the run.

```sh
fault-proxy --session demo flows --status 503
fault-proxy --session demo flow 1 --curl
fault-proxy session end demo --har retry.har --share
```

The cURL command shows the method and URL without the query, headers or body. Use `fault-proxy --session demo har --share --out snapshot.har` **before ending** if you want to keep testing. Stop the server with Ctrl+C when done.

## Test your app

1. Put your API hosts in `targets`. [Rules](docs/spec/01-rules.md) can return fixtures, reset connections or slow a real response with `throttle: { down_kbps: 256 }`. See the [examples](examples/).
2. Run `fault-proxy session new app --port 0 --rules app.yaml --no-cache`. Point the app at the returned proxy port and start with an empty cache. The port listens on this machine only: an emulator or a USB phone reaches it with `fault-proxy device attach SERIAL --session app`, and a phone on Wi-Fi through [WireGuard mode](docs/testable-apps.md#wireguard-a-phone-on-wi-fi), with a session bound to its peer (`session new app --peer NAME`) instead of a port. Detach a device before ending its session, or it keeps pointing at a closed port. Traffic without a matching session goes to `default`.
3. [Set up trust on the test device](docs/testable-apps.md). With the proxy set, open `http://fault-proxy.test/` and check the certificate fingerprint against `fault-proxy ca show`. For apps that ignore proxy settings, use [WireGuard mode](docs/testable-apps.md). Certificate pinning still applies.
4. Drive the app, inspect `fault-proxy --session app flows` and check the UI. Let requests finish before `fault-proxy session end app`. Failed expectations give exit code 1.

For automation, use the [TypeScript client and Playwright fixture](adapters/npm/), [Maestro example](adapters/maestro/example-flow.yaml) or [control API](docs/spec/02-control-api.md). For an agent, run `fault-proxy mcp` over stdio with the daemon running. See the [agent guide](skills/fault-proxy/SKILL.md).

An [upstream proxy](docs/spec/04-cli.md) is optional. If you add `--upstream-ca`, its CA is trusted for every forwarded TLS connection.

## Before using real traffic

- Use test accounts. On the selected session's targets, methods other than GET, HEAD and OPTIONS are blocked unless answered locally or allowed by `allow_writes`. Other hosts can still receive writes.
- Keep the CA private key, control secret and WireGuard keys private. The [control API](docs/spec/02-control-api.md) listens on loopback port 8790.
- `wait` uses recent requests held in memory, including queries, header values (never credentials) and JSON bodies; that history rolls over at 10,000 requests or roughly 8 MiB per session. Expectations (`verify`) count each request as it happens, so nothing rolls out of them.
- Regular HAR files include literal paths and can include captured JSON when `--capture-bodies` is enabled. Redaction masks matching keys. `--share` omits bodies and masks likely IDs in paths. Review names, paths and rule IDs before sharing.

[Device results](docs/verification.md) · [Security](SECURITY.md) · [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option. Contributions use the same terms.
