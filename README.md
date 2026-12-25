> **This branch is a trial, not a release:** `zesty-fault-proxy` 0.6.0 made to run on Windows, to find out what that takes. Don't use it for a real app or account. It will be deleted.

# zesty-fault-proxy

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/mark.svg">
  <img src="docs/assets/mark-listening.svg" alt="The zesty mark: half an orange, half a network, in an orange ring" width="128" align="right">
</picture>

Make the first HTTPS request fail and the retry succeed: `zesty-fault-proxy` shows you how a browser or mobile app handles errors, slow connections and unexpected answers.

- **Who drives it:** you, your tests, or an AI agent.
- **It reads only the hosts you name.** Everything else passes through unread.
- **It blocks writes to those hosts,** such as a POST, unless you allow them when you make the session.

## Install

```sh
brew install spicy-walrus/tap/zesty-fault-proxy                   # Apple silicon Mac, or x86_64 Linux
docker pull ghcr.io/spicy-walrus/zesty-fault-proxy:0.7.0    # or in containers and CI
```

[By hand, from source, or from an older version](docs/install.md) · [The Docker guide](docs/containers.md) · [On Windows, through WSL 2](docs/windows.md)

## Try it

This needs only curl. Every answer comes from `zesty-fault-proxy`, so no API is called. In an empty folder:

```sh
zesty-fault-proxy start                 # in the background, until: zesty-fault-proxy stop

cat > app.yaml <<'YAML'
version: 1
targets: [api.example.test]       # the hosts to read
rules:
  - id: fails-once
    match: { method: GET, path: /status }
    respond:
      sequence:
        - { status: 503 }         # the first request
        - { status: 200 }         # every one after it
YAML

zesty-fault-proxy session new demo --port 8901 --rules app.yaml
zesty-fault-proxy ca export --pem demo-ca.pem

for method in GET GET POST; do
  curl --noproxy '' --proxy http://127.0.0.1:8901 --cacert demo-ca.pem -sS -o /dev/null -X $method https://api.example.test/status
done
zesty-fault-proxy --session demo flows
```

The first request failed, the retry worked, and the write was blocked. Newest first:

```
    3  blocked              POST    403       0 ms  api.example.test/status
    2  served               GET     200       0 ms  api.example.test/status
    1  served               GET     503       0 ms  api.example.test/status
```

`zesty-fault-proxy session end demo`, then `zesty-fault-proxy stop`, cleans up.

## Send your program through it

Put your API's host in `targets`. Then your program has to use the session's port and trust the certificate.
A host that any session reads is opened for every program on every port: one without the certificate gets "self signed certificate" there, also in a session that doesn't read it.

```sh
P=http://127.0.0.1:8901

curl --proxy $P --cacert demo-ca.pem https://api.example.test/status

NODE_USE_ENV_PROXY=1 HTTPS_PROXY=$P NODE_EXTRA_CA_CERTS=demo-ca.pem node app.mjs    # Node 24.5 or later

# certifi comes with requests and httpx. macOS's own Python 3.9 ignores SSL_CERT_FILE: use a newer one.
cat "$(python3 -m certifi)" demo-ca.pem > bundle.pem
HTTPS_PROXY=$P SSL_CERT_FILE=bundle.pem REQUESTS_CA_BUNDLE=bundle.pem python3 app.py

KEY=$(openssl x509 -in demo-ca.pem -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64)
CHROME=google-chrome    # on a Mac: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
"$CHROME" --user-data-dir=/tmp/demo-chrome --proxy-server=$P --ignore-certificate-errors-spki-list=$KEY    # with a profile of its own
```

**Then look whether it does.** A program that goes past zesty-fault-proxy says nothing: it gets the real answers, and a test of it can pass. Without `NODE_USE_ENV_PROXY=1`, Node does just that.
Its requests must be in `zesty-fault-proxy --session demo flows`. In a test, wait for the fault itself: `zesty-fault-proxy --session demo wait-flow --rule fails-once --status 503`.

[Older Node, Java and containers](docs/containers.md#trust-the-ca) · [a browser test with Playwright](adapters/npm/) · [an Android emulator or phone](docs/testable-apps.md#android) ·
[an iPhone or the iOS Simulator](docs/testable-apps.md#ios) · [any phone on Wi-Fi](docs/testable-apps.md#wireguard-a-phone-on-wi-fi), best with a fixed address for your computer in the router

## What it can do

**Make a request fail**
- No file needed: name your API with `zesty-fault-proxy read api.example.com`, then `zesty-fault-proxy fail GET /v1/bills 503`, `zesty-fault-proxy fail payment /v1/payments` or `zesty-fault-proxy fail login`.
- An error, a cut connection, no answer, half an answer or a slow one: once, every time, or by chance. [All the rules](docs/spec/01-rules.md)
- [Cut a WebSocket](docs/testable-apps.md#websockets) and see whether the app comes back.

**Change an answer**
- Answer with your own data, or change one value in the real answer.
- [Edit an answer you have seen](docs/spec/02-control-api.md#changing-an-answer), and the app gets your version next time.
- [Send requests to a server you are developing](docs/spec/01-rules.md#to--another-server) instead.

**Use real phones and simulators**
- Android, iPhone, the iOS Simulator and browsers, [with small changes to some apps](docs/testable-apps.md). Each device or test has its own rules and its own list of requests.

**See what happened**
- Watch requests as they happen: `zesty-fault-proxy flows --follow`. `zesty-fault-proxy flow 1` names the rule that answered one, and `zesty-fault-proxy rules explain --flow 1` says what the rules armed **now** would do with it, and why.
- See what is armed, who armed it, and whether a write could be real once it is undone: `zesty-fault-proxy rules armed`.
- Keep [a private record of a run](docs/spec/02-control-api.md#saved-runs), or export a HAR file with ids and bodies left out.

**Prove it in a test**
- Wait until the fault was really served, count requests, and fail the test if the count is wrong: from [Playwright](adapters/npm/), [Maestro](adapters/maestro/example-flow.yaml) or any script.

**Let an agent do it**
- `zesty-fault-proxy mcp` gives it [the tools](docs/spec/03-mcp.md), and [the skill](skills/zesty-fault-proxy/SKILL.md) tells it how to go about a test.

**Click instead of type**
- [A desktop app for macOS](docs/design/desktop-app.md) lists requests, makes the next one fail or a phone's line bad, changes a real answer, shows saved runs, and lets an agent show you something. It needs macOS 14 or later, and is not released: for now you build it from source.

## What's to come

Until 1.0 this is a beta: commands, options and rule files can still change. [Each release](https://github.com/spicy-walrus/zesty-fault-proxy/releases) says what did.

- A bad connection on purpose, for phones on WireGuard.
- Record a session once and replay it without the API, with hidden values masked, and only if you switch it on.

Not planned: raw recording, which would keep logins and personal details in a file that is easily shared, and load testing, as `zesty-fault-proxy` is
about how one app behaves, not how much a server can take.

## Before you use a real API

Use test accounts. These are the ways a write can still reach it:

- **A host you didn't name,** or an app that connects to an IP address and doesn't name the host in its TLS hello: it passes unread. See your app's requests in `flows` before you trust a test.
- **Another host of the same company, over WireGuard, if your app looks names up by itself** (DNS over HTTPS, or addresses written into it). It may then send requests for `api.example.com` on its connection to `img.example.com`,
  which isn't read. With such an app, name them all: `*.example.com`.
- **The app started before the session.** Naming a host closes its open connections, but a write on one may already have arrived, and the app may send it again.
- **The session ended while the app still runs.** Stop the app, or turn the phone's tunnel off, first.
- **On the iOS Simulator,** if `zesty-fault-proxy` stops, or if a web page goes [past it over HTTP/3](docs/testable-apps.md#the-simulators-route).
- **You allowed the write** and made it fail once: the app's second try is real.

[How safety works](docs/spec/00-overview.md#safety-model), and what is kept and masked.

## More

[How it works, in diagrams](docs/flows.md) · [Commands](docs/spec/04-cli.md), also for a chain with Proxyman or Charles · [Examples](examples/) ·
[Control API](docs/spec/02-control-api.md) · [Security checks with ZAP](docs/zap.md) · [Tried on real devices](docs/verification.md) ·
[How we write Rust here](docs/rust.md) · [Report a security problem](SECURITY.md)

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), as you like. Contributions use the same terms.
