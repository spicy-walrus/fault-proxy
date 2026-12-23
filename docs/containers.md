# In containers

For CI jobs and services that run in containers. Each release has an image, for x86_64 and arm64:

```sh
docker pull ghcr.io/spicy-walrus/zesty-fault-proxy:0.5.2
```

Name the version: `latest` moves with each release. The image holds one binary, runs as a non-root user (uid 65532) and has no
shell. To build it yourself, run `docker build -t fault-proxy .` in a checkout.

**See it work:** [`examples/docker/run.sh`](../examples/docker/) runs Playwright beside fault-proxy against a private
HTTPS server, then removes everything it made. It needs only Docker with Compose.

## How it fits together

```mermaid
flowchart LR
  subgraph net[one network namespace]
    T[your tests] -->|127.0.0.1:session port| Z[fault-proxy]
    T -->|127.0.0.1:8790| Z
  end
  Z --> S[the server under test]
```

The proxy and the control API listen on loopback. The test container joins fault-proxy's network, so `127.0.0.1` means
the same place in both and nothing is opened to other containers:

```yaml
services:
  zesty:
    image: ghcr.io/spicy-walrus/zesty-fault-proxy:0.5.2
    volumes: ["zesty:/data"]
  tests:
    image: your-tests
    network_mode: service:zesty
    environment: { FAULT_PROXY_HOME: /zesty }
    volumes:
      - { type: volume, source: zesty, target: /zesty/control-secret, read_only: true, volume: { subpath: control-secret } }
    depends_on: { zesty: { condition: service_healthy } }
volumes: { zesty: }
```

- **`/data` holds the CA's private key and the control secret**, made at first start. Mount only the secret into the
  tests, as above, and only if they use the control API. The file is readable by root and uid 65532 alone.
- **`ports`, `networks` and `extra_hosts` go on `zesty`**, not on the container that joined it. A published port also needs
  [`--bind`](#from-outside-the-container), or it answers nothing. Two containers in one
  network can't listen on the same port.
- **If `zesty` restarts, start the tests container again too.** It has lost its network, and the sessions are gone.
- **A server with a private certificate:** mount its CA into `zesty` and set `SSL_CERT_EXTRA_FILE` to it. It is trusted
  besides the public CAs. Put the host in the session's `targets`: a tunnel to a private address no session targets is refused.
- **Saved runs** are lost with the container. Set `HOME: /data` on `zesty` to keep them in the volume.

Without the control API, use the CLI in the running container. It reads the rules from standard input:

```sh
docker compose exec -T zesty fault-proxy session new ci --port 8901 --rules /dev/stdin < rules.yaml
# run the tests with the proxy http://127.0.0.1:8901, then:
docker compose exec -T zesty fault-proxy session end ci   # exits 1 if an expectation failed
```

The proxy shuts down on SIGINT (sent by `docker stop`) or SIGTERM.

## From outside the container

For an app or a browser that runs on the computer itself, publish the port and have fault-proxy listen beyond its own container:

```sh
docker run -d --rm --name zesty -p 127.0.0.1:8899:8899 -v zesty:/data \
  ghcr.io/spicy-walrus/zesty-fault-proxy:0.5.2 serve --bind 0.0.0.0 --target api.example.com
curl -fsS --retry 9 --retry-delay 1 --retry-all-errors -x http://127.0.0.1:8899 -o zesty.crt http://fault-proxy.test/ca.crt    # the certificate to trust
docker exec zesty fault-proxy fail GET /v1/bills 503
```

Without `--bind` the published port gives an empty answer: fault-proxy then listens on the container's own `127.0.0.1`.

**What `--bind 0.0.0.0` opens:** the proxy, without a password. With `127.0.0.1:` before the port, as above, that is for this computer and for other
containers in the same Docker network. Without it anybody on your network can send traffic through this computer. The control API stays inside the
container in any case, also if you publish its port: use `docker exec`, as above.

## Trust the CA

fault-proxy serves its CA certificate, never the key, at `http://fault-proxy.test/ca.crt` through any of its ports. Fetch
it in the test container before the app starts. The examples use a session on port 8901.

### Chromium with Playwright

Chromium on Linux doesn't read the system's CAs. The [example's config](../examples/docker/playwright.config.ts) allows
this CA's public key alone, with `--ignore-certificate-errors-spki-list`. `ignoreHTTPSErrors` would hide every other
certificate problem.

### Node

`ca.mjs` saves the certificate as PEM:

```js
import { X509Certificate } from "node:crypto";
import { writeFileSync } from "node:fs";
import http from "node:http";
http.get({ host: "127.0.0.1", port: 8899, path: "http://fault-proxy.test/ca.crt" }, async (res) =>
  writeFileSync("/tmp/zesty.pem", new X509Certificate(Buffer.concat(await res.toArray())).toString()));
```

```sh
node ca.mjs
export NODE_EXTRA_CA_CERTS=/tmp/zesty.pem HTTPS_PROXY=http://127.0.0.1:8901
NODE_USE_ENV_PROXY=1 node app.mjs   # Node 24.5 or later: fetch, http and https
```

`NODE_EXTRA_CA_CERTS` is read once, when Node starts, and ignored for a connection that sets its own `ca`. On an older
Node, or with the `undici` package, set the proxy in code. It reads the same `HTTPS_PROXY`:

```js
import { EnvHttpProxyAgent, setGlobalDispatcher } from "undici";
setGlobalDispatcher(new EnvHttpProxyAgent());
```

### Python

These variables replace the public CAs, so add the certificate to a copy of them. `ca.py`:

```python
import ssl, urllib.request
import certifi  # comes with requests and httpx
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://127.0.0.1:8899"}))
pem = ssl.DER_cert_to_PEM_cert(opener.open("http://fault-proxy.test/ca.crt").read())
open("/tmp/bundle.pem", "w").write(open(certifi.where()).read() + pem)
```

```sh
python ca.py
export HTTPS_PROXY=http://127.0.0.1:8901
export SSL_CERT_FILE=/tmp/bundle.pem       # urllib and httpx
export REQUESTS_CA_BUNDLE=/tmp/bundle.pem  # requests
python app.py
```

### Java

Add the certificate to a copy of the JDK's trust store. `Ca.java` downloads it:

```java
import java.net.*; import java.nio.file.*;
public class Ca { public static void main(String[] a) throws Exception {
  var proxy = new Proxy(Proxy.Type.HTTP, new InetSocketAddress("127.0.0.1", 8899));
  try (var in = URI.create("http://fault-proxy.test/ca.crt").toURL().openConnection(proxy).getInputStream()) { Files.copy(in, Path.of("/tmp/zesty.crt")); }
} }
```

```sh
java Ca.java
cp "$JAVA_HOME/lib/security/cacerts" /tmp/cacerts
keytool -importcert -noprompt -alias zesty -file /tmp/zesty.crt -keystore /tmp/cacerts -storepass changeit
export JDK_JAVA_OPTIONS="-Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8901 -Djavax.net.ssl.trustStore=/tmp/cacerts"
java App.java
```

Java ignores `HTTPS_PROXY`. `HttpURLConnection` and a default `HttpClient` use these properties. A client built with its own
`proxy` or `sslContext` needs them set there.
