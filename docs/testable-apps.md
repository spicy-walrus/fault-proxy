# Making an app testable through zesty-fault-proxy

zesty-fault-proxy faults real, unmodified builds, but a build has to let a proxy in: it must send its traffic to
zesty-fault-proxy and trust zesty-fault-proxy's CA. Most debug builds need at most the Android change below. Release
builds that pin certificates or ignore user CAs are out of scope (see the spec's non-goals).

## Getting the CA onto a device

- **Any device with its proxy set to zesty-fault-proxy:** open `http://fault-proxy.test/` in the device's browser.
  The page exists only through zesty-fault-proxy (`.test` never resolves), and it downloads the CA.
- **A phone over WireGuard** (once its peer is added and the tunnel is on, see below): open
  `http://10.66.0.1/ca.crt`.
- **A file:** `zesty-fault-proxy ca export fault-proxy-ca.crt` (DER), or the certificate block of `ca.pem` in the
  home folder (PEM). `zesty-fault-proxy ca show` prints the SHA-256 fingerprint to check against the device.
- **BrowserStack App Automate:** upload the CA with `upload-media` and pass the `media://` id in
  `bstack:options.customCertificates`; route the device with one BrowserStack Local per lane
  (`--force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port <session port>`).

Each zesty-fault-proxy home has its own CA with a random name suffix, so two installs' CAs land in different
Android files (a clash is a one-in-billions chance, and `device attach --ca` refuses a file that already holds a
different CA either way).

## Android

Since Android 7, apps trust user-installed CAs only if their network security config says so. Add a
debug-only override (it does nothing in release builds):

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
  <debug-overrides>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </debug-overrides>
</network-security-config>
```

```xml
<!-- AndroidManifest.xml -->
<application android:networkSecurityConfig="@xml/network_security_config" ...>
```

```sh
zesty-fault-proxy session new app --port 0 --rules app.yaml --no-cache     # app.yaml has a rule with the id bills-503
zesty-fault-proxy device attach SERIAL --session app --ca                  # a phone on USB: without --ca
# drive the app, then:
zesty-fault-proxy --session app wait-flow --rule bills-503 --status 503    # the fault was really served
zesty-fault-proxy device detach SERIAL && zesty-fault-proxy session end app      # detach first: the device keeps the port
```

- **Emulator:** `zesty-fault-proxy device attach SERIAL --session S --ca` sets the proxy and installs the CA (it needs
  a rooted image, such as Google APIs, not Google Play). `device detach` or `restore` undoes both. A Chrome that has already refused
  zesty-fault-proxy's certificate goes on refusing it until you close Chrome fully and open it again.
- **Real phone:** install the downloaded CA under Settings > Security > Encryption & credentials > Install a
  certificate > CA certificate (the wording varies by maker), then `device attach SERIAL --session S` over USB
  or WireGuard mode over Wi-Fi.

## WireGuard: a phone on Wi-Fi

For a real phone that should send everything (even apps that ignore the Wi-Fi proxy) through zesty-fault-proxy:

1. `zesty-fault-proxy wg peer add pixel --endpoint <this Mac's LAN IP>` prints a QR code and writes a `.conf`.
   One peer per phone: two phones on one config can't be told apart. A phone added or removed while the daemon runs is let in or put out within a second.
2. Import it into the phone's WireGuard app (scan the QR), and run `zesty-fault-proxy start --wireguard --target api.example.com`, with your own hosts.
   Does it run already? Then `zesty-fault-proxy stop` first: a running one takes no new options, and `start` only says so. Its hosts, sessions and rules are forgotten, so name all your hosts again.
   Named there, they are read from the first moment: after a restart the phone is back before its session is, and its writes would be real until then.
3. `zesty-fault-proxy session new pixel --peer pixel --rules app.yaml`: the session follows the peer, not a port.
4. Turn the tunnel on, open `http://10.66.0.1/ca.crt` to get the CA, and trust it (Android above, iOS below).
5. When done: turn the tunnel off first, then `zesty-fault-proxy session end pixel`. Without the session, the phone's writes to a host that you didn't name in step 2 reach the real API.

**No internet on the phone, and nothing in `flows`?** This Mac may have a new address, for example after a restart: the tunnel still leads to the old one. `zesty-fault-proxy doctor` says so, and names the new one.
In the phone's WireGuard app, edit the tunnel and change only the `Endpoint`, port included. No key has to be typed. With a VPN on, use this Mac's Wi-Fi address: `doctor` names the VPN's then.
To end it for good, give this Mac a fixed address in your router (often called a DHCP reservation).

**To test a staging server under the real name,** let the app dial its address, or look up its name, and go on saying `api.example.com` in TLS. Name `api.example.com`: its requests are read, and go to that server, whose
certificate has to be good for the real name. For a private address, such as `192.168.1.20`, name that as a target as well: else it is refused.
An `allow_writes` entry without a `host` then counts for the address too.

What is different for the phone while the tunnel is on:

- **No IPv6.** Names get IPv4 addresses only, and the config takes IPv6 into the tunnel, where it is dropped, so that nothing goes around
  zesty-fault-proxy. An app or a server that has only IPv6 doesn't work. **A config made by 0.3.0 lacks this, and `doctor` warns:** print it again with
  `zesty-fault-proxy wg peer config pixel --endpoint <LAN IP>` and import it in place of the old one.
- **Each host has an address of its own,** such as `198.18.4.7`, which only zesty-fault-proxy knows. So an app that sends requests for several hosts on one connection, if they share an address, keeps yours apart.
  After zesty-fault-proxy has restarted, an app may still try the old one. It is `refused` then, until the app looks the host up again: 10 and 16 seconds on two phones.
  An app that looks names up over HTTPS by itself, or connects to an IP address, isn't kept apart: with such an app, name all hosts of the company, `--target '*.example.com'`.
- **After zesty-fault-proxy has restarted, the phone has no network until about 15 seconds after it next sends something.** Only then does WireGuard ask for a new connection. A phone that lay still seems to need longer.
- **A target's plain `http://` is closed.** Use `https`. So is another host's connection once a request on it names a target.
- **No `HTTPS` DNS records,** so apps don't use Encrypted Client Hello, which hides the host's name. An app that looks names up over HTTPS
  by itself can still use it. If `flows` shows `cloudflare-ech.com` and not your host, that is why: turn off secure DNS in that app.

## iOS

- **Real device:** download the CA (above), install it under Settings > General > VPN & Device Management,
  then turn on full trust under Settings > General > About > Certificate Trust Settings. Apps that ignore the
  Wi-Fi proxy still come through WireGuard mode.
- **Simulator:** `simulator attach --ca` (below) trusts the CA in every running Simulator. By hand it is `zesty-fault-proxy ca export ca.crt --pem`,
  then `xcrun simctl keychain booted add-root-cert ca.crt`. The Simulator uses the Mac's network, so route it with `simulator attach` (below), or with a proxy that captures it (Proxyman's Network
  Extension, with its External Proxy set to zesty-fault-proxy's port).

### A real iPhone by cable, when the Wi-Fi keeps devices apart

On guest and office Wi-Fi the phone often can't reach this Mac. With a USB cable in, both have an address on the cable, and no setting of the Mac changes:

1. `ifconfig | grep "inet 169.254"` shows the Mac's address there. Look again after the cable was out: it may be another one.
2. `zesty-fault-proxy serve --bind 169.254.10.135`, with that address. `serve` says that it is open to the network: here that is the cable, and the Wi-Fi can't use it.
3. `zesty-fault-proxy session new app --port 8901 --rules app.yaml`.
4. On the phone, joined to any Wi-Fi: Settings > Wi-Fi > (i) > Configure Proxy > Manual, that address and port 8901. Open `http://fault-proxy.test/` for the CA and trust it
   as above.
5. When done: stop the app, set the proxy back to what it was, then `zesty-fault-proxy session end app`.

- **Only apps that follow the phone's proxy setting are caught.** Any other goes to the real API unseen, without a fault or the write block. Check that your app's requests
  are in `flows` first.
- **WireGuard doesn't work this way:** on the bare cable its packets never arrive, and without Wi-Fi iOS doesn't start the tunnel.
- **What we saw** (23 Dec 2026, one iPhone with iOS 27.3): Safari's requests came through the cable and were in `flows`. We had no Wi-Fi at hand that keeps devices apart, and tried
  no fault this way.

### The Simulator's route

```sh
zesty-fault-proxy session new sim --port 0 --rules app.yaml   # app.yaml lists your API hosts in targets
zesty-fault-proxy --session sim simulator attach --ca         # with your Simulator running
# start the app, test, stop the app, then:
zesty-fault-proxy simulator detach
```

`attach` sets an automatic proxy (PAC) on the Mac's primary network service. Only the session's target hosts go to
zesty-fault-proxy; everything else goes direct ([0006](decisions/0006-scoped-pac-for-the-simulator.md)).

- **`--ca` gives the certificate, never the key, to each running Simulator** and names them. When none runs, or none takes it, `attach` stops and changes
  nothing. `detach` leaves the certificate there: macOS can only empty a Simulator's whole keychain. One started later doesn't have it.
- **If the daemon dies, macOS sends the target hosts straight to the real API: no faults, and no write block.** Stop the
  app under test when that happens, and before you detach. Use this route only against a backend where such a write is
  acceptable. A fault counts only once `wait-flow` has shown it was served.
- **Safari can go past the PAC over HTTP/3, without a word,** and web views inside apps may too. On macOS 27.3 Safari in a
  Simulator loaded the real page of a target it had visited directly before, while attached. A program using URLSession, as
  most native code does, was caught there. zesty-fault-proxy can't carry HTTP/3, and Apple documents no way to switch it off. So
  see one of the app's requests in `flows` before you trust a test: `doctor` warns until the session has seen a decrypted
  one since you attached. `attach` and `doctor` also name the apps whose web pages remember an HTTP/3 route to a target; that is a sign, not a
  proof either way. The remedy is a new Simulator, or deleting the app and installing it again.
- The Mac's own apps follow the PAC too, so a browser calling a target host shows up in the session, and can use up a
  rule. It can't open a target over plain `http://` meanwhile: zesty-fault-proxy answers only HTTPS there.
- One session at a time, whichever Simulator the traffic comes from. The route stays on the network service that was
  primary when you attached: detach and attach again after changing networks. In another network *location* (System Settings keeps separate
  settings for each), nothing can be put back: `detach` names the one to switch back to.
- If a proxy or PAC is already on, `attach` stops and says so. `--replace` switches it off and puts it back afterwards,
  except a proxy that would cut the Mac off: one on this Mac that no longer answers, or one whose address was changed
  meanwhile, stays off, and `detach` names it. With proxy auto-discovery on, `attach` always stops: switch that off first.
- The settings are put back by `detach`, when the session ends or expires, when the daemon stops (Ctrl+C, SIGTERM, or
  its terminal window closing), and after a crash by the next `serve` or by `zesty-fault-proxy restore`.
- A setting you change yourself meanwhile is left as you set it. If no PAC address was stored before, macOS can only
  switch it off: zesty-fault-proxy's address stays in the settings, unused, and `doctor` mentions it.
- **If zesty-fault-proxy itself can't put things back,** do it by hand: `networksetup -setautoproxystate "Wi-Fi" off` (your
  service's name), or System Settings > Network > Details > Proxies. What was there before is in
  `~/.config/fault-proxy/simulator-journal.json`; delete that file afterwards.

## WebSockets

On a target, what the server sends arrives, and what the app sends is blocked until you allow it: most apps say hello first, so most need an entry.
The blocked flow's `reason` has the line to copy. It goes into the document that the session is started with, and
[allows all that the app sends there](spec/01-rules.md#identity-and-evidence).

**Does the app come back when its WebSocket is lost?** Cut it 3 seconds after it opens, and wait first for the cut, then for a socket that is open. The second wait
alone proves nothing: it would find the first socket.

```sh
export FAULT_PROXY_SESSION=app          # the session that your app goes through
zesty-fault-proxy fail /live cut 3
M=$(zesty-fault-proxy mark)                   # as it is printed, for --after
# start the app, or make it open its socket
zesty-fault-proxy wait-flow --after "$M" --path /live --outcome failed:cut
zesty-fault-proxy wait-flow --after "$M" --path /live --outcome websocket-open    # another flow, with a higher id
```

An app that opens several sockets on one path needs a look at `at_ms`: the second wait also finds one that was open all along.

To cut one that is open now: `zesty-fault-proxy cut ID`, with its id from `flows --outcome websocket-open`. No rule did that, so its flow has no rule to wait for, but `closed_by: hand`.

## Certificate pinning

zesty-fault-proxy does not defeat pinning. A debug build that pins should leave the hosts under test unpinned.

## Caching

An app that revalidates with `If-None-Match` or keeps responses can skip a request the rules are waiting for.
Create the session with its targets and `--no-cache` (API `no_cache: true`), e.g.
`zesty-fault-proxy session new S --port 0 --rules faults.yaml --no-cache`, and route the app to that port. Reads (GET
and HEAD) to its targets lose their validators; writes keep theirs, since a precondition such as
`If-None-Match: *` on a PUT must still hold. Every response, forwarded or served by a rule, comes back
`no-store`. A response the app cached before the session started is not touched, so start the app with an
empty cache (clear its data, or a fresh install).
