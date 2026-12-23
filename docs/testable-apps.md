# Making an app testable through fault-proxy

fault-proxy faults real, unmodified builds, but a build has to let a proxy in: it must send its traffic to
fault-proxy and trust fault-proxy's CA. Most debug builds need at most the Android change below. Release
builds that pin certificates or ignore user CAs are out of scope (see the spec's non-goals).

## Getting the CA onto a device

- **Any device with its proxy set to fault-proxy:** open `http://fault-proxy.test/` in the device's browser.
  The page exists only through fault-proxy (`.test` never resolves), and it downloads the CA.
- **A phone over WireGuard** (once its peer is added and the tunnel is on, see below): open
  `http://10.66.0.1/ca.crt`.
- **A file:** `fault-proxy ca export fault-proxy-ca.crt` (DER), or the certificate block of `ca.pem` in the
  home folder (PEM). `fault-proxy ca show` prints the SHA-256 fingerprint to check against the device.
- **BrowserStack App Automate:** upload the CA with `upload-media` and pass the `media://` id in
  `bstack:options.customCertificates`; route the device with one BrowserStack Local per lane
  (`--force-local --force-proxy --local-proxy-host 127.0.0.1 --local-proxy-port <session port>`).

Each fault-proxy home has its own CA with a random name suffix, so two installs' CAs land in different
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
fault-proxy session new app --port 0 --rules app.yaml --no-cache     # app.yaml has a rule with the id bills-503
fault-proxy device attach SERIAL --session app --ca                  # a phone on USB: without --ca
# drive the app, then:
fault-proxy --session app wait-flow --rule bills-503 --status 503    # the fault was really served
fault-proxy device detach SERIAL && fault-proxy session end app      # detach first: the device keeps the port
```

- **Emulator:** `fault-proxy device attach SERIAL --session S --ca` sets the proxy and installs the CA (it needs
  a rooted image, such as Google APIs, not Google Play). `device detach` or `restore` undoes both. A Chrome that has already refused
  fault-proxy's certificate goes on refusing it until you close Chrome fully and open it again.
- **Real phone:** install the downloaded CA under Settings > Security > Encryption & credentials > Install a
  certificate > CA certificate (the wording varies by maker), then `device attach SERIAL --session S` over USB
  or WireGuard mode over Wi-Fi.

## WireGuard: a phone on Wi-Fi

For a real phone that should send everything (even apps that ignore the Wi-Fi proxy) through fault-proxy:

1. `fault-proxy wg peer add pixel --endpoint <this Mac's LAN IP>` prints a QR code and writes a `.conf`.
   One peer per phone: two phones on one config can't be told apart. A phone added or removed while the daemon runs is let in or put out within a second.
2. Import it into the phone's WireGuard app (scan the QR), and run `fault-proxy start --wireguard --target api.example.com`, with your own hosts.
   Named there, they are read from the first moment: after a restart the phone is back before its session is, and its writes would be real until then.
3. `fault-proxy session new pixel --peer pixel --rules app.yaml`: the session follows the peer, not a port.
4. Turn the tunnel on, open `http://10.66.0.1/ca.crt` to get the CA, and trust it (Android above, iOS below).
5. When done: turn the tunnel off first, then `fault-proxy session end pixel`. Without the session, the phone's writes to a host that you didn't name in step 2 reach the real API.

**No internet on the phone, and nothing in `flows`?** This Mac may have a new address, for example after a restart: the tunnel still leads to the old one. `fault-proxy doctor` says so, and names the new one.
In the phone's WireGuard app, edit the tunnel and change only the `Endpoint`, port included. No key has to be typed. With a VPN on, use this Mac's Wi-Fi address: `doctor` names the VPN's then.
To end it for good, give this Mac a fixed address in your router (often called a DHCP reservation).

What is different for the phone while the tunnel is on:

- **No IPv6.** Names get IPv4 addresses only, and the config takes IPv6 into the tunnel, where it is dropped, so that nothing goes around
  fault-proxy. An app or a server that has only IPv6 doesn't work. **A config made by 0.3.0 lacks this, and `doctor` warns:** print it again with
  `fault-proxy wg peer config pixel --endpoint <LAN IP>` and import it in place of the old one.
- **A target's plain `http://` is closed.** Use `https`. So is another host's connection once a request on it names a target.
- **No `HTTPS` DNS records,** so apps don't use Encrypted Client Hello, which hides the host's name. An app that looks names up over HTTPS
  by itself can still use it. If `flows` shows `cloudflare-ech.com` and not your host, that is why: turn off secure DNS in that app.

## iOS

- **Real device:** download the CA (above), install it under Settings > General > VPN & Device Management,
  then turn on full trust under Settings > General > About > Certificate Trust Settings. Apps that ignore the
  Wi-Fi proxy still come through WireGuard mode.
- **Simulator:** `simulator attach --ca` (below) trusts the CA in every running Simulator. By hand it is `fault-proxy ca export ca.crt --pem`,
  then `xcrun simctl keychain booted add-root-cert ca.crt`. The Simulator uses the Mac's network, so route it with `simulator attach` (below), or with a proxy that captures it (Proxyman's Network
  Extension, with its External Proxy set to fault-proxy's port).

### A real iPhone by cable, when the Wi-Fi keeps devices apart

On guest and office Wi-Fi the phone often can't reach this Mac. With a USB cable in, both have an address on the cable, and no setting of the Mac changes:

1. `ifconfig | grep "inet 169.254"` shows the Mac's address there. Look again after the cable was out: it may be another one.
2. `fault-proxy serve --bind 169.254.10.135`, with that address. `serve` says that it is open to the network: here that is the cable, and the Wi-Fi can't use it.
3. `fault-proxy session new app --port 8901 --rules app.yaml`.
4. On the phone, joined to any Wi-Fi: Settings > Wi-Fi > (i) > Configure Proxy > Manual, that address and port 8901. Open `http://fault-proxy.test/` for the CA and trust it
   as above.
5. When done: stop the app, set the proxy back to what it was, then `fault-proxy session end app`.

- **Only apps that follow the phone's proxy setting are caught.** Any other goes to the real API unseen, without a fault or the write block. Check that your app's requests
  are in `flows` first.
- **WireGuard doesn't work this way:** on the bare cable its packets never arrive, and without Wi-Fi iOS doesn't start the tunnel.
- **What we saw** (23 Dec 2026, one iPhone with iOS 27.3): Safari's requests came through the cable and were in `flows`. We had no Wi-Fi at hand that keeps devices apart, and tried
  no fault this way.

### The Simulator's route

```sh
fault-proxy session new sim --port 0 --rules app.yaml   # app.yaml lists your API hosts in targets
fault-proxy --session sim simulator attach --ca         # with your Simulator running
# start the app, test, stop the app, then:
fault-proxy simulator detach
```

`attach` sets an automatic proxy (PAC) on the Mac's primary network service. Only the session's target hosts go to
fault-proxy; everything else goes direct ([0006](decisions/0006-scoped-pac-for-the-simulator.md)).

- **`--ca` gives the certificate, never the key, to each running Simulator** and names them. When none runs, or none takes it, `attach` stops and changes
  nothing. `detach` leaves the certificate there: macOS can only empty a Simulator's whole keychain. One started later doesn't have it.
- **If the daemon dies, macOS sends the target hosts straight to the real API: no faults, and no write block.** Stop the
  app under test when that happens, and before you detach. Use this route only against a backend where such a write is
  acceptable. A fault counts only once `wait-flow` has shown it was served.
- **Safari can go past the PAC over HTTP/3, without a word,** and web views inside apps may too. On macOS 27.3 Safari in a
  Simulator loaded the real page of a target it had visited directly before, while attached. A program using URLSession, as
  most native code does, was caught there. fault-proxy can't carry HTTP/3, and Apple documents no way to switch it off. So
  see one of the app's requests in `flows` before you trust a test: `doctor` warns until the session has seen a decrypted
  one since you attached. `attach` and `doctor` also name the apps whose web pages remember an HTTP/3 route to a target; that is a sign, not a
  proof either way. The remedy is a new Simulator, or deleting the app and installing it again.
- The Mac's own apps follow the PAC too, so a browser calling a target host shows up in the session, and can use up a
  rule. It can't open a target over plain `http://` meanwhile: fault-proxy answers only HTTPS there.
- One session at a time, whichever Simulator the traffic comes from. The route stays on the network service that was
  primary when you attached: detach and attach again after changing networks. In another network *location* (System Settings keeps separate
  settings for each), nothing can be put back: `detach` names the one to switch back to.
- If a proxy or PAC is already on, `attach` stops and says so. `--replace` switches it off and puts it back afterwards,
  except a proxy that would cut the Mac off: one on this Mac that no longer answers, or one whose address was changed
  meanwhile, stays off, and `detach` names it. With proxy auto-discovery on, `attach` always stops: switch that off first.
- The settings are put back by `detach`, when the session ends or expires, when the daemon stops (Ctrl+C, SIGTERM, or
  its terminal window closing), and after a crash by the next `serve` or by `fault-proxy restore`.
- A setting you change yourself meanwhile is left as you set it. If no PAC address was stored before, macOS can only
  switch it off: fault-proxy's address stays in the settings, unused, and `doctor` mentions it.
- **If fault-proxy itself can't put things back,** do it by hand: `networksetup -setautoproxystate "Wi-Fi" off` (your
  service's name), or System Settings > Network > Details > Proxies. What was there before is in
  `~/.config/fault-proxy/simulator-journal.json`; delete that file afterwards.

## WebSockets

They don't work on a target yet: the connection opens and carries nothing, and the flow says so. An app that needs its WebSocket needs that
host left out of `targets`. **Its writes to that host then pass unread to the real API.**

## Certificate pinning

fault-proxy does not defeat pinning. A debug build that pins should leave the hosts under test unpinned.

## Caching

An app that revalidates with `If-None-Match` or keeps responses can skip a request the rules are waiting for.
Create the session with its targets and `--no-cache` (API `no_cache: true`), e.g.
`fault-proxy session new S --port 0 --rules faults.yaml --no-cache`, and route the app to that port. Reads (GET
and HEAD) to its targets lose their validators; writes keep theirs, since a precondition such as
`If-None-Match: *` on a PUT must still hold. Every response, forwarded or served by a rule, comes back
`no-store`. A response the app cached before the session started is not touched, so start the app with an
empty cache (clear its data, or a fresh install).
