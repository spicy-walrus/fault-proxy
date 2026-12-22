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

- **Emulator:** `fault-proxy device attach SERIAL --session S --ca` sets the proxy and installs the CA (it needs
  a rooted image, such as Google APIs, not Google Play). `device detach` or `restore` undoes both.
- **Real phone:** install the downloaded CA under Settings > Security > Encryption & credentials > Install a
  certificate > CA certificate (the wording varies by maker), then `device attach SERIAL --session S` over USB
  or WireGuard mode over Wi-Fi.

## WireGuard: a phone on Wi-Fi

For a real phone that should send everything (even apps that ignore the Wi-Fi proxy) through fault-proxy:

1. `fault-proxy wg peer add pixel --endpoint <this Mac's LAN IP>` prints a QR code and writes a `.conf`.
2. Import it into the phone's WireGuard app (scan the QR), and start `fault-proxy serve --wireguard`.
3. `fault-proxy session new pixel --peer pixel --rules app.yaml`: the session follows the peer, not a port.
4. Turn the tunnel on, open `http://10.66.0.1/ca.crt` to get the CA, and trust it (Android above, iOS below).
5. When done: turn the tunnel off and `fault-proxy session end pixel`.

## iOS

- **Real device:** download the CA (above), install it under Settings > General > VPN & Device Management,
  then turn on full trust under Settings > General > About > Certificate Trust Settings. Apps that ignore the
  Wi-Fi proxy still come through WireGuard mode.
- **Simulator:** `xcrun simctl keychain booted add-root-cert <ca.pem>` trusts the CA. The Simulator uses the
  Mac's network, so route it with a proxy that captures it (Proxyman's Network Extension, with its External
  Proxy set to fault-proxy's port) or the Mac's own proxy setting. fault-proxy never changes Mac-wide settings
  today; a scoped route for the Simulator is decided but not built
  ([0006](decisions/0006-scoped-pac-for-the-simulator.md)).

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
