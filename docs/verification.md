# Verification on real devices

What has been checked on real hardware, beyond the automated tests. Device and app names are generic on purpose.

## 23 Dec 2026 — the user CA store and the proxy on three Android versions

New, empty emulators (Google APIs, arm64): Android 13 with Chrome 109, 15 with Chrome 124, 17 with Chrome 149. On each,
`device attach … --ca`:
- made the missing user CA folder as Android does (755, `system:system`); Chrome and a debug app then accepted the CA, and `detach`
  removed both. Before, `adb push` made it 1771 `system:misc` on 15 and 17, which Chrome can't list, so it refused the CA. Such a folder is
  repaired;
- a Chrome that had refused the certificate before the CA was there went on refusing it until closed fully (15 and 17; not tried on 13);
- `doctor` found a stale global proxy. On 15 one removed with `settings delete global http_proxy` stayed in effect, also after a restart,
  and `settings put global http_proxy :0` cleared it. Android 13 and 15 have no global proxy in `dumpsys connectivity`, 17 has. A Wi-Fi proxy was
  found in the entry of the network in use, on 15;
- an OkHttp app that pins its certificate left without an alert, and was reported. A connection Chrome opened to another host and never
  used was not.

## 20 Dec 2026 — audit fixes on an Android emulator

An Android 15 emulator and its browser, `session new emu --port 0`, `device attach … --session emu --ca`:
- a page loaded before the test armed anything; after arming a `respond: 503` rule on that path, `wait --path`
  timed out (408) instead of counting the earlier load, then returned `matched: 1` when the page was loaded again,
  which showed the rule's body;
- a `forward: { delay_ms }` rule on a host whose backend refused connections: the browser showed fault-proxy's 502
  body (it used to get an empty response), the flow was `upstream-error` with the rule's id, and the log line named
  the method and host only;
- `--session a/rules` was refused before any request; `device detach` put the proxy back to `:0`, removed our CA
  from the user store and emptied the journal.

## 20 Dec 2026 — product binary, WireGuard mode (milestone 3, `0ed07ca`)

Setup: `fault-proxy wg peer add` for each phone (one key and tunnel address per device), `fault-proxy serve
--wireguard --rules <targets only>`, the CA already trusted on both phones. macOS asked once to allow the binary.

**Android 15 phone** (official WireGuard app, config imported from the generated `.conf`):
- Normal traffic relayed (system services, the app's sign-in host untouched); the app's API host decrypted and
  forwarded.
- `fault-proxy arm` a `respond: 503` rule with `limits: { times: 1 }` on the app's status endpoint;
  `fault-proxy wait --path …` returned `matched: 1` when the app called it; the rule served once; `summary`
  attributed the hit to the rule. (Signed out, this app shows no error for that call on Android.)

**iPhone, iOS 27.3** (tunnel created in the app with the peer's keys):
- Same rule: the app showed its "couldn't load this information" screen; *Try again* was forwarded (the rule had
  used its one hit) and the app recovered — "fail once, then recover" with no disarm.

Earlier spike runs (connection resets, HTTP rules, apps that ignore the Wi-Fi proxy): see
[`spikes/wg-relay`](https://github.com/spicy-walrus/zesty-fault-proxy/tree/435a442/spikes/wg-relay), as it was then.

## 20 Dec 2026 — sessions per device, two phones at once

`fault-proxy session new iphone --peer iphone --rules <503 once on the status endpoint>`; `default` had no rules. Both
tunnels on, the app cold-started on both phones together:
- the iPhone's request landed in session `iphone`: 503 served, the app showed its error screen;
- the Android phone's identical request landed in `default` and was forwarded (200);
- `session end iphone` returned the final summary (`status-down: 1`).

## 20 Dec 2026 — two Android emulators on one Mac (per-port sessions)

Two Android 15 emulators, both reaching the Mac as the same address. `session new emu-a --port 8901` (503 once on the
app's status endpoint) and `session new emu-b --port 8902` (same target, no rules); each emulator's global proxy
pointed at its own port (`10.0.2.2:8901` / `:8902`), the CA in each emulator's user store. App started on both:
`emu-a` served the 503, `emu-b` forwarded the same request (200), `default` saw nothing. Both sessions decrypted
the app's traffic and applied the default write block independently.

## 20 Dec 2026 — two BrowserStack App Automate lanes in parallel (cloud devices)

Two Android 17 real devices in BrowserStack's cloud, at the same time. Each lane: a session with its own port
(`--port 8911` / `8912`), its own BrowserStack Local tunnel (`--force-local --force-proxy --local-proxy-host
127.0.0.1 --local-proxy-port <port>`, key through a 0600 `.yml` config file), the CA uploaded once through
`upload-media` and installed with `bstack:options.customCertificates`, and a different test account per lane.
Lane 1's session answered the app's status call with a 503 (3 of 3) while lane 2 forwarded the same call (200,
3 of 3); both decrypted. Network level only: the app's sign-in failed upstream in both lanes and in a run without
the proxy, so the UI result was not shown.

## 21 Dec 2026 — per-CA names and the CA slot check (emulator and a USB phone)

One Android emulator (AVD booted cold, global proxy `:0`) and two fault-proxy instances with separate homes, so
separate CAs. Their new CAs got different names and so different user-store files (`c1ac1145.0`,
`b496e40b.0`). `device attach --ca` from both at once installed both; `device detach` on one removed only its own
file and put the proxy back to the other's port; `restore` on the other removed its file and set the proxy back
to `:0`. A CA already in the store from another tool was untouched throughout. With the second instance's
certificate placed in the first instance's file, `attach --ca` refused ("already holds a different CA") before
changing anything: no journal entry, proxy still `:0`, the placed certificate intact. With the first instance's
own certificate already in its file, `attach --ca` was allowed and `detach` removed it. **Re-checked after review
(same day):** attach now confirms `adb root` took effect (`id -u` is 0) and reads the file with an explicit
"absent" marker, so a failed read is an error rather than an empty slot. A free slot was installed, journaled and
removed on detach. With this CA already there (saved with CRLF line endings), attach recognised it, journaled no
CA file and detach left it in place. With another CA there, attach refused before changing anything.
**Undo, re-checked after the branch audit (same day):** detach and restore now delete a journaled CA file only
while it still holds the certificate attach recorded. A fresh install was removed on detach. After the file was
replaced by another CA, detach left it in place and printed the `adb ... rm` command (that build's advice; since
2655f56 it prints an `openssl` fingerprint command instead). A journal entry without a recorded certificate (as
older versions wrote) was left in place by `restore` with the same command, while the
proxy setting was still put back to `:0`. On a USB phone, `--ca` was
refused as before, and a plain `attach` / `detach` set and cleared the proxy and its `adb reverse`.

**Device ownership and slot reads, re-checked after the third audit (same day):** one emulator (Android 15,
`maestro-trial`), two fault-proxy homes A and B. A's `attach --ca` placed its CA by hard link (`system:system`,
0644, `misc_user_data_file` label, no temporary file left) and wrote its owner record; B's `attach` was then refused
("attached from another fault-proxy home") with the proxy unchanged; A's `detach` removed the CA, put the proxy
back to `:0` and cleared the record. With A's CA already in the slot as binary DER (Android's own format), attach
recognised it, journaled no CA file, and detach left it in place. A two-certificate bundle starting with A's CA was
refused before any change. A corrupt journal stopped `attach` and `restore` ("unreadable"). The emulator's other CA
(`ddc32dbc.0`) was untouched throughout. The same run found that `device attach SERIAL` without `--session` had
never worked (the global `--session default` filled it); it now uses the main proxy port.

## 21 Dec 2026 — chained with Proxyman, both ways (Mac, public host)

Proxyman 26.7.0 on its default port 9090; `example.com` as the target; a rule answering `/zesty-fault` with a
503. **fault-proxy → Proxyman** (`serve --upstream-proxy 127.0.0.1:9090 --upstream-ca <Proxyman's CA PEM>`): the
rule's 503 was served locally and never reached Proxyman; an unmatched request was forwarded through Proxyman,
which showed it from client `fault-proxy`. First as a tunnel (`CONNECT example.com:443`), then, with SSL Proxying
on for the host, decrypted (`GET /?via=...`, HTTP/2), so `--upstream-ca` was what made fault-proxy trust it.
**Proxyman → fault-proxy** (Proxyman's External Proxy, HTTPS, set to fault-proxy's port, include host
`example.com`): a client of Proxyman got fault-proxy's 503 (`{"by":"zesty"}`) for `/zesty-fault` and a 200 for
everything else, with SSL Proxying on in Proxyman. This is the iOS Simulator route; the Simulator itself was not
run (Proxyman needs its Network Extension or the Mac's system proxy to capture it, and both were left off).
