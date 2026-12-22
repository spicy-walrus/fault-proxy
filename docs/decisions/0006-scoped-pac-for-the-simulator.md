# 0006 · Scoped PAC routing for the iOS Simulator

**Status:** accepted, 22 Dec 2026. Built as `fault-proxy simulator attach` ([04](../spec/04-cli.md)), and run on a
real Mac (22 Dec 2026). Adds a route to [0002](0002-proxyman-for-the-simulator.md), whose
chain stays supported, and lifts its rule against Mac-wide settings.

**Context.** The iOS Simulator shares the Mac's network stack, so it has no proxy setting of its own. 0002 ruled out
Mac-wide settings because they affect everything on the Mac. A PAC file narrows that to chosen hosts.

**Decision.**
1. fault-proxy may change the Mac's proxy settings when a target needs it, on these terms:
   - only the session's target hosts go to fault-proxy, by a PAC file generated from them; the rest is `DIRECT`;
   - the previous settings are journaled before the change and put back on exit, or at the next start after a crash;
   - it asks before changing a proxy or PAC that something else turned on, and puts that one back afterwards (not a proxy that is
     gone or was changed meanwhile: that would cut the Mac off).
2. First route: that PAC, set with `networksetup` on the primary network service. One Simulator session at a time:
   requests carry nothing that says which Simulator, or which Mac app, sent them.
3. Later, if it proves worthwhile: a transparent-proxy Network Extension of our own, to capture per app. It needs a
   Developer ID and its own feasibility check.
4. Not `pf` redirection: it needs root and applies to the whole Mac.

**Measured** in a spike with a stand-in script (22 Dec 2026, macOS 27.3, Safari in one Simulator booted after the PAC
was set, HTTPS only):
- The logged-in user could set the PAC with no admin prompt.
- A target host was decrypted by fault-proxy; an unrelated host was not seen by it.
- With the PAC server gone, macOS kept using its cached copy of the script.
- With fault-proxy gone too, macOS **failed open**: the target host loaded directly.
- `networksetup` switched the PAC off but could not clear an address that was empty before.

**Consequences.**
- **Failing open bypasses the write block as well as the faults.** If fault-proxy dies mid-run, the app's writes reach
  the real backend. Use a Simulator lane only against a backend where that is acceptable, and stop the app under test
  when the daemon is lost.
- A fault counts only with proof that this request got it: a mark before the action, then `wait_for_flow` on the rule and
  its outcome. A Mac app calling the same host could otherwise use up the rule.
- Where no PAC address was set before, "restored" means off, with fault-proxy's own address left behind. `doctor` must
  report it, and `restore` must cover the Mac as well as devices.
- **Seen on a real Mac** (macOS 27.3): a changed target list was taken within 2 seconds by a Simulator already running, and a
  killed daemon left the Mac online with the settings put back at the next start.
- **HTTP/3 can go past the PAC.** Safari in a Simulator loaded a target directly while attached, after visiting it directly
  before. In the same Simulator, at the same time, a program using URLSession went through the proxy. So the known risk is
  Safari, and perhaps web views, not every app. (That program had just used HTTP/3 with the host, but may have started again
  without remembering it.) `attach` and `doctor` warn, and only a flow proves that an app follows the PAC. fault-proxy removes
  the `Alt-Svc` header from real replies: with it, a test taught the app the direct route for the next one.
- Still to measure on a real Mac: a network change mid-run, and a PAC or proxy that was already on.
