# 0002 · Use Proxyman to capture the iOS Simulator

**Status:** accepted, 20 Dec 2026. [0006](0006-scoped-pac-for-the-simulator.md) (22 Dec 2026) adds a second route and
allows scoped Mac-wide settings.

**Context.** The iOS Simulator shares the Mac's network stack, so it can't be pointed at a proxy without a
Mac-wide setting (ruled out: it affects everything on the Mac) or a macOS Network Extension. Our own extension
needs a paid Apple Developer ID and notarisation. mitmproxy's signed Redirector could be driven directly, but
that is unofficial and ties us to its release cycle.

**Decision.** Proxyman's Network Extension captures the Simulator, and its External Proxy forwards only the
target hosts to fault-proxy. fault-proxy never changes Proxyman settings; `doctor` checks them and the MCP tool
`proxyman_chain_settings` returns the exact values for an agent with the Proxyman MCP to apply.

**Consequences.** Proxyman is required for Simulator lanes only. Android and real devices don't need it.
Neither that check nor that tool was built: set the External Proxy by hand, or use `simulator attach` (0006).
Revisit if Proxyman's External Proxy changes, or if a signed extension of our own becomes worthwhile.
