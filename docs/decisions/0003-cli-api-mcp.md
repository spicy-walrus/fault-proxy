# 0003 · One engine, three front doors: CLI, control API, MCP

**Status:** accepted, 20 Dec 2026

**Context.** No tool in the stack has a plugin system worth targeting: Proxyman has scripting rules and External
Proxy, mitmproxy add-ons are Python, Maestro has no plugins but can make HTTP calls from `runScript`, and
Mobilewright lists network interception as planned on its roadmap.

**Decision.** A single binary with a rule engine, exposed as a CLI, a loopback HTTP control API, and an MCP
server. Integrations (npm fixture, Maestro snippets) are thin clients of the API.

**Consequences.** Every feature is specified once, in the engine, and appears in all three. Keep the API generic
so it could back Mobilewright's interception if that ships.
