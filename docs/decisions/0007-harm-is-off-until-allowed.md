# 0007 · What can do harm is off until a person allows it

**Status:** accepted, 24 Dec 2026. The fifth of the [promises](../../AGENTS.md#five-promises).

**Context.** zesty blocks an app's writes. But undoing a rule, or no longer reading a host, could let one out, and the command line and the agents' tools said so only when it was done.

**Decision.** Harm is: a write that reaches a real API, ending or changing what somebody else uses, opening zesty to the network, changing the computer or a device, handing out private values, deleting for good. There are three guards and no more:
1. **A setting, off at first,** for what somebody wants once and for all, such as agents that may let writes through.
2. **An option that is typed, or a question in the app,** for a single deed: `--anyway`, `--bind 0.0.0.0`. The daemon refuses beforehand (`if_safe`); a warning afterwards is no guard.
3. **Never for an agent:** changing these settings, stopping zesty, opening it to the network, the settings of a computer or a device.

**Consequences.** Making something fail, reading, and undoing where no write hangs on it stay free: a question that comes ten times a day is clicked away and protects nobody. Clean-up scripts in a session that lets writes through need
`--anyway`. `session end` asks for nothing: whoever types it names the session, each clean-up ends the session it made, and a session's own port closes with it. It still says when a write may get out. An agent with a terminal is a script: there its own program has to ask the person.
