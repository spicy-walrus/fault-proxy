# @spicy-walrus/zesty-fault-proxy (TypeScript)

A client for the zesty-fault-proxy control API, and a fixture for Playwright-style runners: one session and proxy port
per test, ended after it, failing the test on unmet expectations.

```sh
npm install --save-dev @spicy-walrus/zesty-fault-proxy
```

Or with `pnpm add -D`, `yarn add -D` or `bun add -d`. Yarn 4 takes a new version only a day after its release; until then it says "quarantined".

It runs on Node 22.12 and later, from JavaScript or TypeScript, and has no dependencies. It is the client only: the
[zesty-fault-proxy daemon](https://github.com/spicy-walrus/zesty-fault-proxy#readme) is a program of its own. Use the same version of both.

It is an ES module. In a TypeScript project without `"type": "module"`, use `module: nodenext` with TypeScript 5.9, or `moduleResolution: bundler`:
TypeScript 5.5, and `module: node16`, refuse the import.

```ts
import { test as base } from "@playwright/test";
import { faultProxyFixtures } from "@spicy-walrus/zesty-fault-proxy";

const test = base.extend(faultProxyFixtures);

test("bills fail once, then recover", async ({ browser, faultSession }) => {
  // A fresh per-test session always has its own port; a lane the runner made may not.
  if (!faultSession.proxy) throw new Error(`session ${faultSession.name} has no port of its own`);
  // The browser must trust the fault-proxy CA.
  const context = await browser.newContext({ proxy: { server: faultSession.proxy } });
  const page = await context.newPage();
  const fault = await faultSession.fail("error", { method: "GET", path: "/v2/bills", status: 503 }); // once
  await page.goto("https://app.example.com/bills");
  await faultSession.waitForFlow({ rule: fault.id, outcome: fault.outcome }); // it was served
  // ...check the error state, retry, check recovery
});
```

What an app sent over a WebSocket you allowed is in no expectation. The test passes all the same, and gets an annotation `zesty-fault-proxy` in the report that says so. In a session that you share (`FAULT_PROXY_SESSION`) it gets none: whoever ends that session finds it in `unchecked`.

If a wait runs out, look at `session.warnings`: it says which rule can never be served there, and why.

The daemon must be running (`zesty-fault-proxy start`); the client reads its secret from the config folder, or
`FAULT_PROXY_SECRET`.

**In a lane a runner set up** (`FAULT_PROXY_SESSION`), tests share the lane's session. Each test's own armings are removed after it, by arming token: a
rule that someone re-armed since under the same id stays. A daemon too old to give tokens is refused, not guessed. Whoever made the lane ends and
verifies it. A bad line that the test switched on ends before that, and nobody else's.

**A bad line** for a phone over WireGuard: `await session.network("slow", { forSecs: 60 })`, or `"lift"` for 10 seconds of nothing. **It is the whole phone:** nobody should pay or send anything with its other apps meanwhile, as what an app sends again can arrive twice. Leave its WireGuard on and its mobile data off. Arm first, the line last: every change, also another worker's new session, ends a lift early. The test then
gets an annotation in the report, and `session.warnings` says so. It needs a session with a phone: a lane, or `createSession(name, { wireguardPeer })`, which you end yourself. The one that `faultSession` makes by itself has none.

`disarm(id)`, `disarmAll()` and `disarmOwned()` give back what the daemon says: `note` warns that a write may reach the real API from now on, `now` that none gets out.

### Dry run

`await session.changeAnswer(flow.id, { status: 500 })` changes that flow's answer for the app's next request (a write: until you disarm it, see `until_undone`); with
`session.captureBodies(true)` you can give an edited `body` too. With an `id` of your own, no other change for the same request replaces it. See
[Changing an answer](https://github.com/spicy-walrus/zesty-fault-proxy/blob/main/docs/spec/02-control-api.md#changing-an-answer).

`(await session.explain(flow.id)).result` says what the rules armed now would do with a flow from `session.flows()`. Nothing is
sent or counted. It starts with "can't tell" when it depends on something that is
[not kept](https://github.com/spicy-walrus/zesty-fault-proxy/blob/main/docs/spec/02-control-api.md#dry-run-of-a-flow).

### Saved runs

Use `const session = await fp.createSession("demo", { port: 0, saveRun: true, label: "Retry build 42" })` and keep
`session.runId`. End through that same object. Inspect `(await session.end()).run` for the
save state and expectation verdict. A null verdict means no expectations. An unsuccessful
save still returns the end summary. Labels, rule IDs, check names and patterns are stored as written. The fixture does not opt in. See the
[saved-run API](https://github.com/spicy-walrus/zesty-fault-proxy/blob/main/docs/spec/02-control-api.md#saved-runs) for privacy and retention.

### Types

`Rule`, `Match`, `Flow`, `FlowsReply`, `FlowEvent`, `FlowExplained`, `SessionsReply`, `SessionReply`, `RulesReply`, `MarkReply`, `HealthReply` and `Problem` are generated from the daemon's Rust types. `Rule`, `Match`
and what `flows()` returns used to be loose records, so existing code may need a change:

- Build a rule in a variable with `satisfies Rule`; otherwise TypeScript widens `kind: "reset"` to `string`.
- A rule has exactly one action, and unknown keys are errors where the rule is written out (or checked with `satisfies`).
- `session.flows()` returns `Flow[]`, not `Record<string, unknown>[]`.

### From a checkout

To work on the client, install its folder instead: `npm install /path/to/zesty-fault-proxy/adapters/npm`. Node 22.18 or later runs the
TypeScript directly, with no build. `npm run build` makes `dist/`, the folder that goes to npm.

### Checking the contract

This needs a checkout of the repo, not a release archive. Build the daemon with `cargo build --locked` at the repo root. In `adapters/npm`, run
`npm ci --ignore-scripts`, `npm run check` and `npm test`. Set `FAULT_PROXY_BIN` if the daemon is outside
`target/debug`. The check regenerates types and reply schemas in memory and runs strict TypeScript checks.
After changing the Rust wire types, run `npm run generate` and review both generated files.
The tests validate real replies with Ajv. The client still trusts successful replies at runtime and
the daemon checks rule semantics.
