# @spicy-walrus/fault-proxy (TypeScript)

A client for the fault-proxy control API, and a fixture for Playwright-style runners: one session and proxy port
per test, ended after it, failing the test on unmet expectations.

Not published to npm. Use it from a checkout (Node 23.6 or later runs the TypeScript directly):

```sh
npm install /path/to/zesty-fault-proxy/adapters/npm
```

```ts
import { test as base } from "@playwright/test";
import { faultProxyFixtures } from "@spicy-walrus/fault-proxy";

const test = base.extend(faultProxyFixtures);

test("bills fail once, then recover", async ({ browser, faultSession }) => {
  // A fresh per-test session always has its own port; a lane the runner made may not.
  if (!faultSession.proxy) throw new Error(`session ${faultSession.name} has no port of its own`);
  // The browser must trust the fault-proxy CA.
  const context = await browser.newContext({ proxy: { server: faultSession.proxy } });
  const page = await context.newPage();
  await faultSession.arm({ id: "bills-503", match: { host: "api.example.com", path: "/v2/bills" }, respond: { status: 503 }, limits: { times: 1 } });
  await page.goto("https://app.example.com/bills");
  await faultSession.waitForFlow({ rule: "bills-503", status: 503 }); // the fault was served
  // ...check the error state, retry, check recovery
});
```

The daemon must be running (`fault-proxy serve`); the client reads its secret from the config folder, or
`FAULT_PROXY_SECRET`. With `FAULT_PROXY_SESSION` set (a lane a runner created), the fixture uses that session and
leaves verifying it to whoever ends the lane.

### Dry run

`await session.changeAnswer(flow.id, { status: 500 })` changes that flow's answer for the app's next request (a write: until you disarm it, see `until_undone`); with
`session.captureBodies(true)` you can give an edited `body` too. With an `id` of your own, no other change for the same request replaces it. See
[Changing an answer](../../docs/spec/02-control-api.md#changing-an-answer).

`(await session.explain(flow.id)).result` says what the rules armed now would do with a flow from `session.flows()`. Nothing is
sent or counted. It starts with "can't tell" when it depends on something that is
[not kept](../../docs/spec/02-control-api.md#dry-run-of-a-flow).

### Saved runs

Use `const session = await fp.createSession("demo", { port: 0, saveRun: true, label: "Retry build 42" })` and keep
`session.runId`. End through that same object. Inspect `(await session.end()).run` for the
save state and expectation verdict. A null verdict means no expectations. An unsuccessful
save still returns the end summary. Labels, rule IDs, check names and patterns are stored as written. The fixture does not opt in. See the
[saved-run API](../../docs/spec/02-control-api.md#saved-runs) for privacy and retention.

### Types

`Rule`, `Match`, `Flow`, `FlowsReply`, `FlowEvent`, `FlowExplained`, `SessionsReply`, `SessionReply`, `RulesReply`, `MarkReply`, `HealthReply` and `Problem` are generated from the daemon's Rust types. `Rule`, `Match`
and what `flows()` returns used to be loose records, so existing code may need a change:

- Build a rule in a variable with `satisfies Rule`; otherwise TypeScript widens `kind: "reset"` to `string`.
- A rule has exactly one action, and unknown keys are errors where the rule is written out (or checked with `satisfies`).
- `session.flows()` returns `Flow[]`, not `Record<string, unknown>[]`.

### Checking the contract

This needs a checkout of the repo, not a release archive. Build the daemon with `cargo build --locked` at the repo root. In `adapters/npm`, run
`npm ci --ignore-scripts`, `npm run check` and `npm test`. Set `FAULT_PROXY_BIN` if the daemon is outside
`target/debug`. The check regenerates types and reply schemas in memory and runs strict TypeScript checks.
After changing the Rust wire types, run `npm run generate` and review both generated files.
The tests validate real replies with Ajv. The client still trusts successful replies at runtime and
the daemon checks rule semantics.
