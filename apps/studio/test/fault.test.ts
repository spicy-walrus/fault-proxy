import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow, FlowExplained, RuleStatus } from "../../../adapters/npm/src/contract.ts";
import { checked, fromStudio, holds, join, promise, served, settle, standing, template, worked, type Armed, type Check, type Wanted } from "../src/fault.ts";

const wanted = (more: Partial<Wanted> = {}): Wanted => ({ host: "api.example.com", method: "GET", path: "/v1/bills/{id}", fault: { kind: "error", status: 503 }, once: true, ...more });
const slow = { kind: "slow", ms: 5000 } as const;
const now = (result: string, more: Partial<FlowExplained> = {}): FlowExplained => ({ flow: 3, decrypted: true, write_blocked: false, rules: [], result, ...more });
const forwarded = now("forwarded unchanged: no rule handles it");
const blocked = now("blocked: a write to a target that no rule answers and allow_writes doesn't allow (403)", { write_blocked: true });
const flow = (outcome: string, more: Partial<Flow> = {}) => ({ id: 9, outcome, rule: "studio-1", status: 503, duration_ms: 5210, ...more }) as Flow;

test("ids in a path become {id}, by the daemon's own rules", () => {
  // The cases of `share_path`'s test in src/har.rs.
  for (const [path, shown] of [
    ["/v2/accounts/1234567/bills", "/v2/accounts/{id}/bills"],
    ["/v2/cards/3f2a1b4c-9d8e-4f7a-8b6c-1a2b3c4d5e6f", "/v2/cards/{id}"],
    ["/v2/cards/abcdefab-abcd-abcd-abcd-abcdefabcdef", "/v2/cards/{id}"],
    ["/v1/tokens/AbC123dEf456GhI789", "/v1/tokens/{id}"],
    ["/v1/tokens/abcdefghijklmno1", "/v1/tokens/{id}"],
    ["/users/alice@example.test/x/%61bc", "/users/{id}/x/{id}"],
    ["/v2/9/acct_42abcd/ab12c/oauth2", "/v2/{id}/{id}/ab12c/oauth2"],
    ["/v1/usageDetailsV2/notificationSettings", "/v1/usageDetailsV2/notificationSettings"],
    ["/v1/ab12cd/ab1cde", "/v1/{id}/ab1cde"],
    ["/", "/"],
  ] as const) assert.equal(template(path), shown);
});

test("it says what will happen, to what, and whether the real API is called", () => {
  assert.deepEqual(promise(wanted(), forwarded), {
    text: "The next GET /v1/bills/{id} on api.example.com gets a 503 from zesty. The real API is not called.",
    after: "The one after that gets the real answer.",
    possible: true,
  });
  assert.match(promise(wanted({ fault: slow }), forwarded).text, /^The next GET .* waits 5 seconds\. Then the real API is called/);
  assert.match(promise(wanted({ fault: { kind: "no_connection" }, once: false }), forwarded).text, /^Every GET .* is cut off without an answer\. The real API is not called/);
  assert.match(promise(wanted({ once: false }), forwarded).after, /until you undo it/);
});

test("what comes after is what zesty says, not a guess", () => {
  assert.match(promise(wanted(), now("handled by bills-down")).after, /rules already armed.*handled by bills-down/);
  assert.match(promise(wanted(), null).after, /can’t say/);
  assert.match(promise(wanted({ method: "POST" }), blocked).after, /is blocked, as it is now/);
  assert.match(promise(wanted({ method: "POST" }), now("handled by stub", { write_blocked: true })).after, /handled by stub/);
});

test("a write that is failed or cut off stays so until undone, never once", () => {
  const faults: Wanted["fault"][] = [{ kind: "error", status: 503 }, { kind: "no_connection" }, slow];
  const holding = (method: string) => faults.filter(fault => holds({ method, fault })).map(f => f.kind);
  for (const method of ["POST", "put", "DELETE"]) assert.deepEqual(holding(method), ["error", "no_connection"], method);
  for (const method of ["GET", "HEAD", "OPTIONS"]) assert.deepEqual(holding(method), [], method);
});

test("with a changed path it promises nothing about the one after, or about what the session lets through", () => {
  assert.equal(promise(wanted({ path: "/v1/**" }), forwarded, true).after, "The one after that is up to the other rules.");
  assert.match(promise(wanted({ path: "/v1/**", once: false }), forwarded, true).after, /until you undo it/);
  const post = promise(wanted({ method: "POST", path: "/v1/**", fault: slow }), blocked, true);
  assert.equal(post.possible, true);
  assert.match(post.write!, /If this session doesn’t let it through/);
});

test("a very long path keeps both ends, so the words and Undo stay in reach", () => {
  const path = `/start/${"x".repeat(27_000)}/end`;
  for (const words of [promise(wanted({ path }), forwarded).text, standing(armed({ rule: rule(0, 1) }, { wanted: wanted({ path }) })).text]) {
    assert.match(words, /\/start\/x+…x+\/end on api/);
    assert.ok(words.length < 260, String(words.length));
  }
});

test("a write says plainly whether the real API is called", () => {
  for (const method of ["GET", "HEAD", "OPTIONS", "get"]) assert.equal(promise(wanted({ method, fault: slow }), forwarded).write, undefined);
  assert.match(promise(wanted({ method: "POST" }), blocked).write!, /doesn’t reach the real API/);
  assert.match(promise(wanted({ method: "POST", fault: { kind: "no_connection" } }), blocked).write!, /doesn’t reach the real API/);
  assert.match(promise(wanted({ method: "DELETE", fault: slow }), forwarded).write!, /will be called: it really happens/);
  assert.match(promise(wanted({ method: "POST", fault: slow }), null).write!, /If this session doesn’t let it through/);
  const nothing = promise(wanted({ method: "POST", fault: slow }), blocked);
  assert.equal(nothing.possible, false);
  assert.match(nothing.text, /no real answer to slow down/);
});

const rule = (hits: number, remaining: number | null): RuleStatus => ({ id: "studio-1", arm: 7, matches: hits, hits, remaining });
const armed = (check?: Partial<Check>, more: Partial<Armed> = {}): Armed => ({
  id: "studio-1", arm: 7, session: "phone", flow: 3, wanted: wanted(), ...more,
  ...(check && { check: { rule: null, served: null, next: null, started_ms: 0, explained: now("handled by studio-1", { rules: [{ id: "studio-1", verdict: "matches (at most 1 times)" }] }), ...check } }),
});

test("an armed fault waits, is served, and is then used up", () => {
  const waiting = { live: true, text: "Armed: the next GET /v1/bills/{id} on api.example.com gets a 503, once." };
  assert.deepEqual(standing(armed()), waiting);
  assert.deepEqual(standing(armed({ rule: rule(0, 1) })), waiting);
  assert.deepEqual(standing(armed({ rule: rule(1, 0), explained: forwarded, served: flow("served") })), { live: false, text: "Served: your app got a 503." });
  assert.deepEqual(standing(armed({ rule: rule(2, null), served: flow("served") }, { wanted: wanted({ once: false }) })), { live: true, text: "Served: your app got a 503. 2 times so far, and still armed." });
  assert.match(standing(armed({ rule: rule(1, null), served: flow("served") })).text, /1 time so far/);
  assert.deepEqual(standing(armed({ rule: rule(1, 0), explained: forwarded }, { wanted: wanted({ fault: slow }) })), { live: false, text: "Your app’s request is here, and waiting." });
  assert.equal(standing(armed({ rule: rule(1, 0) })).text, "Your app’s request is here.");
});

test("a lost reply is shown as it is: perhaps armed, then what the check finds", () => {
  const lost = (check?: Partial<Check>, more: Partial<Armed> = {}) => standing(armed(check, { arm: null, ...more }));
  assert.deepEqual(lost(), { live: true, text: "This may be armed: zesty didn’t answer." });
  assert.equal(lost(undefined, { problem: "unsure" }).live, true);
  assert.match(lost({ rule: rule(0, 1) }).text, /^Armed: the next/);
  assert.deepEqual(lost({}), { live: false, text: "This was not armed: zesty never got it." });
  assert.equal(lost({ served: flow("served") }).text, "Served: your app got a 503.");
});

test("a rule that was seen is never said not to have been armed", () => {
  const nothing: Check = { explained: null, rule: null, served: null, next: null, started_ms: 0 };
  const lost = armed(undefined, { arm: null });
  const seen = checked(lost, { ...nothing, rule: rule(0, 1) });
  assert.equal(seen.arm, 7);
  assert.match(standing(checked(seen, nothing)).text, /isn’t armed any more/);
  assert.match(standing(checked(lost, nothing)).text, /was not armed/);
  // One that arrives after it was undone is armed after all.
  assert.equal(standing(checked({ ...lost, undone: true }, { ...nothing, rule: rule(0, 1) })).live, true);
  assert.equal(standing(checked({ ...seen, undone: true }, { ...nothing, rule: rule(0, 1) })).live, false);
});

test("a fault that is armed and not on screen comes back, once", () => {
  const known = armed({ rule: rule(0, 1) });
  const other = { ...armed(), id: "studio-2" };
  assert.deepEqual(join([known], [{ ...known, check: undefined }, other]), [{ ...other, left: true }, known]);
  assert.deepEqual(join([], [known]).map(a => [a.id, a.left]), [["studio-1", true]]);
});

test("each way of being served has its own words", () => {
  assert.equal(served(flow("failed:reset", { status: null })), "Served: your app’s connection was cut.");
  assert.equal(served(flow("throttled", { status: 200 })), "Served: your app waited 5.2 s for the real answer (200).");
  assert.equal(served(flow("abandoned", { status: null })), "Served: your app gave up after 5.2 s.");
  assert.match(served(flow("upstream-error", { status: 502 })), /real API could not be reached/);
  // An answer of your own server being changed: nothing was slowed, and the real API had no part in it.
  assert.equal(served({ ...flow("upstream-error", { status: 502 }), to: "http://localhost:3000" }), "Your app got a 502. http://localhost:3000, where a rule sends it, could not be reached.");
  assert.match(served(flow("something-new")), /something-new/);
  assert.deepEqual(["served", "failed:reset", "throttled", "abandoned", "upstream-error", "something-new"].map(o => worked(armed({ served: flow(o) }))), [true, true, true, true, false, false]);
  assert.equal(worked(armed()), false);
  assert.deepEqual(["studio-1", "bills-down", null].map(fromStudio), [true, false, false]);
});

test("undone, removed, ended: it is no longer armed, and says which", () => {
  const text = (a: Armed) => { const s = standing(a); assert.equal(s.live, false); assert.equal(s.but, undefined); return s.text; };
  assert.match(text(armed({ rule: rule(0, 1) }, { undone: true })), /^Undone\. It fails nothing more/);
  assert.match(text(armed({ served: flow("throttled", { status: 200 }) }, { undone: true })), /^Served: .* Undone since/);
  assert.match(text(armed({})), /isn’t armed any more: someone removed it/);
  assert.equal(text(armed({ served: flow("served") })), "Served: your app got a 503.", "once is once");
  assert.match(text(armed({ served: flow("served") }, { wanted: wanted({ once: false }) })), /^Served: .* It isn’t armed any more/);
  assert.match(text(armed({ rule: rule(0, 1) }, { problem: "ended" })), /session ended before this was served/);
  assert.match(text(armed({ served: flow("served") }, { problem: "ended" })), /^Served: .*session has ended since/);
});

test("it says when the fault may not be served", () => {
  const but = (explained: FlowExplained | null, more: Partial<Armed> = {}) => { const s = standing(armed({ rule: rule(0, 1), explained }, more)); assert.equal(s.live, true); return s.but; };
  const verdict = (v: string) => [{ id: "studio-1", verdict: v }];
  assert.equal(but(now("handled by studio-1", { rules: verdict("matches (at most 1 times)") })), undefined);
  assert.match(but(now("handled by newer", { rules: verdict("matches (at most 1 times)") }))!, /something else gets it first.*handled by newer/);
  assert.match(but(now("forwarded unchanged: no rule handles it", { rules: verdict("no match: path") }))!, /path doesn’t match/);
  assert.match(but(now("tunnelled unread", { decrypted: false }))!, /doesn’t read what goes to api\.example\.com/);
  assert.equal(but(null), undefined);
  assert.match(but(null, { problem: "unsure" })!, /doesn’t answer now/);
});

test("what was served stays known when its row has gone, until a reset", () => {
  const check = (hits: number, was: Flow | null = null): Check => ({ explained: null, rule: rule(hits, 1 - hits), served: was, next: null, started_ms: 0 });
  const was = check(1, flow("served"));
  assert.equal(settle(was, check(1)).served?.id, 9);
  assert.equal(settle(was, { ...check(1), rule: null }).served?.id, 9);
  assert.equal(settle(was, check(0)).served, null);
  assert.equal(settle(undefined, check(1)).served, null);
  assert.equal(settle(was, check(1, flow("served", { id: 12 }))).served?.id, 12);
  // What came next stays known with it, and not with another.
  const then = { ...was, next: flow("forwarded", { id: 10 }) };
  assert.equal(settle(then, check(1)).next?.id, 10);
  assert.equal(settle(then, check(1, flow("served"))).next?.id, 10);
  assert.equal(settle(then, check(1, flow("served", { id: 12 }))).next, null);
  assert.equal(settle(then, check(0)).next, null);
});
