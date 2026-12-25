import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow, FlowExplained } from "../../../adapters/npm/src/contract.ts";
import { EMPTY, begun, changeable, newer, promise, refusal, sends, some, times, type Change } from "../src/answer.ts";
import { served, skipped, standing, worked, type Armed, type Fault } from "../src/fault.ts";

const flow = (id: number, more: Partial<Flow> = {}) => ({ id, method: "GET", host: "api.example.com", path: "/v1/bills", outcome: "forwarded", status: 200, duration_ms: 5210, ...more }) as Flow;
const change = (more: Partial<Change> = {}): Change => ({ host: "api.example.com", method: "GET", path: "/v1/bills", was: 200, status: null, text: '{"n": 1}', to: null, ...more });
const now = (result: string) => ({ flow: 1, decrypted: true, write_blocked: false, rules: [], result }) as FlowExplained;
const forwarded = now("forwarded unchanged: no rule handles it");

test("only an answer the API gave can be changed, or any that a write got", () => {
  for (const outcome of ["forwarded", "rerouted", "throttled"]) assert.equal(changeable(flow(1, { outcome })), true, outcome);
  for (const outcome of ["served", "rewritten", "rewrite-skipped", "abandoned", "throttled-pending"]) assert.equal(changeable(flow(1, { outcome })), false, outcome);
  assert.equal(changeable(flow(1, { method: "POST", outcome: "blocked", status: 403 })), true);
  assert.equal(changeable(flow(1, { method: "POST", outcome: "abandoned", status: null })), false);
  assert.equal(changeable(flow(1, { method: null, path: null })), false);
});

test("the next answer is the newest one to the same request", () => {
  const rows = [flow(1), flow(2), flow(3, { path: "/v1/other" }), flow(4), flow(5, { outcome: "rewrite-skipped" }), flow(6, { host: "b.example.com" }), flow(7, { method: "HEAD" })];
  assert.equal(newer(rows, rows[0]!)?.id, 4);
  assert.equal(newer(rows, rows[3]!), undefined);
});

test("a read says what is changed, and that the real API is called", () => {
  assert.deepEqual(promise(change(), 2, ["email"], forwarded), {
    text: "The next GET /v1/bills on api.example.com gets the real answer with 2 changes. The real API is called.",
    after: "The one after that gets the real answer.",
    possible: true,
  });
  assert.match(promise(change({ status: 500 }), 1, [], forwarded).text, /with 1 change and status 500\./);
  assert.match(promise(change({ status: 500, text: null }), 0, [], null).text, /with status 500\./);
  for (const status of [null, 200]) assert.deepEqual(promise(change({ status }), 0, [], forwarded), { text: "Nothing is changed yet.", after: "", possible: false });
});

test("a request that changes something is answered here, and says what the next one does", () => {
  const post = change({ method: "POST", path: "/v1/payments" });
  const will = promise(post, 1, [], forwarded);
  assert.match(will.write!, /doesn’t reach the real API/);
  assert.equal(will.text, "The next POST /v1/payments on api.example.com gets this answer from zesty.");
  assert.match(will.after, /sent to the real API, because this session allows it/);
  assert.match(promise(post, 1, [], now("blocked: a write")).after, /is blocked, as it is now: this session lets no such POST through/);
  const hidden = promise(post, 1, ["cardNumber"], forwarded);
  assert.equal(hidden.possible, false);
  assert.match(hidden.needs!, /needs a value for cardNumber/);
  // The status alone sends no text, so nothing hidden either.
  assert.equal(promise({ ...post, text: null, status: 202 }, 0, ["cardNumber"], forwarded).needs, undefined);
  assert.deepEqual([promise({ ...post, text: null, status: 202 }, 0, ["cardNumber"], forwarded).possible, promise({ ...post, text: null, status: 202 }, 0, [], forwarded).text], [true, "The next POST /v1/payments on api.example.com gets a 202 from zesty."]);
  for (const error of [{ status: 500 }, { status: 400 }, { was: 403 }]) {
    const every = promise({ ...post, ...error }, 1, [], forwarded);
    assert.match(every.text, /^Every POST/);
    assert.match(every.after, /until you undo it/);
  }
  assert.match(promise({ ...post, status: 399 }, 1, [], forwarded).text, /^The next/);
});

test("an answer from another server is called that, before and after", () => {
  const dev = change({ to: "http://localhost:3000" });
  assert.equal(promise(dev, 1, [], forwarded).text, "The next GET /v1/bills on api.example.com gets the answer of http://localhost:3000 with 1 change. That server is called.");
  const to = "http://localhost:3000";
  assert.equal(served(flow(9, { outcome: "rewritten", to }), { kind: "answer", edits: 1, status: null, instead: false }), "Served: your app got the answer of http://localhost:3000 with your change.");
  assert.equal(served(flow(9, { outcome: "rewrite-skipped", to })), "Your app got the answer of http://localhost:3000, unchanged.");
  assert.match(served(flow(9, { outcome: "rerouted", status: 404, to })), /the answer of http:\/\/localhost:3000, unchanged: its status was 404/);
});

test("a write sends the whole answer, but an error alone sends none of it", () => {
  const post = flow(1, { method: "POST" });
  assert.deepEqual([sends(post, "T", 0, null), sends(post, "T", 1, 500), sends(post, "T", 0, 202), sends(post, "T", 0, 399), sends(post, "T", 0, 400)], ["T", "T", "T", "T", EMPTY]);
  assert.deepEqual([sends(flow(1), "T", 0, null), sends(flow(1), "T", 1, null), sends(flow(1), "T", 0, 500), sends(flow(1), "T", 2, 500)], ["T", "T", null, "T"]);
  const will = promise(change({ method: "POST", status: 503, text: EMPTY }), 0, [], forwarded);
  assert.equal(will.text, "Every POST /v1/bills on api.example.com gets a 503 with an empty answer, {}, from zesty.");
  assert.equal(will.possible, true);
});

test("each refusal has words of its own", () => {
  assert.match(refusal({ why: "held", by: "studio-7" }), /studio-7\. Someone else may/);
  assert.match(refusal({ why: "hidden", places: ["a", "b", "c", "d", "e"] }), /a, b, c and 2 more/);
  assert.equal(new Set((["ended", "gone", "rows", "refused", "busy", "unsure"] as const).map(why => refusal({ why }))).size, 6);
  assert.equal(some(["a", "b", "c", "d"]), "a, b, c and 1 more");
  assert.deepEqual([some(["a", "b", "c"]), times(1, "change"), times(1200, "change")], ["a, b, c", "1 change", "1,200 changes"]);
});

const armed = (outcome: string, more: Partial<Flow> = {}, fault: Partial<Fault> = {}): Armed => ({
  id: "studio-1", arm: 7, session: "phone", flow: 1,
  wanted: { host: "api.example.com", method: "GET", path: "/v1/bills", once: true, fault: { kind: "answer", edits: 2, status: null, instead: false, ...fault } as Fault },
  check: { explained: null, next: null, started_ms: 0, rule: { id: "studio-1", arm: 7, matches: 1, hits: 1, remaining: 0 }, served: flow(9, { outcome, ...more }) },
});

test("what became of a change, in words", () => {
  assert.deepEqual(standing(armed("rewritten")), { live: false, text: "Served: your app got the real answer with your 2 changes." });
  assert.equal(standing(armed("rewritten", {}, { edits: 1 })).text, "Served: your app got the real answer with your change.");
  assert.equal(standing(armed("rewritten", { status: 500 }, { edits: 0, status: 500 })).text, "Served: your app got the real answer with status 500.");
  assert.equal(standing(armed("served", { status: 202 }, { instead: true })).text, "Served: your app got your answer (202) from zesty.");
  assert.equal(served(flow(9, { outcome: "rewritten" })), "Served: your app got the real answer, changed.");
  const other = standing(armed("forwarded", { status: 304 }));
  assert.match(other.text, /real answer, unchanged: its status was 304/);
  assert.deepEqual(["rewritten", "served", "rewrite-skipped", "forwarded"].map(o => worked(armed(o))), [true, true, false, false]);
});

test("a change that found no place says where, and never in the daemon's words if it can help it", () => {
  const why = (reason?: string) => skipped(flow(9, { outcome: "rewrite-skipped", ...(reason && { reason }) }));
  assert.match(why("the answer is not as the rule expects at /bills/2")!, /at bills › 3, so zesty/);
  assert.match(why("pointer /a~1b/0/c not found")!, /at a\/b › 1 › c, so/);
  assert.equal(why("the reply is over 8 MB"), "In zesty’s words: the reply is over 8 MB");
  assert.match(why()!, /no reason given/);
  assert.equal(skipped(flow(9)), undefined);
  assert.match(standing(armed("rewrite-skipped", { reason: "the answer is not as the rule expects at /bills/2" })).but!, /bills › 3/);
});

test("a changed status alone is an edit that closing would drop, like a changed text", () => {
  assert.deepEqual([begun(0, false, null), begun(1, false, null), begun(0, true, null), begun(0, false, 500)], [false, true, true, true]);
});
