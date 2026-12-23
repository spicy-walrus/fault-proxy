import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { KEEP, find, host, means, merge, outcome, took, step } from "../src/flows.ts";

const flow = (id: number, outcome = "forwarded") => ({ id, outcome, host: "api.example.com" }) as Flow;
const ids = (rows: Flow[]) => rows.map(r => r.id);

test("new flows go last, and one already there is replaced, not doubled", () => {
  const rows = [flow(1), flow(2, "throttled-pending"), flow(3)];
  const merged = merge(rows, [flow(4), flow(2, "throttled")]);
  assert.deepEqual(ids(merged), [1, 2, 3, 4]);
  assert.equal(merged[1]!.outcome, "throttled");
  assert.equal(rows[1]!.outcome, "throttled-pending", "the old list is left alone");
});

test("a flow that arrives late takes its place by id", () => {
  assert.deepEqual(ids(merge([flow(5)], [flow(9), flow(2), flow(7)])), [2, 5, 7, 9]);
});

test("the oldest go once there are more than the daemon keeps", () => {
  const full = Array.from({ length: KEEP }, (_, i) => flow(i + 1));
  const merged = merge(full, [flow(KEEP + 1), flow(KEEP + 2)]);
  assert.equal(merged.length, KEEP);
  assert.deepEqual([merged[0]!.id, merged.at(-1)!.id], [3, KEEP + 2]);
  assert.equal(merge(full, [flow(5, "throttled")]).length, KEEP);
  assert.equal(merge(full, [flow(KEEP + 1)], Infinity).length, KEEP + 1);
});

test("find gives a flow's place, or where it would be", () => {
  const rows = [flow(2), flow(4), flow(6)];
  assert.deepEqual([1, 2, 3, 6, 7].map(id => find(rows, id)), [0, 0, 1, 2, 3]);
});

test("an outcome without a shape keeps the daemon's word", () => {
  assert.deepEqual(outcome("something-new"), { word: "something-new" });
  assert.deepEqual(outcome("constructor"), { word: "constructor" });
  assert.deepEqual([outcome("failed:reset").word, outcome("failed:reset").shape], ["failed · reset", "diamond"]);
  assert.deepEqual(["", "-pending", "-incomplete"].map(s => outcome(`failed:slow_body${s}`).word), Array(3).fill("failed · slow body"));
  assert.match(outcome("failed:slow_body-incomplete").means!, /ended early/);
  assert.equal(outcome("throttled").word, "slowed");
});

test("every outcome the owner approved a shape for has it, with its own word and meaning", () => {
  const approved = ["rerouted", "refused", "tunnelled-closed", "rewrite-skipped", "abandoned", "dropped", "throttled-incomplete", "rewrite-failed", "answer-failed"].map(outcome);
  assert.deepEqual(approved.map(o => [o.word, o.shape]), [
    ["rerouted", "turn"], ["refused", "shield"], ["tunnel closed", "cap"], ["rewrite skipped", "unslipped"], ["app gave up", "hourglass"], ["connection dropped", "cross"],
    ["slowed, cut short", "sliced"], ["rewrite failed", "halved"], ["answer failed", "page"],
  ]);
  assert.ok(approved.every(o => o.means));
});

test("a server a rule names is said to be down, not the real API", () => {
  const down = flow(1, "upstream-error");
  assert.equal(means({ ...down, to: "http://localhost:3000" }), "http://localhost:3000, where a rule sends it, could not be reached.");
  assert.match(means(down)!, /^The real API could not be reached/);
  assert.equal(means({ ...flow(1, "rerouted"), to: "http://localhost:3000" }), outcome("rerouted").means);
  assert.doesNotMatch(outcome("rerouted").means, /real API/, "a rule may send it to that very one");
  assert.ok(!outcome("throttled-incomplete").means!.includes("real API"), "either server may have broken off");
});

test("times and hosts read plainly", () => {
  assert.deepEqual([took(0), took(999), took(1000), took(61_540)], ["0 ms", "999 ms", "1.0 s", "61.5 s"]);
  assert.deepEqual([host(flow(1)), host({ ...flow(1), port: 8443 })], ["api.example.com", "api.example.com:8443"]);
});

test("an arrow goes to the next row that is shown, also from one that a filter hides", () => {
  const rows = [2, 4, 6, 8].map(id => ({ id }) as Flow);
  const to = (id: number, down: boolean) => rows[step(rows, id, down)]?.id;
  assert.deepEqual([to(4, true), to(4, false)], [6, 2]);
  assert.deepEqual([to(5, true), to(5, false)], [6, 4]);
  assert.deepEqual([to(1, true), to(9, false)], [2, 8]);
});
