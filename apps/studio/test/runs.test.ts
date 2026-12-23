import assert from "node:assert/strict";
import { test } from "node:test";
import type { SavedRun } from "../../../adapters/npm/src/contract.ts";
import { armed, path, ticket, title, verdict, wanted } from "../src/runs.ts";

const pay = { host: "api.example.com", path: "/v1/accounts/1234567/payments", path_regex: null, methods: ["POST"], headers: false, query: false, body: false };
const flow = (id: number, more = {}) => ({ id, at_ms: id * 900, host: "h1.invalid", port: null, method: "POST", path: "/p1", status: 402, outcome: "served", rule: 1, duration_ms: 0, ...more });
/** As a real daemon saved it, with an id in the path and a host. */
const run: SavedRun = {
  header: { id: "3fac4957227635caa13856bf2e3c39b1", version: 1, label: "Payment is declined", started_ms: new Date(2026, 11, 23, 14, 12, 0).getTime(), daemon_version: "0.5.1", saved_ms: 0, ordinal: 1, verdict: "fail", total: 4 },
  rules: [{ id: "declined", match: pay, action: "respond", status: 402, times: null, after: 0, probability: null, window_ms: null, matches: 3, hits: 3, disarmed: false }],
  checks: [
    { name: "The payment got the 402", match: pay, expected: { min: 1, max: null }, within_ms: null, count: 3, passed: true },
    { name: "The app pays only once", match: pay, expected: 1, within_ms: 5000, count: 3, passed: false },
  ],
  flows: [flow(1), flow(2), flow(3), flow(4, { method: "GET", path: "/p2", status: 200, outcome: "forwarded", rule: null })],
};

test("the text for a ticket: failed checks first, nothing that names a host or an id, and the rest as a number", () => {
  assert.equal(ticket(run), `Payment is declined: 1 of 2 checks failed
23 December 2026, 14:12, zesty 0.5.1, 4 requests

FAILED  The app pays only once: wanted 1 within 5 s, was 3
passed  The payment got the 402: wanted 1 or more, was 3

Every POST to /v1/accounts/{id}/payments gets a 402 from zesty. Used 3 times.

0:00.9  POST /v1/accounts/{id}/payments  402  served
0:01.8  POST /v1/accounts/{id}/payments  402  served
0:02.7  POST /v1/accounts/{id}/payments  402  served
and 1 other request

What went over the network, as zesty saw it. It can't tell what the screen showed.`);
});

test("a long run stays a short text, and one without checks or title says so", () => {
  const long = ticket({ ...run, header: { ...run.header, label: null, verdict: null, total: 12_000 }, checks: [], flows: Array.from({ length: 50 }, (_, i) => flow(i + 1)) });
  assert.match(long, /^Run without a title: no checks\n/);
  assert.equal(long.split("\n").filter(l => l.includes("served")).length, 20);
  assert.match(long, /and 11,980 other requests/);
});

test("passed with no request at all is no proof", () => {
  assert.deepEqual(verdict({ ...run.header, verdict: "pass" }), { word: "passed", sign: "yes" });
  assert.deepEqual(verdict({ ...run.header, verdict: "pass", total: 0 }), { word: "passed, but without a single request", sign: "none" });
  assert.deepEqual(verdict(run.header), { word: "failed", sign: "no" });
  assert.deepEqual(verdict({ ...run.header, verdict: null }), { word: "no checks", sign: "none" });
  assert.equal(title({ ...run.header, label: null }), "Without a title");
});

test("the ticket says it too when nothing was seen", () => {
  const none = { ...run, header: { ...run.header, verdict: "pass" as const, total: 0 }, checks: [run.checks[0]!], flows: [] };
  assert.match(ticket(none), /^Payment is declined: 1 check passed, but without a single request\n/);
  assert.match(ticket(none), /\n0 requests\n|, 0 requests\n/);
});

test("what was wanted, in words", () => {
  assert.deepEqual([wanted(0, null), wanted({ min: null, max: 3 }, null), wanted({ min: 2, max: 4 }, null), wanted({ min: 1, max: null }, 1500)], ["0", "at most 3", "2 to 4", "1 or more within 1.5 s"]);
});

test("each kind of rule in a sentence, without claiming more than was saved", () => {
  const says = (action: string, more = {}) => armed({ ...run.rules[0]!, action, status: null, ...more }, true);
  assert.equal(says("respond", { status: 503, times: 1 }), "The next POST to /v1/accounts/1234567/payments on api.example.com gets a 503 from zesty.");
  assert.equal(says("fail", { times: 2 }), "The next 2 POST to /v1/accounts/1234567/payments on api.example.com are broken off on purpose.");
  for (const [action, end] of [["block", /is blocked\.$/], ["pass", /goes on as it is\.$/], ["forward", /goes on to the API, as the rule changes or delays it\.$/], ["reroute", /goes to another server\.$/], ["throttle", /gets its answer late or slowly\.$/], ["new-kind", /is handled by the rule \(new-kind\)\.$/]] as const) assert.match(says(action), end);
  assert.equal(armed({ ...run.rules[0]!, match: { ...pay, methods: [], path: null, headers: true } }, false), "Every request with certain headers gets a 402 from zesty.");
});

test("a request has its rule's path, as zesty keeps no real ones", () => {
  assert.equal(path(run.flows[0]!, run.rules), "/v1/accounts/1234567/payments");
  assert.equal(path(run.flows[3]!, run.rules), "path 2");
  assert.equal(path(flow(9, { path: null }) as never, []), "—");
});
