import assert from "node:assert/strict";
import { test } from "node:test";
import type { SavedRun } from "../../../adapters/npm/src/contract.ts";
import { armed, counted, onBadLine, path, talked, ticket, title, verdict, wanted, none } from "../src/runs.ts";

const pay = { host: "api.example.com", path: "/v1/accounts/1234567/payments", path_regex: null, methods: ["POST"], headers: false, query: false, body: false };
const flow = (id: number, more = {}) => ({ id, at_ms: id * 900, host: "h1.invalid", port: null, method: "POST", path: "/p1", status: 402, outcome: "served", rule: 1, duration_ms: 0, ...more });
/** As a real daemon saved it, with an id in the path and a host. */
const run: SavedRun = {
  header: { id: "3fac4957227635caa13856bf2e3c39b1", version: 1, label: "Payment is declined", started_ms: new Date(2026, 11, 23, 14, 12, 0).getTime(), daemon_version: "0.5.1", saved_ms: 0, ordinal: 1, verdict: "fail", total: 4, unread: 0 },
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
  assert.match(long, /\nand 30 more like these, and 11,950 earlier ones that the run doesn't keep\n/);
});

test("a ticket names what somebody would ask about: the app's second try, a write that zesty blocked, an error of the API's own", () => {
  const more = [flow(5, { status: 200, outcome: "forwarded", rule: null }), flow(6, { path: "/p3", status: 403, outcome: "blocked", rule: null }), flow(7, { method: "GET", path: "/p4", status: 500, outcome: "forwarded", rule: null }), gone(8)];
  assert.match(ticket({ ...run, flows: [...run.flows, ...more] }), /\n0:04\.5  POST \/v1\/accounts\/\{id\}\/payments  200  forwarded\n0:05\.4  POST path 3  403  blocked\n0:06\.3  GET path 4  500  forwarded\nand 1 other request\n/);
});

const passed = { ...run.header, verdict: "pass" as const };
const gone = (id: number) => flow(id, { method: null, path: null, status: null, outcome: "tunnelled", rule: null });

test("passed is no proof when zesty read nothing", () => {
  assert.deepEqual(verdict(passed), { word: "passed", sign: "yes" });
  for (const h of [{ total: 0, unread: 0 }, { total: 3, unread: 3 }]) assert.deepEqual(verdict({ ...passed, ...h }), { word: "passed, but zesty read no request", sign: "none" });
  assert.deepEqual(verdict(run.header), { word: "failed", sign: "no" });
  assert.deepEqual(verdict({ ...run.header, verdict: null }), { word: "no checks", sign: "none" });
  assert.equal(title({ ...run.header, label: null }), "Without a title");
});

test("a connection that wasn't read is no request, and stands wherever the number does: a payment in it is in no check", () => {
  assert.equal(counted({ ...passed, total: 2, unread: 1 }), "1 request, 1 connection not read");
  assert.equal(counted({ ...passed, total: 3, unread: 3 }), "no request, 3 connections not read");
  assert.equal(counted(passed), "4 requests");
  const none = { ...run.checks[0]!, name: "No payment\nwent out", expected: 0, count: 0 };
  const text = ticket({ ...run, header: { ...passed, total: 2, unread: 1 }, checks: [none], rules: [], flows: [flow(1, { method: "GET", status: 200, rule: null }), gone(2)] });
  assert.match(text, /^Payment is declined: 1 check passed\n.*, 1 request, 1 connection not read\n/);
  assert.match(text, /\npassed  No payment went out: wanted 0, was 0\nThe checks know nothing of what zesty didn't read\.\n/);
  assert.match(text, /\n1 request that no rule handled\n/);
});

test("what an app sent over an allowed WebSocket is in no check, and the run says so wherever its verdict stands", () => {
  const paid = { ...run.checks[0]!, name: "No payment went out", expected: 0, count: 0 };
  const live = flow(1, { method: "WEBSOCKET", status: 101, outcome: "websocket-closed", rule: null });
  const one = { ...passed, total: 1, talked: 1 };
  assert.equal(counted(one), "1 request, messages over 1 WebSocket");
  assert.equal(counted({ ...one, talked: 2, total: 3, unread: 1 }), "2 requests, messages over 2 WebSockets, 1 connection not read");
  assert.equal(talked(one), "The app sent messages over 1 allowed WebSocket, and no check sees those.");
  assert.match(ticket({ ...run, header: one, checks: [paid], rules: [], flows: [live] }), /\npassed  No payment went out: wanted 0, was 0\nThe app sent messages over 1 allowed WebSocket, and no check sees those\.\n/);
  for (const none of [passed, { ...passed, talked: 0 }]) {
    assert.equal(talked(none), "");
    assert.doesNotMatch(counted(none) + ticket({ ...run, header: none }), /WebSocket/);
  }
});

test("a run on a bad line says so, also without checks, and which requests met it", () => {
  const header = { ...run.header, bad_line_secs: 10, on_bad_line: 1 };
  const says = "The phone’s line was bad on purpose for 10 s of this run, and 1 request met it. What the app gave up on before it reached zesty is in no check.";
  assert.equal(onBadLine(header), says);
  const text = ticket({ ...run, header, flows: [flow(1, { network: "lift" }), flow(2)] });
  assert.ok(text.includes(`\n${says}\n`), text);
  assert.match(text, /402 {2}served, line stopped\n.*402 {2}served\n/);
  assert.ok(ticket({ ...run, header, checks: [] }).includes(says));
  assert.match(onBadLine({ ...header, on_bad_line: 0 }), /and 0 requests met it/);
  assert.equal(onBadLine(run.header), "", "an older one doesn't say");
});

test("a run from before 0.5.2 says only what it knows", () => {
  const { unread: _, ...old } = { ...passed, total: 2 };
  assert.deepEqual(verdict(old), { word: "passed", sign: "none" });
  assert.equal(counted(old), "2 requests or connections");
  // Opened, its rows tell.
  assert.equal(counted(old, [flow(1), gone(2)]), "1 request, 1 connection not read");
  assert.deepEqual(verdict(old, [gone(1), gone(2)]), { word: "passed, but zesty read no request", sign: "none" });
  assert.match(ticket({ ...run, header: { ...old, total: 12_000 } }), /The checks know nothing of what zesty didn't read\./);
});

test("a long run counts apart what a rule handled and doesn't list", () => {
  const long = ticket({ ...run, header: { ...run.header, total: 30 }, flows: [...Array.from({ length: 25 }, (_, i) => flow(i + 1)), ...Array.from({ length: 5 }, (_, i) => flow(i + 26, { path: "/p2", status: 200, rule: null }))] });
  assert.match(long, /\nand 5 more like these, and 5 other requests\n/);
  const all = { ...run, header: { ...run.header, total: 5000 }, flows: Array.from({ length: 5000 }, (_, i) => flow(i + 1)) };
  assert.match(ticket(all), /\nand 4,980 more like these\n/);
});

test("the ticket says it too when nothing was seen", () => {
  const none = { ...run, header: { ...passed, total: 0 }, checks: [run.checks[0]!], flows: [] };
  assert.match(ticket(none), /^Payment is declined: 1 check passed, but zesty read no request\n/);
  assert.match(ticket(none), /, no request\n/);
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

test("a rule's sentence has its limits, and a row of answers is no null", () => {
  const says = (more = {}) => armed({ ...run.rules[0]!, ...more }, false);
  const post = "POST to /v1/accounts/{id}/payments";
  assert.equal(says({ status: null }), `Every ${post} gets one answer after another from zesty.`);
  assert.equal(says({ status: null, times: 2 }), `The next 2 ${post} get one answer after another from zesty.`);
  assert.equal(says({ after: 5 }), `After the first 5, every ${post} gets a 402 from zesty.`);
  assert.equal(says({ after: 1, times: 1 }), `After the first one, the next ${post} gets a 402 from zesty.`);
  assert.equal(says({ probability: 0.3 }), `Every ${post} gets a 402 from zesty, in 30 % of cases, by chance.`);
  assert.equal(says({ probability: 0.9999 }), `Every ${post} gets a 402 from zesty, in 99.99 % of cases, by chance.`);
  assert.equal(says({ probability: 1 }), `Every ${post} gets a 402 from zesty.`);
  assert.equal(says({ window_ms: 1500 }), `Every ${post} gets a 402 from zesty, until 1.5 s after it was armed.`);
});

test("a request has its rule's path, as zesty keeps no real ones", () => {
  assert.equal(path(run.flows[0]!, run.rules, run.flows), "/v1/accounts/1234567/payments");
  assert.equal(path(run.flows[3]!, run.rules, run.flows), "path 2");
  // The app asks again after the fault: the same path, though no rule had it.
  assert.equal(path(flow(5, { rule: null }) as never, run.rules, run.flows), "/v1/accounts/1234567/payments");
  assert.equal(path(flow(9, { path: null }) as never, [], []), "—");
});

test("an empty list says whether there are none, or none that can be read", () => {
  assert.deepEqual(none(0), { title: "No saved runs yet", why: "" });
  assert.deepEqual(none(1), { title: "No run could be read", why: "One file couldn’t be read. It may be damaged, or from a newer zesty." });
  assert.equal(none(2).why, "2 files couldn’t be read. They may be damaged, or from a newer zesty.");
});
