import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { byZesty, clock, matches, middle, oneHost, unread, wentWrong, words } from "../src/list.ts";

const flow = (more: Partial<Flow> = {}) => ({ id: 1, outcome: "forwarded", host: "api.example.com", method: "GET", path: "/v1/Bills/7", status: 200, rule: null, at_ms: 0, duration_ms: 1, ...more }) as Flow;
const of = (outcome: string, status: number | null = 200) => flow({ outcome, status });

test("a search finds every word, in the path, method, status or outcome", () => {
  const finds = (query: string, f = flow()) => matches(f, words(query), "all");
  for (const query of ["", "  ", "bills", "BILLS get", "200", "forwarded /v1", "example.com bills"]) assert.equal(finds(query), true, query);
  for (const query of ["post", "bills 404", "example", "other.example"]) assert.equal(finds(query), false, query);
  // As it is shown, and as the API says it.
  assert.equal(finds("app gave", of("abandoned", null)), true);
  assert.equal(finds("abandoned", of("abandoned", null)), true);
  assert.equal(finds("null", flow({ path: null, method: null, status: null, outcome: "tunnelled" })), false);
});

test("the requests of a bad line are found by the mark that they have", () => {
  const found = (query: string, network: Flow["network"]) => matches(flow({ network }), words(query), "all");
  assert.deepEqual([found("slow line", "slow"), found("slow line", "lift"), found("line", "lift"), found("line", null)], [true, false, true, false]);
});

test("zesty did it, and went wrong", () => {
  const all = ["forwarded", "served", "answer-failed", "rewritten", "rewrite-skipped", "rewrite-failed", "rerouted", "throttled", "throttled-pending", "throttled-incomplete", "blocked", "refused", "failed:reset", "upstream-error", "tunnelled", "tunnelled-closed", "abandoned", "dropped"];
  assert.deepEqual(all.filter(o => !byZesty(of(o))), ["forwarded", "rewrite-skipped", "upstream-error", "tunnelled", "abandoned", "dropped"]);
  assert.deepEqual(all.filter(o => wentWrong(of(o))), ["rewrite-failed", "throttled-incomplete", "blocked", "refused", "failed:reset", "upstream-error", "abandoned", "dropped"]);
  assert.deepEqual([399, 400, null].map(s => wentWrong(of("forwarded", s))), [false, true, false]);
  assert.deepEqual([matches(of("served"), [], "zesty"), matches(of("forwarded"), [], "zesty"), matches(of("served", 503), ["bills"], "wrong"), matches(of("served"), [], "wrong")], [true, false, true, false]);
  assert.deepEqual(all.filter(o => unread(of(o))), ["tunnelled", "tunnelled-closed"]);
});

test("one host is said once", () => {
  assert.equal(oneHost([flow(), flow()]), "api.example.com");
  assert.equal(oneHost([flow({ port: 8443 })]), "api.example.com:8443");
  for (const rows of [[], [flow(), flow({ host: "b" })], [flow(), flow({ port: 8443 })]]) assert.equal(oneHost(rows), undefined);
});

test("a long path is shortened in the middle, and keeps more of its end", () => {
  assert.equal(middle("/v1/bills", 9), "/v1/bills");
  assert.equal(middle("/v1/agreements/current/usage/daily", 27), "/v1/agreem…rent/usage/daily");
  for (const room of [5, 8, 20, 31]) assert.equal(middle("/v1/agreements/current/usage/daily", room).length, room);
  assert.equal(middle("/v1/accounts", 0).length, 5);
});

test("an id gives up its characters before anything that says what was asked for", () => {
  const path = "/v1/accounts/1234567/customers/7654321/usage/daily";
  assert.equal(middle(path, 50), path);
  assert.equal(middle(path, 48), "/v1/accounts/…4567/customers/7654321/usage/daily"); // no more than it has to
  assert.equal(middle(path, 44), "/v1/accounts/…67/customers/…4321/usage/daily");
  assert.equal(middle(path, 42), "/v1/accounts/…67/customers/…21/usage/daily");
  const short = middle(path, 30); // still too long: then the middle
  assert.ok(short.length === 30 && short.endsWith("/usage/daily") && !/……/.test(short), short);
  assert.equal(middle("/v1/items/42/size", 16), "/v1/it…s/42/size"); // two digits are as short as it gets
});

test("the time of day comes from the session's start", () => {
  const start = new Date(2026, 11, 23, 12, 4, 2).getTime();
  assert.deepEqual([clock(start, 0), clock(start, 9_999), clock(start, 3_600_000)], ["12:04:02", "12:04:11", "13:04:02"]);
});
