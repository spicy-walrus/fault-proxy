import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { plan, type Armed, type Fault } from "../src/fault.ts";
import { story, ticket } from "../src/recover.ts";

const start = new Date(2026, 11, 23, 12, 4, 0).getTime();
const flow = (outcome: string, more: Partial<Flow> = {}) => ({ id: 9, outcome, rule: "studio-1", method: "GET", host: "api.example.com", path: "/v1/accounts/1234567/bills", status: 503, at_ms: 11_000, duration_ms: 0, ...more }) as Flow;
const armed = (served: Flow | null, next: Flow | null = null, fault: Fault = { kind: "error", status: 503 }, more: Partial<Armed> = {}): Armed => ({
  id: "studio-1", arm: 7, session: "phone", flow: 3, wanted: { host: "api.example.com", method: "GET", path: "/v1/accounts/{id}/bills", fault, once: true },
  check: { explained: null, rule: { id: "studio-1", arm: 7, matches: 1, hits: served ? 1 : 0, remaining: served ? 0 : 1 }, served, next, started_ms: start }, ...more,
});
const real = (more: Partial<Flow> = {}) => flow("forwarded", { id: 10, rule: null, status: 200, at_ms: 14_200, duration_ms: 91, ...more });
const titles = (a: Armed, now = start + 53_000) => story(a, now)?.steps.map(s => s.title);

test("armed says what will happen, to what, and how often", () => {
  const w = armed(null).wanted;
  assert.equal(plan({ wanted: w }), "the next GET /v1/accounts/{id}/bills on api.example.com gets a 503, once");
  assert.equal(plan({ wanted: { ...w, once: false } }, "/p", null), "every GET /p gets a 503, until you undo it");
  const does = (fault: Fault) => plan({ wanted: { ...w, fault } }, "/p", null);
  assert.deepEqual([{ kind: "slow", ms: 5000 }, { kind: "no_connection" }, { kind: "answer", edits: 2, status: null, instead: false }, { kind: "answer", edits: 2, status: null, instead: true }].map(f => does(f as Fault)),
    ["waits 5 seconds", "is cut off", "gets the real answer with your changes", "gets your answer from zesty"].map(d => `the next GET /p ${d}, once`));
});

test("it asked again: when, and what it got", () => {
  const told = story(armed(flow("served"), real()), start)!;
  assert.equal(told.title, "Did your app recover?");
  assert.deepEqual(told.steps.map(s => [s.title, s.detail]), [["Your app got a 503", "12:04:11. The real API was not called."], ["It asked again after 3.2 s, and got a 200", "12:04:14. The real answer this time."]]);
  assert.match(told.note, /not the screen/);
  assert.ok(!JSON.stringify(told).toLowerCase().includes("recovered"));
});

test("it hasn't asked again: how long that is", () => {
  const told = story(armed(flow("served")), start + 53_400)!;
  assert.equal(told.steps[1]!.title, "It hasn’t asked again yet");
  assert.match(told.steps[1]!.detail, /^42 s so far\. If the app has a Try again button, tap it now\. A request that is still under way/);
  assert.match(told.note, /Nothing of yours is armed any more/);
  assert.match(story(armed(flow("served")), start + 11_000 + 125_000)!.steps[1]!.detail, /^2 min 5 s so far/);
  assert.match(story(armed(flow("served")), start)!.steps[1]!.detail, /^0 s/);
});

test("the wait counts from the end of a slow or abandoned one", () => {
  const slow = { kind: "slow", ms: 5000 } as const;
  const told = story(armed(flow("throttled", { status: 200, duration_ms: 5000 }), real({ at_ms: 17_000 }), slow), start)!;
  assert.deepEqual([told.title, ...told.steps.map(s => s.title)], ["What did your app do next?", "Your app waited 5.0 s for the real answer (200)", "It asked again after 1.0 s, and got a 200"]);
  assert.equal(told.steps[0]!.detail, "12:04:11.");
  assert.equal(titles(armed(flow("abandoned", { status: null, duration_ms: 2000 }), null, slow))![0], "Your app gave up after 2.0 s");
  assert.ok(!story(armed(flow("throttled", { status: 200 }), null, slow), start)!.steps[1]!.detail.includes("Try again"));
});

test("whatever the next request got has its own words", () => {
  const second = (f: Flow, names = true) => { const s = story(armed(flow("served"), f), start, names)!.steps[1]!; return [s.title.replace("It asked again after 3.2 s, and ", ""), s.detail.replace("12:04:14. ", "")]; };
  assert.deepEqual(second(real({ outcome: "served", rule: "bills-down", status: 418 })), ["got a 418", "From zesty again: the rule bills-down."]);
  assert.deepEqual(second(real({ outcome: "served", rule: "bills-down", status: 418 }), false)[1], "From zesty again: another rule.");
  assert.deepEqual(second(real({ outcome: "served", rule: "studio-2", status: 503 }))[1], "From zesty again: another fault armed in zesty Studio.");
  assert.deepEqual(second(real({ outcome: "failed:reset", rule: "r1", status: null })), ["was cut off", "From zesty again: the rule r1."]);
  assert.deepEqual(second(real({ outcome: "abandoned", status: null, duration_ms: 1500 }))[0], "gave up after 1.5 s");
  assert.deepEqual(second(real({ outcome: "upstream-error", status: 502 })), ["got a 502", "The real API could not be reached."]);
  const down = real({ outcome: "upstream-error", status: 502, rule: "dev", to: "http://localhost:3000" });
  assert.equal(second(down)[1], "http://localhost:3000, where a rule sends it, could not be reached.");
  assert.equal(second(down, false)[1], "Another server, where a rule sends it, could not be reached.");
  assert.deepEqual(second(real({ outcome: "blocked", status: 403 }))[1], "zesty stopped it: this session doesn’t let it through.");
  assert.deepEqual(second(real({ outcome: "rerouted", rule: "dev", to: "http://localhost:3000" })), ["got a 200", "From http://localhost:3000, where a rule sends it."]);
  assert.ok(!second(real({ outcome: "rerouted", to: "http://localhost:3000" }), false)[1]!.includes("localhost"));
  assert.deepEqual(second(real({ status: 500 })), ["got a 500", "The real answer this time."]);
  assert.deepEqual(second(real({ outcome: "dropped", status: null }))[0], "lost its connection");
});

test("no story while it can still be served, or when it did nothing", () => {
  assert.equal(story(armed(null), start), undefined);
  const every = armed(flow("served"));
  every.wanted.once = false;
  every.check!.rule!.remaining = null;
  assert.equal(story(every, start), undefined);
  assert.deepEqual(titles({ ...every, undone: true }), ["Last, your app got a 503", "It hasn’t asked again since"]);
  assert.equal(story(armed(flow("rewrite-skipped", { status: 200 }), null, { kind: "answer", edits: 1, status: null, instead: false }), start), undefined);
});

test("the session ended: nothing more can be seen", () => {
  assert.deepEqual([titles(armed(flow("served"), null, undefined, { problem: "ended" }))![1], titles(armed(flow("served"), real(), undefined, { problem: "ended" }))![1]], ["It hadn’t asked again", "It asked again after 3.2 s, and got a 200"]);
});

test("a changed answer and a write read right", () => {
  const change = { kind: "answer", edits: 2, status: null, instead: false } as const;
  const told = story(armed(flow("rewritten", { status: 200 }), null, change), start)!;
  assert.deepEqual([told.title, told.steps[0]!.title, told.steps[0]!.detail], ["What did your app do next?", "Your app got the real answer with your 2 changes", "12:04:11."]);
  const post = armed(flow("served", { method: "POST" }));
  post.wanted.method = "POST";
  assert.match(story(post, start)!.note, /Whether the next one reaches the real API is up to the session/);
});

test("a ticket is plain text, with no id, host or name of somebody's rule in it", () => {
  const text = ticket(armed(flow("served"), real({ outcome: "served", rule: "anns-secret-rule", status: 418 })), start)!;
  assert.equal(text, `Tested with zesty Studio, 23 Dec 2026
Armed: the next GET /v1/accounts/{id}/bills gets a 503, once
Request: GET /v1/accounts/{id}/bills
- Your app got a 503. 12:04:11. The real API was not called.
- It asked again after 3.2 s, and got a 418. 12:04:14. From zesty again: another rule.`);
  const edits = { kind: "answer", edits: 1, status: null, instead: false } as const;
  const elsewhere = armed(flow("rewritten", { to: "http://10.1.2.3:8080", status: 200 }), real({ outcome: "rerouted", to: "http://10.1.2.3:8080" }), edits);
  assert.ok(JSON.stringify(story(elsewhere, start)).includes("10.1.2.3") && !ticket(elsewhere, start)!.includes("10.1.2.3"), ticket(elsewhere, start));
  const literal = armed(flow("served"));
  literal.wanted.path = "/v1/accounts/1234567/bills";
  assert.ok(!ticket(literal, start)!.includes("1234567"));
  assert.equal(ticket(armed(null), start), undefined);
});

test("a line that was bad meanwhile is said with the story, and in its ticket", () => {
  const slow = armed(flow("served"), real({ network: "slow" }));
  assert.match(story(slow, start)!.line, /^The phone’s line was slow on purpose meanwhile\./);
  assert.match(ticket(slow, start)!, /\nThe phone’s line was slow on purpose meanwhile\. That doesn’t say that it made a request slower\.$/);
  assert.match(story(armed(flow("served", { network: "lift" })), start)!.line, /was stopped on purpose/);
  assert.equal(story(armed(flow("served"), real()), start)!.line, "");
});

test("after a cut the question is whether the app came back, and the real server was there", () => {
  const socket = (outcome: string, more: Partial<Flow> = {}) => flow(outcome, { method: "WEBSOCKET", path: "/live", status: 101, ...more });
  const cut = (next: Flow | null) => armed(socket("failed:cut", { duration_ms: 3000, websocket: { up: 0, down: 2, closed_by: "rule" } }), next, { kind: "cut", ms: 3000 });
  const back = story(cut(socket("websocket-open", { id: 10, rule: null, at_ms: 15_200 })), start)!;
  assert.equal(back.title, "Did your app come back?");
  assert.deepEqual(back.steps.map(s => s.title), ["Your app’s WebSocket was cut 3.0 s after it opened", "It came back after 1.2 s"]);
  assert.ok(!JSON.stringify(back).includes("real API was not called"), "it opened at the real server");
  assert.match(back.steps[1]!.detail, /This WebSocket is open/);
  assert.match(story(cut(socket("blocked", { id: 10, rule: null, at_ms: 15_200, websocket: { up: 0, down: 0, closed_by: "block" } })), start)!.steps[1]!.detail, /a message that this session doesn’t allow/);
  const refused = story(cut(socket("forwarded", { id: 10, rule: null, at_ms: 15_200, status: 503 })), start)!;
  assert.deepEqual([refused.steps[1]!.title, refused.note], ["It tried again after 1.2 s, and got a 503", "It isn’t back yet, as far as zesty sees. A later try shows here once it opens."]);
  assert.match(ticket(cut(socket("upstream-error", { id: 10, rule: null, at_ms: 15_200, status: 502 })), start)!, /It tried again after 1\.2 s, and got a 502/);
  assert.deepEqual(titles(cut(null)), ["Your app’s WebSocket was cut 3.0 s after it opened", "It hasn’t come back yet"]);
});
