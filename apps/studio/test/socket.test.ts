import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { changeable } from "../src/answer.ts";
import { means, outcome, spent } from "../src/flows.ts";
import { settled, talk, tries } from "../src/socket.ts";

const socket = (outcome: string, websocket?: Partial<NonNullable<Flow["websocket"]>>, more = {}) => ({ id: 1, method: "WEBSOCKET", path: "/live", host: "h.test", status: 101, outcome, duration_ms: 0, ...(websocket && { websocket: { up: 0, down: 0, ...websocket } }), ...more }) as Flow;

test("a blocked WebSocket did open at the server: the word for a request would be untrue", () => {
  const f = socket("blocked", { closed_by: "block", tries: 214 });
  assert.match(means(f)!, /The message did not reach the server\. The opening did\./);
  assert.doesNotMatch(means(f)!, /refused to send it on/);
  assert.equal(tries(f), "214×");
  assert.equal(tries(socket("blocked", { closed_by: "block" })), "");
  assert.match(means({ ...f, method: "POST", websocket: undefined })!, /refused to send it on/, "a request is as it was");
  assert.match(means(socket("blocked", undefined, { status: 403 }))!, /refused to send it on/, "nor is an opening that a rule answered");
});

test("who ended it is said, and one that nobody ended isn't said to be over", () => {
  const by = (closed_by: string, code?: number) => means(socket("websocket-closed", { closed_by, code } as never))!;
  assert.match(by("app"), /The app closed/);
  assert.match(by("server"), /The server closed/);
  assert.match(by("rule"), /cut .* on purpose/);
  assert.match(by("rule", 1011), /closed .* on purpose, with the code 1011/);
  assert.match(by("hand"), /by hand/);
  assert.match(by("silence"), /30 minutes/);
  assert.match(by("someone-new"), /In zesty’s words, it was closed by: someone-new/);
  assert.match(means(socket("websocket-open"))!, /is open\. .* Unless this session allows it, .* its first message ends this WebSocket/);
});

test("nobody knows of an open one once zesty isn't heard any more", () => {
  const f = settled(socket("websocket-open"));
  assert.equal(outcome(f.outcome).word, "was open");
  assert.match(means(f)!, /How it ended isn’t known/);
  assert.equal(spent(f), "—");
  const over = socket("websocket-closed", { closed_by: "app" });
  assert.equal(settled(over), over);
});

test("an open one has taken no time yet, and nothing is said of what it carries", () => {
  const f = socket("websocket-open");
  assert.equal(spent(f), "open");
  assert.equal(talk(f), undefined);
  assert.equal(spent(socket("websocket-closed", { closed_by: "app" }, { duration_ms: 1400 })), "1.4 s");
});

test("what the app sent went on, and no check saw it", () => {
  assert.match(talk(socket("websocket-closed", { closed_by: "app", up: 3, down: 1041 }))!, /^3 messages went from the app to the server, 1,041 messages from the server to the app\. What the app sent went on to the server: .* no check sees it\.$/);
  assert.equal(talk(socket("blocked", { closed_by: "block", down: 2 })), "No message went from the app to the server, 2 messages from the server to the app.");
});

test("a WebSocket has no answer to change", () => {
  for (const f of [socket("websocket-open"), socket("blocked", { closed_by: "block" }), socket("failed:cut", { closed_by: "rule" })]) assert.equal(changeable(f), false);
});
