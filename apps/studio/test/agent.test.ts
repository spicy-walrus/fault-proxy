import assert from "node:assert/strict";
import { test } from "node:test";
import { free, says, turn } from "../src/agent.ts";

const show = { session: "phone", started_ms: 2000, flow: 42 };

test("an agent moves nothing while the window is in use, or over something a person opened", () => {
  assert.equal(free(20_001, 10_000, false), true);
  assert.equal(free(20_000, 10_000, false), false);
  assert.equal(free(99_999, 0, true), false);
});

test("a row that comes late is only offered once the person has begun something", () => {
  assert.equal(turn(show, 2000, false, true), "wait");
  assert.equal(turn(show, 2000, true, true), "move");
  assert.equal(turn(show, 2000, true, false), "offer");
});

test("a later session of the same name is another one, whatever its rows are numbered", () => {
  assert.equal(turn(show, 9000, true, true), "gone");
  assert.equal(turn(show, 0, true, true), "wait", "not known yet which one is on screen");
  assert.equal(turn({ session: "phone", started_ms: 2000 }, 9000, false, true), "gone");
});

test("the app says what is shown, and that it comes from an agent", () => {
  assert.equal(says({ show, on: true }), "An agent is showing you request 42 in the session phone.");
  assert.equal(says({ show: { session: "phone", started_ms: 1, search: "bills 503" }, on: false }), "An agent wants to show you a search in the session phone: “bills 503”.");
  assert.equal(says({ show: { session: "phone", started_ms: 1 }, on: true }), "An agent is showing you the session phone.");
  assert.match(says({ show, on: false, gone: true }), /is gone: the session phone started afresh/);
});

test("a request that the person picked in the menu bar is no agent's", () => {
  const show = { session: "lane", flow: 3, started_ms: 9 };
  assert.equal(says({ show, on: false, own: true }), "You picked request 3 in the session lane.");
  assert.equal(says({ show, on: false, own: true, gone: true }), "The request you picked is gone: the session lane started afresh.");
});
