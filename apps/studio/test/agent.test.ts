import assert from "node:assert/strict";
import { test } from "node:test";
import { free, says } from "../src/agent.ts";

test("an agent moves nothing while the window is in use, or over something a person opened", () => {
  assert.equal(free(20_001, 10_000, false), true);
  assert.equal(free(20_000, 10_000, false), false);
  assert.equal(free(99_999, 0, true), false);
});

test("the app says what is shown, and that it comes from an agent", () => {
  assert.equal(says({ session: "phone", flow: 42 }, true), "An agent is showing you request 42 in the session phone.");
  assert.equal(says({ session: "phone", search: "bills 503" }, false), "An agent wants to show you a search in the session phone: “bills 503”.");
  assert.equal(says({ session: "phone" }, true), "An agent is showing you the session phone.");
});
