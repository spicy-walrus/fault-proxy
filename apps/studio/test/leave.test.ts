import assert from "node:assert/strict";
import { test } from "node:test";
import type { Count } from "../src/devices.ts";
import { cannotSay, leaves, unsaid } from "../src/leave.ts";
import { line } from "../src/now.ts";

const count = (more: Partial<Count>): Count => ({ name: "lane", armed: 0, flows: 0, hosts: [], started_ms: 5, allow_writes: [], ...more });

test("what is let through is said with where, until when and by whom", () => {
  const says = (more: Partial<Count>) => leaves([count(more)]).map(l => l.says);
  const one = ["POST /v1/payments on api.example.com"];
  assert.deepEqual(says({}), []);
  assert.deepEqual(says({ allow_writes: one, allowed_by: "claude-code" }), ["POST /v1/payments on api.example.com, in lane, until that session ends. Allowed by claude-code."]);
  assert.deepEqual(says({ name: "default", allow_writes: one }), ["POST /v1/payments on api.example.com, in default, until zesty stops. zesty doesn’t know who allowed it."]);
  assert.match(says({ allow_writes: ["WEBSOCKET /live on h.test"] })[0]!, /^all that the app sends over the WebSocket \/live on h\.test, in lane/);
  assert.match(says({ allow_writes: ["a", "b", "c", "d", "e"] })[0]!, /^a; b; c; and 2 more, in lane/);
  assert.notEqual(leaves([count({ allow_writes: one })])[0]!.key, leaves([count({ allow_writes: one, started_ms: 6 })])[0]!.key, "another session of the same name");
});

test("a zesty that can't say it isn't taken for one that lets nothing through", () => {
  assert.equal(cannotSay([count({}), count({ allow_writes: ["a"] })]), false);
  assert.equal(cannotSay([count({}), count({ allow_writes: undefined })]), true);
  assert.equal(cannotSay([]), true, "no list at all");
});

test("the line says that writes are let through, also when it is open to the network", () => {
  const ways = { proxy: "127.0.0.1:8899", wireguard: false, upstream: null, slows: true, bad_lines: [] };
  const word = (shows: "calm" | "open", through: boolean) => line("connected", { shows, words: "" }, ways, [], through).word;
  assert.deepEqual([word("calm", false), word("calm", true), word("open", true)], ["Running", "Running, writes let through", "Open to the network, writes let through"]);
  assert.equal(line("missing", null, ways, [], true).word, "Stopped");
});

test("a switch that zesty didn't mention is neither on nor off", () => {
  assert.equal(unsaid([]), "This zesty didn’t say whether agents may let writes through or read whole answers. One before 0.6 has no switch for it, and tools for agents of that age ask nobody.");
  assert.equal(unsaid([{ id: "allow_writes", on: false }]), "This zesty didn’t say whether agents may read whole answers. One before 0.6 has no switch for it, and tools for agents of that age ask nobody.");
  assert.equal(unsaid([{ id: "allow_writes", on: false }, { id: "read_answers", on: true }]), "", "one before 0.7 can't make a line bad for anybody, so there is nothing to say");
});
