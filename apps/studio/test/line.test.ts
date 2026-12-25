import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { GRANTED, HEED, LIFT_SHOWS, mark, meanwhile } from "../src/line.ts";

test("a person is told what zesty tells, word for word", () => {
  const source = readFileSync(new URL("../../../src/network.rs", import.meta.url), "utf8");
  for (const words of [...HEED, LIFT_SHOWS, GRANTED]) assert.ok(source.includes(`"${words}"`), words);
  assert.match(source, new RegExp(`HEED: \\[&str; ${HEED.length}\\]`), "all of them");
});

test("a request says how its phone's line was, and not that it was slowed by it", () => {
  assert.deepEqual([mark("slow"), mark("lift"), mark(null), mark(undefined)], ["slow line", "line stopped", "", ""]);
  assert.equal(meanwhile("slow"), "The phone’s line was slow on purpose meanwhile. That doesn’t say that it made a request slower.");
  assert.match(meanwhile("lift", null, "slow"), /was slow and stopped on purpose/);
  assert.equal(meanwhile(null, undefined), "");
  const newer = "tunnel" as "slow"; // a zesty that knows more kinds
  assert.deepEqual([mark(newer), meanwhile(newer)], ["line: tunnel", "The phone’s line was bad (tunnel) on purpose meanwhile. That doesn’t say that it made a request slower."]);
});
