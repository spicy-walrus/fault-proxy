import assert from "node:assert/strict";
import { test } from "node:test";
import { before, came, dropped, lastRead, reads, startedAgain, stuck, typed } from "../src/start.ts";

const count = (name: string, ...hosts: string[]) => ({ name, armed: 0, flows: 0, hosts });

test("after a start only a host that no session reads is a danger", () => {
  const was = reads([count("default", "b.test"), count("phone", "a.test", "b.test")]);
  assert.deepEqual(was, ["a.test", "b.test"]);
  assert.deepEqual(dropped(was, [count("default")]), ["a.test", "b.test"]);
  assert.deepEqual(dropped(was, [count("default"), count("phone", "a.test")]), ["b.test"]);
  assert.deepEqual(dropped(["x.a.test", "a.test", "*.a.test"], [count("default", "*.a.test")]), ["a.test"], "the bare name isn't in it");
  assert.deepEqual(dropped(was, []), [], "nobody knows, so nothing is said");
});

test("zesty that dies between two questions doesn't make the window forget what it read", () => {
  assert.deepEqual(lastRead(["a.test"], []), ["a.test"]);
  assert.deepEqual(lastRead(["a.test"], [count("default")]), [], "it said so itself");
  assert.deepEqual(lastRead([], [count("default", "b.test")]), ["b.test"]);
});

test("a restart is another process at the same address, seen or not", () => {
  const at = (pid: number | null, address = "a") => ({ address, pid });
  assert.equal(startedAgain(at(1), at(2), false), true, "between two looks");
  assert.equal(startedAgain(at(1), at(1), true), false);
  assert.equal(startedAgain(at(null), at(null), true), true, "an older one can't tell");
  assert.equal(startedAgain(at(null), at(null), false), false);
  assert.equal(startedAgain(at(1), at(2, "b"), true), false, "“Use that one” is no restart");
});

test("the card says before the start what it lets out", () => {
  assert.match(before([]), /real, also what they have been trying/);
  assert.match(before(["a.test", "b.test"]), /^It will read a\.test and b\.test again, and nothing else\. Every write there is blocked/);
});

test("the line for a terminal reads what the button would", () => {
  assert.equal(typed("fault-proxy start", []), "fault-proxy start");
  assert.equal(typed("fault-proxy start", ["a.test", "*.b.test"]), "fault-proxy start --target a.test --target '*.b.test'");
  assert.equal(typed("fault-proxy start", ["a.test"], true), "fault-proxy start --wireguard --target a.test");
  assert.equal(typed("fault-proxy start", [], true), "fault-proxy start --wireguard --target YOUR.API", "nobody can just paste it");
});

test("what Read again didn't bring back", () => {
  assert.equal(stuck([]), "");
  assert.match(stuck(["*.a.test"]), /still doesn’t read \*\.a\.test\. It takes no \* while it runs/);
  assert.match(stuck(["a.test"]), /Name it under/);
});

test("what came of the button never claims that it runs", () => {
  assert.equal(came({ state: "done", said: "" }), "");
  assert.equal(came({ state: "done", said: "port 1" }), "port 1");
  assert.match(came({ state: "unsure" }), /may still be starting/);
  assert.match(came({ state: "old" }), /before 0\.5\.2/);
});
