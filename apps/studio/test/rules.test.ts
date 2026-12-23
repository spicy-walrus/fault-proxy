import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { OLDER, SILENT, before, isOwn, letsOut, listed, once, usedUp, handled, known, used, waits, who, type Rule } from "../src/rules.ts";

const rule = (more: Partial<Rule> = {}): Rule => ({ id: "r", arm: 1, hits: 0, matches: 0, remaining: 1, says: "The next GET /p gets a 503.", ...more });

test("a rule says who armed it, or that nobody knows", () => {
  const says = (by?: string, mine = false) => who(rule(by === undefined ? {} : { by }), mine);
  assert.deepEqual([says("zesty Studio", true), says("zesty Studio"), says("command line"), says("rules file"), says("npm"), says("claude-code"), says()], [
    "Armed by you, in this window", "Armed in zesty Studio, not in this window", "Armed on the command line", "From a rules file", "Armed by npm", "Armed by claude-code", "It isn’t known who armed it",
  ]);
});

test("an own rule is undone at once, unless that lets a write out", () => {
  assert.deepEqual(before(rule({ by: "zesty Studio" }), true), []);
  const why = "api.example.com is no longer read, so its writes can reach the real API.";
  assert.deepEqual(before(rule({ real_after: true, if_undone: why }), true), [why]);
});

test("somebody else's rule, or a file's, is asked about first, and why", () => {
  assert.deepEqual(before(rule({ by: "claude-code" }), false), ["Armed by claude-code. Whoever did may still count on it."]);
  assert.match(before(rule(), false)[0]!, /isn’t known who armed it\. Whoever did/);
  assert.match(before(rule({ by: "rules file" }), false)[0]!, /until the file is loaded again/);
  assert.equal(before(rule({ by: "npm", real_after: true, if_undone: "x" }), false).length, 2);
});

test("what isn't known is asked about, never undone at once", () => {
  const MAY = "Undone, a write may reach the real API.";
  assert.deepEqual(before(undefined, true), [MAY, SILENT]);
  assert.deepEqual(before(undefined, false), ["Whoever armed it may still count on it.", MAY, SILENT]);
  const { says: _, ...old } = rule(); // a daemon from before `says`
  assert.deepEqual(before(old as Rule, true), [MAY, OLDER]);
  assert.deepEqual(before(old as Rule, false), ["It isn’t known who armed it. Whoever did may still count on it.", MAY, OLDER]);
});

test("a rule is this window's only by session, id and arm together", async () => {
  const own = [{ session: "default", id: "studio-1", arm: 7 }, { session: "default", id: "studio-2", arm: null as unknown as number }];
  assert.ok(isOwn(own, "default", { id: "studio-1", arm: 7 }));
  assert.ok(!isOwn(own, "b", { id: "studio-1", arm: 7 }), "a copied id in another session");
  assert.ok(!isOwn(own, "default", { id: "studio-1", arm: 8 }), "armed again by somebody else");
  assert.ok(!isOwn(own, "default", { id: "x", arm: 7 }));
  assert.ok(!isOwn(own, "default", { id: "studio-2", arm: 9 }), "without an arm it is nobody's: the id alone says nothing");
  // The look before an Undo is at that arming too.
  const there = rule({ id: "studio-1", arm: 8 });
  assert.equal(await known(Promise.resolve([there]), "studio-1", 7), null);
  assert.equal(await known(Promise.resolve([there]), "studio-1", 8), there);
});

test("whose rule it is says nothing about writes", () => {
  assert.deepEqual(letsOut(rule()), []); // asked about for another reason: zesty may still refuse
  assert.equal(before(rule(), false).length, 1);
  assert.deepEqual(letsOut(rule({ if_undone: "x" })), ["x"]);
});

test("a look that fails or takes too long leaves it unknown; a rule or session that is gone is known", async () => {
  const there = rule();
  assert.equal(await known(Promise.resolve([there]), there.id, there.arm), there);
  assert.equal(await known(Promise.resolve([]), there.id, there.arm), null);
  assert.equal(await known(Promise.reject("ended"), there.id, there.arm), null);
  assert.equal(await known(Promise.reject("unsure"), there.id, there.arm), undefined);
  assert.equal(await known(new Promise(() => {}), there.id, there.arm, 5), undefined);
});

test("the used-up ones to undo are this window's, and none that a request still waits for", () => {
  const own = ["a", "b", "live", "held"].map(id => ({ session: "s", id, arm: 1 }));
  const used = (id: string, more: Partial<Rule> = {}) => rule({ id, remaining: 0, spent: true, ...more });
  const rules = [used("a"), used("b", { arm: 2 }), rule({ id: "live" }), used("held"), used("theirs")];
  const held = [{ method: "GET", host: "h", path: "/p", rule: "held", waiting_ms: 1 }];
  assert.deepEqual(usedUp(rules, own, "s", held).map(r => r.id), ["a"], "b was armed again by somebody");
  assert.deepEqual(usedUp(rules, own, "other", []), []);
  assert.deepEqual(once(["x", "y", "x"]), ["x", "y"]);
});

test("used-up rules can be looked at too: closing asks about them", () => {
  assert.ok(listed(0, [rule({ remaining: 0, spent: true })]));
  assert.ok(listed(1, undefined), "zesty counts one, and its rules aren't here yet");
  assert.ok(!listed(0, []) && !listed(0, undefined));
});

test("how often it was used, and by which request last", () => {
  assert.deepEqual([0, 1, 1200].map(hits => used(rule({ hits }))), ["not used yet", "used once", "used 1,200 times"]);
  const rows = [{ id: 1, rule: "a" }, { id: 2, rule: null }, { id: 3, rule: "a" }, { id: 4, rule: "b" }] as Flow[];
  assert.deepEqual([...handled(rows)].map(([id, f]) => [id, f.id]), [["a", 3], ["b", 4]]);
});

test("a request without an answer says how long, and what holds it", () => {
  const held = { method: "GET", host: "api.example.com", path: "/v1/bills", waiting_ms: 5900 };
  assert.equal(waits({ ...held, rule: "slow-1" }), "GET /v1/bills has waited 5 s for its answer, held by the rule slow-1.");
  assert.equal(waits(held), "GET /v1/bills has waited 5 s for its answer.");
});
