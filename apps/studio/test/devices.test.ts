import assert from "node:assert/strict";
import { test } from "node:test";
import { badLines, called, lasts, met, order, row, says, stillBad, waiting, type Place } from "../src/devices.ts";

const at = (session: string | null, ...names: string[]): Place => ({ session, names, kind: "android", on: true, seen_ms: 5000, read_ms: null, hung: null, attached_earlier: false, old_address: null, network: null });

test("a session is called after its one device", () => {
  assert.equal(called("samsung", [at("default", "Pixel_9"), at("samsung", "Jo’s phone"), at(null, "old")]), "Jo’s phone");
});

test("several devices are counted, never one picked", () => {
  assert.equal(called("s", [at("s", "a"), at("s", "b")]), "2 devices");
  assert.equal(called("s", [at("s", "iPhone 17e", "iPad Air")]), "2 devices");
  assert.equal(called("s", [at("s", "a"), at("s")]), "2 devices", "one that has no name is there too");
});

test("without a better name the session keeps its own", () => {
  assert.equal(called("s", []), "");
  assert.equal(called("s", [at("s")]), "");
  assert.equal(called("s", [at("s", "s")]), "", "not said twice");
});

test("a row says what it is, or when it was last there, and always the session's name", () => {
  const look = (d: Partial<Place>, ended = false) => { const r = row("s", [{ ...at("s", "Jo’s phone"), ...d }], [{ name: "s", armed: 2, flows: 9 }], ended); return [r.icon, r.name, r.below, r.on, r.armed]; };
  assert.deepEqual(look({}), ["droid", "Jo’s phone", "s · Native Android, ADB", true, 2]);
  assert.deepEqual(look({ kind: "emulator", names: ["s"] }), ["emu", "s", "Android Emulator", true, 2]);
  assert.deepEqual(look({ kind: "wireguard", names: ["jos-iPhone"] }).slice(0, 3), ["apple", "jos-iPhone", "s · Over Wi-Fi"]);
  assert.deepEqual(look({ kind: "simulator", on: false, seen_ms: 8 * 60_000 }).slice(2, 4), ["s · 8 min ago", false]);
  assert.equal(look({ on: false, seen_ms: 7_300_000 })[2], "s · 2 h ago");
  assert.equal(look({ on: false, seen_ms: null })[2], "s · 9 requests", "not \"not connected yet\" beside them");
  assert.deepEqual(look({}, true).slice(2), ["s · ended", false, 0]);
  assert.deepEqual(row("lane", [], []), { session: "lane", name: "lane", icon: "web", below: "Not connected yet", on: false, armed: 0, bad: "" });
  assert.equal(row("default", [], [{ name: "default", armed: 0, flows: 1 }]).below, "1 request");
  assert.deepEqual([row("s", [at("s", "a"), { ...at("s", "b"), kind: "simulator" }], []).name, row("s", [at("s", "a"), { ...at("s", "b"), kind: "simulator" }], []).below], ["2 devices", "s · connected"]);
});

test("the order stays put, new ones join at the end, and default is last or not there", () => {
  assert.deepEqual(order([], ["b", "default", "a"], "b", false), ["b", "a"]);
  assert.deepEqual(order(["b", "a"], ["a", "b", "c", "default"], "a", false), ["b", "a", "c"]);
  assert.deepEqual(order(["b", "a"], ["a", "default"], "a", true), ["a", "default"]);
  assert.deepEqual(order(["a", "default"], ["a", "b", "default"], "default", false), ["a", "b", "default"]);
  assert.deepEqual(order(["b", "a"], ["a"], "b", false), ["b", "a"], "the open one stays where it was when it ends");
});

test("requests are new only in a session that isn't open", () => {
  const count = (flows: number) => [{ name: "a", armed: 0, flows }, { name: "b", armed: 0, flows: 5 }];
  const isNew = (m: Record<string, number>, flows: number) => flows > m.a!;
  let m = met({}, count(3), "b");
  assert.equal(isNew(m, 3), false, "what was there before the app is not new");
  assert.equal(isNew(met(m, count(4), "b"), 4), true);
  m = met(m, count(4), "a");
  assert.equal(isNew(m, 9), false, "open: all seen");
  m = met(m, count(9), "b");
  assert.equal(isNew(m, 9), false, "left: what came until then was seen");
  assert.equal(isNew(met(m, count(10), "b"), 10), true);
  assert.equal(isNew(met(m, count(0), "b"), 0), false, "reset");
});

test("a bad line is said with its phone, how it is and by whom", () => {
  const phone = (session: string | null, name: string, line: "slow" | "lift" | "ending", id: number, by?: string): Place => ({ ...at(session, name), kind: "wireguard", network: { line, id, left_secs: 9, ...(by && { by }) } });
  const all = badLines(["a", "b", "c"], [phone("a", "my-iphone", "slow", 4, "codex"), phone("b", "b", "lift", 5, "command line"), phone("c", "c", "ending", 6), at("d", "d")]);
  assert.deepEqual(all.map(l => says(l).what), ["my-iphone’s line is slow on purpose, switched on by codex.", "b’s line is stopped on purpose, as in a lift, switched on from the command line.", "c’s line is off again."]);
  assert.deepEqual(stillBad(all).map(l => l.name), ["my-iphone", "b"]);
  assert.deepEqual([phone("a", "x", "slow", 1), phone("a", "x", "lift", 1), phone("a", "x", "ending", 1), at("a", "x")].map(d => row("a", [d], []).bad), ["slow line", "line stopped", "line off again", ""]);
  assert.equal(row("a", [phone("a", "x", "slow", 1)], [], true).bad, "", "it went with its session");
  assert.deepEqual([0, 59, 60, 252].map(lasts), ["0 s", "59 s", "1 min", "4 min 12 s"]);
});

test("a line that only zesty's count names is there all the same", () => {
  const [one] = badLines(["lane"], []);
  assert.deepEqual([one!.name, one!.on, says(one!).what], ["lane", null, "lane’s line is bad on purpose."], "the devices gave no answer");
  assert.equal(badLines(["lane"], [at("lane", "my-iphone")])[0]!.name, "my-iphone");
  assert.equal(badLines([], []).length, 0);
});

test("what a change waits for is said by the phone's name, if one holds it up", () => {
  assert.equal(waiting([at("a", "x")]), "zesty hasn’t answered yet.");
  const bad = (name: string): Place => ({ ...at(name, name), network: { line: "slow", id: 1 } });
  assert.match(waiting([bad("a"), bad("b")]), /^zesty first finishes what a and b began while their lines were bad/);
});
