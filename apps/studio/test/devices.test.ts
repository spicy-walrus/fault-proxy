import assert from "node:assert/strict";
import { test } from "node:test";
import { called, met, order, row, type Place } from "../src/devices.ts";

const at = (session: string | null, ...names: string[]): Place => ({ session, names, kind: "android", on: true, seen_ms: 5000, read_ms: null, hung: null, attached_earlier: false, old_address: null });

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
  assert.deepEqual(row("lane", [], []), { session: "lane", name: "lane", icon: "web", below: "Not connected yet", on: false, armed: 0 });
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
