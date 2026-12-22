import assert from "node:assert/strict";
import { test } from "node:test";
import { called } from "../src/devices.ts";

const at = (session: string | null, ...names: string[]) => ({ session, names });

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
