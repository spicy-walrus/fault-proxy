import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { and, hostOf, keep, passedBy, reading, remember, remembered } from "../src/reads.ts";

test("the address can be typed or pasted in any shape people have it in", () => {
  for (const text of ["api.example.com", " API.example.com ", "https://api.example.com", "https://api.example.com/v1/bills?x=1", "http://user:pw@api.example.com:8443/", "api.example.com:443", "api.example.com/v1"])
    assert.equal(hostOf(text), "api.example.com", text);
  assert.equal(hostOf("*.example.com"), "*.example.com");
  assert.equal(hostOf("localhost:3000"), "localhost");
  for (const text of ["", "   ", "my api", "https://", "a b.com", "../x", "x?y"]) assert.equal(hostOf(text), text === "x?y" ? "x" : null, text);
});

test("what passed by is offered, the most used first, and not what is read by now", () => {
  const row = (host: string, outcome: string, method: string | null = null) => ({ host, outcome, method }) as Flow;
  const rows = [row("a", "tunnelled"), row("b", "tunnelled"), row("b", "tunnelled-closed"), row("c", "forwarded", "GET"), row("d", "tunnelled"), row("localhost", "refused"), row("localhost", "refused"), row("localhost", "refused"), row("e", "refused", "GET")];
  assert.deepEqual(passedBy(rows, ["d"]), [{ host: "localhost", times: 3, refused: true }, { host: "b", times: 2, refused: false }, { host: "a", times: 1, refused: false }]);
  assert.equal(passedBy([row("a", "refused"), row("a", "tunnelled")], [])[0]!.refused, false, "one got through");
});

test("a few addresses are remembered, the newest first, and nothing that is none", () => {
  assert.deepEqual(remember(["a", "b"], "b"), ["b", "a"]);
  assert.equal(remember(["a", "b", "c", "d", "e"], "f").length, 5);
  const store = new Map<string, string>();
  (globalThis as { localStorage?: unknown }).localStorage = { getItem: (k: string) => store.get(k) ?? null, setItem: (k: string, v: string) => void store.set(k, v) };
  assert.deepEqual(remembered(), []);
  keep(["api.example.com", "x y", "https://b"]);
  assert.deepEqual(remembered(), ["api.example.com"]);
  store.set("apis", "{ no");
  assert.deepEqual(remembered(), []);
});

test("it says what reading does, and with allowed writes no more than is true", () => {
  assert.equal(reading("api.example.com", false), "zesty reads api.example.com from now on, and blocks its writes.");
  assert.equal(reading("api.example.com", true), "zesty reads api.example.com from now on, and blocks its writes, except those that this session allows.");
  assert.equal(and(["a", "b", "c"]), "a, b and c");
  assert.equal(and(["a"]), "a");
});
