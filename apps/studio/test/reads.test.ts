import assert from "node:assert/strict";
import { test } from "node:test";
import type { Flow } from "../../../adapters/npm/src/contract.ts";
import { afterReading, and, gone, hostOf, keep, over, passedBy, plain, readsNow, remember, remembered } from "../src/reads.ts";

test("the address can be typed or pasted in any shape people have it in", () => {
  for (const text of ["api.example.com", " API.example.com ", "https://api.example.com", "https://api.example.com/v1/bills?x=1", "http://user:pw@api.example.com:8443/", "api.example.com:443", "api.example.com/v1"])
    assert.equal(hostOf(text), "api.example.com", text);
  assert.equal(hostOf("*.example.com"), null);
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

test("what is said of reading is made from what is read now, and claims no more than is true for any session", () => {
  assert.equal(readsNow(["api.example.com"]), "zesty reads api.example.com now, and blocks every write there that this session doesn’t allow.");
  assert.equal(readsNow(["a", "b"]), "zesty reads a and b now, and blocks every write there that this session doesn’t allow.");
  assert.equal(readsNow([]), "");
  assert.equal(and(["a", "b", "c"]), "a, b and c");
});

test("a host that was read and isn't any more is told", () => {
  assert.deepEqual(gone(["a", "b"], ["b"], ["b"]), ["a"], "taken away by somebody");
  assert.deepEqual(gone(["a"], [], []), ["a"], "zesty was started again");
  assert.deepEqual(gone(["a"], [], ["a"]), [], "a rule names it, so it is read all the same");
  assert.deepEqual(gone(["a"], ["b"], ["b", "a"]), ["a"], "with hosts of its own a session reads no others: that list is an old one");
  assert.deepEqual(gone([], [], []), []);
});

test("doing the same again is asked for only when the host is read: else the write is real once more", () => {
  const row = { host: "api.example.com", outcome: "tunnelled", method: null } as Flow;
  assert.match(afterReading(row, ["api.example.com"], "")!, /^zesty reads api\.example\.com now.*Do the same in your app again/);
  for (const trouble of ["zesty didn’t answer. Try again.", "zesty doesn’t take that address.", ""]) {
    const said = afterReading(row, [], trouble)!;
    assert.ok(said.startsWith(trouble));
    assert.doesNotMatch(said, /Do the same/);
    assert.match(said, /writes to api\.example\.com aren’t blocked/);
  }
  const refused = afterReading({ ...row, outcome: "refused" }, [], "zesty didn’t answer. Try again.");
  assert.equal(refused, "zesty didn’t answer. Try again.", "nothing got through there");
  assert.equal(afterReading({ ...row, outcome: "forwarded", method: "GET" }, [], ""), undefined);
});

test("a session that is gone: what this window knew is said, where the new zesty can't know", () => {
  assert.equal(over("Ended, a write may reach the real API.", ["a"], []), "Ended, a write may reach the real API.");
  assert.equal(over("", ["a", "b"], []), "zesty read a and b for it. Now a write there may reach the real API.");
  assert.equal(over("", [], []), "");
  // Where another session still reads the host, a write there is blocked as before.
  const other = { hosts: ["a"], allow_writes: [] };
  assert.equal(over("", ["a"], [other]), "");
  assert.match(over("", ["a", "b"], [other]), /^zesty read b for it\. Now a write there may/);
  for (const allow_writes of [["POST /v1/pay on a"], undefined]) assert.match(over("", ["a"], [{ ...other, allow_writes }]), /^zesty read a for it/);
});

test("an IPv6 address is one", () => {
  for (const text of ["[2001:db8::1]", "https://[2001:db8::1]:8443/v1", "2001:db8::1"]) assert.equal(hostOf(text), "2001:db8::1", text);
  assert.equal(hostOf("a:b:c"), null);
});

test("an address for plain http is not taken for one that can be read", () => {
  assert.ok(plain("http://api.example.com/v1") && plain("  HTTP://x"));
  assert.ok(!plain("https://api.example.com") && !plain("api.example.com") && !plain("http.example.com"));
});
