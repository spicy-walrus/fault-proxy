import assert from "node:assert/strict";
import { test } from "node:test";
import { forThisMac, line, readsLine } from "../src/now.ts";

const ways = (proxy = "127.0.0.1:8899", wireguard = false) => ({ proxy, wireguard, upstream: null, slows: true, bad_lines: [] });
const phone = (name: string, more = {}) => ({ session: "s", names: [name], kind: "wireguard", on: true, seen_ms: 1, read_ms: null, hung: null, attached_earlier: false, ...more }) as never;

const calm = { shows: "calm", words: "Nothing is armed" } as const;

test("the line says who can come in, and is calm only when the icon is", () => {
  assert.deepEqual(line("connected", calm, ways(), []), { look: "calm", word: "Running", who: "this Mac" });
  assert.equal(line("connected", { shows: "armed", words: "2 faults are armed" }, ways(), []).look, "calm", "that stands beside it");
  assert.equal(line("connected", calm, ways(undefined, true), []).who, "this Mac, phones with a key", "that port is open to the network");
  assert.equal(line("connected", calm, ways(undefined, true), [phone("iPhone"), phone("Galaxy", { on: false }), phone("Pixel")]).who, "this Mac, iPhone, Pixel");
  assert.equal(line("connected", calm, ways(), [phone("a"), phone("b"), phone("c"), phone("d"), phone("e", { kind: "emulator" })]).who, "this Mac, a, b, 2 more");
  assert.equal(line("connected", { shows: "open", words: "x" }, ways("0.0.0.0:8899"), []).look, "open");
});

test("while a write may be real the line isn't calm, and says why in the icon's words", () => {
  const nothing = { shows: "unknown", words: "zesty reads nothing yet: what gets through is real" } as const;
  assert.deepEqual(line("connected", nothing, ways(), [phone("iPhone")]), { look: "unknown", word: "Running", who: nothing.words });
  assert.deepEqual(line("connected", undefined, ways(), []), { look: "unknown", word: "Running", who: "" }, "it hasn't looked yet");
  assert.deepEqual(line("missing", calm, ways(), []), { look: "stopped", word: "Stopped", who: "" }, "the icon looks a second later");
  assert.deepEqual(line("missing", { shows: "unknown", words: "zesty isn’t running, and the Simulator goes straight to the real API" }, ways(), []).look, "unknown");
  for (const state of ["refused", "silent", "old", undefined] as const) assert.deepEqual(line(state, calm, ways(), []), { look: "unknown", word: "No answer", who: "" });
});

test("the address to copy is one that this Mac can connect to", () => {
  assert.deepEqual(["0.0.0.0:8899", "[::]:8899", "127.0.0.1:1", "192.168.1.4:8899"].map(forThisMac), ["127.0.0.1:8899", "127.0.0.1:8899", "127.0.0.1:1", "192.168.1.4:8899"]);
});

test("what is read, in one line", () => {
  assert.match(readsLine([]), /nothing yet: what gets through is real, writes too/);
  assert.equal(readsLine(["a", "b"]), "Reads a, b now");
  assert.equal(readsLine(["a", "b", "c", "d"]), "Reads a, b and 2 more now");
});
