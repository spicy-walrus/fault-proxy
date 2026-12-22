import assert from "node:assert/strict";
import { test } from "node:test";
import { ways } from "../src/setup.ts";

const none = { port: null, peer: null, address: "192.168.7.9" };
const commands = (...args: Parameters<typeof ways>) => ways(...args).map(w => w.command);

test("the default session uses zesty's main port", () => {
  assert.deepEqual(commands("default", "127.0.0.1:8899", none), ["fault-proxy device attach emulator-5554 --ca", "fault-proxy wg peer add my-phone --endpoint 192.168.7.9", "http://127.0.0.1:8899"]);
  // Bound to every address, it is still reached here.
  assert.equal(commands("default", "0.0.0.0:7000", none)[2], "http://127.0.0.1:7000");
  assert.equal(commands("default", "[::]:7000", none)[2], "http://127.0.0.1:7000");
});

test("another session uses its own port, or can't be reached that way", () => {
  assert.deepEqual(commands("app", "127.0.0.1:8899", { ...none, port: 4000 }), ["fault-proxy device attach emulator-5554 --session app --ca", undefined, "http://127.0.0.1:4000"]);
  assert.deepEqual(commands("app", "127.0.0.1:8899", none), [undefined, undefined, undefined]);
  assert.ok(ways("app", "127.0.0.1:8899", none).every(w => /port of its own|bound to a phone/.test(w.does)));
});

test("a session bound to a phone shows that phone's code again", () => {
  assert.equal(commands("pixel", "127.0.0.1:8899", { ...none, peer: "pixel-9" })[1], "fault-proxy wg peer config pixel-9 --endpoint 192.168.7.9");
});

test("the address may be a VPN's, and the card says so", () => {
  for (const peer of [null, "pixel-9"]) assert.match(ways("default", "127.0.0.1:8899", { ...none, peer })[1]!.then!, /192\.168\.7\.9 is the address this Mac uses now\. With a VPN on, put its Wi-Fi address there instead\./);
});

test("an address nobody knows is not made up", () => {
  const phone = ways("default", "127.0.0.1:8899", { ...none, address: null })[1]!;
  assert.match(phone.command!, /--endpoint ADDRESS$/);
  assert.match(phone.then!, /ADDRESS is this Mac/);
});
