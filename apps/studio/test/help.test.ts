import assert from "node:assert/strict";
import { test } from "node:test";
import type { Place } from "../src/devices.ts";
import { astray, hangUp, seen, strayed } from "../src/help.ts";
import { ways, type Guide } from "../src/setup.ts";

const place = (more: Partial<Place> = {}): Place => ({ session: "default", names: [], kind: "port", on: false, seen_ms: null, read_ms: null, hung: null, attached_earlier: false, old_address: null, ...more });
const all = ways("default", "127.0.0.1:8899", { port: null, peer: null, address: "192.168.7.9", targets: [], rev: 1 });
const guide = (id: string, how = 0): Guide => all.find(w => w.id === id)!.guides[how]!;
const jo = place({ kind: "wireguard", names: ["jos-iphone"], seen_ms: 5 });

test("it says what was seen, and ticks a step only for the very device that the guide is for", () => {
  const curl = place({ seen_ms: 5 });
  for (const id of ["web", "cloud"]) assert.deepEqual(seen(guide(id), [curl], 8899), { text: "Seen: something on port 8899", tick: false }, `${id}: one curl is no browser`);
  assert.deepEqual(seen(guide("apple"), [jo], 8899), { text: "Seen: jos-iphone", tick: true });
  const android = place({ kind: "wireguard", names: ["my-android"], seen_ms: 5 });
  assert.equal(seen(guide("apple"), [android], 8899)!.tick, false, "an Android phone's tunnel is no iPhone");
  assert.equal(seen(guide("droid", 1), [android], 8899)!.tick, true);
  assert.equal(seen(guide("droid", 1), [place({ kind: "wireguard", names: ["jo"], seen_ms: 5 })], 8899)!.tick, false, "its name doesn't say which kind it is");
  const emulator = (more: Partial<Place>) => place({ kind: "emulator", names: ["Pixel 9"], ...more });
  assert.equal(seen(guide("emu"), [emulator({ attached_earlier: true })], 8899), undefined, "only in the journal, by an earlier run");
  assert.deepEqual(seen(guide("emu"), [emulator({})], 8899), { text: "Attached: Pixel 9. Nothing has come from it yet.", tick: false });
  assert.deepEqual(seen(guide("emu"), [emulator({ seen_ms: 5 })], 8899), { text: "Seen: something over Pixel 9’s connection", tick: false }, "for zesty it is its port, and any program of this Mac may use that");
  assert.deepEqual(seen(guide("emu"), [emulator({ seen_ms: 5 }), emulator({ names: ["Tablet"], seen_ms: 5 })], 8899), { text: "Seen: something over Pixel 9’s or Tablet’s connection", tick: false });
  assert.deepEqual(seen(guide("sim"), [place({ kind: "simulator", names: ["iPhone 17e", "iPad"], seen_ms: 5 })], 8899), { text: "Seen: something over iPhone 17e’s or iPad’s connection", tick: false });
  assert.equal(seen(guide("sim"), [curl, jo], 8899), undefined);
  assert.equal(seen(guide("web", 1), [curl], 8899), undefined, "Playwright makes sessions of its own");
});

test("a phone that never came gets the address to change, only as a perhaps: what stands in the phone nobody here can see", () => {
  const phone = place({ kind: "wireguard", names: ["jos-iphone"], old_address: { was: "192.168.7.5:51821", now: "192.168.7.9:51821" } });
  assert.deepEqual(strayed([jo, phone]), [{
    what: "jos-iphone hasn’t connected since zesty started.",
    why: "The settings saved for it on this Mac lead to 192.168.7.5:51821, an address that this Mac doesn’t have. If its WireGuard app says that too, change only the Endpoint there to 192.168.7.9:51821, or to the port of --wg-port if zesty runs with another one now. No key has to be typed. With a VPN on, use this Mac’s Wi-Fi address instead. If it is already right there, or the phone is just off, nothing is wrong: this goes away once it connects.",
  }]);
});

test("beside the devices one line names the phones that may look in the wrong place, and leads to the first one's session", () => {
  const phone = (name: string, session: string | null) => place({ kind: "wireguard", names: [name], session, old_address: { was: "192.168.7.5:51821", now: "192.168.7.9:51821" } });
  assert.equal(astray([jo]), undefined, "one that has connected, or whose settings fit");
  assert.deepEqual(astray([jo, phone("jos-iphone", "a")]), { says: "jos-iphone hasn’t connected since zesty started, and may look for this Mac at an old address.", session: "a" });
  assert.deepEqual(astray([phone("x", null), phone("y", "b"), phone("z", "c")]), { says: "x, y and z haven’t connected since zesty started, and may look for this Mac at an old address.", session: "b" }, "x is nowhere yet");
});

const hung = { host: "api.example.com", ms: 125_000, refused: false };
test("a hang-up names the usual causes and claims none, and says when it was", () => {
  const first = hangUp([place({ seen_ms: 600, hung })])!;
  assert.equal(first.what, "An app connected and hung up on api.example.com before zesty could read anything, 2 minutes ago.");
  for (const cause of [/Most likely it doesn’t trust zesty’s certificate yet/, /may take only its own/, /for another reason, which looks the same/]) assert.match(first.why, cause);
  assert.match(hangUp([place({ hung: { ...hung, ms: 900, refused: true } })])!.what, /^An app refused zesty’s certificate for api\.example\.com, just now\.$/, "it said so itself");
  assert.equal(hangUp([place({ hung: { ...hung, ms: 11 * 60_000 } })]), undefined, "old news");
  assert.equal(hangUp([place({ hung }), place({ hung: { ...hung, host: "newer", ms: 5 } })])!.host, "newer");
});

test("what was read says only what it can", () => {
  const why = (more: Partial<Place>) => hangUp([place({ read_ms: 5000, hung, ...more })])!.why;
  assert.match(why({ kind: "wireguard", names: ["jos-iphone"] }), /this iPhone trusts the certificate/);
  for (const more of [{ kind: "wireguard", names: ["my-android"] }, { kind: "android" }, { kind: "emulator" }] as Partial<Place>[]) {
    assert.match(why(more), /On Android a browser may accept what an app doesn’t: its debug build has to allow it/);
    assert.doesNotMatch(why(more), /trusts the certificate/);
  }
  assert.match(why({ kind: "simulator" }), /Each Simulator has to have the certificate for itself/);
  assert.match(why({ kind: "port" }), /Most likely it doesn’t trust/, "programs share a port");
});

test("the box names a step that the person can find", () => {
  for (const kind of ["simulator", "emulator"] as const) assert.match(hangUp([place({ kind, hung })])!.why, /Run the last command of its steps, then the first one again, with --ca at the end/, "attached already, the first alone is refused");
  const port = hangUp([place({ hung })])!.why;
  assert.match(port, /Start it again as in the steps for a browser or for BrowserStack/);
  assert.doesNotMatch(port, /Trust the certificate again/);
  assert.match(hangUp([jo, place({ kind: "wireguard", names: ["jos-iphone"], hung })])!.why, /Trust the certificate again, as in the steps below/);
});

test("a phone's own session goes with the restart that its guide begins with", () => {
  const own = ways("lane", "127.0.0.1:8899", { port: null, peer: "jos-iphone", address: null, targets: [], rev: 1 }).find(w => w.id === "apple")!.guides[0]!;
  assert.match(own.steps[0]!.does!, /this session and its rules: make them again/);
  assert.doesNotMatch(guide("apple").steps[0]!.does!, /this session/);
});

test("a newcomer is told where a command goes, and WireGuard begins with what it needs", () => {
  for (const g of [guide("apple"), guide("droid", 1)]) {
    assert.deepEqual(g.steps.map(s => s.title).slice(0, 3), ["Start zesty so that phones can connect", "Install the WireGuard app on the phone", "Show the code for the WireGuard app"]);
    assert.equal(g.steps[0]!.command, "zesty-fault-proxy start --wireguard");
    assert.match(g.steps[0]!.does!, /zesty-fault-proxy stop.*Control and C/, "started by the button, it has no Terminal window");
  }
  for (const way of all) for (const g of way.guides) assert.ok(g.steps.every(s => !/^(zesty-fault-proxy|npm|BrowserStackLocal|curl|"\/Applications)/.test(s.command ?? "") || s.terminal), way.name);
  assert.ok(guide("web").steps.some(s => s.command?.includes("--ignore-certificate-errors-spki-list")), "a browser that has the proxy and the certificate");
  assert.match(guide("droid").steps[0]!.title + guide("droid").steps[0]!.does, /USB debugging/);
});

test("started again for a phone, zesty reads the same hosts from its first moment", () => {
  const reading = ways("default", "127.0.0.1:8899", { port: null, peer: null, address: null, targets: ["api.example.com", "*.example.org"], rev: 1 });
  assert.equal(reading.find(w => w.id === "apple")!.guides[0]!.steps[0]!.command, "zesty-fault-proxy start --wireguard --target api.example.com --target '*.example.org'");
});
