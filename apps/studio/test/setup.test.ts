import assert from "node:assert/strict";
import { test } from "node:test";
import { ICONS } from "../src/icons.ts";
import { insteadOf, first, possible, start, ways, type About } from "../src/setup.ts";

const none: About = { port: null, peer: null, address: "192.168.7.9", targets: [], rev: 1 };
const at = (session: string, about: About, proxy = "127.0.0.1:8899") => ways(session, proxy, about);
const can = (session: string, about: About) => at(session, about).filter(possible).map(w => w.id);
/** The commands of one choice, and of one way to do it. */
const commands = (session: string, about: About, id: string, how = 0, proxy?: string) => at(session, about, proxy).find(w => w.id === id)!.guides[how]!.steps.flatMap(s => s.command ?? []);

test("there are six choices, each with a picture", () => {
  assert.deepEqual(at("default", none).map(w => w.name), ["iOS Simulator", "Android Emulator", "Native iOS", "Native Android", "Browser", "BrowserStack"]);
  assert.ok(at("default", none).every(w => ICONS[w.id]));
});

test("the default session can be reached in every way, by zesty's main port", () => {
  assert.equal(can("default", none).length, 6);
  assert.equal(commands("default", none, "sim")[0], "zesty-fault-proxy simulator attach --ca");
  assert.deepEqual(commands("default", none, "emu"), ["zesty-fault-proxy device attach emulator-5554 --ca", "zesty-fault-proxy device detach emulator-5554"]);
  assert.equal(commands("default", none, "apple")[1], "zesty-fault-proxy wg peer add my-iphone --endpoint 192.168.7.9");
  assert.equal(commands("default", none, "droid")[0], "zesty-fault-proxy device attach SERIAL");
  // Bound to every address, it is still reached here.
  for (const proxy of ["0.0.0.0:7000", "[::]:7000"]) assert.match(commands("default", none, "web", 0, proxy)[1]!, /--proxy-server=http:\/\/127\.0\.0\.1:7000 /);
});

test("a session with a port has its own name and port in every command", () => {
  const about = { ...none, port: 4000 };
  assert.deepEqual(can("app", about), ["sim", "emu", "droid", "web", "cloud"]);
  assert.equal(commands("app", about, "sim")[0], "zesty-fault-proxy --session app simulator attach --ca");
  assert.equal(commands("app", about, "emu")[0], "zesty-fault-proxy device attach emulator-5554 --session app --ca");
  assert.equal(commands("app", about, "droid")[0], "zesty-fault-proxy device attach SERIAL --session app");
  assert.match(commands("app", about, "web")[1]!, /--proxy-server=http:\/\/127\.0\.0\.1:4000 /);
  assert.match(commands("app", about, "cloud")[0]!, /--local-identifier app .*--local-proxy-port 4000$/);
  assert.match(commands("app", about, "cloud")[2]!, /"localIdentifier": "app"/);
});

test("what can't be done says why and what to do, and has no steps", () => {
  const phone = at("app", { ...none, port: 4000 }).find(w => w.id === "apple")!.guides[0]!;
  assert.match(phone.no!, /isn’t bound to a phone.*session new NAME --peer PHONE/);
  assert.deepEqual([phone.steps, phone.know], [[], []]);
  const sim = at("pixel", { ...none, peer: "pixel" }).find(w => w.id === "sim")!.guides[0]!;
  assert.match(sim.no!, /no proxy port of its own.*session new NAME --port 0/);
  // Playwright makes sessions of its own, so it never depends on this one.
  assert.deepEqual(can("bare", none), ["web"]);
  assert.equal(first(at("bare", none).find(w => w.id === "web")!), 1);
});

test("a phone's own session opens on its phone, with its code", () => {
  const open = (peer: string) => { const about = { ...none, peer }; const all = at("s", about); const id = start(all, about); const way = all.find(w => w.id === id)!; return [id, way.guides[first(way)]!.steps.flatMap(s => s.command ?? [])[id === "droid" || id === "apple" ? 1 : 0]]; };
  assert.deepEqual(open("jos-iPhone"), ["apple", "zesty-fault-proxy wg peer config jos-iPhone --endpoint 192.168.7.9"]);
  assert.deepEqual(open("samsung"), ["droid", "zesty-fault-proxy wg peer config samsung --endpoint 192.168.7.9"], "over Wi-Fi, not ADB");
  assert.equal(start(at("app", { ...none, port: 1 }), { ...none, port: 1 }), "sim");
  assert.equal(start(at("bare", none), none), "web", "the first that works");
});

test("the address may be a VPN's or unknown, and the port another", () => {
  const know = (about: About) => at("default", about).find(w => w.id === "apple")!.guides[0]!.know.join("\n");
  assert.match(know(none), /--wg-port.*192\.168\.7\.9:51821/);
  assert.match(know(none), /192\.168\.7\.9 is the address this Mac uses now\. With a VPN on, put its Wi-Fi address there instead\./);
  assert.match(know({ ...none, address: null }), /ADDRESS is this Mac/);
  assert.match(commands("default", { ...none, address: null }, "apple")[1]!, /--endpoint ADDRESS$/);
});

test("what can cost a real write is said, and no key is asked for", () => {
  assert.match(at("default", none)[0]!.guides[0]!.know[0]!, /If zesty stops.*writes are real/);
  const cloud = commands("default", none, "cloud").join("\n");
  assert.match(cloud, /--key YOUR_ACCESS_KEY/);
  assert.match(cloud, /"USERNAME:YOUR_ACCESS_KEY"/);
});

const nowhere = { port: null, peer: null, address: null, targets: [], rev: 1 };
const NEW = "zesty-fault-proxy session new real";

test("what lets a write through takes the requests from where they come now", () => {
  const how = (session: string, more = {}) => insteadOf(session, { ...nowhere, ...more }, "a.example", []);
  assert.deepEqual([how("default"), how("lane", { port: 8901 }), how("by-header")].map(h => h.command), [`${NEW} --source 127.0.0.1 --rules FILE`, `${NEW} --port 0 --rules FILE`, `${NEW} --port 0 --rules FILE`]);
  assert.ok(how("by-header").where.includes("without the header") && !how("lane", { port: 8901 }).where.includes("header"), "zesty refuses one that names another session than the port");
});

test("a phone's session ends only once default reads all that it read and lets nothing through, or there is no command", () => {
  const phone = { ...nowhere, peer: "jos-iphone" };
  const count = (name: string, hosts?: string[], allow_writes?: string[]) => ({ name, armed: 0, flows: 0, hosts, allow_writes });
  const safe = count("default", [], []);
  const how = (hosts: string[] | undefined, rest = safe, host = "api.example") => insteadOf("phone", phone, host, [rest, count("phone", hosts, [])]);
  assert.equal(how(["api.example", "pay.example"]).command, `zesty-fault-proxy read api.example &&\nzesty-fault-proxy read pay.example &&\nzesty-fault-proxy session end phone &&\n${NEW} --peer jos-iphone --rules FILE`);
  for (const [none, why] of [
    [how(["api.example", "*.shop.example"]), /no command has zesty go on reading \*\.shop\.example\. Every write there would be real/],
    [how(["*.example"], safe, "$(x).example"), /reading \$\(x\)\.example and \*\.example\./],
    [how(["api.example"], count("default", [], ["POST /pay on api.example"])), /default lets this through: POST \/pay on api\.example\./],
    [how(undefined), /didn’t say/],
    [how(["api.example"], count("default", [])), /didn’t say/],
    [insteadOf("phone", phone, "api.example", []), /didn’t say/],
  ] as const) {
    assert.equal(none.command, undefined);
    assert.match(none.where, why);
  }
});
