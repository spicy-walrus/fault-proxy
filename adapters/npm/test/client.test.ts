// End to end against the real daemon: build it first (`cargo build`), or set FAULT_PROXY_BIN.
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { createSocket } from "node:dgram";
import { createServer } from "node:http";
import { connect as netConnect, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { connect as tlsConnect } from "node:tls";
import { FaultProxy, FaultProxyError, faultProxyFixtures, Session } from "../src/index.ts";

import { Ajv2020 } from "ajv/dist/2020.js";
import replies from "./replies.json" with { type: "json" };
import type { DevicesReply, DoctorReply, FlowEvent, FlowExplained, FlowsReply, HealthReply, MarkReply, Problem, RulesReply, SessionReply, SessionsReply } from "../src/index.ts";

const ajv = new Ajv2020({ validateFormats: false });
const isPage = ajv.compile<FlowsReply>(replies.FlowsReply);
const isProblem = ajv.compile<Problem>(replies.Problem);
const isHealth = ajv.compile<HealthReply>(replies.HealthReply);
const isDevices = ajv.compile<DevicesReply>(replies.DevicesReply);
const isDoctor = ajv.compile<DoctorReply>(replies.DoctorReply);
const isExplained = ajv.compile<FlowExplained>(replies.FlowExplained);
const isFlowEvent = ajv.compile<FlowEvent>(replies.FlowEvent);

const BIN = process.env.FAULT_PROXY_BIN ?? resolve(import.meta.dirname, "../../../target/debug/zesty-fault-proxy");
const HOME = mkdtempSync(join(tmpdir(), "fp-npm-"));
let daemon: ChildProcess;
let control = "";

before(async () => {
  daemon = spawn(BIN, ["serve", "--port", "0", "--control-port", "0"], { env: { ...process.env, HOME: realpathSync(HOME), FAULT_PROXY_HOME: HOME } });
  control = await new Promise<string>((ok, fail) => {
    let out = "";
    daemon.stdout!.on("data", (b: Buffer) => {
      out += b;
      const m = out.match(/control\s+(\S+)/);
      if (m) ok(m[1]);
    });
    daemon.on("exit", (code) => fail(new Error(`daemon exited ${code}: ${out}`)));
  });
  process.env.FAULT_PROXY_HOME = HOME;
  process.env.FAULT_PROXY_CONTROL = control;
});

after(() => {
  daemon.kill();
});

/** GET https://<host><path> through an HTTP CONNECT proxy, trusting the daemon's CA. Returns the status line. */
function getVia(proxyPort: number, host: string, path: string): Promise<string> {
  return new Promise((ok, fail) => {
    const sock = netConnect(proxyPort, "127.0.0.1", () => sock.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`));
    sock.once("data", (reply) => {
      if (!reply.toString().startsWith("HTTP/1.1 200")) return fail(new Error(`CONNECT: ${reply}`));
      const tls = tlsConnect({ socket: sock, servername: host, ca: readFileSync(join(HOME, "ca.pem"), "utf8"), ALPNProtocols: ["http/1.1"] }, () =>
        tls.write(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`),
      );
      let text = "";
      tls.on("data", (b) => (text += b));
      tls.on("end", () => ok(text.split("\r\n")[0]));
      tls.on("error", fail);
    });
    sock.on("error", fail);
  });
}

const DOC = "version: 1\ntargets: [api.example.test]\nrules:\n  - id: down\n    match: { path: /v1/status }\n    respond: { status: 503 }\n    limits: { times: 1 }\n";

test("health matches its contract and names the sessions in use", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-health");
  const health = await fp.health();
  assert.ok(isHealth(health), ajv.errorsText(isHealth.errors));
  assert.equal(health.started_by, "cli");
  assert.equal(health.open_connections, 0);
  assert.ok(health.active_sessions?.includes("npm-health"));
  await s.end();
  assert.ok(!(await fp.health()).active_sessions?.includes("npm-health"));
  assert.ok(!isHealth({ ...health, active_sessions: true }));
});

test("devices and doctor match their contracts", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-devices", { port: 0, document: DOC });
  await getVia(s.port!, "api.example.test", "/v1/status");
  const secret = readFileSync(join(HOME, "control-secret"), "utf8").trim();
  const reply = await (await fetch(`http://${control}/v1/devices`, { headers: { Authorization: `Bearer ${secret}` } })).json();
  assert.ok(isDevices(reply), ajv.errorsText(isDevices.errors));
  const mine = reply.devices.find((d) => d.port === s.port)!;
  assert.deepEqual([mine.kind, mine.session, mine.decrypted?.host], ["port", "npm-devices", "api.example.test"]);
  assert.ok(!isDevices({ devices: [{ ...mine, kind: "phone" }] }));
  await s.end();

  // No adb or networksetup on this PATH.
  const { stdout } = spawnSync(BIN, ["doctor", "--json"], { env: { ...process.env, PATH: "/usr/bin:/bin" }, encoding: "utf8" });
  const doctor = JSON.parse(stdout);
  assert.ok(isDoctor(doctor), ajv.errorsText(isDoctor.errors));
  assert.equal(doctor.checks.find((c) => c.kind === "daemon")?.status, "ok");
  assert.ok(!isDoctor({ ...doctor, status: "fine" }));
});

test("a session on its own port answers from its rules, counts, and closes its port when it ends", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-a", { port: 0, document: DOC });
  assert.match(s.proxy ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);
  assert.equal(await getVia(s.port!, "api.example.test", "/v1/status"), "HTTP/1.1 503 Service Unavailable");
  assert.equal(await s.wait({ path: "/v1/status" }, { timeoutMs: 2_000 }), 1);
  assert.equal((await s.waitForFlow({ rule: "down", status: 503, outcome: "served" }, { timeoutMs: 2_000 })).length, 1, "the fault was served by that rule");
  const mark = await s.mark();
  assert.ok(Number.isInteger(mark) && mark > 0, "a point in the session's time");
  await assert.rejects(s.waitForFlow({ after: mark, status: 503 }, { timeoutMs: 200 }), (e: unknown) => e instanceof FaultProxyError && e.status === 408, "nothing after the mark");
  assert.equal((await s.summary()).flows.by_rule.down, 1);

  const id = await s.arm({ match: { path: "/v1/other" }, respond: { status: 418 } });
  assert.equal(await getVia(s.port!, "api.example.test", "/v1/other"), "HTTP/1.1 418 I'm a teapot");
  await s.disarm(id);
  // The daemon's own words for what follows are handed on: a warning, or that all is well.
  const warned = "Undone, a write may reach the real API.";
  const open = await fp.createSession("no-targets", {});
  await open.arm({ id: "a", match: { host: "api.example.test", path: "/a" }, block: {} });
  await open.arm({ id: "b", match: { host: "api.example.test", path: "/b" }, block: {} });
  assert.equal((await open.disarm("a")).note, warned);
  assert.equal((await open.disarmOwned()).note, warned);
  assert.deepEqual(await open.disarmOwned(), {}, "nothing was left to undo");
  await open.arm({ id: "c", match: { host: "api.example.test" }, block: {} });
  assert.equal((await open.disarmAll()).note, warned);
  await open.end();
  const sure = await fp.createSession("targets", { document: "version: 1\ntargets: [api.example.test]\nrules: [{ id: a, match: { path: /a }, block: {} }]\n" });
  const undone = await sure.disarm("a");
  assert.ok(undone.note === undefined && undone.now?.includes("still lets no write"), JSON.stringify(undone));
  await sure.end();

  await s.end();
  await assert.rejects(getVia(s.port!, "api.example.test", "/v1/status"), "the session's port closes with it");
});

test("the new session options, flow filters and end({ har }) reach the daemon", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-b", { port: 0, document: DOC, noCache: true, captureBodies: true, redact: ["customerRef"] });
  const info = await fp.call<{ no_cache: boolean; capture_bodies: boolean }>("GET", "/v1/sessions/npm-b");
  assert.deepEqual([info.no_cache, info.capture_bodies], [true, true], "the options reached the session");
  assert.equal(await getVia(s.port!, "api.example.test", "/v1/status"), "HTTP/1.1 503 Service Unavailable");
  assert.equal(await getVia(s.port!, "api.example.test", "/v1/status"), "HTTP/1.1 502 Bad Gateway", "times: 1, then forwarded to a host that does not exist");
  const served = await s.flows({ rule: "down", status: 503, path: "/v1/**" });
  assert.equal(served.length, 1);
  const page = await fp.call<unknown>("GET", `/v1/sessions/${s.name}/flows?rule=down&status=503`);
  assert.ok(isPage(page), ajv.errorsText(isPage.errors));
  assert.deepEqual(page.flows, served);
  assert.ok(!isPage({ flows: [{ ...served[0], status: "503" }] }));
  assert.equal((await s.flows({ since: served[0].id })).length, 1, "only the flow after it");
  assert.equal((await s.har()).log.entries.length, 2);
  const shared = (await s.har({ share: true })) as { log: { _shared: boolean; entries: { request: { url: string } }[] } };
  assert.equal(shared.log.entries.length, 2, "the share-safe HAR has the same flows");
  assert.equal(shared.log._shared, true);
  const ended = await s.end({ har: true, share: true });
  assert.equal(ended.har?.log.entries.length, 2, "the HAR comes back with the end");
  assert.equal(ended.harError, undefined);
  await assert.rejects(fp.createSession("npm-c", { port: 0, redact: "x" as unknown as string[] }), FaultProxyError, "the daemon checks types");
});

test("explain says what the armed rules would do with a flow, and counts nothing", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-explain", { port: 0, document: DOC });
  await getVia(s.port!, "api.example.test", "/v1/status");
  const [flow] = await s.flows();
  const before = await s.summary();
  const explained = await s.explain(flow.id);
  assert.ok(isExplained(explained), ajv.errorsText(isExplained.errors));
  assert.equal(explained.flow, flow.id);
  assert.equal(explained.rules[0].verdict, "passed over: used up (1 of 1)");
  assert.match(explained.result, /^forwarded unchanged/);
  assert.deepEqual(await s.summary(), before);
  await s.arm({ id: "again", match: { path: "/v1/status" }, respond: { status: 500 } });
  assert.equal((await s.explain(flow.id)).result, "handled by again");
  await assert.rejects(s.explain(flow.id + 1), (e: unknown) => e instanceof FaultProxyError && e.status === 404);
  await s.end();
});

test("a share-safe HAR hides ids, and one from a daemon that ignored share is never handed over", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-share", { port: 0, document: DOC });
  await getVia(s.port!, "api.example.test", "/v1/accounts/123456");
  const urls = (h: { log: { entries: unknown[] } }) => (h.log.entries as { request: { url: string } }[]).map((e) => e.request.url);
  assert.deepEqual(urls(await s.har()), ["https://api.example.test/v1/accounts/123456"]);
  assert.deepEqual(urls(await s.har({ share: true })), ["https://api.example.test/v1/accounts/{id}"]);
  await s.end();
  // An older daemon answers the same routes but ignores share: a stand-in that returns an unmarked HAR.
  const full = { log: { entries: [{ request: { url: "https://api.example.test/v1/accounts/123456" } }] } };
  let features: string[] = []; // an older daemon lists none
  const deletes: string[] = [];
  const stub = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.method === "DELETE") deletes.push(req.url ?? "");
    const body = req.url === "/v1/health" ? { features } : req.method === "DELETE" ? { flows: {}, rules: [], expectations: [], har: full } : req.method === "GET" && req.url?.includes("/har") ? full : req.url?.endsWith("/rules") ? { id: "r" } : { name: "old" };
    res.end(JSON.stringify(body));
  });
  await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
  try {
    const old = await FaultProxy.connect({ control: `127.0.0.1:${(stub.address() as AddressInfo).port}`, secret: "x" });
    await assert.rejects(old.createSession("old", { saveRun: true }), /does not support saved runs/);
    const os = await old.session("old");
    await assert.rejects(os.har({ share: true }), /ignored share/);
    await assert.rejects(os.end({ har: true, share: true }), /share-safe/, "refused before ending");
    assert.deepEqual(deletes, [], "the session was never ended");
    // One that claims the feature but still returns an unmarked HAR: ended, but the HAR is not handed over.
    features = ["har_share"];
    const ended = await os.end({ har: true, share: true });
    assert.equal(ended.har, undefined, "the full HAR is not handed over as a shared one");
    assert.match(ended.harError ?? "", /ignored share/);
    // A daemon that gives no arming token: cleanup refuses rather than removing by id alone.
    deletes.length = 0;
    await os.arm({ id: "r", match: { path: "/x" }, block: {} });
    await assert.rejects(os.disarmOwned(), /no arming token/);
    assert.deepEqual(deletes, [], "no unguarded delete");
  } finally {
    stub.close();
  }
});

/** A daemon that says only what `answer` gives, and the changes it was asked for. */
async function stub(answer: (call: string) => [number, unknown] | Promise<[number, unknown]>, features = ["network"]) {
  const calls: string[] = [];
  const server = createServer(async (req, res) => {
    const call = `${req.method} ${req.url!.replace("/v1/sessions/lane", "")}`;
    if (req.method !== "GET") calls.push(call);
    const [status, body] = req.url === "/v1/health" ? [200, { features }] : req.method === "GET" ? [200, { name: "lane" }] : await answer(call);
    res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(body));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const fp = await FaultProxy.connect({ control: `127.0.0.1:${(server.address() as AddressInfo).port}`, secret: "x" });
  return { calls, server, session: await fp.session("lane") };
}

test("tidying up ends the line first, waits for calls under way, and tries every rule", async () => {
  let arm = 0;
  let bad: Record<string, number> = {};
  let busy = false;
  const answers = async (call: string): Promise<[number, unknown]> => {
    const status = Object.entries(bad).find(([what]) => call.includes(what))?.[1];
    if (status) return [status, { detail: `no ${call}`, ...(busy && { busy: 1 }) }];
    if (call === "POST /network") await new Promise((r) => setTimeout(r, 100)); // it waits for its turn
    if (call.startsWith("POST /network")) return [201, { line: "slow", id: 7, left_secs: 9 }];
    if (call.startsWith("DELETE /network")) return [200, { line: "off" }];
    if (call === "POST /rules") await new Promise((r) => setTimeout(r, 50));
    return call === "POST /rules" ? [201, { id: `r${++arm}`, arm }] : call === "DELETE " ? [200, { flows: {}, rules: [], expectations: [] }] : [200, { now: "sure" }];
  };
  const rule = { match: { path: "/x" }, block: {} };
  const { calls, server, session } = await stub(answers);
  try {
    // The test's time ran out: it waits for neither.
    void session.arm(rule);
    void session.network("slow", { forSecs: 9 });
    await session.disarmOwned();
    assert.deepEqual(calls.slice(-2), ["DELETE /network?id=7", "DELETE /rules/r1?arm=1"]);
    assert.equal(await session.networkOff(), undefined, "nothing of ours is on");

    // Whatever fails, the rest is tried, and all of it is told.
    await Promise.all([session.arm(rule), session.arm(rule), session.network("slow")]);
    calls.length = 0;
    bad = { "DELETE /network": 500, "rules/r2": 500 };
    await assert.rejects(session.disarmOwned(), (e: unknown) => e instanceof AggregateError && e.errors.length === 2 && /Still armed: r2$/.test(e.message));
    assert.deepEqual(calls, ["DELETE /network?id=7", "DELETE /rules/r2?arm=2", "DELETE /rules/r3?arm=3"]);
    // What failed is still ours. While a phone has something under way the others would only wait for the same; any other 409 is about one rule.
    await session.arm(rule);
    calls.length = 0;
    bad = { "rules/": 409 };
    await assert.rejects(session.disarmOwned(), (e: unknown) => e instanceof AggregateError && e.errors.length === 2);
    assert.deepEqual(calls, ["DELETE /network?id=7", "DELETE /rules/r2?arm=2", "DELETE /rules/r4?arm=4"]);
    calls.length = 0;
    busy = true;
    await assert.rejects(session.disarmOwned(), (e: unknown) => e instanceof AggregateError && e.errors[0].status === 409 && /Still armed: r2, r4$/.test(e.message));
    assert.deepEqual(calls, ["DELETE /rules/r2?arm=2"], "the line was ended the time before");

    busy = false;
    // Ending goes the same way, also when switching off fails. A session that is gone took its line along.
    bad = { "DELETE /network": 500 };
    await session.network("slow");
    calls.length = 0;
    await session.end();
    assert.deepEqual(calls, ["DELETE /network?id=7", "DELETE "]);
    bad = { "DELETE /network": 404 };
    assert.equal(await session.networkOff(), undefined);
    assert.equal(calls.length, 3);
    await session.networkOff();
    assert.equal(calls.length, 3, "forgotten");
  } finally {
    server.close();
  }
  const older = await stub(answers, []);
  await assert.rejects(older.session.network("lift"), /knows no bad line/);
  assert.deepEqual(older.calls, []);
  older.server.close();
});

test("a phone's bad line ends with the test that switched it on, and nobody else's does", async () => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), "fp-npm-line-")));
  const env = { ...process.env, HOME: home, FAULT_PROXY_HOME: home };
  const udp = createSocket("udp4");
  const port = await new Promise<number>((r) => udp.bind(0, () => r(udp.address().port)));
  await new Promise<void>((r) => udp.close(() => r()));
  assert.equal(spawnSync(BIN, ["wg", "peer", "add", "pixel", "--endpoint", "192.0.2.1"], { env }).status, 0);
  const own = spawn(BIN, ["serve", "--port", "0", "--control-port", "0", "--wireguard", "--wg-port", String(port)], { env });
  const usual = process.env.FAULT_PROXY_CONTROL;
  try {
    const address = await new Promise<string>((ok, fail) => {
      let out = "";
      own.stdout!.on("data", (b: Buffer) => { out += b; const m = out.match(/control\s+(\S+)/); if (m) ok(m[1]); });
      own.on("exit", (code) => fail(new Error(`daemon exited ${code}: ${out}`)));
    });
    const secret = readFileSync(join(home, "control-secret"), "utf8").trim();
    const fp = await FaultProxy.connect({ control: address, secret });
    const mine = await fp.createSession("lane", { wireguardPeer: "pixel" });
    const other = await fp.session("lane");
    assert.equal((await mine.network()).line, "off");

    // Another worker's new session ends the lift, and only they hear of it at once.
    await mine.network("lift");
    await fp.createSession("worker-2");
    assert.deepEqual(mine.warnings, []);
    await mine.disarmOwned();
    assert.match(mine.warnings.join(), /^The lift was cut short, .*a new session, by npm$/);

    // Mine has run out, and somebody else's is on.
    const { id } = await mine.network("slow", { forSecs: 1 });
    for (let i = 0; i < 100 && (await mine.network()).line !== "off"; i++) await new Promise((r) => setTimeout(r, 50));
    const theirs = await other.network("slow", { forSecs: 60 });
    assert.notEqual(theirs.id, id);
    assert.deepEqual([(await mine.networkOff())?.id, (await mine.network()).line], [theirs.id, "slow"]);
    await assert.rejects(mine.network("lift"), (e: unknown) => e instanceof FaultProxyError && e.status === 409 && /already/.test(e.message));
    await mine.disarmOwned();
    assert.equal((await other.networkOff())?.line, "off");

    // In a lane, a test that fails in the middle.
    Object.assign(process.env, { FAULT_PROXY_CONTROL: address, FAULT_PROXY_SECRET: secret, FAULT_PROXY_SESSION: "lane" });
    const annotations: { type: string; description?: string }[] = [];
    const failure = new Error("the test's own");
    await assert.rejects(faultProxyFixtures.faultSession({}, async (s) => {
      await s.arm({ match: { path: "/x" }, respond: { status: 503 } });
      await s.network("lift");
      await fp.createSession("worker-3");
      throw failure;
    }, { testId: "t-line", annotations }), (e: unknown) => e === failure);
    assert.match(annotations.map((a) => a.description).join(), /^The lift was cut short/);
    assert.deepEqual([(await mine.network()).line, (await fp.call<{ rules: unknown[] }>("GET", "/v1/sessions/lane/rules")).rules], ["off", []]);

    await mine.network("slow");
    assert.match((await mine.end()).unchecked ?? "", /bad on purpose/);
  } finally {
    process.env.FAULT_PROXY_CONTROL = usual;
    delete process.env.FAULT_PROXY_SECRET;
    delete process.env.FAULT_PROXY_SESSION;
    own.removeAllListeners("exit");
    own.kill();
  }
});

test("arming a document says what it won't do, a test's own failure outlives a failed end, and a silent daemon is given up on", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("npm-warn", { port: 0, document: DOC });
  const r = await s.armDocument("version: 1\ntargets: [other.example.test]\nrules:\n  - id: w\n    match: { host: other.example.test, path: /x }\n    block: {}\n");
  assert.deepEqual(r.armed, ["w"]);
  for (const bad of [".", "..", "", "a/b"]) await assert.rejects(s.disarm(bad), /not a rule id/, JSON.stringify(bad));
  assert.equal((await fp.call<{ rules: unknown[] }>("GET", "/v1/sessions/npm-warn/rules")).rules.length, 2, "nothing removed");
  assert.ok(r.warnings.some((w) => w.includes("other.example.test")), JSON.stringify(r.warnings));
  await s.end();

  // The test ends its own session, then fails: its error is what the runner sees, not the fixture's failed end.
  await assert.rejects(
    faultProxyFixtures.faultSession({}, async (t) => { await t.end(); throw new Error("the test's own failure"); }, { testId: "t-own" }),
    (e: unknown) => e instanceof AggregateError && (e.errors[0] as Error).message === "the test's own failure" && e.errors[1] instanceof FaultProxyError,
    "both kept, the test's own first",
  );

  // A daemon that answers health, then never answers a wait: given up on, the outcome reported as unknown.
  const stub = createServer((req, res) => {
    if (req.url === "/v1/health") return void res.end("{}");
    // never answers
  });
  await new Promise<void>((r2) => stub.listen(0, "127.0.0.1", r2));
  try {
    const silent = await FaultProxy.connect({ control: `127.0.0.1:${(stub.address() as AddressInfo).port}`, secret: "x" });
    const t = Date.now();
    await assert.rejects(new Session(silent, "x", undefined).wait({ path: "/x" }, { timeoutMs: 0 }), /outcome is unknown/);
    const took = Date.now() - t;
    assert.ok(took >= 9_000 && took < 12_000, `given up at the wait's own limit plus 10 s, not before: ${took} ms`);
  } finally {
    stub.closeAllConnections();
    stub.close();
  }
});

test("a seed JSON cannot carry exactly is refused before it is sent", async () => {
  const fp = await FaultProxy.connect();
  for (const seed of [NaN, -1, 1.5, 2 ** 53]) await assert.rejects(fp.createSession("bad-seed", { seed }), RangeError);
  await (await fp.createSession("largest-seed", { seed: Number.MAX_SAFE_INTEGER })).end();
});

test("every flow stream event matches the contract", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("streamed", { port: 0, document: "version: 1\ntargets: [api.example.test]\nrules:\n  - match: { path: /down }\n    respond: { status: 503 }\n" });
  const reply = await fetch(`http://${process.env.FAULT_PROXY_CONTROL}/v1/sessions/${s.name}/flows/stream`, {
    // A cursor from no log, so the stream opens with a reset.
    headers: { authorization: `Bearer ${readFileSync(join(HOME, "control-secret"), "utf8").trim()}`, "last-event-id": "1" },
  });
  assert.equal(reply.headers.get("content-type"), "text/event-stream");
  await getVia(s.port!, "api.example.test", "/down");
  await s.end();
  const events = (await reply.text()).split("\n\n").filter(Boolean).map((text) => {
    const field = (name: string) => text.split("\n").find((line) => line.startsWith(`${name}: `))?.slice(name.length + 2);
    return { event: field("event"), data: JSON.parse(field("data")!) } as unknown;
  });
  const kinds: string[] = [];
  let rows = 0;
  for (const e of events) {
    assert.ok(isFlowEvent(e), `${JSON.stringify(e)}: ${ajv.errorsText(isFlowEvent.errors)}`);
    kinds.push(e.event);
    if (e.event === "flows") rows += e.data.flows.length;
  }
  assert.deepEqual([kinds[0], kinds.at(-1), rows], ["reset", "end", 1]);
  assert.ok(!isFlowEvent({ event: "flows", data: {} }));
});

test("errors carry the daemon's status and reason", async () => {
  const fp = await FaultProxy.connect();
  await assert.rejects(fp.session("missing"), (e: unknown) => e instanceof FaultProxyError && e.status === 404);
  const s = await fp.session("default");
  await assert.rejects(s.arm({ match: { path: "/a/**/b" }, respond: { status: 503 } }), (e: unknown) => e instanceof FaultProxyError && e.status === 422 && isProblem(e.body) && e.body.status === e.status);
  await assert.rejects(s.wait({ path: "/never" }, { timeoutMs: 100 }), (e: unknown) => e instanceof FaultProxyError && e.status === 408);
});

test("the fixture uses the lane's session when the runner set one, otherwise a per-test session it ends", async () => {
  let seen: Session | undefined;
  process.env.FAULT_PROXY_SESSION = "default";
  await faultProxyFixtures.faultSession({}, async (s) => void (seen = s), { testId: "t-1" });
  assert.equal(seen?.name, "default");
  delete process.env.FAULT_PROXY_SESSION;

  await faultProxyFixtures.faultSession({}, async (s) => void (seen = s), { testId: "t/2" });
  assert.match(seen!.name, /^test-t-2-[0-9a-f]{8}$/);
  assert.ok(seen?.port, "a per-test session gets its own port");
  const names = (await (await FaultProxy.connect()).health()).sessions;
  assert.ok(!names.includes(seen!.name), "ended after the test");

  // The same test twice at once, as with `--repeat-each`, and once more after a run that was killed: a session each.
  const long = { testId: "a-very-long-id-".repeat(9) };
  const both = Promise.withResolvers<void>();
  const got: string[] = [];
  const one = () => faultProxyFixtures.faultSession({}, async (s) => { if (got.push(s.name) === 2) both.resolve(); await both.promise; }, long);
  await Promise.all([one(), one()]);
  assert.notEqual(got[0], got[1]);

  // A lane with its own port: the fixture hands it over with that port, and removes only the test's own rules.
  const fp = await FaultProxy.connect();
  const lane = await fp.createSession("lane-1", { port: 0 });
  await lane.arm({ id: "lane-rule", match: { path: "/keep" }, block: {} });
  process.env.FAULT_PROXY_SESSION = "lane-1";
  for (const testId of ["t-3", "t-3b"]) {
    await faultProxyFixtures.faultSession({}, async (s) => { seen = s; await s.arm({ id: "bills-503", match: { path: "/v2/bills" }, respond: { status: 503 } }); }, { testId });
  }
  delete process.env.FAULT_PROXY_SESSION;
  const left = (await fp.call<{ rules: { id: string }[] }>("GET", "/v1/sessions/lane-1/rules")).rules.map((r) => r.id);
  assert.deepEqual(left, ["lane-rule"], "the same id armed by two tests in a row, each removed after its test; the lane's own rule kept");
  assert.equal(seen?.port, lane.port, "the lane's own port");
  // disarmAll leaves nothing owned: a later disarmOwned can't remove the next owner's rule of the same id.
  const a = await fp.session("lane-1");
  await a.arm({ id: "shared-id", match: { path: "/a" }, block: {} });
  await a.disarmAll();
  const b = await fp.session("lane-1");
  await b.arm({ id: "shared-id", match: { path: "/b" }, block: {} });
  await a.disarmOwned();
  assert.deepEqual((await fp.call<{ rules: { id: string }[] }>("GET", "/v1/sessions/lane-1/rules")).rules.map((r) => r.id), ["shared-id"], "b's rule stays");
  // The other way round: another handle clears the lane and re-arms the id; the first handle's cleanup must not
  // remove the replacement (only its own arming).
  const c = await fp.session("lane-1");
  await c.arm({ id: "relay", match: { path: "/c" }, block: {} });
  const d = await fp.session("lane-1");
  await d.disarmAll();
  await d.arm({ id: "relay", match: { path: "/d" }, block: {} });
  await c.disarmOwned();
  assert.ok((await fp.call<{ rules: { id: string }[] }>("GET", "/v1/sessions/lane-1/rules")).rules.some((r) => r.id === "relay"), "d's re-armed rule stays");
  // A test that rejects with undefined still fails.
  await assert.rejects(faultProxyFixtures.faultSession({}, async () => { throw undefined; }, { testId: "t-undef" }), (e: unknown) => e === undefined);
  assert.equal(seen?.proxy, lane.proxy);
  await lane.end();

  // An expectation the test didn't meet fails it at the end.
  await assert.rejects(
    faultProxyFixtures.faultSession({}, async (s) => s.expect([{ name: "bills twice", match: { path: "/v2/bills" }, count: 2 }]), { testId: "t-4" }),
    /unmet expectations: bills twice \(seen 0\)/,
  );
});

test("the list, the session, its rules and a mark match their schemas", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("details", { port: 0, document: DOC });
  const at = "/v1/sessions/" + s.name;
  const replied: [keyof typeof replies, unknown][] = [
    ["SessionsReply", await fp.call<SessionsReply>("GET", "/v1/sessions")],
    ["SessionReply", await fp.call<SessionReply>("GET", at)],
    ["RulesReply", await fp.call<RulesReply>("GET", at + "/rules")],
    ["MarkReply", await fp.call<MarkReply>("POST", at + "/mark")],
  ];
  for (const [name, reply] of replied) assert.ok(ajv.validate(replies[name], reply), `${name}: ${ajv.errorsText()}`);
  // A rule with nothing withheld goes back as it came: that is what "arm again" does.
  const { rules: [{ id, rule, withheld }] } = await fp.call<RulesReply>("GET", at + "/rules");
  assert.deepEqual(withheld, []);
  await s.disarm(id);
  await s.arm(rule!);
  assert.deepEqual((await fp.call<RulesReply>("GET", at + "/rules")).rules[0].rule, rule);
  await s.end();
});

test("an empty FAULT_PROXY_HOME is none, as for the program", async () => {
  const home = mkdtempSync(join(tmpdir(), "fp-npm-usual-"));
  mkdirSync(join(home, ".config/fault-proxy"), { recursive: true });
  writeFileSync(join(home, ".config/fault-proxy/control-secret"), readFileSync(join(HOME, "control-secret")));
  const was = process.env.HOME;
  try {
    Object.assign(process.env, { HOME: home, FAULT_PROXY_HOME: "" });
    await (await FaultProxy.connect()).call("GET", "/v1/sessions");
  } finally {
    Object.assign(process.env, { HOME: was, FAULT_PROXY_HOME: HOME });
  }
});

const runs = join(HOME, "runs");

test("saved runs require opt-in, the original id and explicit end", async () => {
  const fp = await FaultProxy.connect();
  const plain = await fp.createSession("ordinary");
  await plain.reset();
  assert.equal((await plain.end()).run, undefined);
  await assert.rejects(fp.createSession("default", { saveRun: true }));
  const raw = await fp.call("POST", "/v1/sessions", { name: "raw", save_run: true });
  assert.ok(ajv.validate(replies.SessionCreated, raw), ajv.errorsText());
  assert.equal((await fp.call("DELETE", "/v1/sessions/raw?run_id=" + raw.run_id)).run.state, "saved");
  await fp.call("DELETE", "/v1/runs/" + raw.run_id);
  const s = await fp.createSession("recording", { saveRun: true });
  assert.match(s.runId!, /^[a-f0-9]{32}$/);
  assert.equal((await fp.call("GET", "/v1/sessions/recording")).run_id, s.runId);
  await assert.rejects(s.reset(), (e: FaultProxyError) => e.status === 409);
  await assert.rejects(fp.call("DELETE", "/v1/sessions/recording"), (e: FaultProxyError) => e.status === 409);
  await assert.rejects(fp.call("DELETE", "/v1/sessions/recording?run_id=" + s.runId + "&run_id=" + s.runId), (e: FaultProxyError) => e.status === 400);
  const ended = await s.end();
  assert.ok(ajv.validate(replies.SessionEnded, ended), ajv.errorsText());
  assert.equal(ended.run?.verdict, null);
  assert.equal(ended.run?.state, "saved");
  await assert.rejects(s.end(), (e: FaultProxyError) => e.status === 404);
  const replacement = await fp.createSession(s.name, { saveRun: true });
  await assert.rejects(s.end(), (e: FaultProxyError) => e.status === 409);
  await replacement.expect([{ name: "missing", match: { path: "/" }, count: 1 }]);
  const failed = await replacement.end();
  assert.equal(failed.run?.verdict, "fail");
  assert.equal(failed.expectations[0].passed, false);
  for (const id of [s.runId, replacement.runId]) await fp.call("DELETE", "/v1/runs/" + id);
});

test("saved evidence separates authored patterns from traffic and distinguishes re-arming", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("canary", { saveRun: true, label: "Retry build 1", captureBodies: true, port: 0,
    document: DOC.replace("down", "canary").replace("api.example.test", "canary.example.test").replace("/v1/status", "/canary") });
  await s.expect([{ name: "canary", match: { path: "/canary" }, count: 1 }]);
  await s.expect([{ name: "window", count: { min: 0, max: 1 }, within_ms: 5000, body_keys: ["hidden"],
    match: { host: "example.test", path_regex: "^/orders", method: ["GET", "HEAD"], headers: { hidden: "hidden" }, query: { hidden: "hidden" } } }]);
  await s.mark();
  assert.equal(await getVia(s.port!, "canary.example.test", "/canary?hidden"), "HTTP/1.1 503 Service Unavailable");
  await s.disarm("canary");
  await s.arm({ id: "canary", match: { path: "/canary" }, respond: { status: 200, body: { value: "hidden" } } });
  const ended = await s.end({ har: true });
  assert.equal(ended.run?.verdict, "pass");
  const path = "/v1/runs/" + s.runId;
  await assert.rejects(fp.call("DELETE", path + "%2fother"), (e: FaultProxyError) => e.status === 400);
  const run = await fp.call("GET", path);
  assert.ok(ajv.validate(replies.SavedRun, run), ajv.errorsText());
  assert.equal(run.rules.length, 2);
  assert.equal(run.header.label, "Retry build 1");
  assert.equal(run.header.daemon_version, (await fp.health()).version);
  assert.ok(run.header.started_ms > 0 && run.header.started_ms <= run.header.saved_ms);
  assert.equal(run.rules[0].disarmed, false);
  assert.equal(run.rules[1].hits, 1);
  assert.equal(run.rules[1].id, "canary");
  assert.equal(run.flows[0].rule, 2);
  assert.equal(run.flows[0].host, "h1.invalid");
  assert.equal(run.flows[0].path, "/p1");
  assert.equal(run.marks, undefined);
  assert.equal(run.har, undefined);
  assert.deepEqual(ended.har?.log.entries.map(e => (e as { response: { status: number } }).response.status), [503]);
  assert.equal(run.checks[0].name, "canary");
  assert.equal(run.checks[0].expected, 1);
  assert.equal(run.checks[0].match.path, "/canary");
  assert.equal(run.checks[0].passed, true);
  assert.deepEqual(run.checks[1], { name: "window", count: 0, passed: true, expected: { min: 0, max: 1 }, within_ms: 5000,
    match: { host: "example.test", path: null, path_regex: "^/orders", methods: ["GET", "HEAD"], headers: true, query: true, body: true } });
  const list = await fp.call("GET", "/v1/runs");
  assert.ok(ajv.validate(replies.RunsReply, list), ajv.errorsText());
  assert.equal(list.runs[0].id, s.runId);
  assert.deepEqual(readdirSync(runs), [s.runId + ".json"]);
  const file = join(runs, s.runId + ".json");
  assert.equal(statSync(runs).mode & 0o777, 0o700);
  assert.equal(statSync(file).mode & 0o777, 0o600);
  const text = readFileSync(file, "utf8");
  assert.doesNotMatch(text, /hidden|canary\.example/);
  assert.deepEqual(JSON.parse(text), run);
  assert.ok(ajv.validate(replies.DeletedRun, await fp.call("DELETE", path)));
  await assert.rejects(fp.call("GET", path), (e: FaultProxyError) => e.status === 404);
  assert.deepEqual(readdirSync(runs), []);
});

test("a flow's answer is changed for the app's next request, once", async () => {
  const api = createServer((_, res) => res.end("{}")).listen(0, "127.0.0.1");
  await new Promise((ok) => api.once("listening", ok));
  try {
    const to = `http://127.0.0.1:${(api.address() as AddressInfo).port}`;
    const fp = await FaultProxy.connect();
    const s = await fp.createSession("changing", { port: 0, document: `version: 1\ntargets: [api.example.test]\nrules:\n  - { id: dev, match: { path: /real }, forward: { to: "${to}" } }\n  - { id: own, match: { path: /own }, respond: { status: 503 } }\n` });
    const first = await s.captureBodies(true);
    const second = await s.captureBodies(true);
    assert.ok(first && second && first !== second);
    await s.captureBodies(false, first);
    assert.equal((await fp.call("GET", "/v1/sessions/changing")).capture_bodies, true, "the second still wants them");
    assert.ok(ajv.validate(replies.CaptureReply, await fp.call("POST", "/v1/sessions/changing/capture", { on: true })), ajv.errorsText());
    assert.equal((await fp.call("GET", "/v1/sessions/changing")).capture_bodies, true);
    for (const path of ["/real", "/own"]) await getVia(s.port!, "api.example.test", path);
    const made = await s.changeAnswer(1, { status: 500 });
    assert.ok(ajv.validate(replies.ChangeReply, made), ajv.errorsText());
    assert.equal(made.how, "next_answer");
    assert.equal(await getVia(s.port!, "api.example.test", "/real"), "HTTP/1.1 500 Internal Server Error");
    assert.equal(await getVia(s.port!, "api.example.test", "/real"), "HTTP/1.1 200 OK");
    assert.equal((await s.changeAnswer(1, { status: 404, arm: false })).id, undefined);
    const named = await s.changeAnswer(1, { status: 500, id: "ann-1" });
    assert.ok(ajv.validate(replies.ChangeReply, named), ajv.errorsText());
    assert.equal(named.id, "ann-1");
    await assert.rejects(s.changeAnswer(1, { status: 404 }), (e: FaultProxyError) => e.status === 409 && e.message.includes("ann-1"));
    assert.equal((await s.changeAnswer(1, { status: 404, id: "ann-1" })).replaced, "ann-1");
    await assert.rejects(s.changeAnswer(2, { status: 500 }), /the API didn't give this answer/);
    await s.end();
  } finally {
    api.close();
  }
});

test("one word makes a payment or a login fail, until it is disarmed", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("failing", { port: 0, document: "version: 1\ntargets: [api.example.test]\nrules:\n  - { match: { path: /** }, respond: { status: 204 } }\n" });
  const ask = (path: string) => getVia(s.port!, "api.example.test", path);
  assert.equal(await ask("/v1/me"), "HTTP/1.1 204 No Content");
  const made = await s.fail("login");
  assert.ok(ajv.validate(replies.FailReply, made), ajv.errorsText());
  assert.match(made.note, /^Every request to api\.example\.test gets a 401 from zesty-fault-proxy\./);
  for (let i = 0; i < 2; i++) assert.equal(await ask("/v1/me"), "HTTP/1.1 401 Unauthorized");
  assert.equal((await s.waitForFlow({ rule: made.id, outcome: made.outcome }, { count: 2, timeoutMs: 2000 })).length, 2);
  await s.disarm(made.id!);
  assert.equal(await ask("/v1/me"), "HTTP/1.1 204 No Content");
  await s.fail("error", { method: "GET", path: "/v1/bills", status: 503 });
  assert.deepEqual([await ask("/v1/bills"), await ask("/v1/bills")], ["HTTP/1.1 503 Service Unavailable", "HTTP/1.1 204 No Content"]);
  const seen = await s.fail("payment", { path: "/v1/payments", arm: false });
  assert.ok(ajv.validate(replies.FailReply, seen), ajv.errorsText());
  assert.deepEqual([seen.id, seen.until_undone], [undefined, true]);
  await assert.rejects(s.fail("payment"), (e: FaultProxyError) => e.status === 422 && e.message.includes("which path?"));
  await s.end();
});

test("verify is no pass without an expectation, also from an older daemon", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("verdict");
  const none = await s.verify();
  assert.ok(ajv.validate(replies.VerifyReply, none), ajv.errorsText());
  assert.deepEqual(none, { passed: null, expectations: [], requests: 0 });
  await s.expect([{ name: "never paid", match: { path: "/pay" }, count: 0 }]);
  assert.deepEqual(await s.verify(), { passed: true, expectations: [{ name: "never paid", count: 0, wanted: 0, passed: true }], requests: 0 });
  const ended = await s.end();
  assert.deepEqual([ended.passed, ended.requests], [true, 0]);
  const old = new Session({ call: async () => ({ passed: true, expectations: [] }) } as unknown as FaultProxy, "old", undefined);
  assert.equal((await old.verify()).passed, null);
});

test("a rule that will never be served says so, on the session it was armed in", async () => {
  const fp = await FaultProxy.connect();
  const s = await fp.createSession("warned", { document: "version: 1\ntargets: [api.example.com]\n" });
  assert.deepEqual(s.warnings, []);
  await s.arm({ id: "fine", match: { path: "/x" }, respond: { status: 503 } });
  assert.deepEqual(s.warnings, []);
  await s.arm({ id: "never", match: { host: "other.example.com", path: "/x" }, respond: { status: 503 } });
  assert.equal(s.warnings.length, 1);
  assert.match(s.warnings[0], /never.*other\.example\.com/);
  await s.end();
});

test("a number that loses its last zero is said, for a session and for a document armed later", async () => {
  const fp = await FaultProxy.connect();
  const yaml = (n: string) => `version: 1\ntargets: [api.example.com]\nrules:\n  - match: { path: /x }\n    respond: { status: 200, body: { version: ${n} } }\n`;
  const s = await fp.createSession("zeros", { document: yaml("1.10") });
  const said = ["line 5: 1.10 is sent as 1.1; for text, put it in quotes"];
  assert.deepEqual(s.warnings, said);
  assert.ok((await s.armDocument(yaml("1.10"))).warnings.includes(said[0]));
  await s.end();
  const plain = await fp.createSession("no-zeros", { document: yaml('"1.10"') });
  assert.deepEqual(plain.warnings, []);
  await plain.end();
});

test("a test whose app sent something that no expectation checks says so in the report, and passes", async () => {
  const run = async (ended: object, own?: Error) => {
    const stub = createServer((req, res) => void res.end(JSON.stringify(req.method === "DELETE" ? { ended: "x", expectations: [], passed: null, ...ended } : { port: 1, warnings: [] })));
    await new Promise<void>((r) => stub.listen(0, "127.0.0.1", r));
    const before = process.env.FAULT_PROXY_CONTROL;
    process.env.FAULT_PROXY_CONTROL = `127.0.0.1:${(stub.address() as AddressInfo).port}`;
    const annotations: { type: string; description?: string }[] = [];
    try {
      await faultProxyFixtures.faultSession({}, async () => { if (own) throw own; }, { testId: "t", annotations }).catch((e) => assert.equal(e, own));
    } finally {
      process.env.FAULT_PROXY_CONTROL = before;
      stub.close();
    }
    return annotations;
  };
  const unchecked = "The app sent messages over 1 allowed WebSocket, and no expectation checks those.";
  assert.deepEqual(await run({ unchecked }), [{ type: "zesty-fault-proxy", description: unchecked }]);
  assert.deepEqual(await run({ unchecked }, new Error("the test's own")), [{ type: "zesty-fault-proxy", description: unchecked }]);
  assert.deepEqual(await run({}), []);
});
