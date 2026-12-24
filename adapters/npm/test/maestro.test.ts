// The Maestro script, run as Maestro runs it: a file whose `output` outlives it, and an `http` that answers at once.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { test } from "node:test";
import { runInNewContext } from "node:vm";

const SCRIPT = readFileSync(resolve(import.meta.dirname, "../../maestro/fault-proxy.js"), "utf8");

/** A flow against a stand-in for the daemon, which numbers each arming as the real one does. */
function flow() {
  const armed = new Map<string, number>();
  let next = 1;
  const reply = (status: number, body: object) => ({ ok: status < 300, status, body: JSON.stringify(body) });
  const arm = (id: string) => (armed.set(id, next), reply(201, { id, arm: next++, warnings: [] }));
  const request = (url: string, { method, body }: { method: string; body?: string }) => {
    const { pathname, searchParams } = new URL(url);
    const id = decodeURIComponent(pathname.split("/rules/")[1] ?? "");
    if (method === "POST") {
      const wanted = JSON.parse(body!).id;
      return armed.has(wanted) ? reply(409, { detail: "already armed" }) : arm(wanted);
    }
    if (!id) return armed.clear(), reply(200, {});
    const token = searchParams.get("arm");
    if (!armed.has(id) || (token && Number(token) !== armed.get(id))) return reply(404, { detail: `no armed rule ${id}` });
    return armed.delete(id), reply(200, {});
  };
  const output: Record<string, unknown> = {};
  const run = (env: Record<string, string>) =>
    void runInNewContext(SCRIPT, { http: { request }, json: JSON.parse, output, FAULT_PROXY_SECRET: "x", SESSION: "maestro", ...env });
  return { output, run, arm, rule: (id: string) => run({ ACTION: "arm", RULE: JSON.stringify({ id }) }), left: () => [...armed.keys()] };
}

test("cleaning up takes back every rule this flow armed, and nobody else's", () => {
  const f = flow();
  f.arm("theirs");
  f.rule("first");
  f.rule("second");
  f.run({ ACTION: "disarm" });
  assert.deepEqual(f.left(), ["theirs"]);
  f.run({ ACTION: "disarm" }); // nothing is left to take back
  assert.deepEqual(f.left(), ["theirs"]);
});

test("a rule that somebody armed since under the same id stays", () => {
  const f = flow();
  f.rule("shared");
  f.run({ ACTION: "disarm-all" });
  f.arm("shared");
  f.run({ ACTION: "disarm" });
  assert.deepEqual(f.left(), ["shared"]);
});

test("one rule can be taken back by its id, and a refused one never was ours", () => {
  const f = flow();
  f.rule("a");
  f.rule("b");
  f.run({ ACTION: "disarm", RULE_ID: "a" });
  assert.deepEqual(f.left(), ["b"]);
  f.arm("a");
  assert.throws(() => f.rule("a"), /409/);
  assert.equal(f.output.faultRuleId, undefined);
  f.run({ ACTION: "disarm" });
  assert.deepEqual(f.left(), ["a"]);
  assert.throws(() => f.run({ ACTION: "disarm", RULE_ID: ".." }), /not a rule id/);
});

test("a check that passes says what it doesn't check", () => {
  const run = (answer: object) => {
    const output: Record<string, unknown> = { faultUnchecked: "of an earlier step" };
    const log: string[] = [];
    const request = () => ({ ok: true, status: 200, body: JSON.stringify(answer) });
    const go = () => void runInNewContext(SCRIPT, { http: { request }, json: JSON.parse, output, console: { log: (s: string) => log.push(s) }, FAULT_PROXY_SECRET: "x", SESSION: "maestro", ACTION: "verify" });
    return { go, output, log };
  };
  const met = { expectations: [{ name: "no payment", passed: true }], passed: true };
  const told = run({ ...met, unchecked: "The app sent messages." });
  told.go();
  assert.deepEqual([told.output.faultUnchecked, told.log], ["The app sent messages.", ["zesty-fault-proxy: The app sent messages."]]);
  const plain = run(met);
  plain.go();
  assert.deepEqual([plain.output.faultUnchecked, plain.log], [undefined, []]);
  const unmet = run({ ...met, passed: false, unchecked: "The app sent messages." });
  assert.throws(unmet.go, /expectations failed/);
  assert.equal(unmet.log.length, 1);
});
