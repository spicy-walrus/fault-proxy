// What goes to npm: dist/, built here and used as an installed package.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const here = join(import.meta.dirname, "..");
const read = (...path: string[]) => readFileSync(join(here, ...path), "utf8");

test("the package has the daemon's version", () => {
  const daemon = /^version = "(.*)"$/m.exec(read("..", "..", "Cargo.toml"))?.[1];
  const lock = JSON.parse(read("package-lock.json"));
  assert.deepEqual([JSON.parse(read("package.json")).version, lock.version, lock.packages[""].version], [daemon, daemon, daemon],
    `in adapters/npm, run: npm version ${daemon} --no-git-tag-version`);
});

test("the built package holds only what is needed, and works once installed", () => {
  execFileSync("node", [join(here, "build.mjs")], { stdio: "inherit" });
  const dir = mkdtempSync(join(tmpdir(), "fp-package-"));
  try {
    const npm = (...args: string[]) => execFileSync("npm", args, { cwd: dir, encoding: "utf8" });
    // npm 12 names each package in its reply, earlier ones list them.
    const [packed] = Object.values(JSON.parse(npm("pack", join(here, "dist"), "--json"))) as { filename: string; files: { path: string }[] }[];
    assert.deepEqual(packed.files.map((f) => f.path).sort(), ["LICENSE-APACHE", "LICENSE-MIT", "README.md", "contract.d.ts", "contract.js", "index.d.ts", "index.js", "package.json"]);
    writeFileSync(join(dir, "package.json"), "{}");
    npm("install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "./" + packed.filename);
    const names = execFileSync("node", ["--input-type=module", "-e", 'console.log(Object.keys(await import("@spicy-walrus/fault-proxy")).sort().join())'], { cwd: dir, encoding: "utf8" });
    assert.equal(names.trim(), "FaultProxy,FaultProxyError,Session,faultProxyFixtures");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
