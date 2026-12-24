import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";

/** What `source` waits for with `void x;`, though `x` is no value of its own there. */
const borrowed = (source: string) => [...source.matchAll(/^\s*void (\w+);/gm)].map(m => m[1]!).filter(name => !new RegExp(`(const|let) ${name} = \\$(derived|state)\\b`).test(source));

// A prop is read through what the window hears of zesty every two seconds, so an effect that waits for one runs as often, though nothing has changed. That once
// silenced the warning that a host isn't read any more.
test("an effect waits for a value of its own, never for a prop", () => {
  assert.deepEqual(borrowed("let { address } = $props();\n$effect(() => {\n  void address;\n});"), ["address"]);
  assert.deepEqual(borrowed("const where = $derived(address);\n$effect(() => {\n  void where;\n});"), []);
  const folder = new URL("../src/", import.meta.url);
  for (const file of readdirSync(folder).filter(f => f.endsWith(".svelte"))) assert.deepEqual(borrowed(readFileSync(new URL(file, folder), "utf8")), [], file);
});
