import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { test } from "node:test";
import { DARK, EDITIONS, LIGHT } from "../src/look.ts";

const style = (file: string) => readFileSync(new URL(`../src/${file}`, import.meta.url), "utf8").split("<style>")[1] ?? "";
const files = readdirSync(new URL("../src", import.meta.url)).filter(f => f.endsWith(".svelte"));
const look = readFileSync(new URL("../src/look.css", import.meta.url), "utf8").replace(/\/\*.*?\*\//gs, "");
/** What look.css sets where its selector has one of `at`, a later one over an earlier. */
const set = (...at: string[]) => Object.fromEntries([...look.matchAll(/([^{}]+)\{([^}]*)\}/g)].filter(([, on]) => at.some(a => on!.includes(a))).flatMap(([, , body]) => [...body!.matchAll(/(--[\w-]+|color-scheme): ([^;]+);/g)].map(m => [m[1]!, m[2]!])));
type Values = Record<string, string>;
const LOOKS = [...Object.keys(DARK), ...Object.keys(LIGHT)].flatMap(mood => Object.keys(EDITIONS).map(edition => ({ name: `${mood} ${edition}`, light: mood in LIGHT, values: set("[data-mood],", "[data-mood]\n", "[data-mood] ", `[data-mood="${mood}"]`, `[data-edition="${edition}"]`) as Values })));

const rgb = (hex: string) => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255);
const light = (hex: string) => rgb(hex).map(c => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i]!, 0);
/** As WCAG 2 counts it. */
const contrast = (a: string, b: string) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p) as [number, number]; return (x + 0.05) / (y + 0.05); };
/** The value of `text` in a look: a colour, a variable, or two of them mixed as CSS does it. */
function colour(text: string, of: Values): string {
  const mix = /^color-mix\(in srgb, (.+?) (\d+)%, (.+)\)$/.exec(text);
  if (mix) { const [a, b] = [rgb(colour(mix[1]!, of)), rgb(colour(mix[3]!, of))]; return "#" + a.map((c, i) => Math.round((c * +mix[2]! + b[i]! * (100 - +mix[2]!)) * 2.55).toString(16).padStart(2, "0")).join(""); }
  const name = /^var\((--[\w-]+)\)$/.exec(text)?.[1];
  const value = name ? of[name] : text;
  assert.ok(value, `${text} is no colour of look.css`);
  return name ? colour(value, of) : value;
}

test("a colour has one place, and every other one names it", () => {
  for (const file of files) {
    const rest = style(file).replace(/\/\*.*?\*\//gs, "");
    // A shade is black that lets through what is behind it, in every mood.
    const fixed = rest.replaceAll(/rgb\(0 0 0 \/ [\d.]+\)/g, "").match(/#[0-9a-f]{3,8}\b|\b(?:rgba?|hsla?|hwb|(?:ok)?lab|(?:ok)?lch|color)\(|(?<=[: ])(?:white|black|red|green|blue|yellow|orange|gr[ae]y)\b(?=[ ;])/gi);
    assert.deepEqual(fixed ?? [], [], file);
    for (const [, name] of rest.matchAll(/var\((--[\w-]+)/g)) assert.ok(name! in LOOKS[0]!.values || rest.includes(`${name}:`), `${file} wants ${name}`);
  }
});

test("words, edges and signs are seen on every ground", () => {
  const grounds = ["win", "panel", "side", "sel", "raise"].map(g => `var(--${g})`);
  // Those that are written beside their words.
  const tints = [...new Set(files.flatMap(f => [...style(f).matchAll(/background: (color-mix\(.+?\)\));/g)].map(m => m[1]!)))];
  assert.equal(tints.length, 3, tints.join());
  assert.equal(LOOKS.length, 48);
  for (const { name, light: is, values } of LOOKS) {
    const of = (text: string) => colour(text, values);
    for (const on of [...grounds, ...tints]) {
      for (const word of ["text", "muted", "link"]) assert.ok(contrast(of(`var(--${word})`), of(on)) >= 4.5, `${name}: ${word} on ${on}`);
      for (const sign of ["edge", "danger", "teal"]) assert.ok(contrast(of(`var(--${sign})`), of(on)) >= 3, `${name}: ${sign} on ${on}`);
    }
    for (const [word, on] of [["on", "accent"], ["ink", "brand"], ["ink", "armed"]]) assert.ok(contrast(of(`var(--${word})`), of(`var(--${on})`)) >= 4.5, `${name}: ${word} on ${on}`);
    assert.deepEqual([values["color-scheme"], light(of("var(--win)")) > light(of("var(--text)"))], [is ? "light" : "dark", is], `${name} is what its group says`);
  }
  assert.equal(contrast("#000000", "#ffffff"), 21);
});

test("a word has the colour of words, never that of a sign or the brand", () => {
  for (const file of files) for (const [, at, body] of style(file).matchAll(/\n\s*([^{}\n]+) \{([^}]*)\}/g)) {
    // What is only a shape: signs that stand hidden beside a word, and icons.
    if (!/shape|icon/.test(at!)) assert.doesNotMatch(body!, /(?<![\w-])color: var\(--(edge|brand|teal|danger|armed)\)/, `${file}: ${at}`);
  }
});

test("a field has an edge that is seen", () => {
  for (const file of files) for (const [, at, body] of style(file).matchAll(/\n\s*([^{}\n]*(?:input|textarea)[^{}\n]*) \{([^}]*)\}/g)) assert.doesNotMatch(body!, /border: 1px solid var\(--line\)/, `${file}: ${at}`);
});

test("every mood and edition that can be chosen is there, and no other", () => {
  const there = (what: string) => [...look.matchAll(new RegExp(`\\[data-${what}="(\\w+)"\\] \\{`, "g"))].map(m => m[1]!).sort();
  assert.deepEqual([there("mood"), there("edition")], [[...Object.keys(DARK), ...Object.keys(LIGHT)].sort(), Object.keys(EDITIONS).sort()]);
  const all = readFileSync(new URL("../../../docs/design/desktop-app.md", import.meta.url), "utf8").toLowerCase();
  for (const name of [...Object.values(DARK), ...Object.values(LIGHT), ...Object.values(EDITIONS)]) assert.ok(all.includes(`| ${name.toLowerCase()} |`), name);
});
