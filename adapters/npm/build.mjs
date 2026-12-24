// Makes dist/, the folder that goes to npm: JavaScript and types, as Node runs no TypeScript from node_modules. This folder's
// own package.json keeps pointing at src/, so a checkout needs no build. Until 0.8 also dist-old/: the same under the old name.
import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

process.chdir(fileURLToPath(new URL(".", import.meta.url)));
rmSync("dist", { recursive: true, force: true });
const options = ["--strict", "--declaration", "--rewriteRelativeImportExtensions", "--module", "nodenext", "--target", "es2022", "--types", "node", "--rootDir", "src", "--outDir", "dist"];
execFileSync("node_modules/.bin/tsc", [...options, "src/index.ts"], { stdio: "inherit" });
// "private" stays in this folder, so that only dist/ can be published.
const { private: _, scripts, devDependencies, ...published } = JSON.parse(readFileSync("package.json", "utf8"));
writeFileSync("dist/package.json", JSON.stringify({
  ...published,
  engines: { node: ">=22.12" }, // the first where a project without "type": "module" can load it, as Playwright does
  exports: { ".": { types: "./index.d.ts", default: "./index.js" } },
  files: ["*.js", "*.d.ts", "LICENSE-*"],
}, null, 2) + "\n");
copyFileSync("README.md", "dist/README.md");
for (const name of ["LICENSE-MIT", "LICENSE-APACHE"]) copyFileSync(`../../${name}`, `dist/${name}`);

const old = "@spicy-walrus/fault-proxy"; // old name
rmSync("dist-old", { recursive: true, force: true });
cpSync("dist", "dist-old", { recursive: true });
writeFileSync("dist-old/package.json", readFileSync("dist/package.json", "utf8").replace(`"name": "${published.name}"`, `"name": "${old}"`));
writeFileSync("dist-old/README.md", `**This package is called [${published.name}](https://www.npmjs.com/package/${published.name}) now.** The old name gets the same versions until 0.8.\n\n` + readFileSync("README.md", "utf8"));
