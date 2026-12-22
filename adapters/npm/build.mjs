// Makes dist/, the folder that goes to npm: JavaScript and types, as Node runs no TypeScript from node_modules. This folder's
// own package.json keeps pointing at src/, so a checkout needs no build.
import { execFileSync } from "node:child_process";
import { copyFileSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
