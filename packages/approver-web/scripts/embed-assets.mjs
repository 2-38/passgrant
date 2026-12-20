#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgDir = resolve(__dirname, "..");
const pubDir = resolve(pkgDir, "public");
const outPath = resolve(pkgDir, "src", "assets.ts");

const files = {
  indexHtml: "index.html",
  kanUiCss: "kan-ui.css",
  approverCss: "approver.css",
  approverJs: "approver.js",
  swJs: "sw.js",
  manifestJson: "manifest.webmanifest",
};

const lines = ["// Auto-generated from public/ by scripts/embed-assets.mjs. Do not edit by hand.\n"];
for (const [key, filename] of Object.entries(files)) {
  const content = readFileSync(resolve(pubDir, filename), "utf-8");
  lines.push(`export const ${key} = ${JSON.stringify(content)};\n`);
}

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, lines.join("\n"), "utf-8");
console.log(`Generated ${outPath}`);
