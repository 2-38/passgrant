#!/usr/bin/env bash
# Run after building core and adapters.
set -euo pipefail
cd "$(dirname "$0")"
app=$(mktemp -d "${TMPDIR:-/tmp}/passgrant-d1.XXXXXXXX")
trap 'rm -rf "$app"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
app=$(cd "$app" && pwd)
export TMPDIR="$app"

npm pack ../../../core ../.. --ignore-scripts --silent --pack-destination "$app"
cp package.json package-lock.json worker.mjs d1.test.mjs "$app/"

# Reuse the simulated passkey and mandate helpers from the adapter tests.
node --input-type=module - "$app" <<'JS'
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";
const helpers = readFileSync("../../tests/helpers.ts", "utf8");
writeFileSync(process.argv[2] + "/helpers.js", ts.transpileModule(helpers, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
}).outputText);
JS

cd "$app"
npm ci --include=dev --ignore-scripts --no-audit --no-fund
npm install --include=dev --offline --ignore-scripts --no-save --no-audit --no-fund ./*.tgz
timeout --kill-after=5s 90s node --test d1.test.mjs
