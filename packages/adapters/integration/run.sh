#!/usr/bin/env bash
# Run after building core and adapters. Install the two tarballs outside the workspace.
set -eu
cd "$(dirname "$0")"
app=$(mktemp -d "${TMPDIR:-/tmp}/passgrant-consumer.XXXXXXXX")
trap 'rm -rf "$app"' EXIT
npm pack ../../core .. --silent --pack-destination "$app"
cp ./*.ts consumer.mjs "$app/"
# Reuse the same synthetic credentials as the adapter unit tests.
node --input-type=module - "$app" <<'JS'
import ts from "typescript";
import { readFileSync, writeFileSync } from "node:fs";
const helpers = readFileSync("../tests/helpers.ts", "utf8");
writeFileSync(process.argv[2] + "/helpers.js", ts.transpileModule(helpers, {
  compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 }
}).outputText);
JS
cd "$app"
echo '{"private":true,"type":"module"}' > package.json
npm install --ignore-scripts --no-audit --no-fund ./*.tgz express@5 fastify@5 @types/express@5 @types/node@22 typescript@5
node_modules/.bin/tsc --strict --module NodeNext --target ES2022 ./*.ts
NODE_ENV=test node --test consumer.mjs
