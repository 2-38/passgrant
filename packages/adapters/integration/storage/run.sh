#!/usr/bin/env bash
# Run after building core and adapters. --postgres requires initdb and pg_ctl.
set -euo pipefail
cd "$(dirname "$0")"
app=$(mktemp -d "${TMPDIR:-/tmp}/passgrant-db.XXXXXXXX")
cleanup() {
  local result=$? status=0
  if [[ -f "$app/data/postmaster.pid" ]] && ! pg_ctl -D "$app/data" -m fast -w stop; then
    pg_ctl -D "$app/data" status || status=$?
    # Only status 3 confirms the server is not running.
    if (( status != 3 )); then
      echo "Cannot confirm PostgreSQL shutdown. Preserving $app" >&2
      exit "$(( result == 0 ? 1 : result ))"
    fi
  fi
  rm -rf "$app"
}
trap cleanup EXIT
npm pack ../../../core ../.. --silent --pack-destination "$app"
cp clients.ts "$app/"
cd "$app"
echo '{"private":true,"type":"module"}' > package.json
npm install --ignore-scripts --no-audit --no-fund ./*.tgz typescript@5.9.3 @types/node@22.20.8 \
  @cloudflare/workers-types@4.20260702.1 better-sqlite3@13.2.0 @types/better-sqlite3@9.6.0 \
  @libsql/client@0.18.0 pg@8.23.1 @types/pg@8.23.1 postgres@3.4.11
node_modules/.bin/tsc --strict --module NodeNext --target ES2022 clients.ts
if [[ ${1:-} == --postgres ]]; then
  initdb -D data -U postgres --no-locale --encoding=UTF8 --auth-local=trust --auth-host=reject
  pg_ctl -D data -l "$app/postgres.log" -o "-h '' -k '$app' -p 5432" -w start
fi
node clients.js "$@"
