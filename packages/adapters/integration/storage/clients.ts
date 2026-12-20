import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import type { D1Database } from "@cloudflare/workers-types";
import { createClient } from "@libsql/client";
import SQLite from "better-sqlite3";
import { Client, Pool } from "pg";
import postgres from "postgres";
import type { StoredCredential } from "@passgrant/core";
import { D1PassgrantStore } from "@passgrant/adapters/d1";
import {
  PostgresPassgrantStore, fromPostgresJs, type PostgresQueryable,
} from "@passgrant/adapters/postgres";
import {
  SqlitePassgrantStore, fromNodeSqlite, fromLibsql, type SqliteDriver,
} from "@passgrant/adapters/sqlite";

// Type check only. No Cloudflare account or binding is required.
export const d1Store = (db: D1Database) => new D1PassgrantStore(db);

async function roundTrip(store: SqlitePassgrantStore | PostgresPassgrantStore, id: string) {
  await store.initSchema();
  const row: StoredCredential = {
    credentialId: id, subject: "O'Brien", rpId: "example.test", alg: -8,
    publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: "fixture" },
    signCount: 0, createdAt: 1700000000,
  };
  await store.saveCredential(row);
  assert.deepEqual(await store.getCredential(id), row);
  await store.updateCredentialSignCount(id, 42, row.createdAt + 1);
  const rows = await store.listCredentialsBySubject(row.subject, row.rpId);
  assert.deepEqual(rows.find(r => r.credentialId === id), {
    ...row, signCount: 42, lastUsedAt: row.createdAt + 1,
  });
  assert.equal(await store.consumeJti(id, 200, 100), true);
  assert.equal(await store.consumeJti(id, 200, 100), false);
  assert.equal((await store.pruneExpired(201)).prunedJtis, 1);
}

async function bindings(driver: SqliteDriver) {
  const args = Object.freeze([null, 42n, new Uint8Array([0, 255])]);
  const row = await driver.get("SELECT ? AS n, ? AS i, hex(?) AS bytes", args);
  assert.deepEqual({ ...row }, { n: null, i: 42, bytes: "00FF" });
}

const node = new DatabaseSync(":memory:");
const better = new SQLite(":memory:");
const libsql = createClient({ url: "file::memory:" });
try {
  await roundTrip(new SqlitePassgrantStore(node), "node");
  await roundTrip(new SqlitePassgrantStore(better), "better");
  await roundTrip(new SqlitePassgrantStore(libsql), "libsql");
  for (const driver of [fromNodeSqlite(node), fromNodeSqlite(better), fromLibsql(libsql)]) {
    await bindings(driver);
    await roundTrip(new SqlitePassgrantStore(driver), "wrapped");
  }
} finally {
  node.close();
  better.close();
  libsql.close();
}

async function checkPostgres(db: PostgresQueryable, id: string) {
  await roundTrip(new PostgresPassgrantStore(db), id);
  const result = await db.query(
    "SELECT jsonb_typeof(public_key_jwk) AS kind FROM passgrant_credentials WHERE credential_id = $1",
    Object.freeze([id]),
  );
  assert.equal(result.rows[0].kind, "object");
}

if (process.argv[2] === "--postgres") {
  const options = { host: process.argv[3] ?? process.cwd(), user: "postgres", database: "postgres", port: 5432 };
  const pool = new Pool(options);
  const client = new Client(options);
  const sql = postgres({ ...options, onnotice: () => {} });
  try {
    await client.connect();
    await checkPostgres(pool, "pg-pool");
    await checkPostgres(client, "pg-client");
    await checkPostgres(fromPostgresJs(sql), "postgres.js");
  } finally {
    await Promise.all([pool.end(), client.end(), sql.end()]);
  }
}
