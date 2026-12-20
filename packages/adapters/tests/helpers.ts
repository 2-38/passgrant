import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import {
  type AgentKeyPair,
  type CoseAlgorithm,
  type MandateChain,
  type PassgrantStore,
  type PublicJwk,
  type RootMandateEnvelope,
  type StoredCredential,
  type WebAuthnAssertionPayload,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeMandateDigest,
  concatBytes,
  createRootMandatePayload,
  generateAgentKeyPair,
  p1363ToDer,
  sha256,
  toArrayBuffer,
  utf8ToBytes,
} from "@passgrant/core";
import type { D1Database, D1PreparedStatement, D1Result } from "../src/d1/index.js";
import type { PostgresQueryResult, PostgresQueryable } from "../src/postgres/index.js";

export interface SimulatedPasskey {
  credentialId: string;
  alg: CoseAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyJwk: PublicJwk;
  signCount: number;
}

export async function createSimulatedPasskey(
  alg: CoseAlgorithm = -7,
  credentialId = `cred_${alg === -7 ? "es256" : "eddsa"}_${Math.random().toString(36).slice(2, 8)}`,
): Promise<SimulatedPasskey> {
  if (alg === -7) {
    const pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return {
      credentialId,
      alg: -7,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! },
      signCount: 0,
    };
  }
  const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    credentialId,
    alg: -8,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: jwk.x! },
    signCount: 0,
  };
}

export function toStoredCredential(
  passkey: SimulatedPasskey,
  subject: string,
  rpId: string,
  createdAt = Math.floor(Date.now() / 1000),
): StoredCredential {
  return {
    credentialId: passkey.credentialId,
    subject,
    rpId,
    alg: passkey.alg,
    publicKeyJwk: passkey.publicKeyJwk,
    signCount: passkey.signCount,
    createdAt,
  };
}

export async function signWebAuthnAssertion(params: {
  passkey: SimulatedPasskey;
  rpId: string;
  origin: string;
  challenge: string;
  flags?: number;
  signCount?: number;
}): Promise<WebAuthnAssertionPayload> {
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({
      type: "webauthn.get",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false,
    }),
  );
  const rpIdHash = await sha256(params.rpId);
  const flags = new Uint8Array([params.flags ?? 0x05]);
  const nextCount = params.signCount ?? ++params.passkey.signCount;
  const counter = new Uint8Array(4);
  new DataView(counter.buffer).setUint32(0, nextCount, false);
  const authenticatorData = concatBytes(rpIdHash, flags, counter);

  const clientDataHash = await sha256(clientDataJSON);
  const signedData = concatBytes(authenticatorData, clientDataHash);

  let sigBytes: Uint8Array;
  if (params.passkey.alg === -7) {
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        params.passkey.privateKey,
        toArrayBuffer(signedData),
      ),
    );
    sigBytes = p1363ToDer(raw);
  } else {
    sigBytes = new Uint8Array(
      await crypto.subtle.sign("Ed25519", params.passkey.privateKey, toArrayBuffer(signedData)),
    );
  }

  return {
    credentialId: params.passkey.credentialId,
    clientDataJSON: base64UrlEncode(clientDataJSON),
    authenticatorData: base64UrlEncode(authenticatorData),
    signature: base64UrlEncode(sigBytes),
  };
}

export async function issueTestRootMandate(params: {
  store: PassgrantStore;
  rpId: string;
  origin: string;
  subject?: string;
  scopes?: string[];
  stepUpScopes?: string[];
  constraints?: Record<string, unknown>;
  maxDepth?: number;
  now?: number;
  ttlSeconds?: number;
}): Promise<{
  passkey: SimulatedPasskey;
  agentKeyPair: AgentKeyPair;
  rootMandate: RootMandateEnvelope;
  chain: MandateChain;
  subject: string;
}> {
  const subject = params.subject ?? "sub_alice_01";
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const passkey = await createSimulatedPasskey(-7);
  await params.store.saveCredential(toStoredCredential(passkey, subject, params.rpId, now));

  const agentKeyPair = await generateAgentKeyPair("Ed25519");
  const payload = createRootMandatePayload({
    subject,
    rpId: params.rpId,
    agentJkt: agentKeyPair.jkt,
    scopes: params.scopes ?? ["repo:read"],
    stepUpScopes: params.stepUpScopes ?? ["deployments:prod"],
    constraints: params.constraints ?? {},
    maxDepth: params.maxDepth ?? 2,
    issuedAt: now,
    expiresAt: now + (params.ttlSeconds ?? 3600),
  });

  const digest = await computeMandateDigest(payload);
  const assertion = await signWebAuthnAssertion({
    passkey,
    rpId: params.rpId,
    origin: params.origin,
    challenge: digest,
  });

  const rootMandate = buildRootMandateEnvelope({
    payload,
    agentPublicKey: agentKeyPair.publicJwk,
    assertion,
  });
  await params.store.saveMandate(rootMandate);

  return {
    passkey,
    agentKeyPair,
    rootMandate,
    chain: [rootMandate],
    subject,
  };
}

function toSqlParams(values: readonly unknown[]): SQLInputValue[] {
  return values.map((v) => {
    if (v === undefined || v === null) return null;
    if (typeof v === "string" || typeof v === "number" || typeof v === "bigint") return v;
    if (v instanceof Uint8Array) return v;
    return String(v);
  });
}

/**
 * Cloudflare D1Database test harness backed by real Node 22 `node:sqlite` (`DatabaseSync`).
 * Schedules every query across a microtask boundary so `Promise.all` concurrent race tests
 * realistically interleave callers against SQLite's atomic statement execution.
 */
export function createSqliteD1Harness(): {
  db: D1Database;
  rawDb: DatabaseSync;
  queries: Array<{ sql: string; params: unknown[] }>;
} {
  const rawDb = new DatabaseSync(":memory:");
  const queries: Array<{ sql: string; params: unknown[] }> = [];

  class SqliteD1Statement implements D1PreparedStatement {
    private readonly sql: string;
    private readonly boundValues: unknown[];

    constructor(sql: string, boundValues: unknown[] = []) {
      this.sql = sql;
      this.boundValues = boundValues;
    }

    bind(...values: unknown[]): D1PreparedStatement {
      return new SqliteD1Statement(this.sql, values);
    }

    async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
      await Promise.resolve();
      queries.push({ sql: this.sql, params: [...this.boundValues] });
      const row = rawDb.prepare(this.sql).get(...toSqlParams(this.boundValues)) as
        | Record<string, unknown>
        | undefined;
      if (!row) return null;
      if (colName !== undefined) {
        return (row[colName] as T | undefined) ?? null;
      }
      return { ...row } as T;
    }

    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      await Promise.resolve();
      queries.push({ sql: this.sql, params: [...this.boundValues] });
      const rows = rawDb
        .prepare(this.sql)
        .all(...toSqlParams(this.boundValues))
        .map((r) => ({ ...(r as Record<string, unknown>) }) as T);
      return {
        results: rows,
        success: true,
        meta: { changes: 0, rows_read: rows.length },
      };
    }

    async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      await Promise.resolve();
      queries.push({ sql: this.sql, params: [...this.boundValues] });
      const res = rawDb.prepare(this.sql).run(...toSqlParams(this.boundValues));
      return {
        results: [],
        success: true,
        meta: { changes: Number(res.changes ?? 0) },
      };
    }

    executeSync<T = Record<string, unknown>>(): D1Result<T> {
      queries.push({ sql: this.sql, params: [...this.boundValues] });
      const trimmed = this.sql.trim().toUpperCase();
      if (trimmed.startsWith("SELECT") || trimmed.includes("RETURNING")) {
        const rows = rawDb
          .prepare(this.sql)
          .all(...toSqlParams(this.boundValues))
          .map((r) => ({ ...(r as Record<string, unknown>) }) as T);
        return {
          results: rows,
          success: true,
          meta: { changes: rows.length },
        };
      }
      const res = rawDb.prepare(this.sql).run(...toSqlParams(this.boundValues));
      return {
        results: [],
        success: true,
        meta: { changes: Number(res.changes ?? 0) },
      };
    }
  }

  const db: D1Database = {
    prepare(query: string): D1PreparedStatement {
      return new SqliteD1Statement(query);
    },
    async batch<T = Record<string, unknown>>(
      statements: D1PreparedStatement[],
    ): Promise<D1Result<T>[]> {
      await Promise.resolve();
      const results: D1Result<T>[] = [];
      rawDb.exec("BEGIN");
      try {
        for (const stmt of statements) {
          results.push((stmt as SqliteD1Statement).executeSync<T>());
        }
        rawDb.exec("COMMIT");
      } catch (err) {
        rawDb.exec("ROLLBACK");
        throw err;
      }
      return results;
    },
    async exec(query: string): Promise<unknown> {
      await Promise.resolve();
      rawDb.exec(query);
      return { count: 1 };
    },
  };

  return { db, rawDb, queries };
}

/**
 * PostgreSQL query harness that:
 * 1. Records every query + parameter array so tests can assert `$1..$n` parameter binding and PostgreSQL types.
 * 2. Translates PostgreSQL DDL/DML (`TIMESTAMPTZ`, `JSONB`, `to_timestamp($n)`, `$n::text::jsonb`, `$1..$n`)
 *    into real `node:sqlite` execution, returning `Date` objects for `TIMESTAMPTZ` and parsed JS objects
 *    for `JSONB` columns just like `pg` / `postgres.js` / Neon!
 */
export function createMockPostgresHarness(): {
  client: PostgresQueryable;
  rawDb: DatabaseSync;
  recorded: Array<{ text: string; values: readonly unknown[] }>;
} {
  const rawDb = new DatabaseSync(":memory:");
  const recorded: Array<{ text: string; values: readonly unknown[] }> = [];

  const TIMESTAMP_COLS = new Set([
    "created_at",
    "last_used_at",
    "issued_at",
    "expires_at",
    "revoked_at",
    "decided_at",
    "consumed_at",
  ]);
  const JSONB_COLS = new Set([
    "public_key_jwk",
    "scopes_json",
    "step_up_scopes_json",
    "constraints_json",
    "envelope_json",
    "summary_json",
  ]);

  function translatePgSqlToSqlite(text: string, values: readonly unknown[]): {
    sql: string;
    params: SQLInputValue[];
  } {
    let sql = text
      .replace(/to_timestamp\(\$(\d+)\)/gi, "$$$1")
      .replace(/\$(\d+)::text::jsonb/gi, "$$$1")
      .replace(/\bTIMESTAMPTZ\b/gi, "INTEGER")
      .replace(/\bJSONB\b/gi, "TEXT")
      .replace(/\bBIGINT\b/gi, "INTEGER");

    const params: SQLInputValue[] = [];
    sql = sql.replace(/\$(\d+)/g, (_m, idxStr: string) => {
      const idx = Number(idxStr) - 1;
      const val = values[idx];
      if (val === undefined || val === null) {
        params.push(null);
      } else if (
        typeof val === "string" ||
        typeof val === "number" ||
        typeof val === "bigint" ||
        val instanceof Uint8Array
      ) {
        params.push(val);
      } else {
        params.push(String(val));
      }
      return "?";
    });

    return { sql, params };
  }

  function hydratePgRow(row: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(row)) {
      if (v === null || v === undefined) {
        out[k] = null;
      } else if (TIMESTAMP_COLS.has(k) && typeof v === "number") {
        // Simulate `pg` driver converting TIMESTAMPTZ into JS Date
        out[k] = new Date(v * 1000);
      } else if (JSONB_COLS.has(k) && typeof v === "string") {
        // Simulate `pg` / `postgres.js` auto-parsing JSONB into JS objects
        out[k] = JSON.parse(v);
      } else {
        out[k] = v;
      }
    }
    return out;
  }

  const client: PostgresQueryable = {
    async query<T = Record<string, unknown>>(
      text: string,
      values: readonly unknown[] = [],
    ): Promise<PostgresQueryResult<T>> {
      await Promise.resolve();
      recorded.push({ text, values: [...values] });

      // Validate placeholder indexing integrity ($1..$k strictly within values.length)
      const placeholders = [...text.matchAll(/\$(\d+)/g)].map((m) => Number(m[1]));
      for (const idx of placeholders) {
        if (idx < 1 || idx > values.length) {
          throw new Error(
            `PostgreSQL parameter placeholder $${idx} out of bounds for ${values.length} values`,
          );
        }
      }

      const { sql, params } = translatePgSqlToSqlite(text, values);
      const upper = sql.trim().toUpperCase();

      if (upper.startsWith("SELECT") || upper.includes("RETURNING")) {
        const rows = rawDb
          .prepare(sql)
          .all(...params)
          .map((r) => hydratePgRow(r as Record<string, unknown>) as T);
        return { rows, rowCount: rows.length };
      }

      const res = rawDb.prepare(sql).run(...params);
      return { rows: [], rowCount: Number(res.changes ?? 0) };
    },
  };

  return { client, rawDb, recorded };
}
