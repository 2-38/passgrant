import {
  type ApprovalProofRecord,
  type ApprovalRecord,
  type MandateEnvelope,
  type PassgrantStore,
  type PushSubscriptionRecord,
  type RootMandateEnvelope,
  type StoredCredential,
  sha256Base64Url,
} from "@passgrant/core";
import {
  type ApprovalProofRow,
  type ApprovalRow,
  type CredentialRow,
  type MandateRow,
  PASSGRANT_SQL_SCHEMA,
  PASSGRANT_SQL_STATEMENTS,
  type PruneExpiredResult,
  type PushSubscriptionRow,
  type RevocationRow,
  mapApprovalProofRow,
  mapApprovalRow,
  mapCredentialRow,
  mapMandateRow,
  mapPushSubscriptionRow,
  mapRevocationRow,
  nowSeconds,
} from "../shared/sql.js";

export const PASSGRANT_SQLITE_SCHEMA = PASSGRANT_SQL_SCHEMA;
export const PASSGRANT_SQLITE_STATEMENTS = PASSGRANT_SQL_STATEMENTS;
export { PASSGRANT_SQL_SCHEMA, PASSGRANT_SQL_STATEMENTS, type PruneExpiredResult };

export type SqlValue = string | number | bigint | Uint8Array | null;

export interface SqliteRunResult {
  changes?: number | bigint;
}

/**
 * Minimal sync-or-async SQLite driver interface.
 * Compatible with Node 22+ `node:sqlite`, `better-sqlite3`, `@libsql/client`, Bun `bun:sqlite`, etc.
 */
export interface SqliteDriver {
  get<T = Record<string, unknown>>(
    sql: string,
    params?: readonly SqlValue[],
  ): T | null | undefined | Promise<T | null | undefined>;
  all<T = Record<string, unknown>>(
    sql: string,
    params?: readonly SqlValue[],
  ): T[] | Promise<T[]>;
  run(
    sql: string,
    params?: readonly SqlValue[],
  ): SqliteRunResult | void | Promise<SqliteRunResult | void>;
  exec?(sql: string): void | Promise<void>;
}

/**
 * Duck-typed Node 22+ `node:sqlite` (`DatabaseSync`) or `better-sqlite3` (`Database`).
 */
interface Statement<Params extends unknown[]> {
  get(...params: Params): unknown;
  all(...params: Params): unknown[];
  run(...params: Params): { changes?: number | bigint } | void;
}

export interface NodeSqliteStatementLike extends Statement<SqlValue[]> {}

export interface NodeSqliteDatabaseLike {
  prepare(sql: string): NodeSqliteStatementLike;
  exec?(sql: string): void;
}

// better-sqlite3 infers a union of positional and named statements unless
// prepare preserves its conditional return type. We only use positional binds.
interface BetterSqliteDatabaseLike {
  prepare<P extends SqlValue[] | Record<string, SqlValue> = SqlValue[]>(
    sql: string,
  ): P extends unknown[] ? Statement<P> : Statement<[P]>;
  exec(sql: string): void;
}

type SyncDatabase = NodeSqliteDatabaseLike | BetterSqliteDatabaseLike;

/**
 * Duck-typed `@libsql/client` (`Client`) interface.
 */
export interface LibsqlResultLike {
  rows: Array<Record<string, unknown>>;
  rowsAffected?: number;
}

export interface LibsqlClientLike {
  execute(stmt: { sql: string; args?: readonly SqlValue[] }): Promise<LibsqlResultLike>;
}

// Accept both the original readonly client and libsql's mutable argument arrays.
interface LibsqlExecutor {
  execute(stmt: { sql: string; args: SqlValue[] }): Promise<LibsqlResultLike>;
}

export type SqliteDriverInput = SqliteDriver | SyncDatabase | LibsqlExecutor;

/**
 * Wraps a Node 22+ `node:sqlite` `DatabaseSync` or `better-sqlite3` `Database` into a `SqliteDriver`.
 */
export function fromNodeSqlite(db: SyncDatabase): SqliteDriver {
  return {
    get<T = Record<string, unknown>>(sql: string, params: readonly SqlValue[] = []): T | null {
      const row = db.prepare(sql).get(...params) as T | undefined;
      return row ?? null;
    },
    all<T = Record<string, unknown>>(sql: string, params: readonly SqlValue[] = []): T[] {
      return db.prepare(sql).all(...params) as T[];
    },
    run(sql: string, params: readonly SqlValue[] = []): SqliteRunResult {
      const res = db.prepare(sql).run(...params);
      return { changes: res?.changes ?? 0 };
    },
    exec(sql: string): void {
      if (db.exec) {
        db.exec(sql);
      } else {
        db.prepare(sql).run();
      }
    },
  };
}

/**
 * Wraps a `@libsql/client` (`createClient(...)`) instance into a `SqliteDriver`.
 */
export function fromLibsql(client: LibsqlExecutor): SqliteDriver {
  return {
    async get<T = Record<string, unknown>>(
      sql: string,
      params: readonly SqlValue[] = [],
    ): Promise<T | null> {
      const res = await client.execute({ sql, args: [...params] });
      return (res.rows[0] as T | undefined) ?? null;
    },
    async all<T = Record<string, unknown>>(
      sql: string,
      params: readonly SqlValue[] = [],
    ): Promise<T[]> {
      const res = await client.execute({ sql, args: [...params] });
      return res.rows as T[];
    },
    async run(sql: string, params: readonly SqlValue[] = []): Promise<SqliteRunResult> {
      const res = await client.execute({ sql, args: [...params] });
      return { changes: res.rowsAffected ?? 0 };
    },
  };
}

export function toSqliteDriver(input: SqliteDriverInput): SqliteDriver {
  if ("get" in input && "all" in input && "run" in input) {
    return input;
  }
  if ("prepare" in input && typeof input.prepare === "function") {
    return fromNodeSqlite(input);
  }
  if ("execute" in input && typeof input.execute === "function") {
    return fromLibsql(input);
  }
  throw new TypeError(
    "Unsupported SQLite driver: expected a SqliteDriver, node:sqlite/better-sqlite3 Database, or libsql Client",
  );
}

export interface SqlitePassgrantStoreOptions {
  /** Optional clock override returning Unix timestamp in seconds. */
  now?: () => number;
}

/**
 * Production SQLite implementation of `PassgrantStore`.
 * Supports both synchronous drivers (`node:sqlite`, `better-sqlite3`) and asynchronous drivers (`@libsql/client`, Turso).
 */
export class SqlitePassgrantStore implements PassgrantStore {
  private readonly driver: SqliteDriver;
  private readonly nowFn?: () => number;

  constructor(driver: SqliteDriverInput, options: SqlitePassgrantStoreOptions = {}) {
    this.driver = toSqliteDriver(driver);
    this.nowFn = options.now;
  }

  /**
   * Creates all Passgrant tables and indexes idempotently (aligned with `sql/0001_init.sql`).
   */
  async initSchema(): Promise<void> {
    if (this.driver.exec) {
      await this.driver.exec(PASSGRANT_SQLITE_SCHEMA);
      return;
    }
    for (const stmt of PASSGRANT_SQLITE_STATEMENTS) {
      await this.driver.run(stmt, []);
    }
  }

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const row = await this.driver.get<CredentialRow>(
      `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       FROM passgrant_credentials
       WHERE credential_id = ?`,
      [credentialId],
    );
    return row ? mapCredentialRow(row) : null;
  }

  async listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]> {
    const rows = await this.driver.all<CredentialRow>(
      `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       FROM passgrant_credentials
       WHERE subject = ? AND rp_id = ?
       ORDER BY created_at ASC`,
      [subject, rpId],
    );
    return rows.map(mapCredentialRow);
  }

  async saveCredential(credential: StoredCredential): Promise<void> {
    await this.driver.run(
      `INSERT INTO passgrant_credentials (
         credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(credential_id) DO UPDATE SET
         subject = excluded.subject,
         rp_id = excluded.rp_id,
         alg = excluded.alg,
         public_key_jwk = excluded.public_key_jwk,
         sign_count = excluded.sign_count,
         label = excluded.label,
         last_used_at = excluded.last_used_at`,
      [
        credential.credentialId,
        credential.subject,
        credential.rpId,
        credential.alg,
        JSON.stringify(credential.publicKeyJwk),
        credential.signCount,
        credential.label ?? null,
        credential.createdAt,
        credential.lastUsedAt ?? null,
      ],
    );
  }

  async updateCredentialSignCount(
    credentialId: string,
    signCount: number,
    lastUsedAt: number,
  ): Promise<void> {
    await this.driver.run(
      `UPDATE passgrant_credentials
       SET sign_count = ?, last_used_at = ?
       WHERE credential_id = ?`,
      [signCount, lastUsedAt, credentialId],
    );
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    const p = envelope.payload;
    const parentMandateId = "parentMandateId" in p ? p.parentMandateId : null;
    await this.driver.run(
      `INSERT INTO passgrant_mandates (
         mandate_id, root_mandate_id, parent_mandate_id, depth, subject, rp_id, agent_jkt,
         scopes_json, step_up_scopes_json, constraints_json, max_depth, issued_at, expires_at,
         envelope_json, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(mandate_id) DO UPDATE SET
         root_mandate_id = excluded.root_mandate_id,
         parent_mandate_id = excluded.parent_mandate_id,
         depth = excluded.depth,
         subject = excluded.subject,
         rp_id = excluded.rp_id,
         agent_jkt = excluded.agent_jkt,
         scopes_json = excluded.scopes_json,
         step_up_scopes_json = excluded.step_up_scopes_json,
         constraints_json = excluded.constraints_json,
         max_depth = excluded.max_depth,
         issued_at = excluded.issued_at,
         expires_at = excluded.expires_at,
         envelope_json = excluded.envelope_json`,
      [
        p.mandateId,
        p.rootMandateId,
        parentMandateId,
        p.depth,
        p.subject,
        p.rpId,
        p.agentJkt,
        JSON.stringify(p.scopes),
        JSON.stringify(p.stepUpScopes),
        JSON.stringify(p.constraints),
        p.maxDepth,
        p.issuedAt,
        p.expiresAt,
        JSON.stringify(envelope),
        p.issuedAt,
      ],
    );
  }

  async getMandate(mandateId: string): Promise<MandateEnvelope | null> {
    const row = await this.driver.get<MandateRow>(
      `SELECT envelope_json FROM passgrant_mandates WHERE mandate_id = ?`,
      [mandateId],
    );
    return row ? mapMandateRow(row) : null;
  }

  async listRootMandatesBySubject(subject: string, rpId: string): Promise<RootMandateEnvelope[]> {
    const rows = await this.driver.all<MandateRow>(
      `SELECT envelope_json
       FROM passgrant_mandates
       WHERE depth = 0 AND subject = ? AND rp_id = ?
       ORDER BY issued_at DESC`,
      [subject, rpId],
    );
    return rows.map((row) => mapMandateRow<RootMandateEnvelope>(row));
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string): Promise<void> {
    await this.driver.run(
      `INSERT INTO passgrant_revocations (mandate_id, revoked_at, reason)
       VALUES (?, ?, ?)
       ON CONFLICT(mandate_id) DO UPDATE SET
         revoked_at = excluded.revoked_at,
         reason = excluded.reason`,
      [mandateId, revokedAt, reason ?? null],
    );
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    const row = await this.driver.get<{ revoked: number }>(
      `SELECT 1 AS revoked FROM passgrant_revocations WHERE mandate_id = ? LIMIT 1`,
      [mandateId],
    );
    return row !== null && row !== undefined;
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const row = await this.driver.get<RevocationRow>(
      `SELECT mandate_id, revoked_at, reason
       FROM passgrant_revocations
       WHERE mandate_id = ?`,
      [mandateId],
    );
    return row ? mapRevocationRow(row) : null;
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    await this.driver.run(
      `INSERT INTO passgrant_approvals (
         approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
         idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
         summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        record.approvalId,
        record.rootMandateId,
        record.mandateId,
        record.subject,
        record.rpId,
        record.agentJkt,
        record.agentName ?? null,
        record.idempotencyKey,
        record.actionDigest,
        record.verificationCode,
        record.method,
        record.path,
        record.bodyHash,
        record.scope,
        JSON.stringify(record.summary),
        record.status,
        record.createdAt,
        record.expiresAt,
        record.decidedAt ?? null,
        record.decidedCredentialId ?? null,
        record.approvalProof ?? null,
      ],
    );
  }

  async getApproval(approvalId: string): Promise<ApprovalRecord | null> {
    const row = await this.driver.get<ApprovalRow>(
      `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
              idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
              summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       FROM passgrant_approvals
       WHERE approval_id = ?`,
      [approvalId],
    );
    return row ? mapApprovalRow(row) : null;
  }

  async listApprovalsBySubject(subject: string, rpId: string): Promise<ApprovalRecord[]> {
    const rows = await this.driver.all<ApprovalRow>(
      `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
              idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
              summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       FROM passgrant_approvals
       WHERE subject = ? AND rp_id = ?
       ORDER BY created_at DESC`,
      [subject, rpId],
    );
    return rows.map(mapApprovalRow);
  }

  async updateApproval(record: ApprovalRecord): Promise<void> {
    await this.driver.run(
      `UPDATE passgrant_approvals
       SET status = ?,
           summary_json = ?,
           expires_at = ?,
           decided_at = ?,
           decided_credential_id = ?,
           approval_proof = ?
       WHERE approval_id = ?`,
      [
        record.status,
        JSON.stringify(record.summary),
        record.expiresAt,
        record.decidedAt ?? null,
        record.decidedCredentialId ?? null,
        record.approvalProof ?? null,
        record.approvalId,
      ],
    );
  }

  async saveApprovalProof(record: ApprovalProofRecord): Promise<void> {
    await this.driver.run(
      `INSERT INTO passgrant_approval_proofs (
         proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at, consumed_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(proof_hash) DO UPDATE SET
         approval_id = excluded.approval_id,
         action_digest = excluded.action_digest,
         agent_jkt = excluded.agent_jkt,
         idempotency_key = excluded.idempotency_key,
         expires_at = excluded.expires_at,
         consumed_at = excluded.consumed_at`,
      [
        record.proofHash,
        record.approvalId,
        record.actionDigest,
        record.agentJkt,
        record.idempotencyKey,
        record.expiresAt,
        record.consumedAt ?? null,
      ],
    );
  }

  async consumeApprovalProof(params: {
    proofHash: string;
    actionDigest: string;
    agentJkt: string;
    idempotencyKey: string;
    now: number;
  }): Promise<ApprovalProofRecord | null> {
    const row = await this.driver.get<ApprovalProofRow>(
      `UPDATE passgrant_approval_proofs
       SET consumed_at = ?
       WHERE proof_hash = ?
         AND action_digest = ?
         AND agent_jkt = ?
         AND idempotency_key = ?
         AND expires_at > ?
         AND consumed_at IS NULL
         AND NOT EXISTS (
           SELECT 1 FROM passgrant_approvals a
           WHERE a.approval_id = passgrant_approval_proofs.approval_id
             AND a.status <> 'approved'
         )
       RETURNING proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at, consumed_at`,
      [
        params.now,
        params.proofHash,
        params.actionDigest,
        params.agentJkt,
        params.idempotencyKey,
        params.now,
      ],
    );
    return row ? mapApprovalProofRow(row) : null;
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    const row = await this.driver.get<{ jti_key: string }>(
      `INSERT INTO passgrant_jti_replay (jti_key, expires_at)
       VALUES (?, ?)
       ON CONFLICT(jti_key) DO UPDATE
         SET expires_at = excluded.expires_at
         WHERE passgrant_jti_replay.expires_at <= ?
       RETURNING jti_key`,
      [jtiKey, expiresAt, now],
    );
    return row !== null && row !== undefined;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    const endpointHash = await sha256Base64Url(sub.endpoint);
    await this.driver.run(
      `INSERT INTO passgrant_push_subscriptions (
         endpoint_hash, subject, rp_id, endpoint, p256dh, auth, created_at
       ) VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(endpoint_hash) DO UPDATE SET
         subject = excluded.subject,
         rp_id = excluded.rp_id,
         endpoint = excluded.endpoint,
         p256dh = excluded.p256dh,
         auth = excluded.auth,
         created_at = excluded.created_at`,
      [
        endpointHash,
        sub.subject,
        sub.rpId,
        sub.endpoint,
        sub.keys.p256dh,
        sub.keys.auth,
        sub.createdAt,
      ],
    );
  }

  async listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]> {
    const rows = await this.driver.all<PushSubscriptionRow>(
      `SELECT endpoint, p256dh, auth, subject, rp_id, created_at
       FROM passgrant_push_subscriptions
       WHERE subject = ? AND rp_id = ?
       ORDER BY created_at ASC`,
      [subject, rpId],
    );
    return rows.map(mapPushSubscriptionRow);
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    const endpointHash = await sha256Base64Url(endpoint);
    await this.driver.run(
      `DELETE FROM passgrant_push_subscriptions WHERE endpoint_hash = ?`,
      [endpointHash],
    );
  }

  /**
   * Marks expired pending approvals and deletes expired `Approval-Proof` and DPoP `jti` rows.
   */
  async pruneExpired(now?: number): Promise<PruneExpiredResult> {
    const ts = now ?? nowSeconds(this.nowFn);
    const approvalsRes = await this.driver.run(
      `UPDATE passgrant_approvals
       SET status = 'expired'
       WHERE status = 'pending' AND expires_at <= ?`,
      [ts],
    );
    const proofsRes = await this.driver.run(
      `DELETE FROM passgrant_approval_proofs WHERE expires_at <= ?`,
      [ts],
    );
    const jtisRes = await this.driver.run(
      `DELETE FROM passgrant_jti_replay WHERE expires_at <= ?`,
      [ts],
    );

    return {
      expiredApprovalsMarked: Number(approvalsRes?.changes ?? 0),
      prunedProofs: Number(proofsRes?.changes ?? 0),
      prunedJtis: Number(jtisRes?.changes ?? 0),
    };
  }
}
