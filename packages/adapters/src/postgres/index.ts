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

export type { PruneExpiredResult };

/**
 * PostgreSQL DDL statements using native `TIMESTAMPTZ` and `JSONB` types.
 */
export const PASSGRANT_POSTGRES_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS passgrant_credentials (
  credential_id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  alg INTEGER NOT NULL,
  public_key_jwk JSONB NOT NULL,
  sign_count BIGINT NOT NULL DEFAULT 0,
  label TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  last_used_at TIMESTAMPTZ
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_credentials_subject_rp
  ON passgrant_credentials (subject, rp_id)`,
  `CREATE TABLE IF NOT EXISTS passgrant_mandates (
  mandate_id TEXT PRIMARY KEY,
  root_mandate_id TEXT NOT NULL,
  parent_mandate_id TEXT,
  depth INTEGER NOT NULL DEFAULT 0,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  agent_jkt TEXT NOT NULL,
  scopes_json JSONB NOT NULL,
  step_up_scopes_json JSONB NOT NULL,
  constraints_json JSONB NOT NULL,
  max_depth INTEGER NOT NULL DEFAULT 0,
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  envelope_json JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_root
  ON passgrant_mandates (root_mandate_id)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_subject_rp
  ON passgrant_mandates (subject, rp_id)`,
  `CREATE TABLE IF NOT EXISTS passgrant_revocations (
  mandate_id TEXT PRIMARY KEY,
  revoked_at TIMESTAMPTZ NOT NULL,
  reason TEXT
)`,
  `CREATE TABLE IF NOT EXISTS passgrant_approvals (
  approval_id TEXT PRIMARY KEY,
  root_mandate_id TEXT NOT NULL,
  mandate_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  agent_jkt TEXT NOT NULL,
  agent_name TEXT,
  idempotency_key TEXT NOT NULL,
  action_digest TEXT NOT NULL,
  verification_code TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  body_hash TEXT NOT NULL,
  scope TEXT NOT NULL,
  summary_json JSONB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  decided_at TIMESTAMPTZ,
  decided_credential_id TEXT,
  approval_proof TEXT
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_approvals_status_exp
  ON passgrant_approvals (status, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_approvals_root
  ON passgrant_approvals (root_mandate_id)`,
  `CREATE TABLE IF NOT EXISTS passgrant_approval_proofs (
  proof_hash TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL,
  action_digest TEXT NOT NULL,
  agent_jkt TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_proofs_exp
  ON passgrant_approval_proofs (expires_at)`,
  `CREATE TABLE IF NOT EXISTS passgrant_jti_replay (
  jti_key TEXT PRIMARY KEY,
  expires_at TIMESTAMPTZ NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_jti_exp
  ON passgrant_jti_replay (expires_at)`,
  `CREATE TABLE IF NOT EXISTS passgrant_push_subscriptions (
  endpoint_hash TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_push_subject_rp
  ON passgrant_push_subscriptions (subject, rp_id)`,
];

/**
 * Complete PostgreSQL DDL schema script (`TIMESTAMPTZ` + `JSONB`).
 */
export const PASSGRANT_POSTGRES_SCHEMA = `${PASSGRANT_POSTGRES_STATEMENTS.join(";\n\n")};\n`;

export interface PostgresQueryResult<T = Record<string, unknown>> {
  rows: T[];
  rowCount?: number | null;
}

/**
 * Duck-typed PostgreSQL query client compatible with `pg` (`Pool`/`Client`),
 * `@neondatabase/serverless`, Supabase Postgres, and PGlite.
 */
export interface PostgresQueryable {
  query<T = Record<string, unknown>>(
    text: string,
    values?: readonly unknown[],
  ): Promise<PostgresQueryResult<T>>;
}

/**
 * Duck-typed `postgres` (`postgres.js`) client exposing `unsafe(query, params)`.
 */
export interface PostgresJsLike {
  unsafe<T extends readonly Record<string, unknown>[] = Record<string, unknown>[]>(
    query: string,
    parameters?: readonly unknown[],
  ): Promise<T & { count?: number }>;
}

// postgres.js returns a mutable RowList and serializes parameters in place.
interface PostgresJsExecutor {
  unsafe<T extends Record<string, unknown>[] = Record<string, unknown>[]>(
    query: string,
    parameters?: unknown[],
  ): Promise<T & { count?: number }>;
}

/**
 * Adapts a `postgres.js` (`postgres(url)`) instance into a `PostgresQueryable`.
 */
export function fromPostgresJs(sql: PostgresJsExecutor): PostgresQueryable {
  return {
    async query<T = Record<string, unknown>>(
      text: string,
      values: readonly unknown[] = [],
    ): Promise<PostgresQueryResult<T>> {
      const rows = await sql.unsafe(text, [...values]);
      return {
        rows: Array.from(rows) as unknown as T[],
        rowCount: typeof rows.count === "number" ? rows.count : rows.length,
      };
    },
  };
}

export interface PostgresPassgrantStoreOptions {
  /** Optional clock override returning Unix timestamp in seconds. */
  now?: () => number;
}

/**
 * Production PostgreSQL implementation of `PassgrantStore`.
 *
 * Uses `$1, $2, ...` parameterized queries exclusively, `TIMESTAMPTZ` / `JSONB` columns,
 * and atomic `UPDATE ... WHERE consumed_at IS NULL RETURNING ...` row-locked single-use consumption.
 */
export class PostgresPassgrantStore implements PassgrantStore {
  private readonly client: PostgresQueryable;
  private readonly nowFn?: () => number;

  constructor(client: PostgresQueryable, options: PostgresPassgrantStoreOptions = {}) {
    this.client = client;
    this.nowFn = options.now;
  }

  /**
   * Applies `PASSGRANT_POSTGRES_SCHEMA` idempotently.
   */
  async initSchema(): Promise<void> {
    for (const stmt of PASSGRANT_POSTGRES_STATEMENTS) {
      await this.client.query(stmt, []);
    }
  }

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const res = await this.client.query<CredentialRow>(
      `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       FROM passgrant_credentials
       WHERE credential_id = $1`,
      [credentialId],
    );
    const row = res.rows[0];
    return row ? mapCredentialRow(row) : null;
  }

  async listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]> {
    const res = await this.client.query<CredentialRow>(
      `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       FROM passgrant_credentials
       WHERE subject = $1 AND rp_id = $2
       ORDER BY created_at ASC`,
      [subject, rpId],
    );
    return res.rows.map(mapCredentialRow);
  }

  // Bind serialized JSON as text so postgres.js does not stringify it a second time.
  async saveCredential(credential: StoredCredential): Promise<void> {
    await this.client.query(
      `INSERT INTO passgrant_credentials (
         credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
       ) VALUES ($1, $2, $3, $4, $5::text::jsonb, $6, $7, to_timestamp($8), to_timestamp($9))
       ON CONFLICT (credential_id) DO UPDATE SET
         subject = EXCLUDED.subject,
         rp_id = EXCLUDED.rp_id,
         alg = EXCLUDED.alg,
         public_key_jwk = EXCLUDED.public_key_jwk,
         sign_count = EXCLUDED.sign_count,
         label = EXCLUDED.label,
         last_used_at = EXCLUDED.last_used_at`,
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
    await this.client.query(
      `UPDATE passgrant_credentials
       SET sign_count = $1, last_used_at = to_timestamp($2)
       WHERE credential_id = $3`,
      [signCount, lastUsedAt, credentialId],
    );
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    const p = envelope.payload;
    const parentMandateId = "parentMandateId" in p ? p.parentMandateId : null;
    await this.client.query(
      `INSERT INTO passgrant_mandates (
         mandate_id, root_mandate_id, parent_mandate_id, depth, subject, rp_id, agent_jkt,
         scopes_json, step_up_scopes_json, constraints_json, max_depth, issued_at, expires_at,
         envelope_json, created_at
       ) VALUES (
         $1, $2, $3, $4, $5, $6, $7,
         $8::text::jsonb, $9::text::jsonb, $10::text::jsonb, $11, to_timestamp($12), to_timestamp($13),
         $14::text::jsonb, to_timestamp($15)
       )
       ON CONFLICT (mandate_id) DO UPDATE SET
         root_mandate_id = EXCLUDED.root_mandate_id,
         parent_mandate_id = EXCLUDED.parent_mandate_id,
         depth = EXCLUDED.depth,
         subject = EXCLUDED.subject,
         rp_id = EXCLUDED.rp_id,
         agent_jkt = EXCLUDED.agent_jkt,
         scopes_json = EXCLUDED.scopes_json,
         step_up_scopes_json = EXCLUDED.step_up_scopes_json,
         constraints_json = EXCLUDED.constraints_json,
         max_depth = EXCLUDED.max_depth,
         issued_at = EXCLUDED.issued_at,
         expires_at = EXCLUDED.expires_at,
         envelope_json = EXCLUDED.envelope_json`,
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
    const res = await this.client.query<MandateRow>(
      `SELECT envelope_json FROM passgrant_mandates WHERE mandate_id = $1`,
      [mandateId],
    );
    const row = res.rows[0];
    return row ? mapMandateRow(row) : null;
  }

  async listRootMandatesBySubject(subject: string, rpId: string): Promise<RootMandateEnvelope[]> {
    const res = await this.client.query<MandateRow>(
      `SELECT envelope_json
       FROM passgrant_mandates
       WHERE depth = 0 AND subject = $1 AND rp_id = $2
       ORDER BY issued_at DESC`,
      [subject, rpId],
    );
    return res.rows.map((row) => mapMandateRow<RootMandateEnvelope>(row));
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string): Promise<void> {
    await this.client.query(
      `INSERT INTO passgrant_revocations (mandate_id, revoked_at, reason)
       VALUES ($1, to_timestamp($2), $3)
       ON CONFLICT (mandate_id) DO UPDATE SET
         revoked_at = EXCLUDED.revoked_at,
         reason = EXCLUDED.reason`,
      [mandateId, revokedAt, reason ?? null],
    );
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    const res = await this.client.query<{ revoked: number }>(
      `SELECT 1 AS revoked FROM passgrant_revocations WHERE mandate_id = $1 LIMIT 1`,
      [mandateId],
    );
    return res.rows.length > 0;
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const res = await this.client.query<RevocationRow>(
      `SELECT mandate_id, revoked_at, reason
       FROM passgrant_revocations
       WHERE mandate_id = $1`,
      [mandateId],
    );
    const row = res.rows[0];
    return row ? mapRevocationRow(row) : null;
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    await this.client.query(
      `INSERT INTO passgrant_approvals (
         approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
         idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
         summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       ) VALUES (
         $1, $2, $3, $4, $5, $6, $7,
         $8, $9, $10, $11, $12, $13, $14,
         $15::text::jsonb, $16, to_timestamp($17), to_timestamp($18), to_timestamp($19), $20, $21
       )`,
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
    const res = await this.client.query<ApprovalRow>(
      `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
              idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
              summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       FROM passgrant_approvals
       WHERE approval_id = $1`,
      [approvalId],
    );
    const row = res.rows[0];
    return row ? mapApprovalRow(row) : null;
  }

  async listApprovalsBySubject(subject: string, rpId: string): Promise<ApprovalRecord[]> {
    const res = await this.client.query<ApprovalRow>(
      `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
              idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
              summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
       FROM passgrant_approvals
       WHERE subject = $1 AND rp_id = $2
       ORDER BY created_at DESC`,
      [subject, rpId],
    );
    return res.rows.map(mapApprovalRow);
  }

  async updateApproval(record: ApprovalRecord): Promise<void> {
    await this.client.query(
      `UPDATE passgrant_approvals
       SET status = $1,
           summary_json = $2::text::jsonb,
           expires_at = to_timestamp($3),
           decided_at = to_timestamp($4),
           decided_credential_id = $5,
           approval_proof = $6
       WHERE approval_id = $7`,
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
    await this.client.query(
      `INSERT INTO passgrant_approval_proofs (
         proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at, consumed_at
       ) VALUES ($1, $2, $3, $4, $5, to_timestamp($6), to_timestamp($7))
       ON CONFLICT (proof_hash) DO UPDATE SET
         approval_id = EXCLUDED.approval_id,
         action_digest = EXCLUDED.action_digest,
         agent_jkt = EXCLUDED.agent_jkt,
         idempotency_key = EXCLUDED.idempotency_key,
         expires_at = EXCLUDED.expires_at,
         consumed_at = EXCLUDED.consumed_at`,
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
    const res = await this.client.query<ApprovalProofRow>(
      `UPDATE passgrant_approval_proofs
       SET consumed_at = to_timestamp($1)
       WHERE proof_hash = $2
         AND action_digest = $3
         AND agent_jkt = $4
         AND idempotency_key = $5
         AND expires_at > to_timestamp($6)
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
    const row = res.rows[0];
    return row ? mapApprovalProofRow(row) : null;
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    const res = await this.client.query<{ jti_key: string }>(
      `INSERT INTO passgrant_jti_replay (jti_key, expires_at)
       VALUES ($1, to_timestamp($2))
       ON CONFLICT (jti_key) DO UPDATE
         SET expires_at = EXCLUDED.expires_at
         WHERE passgrant_jti_replay.expires_at <= to_timestamp($3)
       RETURNING jti_key`,
      [jtiKey, expiresAt, now],
    );
    return res.rows.length > 0;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    const endpointHash = await sha256Base64Url(sub.endpoint);
    await this.client.query(
      `INSERT INTO passgrant_push_subscriptions (
         endpoint_hash, subject, rp_id, endpoint, p256dh, auth, created_at
       ) VALUES ($1, $2, $3, $4, $5, $6, to_timestamp($7))
       ON CONFLICT (endpoint_hash) DO UPDATE SET
         subject = EXCLUDED.subject,
         rp_id = EXCLUDED.rp_id,
         endpoint = EXCLUDED.endpoint,
         p256dh = EXCLUDED.p256dh,
         auth = EXCLUDED.auth,
         created_at = EXCLUDED.created_at`,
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
    const res = await this.client.query<PushSubscriptionRow>(
      `SELECT endpoint, p256dh, auth, subject, rp_id, created_at
       FROM passgrant_push_subscriptions
       WHERE subject = $1 AND rp_id = $2
       ORDER BY created_at ASC`,
      [subject, rpId],
    );
    return res.rows.map(mapPushSubscriptionRow);
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    const endpointHash = await sha256Base64Url(endpoint);
    await this.client.query(
      `DELETE FROM passgrant_push_subscriptions WHERE endpoint_hash = $1`,
      [endpointHash],
    );
  }

  /**
   * Marks expired pending approvals and removes expired `Approval-Proof` and DPoP `jti` rows.
   */
  async pruneExpired(now?: number): Promise<PruneExpiredResult> {
    const ts = now ?? nowSeconds(this.nowFn);
    const approvalsRes = await this.client.query(
      `UPDATE passgrant_approvals
       SET status = 'expired'
       WHERE status = 'pending' AND expires_at <= to_timestamp($1)`,
      [ts],
    );
    const proofsRes = await this.client.query(
      `DELETE FROM passgrant_approval_proofs WHERE expires_at <= to_timestamp($1)`,
      [ts],
    );
    const jtisRes = await this.client.query(
      `DELETE FROM passgrant_jti_replay WHERE expires_at <= to_timestamp($1)`,
      [ts],
    );

    return {
      expiredApprovalsMarked: approvalsRes.rowCount ?? 0,
      prunedProofs: proofsRes.rowCount ?? 0,
      prunedJtis: jtisRes.rowCount ?? 0,
    };
  }
}
