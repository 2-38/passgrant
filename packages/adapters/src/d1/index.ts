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

export { PASSGRANT_SQL_SCHEMA, PASSGRANT_SQL_STATEMENTS, type PruneExpiredResult };

/**
 * Duck-typed Cloudflare D1 metadata returned by `run()` / `all()`.
 */
export interface D1Meta {
  changes?: number;
  duration?: number;
  last_row_id?: number;
  rows_read?: number;
  rows_written?: number;
}

/**
 * Duck-typed Cloudflare D1 query result.
 */
export interface D1Result<T = Record<string, unknown>> {
  results: T[];
  success: boolean;
  meta?: D1Meta;
  error?: string;
}

/**
 * Duck-typed Cloudflare D1 prepared statement.
 */
export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

/**
 * Duck-typed Cloudflare D1Database binding (`env.DB`) — zero runtime dependency on `@cloudflare/workers-types`.
 */
export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
  exec?(query: string): Promise<unknown>;
}

export interface D1PassgrantStoreOptions {
  /** Optional clock override returning Unix timestamp in seconds (primarily for deterministic testing). */
  now?: () => number;
}

/**
 * Production Cloudflare D1 implementation of `PassgrantStore`.
 *
 * Security invariants:
 * - 100% parameterized prepared statements (`db.prepare(...).bind(...)`) — immune to SQL injection.
 * - Single-statement atomic `UPDATE ... WHERE consumed_at IS NULL RETURNING ...` for one-time `Approval-Proof` consumption.
 * - Single-statement atomic `INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= ? RETURNING ...` for DPoP `jti` replay protection.
 * - O(1) primary-key lookup for Root Kill Switch revocations.
 */
export class D1PassgrantStore implements PassgrantStore {
  private readonly db: D1Database;
  private readonly nowFn?: () => number;

  constructor(db: D1Database, options: D1PassgrantStoreOptions = {}) {
    this.db = db;
    this.nowFn = options.now;
  }

  /**
   * Applies the Passgrant schema (`sql/0001_init.sql`) idempotently via `CREATE TABLE/INDEX IF NOT EXISTS`.
   */
  async initSchema(): Promise<void> {
    const statements = PASSGRANT_SQL_STATEMENTS.map((sql) => this.db.prepare(sql));
    await this.db.batch(statements);
  }

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const row = await this.db
      .prepare(
        `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
         FROM passgrant_credentials
         WHERE credential_id = ?`,
      )
      .bind(credentialId)
      .first<CredentialRow>();
    return row ? mapCredentialRow(row) : null;
  }

  async listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]> {
    const result = await this.db
      .prepare(
        `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at
         FROM passgrant_credentials
         WHERE subject = ? AND rp_id = ?
         ORDER BY created_at ASC`,
      )
      .bind(subject, rpId)
      .all<CredentialRow>();
    return (result.results ?? []).map(mapCredentialRow);
  }

  async saveCredential(credential: StoredCredential): Promise<void> {
    await this.db
      .prepare(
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
      )
      .bind(
        credential.credentialId,
        credential.subject,
        credential.rpId,
        credential.alg,
        JSON.stringify(credential.publicKeyJwk),
        credential.signCount,
        credential.label ?? null,
        credential.createdAt,
        credential.lastUsedAt ?? null,
      )
      .run();
  }

  async updateCredentialSignCount(
    credentialId: string,
    signCount: number,
    lastUsedAt: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `UPDATE passgrant_credentials
         SET sign_count = ?, last_used_at = ?
         WHERE credential_id = ?`,
      )
      .bind(signCount, lastUsedAt, credentialId)
      .run();
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    const p = envelope.payload;
    const parentMandateId = "parentMandateId" in p ? p.parentMandateId : null;
    await this.db
      .prepare(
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
      )
      .bind(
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
      )
      .run();
  }

  async getMandate(mandateId: string): Promise<MandateEnvelope | null> {
    const row = await this.db
      .prepare(`SELECT envelope_json FROM passgrant_mandates WHERE mandate_id = ?`)
      .bind(mandateId)
      .first<MandateRow>();
    return row ? mapMandateRow(row) : null;
  }

  async listRootMandatesBySubject(subject: string, rpId: string): Promise<RootMandateEnvelope[]> {
    const result = await this.db
      .prepare(
        `SELECT envelope_json
         FROM passgrant_mandates
         WHERE depth = 0 AND subject = ? AND rp_id = ?
         ORDER BY issued_at DESC`,
      )
      .bind(subject, rpId)
      .all<MandateRow>();
    return (result.results ?? []).map((row) => mapMandateRow<RootMandateEnvelope>(row));
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO passgrant_revocations (mandate_id, revoked_at, reason)
         VALUES (?, ?, ?)
         ON CONFLICT(mandate_id) DO UPDATE SET
           revoked_at = excluded.revoked_at,
           reason = excluded.reason`,
      )
      .bind(mandateId, revokedAt, reason ?? null)
      .run();
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    const row = await this.db
      .prepare(`SELECT 1 AS revoked FROM passgrant_revocations WHERE mandate_id = ? LIMIT 1`)
      .bind(mandateId)
      .first<{ revoked: number }>();
    return row !== null;
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const row = await this.db
      .prepare(
        `SELECT mandate_id, revoked_at, reason
         FROM passgrant_revocations
         WHERE mandate_id = ?`,
      )
      .bind(mandateId)
      .first<RevocationRow>();
    return row ? mapRevocationRow(row) : null;
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO passgrant_approvals (
           approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
           idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
           summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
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
      )
      .run();
  }

  async getApproval(approvalId: string): Promise<ApprovalRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
                idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
                summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
         FROM passgrant_approvals
         WHERE approval_id = ?`,
      )
      .bind(approvalId)
      .first<ApprovalRow>();
    return row ? mapApprovalRow(row) : null;
  }

  async listApprovalsBySubject(subject: string, rpId: string): Promise<ApprovalRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
                idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
                summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof
         FROM passgrant_approvals
         WHERE subject = ? AND rp_id = ?
         ORDER BY created_at DESC`,
      )
      .bind(subject, rpId)
      .all<ApprovalRow>();
    return (result.results ?? []).map(mapApprovalRow);
  }

  async updateApproval(record: ApprovalRecord): Promise<void> {
    await this.db
      .prepare(
        `UPDATE passgrant_approvals
         SET status = ?,
             summary_json = ?,
             expires_at = ?,
             decided_at = ?,
             decided_credential_id = ?,
             approval_proof = ?
         WHERE approval_id = ?`,
      )
      .bind(
        record.status,
        JSON.stringify(record.summary),
        record.expiresAt,
        record.decidedAt ?? null,
        record.decidedCredentialId ?? null,
        record.approvalProof ?? null,
        record.approvalId,
      )
      .run();
  }

  async saveApprovalProof(record: ApprovalProofRecord): Promise<void> {
    await this.db
      .prepare(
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
      )
      .bind(
        record.proofHash,
        record.approvalId,
        record.actionDigest,
        record.agentJkt,
        record.idempotencyKey,
        record.expiresAt,
        record.consumedAt ?? null,
      )
      .run();
  }

  async consumeApprovalProof(params: {
    proofHash: string;
    actionDigest: string;
    agentJkt: string;
    idempotencyKey: string;
    now: number;
  }): Promise<ApprovalProofRecord | null> {
    const row = await this.db
      .prepare(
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
      )
      .bind(
        params.now,
        params.proofHash,
        params.actionDigest,
        params.agentJkt,
        params.idempotencyKey,
        params.now,
      )
      .first<ApprovalProofRow>();
    return row ? mapApprovalProofRow(row) : null;
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    const row = await this.db
      .prepare(
        `INSERT INTO passgrant_jti_replay (jti_key, expires_at)
         VALUES (?, ?)
         ON CONFLICT(jti_key) DO UPDATE
           SET expires_at = excluded.expires_at
           WHERE passgrant_jti_replay.expires_at <= ?
         RETURNING jti_key`,
      )
      .bind(jtiKey, expiresAt, now)
      .first<{ jti_key: string }>();
    return row !== null;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    const endpointHash = await sha256Base64Url(sub.endpoint);
    await this.db
      .prepare(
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
      )
      .bind(
        endpointHash,
        sub.subject,
        sub.rpId,
        sub.endpoint,
        sub.keys.p256dh,
        sub.keys.auth,
        sub.createdAt,
      )
      .run();
  }

  async listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]> {
    const result = await this.db
      .prepare(
        `SELECT endpoint, p256dh, auth, subject, rp_id, created_at
         FROM passgrant_push_subscriptions
         WHERE subject = ? AND rp_id = ?
         ORDER BY created_at ASC`,
      )
      .bind(subject, rpId)
      .all<PushSubscriptionRow>();
    return (result.results ?? []).map(mapPushSubscriptionRow);
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    const endpointHash = await sha256Base64Url(endpoint);
    await this.db
      .prepare(`DELETE FROM passgrant_push_subscriptions WHERE endpoint_hash = ?`)
      .bind(endpointHash)
      .run();
  }

  /**
   * Marks expired pending approvals and removes expired `Approval-Proof` and DPoP `jti` rows.
   * Safe to run from a Cloudflare Workers Cron Trigger (`scheduled`).
   */
  async pruneExpired(now?: number): Promise<PruneExpiredResult> {
    const ts = now ?? nowSeconds(this.nowFn);
    const [approvalsRes, proofsRes, jtisRes] = await this.db.batch([
      this.db
        .prepare(
          `UPDATE passgrant_approvals
           SET status = 'expired'
           WHERE status = 'pending' AND expires_at <= ?`,
        )
        .bind(ts),
      this.db
        .prepare(`DELETE FROM passgrant_approval_proofs WHERE expires_at <= ?`)
        .bind(ts),
      this.db
        .prepare(`DELETE FROM passgrant_jti_replay WHERE expires_at <= ?`)
        .bind(ts),
    ]);

    return {
      expiredApprovalsMarked: approvalsRes?.meta?.changes ?? 0,
      prunedProofs: proofsRes?.meta?.changes ?? 0,
      prunedJtis: jtisRes?.meta?.changes ?? 0,
    };
  }
}
