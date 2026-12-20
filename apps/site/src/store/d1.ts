import { sha256Hex } from "../protocol/crypto.js";
import type {
  ActionSummary,
  ApprovalProofRecord,
  ApprovalRecord,
  ApprovalStatus,
  CoseAlgorithm,
  DemoChallengeRecord,
  MandateEnvelope,
  PublicJwk,
  PushSubscriptionRecord,
  SiteStore,
  StoredCredential,
} from "../protocol/types.js";

export class D1SiteStore implements SiteStore {
  constructor(private readonly db: D1Database) {}

  async saveChallenge(record: DemoChallengeRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO demo_challenges (challenge, kind, subject, rp_id, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(record.challenge, record.kind, record.subject, record.rpId, record.createdAt, record.expiresAt)
      .run();
  }

  async consumeChallenge(
    challenge: string,
    kind: "register" | "login",
    now: number,
  ): Promise<DemoChallengeRecord | null> {
    const row = await this.db
      .prepare(
        `DELETE FROM demo_challenges
         WHERE challenge = ? AND kind = ? AND expires_at > ?
         RETURNING challenge, kind, subject, rp_id, created_at, expires_at`,
      )
      .bind(challenge, kind, now)
      .first<{
        challenge: string;
        kind: "register" | "login";
        subject: string;
        rp_id: string;
        created_at: number;
        expires_at: number;
      }>();
    if (!row) return null;
    return {
      challenge: row.challenge,
      kind: row.kind,
      subject: row.subject,
      rpId: row.rp_id,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
    };
  }

  async getCredential(credentialId: string): Promise<StoredCredential | null> {
    const row = await this.db
      .prepare(
        `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at, expires_at
         FROM passgrant_credentials WHERE credential_id = ?`,
      )
      .bind(credentialId)
      .first<{
        credential_id: string;
        subject: string;
        rp_id: string;
        alg: number;
        public_key_jwk: string;
        sign_count: number;
        label: string | null;
        created_at: number;
        last_used_at: number | null;
        expires_at: number;
      }>();
    if (!row) return null;
    return {
      credentialId: row.credential_id,
      subject: row.subject,
      rpId: row.rp_id,
      alg: row.alg as CoseAlgorithm,
      publicKeyJwk: JSON.parse(row.public_key_jwk) as PublicJwk,
      signCount: row.sign_count,
      label: row.label ?? undefined,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at ?? undefined,
      expiresAt: row.expires_at,
    };
  }

  async listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]> {
    const res = await this.db
      .prepare(
        `SELECT credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at, expires_at
         FROM passgrant_credentials WHERE subject = ? AND rp_id = ?`,
      )
      .bind(subject, rpId)
      .all<{
        credential_id: string;
        subject: string;
        rp_id: string;
        alg: number;
        public_key_jwk: string;
        sign_count: number;
        label: string | null;
        created_at: number;
        last_used_at: number | null;
        expires_at: number;
      }>();
    return (res.results ?? []).map((row) => ({
      credentialId: row.credential_id,
      subject: row.subject,
      rpId: row.rp_id,
      alg: row.alg as CoseAlgorithm,
      publicKeyJwk: JSON.parse(row.public_key_jwk) as PublicJwk,
      signCount: row.sign_count,
      label: row.label ?? undefined,
      createdAt: row.created_at,
      lastUsedAt: row.last_used_at ?? undefined,
      expiresAt: row.expires_at,
    }));
  }

  async saveCredential(credential: StoredCredential): Promise<void> {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO passgrant_credentials
         (credential_id, subject, rp_id, alg, public_key_jwk, sign_count, label, created_at, last_used_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
        credential.expiresAt,
      )
      .run();
  }

  async updateCredentialSignCount(credentialId: string, signCount: number, lastUsedAt: number): Promise<void> {
    await this.db
      .prepare(`UPDATE passgrant_credentials SET sign_count = ?, last_used_at = ? WHERE credential_id = ?`)
      .bind(signCount, lastUsedAt, credentialId)
      .run();
  }

  async saveMandate(envelope: MandateEnvelope): Promise<void> {
    const p = envelope.payload;
    const parentId = "parentMandateId" in p ? p.parentMandateId : null;
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO passgrant_mandates
         (mandate_id, root_mandate_id, parent_mandate_id, depth, subject, rp_id, agent_jkt,
          scopes_json, step_up_scopes_json, constraints_json, max_depth, issued_at, expires_at, envelope_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        p.mandateId,
        p.rootMandateId,
        parentId,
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
      .first<{ envelope_json: string }>();
    return row ? (JSON.parse(row.envelope_json) as MandateEnvelope) : null;
  }

  async revoke(mandateId: string, revokedAt: number, reason?: string, expiresAt?: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO passgrant_revocations (mandate_id, revoked_at, reason, expires_at)
         VALUES (?, ?, ?, ?)`,
      )
      .bind(mandateId, revokedAt, reason ?? null, expiresAt ?? revokedAt + 7200)
      .run();
  }

  async isRevoked(mandateId: string): Promise<boolean> {
    const row = await this.db
      .prepare(`SELECT 1 AS hit FROM passgrant_revocations WHERE mandate_id = ?`)
      .bind(mandateId)
      .first<{ hit: number }>();
    return Boolean(row);
  }

  async getRevocation(
    mandateId: string,
  ): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null> {
    const row = await this.db
      .prepare(`SELECT mandate_id, revoked_at, reason FROM passgrant_revocations WHERE mandate_id = ?`)
      .bind(mandateId)
      .first<{ mandate_id: string; revoked_at: number; reason: string | null }>();
    if (!row) return null;
    return { mandateId: row.mandate_id, revokedAt: row.revoked_at, reason: row.reason ?? undefined };
  }

  async createApproval(record: ApprovalRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO passgrant_approvals
         (approval_id, root_mandate_id, mandate_id, subject, rp_id, agent_jkt, agent_name,
          idempotency_key, action_digest, verification_code, method, path, body_hash, scope,
          summary_json, status, created_at, expires_at, decided_at, decided_credential_id, approval_proof)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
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
      .prepare(`SELECT * FROM passgrant_approvals WHERE approval_id = ?`)
      .bind(approvalId)
      .first<{
        approval_id: string;
        root_mandate_id: string;
        mandate_id: string;
        subject: string;
        rp_id: string;
        agent_jkt: string;
        agent_name: string | null;
        idempotency_key: string;
        action_digest: string;
        verification_code: string;
        method: string;
        path: string;
        body_hash: string;
        scope: string;
        summary_json: string;
        status: ApprovalStatus;
        created_at: number;
        expires_at: number;
        decided_at: number | null;
        decided_credential_id: string | null;
        approval_proof: string | null;
      }>();
    if (!row) return null;
    return {
      approvalId: row.approval_id,
      rootMandateId: row.root_mandate_id,
      mandateId: row.mandate_id,
      subject: row.subject,
      rpId: row.rp_id,
      agentJkt: row.agent_jkt,
      agentName: row.agent_name ?? undefined,
      idempotencyKey: row.idempotency_key,
      actionDigest: row.action_digest,
      verificationCode: row.verification_code,
      method: row.method,
      path: row.path,
      bodyHash: row.body_hash,
      scope: row.scope,
      summary: JSON.parse(row.summary_json) as ActionSummary,
      status: row.status,
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      decidedAt: row.decided_at ?? undefined,
      decidedCredentialId: row.decided_credential_id ?? undefined,
      approvalProof: row.approval_proof ?? undefined,
    };
  }

  async updateApproval(record: ApprovalRecord): Promise<void> {
    await this.db
      .prepare(
        `UPDATE passgrant_approvals
         SET status = ?, decided_at = ?, decided_credential_id = ?, approval_proof = ?
         WHERE approval_id = ?`,
      )
      .bind(
        record.status,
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
        `INSERT INTO passgrant_approval_proofs
         (proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at, consumed_at)
         VALUES (?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        record.proofHash,
        record.approvalId,
        record.actionDigest,
        record.agentJkt,
        record.idempotencyKey,
        record.expiresAt,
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
           AND consumed_at IS NULL
           AND expires_at > ?
           AND action_digest = ?
           AND agent_jkt = ?
           AND idempotency_key = ?
         RETURNING proof_hash, approval_id, action_digest, agent_jkt, idempotency_key, expires_at, consumed_at`,
      )
      .bind(
        params.now,
        params.proofHash,
        params.now,
        params.actionDigest,
        params.agentJkt,
        params.idempotencyKey,
      )
      .first<{
        proof_hash: string;
        approval_id: string;
        action_digest: string;
        agent_jkt: string;
        idempotency_key: string;
        expires_at: number;
        consumed_at: number;
      }>();
    if (!row) return null;
    return {
      proofHash: row.proof_hash,
      approvalId: row.approval_id,
      actionDigest: row.action_digest,
      agentJkt: row.agent_jkt,
      idempotencyKey: row.idempotency_key,
      expiresAt: row.expires_at,
      consumedAt: row.consumed_at,
    };
  }

  async consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean> {
    await this.db.prepare(`DELETE FROM passgrant_jti_replay WHERE jti_key = ? AND expires_at <= ?`).bind(jtiKey, now).run();
    const res = await this.db
      .prepare(`INSERT OR IGNORE INTO passgrant_jti_replay (jti_key, expires_at) VALUES (?, ?)`)
      .bind(jtiKey, expiresAt)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async savePushSubscription(sub: PushSubscriptionRecord): Promise<void> {
    const hash = await sha256Hex(sub.endpoint);
    await this.db
      .prepare(
        `INSERT OR REPLACE INTO passgrant_push_subscriptions
         (endpoint_hash, subject, rp_id, endpoint, p256dh, auth, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(hash, sub.subject, sub.rpId, sub.endpoint, sub.keys.p256dh, sub.keys.auth, sub.createdAt, sub.expiresAt)
      .run();
  }

  async listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]> {
    const res = await this.db
      .prepare(
        `SELECT endpoint, p256dh, auth, subject, rp_id, created_at, expires_at
         FROM passgrant_push_subscriptions WHERE subject = ? AND rp_id = ?`,
      )
      .bind(subject, rpId)
      .all<{
        endpoint: string;
        p256dh: string;
        auth: string;
        subject: string;
        rp_id: string;
        created_at: number;
        expires_at: number;
      }>();
    return (res.results ?? []).map((r) => ({
      endpoint: r.endpoint,
      keys: { p256dh: r.p256dh, auth: r.auth },
      subject: r.subject,
      rpId: r.rp_id,
      createdAt: r.created_at,
      expiresAt: r.expires_at,
    }));
  }

  async deletePushSubscription(endpoint: string): Promise<void> {
    const hash = await sha256Hex(endpoint);
    await this.db.prepare(`DELETE FROM passgrant_push_subscriptions WHERE endpoint_hash = ?`).bind(hash).run();
  }

  async pruneExpired(now: number): Promise<number> {
    const stmts = [
      this.db.prepare(`DELETE FROM demo_challenges WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_credentials WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_mandates WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_revocations WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_approvals WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_approval_proofs WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_jti_replay WHERE expires_at <= ?`).bind(now),
      this.db.prepare(`DELETE FROM passgrant_push_subscriptions WHERE expires_at <= ?`).bind(now),
    ];
    const results = await this.db.batch(stmts);
    return results.reduce((sum, r) => sum + (r.meta?.changes ?? 0), 0);
  }
}
