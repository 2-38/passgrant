import type {
  ActionSummary,
  ApprovalProofRecord,
  ApprovalRecord,
  ApprovalStatus,
  CoseAlgorithm,
  MandateEnvelope,
  PublicJwk,
  PushSubscriptionRecord,
  StoredCredential,
} from "@passgrant/core";

/**
 * Result returned by `pruneExpired()` on production SQL stores.
 */
export interface PruneExpiredResult {
  expiredApprovalsMarked: number;
  prunedProofs: number;
  prunedJtis: number;
}

/**
 * SQLite / Cloudflare D1 DDL statements aligned 1-to-1 with `sql/0001_init.sql`.
 */
export const PASSGRANT_SQL_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS passgrant_credentials (
  credential_id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  alg INTEGER NOT NULL,
  public_key_jwk TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  label TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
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
  scopes_json TEXT NOT NULL,
  step_up_scopes_json TEXT NOT NULL,
  constraints_json TEXT NOT NULL,
  max_depth INTEGER NOT NULL DEFAULT 0,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  envelope_json TEXT NOT NULL,
  created_at INTEGER NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_root
  ON passgrant_mandates (root_mandate_id)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_subject_rp
  ON passgrant_mandates (subject, rp_id)`,
  `CREATE TABLE IF NOT EXISTS passgrant_revocations (
  mandate_id TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL,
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
  summary_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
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
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_proofs_exp
  ON passgrant_approval_proofs (expires_at)`,
  `CREATE TABLE IF NOT EXISTS passgrant_jti_replay (
  jti_key TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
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
  created_at INTEGER NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_passgrant_push_subject_rp
  ON passgrant_push_subscriptions (subject, rp_id)`,
];

/**
 * Complete SQLite / Cloudflare D1 DDL script matching `sql/0001_init.sql`.
 */
export const PASSGRANT_SQL_SCHEMA: string = `${PASSGRANT_SQL_STATEMENTS.join(";\n\n")};\n`;

export type RawTimestamp = number | bigint | string | Date;

export interface CredentialRow {
  credential_id: string;
  subject: string;
  rp_id: string;
  alg: number | bigint;
  public_key_jwk: string | PublicJwk;
  sign_count: number | bigint;
  label: string | null;
  created_at: RawTimestamp;
  last_used_at: RawTimestamp | null;
}

export interface MandateRow {
  envelope_json: string | MandateEnvelope;
}

export interface RevocationRow {
  mandate_id: string;
  revoked_at: RawTimestamp;
  reason: string | null;
}

export interface ApprovalRow {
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
  summary_json: string | ActionSummary;
  status: ApprovalStatus;
  created_at: RawTimestamp;
  expires_at: RawTimestamp;
  decided_at: RawTimestamp | null;
  decided_credential_id: string | null;
  approval_proof: string | null;
}

export interface ApprovalProofRow {
  proof_hash: string;
  approval_id: string;
  action_digest: string;
  agent_jkt: string;
  idempotency_key: string;
  expires_at: RawTimestamp;
  consumed_at: RawTimestamp | null;
}

export interface PushSubscriptionRow {
  endpoint: string;
  p256dh: string;
  auth: string;
  subject: string;
  rp_id: string;
  created_at: RawTimestamp;
}

export function nowSeconds(nowFn?: () => number): number {
  return nowFn ? nowFn() : Math.floor(Date.now() / 1000);
}

export function toUnixSeconds(value: RawTimestamp): number {
  if (typeof value === "number") return value;
  if (typeof value === "bigint") return Number(value);
  if (value instanceof Date) return Math.floor(value.getTime() / 1000);
  const asNum = Number(value);
  if (!Number.isNaN(asNum) && value.trim() !== "") return asNum;
  const parsedMs = Date.parse(value);
  if (!Number.isNaN(parsedMs)) return Math.floor(parsedMs / 1000);
  throw new Error(`Invalid timestamp value from database: ${String(value)}`);
}

export function parseJsonColumn<T>(value: string | T): T {
  if (typeof value === "string") {
    return JSON.parse(value) as T;
  }
  return structuredClone(value);
}

export function mapCredentialRow(row: CredentialRow): StoredCredential {
  const credential: StoredCredential = {
    credentialId: row.credential_id,
    subject: row.subject,
    rpId: row.rp_id,
    alg: Number(row.alg) as CoseAlgorithm,
    publicKeyJwk: parseJsonColumn<PublicJwk>(row.public_key_jwk),
    signCount: Number(row.sign_count),
    createdAt: toUnixSeconds(row.created_at),
  };
  if (row.label !== null && row.label !== undefined) {
    credential.label = row.label;
  }
  if (row.last_used_at !== null && row.last_used_at !== undefined) {
    credential.lastUsedAt = toUnixSeconds(row.last_used_at);
  }
  return credential;
}

export function mapMandateRow<T extends MandateEnvelope = MandateEnvelope>(row: MandateRow): T {
  return parseJsonColumn<T>(row.envelope_json as string | T);
}

export function mapRevocationRow(row: RevocationRow): {
  mandateId: string;
  revokedAt: number;
  reason?: string;
} {
  const result: { mandateId: string; revokedAt: number; reason?: string } = {
    mandateId: row.mandate_id,
    revokedAt: toUnixSeconds(row.revoked_at),
  };
  if (row.reason !== null && row.reason !== undefined) {
    result.reason = row.reason;
  }
  return result;
}

export function mapApprovalRow(row: ApprovalRow): ApprovalRecord {
  const record: ApprovalRecord = {
    approvalId: row.approval_id,
    rootMandateId: row.root_mandate_id,
    mandateId: row.mandate_id,
    subject: row.subject,
    rpId: row.rp_id,
    agentJkt: row.agent_jkt,
    idempotencyKey: row.idempotency_key,
    actionDigest: row.action_digest,
    verificationCode: row.verification_code,
    method: row.method,
    path: row.path,
    bodyHash: row.body_hash,
    scope: row.scope,
    summary: parseJsonColumn<ActionSummary>(row.summary_json),
    status: row.status,
    createdAt: toUnixSeconds(row.created_at),
    expiresAt: toUnixSeconds(row.expires_at),
  };
  if (row.agent_name !== null && row.agent_name !== undefined) {
    record.agentName = row.agent_name;
  }
  if (row.decided_at !== null && row.decided_at !== undefined) {
    record.decidedAt = toUnixSeconds(row.decided_at);
  }
  if (row.decided_credential_id !== null && row.decided_credential_id !== undefined) {
    record.decidedCredentialId = row.decided_credential_id;
  }
  if (row.approval_proof !== null && row.approval_proof !== undefined) {
    record.approvalProof = row.approval_proof;
  }
  return record;
}

export function mapApprovalProofRow(row: ApprovalProofRow): ApprovalProofRecord {
  const record: ApprovalProofRecord = {
    proofHash: row.proof_hash,
    approvalId: row.approval_id,
    actionDigest: row.action_digest,
    agentJkt: row.agent_jkt,
    idempotencyKey: row.idempotency_key,
    expiresAt: toUnixSeconds(row.expires_at),
  };
  if (row.consumed_at !== null && row.consumed_at !== undefined) {
    record.consumedAt = toUnixSeconds(row.consumed_at);
  }
  return record;
}

export function mapPushSubscriptionRow(row: PushSubscriptionRow): PushSubscriptionRecord {
  return {
    endpoint: row.endpoint,
    keys: {
      p256dh: row.p256dh,
      auth: row.auth,
    },
    subject: row.subject,
    rpId: row.rp_id,
    createdAt: toUnixSeconds(row.created_at),
  };
}
