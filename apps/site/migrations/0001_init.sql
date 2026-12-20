-- passgrant.2-38.com ephemeral sandbox schema (Cloudflare D1 / SQLite)
-- Zero PII: subjects are opaque random demo handles, and all records expire automatically.

CREATE TABLE IF NOT EXISTS demo_challenges (
  challenge TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('register', 'login')),
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_demo_challenges_exp ON demo_challenges (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_credentials (
  credential_id TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  alg INTEGER NOT NULL,
  public_key_jwk TEXT NOT NULL,
  sign_count INTEGER NOT NULL DEFAULT 0,
  label TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passgrant_credentials_subject_rp
  ON passgrant_credentials (subject, rp_id);
CREATE INDEX IF NOT EXISTS idx_passgrant_credentials_exp
  ON passgrant_credentials (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_mandates (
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
);
CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_root
  ON passgrant_mandates (root_mandate_id);
CREATE INDEX IF NOT EXISTS idx_passgrant_mandates_exp
  ON passgrant_mandates (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_revocations (
  mandate_id TEXT PRIMARY KEY,
  revoked_at INTEGER NOT NULL,
  reason TEXT,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passgrant_revocations_exp
  ON passgrant_revocations (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_approvals (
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
);
CREATE INDEX IF NOT EXISTS idx_passgrant_approvals_exp
  ON passgrant_approvals (expires_at);
CREATE INDEX IF NOT EXISTS idx_passgrant_approvals_root
  ON passgrant_approvals (root_mandate_id);

CREATE TABLE IF NOT EXISTS passgrant_approval_proofs (
  proof_hash TEXT PRIMARY KEY,
  approval_id TEXT NOT NULL,
  action_digest TEXT NOT NULL,
  agent_jkt TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_passgrant_proofs_exp
  ON passgrant_approval_proofs (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_jti_replay (
  jti_key TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passgrant_jti_exp
  ON passgrant_jti_replay (expires_at);

CREATE TABLE IF NOT EXISTS passgrant_push_subscriptions (
  endpoint_hash TEXT PRIMARY KEY,
  subject TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  p256dh TEXT NOT NULL,
  auth TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passgrant_push_subject_rp
  ON passgrant_push_subscriptions (subject, rp_id);
CREATE INDEX IF NOT EXISTS idx_passgrant_push_exp
  ON passgrant_push_subscriptions (expires_at);
