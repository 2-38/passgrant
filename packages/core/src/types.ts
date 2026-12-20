export type AgentKeyAlgorithm = "Ed25519" | "ES256";

export type CoseAlgorithm = -7 | -8; // -7 = ES256 (P-256), -8 = EdDSA (Ed25519)

export interface PublicJwk {
  kty: "OKP" | "EC";
  crv: "Ed25519" | "P-256";
  x: string;
  y?: string;
  alg?: string;
}

export interface AgentKeyPair {
  algorithm: AgentKeyAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicJwk: PublicJwk;
  jkt: string;
}

export interface MandateConstraints {
  maxAmount?: number;
  currency?: string;
  allowedHosts?: string[];
  allowedPaths?: string[];
  allowedMethods?: string[];
  maxRequests?: number;
  [key: string]: unknown;
}

export interface RootMandatePayload {
  v: 1;
  mandateId: string;
  rootMandateId: string;
  depth: 0;
  subject: string;
  rpId: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  maxDepth: number;
  issuedAt: number;
  expiresAt: number;
}

export interface SubMandatePayload {
  v: 1;
  mandateId: string;
  rootMandateId: string;
  parentMandateId: string;
  depth: number;
  subject: string;
  rpId: string;
  agentJkt: string;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  maxDepth: number;
  issuedAt: number;
  expiresAt: number;
}

export type MandatePayload = RootMandatePayload | SubMandatePayload;

export interface WebAuthnAssertionPayload {
  credentialId: string;
  clientDataJSON: string; // base64url
  authenticatorData: string; // base64url
  signature: string; // base64url (DER for ES256, raw 64B for EdDSA)
  userHandle?: string;
}

export interface RootMandateProof {
  type: "webauthn";
  assertion: WebAuthnAssertionPayload;
}

export interface SubMandateProof {
  type: "agent";
  alg: AgentKeyAlgorithm;
  signature: string; // base64url
}

export interface RootMandateEnvelope {
  payload: RootMandatePayload;
  agentPublicKey: PublicJwk;
  proof: RootMandateProof;
}

export interface SubMandateEnvelope {
  payload: SubMandatePayload;
  agentPublicKey: PublicJwk;
  proof: SubMandateProof;
}

export type MandateEnvelope = RootMandateEnvelope | SubMandateEnvelope;
export type MandateChain = [RootMandateEnvelope, ...SubMandateEnvelope[]];

export interface DpopPayload {
  htm: string;
  htu: string;
  iat: number;
  jti: string;
  bodyHash: string;
}

export interface ActionSummaryField {
  label: string;
  value: string;
}

export interface ActionSummary {
  title: string;
  description?: string;
  agentName?: string;
  resource?: string;
  amount?: string;
  risk?: "low" | "medium" | "high";
  fields?: ActionSummaryField[];
  [key: string]: unknown;
}

export interface ActionDigestInput {
  rpId: string;
  method: string;
  path: string;
  bodyHash: string;
  summary: ActionSummary;
  agentJkt: string;
  rootMandateId: string;
  idempotencyKey: string;
}

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";

export interface ApprovalRecord {
  approvalId: string;
  rootMandateId: string;
  mandateId: string;
  subject: string;
  rpId: string;
  agentJkt: string;
  agentName?: string;
  idempotencyKey: string;
  actionDigest: string;
  verificationCode: string;
  method: string;
  path: string;
  bodyHash: string;
  scope: string;
  summary: ActionSummary;
  status: ApprovalStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number;
  decidedCredentialId?: string;
  approvalProof?: string;
}

export interface ApprovalRequiredPayload {
  error: "approval_required";
  approvalId: string;
  approvalUrl: string;
  verificationCode: string;
  actionDigest: string;
  summary: ActionSummary;
  expiresAt: number;
  pollUrl: string;
  eventsUrl?: string;
  retryAfterMs: number;
}

export interface ApprovalProofRecord {
  proofHash: string;
  approvalId: string;
  actionDigest: string;
  agentJkt: string;
  idempotencyKey: string;
  expiresAt: number;
  consumedAt?: number;
}

export interface StoredCredential {
  credentialId: string;
  subject: string;
  rpId: string;
  alg: CoseAlgorithm;
  publicKeyJwk: PublicJwk;
  signCount: number;
  label?: string;
  createdAt: number;
  lastUsedAt?: number;
}

export interface PushSubscriptionRecord {
  endpoint: string;
  keys: {
    p256dh: string; // base64url uncompressed P-256 public key (65 bytes)
    auth: string; // base64url 16-byte auth secret
  };
  subject: string;
  rpId: string;
  createdAt: number;
}

export interface CredentialStore {
  getCredential(credentialId: string): Promise<StoredCredential | null>;
  listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]>;
  saveCredential(credential: StoredCredential): Promise<void>;
  updateCredentialSignCount(credentialId: string, signCount: number, lastUsedAt: number): Promise<void>;
}

export interface MandateStore {
  saveMandate(envelope: MandateEnvelope): Promise<void>;
  getMandate(mandateId: string): Promise<MandateEnvelope | null>;
  listRootMandatesBySubject(subject: string, rpId: string): Promise<RootMandateEnvelope[]>;
}

export interface RevocationStore {
  revoke(mandateId: string, revokedAt: number, reason?: string): Promise<void>;
  isRevoked(mandateId: string): Promise<boolean>;
  getRevocation(mandateId: string): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null>;
}

export interface ApprovalStore {
  createApproval(record: ApprovalRecord): Promise<void>;
  getApproval(approvalId: string): Promise<ApprovalRecord | null>;
  listApprovalsBySubject(subject: string, rpId: string): Promise<ApprovalRecord[]>;
  updateApproval(record: ApprovalRecord): Promise<void>;
  saveApprovalProof(record: ApprovalProofRecord): Promise<void>;
  consumeApprovalProof(params: {
    proofHash: string;
    actionDigest: string;
    agentJkt: string;
    idempotencyKey: string;
    now: number;
  }): Promise<ApprovalProofRecord | null>;
}

export interface JtiStore {
  /** Atomically records a jti until expiresAt; returns false if already seen (replay). */
  consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean>;
}

export interface PushSubscriptionStore {
  savePushSubscription(sub: PushSubscriptionRecord): Promise<void>;
  listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]>;
  deletePushSubscription(endpoint: string): Promise<void>;
}

export interface PassgrantStore
  extends CredentialStore,
    MandateStore,
    RevocationStore,
    ApprovalStore,
    JtiStore,
    PushSubscriptionStore {}

export class PassgrantError extends Error {
  readonly code: string;
  readonly status: number;

  constructor(code: string, message: string, status = 403) {
    super(message);
    this.name = "PassgrantError";
    this.code = code;
    this.status = status;
  }
}
