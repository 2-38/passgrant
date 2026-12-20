export type AgentKeyAlgorithm = "Ed25519" | "ES256";
export type CoseAlgorithm = -7 | -8;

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
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string;
}

export interface WebAuthnRegistrationPayload {
  credentialId: string;
  clientDataJSON: string;
  attestationObject: string;
}

export interface RootMandateEnvelope {
  payload: RootMandatePayload;
  agentPublicKey: PublicJwk;
  proof: {
    type: "webauthn";
    assertion: WebAuthnAssertionPayload;
  };
}

export interface SubMandateEnvelope {
  payload: SubMandatePayload;
  agentPublicKey: PublicJwk;
  proof: {
    type: "agent";
    alg: AgentKeyAlgorithm;
    signature: string;
  };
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
  expiresAt: number;
}

export interface DemoChallengeRecord {
  challenge: string;
  kind: "register" | "login";
  subject: string;
  rpId: string;
  createdAt: number;
  expiresAt: number;
}

export interface PushSubscriptionRecord {
  endpoint: string;
  keys: {
    p256dh: string;
    auth: string;
  };
  subject: string;
  rpId: string;
  createdAt: number;
  expiresAt: number;
}

export interface SiteStore {
  saveChallenge(record: DemoChallengeRecord): Promise<void>;
  consumeChallenge(challenge: string, kind: "register" | "login", now: number): Promise<DemoChallengeRecord | null>;

  getCredential(credentialId: string): Promise<StoredCredential | null>;
  listCredentialsBySubject(subject: string, rpId: string): Promise<StoredCredential[]>;
  saveCredential(credential: StoredCredential): Promise<void>;
  updateCredentialSignCount(credentialId: string, signCount: number, lastUsedAt: number): Promise<void>;

  saveMandate(envelope: MandateEnvelope): Promise<void>;
  getMandate(mandateId: string): Promise<MandateEnvelope | null>;

  revoke(mandateId: string, revokedAt: number, reason?: string, expiresAt?: number): Promise<void>;
  isRevoked(mandateId: string): Promise<boolean>;
  getRevocation(mandateId: string): Promise<{ mandateId: string; revokedAt: number; reason?: string } | null>;

  createApproval(record: ApprovalRecord): Promise<void>;
  getApproval(approvalId: string): Promise<ApprovalRecord | null>;
  updateApproval(record: ApprovalRecord): Promise<void>;
  saveApprovalProof(record: ApprovalProofRecord): Promise<void>;
  consumeApprovalProof(params: {
    proofHash: string;
    actionDigest: string;
    agentJkt: string;
    idempotencyKey: string;
    now: number;
  }): Promise<ApprovalProofRecord | null>;

  consumeJti(jtiKey: string, expiresAt: number, now: number): Promise<boolean>;

  savePushSubscription(sub: PushSubscriptionRecord): Promise<void>;
  listPushSubscriptions(subject: string, rpId: string): Promise<PushSubscriptionRecord[]>;
  deletePushSubscription(endpoint: string): Promise<void>;

  pruneExpired(now: number): Promise<number>;
}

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

export interface WorkerEnv {
  DB?: D1Database;
  APP_ORIGIN?: string;
  WEBAUTHN_RP_ID?: string;
  WEBAUTHN_RP_NAME?: string;
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY_JWK?: string;
  VAPID_SUBJECT?: string;
}
