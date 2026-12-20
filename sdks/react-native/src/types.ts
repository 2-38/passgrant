export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired";
export type Decision = "approve" | "reject";
export type RiskLevel = "low" | "medium" | "high";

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
  risk?: RiskLevel;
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

export interface AllowedCredential {
  type: "public-key";
  id: string;
}

export interface WebAuthnOptions {
  rpId: string;
  challenge: string;
  userVerification: "required" | string;
  timeout?: number;
  allowCredentials?: AllowedCredential[];
}

export interface ApprovalRecord {
  approvalId: string;
  rootMandateId: string;
  mandateId: string;
  rootMandateRevoked: boolean;
  revokeChallenge: string;
  agentName: string;
  agentJkt: string;
  verificationCode: string;
  actionDigest: string;
  method: string;
  path: string;
  scope: string;
  summary: ActionSummary;
  status: ApprovalStatus;
  createdAt: number;
  expiresAt: number;
  decidedAt?: number;
  webauthn: WebAuthnOptions;
}

export interface WebAuthnAssertionPayload {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle?: string;
}

export interface DecisionResponse {
  approvalId: string;
  status: ApprovalStatus;
  decidedAt?: number;
}

export interface RevokeResponse {
  mandateId: string;
  revoked: boolean;
  revokedAt: number;
  reason: string;
}

export interface PushPayload {
  provider: "apns" | "fcm" | "expo";
  version: number;
  approvalId: string;
  approvalUrl?: string;
  rpId?: string;
  verificationCode?: string;
  actionDigest?: string;
  title?: string;
  body?: string;
  expiresAt?: number;
}

export interface PasskeyRequest {
  rpId: string;
  challenge: string;
  userVerification: "required";
  allowCredentials: AllowedCredential[];
  timeoutMs?: number;
}

export interface PasskeyDriver {
  assert(request: PasskeyRequest): Promise<WebAuthnAssertionPayload>;
}
