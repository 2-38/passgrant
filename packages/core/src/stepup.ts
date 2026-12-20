import {
  computeActionDigest,
  deriveVerificationCode,
  randomId,
  sha256Base64Url,
} from "./crypto.js";
import {
  type ActionSummary,
  type ApprovalRecord,
  type ApprovalRequiredPayload,
  type ApprovalStore,
  type CredentialStore,
  PassgrantError,
  type WebAuthnAssertionPayload,
} from "./types.js";
import { verifyWebAuthnAssertion } from "./webauthn.js";

export const DEFAULT_APPROVAL_TTL_SECONDS = 300;
export const DEFAULT_APPROVAL_PROOF_TTL_SECONDS = 120;
export const DEFAULT_RETRY_AFTER_MS = 2000;

export async function createStepUpApproval(params: {
  approvalStore: ApprovalStore;
  rpId: string;
  baseUrl: string;
  approverBaseUrl?: string;
  rootMandateId: string;
  mandateId: string;
  subject: string;
  agentJkt: string;
  agentName?: string;
  idempotencyKey: string;
  method: string;
  path: string;
  bodyHash: string;
  scope: string;
  summary: ActionSummary;
  ttlSeconds?: number;
  retryAfterMs?: number;
  now?: number;
}): Promise<{ record: ApprovalRecord; responsePayload: ApprovalRequiredPayload }> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const ttl = params.ttlSeconds ?? DEFAULT_APPROVAL_TTL_SECONDS;
  const retryAfterMs = params.retryAfterMs ?? DEFAULT_RETRY_AFTER_MS;

  const actionDigest = await computeActionDigest({
    rpId: params.rpId,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    summary: params.summary,
    agentJkt: params.agentJkt,
    rootMandateId: params.rootMandateId,
    idempotencyKey: params.idempotencyKey,
  });

  const verificationCode = await deriveVerificationCode(actionDigest);
  const approvalId = randomId("apr");
  const expiresAt = now + ttl;

  const record: ApprovalRecord = {
    approvalId,
    rootMandateId: params.rootMandateId,
    mandateId: params.mandateId,
    subject: params.subject,
    rpId: params.rpId,
    agentJkt: params.agentJkt,
    agentName: params.agentName ?? params.summary.agentName,
    idempotencyKey: params.idempotencyKey,
    actionDigest,
    verificationCode,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    scope: params.scope,
    summary: params.summary,
    status: "pending",
    createdAt: now,
    expiresAt,
  };

  await params.approvalStore.createApproval(record);

  const cleanBase = params.baseUrl.replace(/\/$/, "");
  const cleanApproverBase = (params.approverBaseUrl ?? cleanBase).replace(/\/$/, "");

  const responsePayload: ApprovalRequiredPayload = {
    error: "approval_required",
    approvalId,
    approvalUrl: `${cleanApproverBase}/approve/${approvalId}`,
    verificationCode,
    actionDigest,
    summary: params.summary,
    expiresAt,
    pollUrl: `${cleanBase}/approvals/${approvalId}/status`,
    eventsUrl: `${cleanBase}/approvals/${approvalId}/events`,
    retryAfterMs,
  };

  return { record, responsePayload };
}

export function buildApprovalRequiredResponse(payload: ApprovalRequiredPayload): Response {
  return new Response(JSON.stringify(payload), {
    status: 428,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "Retry-After": String(Math.max(1, Math.ceil(payload.retryAfterMs / 1000))),
    },
  });
}

export async function decideStepUpApproval(params: {
  approvalStore: ApprovalStore;
  credentialStore: CredentialStore;
  approvalId: string;
  decision: "approve" | "reject";
  assertion: WebAuthnAssertionPayload;
  expectedRpId: string;
  expectedOrigins: string[];
  proofTtlSeconds?: number;
  now?: number;
}): Promise<{ record: ApprovalRecord; approvalProof?: string }> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const record = await params.approvalStore.getApproval(params.approvalId);
  if (!record) {
    throw new PassgrantError("approval_not_found", "Approval request not found", 404);
  }
  if (record.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Approval rpId mismatch", 403);
  }
  if (record.status !== "pending") {
    throw new PassgrantError("approval_already_decided", `Approval is already ${record.status}`, 409);
  }
  if (record.expiresAt <= now) {
    record.status = "expired";
    await params.approvalStore.updateApproval(record);
    throw new PassgrantError("approval_expired", "Approval request has expired", 410);
  }

  const credential = await params.credentialStore.getCredential(params.assertion.credentialId);
  if (!credential) {
    throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
  }
  if (credential.subject !== record.subject || credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("credential_subject_mismatch", "Credential does not belong to approval subject", 403);
  }

  // WYSIWYS binding: WebAuthn challenge MUST equal actionDigest (and UV=1 enforced inside)
  const verified = await verifyWebAuthnAssertion({
    assertion: params.assertion,
    credential,
    expectedChallenge: record.actionDigest,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins,
  });

  await params.credentialStore.updateCredentialSignCount(
    credential.credentialId,
    verified.signCount,
    now,
  );

  record.decidedAt = now;
  record.decidedCredentialId = credential.credentialId;

  if (params.decision === "reject") {
    record.status = "rejected";
    record.approvalProof = undefined;
    await params.approvalStore.updateApproval(record);
    return { record };
  }

  // Approved: issue short-lived one-time approvalProof bound to (approvalId, actionDigest, agentJkt, idempotencyKey)
  const approvalProof = randomId("apf", 32);
  const proofHash = await sha256Base64Url(approvalProof);
  const proofTtl = params.proofTtlSeconds ?? DEFAULT_APPROVAL_PROOF_TTL_SECONDS;
  const proofExpiresAt = now + proofTtl;

  record.status = "approved";
  record.approvalProof = approvalProof;
  await params.approvalStore.updateApproval(record);

  await params.approvalStore.saveApprovalProof({
    proofHash,
    approvalId: record.approvalId,
    actionDigest: record.actionDigest,
    agentJkt: record.agentJkt,
    idempotencyKey: record.idempotencyKey,
    expiresAt: proofExpiresAt,
  });

  return { record, approvalProof };
}

export async function verifyAndConsumeApprovalProof(params: {
  approvalStore: ApprovalStore;
  approvalProof: string;
  rpId: string;
  method: string;
  path: string;
  bodyHash: string;
  summary: ActionSummary;
  agentJkt: string;
  rootMandateId: string;
  idempotencyKey: string;
  now?: number;
}): Promise<{ approvalId: string; actionDigest: string }> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  if (!params.approvalProof || !params.idempotencyKey) {
    throw new PassgrantError(
      "missing_approval_proof",
      "Both Approval-Proof and Idempotency-Key headers are required",
      403,
    );
  }

  const actionDigest = await computeActionDigest({
    rpId: params.rpId,
    method: params.method.toUpperCase(),
    path: params.path,
    bodyHash: params.bodyHash,
    summary: params.summary,
    agentJkt: params.agentJkt,
    rootMandateId: params.rootMandateId,
    idempotencyKey: params.idempotencyKey,
  });

  const proofHash = await sha256Base64Url(params.approvalProof.trim());
  const consumed = await params.approvalStore.consumeApprovalProof({
    proofHash,
    actionDigest,
    agentJkt: params.agentJkt,
    idempotencyKey: params.idempotencyKey,
    now,
  });

  if (!consumed) {
    throw new PassgrantError(
      "invalid_or_consumed_approval_proof",
      "Approval-Proof is invalid, expired, mismatched, or already consumed",
      403,
    );
  }

  return { approvalId: consumed.approvalId, actionDigest };
}
