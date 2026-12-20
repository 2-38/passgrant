import {
  computeRevokeChallenge,
  constantTimeEqualStrings,
  deriveVerificationCode,
} from "./digest.js";
import { PassgrantError } from "./errors.js";
import type {
  AllowedCredential,
  ApprovalRecord,
  Decision,
  DecisionResponse,
  PasskeyDriver,
  PushPayload,
  RevokeResponse,
  WebAuthnAssertionPayload,
} from "./types.js";

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface PassgrantApproverClientOptions {
  baseUrl: string;
  passkeyDriver?: PasskeyDriver;
  fetch?: FetchLike;
  defaultHeaders?: Record<string, string>;
}

/**
 * Verifies all local cryptographic invariants on an `ApprovalRecord` (fail-closed):
 * - `webauthn.userVerification === "required"`
 * - `webauthn.challenge === actionDigest`
 * - `deriveVerificationCode(actionDigest) === verificationCode`
 * - `computeRevokeChallenge(rootMandateId) === revokeChallenge`
 * - Optional `expectedActionDigest` constant-time equality check
 */
export function verifyApprovalRecordIntegrity(
  record: ApprovalRecord,
  expectedActionDigest?: string,
): void {
  if (!record.webauthn || record.webauthn.userVerification !== "required") {
    throw new PassgrantError(
      "user_verification_required",
      `WebAuthn userVerification must be 'required' (received '${String(record.webauthn?.userVerification)}')`,
    );
  }
  if (!constantTimeEqualStrings(record.webauthn.challenge, record.actionDigest)) {
    throw new PassgrantError(
      "challenge_mismatch",
      `WebAuthn challenge mismatch (expected ${record.actionDigest}, got ${record.webauthn.challenge})`,
    );
  }
  const derivedCode = deriveVerificationCode(record.actionDigest);
  if (derivedCode !== record.verificationCode) {
    throw new PassgrantError(
      "verification_code_mismatch",
      `verificationCode mismatch (expected ${derivedCode}, got ${record.verificationCode})`,
    );
  }
  const derivedRevoke = computeRevokeChallenge(record.rootMandateId);
  if (!constantTimeEqualStrings(derivedRevoke, record.revokeChallenge)) {
    throw new PassgrantError(
      "revoke_challenge_mismatch",
      `revokeChallenge mismatch (expected ${derivedRevoke}, got ${record.revokeChallenge})`,
    );
  }
  if (
    expectedActionDigest !== undefined &&
    !constantTimeEqualStrings(expectedActionDigest, record.actionDigest)
  ) {
    throw new PassgrantError(
      "action_digest_mismatch",
      `actionDigest mismatch (expected ${expectedActionDigest}, got ${record.actionDigest})`,
    );
  }
}

export class PassgrantApproverClient {
  readonly baseUrl: string;
  private readonly passkeyDriver?: PasskeyDriver;
  private readonly fetchImpl: FetchLike;
  private readonly defaultHeaders: Record<string, string>;

  constructor(options: PassgrantApproverClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, "");
    this.passkeyDriver = options.passkeyDriver;
    this.fetchImpl = options.fetch ?? globalThis.fetch.bind(globalThis);
    this.defaultHeaders = options.defaultHeaders ?? {};
  }

  /** Loads a pending record for display only. The clock returns Unix seconds. */
  async fetchApprovalFromPush(
    push: PushPayload,
    nowSeconds: () => number = () => Math.floor(Date.now() / 1000),
  ): Promise<ApprovalRecord> {
    const { version, approvalId, actionDigest, rpId, verificationCode, expiresAt } = push;
    if (version !== 1 || typeof approvalId !== "string" || !/^[A-Za-z0-9_-]+$/.test(approvalId)) {
      throw new PassgrantError("invalid_push_payload", "Invalid push version or approval ID");
    }
    const record = await this.fetchApproval(approvalId, { expectedActionDigest: actionDigest, redirect: "error" });
    if (
      record.approvalId !== approvalId ||
      (rpId !== undefined && rpId !== record.webauthn.rpId) ||
      (verificationCode !== undefined && verificationCode !== record.verificationCode) ||
      (expiresAt !== undefined && expiresAt !== record.expiresAt)
    ) {
      throw new PassgrantError("invalid_push_payload", "Notification does not match approval");
    }
    const now = nowSeconds();
    if (
      record.status !== "pending" || record.rootMandateRevoked !== false ||
      !Number.isSafeInteger(now) || !Number.isSafeInteger(record.expiresAt) || record.expiresAt <= now
    ) {
      throw new PassgrantError("invalid_push_payload", "Approval is unavailable");
    }
    return record;
  }

  async fetchApproval(
    approvalId: string,
    options?: { expectedActionDigest?: string; redirect?: "error" },
  ): Promise<ApprovalRecord> {
    const url = `${this.baseUrl}/approvals/${encodeURIComponent(approvalId)}`;
    const response = await this.fetchImpl(url, {
      method: "GET",
      ...(options?.redirect && { redirect: options.redirect }),
      headers: {
        ...this.defaultHeaders,
        Accept: "application/json",
        "Cache-Control": "no-store",
      },
    });
    const record = (await this.parseJsonResponse<ApprovalRecord>(response)) as ApprovalRecord;
    verifyApprovalRecordIntegrity(record, options?.expectedActionDigest);
    return record;
  }

  async submitDecision(
    approvalId: string,
    decision: Decision,
    assertion: WebAuthnAssertionPayload,
  ): Promise<DecisionResponse> {
    const url = `${this.baseUrl}/approvals/${encodeURIComponent(approvalId)}/decide`;
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        ...this.defaultHeaders,
        "Content-Type": "application/json; charset=utf-8",
        Accept: "application/json",
      },
      body: JSON.stringify({ decision, assertion }),
    });
    return this.parseJsonResponse<DecisionResponse>(response);
  }

  async decide(
    record: ApprovalRecord,
    decision: Decision,
    options?: { expectedActionDigest?: string },
  ): Promise<DecisionResponse> {
    verifyApprovalRecordIntegrity(record, options?.expectedActionDigest);
    if (!this.passkeyDriver) {
      throw new PassgrantError("passkey_unavailable", "No PasskeyDriver configured");
    }
    const assertion = await this.passkeyDriver.assert({
      rpId: record.webauthn.rpId,
      challenge: record.actionDigest,
      userVerification: "required",
      allowCredentials: record.webauthn.allowCredentials ?? [],
      timeoutMs: record.webauthn.timeout,
    });
    return this.submitDecision(record.approvalId, decision, assertion);
  }

  async approve(
    record: ApprovalRecord,
    options?: { expectedActionDigest?: string },
  ): Promise<DecisionResponse> {
    return this.decide(record, "approve", options);
  }

  async reject(
    record: ApprovalRecord,
    options?: { expectedActionDigest?: string },
  ): Promise<DecisionResponse> {
    return this.decide(record, "reject", options);
  }

  async revokeRootMandate(
    rootMandateId: string,
    options?: {
      rpId?: string;
      allowCredentials?: AllowedCredential[];
      reason?: string;
      assertion?: WebAuthnAssertionPayload;
    },
  ): Promise<RevokeResponse> {
    const reason = options?.reason ?? "kill_switch_from_native_app";
    let assertion = options?.assertion;
    if (!assertion) {
      if (!this.passkeyDriver) {
        throw new PassgrantError("passkey_unavailable", "No PasskeyDriver configured");
      }
      const effectiveRpId = options?.rpId ?? new URL(this.baseUrl).hostname;
      const revokeChallenge = computeRevokeChallenge(rootMandateId);
      assertion = await this.passkeyDriver.assert({
        rpId: effectiveRpId,
        challenge: revokeChallenge,
        userVerification: "required",
        allowCredentials: options?.allowCredentials ?? [],
      });
    }

    const url = `${this.baseUrl}/mandates/${encodeURIComponent(rootMandateId)}/revoke`;
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: {
        ...this.defaultHeaders,
        "Content-Type": "application/json; charset=utf-8",
        Accept: "application/json",
      },
      body: JSON.stringify({ reason, assertion }),
    });
    return this.parseJsonResponse<RevokeResponse>(response);
  }

  private async parseJsonResponse<T>(response: Response): Promise<T> {
    const text = await response.text();
    if (!response.ok) {
      let code: string | undefined;
      let message: string | undefined;
      try {
        const parsed = JSON.parse(text) as { error?: unknown; message?: unknown };
        if (typeof parsed.error === "string") code = parsed.error;
        if (typeof parsed.message === "string") message = parsed.message;
      } catch {
        // Non-JSON error body
      }
      throw new PassgrantError(
        code ?? "http_error",
        message ?? `HTTP error ${response.status}`,
        response.status,
      );
    }
    try {
      return JSON.parse(text) as T;
    } catch (err) {
      throw new PassgrantError(
        "decoding_error",
        `Failed to parse JSON response: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }
}

/** Functional convenience wrapper matching `docs/native-approver-sdk.md` §2.3. */
export async function fetchApproval(
  baseUrl: string,
  approvalId: string,
  options?: { expectedActionDigest?: string; fetch?: FetchLike; defaultHeaders?: Record<string, string> },
): Promise<ApprovalRecord> {
  const client = new PassgrantApproverClient({
    baseUrl,
    fetch: options?.fetch,
    defaultHeaders: options?.defaultHeaders,
  });
  return client.fetchApproval(approvalId, { expectedActionDigest: options?.expectedActionDigest });
}

/** Functional convenience wrapper matching `docs/native-approver-sdk.md` §2.3. */
export async function decideApproval(
  baseUrl: string,
  approvalId: string,
  decision: Decision,
  options: {
    passkeyDriver: PasskeyDriver;
    expectedActionDigest?: string;
    fetch?: FetchLike;
    defaultHeaders?: Record<string, string>;
  },
): Promise<DecisionResponse> {
  const client = new PassgrantApproverClient({
    baseUrl,
    passkeyDriver: options.passkeyDriver,
    fetch: options.fetch,
    defaultHeaders: options.defaultHeaders,
  });
  const record = await client.fetchApproval(approvalId, {
    expectedActionDigest: options.expectedActionDigest,
  });
  return client.decide(record, decision, { expectedActionDigest: options.expectedActionDigest });
}

/** Functional convenience wrapper matching `docs/native-approver-sdk.md` §2.3. */
export async function revokeRootMandate(
  baseUrl: string,
  rootMandateId: string,
  options: {
    passkeyDriver?: PasskeyDriver;
    rpId?: string;
    allowCredentials?: AllowedCredential[];
    reason?: string;
    assertion?: WebAuthnAssertionPayload;
    fetch?: FetchLike;
    defaultHeaders?: Record<string, string>;
  },
): Promise<RevokeResponse> {
  const client = new PassgrantApproverClient({
    baseUrl,
    passkeyDriver: options.passkeyDriver,
    fetch: options.fetch,
    defaultHeaders: options.defaultHeaders,
  });
  return client.revokeRootMandate(rootMandateId, options);
}
