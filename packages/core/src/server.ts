import { computeBodyHash, verifyDpopProof } from "./dpop.js";
import { decodeMandateChainHeader, type VerifiedMandateChain, verifyMandateChain } from "./mandate.js";
import {
  buildApprovalRequiredResponse,
  createStepUpApproval,
  decideStepUpApproval,
  verifyAndConsumeApprovalProof,
} from "./stepup.js";
import {
  type ActionSummary,
  type ApprovalRecord,
  type MandateChain,
  PassgrantError,
  type PassgrantStore,
  type WebAuthnAssertionPayload,
} from "./types.js";
import { sha256Base64Url } from "./crypto.js";
import { verifyWebAuthnAssertion } from "./webauthn.js";

export const DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";

export interface PassgrantServerOptions {
  rpId: string;
  expectedOrigins: string[];
  baseUrl: string;
  approverBaseUrl?: string;
  store: PassgrantStore;
  approvalTtlSeconds?: number;
  approvalProofTtlSeconds?: number;
  retryAfterMs?: number;
  now?: () => number;
  onApprovalRequested?: (record: ApprovalRecord) => void | Promise<void>;
  onApprovalDecided?: (record: ApprovalRecord) => void | Promise<void>;
  onMandateRevoked?: (info: { mandateId: string; revokedAt: number; reason?: string }) => void | Promise<void>;
  /** Optional hook allowing app session authentication to trigger Kill Switch without an extra passkey prompt. */
  authorizeRevoke?: (request: Request, mandateId: string) => boolean | Promise<boolean>;
}

export interface AuthenticatedAgentContext {
  mandate: VerifiedMandateChain;
  method: string;
  url: string;
  path: string;
  bodyBytes: Uint8Array;
  bodyHash: string;
  dpopJti: string;
}

export interface ProtectRouteOptions {
  scope: string;
  /** Optional function to build structured WYSIWYS summary for Step-Up approvals. */
  buildSummary?: (ctx: AuthenticatedAgentContext) => ActionSummary | Promise<ActionSummary>;
  /** Force Step-Up even if the scope is in `mandate.scopes`. */
  alwaysStepUp?: boolean;
  /** Optional amount check against `constraints.maxAmount` and `constraints.currency`. */
  extractAmount?: (ctx: AuthenticatedAgentContext) => { amount: number; currency?: string } | null;
}

export async function computeRevokeChallenge(mandateId: string): Promise<string> {
  return sha256Base64Url(`${DOMAIN_REVOKE_V1}${mandateId}`);
}

export class PassgrantServer {
  private readonly opts: PassgrantServerOptions;
  private readonly sseListeners = new Map<string, Set<(record: ApprovalRecord) => void>>();

  constructor(options: PassgrantServerOptions) {
    this.opts = options;
  }

  get store(): PassgrantStore {
    return this.opts.store;
  }

  private now(): number {
    return this.opts.now ? this.opts.now() : Math.floor(Date.now() / 1000);
  }

  async authenticateRequest(
    request: Request,
    preReadBody?: Uint8Array,
    enforceResourceConstraints = true,
  ): Promise<AuthenticatedAgentContext> {
    const mandateHeader = request.headers.get("X-Passgrant-Mandate");
    if (!mandateHeader) {
      throw new PassgrantError("missing_mandate", "Missing X-Passgrant-Mandate header", 401);
    }
    const dpopHeader = request.headers.get("DPoP");
    if (!dpopHeader) {
      throw new PassgrantError("missing_dpop", "Missing DPoP header", 401);
    }

    const chain: MandateChain = decodeMandateChainHeader(mandateHeader);
    const now = this.now();

    const verifiedMandate = await verifyMandateChain({
      chain,
      expectedRpId: this.opts.rpId,
      expectedOrigins: this.opts.expectedOrigins,
      credentialStore: this.opts.store,
      revocationStore: this.opts.store,
      now,
    });

    const bodyBytes =
      preReadBody ?? new Uint8Array(await request.clone().arrayBuffer());
    const bodyHash = await computeBodyHash(bodyBytes);

    const dpop = await verifyDpopProof({
      proof: dpopHeader,
      expectedMethod: request.method,
      expectedUrl: request.url,
      expectedBodyHash: bodyHash,
      publicJwk: verifiedMandate.leafAgentPublicKey,
      agentJkt: verifiedMandate.leafAgentJkt,
      jtiStore: this.opts.store,
      now,
    });

    const parsedUrl = new URL(request.url);
    const path = `${parsedUrl.pathname}${parsedUrl.search}`;

    // Enforce transport-level mandate constraints on resource endpoints (not protocol status/events endpoints)
    if (enforceResourceConstraints) {
      this.enforceTransportConstraints(verifiedMandate, request.method, parsedUrl.host, parsedUrl.pathname);
    }

    return {
      mandate: verifiedMandate,
      method: request.method.toUpperCase(),
      url: request.url,
      path,
      bodyBytes,
      bodyHash,
      dpopJti: dpop.jti,
    };
  }

  private enforceTransportConstraints(
    mandate: VerifiedMandateChain,
    method: string,
    host: string,
    pathname: string,
  ): void {
    const c = mandate.constraints;
    if (c.allowedMethods && !c.allowedMethods.map((m) => m.toUpperCase()).includes(method.toUpperCase())) {
      throw new PassgrantError("method_not_allowed_by_mandate", `Method ${method} not permitted`, 403);
    }
    if (c.allowedHosts && !c.allowedHosts.includes(host)) {
      throw new PassgrantError("host_not_allowed_by_mandate", `Host ${host} not permitted`, 403);
    }
    if (c.allowedPaths) {
      const ok = c.allowedPaths.some(
        (p) => pathname === p || (p.endsWith("/") && pathname.startsWith(p)) || pathname.startsWith(`${p}/`),
      );
      if (!ok) {
        throw new PassgrantError("path_not_allowed_by_mandate", `Path ${pathname} not permitted`, 403);
      }
    }
  }

  /**
   * Wraps an existing Web Standard handler with Passgrant Mandate + DPoP + Scope + Step-Up verification.
   */
  protect(
    options: ProtectRouteOptions,
    handler: (
      request: Request,
      ctx: AuthenticatedAgentContext & { approvalId?: string },
    ) => Response | Promise<Response>,
  ): (request: Request) => Promise<Response> {
    return async (request: Request): Promise<Response> => {
      try {
        const ctx = await this.authenticateRequest(request);

        // Optional amount constraint check
        if (options.extractAmount) {
          const extracted = options.extractAmount(ctx);
          if (extracted) {
            if (
              ctx.mandate.constraints.maxAmount !== undefined &&
              extracted.amount > ctx.mandate.constraints.maxAmount
            ) {
              throw new PassgrantError(
                "amount_exceeds_mandate",
                `Amount ${extracted.amount} exceeds mandate maxAmount ${ctx.mandate.constraints.maxAmount}`,
                403,
              );
            }
            if (
              ctx.mandate.constraints.currency !== undefined &&
              extracted.currency !== undefined &&
              extracted.currency !== ctx.mandate.constraints.currency
            ) {
              throw new PassgrantError(
                "currency_mismatch",
                `Currency ${extracted.currency} does not match mandate currency ${ctx.mandate.constraints.currency}`,
                403,
              );
            }
          }
        }

        const hasDirectScope = ctx.mandate.scopes.includes(options.scope);
        const hasStepUpScope = ctx.mandate.stepUpScopes.includes(options.scope);

        if (!hasDirectScope && !hasStepUpScope) {
          throw new PassgrantError(
            "insufficient_scope",
            `Mandate does not grant scope '${options.scope}'`,
            403,
          );
        }

        const needsStepUp = options.alwaysStepUp || (!hasDirectScope && hasStepUpScope);
        if (!needsStepUp) {
          return await handler(request, ctx);
        }

        // Step-Up required: derive WYSIWYS summary
        const summary: ActionSummary = options.buildSummary
          ? await options.buildSummary(ctx)
          : {
              title: `${ctx.method} ${ctx.path}`,
              resource: ctx.path,
            };

        const approvalProofHeader = request.headers.get("Approval-Proof");
        const idempotencyKey = request.headers.get("Idempotency-Key");

        if (approvalProofHeader) {
          if (!idempotencyKey) {
            throw new PassgrantError(
              "missing_idempotency_key",
              "Idempotency-Key header is required when sending Approval-Proof",
              400,
            );
          }
          const consumed = await verifyAndConsumeApprovalProof({
            approvalStore: this.opts.store,
            approvalProof: approvalProofHeader,
            rpId: this.opts.rpId,
            method: ctx.method,
            path: ctx.path,
            bodyHash: ctx.bodyHash,
            summary,
            agentJkt: ctx.mandate.leafAgentJkt,
            rootMandateId: ctx.mandate.rootMandateId,
            idempotencyKey,
            now: this.now(),
          });
          return await handler(request, { ...ctx, approvalId: consumed.approvalId });
        }

        // No Approval-Proof yet: require Idempotency-Key (or generate one and return it in summary/header)
        const effectiveIdempotencyKey = idempotencyKey || `idk_${ctx.dpopJti}`;
        const { record, responsePayload } = await createStepUpApproval({
          approvalStore: this.opts.store,
          rpId: this.opts.rpId,
          baseUrl: this.opts.baseUrl,
          approverBaseUrl: this.opts.approverBaseUrl,
          rootMandateId: ctx.mandate.rootMandateId,
          mandateId: ctx.mandate.leafMandateId,
          subject: ctx.mandate.subject,
          agentJkt: ctx.mandate.leafAgentJkt,
          agentName: summary.agentName,
          idempotencyKey: effectiveIdempotencyKey,
          method: ctx.method,
          path: ctx.path,
          bodyHash: ctx.bodyHash,
          scope: options.scope,
          summary,
          ttlSeconds: this.opts.approvalTtlSeconds,
          retryAfterMs: this.opts.retryAfterMs,
          now: this.now(),
        });

        if (this.opts.onApprovalRequested) {
          await this.opts.onApprovalRequested(record);
        }

        const resp = buildApprovalRequiredResponse(responsePayload);
        resp.headers.set("Idempotency-Key", effectiveIdempotencyKey);
        return resp;
      } catch (err) {
        return errorToResponse(err);
      }
    };
  }

  /**
   * Handles the standard Passgrant protocol endpoints:
   * - GET  /approvals/:id
   * - POST /approvals/:id/decide
   * - GET  /approvals/:id/status  (DPoP + Mandate authenticated)
   * - GET  /approvals/:id/events  (DPoP + Mandate authenticated SSE)
   * - POST /mandates/:id/revoke   (O(1) Kill Switch)
   * - GET  /mandates/:id          (Mandate status)
   *
   * Returns `null` if the request path does not match a protocol endpoint.
   */
  async handleProtocolRequest(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      // GET /approvals/:id/status
      const statusMatch = /^\/approvals\/([^/]+)\/status$/.exec(pathname);
      if (statusMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(statusMatch[1]!);
        return await this.handleApprovalStatus(request, approvalId);
      }

      // GET /approvals/:id/events (SSE)
      const eventsMatch = /^\/approvals\/([^/]+)\/events$/.exec(pathname);
      if (eventsMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(eventsMatch[1]!);
        return await this.handleApprovalEvents(request, approvalId);
      }

      // POST /approvals/:id/decide
      const decideMatch = /^\/approvals\/([^/]+)\/decide$/.exec(pathname);
      if (decideMatch && request.method === "POST") {
        const approvalId = decodeURIComponent(decideMatch[1]!);
        return await this.handleApprovalDecide(request, approvalId);
      }

      // GET /approvals/:id
      const getMatch = /^\/approvals\/([^/]+)$/.exec(pathname);
      if (getMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(getMatch[1]!);
        return await this.handleGetApproval(approvalId);
      }

      // POST /mandates/:id/revoke
      const revokeMatch = /^\/mandates\/([^/]+)\/revoke$/.exec(pathname);
      if (revokeMatch && request.method === "POST") {
        const mandateId = decodeURIComponent(revokeMatch[1]!);
        return await this.handleRevokeMandate(request, mandateId);
      }

      // GET /mandates/:id
      const mandateGetMatch = /^\/mandates\/([^/]+)$/.exec(pathname);
      if (mandateGetMatch && request.method === "GET") {
        const mandateId = decodeURIComponent(mandateGetMatch[1]!);
        return await this.handleGetMandate(mandateId);
      }

      return null;
    } catch (err) {
      return errorToResponse(err);
    }
  }

  private async handleGetApproval(approvalId: string): Promise<Response> {
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    const now = this.now();
    if (record.status === "pending" && record.expiresAt <= now) {
      record.status = "expired";
      await this.opts.store.updateApproval(record);
    }
    const creds = await this.opts.store.listCredentialsBySubject(record.subject, record.rpId);
    const revoked = await this.opts.store.isRevoked(record.rootMandateId);
    const revokeChallenge = await computeRevokeChallenge(record.rootMandateId);

    return jsonResponse({
      approvalId: record.approvalId,
      rootMandateId: record.rootMandateId,
      mandateId: record.mandateId,
      rootMandateRevoked: revoked,
      revokeChallenge,
      agentName: record.agentName ?? record.summary.agentName ?? "AI Agent",
      agentJkt: record.agentJkt,
      verificationCode: record.verificationCode,
      actionDigest: record.actionDigest,
      method: record.method,
      path: record.path,
      scope: record.scope,
      summary: record.summary,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      webauthn: {
        rpId: record.rpId,
        challenge: record.actionDigest,
        userVerification: "required",
        timeout: Math.max(10_000, (record.expiresAt - now) * 1000),
        allowCredentials: creds.map((c) => ({
          type: "public-key" as const,
          id: c.credentialId,
        })),
      },
    });
  }

  private async handleApprovalDecide(request: Request, approvalId: string): Promise<Response> {
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      throw new PassgrantError("invalid_json", "Invalid JSON body", 400);
    }
    const obj = body as Record<string, unknown>;
    const decision = obj?.decision;
    const assertion = obj?.assertion as WebAuthnAssertionPayload | undefined;
    if (decision !== "approve" && decision !== "reject") {
      throw new PassgrantError("invalid_decision", "decision must be 'approve' or 'reject'", 400);
    }
    if (!assertion || typeof assertion.credentialId !== "string") {
      throw new PassgrantError("missing_assertion", "WebAuthn assertion is required", 400);
    }

    const { record } = await decideStepUpApproval({
      approvalStore: this.opts.store,
      credentialStore: this.opts.store,
      approvalId,
      decision,
      assertion,
      expectedRpId: this.opts.rpId,
      expectedOrigins: this.opts.expectedOrigins,
      proofTtlSeconds: this.opts.approvalProofTtlSeconds,
      now: this.now(),
    });

    this.notifySse(record);
    if (this.opts.onApprovalDecided) {
      await this.opts.onApprovalDecided(record);
    }

    return jsonResponse({
      approvalId: record.approvalId,
      status: record.status,
      decidedAt: record.decidedAt,
    });
  }

  private async handleApprovalStatus(request: Request, approvalId: string): Promise<Response> {
    const ctx = await this.authenticateRequest(request, undefined, false);
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    if (record.agentJkt !== ctx.mandate.leafAgentJkt || record.rootMandateId !== ctx.mandate.rootMandateId) {
      throw new PassgrantError("forbidden_approval_poll", "Agent is not the requester of this approval", 403);
    }

    const now = this.now();
    if (record.status === "pending" && record.expiresAt <= now) {
      record.status = "expired";
      await this.opts.store.updateApproval(record);
    }

    return jsonResponse({
      approvalId: record.approvalId,
      status: record.status,
      expiresAt: record.expiresAt,
      decidedAt: record.decidedAt,
      approvalProof: record.status === "approved" ? record.approvalProof : undefined,
      idempotencyKey: record.idempotencyKey,
    });
  }

  private async handleApprovalEvents(request: Request, approvalId: string): Promise<Response> {
    const ctx = await this.authenticateRequest(request, undefined, false);
    const record = await this.opts.store.getApproval(approvalId);
    if (!record) {
      throw new PassgrantError("approval_not_found", "Approval request not found", 404);
    }
    if (record.agentJkt !== ctx.mandate.leafAgentJkt || record.rootMandateId !== ctx.mandate.rootMandateId) {
      throw new PassgrantError("forbidden_approval_poll", "Agent is not the requester of this approval", 403);
    }

    const encoder = new TextEncoder();
    const formatEvent = (rec: ApprovalRecord) =>
      encoder.encode(
        `event: status\ndata: ${JSON.stringify({
          approvalId: rec.approvalId,
          status: rec.status,
          expiresAt: rec.expiresAt,
          decidedAt: rec.decidedAt,
          approvalProof: rec.status === "approved" ? rec.approvalProof : undefined,
          idempotencyKey: rec.idempotencyKey,
        })}\n\n`,
      );

    const stream = new ReadableStream<Uint8Array>({
      start: (controller) => {
        if (record.status !== "pending") {
          controller.enqueue(formatEvent(record));
          controller.close();
          return;
        }
        controller.enqueue(formatEvent(record));

        let listener: ((updated: ApprovalRecord) => void) | null = null;
        const cleanup = () => {
          if (listener) {
            const set = this.sseListeners.get(approvalId);
            set?.delete(listener);
            if (set && set.size === 0) this.sseListeners.delete(approvalId);
            listener = null;
          }
        };

        listener = (updated: ApprovalRecord) => {
          try {
            controller.enqueue(formatEvent(updated));
            if (updated.status !== "pending") {
              cleanup();
              controller.close();
            }
          } catch {
            cleanup();
          }
        };

        let set = this.sseListeners.get(approvalId);
        if (!set) {
          set = new Set();
          this.sseListeners.set(approvalId, set);
        }
        set.add(listener);

        request.signal.addEventListener("abort", () => {
          cleanup();
          try {
            controller.close();
          } catch {
            // already closed
          }
        });
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
      },
    });
  }

  private async handleRevokeMandate(request: Request, mandateId: string): Promise<Response> {
    let body: Record<string, unknown> = {};
    const contentType = request.headers.get("content-type") ?? "";
    if (contentType.includes("application/json")) {
      try {
        body = (await request.json()) as Record<string, unknown>;
      } catch {
        throw new PassgrantError("invalid_json", "Invalid JSON body", 400);
      }
    }

    const assertion = body.assertion as WebAuthnAssertionPayload | undefined;
    const reason = typeof body.reason === "string" ? body.reason : "revoked_by_user";
    let authorized = false;

    if (assertion && typeof assertion.credentialId === "string") {
      const credential = await this.opts.store.getCredential(assertion.credentialId);
      if (!credential) {
        throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
      }
      const mandate = await this.opts.store.getMandate(mandateId);
      if (mandate && mandate.payload.subject !== credential.subject) {
        throw new PassgrantError("credential_subject_mismatch", "Credential does not own this mandate", 403);
      }
      const expectedChallenge = await computeRevokeChallenge(mandateId);
      const verified = await verifyWebAuthnAssertion({
        assertion,
        credential,
        expectedChallenge,
        expectedRpId: this.opts.rpId,
        expectedOrigins: this.opts.expectedOrigins,
      });
      await this.opts.store.updateCredentialSignCount(credential.credentialId, verified.signCount, this.now());
      authorized = true;
    } else if (this.opts.authorizeRevoke) {
      authorized = await this.opts.authorizeRevoke(request, mandateId);
    }

    if (!authorized) {
      throw new PassgrantError(
        "revoke_unauthorized",
        "Passkey assertion or authorized session is required to revoke a mandate",
        401,
      );
    }

    const revokedAt = this.now();
    await this.opts.store.revoke(mandateId, revokedAt, reason);

    if (this.opts.onMandateRevoked) {
      await this.opts.onMandateRevoked({ mandateId, revokedAt, reason });
    }

    return jsonResponse({
      mandateId,
      revoked: true,
      revokedAt,
      reason,
    });
  }

  private async handleGetMandate(mandateId: string): Promise<Response> {
    const mandate = await this.opts.store.getMandate(mandateId);
    const revocation = await this.opts.store.getRevocation(mandateId);
    if (!mandate && !revocation) {
      throw new PassgrantError("mandate_not_found", "Mandate not found", 404);
    }
    return jsonResponse({
      mandateId,
      revoked: Boolean(revocation),
      revocation,
      payload: mandate?.payload,
    });
  }

  private notifySse(record: ApprovalRecord): void {
    const set = this.sseListeners.get(record.approvalId);
    if (!set) return;
    for (const fn of set) fn(record);
  }
}

export function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function errorToResponse(err: unknown): Response {
  if (err instanceof PassgrantError) {
    return jsonResponse({ error: err.code, message: err.message }, err.status);
  }
  const message = err instanceof Error ? err.message : "Internal server error";
  return jsonResponse({ error: "internal_error", message }, 500);
}
