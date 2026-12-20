import {
  type ActionSummary,
  type ApprovalRecord,
  type AuthenticatedAgentContext,
  PassgrantError,
  type PassgrantServer,
  errorToResponse,
  jsonResponse,
} from "@passgrant/core";

export interface PassgrantMiddlewareContext extends AuthenticatedAgentContext {
  subject: string;
  agentJkt: string;
  approvalId?: string;
}

export interface PassgrantRouteOptions {
  server: PassgrantServer;
  requiredScope: string;
  /** Force Step-Up approval even if `requiredScope` is already granted in `mandate.scopes`. */
  stepUp?: boolean;
  /** Build a structured WYSIWYS summary shown to the human approver during Step-Up. */
  summarize?: (ctx: AuthenticatedAgentContext) => ActionSummary | Promise<ActionSummary>;
  /** Optional amount extractor verified against `constraints.maxAmount` and `constraints.currency`. */
  extractAmount?: (ctx: AuthenticatedAgentContext) => { amount: number; currency?: string } | null;
}

export type PassgrantVerificationResult =
  | { ok: true; context: PassgrantMiddlewareContext }
  | { ok: false; response: Response };

/**
 * Verifies Mandate Chain + DPoP + Scope + Step-Up / one-time Approval-Proof
 * via `PassgrantServer.protect()` without swallowing downstream application errors.
 */
export async function verifyPassgrantRoute(
  request: Request,
  options: PassgrantRouteOptions,
): Promise<PassgrantVerificationResult> {
  let verified: PassgrantMiddlewareContext | undefined;
  const gate = options.server.protect(
    {
      scope: options.requiredScope,
      alwaysStepUp: options.stepUp,
      buildSummary: options.summarize,
      extractAmount: options.extractAmount,
    },
    async (_req, ctx) => {
      verified = {
        ...ctx,
        subject: ctx.mandate.subject,
        agentJkt: ctx.mandate.leafAgentJkt,
      };
      return new Response(null, { status: 204 });
    },
  );

  const response = await gate(request);
  if (!verified) {
    return { ok: false, response };
  }
  return { ok: true, context: verified };
}

/**
 * Normalizes a protocol mount prefix:
 * - `undefined`, `""`, `"/"` -> `""`
 * - `"/api/passgrant/"` -> `"/api/passgrant"`
 * - `"api/passgrant"` -> `"/api/passgrant"`
 */
export function normalizeBasePath(basePath?: string): string {
  if (!basePath) return "";
  const trimmed = basePath.trim().replace(/\/+$/, "");
  if (!trimmed || trimmed === "/") return "";
  return trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
}

/**
 * Detects a Passgrant protocol mount prefix from an incoming pathname
 * (e.g., `/api/passgrant/approvals/apr_123/status` -> `/api/passgrant`).
 */
export function detectProtocolBasePath(pathname: string): string | null {
  const match =
    /^(.*?)(\/approvals\/[^/]+(?:\/(?:status|events|decide))?|\/mandates\/[^/]+(?:\/revoke)?)$/.exec(
      pathname,
    );
  if (!match) return null;
  return normalizeBasePath(match[1]);
}

type SseListener = (record: ApprovalRecord) => void;
const prefixedSseHub = new WeakMap<PassgrantServer, Map<string, Set<SseListener>>>();

function getServerSseMap(server: PassgrantServer): Map<string, Set<SseListener>> {
  let map = prefixedSseHub.get(server);
  if (!map) {
    map = new Map();
    prefixedSseHub.set(server, map);
  }
  return map;
}

function notifyPrefixedSse(server: PassgrantServer, record: ApprovalRecord): void {
  const map = prefixedSseHub.get(server);
  const set = map?.get(record.approvalId);
  if (!set) return;
  for (const fn of set) fn(record);
}

async function rewriteRequestPath(request: Request, nextPathname: string): Promise<Request> {
  const url = new URL(request.url);
  url.pathname = nextPathname;
  const init: RequestInit = {
    method: request.method,
    headers: new Headers(request.headers),
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = await request.clone().arrayBuffer();
  }
  return new Request(url.toString(), init);
}

/**
 * Handles all Passgrant protocol endpoints under an optional `basePath` prefix
 * while preserving exact RFC 9449 DPoP `htu` verification on prefixed URLs
 * (`/approvals/:id/status` and `/approvals/:id/events`).
 */
export async function handlePrefixedProtocolRequest(
  server: PassgrantServer,
  request: Request,
  basePath?: string,
): Promise<Response | null> {
  const prefix = normalizeBasePath(basePath);
  if (prefix === "") {
    return server.handleProtocolRequest(request);
  }

  const url = new URL(request.url);
  if (!url.pathname.startsWith(`${prefix}/`)) {
    return null;
  }
  const subPath = url.pathname.slice(prefix.length);

  try {
    // GET {prefix}/approvals/:id/status (DPoP htu must match the real prefixed URL!)
    const statusMatch = /^\/approvals\/([^/]+)\/status$/.exec(subPath);
    if (statusMatch && request.method === "GET") {
      const approvalId = decodeURIComponent(statusMatch[1]!);
      const ctx = await server.authenticateRequest(request, undefined, false);
      const record = await server.store.getApproval(approvalId);
      if (!record) {
        throw new PassgrantError("approval_not_found", "Approval request not found", 404);
      }
      if (
        record.agentJkt !== ctx.mandate.leafAgentJkt ||
        record.rootMandateId !== ctx.mandate.rootMandateId
      ) {
        throw new PassgrantError(
          "forbidden_approval_poll",
          "Agent is not the requester of this approval",
          403,
        );
      }
      const now = Math.floor(Date.now() / 1000);
      if (record.status === "pending" && record.expiresAt <= now) {
        record.status = "expired";
        await server.store.updateApproval(record);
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

    // GET {prefix}/approvals/:id/events (SSE with DPoP htu matching the real prefixed URL!)
    const eventsMatch = /^\/approvals\/([^/]+)\/events$/.exec(subPath);
    if (eventsMatch && request.method === "GET") {
      const approvalId = decodeURIComponent(eventsMatch[1]!);
      const ctx = await server.authenticateRequest(request, undefined, false);
      const record = await server.store.getApproval(approvalId);
      if (!record) {
        throw new PassgrantError("approval_not_found", "Approval request not found", 404);
      }
      if (
        record.agentJkt !== ctx.mandate.leafAgentJkt ||
        record.rootMandateId !== ctx.mandate.rootMandateId
      ) {
        throw new PassgrantError(
          "forbidden_approval_poll",
          "Agent is not the requester of this approval",
          403,
        );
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

          const sseMap = getServerSseMap(server);
          let listener: SseListener | null = null;
          const cleanup = () => {
            if (listener) {
              const set = sseMap.get(approvalId);
              set?.delete(listener);
              if (set && set.size === 0) sseMap.delete(approvalId);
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

          let set = sseMap.get(approvalId);
          if (!set) {
            set = new Set();
            sseMap.set(approvalId, set);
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

    // POST {prefix}/approvals/:id/decide
    const decideMatch = /^\/approvals\/([^/]+)\/decide$/.exec(subPath);
    if (decideMatch && request.method === "POST") {
      const approvalId = decodeURIComponent(decideMatch[1]!);
      const rewritten = await rewriteRequestPath(request, subPath);
      const response = await server.handleProtocolRequest(rewritten);
      if (response && response.ok) {
        const updated = await server.store.getApproval(approvalId);
        if (updated) {
          notifyPrefixedSse(server, updated);
        }
      }
      return response;
    }

    // Delegate GET /approvals/:id, POST /mandates/:id/revoke, GET /mandates/:id
    if (
      (/^\/approvals\/[^/]+$/.test(subPath) && request.method === "GET") ||
      (/^\/mandates\/[^/]+\/revoke$/.test(subPath) && request.method === "POST") ||
      (/^\/mandates\/[^/]+$/.test(subPath) && request.method === "GET")
    ) {
      const rewritten = await rewriteRequestPath(request, subPath);
      return await server.handleProtocolRequest(rewritten);
    }

    return null;
  } catch (err) {
    return errorToResponse(err);
  }
}
