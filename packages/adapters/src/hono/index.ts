import {
  type PassgrantServer,
  type VerifiedMandateChain,
  jsonResponse,
} from "@passgrant/core";
import {
  type PassgrantMiddlewareContext,
  type PassgrantRouteOptions,
  handlePrefixedProtocolRequest,
  normalizeBasePath,
  verifyPassgrantRoute,
} from "../shared/middleware.js";

export type { PassgrantMiddlewareContext };

/**
 * Type map for Hono `Variables` (`new Hono<{ Variables: PassgrantHonoVariables }>()`).
 */
export interface PassgrantHonoVariables {
  passgrant: PassgrantMiddlewareContext;
  mandate: VerifiedMandateChain;
  subject: string;
  agentJkt: string;
  approvalId?: string;
}

/**
 * Duck-typed Hono `Context` — zero runtime dependency on `hono`.
 */
export interface HonoContextLike {
  req: {
    raw: Request;
  };
  set(key: string, value: unknown): void;
  get(key: string): unknown;
}

export type HonoNext = () => Promise<void>;

export type HonoMiddlewareHandler<TContext extends HonoContextLike = HonoContextLike> = (
  c: TContext,
  next: HonoNext,
) => Promise<Response | void>;

/**
 * Duck-typed Hono app supporting `.get(path, handler)` and `.post(path, handler)`.
 */
export interface HonoAppLike<TContext extends HonoContextLike = HonoContextLike> {
  get(path: string, handler: (c: TContext) => Response | Promise<Response>): unknown;
  post(path: string, handler: (c: TContext) => Response | Promise<Response>): unknown;
}

export interface PassgrantHonoOptions extends PassgrantRouteOptions {
  /** Custom context variable key for the full Passgrant context object (default: `"passgrant"`). */
  contextKey?: string;
}

/**
 * Hono middleware that verifies Mandate Chain + DPoP + Scope + Step-Up / one-time Approval-Proof.
 *
 * - Injects `passgrant`, `mandate`, `subject`, `agentJkt`, and (when Step-Up approved) `approvalId` into Hono `Context`.
 * - Automatically returns standard `HTTP 428 Precondition Required` JSON when Step-Up approval is required.
 * - Atomically consumes one-time `Approval-Proof` on approved retries and invokes `next()`.
 */
export function passgrantHono<TContext extends HonoContextLike = HonoContextLike>(
  options: PassgrantHonoOptions,
): HonoMiddlewareHandler<TContext> {
  const contextKey = options.contextKey ?? "passgrant";

  return async (c: TContext, next: HonoNext): Promise<Response | void> => {
    const result = await verifyPassgrantRoute(c.req.raw, options);
    if (!result.ok) {
      return result.response;
    }

    c.set(contextKey, result.context);
    c.set("mandate", result.context.mandate);
    c.set("subject", result.context.subject);
    c.set("agentJkt", result.context.agentJkt);
    if (result.context.approvalId !== undefined) {
      c.set("approvalId", result.context.approvalId);
    }

    await next();
  };
}

/**
 * Retrieves the verified `PassgrantMiddlewareContext` injected by `passgrantHono`.
 */
export function getPassgrantContext(
  c: HonoContextLike,
  contextKey = "passgrant",
): PassgrantMiddlewareContext {
  const ctx = c.get(contextKey) as PassgrantMiddlewareContext | undefined;
  if (!ctx) {
    throw new Error(
      `Passgrant context ('${contextKey}') not found on Hono Context. Ensure passgrantHono() runs before this handler.`,
    );
  }
  return ctx;
}

export interface MountPassgrantHonoRoutesOptions {
  server: PassgrantServer;
  /** Optional mount prefix (e.g., `"/api/passgrant"`). Defaults to `""`. */
  basePath?: string;
}

/**
 * Mounts all standard Passgrant protocol endpoints onto a Hono app in one line:
 * - `GET  {basePath}/approvals/:id`
 * - `POST {basePath}/approvals/:id/decide`
 * - `GET  {basePath}/approvals/:id/status`
 * - `GET  {basePath}/approvals/:id/events` (SSE)
 * - `POST {basePath}/mandates/:id/revoke` (O(1) Kill Switch)
 * - `GET  {basePath}/mandates/:id`
 */
export function mountPassgrantHonoRoutes<TApp extends HonoAppLike>(
  app: TApp,
  options: MountPassgrantHonoRoutesOptions,
): TApp {
  const prefix = normalizeBasePath(options.basePath);
  const dispatch = async (c: HonoContextLike): Promise<Response> => {
    const resp = await handlePrefixedProtocolRequest(options.server, c.req.raw, prefix);
    return resp ?? jsonResponse({ error: "not_found", message: "Passgrant route not found" }, 404);
  };

  app.get(`${prefix}/approvals/:id/status`, dispatch);
  app.get(`${prefix}/approvals/:id/events`, dispatch);
  app.post(`${prefix}/approvals/:id/decide`, dispatch);
  app.get(`${prefix}/approvals/:id`, dispatch);
  app.post(`${prefix}/mandates/:id/revoke`, dispatch);
  app.get(`${prefix}/mandates/:id`, dispatch);

  return app;
}
