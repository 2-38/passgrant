import {
  type ActionSummary,
  type ApprovalRecord,
  type AuthenticatedAgentContext,
  PassgrantServer,
  jsonResponse,
} from "@passgrant/core";
import { type D1Database, D1PassgrantStore } from "../d1/index.js";
import {
  type PassgrantMiddlewareContext,
  handlePrefixedProtocolRequest,
  normalizeBasePath,
  verifyPassgrantRoute,
} from "../shared/middleware.js";

export type { PassgrantMiddlewareContext };

export interface WorkerExecutionContextLike {
  waitUntil?(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface WorkerPassgrantContext extends PassgrantMiddlewareContext {
  params: Record<string, string>;
}

export interface WorkerRoute<
  TEnv = unknown,
  TExecutionContext extends WorkerExecutionContextLike = WorkerExecutionContextLike,
> {
  /** HTTP method or list of methods (default: `"GET"`). Use `"*"` to match any method. */
  method?: string | readonly string[];
  /** Exact path (`"/api/send"`), parameterized path (`"/api/items/:id"`), wildcard (`"/api/*"`), or `RegExp`. */
  path: string | RegExp;
  requiredScope: string;
  /** Force Step-Up even when `requiredScope` is in `mandate.scopes`. */
  stepUp?: boolean;
  /** Build a WYSIWYS summary for Step-Up approvals. */
  summarize?: (ctx: AuthenticatedAgentContext) => ActionSummary | Promise<ActionSummary>;
  /** Optional amount extractor checked against mandate constraints. */
  extractAmount?: (ctx: AuthenticatedAgentContext) => { amount: number; currency?: string } | null;
  handler: (
    request: Request,
    ctx: WorkerPassgrantContext,
    env: TEnv,
    executionCtx?: TExecutionContext,
  ) => Response | Promise<Response>;
}

export interface WorkersPassgrantServerConfig {
  rpId: string;
  expectedOrigins: string[];
  baseUrl: string;
  approverBaseUrl?: string;
  approvalTtlSeconds?: number;
  approvalProofTtlSeconds?: number;
  retryAfterMs?: number;
  now?: () => number;
  onApprovalRequested?: (record: ApprovalRecord) => void | Promise<void>;
  onApprovalDecided?: (record: ApprovalRecord) => void | Promise<void>;
  onMandateRevoked?: (info: {
    mandateId: string;
    revokedAt: number;
    reason?: string;
  }) => void | Promise<void>;
  authorizeRevoke?: (request: Request, mandateId: string) => boolean | Promise<boolean>;
}

export interface CreateWorkersPassgrantHandlerOptions<
  TEnv = unknown,
  TExecutionContext extends WorkerExecutionContextLike = WorkerExecutionContextLike,
> extends Partial<WorkersPassgrantServerConfig> {
  /** Pre-configured `PassgrantServer` instance or resolver from Cloudflare Worker `env`. */
  server?: PassgrantServer | ((env: TEnv) => PassgrantServer);
  /** Cloudflare D1 binding (`env.DB`) or resolver; auto-wires `D1PassgrantStore` + `PassgrantServer` when `server` is omitted. */
  d1?: D1Database | ((env: TEnv) => D1Database);
  /** Protected Worker routes. */
  routes?: readonly WorkerRoute<TEnv, TExecutionContext>[];
  /** Optional protocol endpoint mount prefix (default: `""`). */
  basePath?: string;
  /** Mount standard Passgrant protocol endpoints (`/approvals/*`, `/mandates/*`). Default: `true`. */
  mountProtocolRoutes?: boolean;
  /** Optional fallback handler when no protocol or protected route matches. */
  fallback?: (
    request: Request,
    env: TEnv,
    executionCtx?: TExecutionContext,
  ) => Response | Promise<Response>;
}

export interface WorkersPassgrantHandler<
  TEnv = unknown,
  TExecutionContext extends WorkerExecutionContextLike = WorkerExecutionContextLike,
> {
  fetch(
    request: Request,
    env?: TEnv,
    executionCtx?: TExecutionContext,
  ): Promise<Response>;
}

function methodMatches(
  routeMethod: string | readonly string[] | undefined,
  requestMethod: string,
): boolean {
  const actual = requestMethod.toUpperCase();
  if (!routeMethod) return actual === "GET";
  if (typeof routeMethod === "string") {
    return routeMethod === "*" || routeMethod.toUpperCase() === actual;
  }
  return routeMethod.some((m) => m === "*" || m.toUpperCase() === actual);
}

function matchPathPattern(
  pattern: string | RegExp,
  pathname: string,
): Record<string, string> | null {
  if (pattern instanceof RegExp) {
    const m = pattern.exec(pathname);
    if (!m) return null;
    return { ...(m.groups ?? {}) };
  }

  if (pattern === pathname) {
    return {};
  }

  if (pattern.endsWith("/*")) {
    const base = pattern.slice(0, -1);
    if (pathname.startsWith(base)) {
      return { "*": pathname.slice(base.length) };
    }
    return null;
  }

  if (!pattern.includes(":")) {
    return null;
  }

  const patternParts = pattern.split("/");
  const pathParts = pathname.split("/");
  if (patternParts.length !== pathParts.length) {
    return null;
  }

  const params: Record<string, string> = {};
  for (let i = 0; i < patternParts.length; i++) {
    const pat = patternParts[i]!;
    const seg = pathParts[i]!;
    if (pat.startsWith(":")) {
      params[pat.slice(1)] = decodeURIComponent(seg);
    } else if (pat !== seg) {
      return null;
    }
  }
  return params;
}

/**
 * Creates a Cloudflare Workers / Web Standard Fetch Handler with Passgrant protection,
 * optional D1 auto-wiring, and built-in protocol endpoints (`/approvals/*`, `/mandates/*`).
 */
export function createWorkersPassgrantHandler<
  TEnv = unknown,
  TExecutionContext extends WorkerExecutionContextLike = WorkerExecutionContextLike,
>(
  options: CreateWorkersPassgrantHandlerOptions<TEnv, TExecutionContext>,
): WorkersPassgrantHandler<TEnv, TExecutionContext> {
  const prefix = normalizeBasePath(options.basePath);
  const mountProtocolRoutes = options.mountProtocolRoutes ?? true;
  const routes = options.routes ?? [];
  const d1ServerCache = new WeakMap<D1Database, PassgrantServer>();

  function resolveServer(env: TEnv): PassgrantServer {
    if (options.server) {
      return typeof options.server === "function" ? options.server(env) : options.server;
    }
    if (!options.d1) {
      throw new Error(
        "createWorkersPassgrantHandler requires either `server` or `d1` (+ rpId, expectedOrigins, baseUrl).",
      );
    }
    const db = typeof options.d1 === "function" ? options.d1(env) : options.d1;
    const cached = d1ServerCache.get(db);
    if (cached) return cached;

    if (!options.rpId || !options.expectedOrigins || !options.baseUrl) {
      throw new Error(
        "When wiring `d1` directly without `server`, `rpId`, `expectedOrigins`, and `baseUrl` are required.",
      );
    }

    const store = new D1PassgrantStore(db, { now: options.now });
    const server = new PassgrantServer({
      rpId: options.rpId,
      expectedOrigins: options.expectedOrigins,
      baseUrl: options.baseUrl,
      approverBaseUrl: options.approverBaseUrl,
      store,
      approvalTtlSeconds: options.approvalTtlSeconds,
      approvalProofTtlSeconds: options.approvalProofTtlSeconds,
      retryAfterMs: options.retryAfterMs,
      now: options.now,
      onApprovalRequested: options.onApprovalRequested,
      onApprovalDecided: options.onApprovalDecided,
      onMandateRevoked: options.onMandateRevoked,
      authorizeRevoke: options.authorizeRevoke,
    });
    d1ServerCache.set(db, server);
    return server;
  }

  return {
    async fetch(
      request: Request,
      env?: TEnv,
      executionCtx?: TExecutionContext,
    ): Promise<Response> {
      const resolvedEnv = env as TEnv;
      const server = resolveServer(resolvedEnv);

      if (mountProtocolRoutes) {
        const protocolResp = await handlePrefixedProtocolRequest(server, request, prefix);
        if (protocolResp) {
          return protocolResp;
        }
      }

      const pathname = new URL(request.url).pathname;
      for (const route of routes) {
        if (!methodMatches(route.method, request.method)) continue;
        const params = matchPathPattern(route.path, pathname);
        if (!params) continue;

        const result = await verifyPassgrantRoute(request, {
          server,
          requiredScope: route.requiredScope,
          stepUp: route.stepUp,
          summarize: route.summarize,
          extractAmount: route.extractAmount,
        });
        if (!result.ok) {
          return result.response;
        }

        return await route.handler(
          request,
          { ...result.context, params },
          resolvedEnv,
          executionCtx,
        );
      }

      if (options.fallback) {
        return await options.fallback(request, resolvedEnv, executionCtx);
      }

      return jsonResponse({ error: "not_found", message: "Route not found" }, 404);
    },
  };
}
