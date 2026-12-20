import {
  type PassgrantServer,
  type VerifiedMandateChain,
  jsonResponse,
} from "@passgrant/core";
import {
  type PassgrantMiddlewareContext,
  type PassgrantRouteOptions,
  detectProtocolBasePath,
  handlePrefixedProtocolRequest,
  normalizeBasePath,
  verifyPassgrantRoute,
} from "../shared/middleware.js";

export type { PassgrantMiddlewareContext };

/**
 * Next.js App Router dynamic route context (compatible with both Next 14 sync `params` and Next 15 Promise `params`).
 */
export interface NextRouteContextLike {
  params?: Record<string, string | string[] | undefined> | Promise<Record<string, string | string[] | undefined>>;
  [key: string]: unknown;
}

export type PassgrantNextHandlerContext<
  TRouteContext extends NextRouteContextLike = NextRouteContextLike,
> = TRouteContext & {
  passgrant: PassgrantMiddlewareContext;
  mandate: VerifiedMandateChain;
  subject: string;
  agentJkt: string;
  approvalId?: string;
  bodyBytes: Uint8Array;
  bodyHash: string;
  dpopJti: string;
};

export type PassgrantNextOptions = PassgrantRouteOptions;

/**
 * Wraps a Next.js App Router Route Handler (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`)
 * with Passgrant Mandate + DPoP + Scope + Step-Up / one-time `Approval-Proof` verification.
 *
 * Uses pure Web Standard `Request` / `Response` so it runs on both Node.js and Edge Runtime.
 */
export function withPassgrant<
  TRequest extends Request = Request,
  TRouteContext extends NextRouteContextLike = NextRouteContextLike,
>(
  handler: (
    request: TRequest,
    context: PassgrantNextHandlerContext<TRouteContext>,
  ) => Response | Promise<Response>,
  options: PassgrantNextOptions,
): (request: TRequest, routeContext?: TRouteContext) => Promise<Response> {
  return async (request: TRequest, routeContext?: TRouteContext): Promise<Response> => {
    const result = await verifyPassgrantRoute(request, options);
    if (!result.ok) {
      return result.response;
    }

    const mergedContext = {
      ...(routeContext ?? ({} as TRouteContext)),
      passgrant: result.context,
      mandate: result.context.mandate,
      subject: result.context.subject,
      agentJkt: result.context.agentJkt,
      approvalId: result.context.approvalId,
      bodyBytes: result.context.bodyBytes,
      bodyHash: result.context.bodyHash,
      dpopJti: result.context.dpopJti,
    } as PassgrantNextHandlerContext<TRouteContext>;

    return await handler(request, mergedContext);
  };
}

export interface CreatePassgrantNextHandlersOptions {
  server: PassgrantServer;
  /**
   * Optional mount prefix (e.g., `"/api/passgrant"`).
   * When omitted, automatically detects the prefix from the incoming catch-all URL pathname.
   */
  basePath?: string;
}

export interface PassgrantNextRouteHandlers {
  GET: (request: Request, routeContext?: NextRouteContextLike) => Promise<Response>;
  POST: (request: Request, routeContext?: NextRouteContextLike) => Promise<Response>;
}

/**
 * Creates one-line Next.js App Router catch-all route handlers (`app/api/passgrant/[...route]/route.ts`):
 *
 * ```ts
 * export const { GET, POST } = createPassgrantNextHandlers({ server });
 * ```
 */
export function createPassgrantNextHandlers(
  options: CreatePassgrantNextHandlersOptions,
): PassgrantNextRouteHandlers {
  const explicitBasePath =
    options.basePath !== undefined ? normalizeBasePath(options.basePath) : undefined;

  const dispatch = async (
    request: Request,
    _routeContext?: NextRouteContextLike,
  ): Promise<Response> => {
    const pathname = new URL(request.url).pathname;
    const effectiveBasePath =
      explicitBasePath !== undefined ? explicitBasePath : (detectProtocolBasePath(pathname) ?? "");
    const response = await handlePrefixedProtocolRequest(
      options.server,
      request,
      effectiveBasePath,
    );
    return (
      response ??
      jsonResponse({ error: "not_found", message: "Passgrant protocol route not found" }, 404)
    );
  };

  return {
    GET: dispatch,
    POST: dispatch,
  };
}
