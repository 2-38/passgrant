import {
  approverCss,
  approverJs,
  indexHtml,
  kanUiCss,
  manifestJson,
  swJs,
} from "./assets.js";

export const STRICT_APPROVER_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "worker-src 'self'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "trusted-types passgrant-sw",
  "require-trusted-types-for 'script'",
].join("; ");

export function securityHeaders(extra: Record<string, string> = {}): Headers {
  const headers = new Headers({
    "Content-Security-Policy": STRICT_APPROVER_CSP,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    ...extra,
  });
  return headers;
}

/**
 * Web Standard Request -> Response handler serving the drop-in Passgrant Approver PWA.
 * Returns `null` if the request path is not owned by the Approver PWA.
 */
export function handleApproverWebRequest(request: Request): Response | null {
  if (request.method !== "GET" && request.method !== "HEAD") {
    return null;
  }

  const url = new URL(request.url);
  const { pathname } = url;

  if (pathname === "/" || /^\/approve\/[^/]+\/?$/.test(pathname)) {
    return new Response(request.method === "HEAD" ? null : indexHtml, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
      }),
    });
  }

  if (pathname === "/assets/kan-ui.css") {
    return new Response(request.method === "HEAD" ? null : kanUiCss, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "text/css; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      }),
    });
  }

  if (pathname === "/assets/approver.css") {
    return new Response(request.method === "HEAD" ? null : approverCss, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "text/css; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      }),
    });
  }

  if (pathname === "/assets/approver.js") {
    return new Response(request.method === "HEAD" ? null : approverJs, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      }),
    });
  }

  if (pathname === "/sw.js") {
    return new Response(request.method === "HEAD" ? null : swJs, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "application/javascript; charset=utf-8",
        "Cache-Control": "no-cache",
        "Service-Worker-Allowed": "/",
      }),
    });
  }

  if (pathname === "/manifest.webmanifest") {
    return new Response(request.method === "HEAD" ? null : manifestJson, {
      status: 200,
      headers: securityHeaders({
        "Content-Type": "application/manifest+json; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      }),
    });
  }

  return null;
}

export { approverCss, approverJs, indexHtml, kanUiCss, manifestJson, swJs };
