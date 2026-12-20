import type { IncomingMessage, ServerResponse } from "node:http";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { jsonResponse, type PassgrantServer } from "@passgrant/core";
import {
  handlePrefixedProtocolRequest,
  normalizeBasePath,
  verifyPassgrantRoute,
  type PassgrantMiddlewareContext,
  type PassgrantRouteOptions,
} from "../shared/middleware.js";

export interface NodeOptions {
  /** Public HTTP(S) origin, without a path. Never inferred from request headers. */
  origin: string;
  /** Maximum signed body size in bytes. Defaults to 1 MiB. */
  maxBodyBytes?: number;
}

export interface NodeRouteOptions extends NodeOptions, PassgrantRouteOptions {}
export interface NodeProtocolOptions extends NodeOptions {
  server: PassgrantServer;
  basePath?: string;
}

export interface Exchange {
  req: IncomingMessage;
  res: ServerResponse;
  target?: string;
  body?: unknown;
  hijack?: () => void;
}

function publicOrigin(origin: string): string {
  const base = new URL(origin);
  if (!["http:", "https:"].includes(base.protocol) || base.username || base.password ||
      base.pathname !== "/" || base.search || base.hash) {
    throw new TypeError("Expected a public HTTP(S) origin without a path");
  }
  return base.origin;
}

async function readBody({ req, body }: Exchange, limit: number): Promise<Uint8Array<ArrayBuffer> | Response> {
  if (!Number.isSafeInteger(limit) || limit < 0) throw new RangeError("Invalid maxBodyBytes");
  const length = req.headers["content-length"];
  const framed = req.headers["transfer-encoding"] !== undefined || Number(length) > 0;
  const invalid = () => jsonResponse({ error: "raw_body_required" }, 400);
  const tooLarge = () => jsonResponse({ error: "body_too_large" }, 413);

  if (req.method === "GET" || req.method === "HEAD") {
    return framed || body !== undefined ? invalid() : new Uint8Array();
  }
  if (Number(length) > limit) return tooLarge();
  if (body !== undefined) {
    if (!Buffer.isBuffer(body)) return invalid();
    if (body.length > limit) return tooLarge();
    if (length !== undefined && Number(length) !== body.length) return invalid();
    return new Uint8Array(body);
  }
  if (req.readableEncoding || Readable.isDisturbed(req) || req.readableEnded) return invalid();

  let size = 0;
  const chunks: Buffer[] = [];
  // Keep the socket writable for a 413 even when a chunked upload exceeds the limit.
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    if (!Buffer.isBuffer(chunk)) return invalid();
    size += chunk.length;
    if (size > limit) return tooLarge();
    chunks.push(chunk);
  }
  if (length !== undefined && Number(length) !== size) return invalid();
  return new Uint8Array(Buffer.concat(chunks, size));
}

async function send({ res, hijack }: Exchange, response: Response) {
  hijack?.();
  if (res.destroyed) {
    await response.body?.cancel();
    return;
  }
  res.statusCode = response.status;
  response.headers.forEach((value, name) => {
    if (name !== "set-cookie") res.setHeader(name, value);
  });
  const cookies = response.headers.getSetCookie();
  if (cookies.length) res.setHeader("set-cookie", cookies);
  if (!response.body) {
    res.end();
    return;
  }
  try {
    const source = Readable.fromWeb(response.body as import("node:stream/web").ReadableStream<Uint8Array>);
    await pipeline(source, res);
  } catch (error) {
    if (!res.destroyed) throw error;
  }
}

type Dispatch = (request: Request) => Promise<Response | PassgrantMiddlewareContext>;

async function run(exchange: Exchange, options: NodeOptions, dispatch: Dispatch) {
  const { req, res, target = req.url ?? "" } = exchange;
  const origin = publicOrigin(options.origin);
  if (!target.startsWith("/") || new URL(origin + target).href !== origin + target || target.includes("#")) {
    req.resume();
    await send(exchange, jsonResponse({ error: "invalid_request_target" }, 400));
    return null;
  }
  const url = origin + target;
  const body = await readBody(exchange, options.maxBodyBytes ?? 1024 * 1024);
  if (body instanceof Response) {
    req.resume();
    await send(exchange, body);
    return null;
  }
  if (res.destroyed) {
    exchange.hijack?.();
    return null;
  }
  const headers = new Headers();
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    headers.append(req.rawHeaders[i]!, req.rawHeaders[i + 1]!);
  }
  const controller = new AbortController();
  const request = new Request(url, {
    method: req.method,
    headers,
    body: body.length ? body : undefined,
    signal: controller.signal,
  });
  // Core registers SSE listeners during dispatch. Also handle close during authentication.
  const abort = () => controller.abort();
  const result = await dispatch(request);
  if (res.destroyed) {
    abort();
    exchange.hijack?.();
    if (result instanceof Response) await result.body?.cancel();
    return null;
  }
  if (!(result instanceof Response)) return result;
  res.once("close", abort);
  try {
    await send(exchange, result);
  } finally {
    res.off("close", abort);
    abort();
  }
  return null;
}

export function verify(exchange: Exchange, options: NodeRouteOptions) {
  return run(exchange, options, async (request) => {
    const result = await verifyPassgrantRoute(request, options);
    return result.ok ? result.context : result.response;
  });
}

export async function protocol(exchange: Exchange, options: NodeProtocolOptions): Promise<boolean> {
  const { req, target = req.url ?? "" } = exchange;
  const prefix = normalizeBasePath(options.basePath);
  const path = target.split("?", 1)[0]!;
  if (!path.startsWith(prefix + "/")) return false;
  const route = path.slice(prefix.length);
  const matches = req.method === "GET"
    ? /^\/(approvals\/[^/]+(\/(status|events))?|mandates\/[^/]+)$/.test(route)
    : req.method === "POST" && /^\/(approvals\/[^/]+\/decide|mandates\/[^/]+\/revoke)$/.test(route);
  if (!matches) return false;

  await run(exchange, options, async (request) =>
    await handlePrefixedProtocolRequest(options.server, request, prefix) ??
      jsonResponse({ error: "not_found" }, 404));
  return true;
}

const contexts = new WeakMap<IncomingMessage, PassgrantMiddlewareContext>();

export function remember(req: IncomingMessage, context: PassgrantMiddlewareContext) {
  contexts.set(req, context);
}

export function contextFor(req: IncomingMessage): PassgrantMiddlewareContext {
  const context = contexts.get(req);
  if (!context) throw new Error("Passgrant verification has not succeeded for this request");
  return context;
}
