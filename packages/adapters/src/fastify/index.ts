import type { IncomingMessage, ServerResponse } from "node:http";
import {
  contextFor, protocol, remember, verify, type NodeProtocolOptions, type NodeRouteOptions,
} from "../node/bridge.js";

interface FastifyRequestLike {
  raw: IncomingMessage;
  originalUrl: string;
  body?: unknown;
}

interface FastifyReplyLike {
  raw: ServerResponse;
  hijack(): unknown;
}

function exchange(request: FastifyRequestLike, reply: FastifyReplyLike) {
  return {
    req: request.raw, res: reply.raw, target: request.originalUrl,
    body: request.body, hijack: () => reply.hijack(),
  };
}

/** Route preHandler. Configure a scoped Buffer parser before registering protected routes. */
export function passgrantFastify(options: NodeRouteOptions) {
  return async (request: FastifyRequestLike, reply: FastifyReplyLike) => {
    const context = await verify(exchange(request, reply), options);
    if (context) remember(request.raw, context);
  };
}

/** onRequest hook. Only matching protocol requests bypass Fastify body parsing. */
export function passgrantFastifyProtocol(options: NodeProtocolOptions) {
  return async (request: FastifyRequestLike, reply: FastifyReplyLike) => {
    await protocol(exchange(request, reply), options);
  };
}

export function getPassgrantContext(request: FastifyRequestLike) {
  return contextFor(request.raw);
}
