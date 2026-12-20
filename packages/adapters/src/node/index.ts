import type { IncomingMessage, ServerResponse } from "node:http";
import { protocol, verify, type NodeProtocolOptions, type NodeRouteOptions } from "./bridge.js";

export type { NodeProtocolOptions, NodeRouteOptions };
export type { PassgrantMiddlewareContext } from "../shared/middleware.js";

/** Returns null after sending the rejection. Read verified bytes from context.bodyBytes. */
export function verifyPassgrantNode(req: IncomingMessage, res: ServerResponse, options: NodeRouteOptions) {
  return verify({ req, res }, options);
}

/** Returns false without reading the body if no protocol route matches. */
export function handlePassgrantNodeProtocol(req: IncomingMessage, res: ServerResponse, options: NodeProtocolOptions) {
  return protocol({ req, res }, options);
}
