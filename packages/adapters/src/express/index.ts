import type { IncomingMessage, ServerResponse } from "node:http";
import {
  contextFor, protocol, remember, verify, type NodeProtocolOptions, type NodeRouteOptions,
} from "../node/bridge.js";

interface ExpressRequest extends IncomingMessage {
  originalUrl: string;
  body?: unknown;
}

type Middleware = (req: ExpressRequest, res: ServerResponse, next: () => void) => Promise<void>;

export function passgrantExpress(options: NodeRouteOptions): Middleware {
  return async (req, res, next) => {
    const context = await verify({ req, res, target: req.originalUrl, body: req.body }, options);
    if (!context) return;
    remember(req, context);
    next();
  };
}

export function passgrantExpressProtocol(options: NodeProtocolOptions): Middleware {
  return async (req, res, next) => {
    if (!await protocol({ req, res, target: req.originalUrl, body: req.body }, options)) next();
  };
}

export { contextFor as getPassgrantContext };
