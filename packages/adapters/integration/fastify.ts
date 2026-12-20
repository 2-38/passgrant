import Fastify from "fastify";
import { getPassgrantContext, passgrantFastify, passgrantFastifyProtocol } from "@passgrant/adapters/fastify";
import { protocol, route } from "./common.js";

export const app = Fastify();
app.addHook("onRequest", passgrantFastifyProtocol(protocol));
app.register(async (api) => {
  api.removeAllContentTypeParsers();
  api.addContentTypeParser("*", { parseAs: "buffer", bodyLimit: route.maxBodyBytes },
    (_req, bytes, done) => done(null, bytes));
  api.post("/deploy", { preHandler: passgrantFastify(route) }, (req) => {
    const ctx = getPassgrantContext(req);
    return { subject: ctx.subject, bytes: [...ctx.bodyBytes] };
  });
}, { prefix: "/api" });
app.post<{ Body: { message: string } }>("/public", (req) => req.body.message);
