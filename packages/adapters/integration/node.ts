import { createServer } from "node:http";
import { handlePassgrantNodeProtocol, verifyPassgrantNode } from "@passgrant/adapters/node";
import { protocol, route } from "./common.js";

export const app = createServer((req, res) => {
  async function dispatch() {
    if (await handlePassgrantNodeProtocol(req, res, protocol)) return;
    if (req.method === "POST" && req.url?.split("?")[0] === "/api/deploy") {
      const ctx = await verifyPassgrantNode(req, res, route);
      if (!ctx) return;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ subject: ctx.subject, bytes: [...ctx.bodyBytes] }));
      return;
    }
    res.end("public");
  }
  dispatch().catch(() => {
    if (res.headersSent) return res.destroy();
    res.writeHead(500).end();
  });
});
