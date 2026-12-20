import http from "node:http";
import type { AddressInfo } from "node:net";
import { MemorySiteStore } from "../src/store/memory.js";
import { createSiteHandler } from "../src/worker.js";

export interface LocalSiteServer {
  url: string;
  port: number;
  store: MemorySiteStore;
  close: () => Promise<void>;
}

export async function startLocalSiteServer(port = 0): Promise<LocalSiteServer> {
  const store = new MemorySiteStore();
  let actualUrl = "";
  const server = http.createServer(async (req, res) => {
    try {
      const fullUrl = new URL(req.url || "/", actualUrl);
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
      }
      const bodyBuf = Buffer.concat(chunks);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }
      const webReq = new Request(fullUrl.toString(), {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
      });

      const handler = createSiteHandler({
        store,
        env: {
          APP_ORIGIN: actualUrl,
          WEBAUTHN_RP_ID: "localhost",
          WEBAUTHN_RP_NAME: "passgrant Live Sandbox",
        },
      });
      const webResp = await handler(webReq);
      res.statusCode = webResp.status;
      webResp.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });
      const respBytes = Buffer.from(await webResp.arrayBuffer());
      res.end(respBytes);
    } catch (err) {
      res.statusCode = 500;
      res.end(err instanceof Error ? err.message : "Internal Server Error");
    }
  });

  await new Promise<void>((resolve) => {
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const addr = server.address() as AddressInfo;
  actualUrl = `http://localhost:${addr.port}`;

  return {
    url: actualUrl,
    port: addr.port,
    store,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}
