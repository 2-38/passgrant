import { once } from "node:events";
import { createServer, request, type RequestListener } from "node:http";
import { MemoryStore, PassgrantServer } from "@passgrant/core";
import { expect, it } from "vitest";
import { handlePassgrantNodeProtocol, verifyPassgrantNode } from "../src/node/index.js";

const origin = "https://api.example.com";
const options = {
  origin,
  server: new PassgrantServer({
    rpId: "api.example.com", expectedOrigins: [origin], baseUrl: origin, store: new MemoryStore(),
  }),
  requiredScope: "deploy",
  maxBodyBytes: 4,
};

async function upload(handler: RequestListener) {
  const server = createServer(handler).listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Missing TCP port");
    return await new Promise<number | undefined>((resolve, reject) => {
      const req = request({ host: "127.0.0.1", port: address.port, method: "POST" }, (response) => {
        response.resume();
        resolve(response.statusCode);
      });
      req.on("error", reject);
      req.write("123");
      req.end("45");
    });
  } finally {
    server.close();
  }
}

it("leaves an unrelated stream untouched and limits chunked uploads", async () => {
  const status = await upload(async (req, res) => {
    if (await handlePassgrantNodeProtocol(req, res, options)) return;
    await verifyPassgrantNode(req, res, options);
  });
  expect(status).toBe(413);
});

it("rejects a previously drained chunked upload before authentication", async () => {
  const status = await upload(async (req, res) => {
    req.resume();
    await once(req, "end");
    await verifyPassgrantNode(req, res, options);
  });
  expect(status).toBe(400);
});
