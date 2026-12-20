import { MemoryStore, PassgrantServer } from "@passgrant/core";

export const origin = "https://api.example.com";
const basePath = "/auth";
export const server = new PassgrantServer({
  rpId: "api.example.com",
  expectedOrigins: [origin],
  baseUrl: origin + basePath,
  store: new MemoryStore(),
});
export const protocol = { server, origin, basePath };
export const route = { server, origin, requiredScope: "deploy", maxBodyBytes: 65536 };
