#!/usr/bin/env node
import { startNodeReferenceServer } from "./dist/server.js";

const port = Number(process.env.PORT ?? "8787");
const host = process.env.HOST ?? "localhost";

const srv = await startNodeReferenceServer(port, host);
console.log(`Passgrant reference server listening at ${srv.url}`);

const shutdown = async () => {
  await srv.close();
  process.exit(0);
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
