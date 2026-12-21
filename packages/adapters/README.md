# `@passgrant/adapters`

Production storage and framework adapters for [Passgrant](../../README.md) with **zero external runtime dependencies**.

Each adapter is exposed via clean subpath exports and uses duck-typed interfaces so it works directly with Cloudflare D1, Node 22+ `node:sqlite`, `better-sqlite3`, `@libsql/client`, `pg`, `postgres.js`, Neon, Supabase, Hono, Next.js App Router, and Cloudflare Workers without pulling in framework or database runtime packages.

## Subpath Exports

| Subpath | Target | Key Exports |
| --- | --- | --- |
| `@passgrant/adapters/d1` | Cloudflare D1 | `D1PassgrantStore`, `PASSGRANT_SQL_SCHEMA`, `PASSGRANT_SQL_STATEMENTS` |
| `@passgrant/adapters/sqlite` | `node:sqlite` / `better-sqlite3` / `libsql` | `SqlitePassgrantStore`, `fromNodeSqlite`, `fromLibsql`, `PASSGRANT_SQLITE_SCHEMA` |
| `@passgrant/adapters/postgres` | `pg` / `postgres.js` / Neon / Supabase | `PostgresPassgrantStore`, `fromPostgresJs`, `PASSGRANT_POSTGRES_SCHEMA` |
| `@passgrant/adapters/hono` | Hono | `passgrantHono`, `mountPassgrantHonoRoutes`, `getPassgrantContext` |
| `@passgrant/adapters/next` | Next.js App Router | `withPassgrant`, `createPassgrantNextHandlers` |
| `@passgrant/adapters/workers` | Cloudflare Workers / Fetch | `createWorkersPassgrantHandler` |
| `@passgrant/adapters/node` | Node.js HTTP | `verifyPassgrantNode`, `handlePassgrantNodeProtocol` |
| `@passgrant/adapters/express` | Express 5 | `passgrantExpress`, `passgrantExpressProtocol`, `getPassgrantContext` |
| `@passgrant/adapters/fastify` | Fastify 5 | `passgrantFastify`, `passgrantFastifyProtocol`, `getPassgrantContext` |

## Installation

Use Git, Node.js 22 and npm. Start in the parent directory of your app.
Replace `my-app` with the directory containing your app's `package.json`.
If you've already cloned [passgrant](https://github.com/kandotrun/passgrant)
alongside `my-app`, skip the `git clone` line.

```bash
git clone --depth 1 https://github.com/kandotrun/passgrant.git
cd passgrant
npm ci
npx tsc -b packages/core packages/adapters
core=$(npm pack --silent ./packages/core)
adapters=$(npm pack --silent ./packages/adapters)

cd ../my-app
npm install "../passgrant/$core" "../passgrant/$adapters"
```

Install both tarballs together because `@passgrant/adapters` requires
`@passgrant/core` as a peer dependency. Keep the `.tgz` files in place for
future installs. npm records their paths in your app's `package.json`.

## Quick Start

### 1. Hono (`@passgrant/adapters/hono`)

```ts
import { Hono } from "hono";
import { mountPassgrantHonoRoutes, passgrantHono, type PassgrantHonoVariables } from "@passgrant/adapters/hono";

const app = new Hono<{ Variables: PassgrantHonoVariables }>();
mountPassgrantHonoRoutes(app, { server, basePath: "/api/passgrant" });
app.post("/api/deploy", passgrantHono({ server, requiredScope: "deployments:prod", stepUp: true }), (c) =>
  c.json({ ok: true, subject: c.get("subject"), approvalId: c.get("approvalId") }),
);
```

- Injects verified `mandate`, `subject`, `agentJkt`, `approvalId`, and `passgrant` into Hono `Context`.
- Returns standard `HTTP 428 Precondition Required` JSON automatically when Step-Up approval is required.
- Atomically consumes one-time `Approval-Proof` on approved retries before invoking `next()`.
- `mountPassgrantHonoRoutes` mounts approval fetch, WebAuthn decision, agent status polling, SSE stream, and O(1) Kill Switch endpoints in one line.

### 2. Next.js App Router (`@passgrant/adapters/next`)

Protect any Route Handler (`app/api/deploy/route.ts`):

```ts
import { withPassgrant } from "@passgrant/adapters/next";
import { server } from "@/lib/passgrant";

export const POST = withPassgrant(
  async (req, { subject, mandate, approvalId }) => Response.json({ ok: true, subject, mandateId: mandate.leafMandateId, approvalId }),
  { server, requiredScope: "deployments:prod", stepUp: true },
);
```

Mount all Passgrant protocol endpoints in one line (`app/api/passgrant/[...route]/route.ts`):

```ts
import { createPassgrantNextHandlers } from "@passgrant/adapters/next";
import { server } from "@/lib/passgrant";

export const { GET, POST } = createPassgrantNextHandlers({ server });
```

### 3. Cloudflare Workers + D1 (`@passgrant/adapters/workers` & `@passgrant/adapters/d1`)

Apply `sql/0001_init.sql` (or `PASSGRANT_SQL_SCHEMA`) to D1, then export your Worker:

```ts
import { createWorkersPassgrantHandler } from "@passgrant/adapters/workers";
import type { D1Database } from "@passgrant/adapters/d1";

export default createWorkersPassgrantHandler<{ DB: D1Database }>({
  d1: (env) => env.DB,
  rpId: "api.example.com",
  expectedOrigins: ["https://api.example.com"],
  baseUrl: "https://api.example.com",
  routes: [
    { method: "POST", path: "/api/send", requiredScope: "mail:send", stepUp: true, handler: async (_req, ctx) => Response.json({ ok: true, subject: ctx.subject, approvalId: ctx.approvalId }) },
  ],
});
```

Use `D1PassgrantStore.pruneExpired()` inside a Cloudflare Cron Trigger (`scheduled`) to mark expired pending approvals and clean up expired `Approval-Proof` and DPoP `jti` rows.

### 4. PostgreSQL (`@passgrant/adapters/postgres`)

Run `npm install pg`. For TypeScript, also run `npm install -D @types/pg @types/node`. Set `DATABASE_URL` to the connection URL of a local test database where you can create tables and indexes. Save this example as `store.mjs` and run `node store.mjs`. It prints `true`.

```js
import { Pool } from "pg";
import { PostgresPassgrantStore } from "@passgrant/adapters/postgres";

const url = process.env.DATABASE_URL;
if (!url) throw new Error("Set DATABASE_URL");
const db = new Pool({ connectionString: url });
const store = new PostgresPassgrantStore(db);
try {
  await store.initSchema();
  await store.revoke("local-demo", Math.floor(Date.now() / 1000));
  console.log(await store.isRevoked("local-demo"));
} finally {
  await db.end();
}
```

With `pg.Client`, call `await db.connect()` before passing the client to the store. You can also use a `pg`-compatible client with `@neondatabase/serverless` or Supabase Postgres.

For postgres.js, run `npm install postgres` and replace the imports through the `const store` line with the following code.

```js
import postgres from "postgres";
import { PostgresPassgrantStore, fromPostgresJs } from "@passgrant/adapters/postgres";

const url = process.env.DATABASE_URL;
if (!url) throw new Error("Set DATABASE_URL");
const db = postgres(url);
const store = new PostgresPassgrantStore(fromPostgresJs(db));
```

### 5. SQLite (`@passgrant/adapters/sqlite`)

Try the built-in `node:sqlite` on Node.js 22.24.0. Save this as `store.mjs` and run `node store.mjs`. Using the same key twice prints `true` then `false`. Closing the connection discards the in-memory data.

```js
import { DatabaseSync } from "node:sqlite";
import { SqlitePassgrantStore } from "@passgrant/adapters/sqlite";

const db = new DatabaseSync(":memory:");
const store = new SqlitePassgrantStore(db);
try {
  await store.initSchema();
  const now = Math.floor(Date.now() / 1000);
  console.log(await store.consumeJti("demo", now + 60, now));
  console.log(await store.consumeJti("demo", now + 60, now));
} finally {
  db.close();
}
```

You can pass either of these clients directly too. Install only the driver you need and replace the first import and the `const db` line as shown below.

| Install | First import | `const db` |
| --- | --- | --- |
| `npm install better-sqlite3` | `import SQLite from "better-sqlite3";` | `const db = new SQLite(":memory:");` |
| `npm install @libsql/client` | `import { createClient } from "@libsql/client";` | `const db = createClient({ url: "file::memory:" });` |

For TypeScript with `better-sqlite3`, also run `npm install -D @types/better-sqlite3`. If you need a `SqliteDriver`, import the helper from `@passgrant/adapters/sqlite`. Use `fromNodeSqlite(db)` for `node:sqlite` and `better-sqlite3`, or `fromLibsql(db)` for libSQL.

## Protect a deployment with Node.js HTTP, Express 5 or Fastify 5

The examples protect `POST /api/deploy` and echo the subject and bytes so you can check the result without deploying anything. Save the shared settings as `common.ts` and choose one server below. Use a TypeScript ESM project with `@types/node`.

### Shared settings

Set `origin` to the public origin the agent signs. The adapters ignore host and forwarding headers when building the URL. Preserve the path and query through any proxy. The public approval URL in `baseUrl` must include the same prefix as `basePath`. This example uses `MemoryStore` for local testing.

```ts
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
```

### Node.js HTTP

Start with `app.listen(3000)`. When the protocol handler returns `false`, the next route can still read the stream. Stop when verification returns `null`.

```ts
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
```

### Express 5

Install `express@5` and `@types/express@5`. Start with `app.listen(3000)`. Register protocol and protected routes before `express.json()`. Use `express.raw` to keep the original Buffer in `req.body` downstream, or omit it and let the adapter read the stream. The adapter uses the pre-mount `originalUrl`.

```ts
import express from "express";
import { getPassgrantContext, passgrantExpress, passgrantExpressProtocol } from "@passgrant/adapters/express";
import { protocol, route } from "./common.js";

export const app = express();
app.use(passgrantExpressProtocol(protocol));
const api = express.Router();
api.post("/deploy",
  express.raw({ type: () => true, inflate: false, limit: route.maxBodyBytes }),
  passgrantExpress(route),
  (req, res) => {
    const ctx = getPassgrantContext(req);
    res.json({ subject: ctx.subject, bytes: [...ctx.bodyBytes] });
  },
);
app.use("/api", api);
app.post("/public", express.json(), (req, res) => res.send(req.body.message));
```

### Fastify 5

Install `fastify@5` and start with `await app.listen({ port: 3000 })`. The protocol hook runs before parsing. Scope the Buffer parser to protected routes so `preHandler` receives the original bytes and other routes keep their JSON parser. Direct adapter responses call `reply.hijack()` and bypass Fastify serialization and `onSend`.

```ts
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
```

### Bodies and approvals

- Use `ctx.bodyBytes` after verification. Decode text or parse JSON then. A consumed stream without the original bytes or a GET or HEAD with a body returns 400. The default `maxBodyBytes` is 1 MiB. Larger bodies return 413. Set the same limit on upstream parsers.
- A mandate with `deploy` only in `stepUpScopes` triggers 428. Set `stepUp: true` on `route` to always require approval. The verified retry includes `ctx.approvalId`. Poll for status or use SSE. Live SSE updates require the decision to reach the same server instance in the same process.
- In this repository on Node.js 22, run `npm run build`, then `npm --prefix packages/adapters run check`, then `bash packages/adapters/integration/run.sh` to install the packed packages in a temporary directory, typecheck these examples and run them.

## Security Guarantees

- **Parameterized Queries Only**: Every D1, SQLite (`?`), and PostgreSQL (`$1..$n`) query uses bound parameters—never string concatenation.
- **Strict Atomic One-Time `Approval-Proof` Consumption**: Uses a single `UPDATE passgrant_approval_proofs SET consumed_at = ... WHERE ... AND consumed_at IS NULL RETURNING ...` statement so parallel replay attacks succeed at most once.
- **Atomic DPoP `jti` Replay Prevention**: Uses `INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= ... RETURNING jti_key`.
- **O(1) Root Kill Switch**: Revoking `root_mandate_id` immediately invalidates the Root Mandate and every offline-delegated Sub-Mandate via a single primary-key lookup.
- **Prefixed DPoP `htu` Integrity**: Protocol mounts with `basePath` (such as `/api/passgrant`) verify RFC 9449 DPoP `htu` against the exact incoming request URL.

## Testing

```bash
npm --prefix packages/adapters run check
```

After building core and adapters, run the following command to install the tarballs in a temporary directory, test all three SQLite drivers and check the D1 and PostgreSQL types. Append `--postgres` to test PostgreSQL in a temporary cluster with `initdb` and `pg_ctl` on PATH.

```bash
bash packages/adapters/integration/storage/run.sh
```

### Local Cloudflare Workers and D1

From the repository root, use Node.js 22.19 or later and GNU `timeout`.

```sh
npm ci
npm exec -- tsc -b packages/core packages/adapters
bash packages/adapters/integration/d1/run.sh
```

The runner installs the two npm tarballs and the locked test tools in a fresh temporary directory. Dependency installation may use the npm registry. The test itself uses only loopback traffic and an isolated Miniflare/workerd D1 binding with synthetic credentials. It requires no Cloudflare account or token.

The test covers schema reapplication, approval round-trips, concurrent Approval-Proof and DPoP `jti` consumption, `jti` reuse at expiry, pruning counts, and Step-Up approval and Root revocation through the Workers handler. Hosted D1 behavior and real authenticator interactions are outside its scope.
