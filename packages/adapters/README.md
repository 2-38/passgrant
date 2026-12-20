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

## Installation

```bash
npm install @passgrant/core @passgrant/adapters
```

## Quick Start (3-5 Lines)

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

Works with `pg` (`Pool` / `Client`), `@neondatabase/serverless`, Supabase Postgres, or `postgres.js` (via `fromPostgresJs(sql)`):

```ts
import { Pool } from "pg";
import { PassgrantServer } from "@passgrant/core";
import { PostgresPassgrantStore } from "@passgrant/adapters/postgres";

const store = new PostgresPassgrantStore(new Pool({ connectionString: process.env.DATABASE_URL }));
await store.initSchema(); // applies PASSGRANT_POSTGRES_SCHEMA (TIMESTAMPTZ + JSONB)
const server = new PassgrantServer({ rpId: "api.example.com", expectedOrigins: ["https://api.example.com"], baseUrl: "https://api.example.com", store });
```

### 5. SQLite (`@passgrant/adapters/sqlite`)

Works directly with Node 22+ built-in `node:sqlite`, `better-sqlite3`, or `@libsql/client`:

```ts
import { DatabaseSync } from "node:sqlite";
import { SqlitePassgrantStore } from "@passgrant/adapters/sqlite";

const store = new SqlitePassgrantStore(new DatabaseSync("./passgrant.db"));
await store.initSchema();
```

For `@libsql/client`, pass `fromLibsql(client)` (or the client directly) into `new SqlitePassgrantStore(client)`.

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
