# `@passgrant/adapters`

[Passgrant](../../README.ja.md) 向けの本番ストレージおよびフレームワークアダプター集です。外部の実行時依存はゼロです。

各アダプターはサブパスエクスポートとダックタイピングによるインターフェースで構成しています。Cloudflare D1、Node 22 以降の `node:sqlite`、`better-sqlite3`、`@libsql/client`、`pg`、`postgres.js`、Neon、Supabase、Hono、Next.js App Router、Cloudflare Workers の既存クライアントやアプリへ追加依存なしで組み込めます。

## サブパスエクスポート一覧

| サブパス | 対象環境 | 主なエクスポート |
| --- | --- | --- |
| `@passgrant/adapters/d1` | Cloudflare D1 | `D1PassgrantStore`, `PASSGRANT_SQL_SCHEMA`, `PASSGRANT_SQL_STATEMENTS` |
| `@passgrant/adapters/sqlite` | `node:sqlite` / `better-sqlite3` / `libsql` | `SqlitePassgrantStore`, `fromNodeSqlite`, `fromLibsql`, `PASSGRANT_SQLITE_SCHEMA` |
| `@passgrant/adapters/postgres` | `pg` / `postgres.js` / Neon / Supabase | `PostgresPassgrantStore`, `fromPostgresJs`, `PASSGRANT_POSTGRES_SCHEMA` |
| `@passgrant/adapters/hono` | Hono | `passgrantHono`, `mountPassgrantHonoRoutes`, `getPassgrantContext` |
| `@passgrant/adapters/next` | Next.js App Router | `withPassgrant`, `createPassgrantNextHandlers` |
| `@passgrant/adapters/workers` | Cloudflare Workers / Fetch | `createWorkersPassgrantHandler` |

## インストール

```bash
npm install @passgrant/core @passgrant/adapters
```

## 3〜5 行での導入例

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

- 検証済みの `mandate`、`subject`、`agentJkt`、`approvalId`、`passgrant` を Hono の `Context` へ注入します。
- Step-Up 承認が必要なときは標準の `HTTP 428 Precondition Required` JSON を返します。
- 承認済みの `Approval-Proof` 付き再送では 1 回限りの原子消費を行ってからハンドラを実行します。
- `mountPassgrantHonoRoutes` は承認取得、WebAuthn 決定、エージェントポーリング、SSE、O(1) Kill Switch の各エンドポイントを 1 行で登録します。

### 2. Next.js App Router (`@passgrant/adapters/next`)

ルートハンドラ（`app/api/deploy/route.ts`）をそのままラップできます。

```ts
import { withPassgrant } from "@passgrant/adapters/next";
import { server } from "@/lib/passgrant";

export const POST = withPassgrant(
  async (req, { subject, mandate, approvalId }) => Response.json({ ok: true, subject, mandateId: mandate.leafMandateId, approvalId }),
  { server, requiredScope: "deployments:prod", stepUp: true },
);
```

キャッチオールルート（`app/api/passgrant/[...route]/route.ts`）も 1 行で公開できます。

```ts
import { createPassgrantNextHandlers } from "@passgrant/adapters/next";
import { server } from "@/lib/passgrant";

export const { GET, POST } = createPassgrantNextHandlers({ server });
```

### 3. Cloudflare Workers + D1 (`@passgrant/adapters/workers`・`@passgrant/adapters/d1`)

`sql/0001_init.sql`（または `PASSGRANT_SQL_SCHEMA`）を D1 へ適用したあと、Worker をエクスポートします。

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

Cloudflare Workers の Cron Trigger（`scheduled`）から `D1PassgrantStore.pruneExpired()` を呼ぶと、期限切れの承認待ちレコードを期限切れ状態へ更新し、期限切れの `Approval-Proof` と DPoP `jti` を削除できます。

### 4. PostgreSQL (`@passgrant/adapters/postgres`)

`pg`（`Pool` / `Client`）、`@neondatabase/serverless`、Supabase Postgres、`postgres.js`（`fromPostgresJs(sql)` 経由）に対応しています。

```ts
import { Pool } from "pg";
import { PassgrantServer } from "@passgrant/core";
import { PostgresPassgrantStore } from "@passgrant/adapters/postgres";

const store = new PostgresPassgrantStore(new Pool({ connectionString: process.env.DATABASE_URL }));
await store.initSchema(); // TIMESTAMPTZ と JSONB を使う PASSGRANT_POSTGRES_SCHEMA を適用
const server = new PassgrantServer({ rpId: "api.example.com", expectedOrigins: ["https://api.example.com"], baseUrl: "https://api.example.com", store });
```

### 5. SQLite (`@passgrant/adapters/sqlite`)

Node 22 以降に組み込まれている `node:sqlite`、`better-sqlite3`、`@libsql/client` でそのまま動作します。

```ts
import { DatabaseSync } from "node:sqlite";
import { SqlitePassgrantStore } from "@passgrant/adapters/sqlite";

const store = new SqlitePassgrantStore(new DatabaseSync("./passgrant.db"));
await store.initSchema();
```

`@libsql/client` を使う場合は `fromLibsql(client)` またはクライアント本体を `new SqlitePassgrantStore(client)` へ渡します。

## セキュリティ設計

- D1 と SQLite では `?`、PostgreSQL では `$1..$n` のバインドパラメータのみを使い、文字列結合による SQL 組み立てを行いません。
- `UPDATE passgrant_approval_proofs SET consumed_at = ... WHERE ... AND consumed_at IS NULL RETURNING ...` を単一文で実行し、並列リプレイ攻撃でも成功を最大 1 回に制限します。
- `INSERT ... ON CONFLICT DO UPDATE ... WHERE expires_at <= ... RETURNING jti_key` により、有効期限内の同一 `jti` 再利用を原子的に拒否します。
- `root_mandate_id` を 1 件失効するだけで、ルート委任とオフライン発行済みの全 Sub-Mandate を主キー参照 1 回で無効化します（O(1) Root Kill Switch）。
- `/api/passgrant` のような `basePath` 付きマウントでも、RFC 9449 の DPoP `htu` を実際のリクエスト URL のまま厳密に検証します。

## テストの実行

```bash
npm --prefix packages/adapters run check
```
