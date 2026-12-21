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
| `@passgrant/adapters/node` | Node.js HTTP | `verifyPassgrantNode`, `handlePassgrantNodeProtocol` |
| `@passgrant/adapters/express` | Express 5 | `passgrantExpress`, `passgrantExpressProtocol`, `getPassgrantContext` |
| `@passgrant/adapters/fastify` | Fastify 5 | `passgrantFastify`, `passgrantFastifyProtocol`, `getPassgrantContext` |

## インストール

Git、Node.js 22、npm を使います。アプリの親ディレクトリから始めます。
`my-app` はアプリの `package.json` があるディレクトリ名に置き換えてください。
すでに `my-app` と同じ階層に [passgrant](https://github.com/kandotrun/passgrant) をクローンしていれば、`git clone` は省略してください。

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

`@passgrant/adapters` の `peerDependencies` に `@passgrant/core` が含まれるため、両方を一緒にインストールします。
npm はアプリの `package.json` に `.tgz` ファイルのパスを記録します。再インストールに備えてファイルはその場所に残してください。

## 導入例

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

`npm install pg` を実行します。TypeScript では `npm install -D @types/pg @types/node` も実行してください。テーブルとインデックスを作成できるローカルのテスト用データベースを用意し、接続 URL を環境変数 `DATABASE_URL` に設定します。次の例を `store.mjs` に保存し、`node store.mjs` を実行すると `true` が表示されます。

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

`pg.Client` を使う場合は `await db.connect()` で接続してからストアに渡します。`@neondatabase/serverless` や Supabase Postgres でも `pg` 互換のクライアントを使えます。

postgres.js を使う場合は `npm install postgres` を実行します。上の例の `import` から `const store` までを次のコードに置き換えてください。

```js
import postgres from "postgres";
import { PostgresPassgrantStore, fromPostgresJs } from "@passgrant/adapters/postgres";

const url = process.env.DATABASE_URL;
if (!url) throw new Error("Set DATABASE_URL");
const db = postgres(url);
const store = new PostgresPassgrantStore(fromPostgresJs(db));
```

### 5. SQLite (`@passgrant/adapters/sqlite`)

Node.js 22.24.0 の `node:sqlite` で試せます。次の例を `store.mjs` に保存し、`node store.mjs` を実行してください。同じキーを2回使うと、初回は `true`、2回目は `false` が表示されます。メモリー内のデータは接続を閉じると消えます。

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

ほかのドライバーでも `db` を直接渡せます。使うドライバーだけをインストールし、最初の `import` と `const db` の行を表のとおりに置き換えてください。

| インストール | 最初の import | `const db` |
| --- | --- | --- |
| `npm install better-sqlite3` | `import SQLite from "better-sqlite3";` | `const db = new SQLite(":memory:");` |
| `npm install @libsql/client` | `import { createClient } from "@libsql/client";` | `const db = createClient({ url: "file::memory:" });` |

TypeScript で `better-sqlite3` を使う場合は `npm install -D @types/better-sqlite3` も実行します。`SqliteDriver` が必要な場合は `@passgrant/adapters/sqlite` からヘルパーをインポートしてください。`node:sqlite` と `better-sqlite3` には `fromNodeSqlite(db)`、libSQL には `fromLibsql(db)` を使います。

## Node.js HTTP、Express 5、Fastify 5 でデプロイを承認する

次の例は `POST /api/deploy` を保護します。動作を確認できるように、デプロイの代わりに利用者の ID と受け取ったバイト列を返します。共通の設定を `common.ts` に保存し、利用するサーバーの例を 1 つ選んでください。TypeScript の ESM プロジェクトで `@types/node` を使います。

### 共通の設定

`origin` にはエージェントが署名に使う公開オリジンを指定します。ホスト名をリクエストヘッダーから取得する処理はありません。プロキシを使う場合もパスとクエリをそのまま転送してください。`baseUrl` は承認用の公開 URL です。末尾のパスを `basePath` に合わせます。ここでは動作確認用に `MemoryStore` を使います。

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

`app.listen(3000)` で起動します。プロトコルの処理が `false` を返した時点では本文は未読です。通常のルートで読み取れます。検証結果が `null` の場合はそこで処理を終えてください。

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

`express@5` と `@types/express@5` を追加し、`app.listen(3000)` で起動します。プロトコルの処理と保護するルートは `express.json()` より先に登録してください。`express.raw` を使うと後段でも `req.body` に元の Buffer が残ります。省略するとアダプターが本文を読みます。検証に使うのはルーターのマウント前の URL（`originalUrl`）です。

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

`fastify@5` を追加し、`await app.listen({ port: 3000 })` で起動します。プロトコル用の `onRequest` が動くのは本文を解析する前です。保護するルートだけをプラグインにまとめ、`preHandler` に元の Buffer が届くようにします。プラグインの外では通常の JSON パーサーを使えます。アダプターが直接応答する場合は `reply.hijack()` を使うため、Fastify のシリアライザーや `onSend` は動きません。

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

### 本文と承認の扱い

- 検証後は `ctx.bodyBytes` を使います。JSON の解析や文字列への変換は検証後に行ってください。元のバイト列が残っていない既読の本文や、本文付きの GET と HEAD には 400 を返します。`maxBodyBytes` の既定値は 1 MiB です。上限を超えると 413 を返します。前段のパーサーにも同じ上限を設定します。
- 委任の `stepUpScopes` だけに `deploy` がある場合は 428 を返します。毎回承認を求めるには `route` に `stepUp: true` を追加します。承認後の再送で検証に成功すると `ctx.approvalId` が入ります。承認状況はポーリングまたは SSE で確認できます。SSE の通知は同じプロセスの同じサーバーで決定を受けた場合に届きます。
- リポジトリでは Node.js 22 で `npm run build` と `npm --prefix packages/adapters run check` を実行した後、`bash packages/adapters/integration/run.sh` でパッケージを一時ディレクトリにインストールし、上の例を型チェックして実行できます。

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

core と adapters をビルドした後、次のコマンドで配布用パッケージを一時ディレクトリにインストールし、SQLite 3 種の読み書きと D1・PostgreSQL の型を確認できます。末尾に `--postgres` を付けると一時クラスタで PostgreSQL の読み書きも確認します。`initdb` と `pg_ctl` が PATH に必要です。

```bash
bash packages/adapters/integration/storage/run.sh
```

### ローカルでの Cloudflare Workers と D1 のテスト

Node.js 22.19 以降と GNU `timeout` を用意し、リポジトリのルートで次のコマンドを実行します。

```sh
npm ci
npm exec -- tsc -b packages/core packages/adapters
bash packages/adapters/integration/d1/run.sh
```

スクリプトは core と adapters の npm パッケージ、およびロックファイルで指定したテスト用ツールを一時ディレクトリにインストールします。インストール時に npm レジストリへ接続する場合があります。テストは分離した Miniflare/workerd の D1 バインディングとテスト用の認証情報を使い、通信先はループバックに限られます。Cloudflare のアカウントやトークンは不要です。

スキーマの再適用、承認の保存と読み出し、期限切れになった DPoP の `jti` の再利用、期限切れデータの処理件数を確認します。同じ Approval-Proof または `jti` を消費する要求が重なったときは、いずれも 1 件だけが成功することを確認します。Workers ハンドラーを通して Step-Up の承認から処理の再試行までを試し、Root Mandate の失効後は要求が拒否されることも検証します。Cloudflare が提供する D1 サービスと実機の認証器は対象外です。
