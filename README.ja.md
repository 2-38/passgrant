# passgrant

パスキーを起点とする AI エージェント委任と、非同期 Step-Up 承認のためのオープンプロトコルおよびゼロ依存 SDK です。

[English README](./README.md) · [プロトコル仕様書 (JA)](./SPEC.ja.md) · [Protocol Specification (EN)](./SPEC.md) · [ネイティブ承認 SDK 契約 (Phase 2)](./docs/native-approver-sdk.md)

---

## 解決する課題

WebAuthn / FIDO2 のパスキーは実行時の本人立会い（`UP=1`）と本人確認（`UV=1`）を必要とします。一方、自律型 AI エージェントやサブエージェントは利用者がオフラインの夜間や CI パイプラインなどのバックグラウンドでも動作します。

AI エージェントへ長寿命の API キーやベアラー資格情報をそのまま渡すと、最小権限の原則が崩れ、プロンプトインジェクションやトークン漏洩がアカウント全体の乗っ取りにつながります。

passgrant は独自暗号を作らず、確立された標準仕様だけを組み合わせてパスキーと AI エージェントを橋渡しします。

- WebAuthn / FIDO2（`ES256` / `EdDSA`、`UV=1` 必須）
- Ed25519（RFC 8032）と ECDSA P-256
- RFC 8785 JCS（決定的な JSON 正規化）と RFC 7638 JWK Thumbprint
- RFC 9449 型の DPoP（`jti` リプレイ防止付きの送信者制約）
- `HTTP 428 Precondition Required`、WYSIWYS の `actionDigest`、および 1 回限りの `Approval-Proof`
- RFC 8291 / 8292 Web Push（`aes128gcm` と VAPID）

---

## 処理フローと構成

```mermaid
sequenceDiagram
    participant H as 人間（パスキー）
    participant R as ルートエージェント
    participant S as サブエージェント
    participant API as リソースサーバー (@passgrant/core)
    participant PWA as 承認 PWA (@passgrant/approver-web)

    H->>R: 1. Root Mandate に署名（WebAuthn UV=1、固定 TTL）
    R->>S: 2. オフラインで Sub-Mandate を発行（単調縮小）
    S->>API: 3. 通常リクエスト（MandateChain + DPoP）
    API-->>S: 200 OK（スコープと制約の範囲内）
    S->>API: 4. 高リスク操作（stepUpScope）+ Idempotency-Key
    API-->>S: HTTP 428 approval_required（確認コード、actionDigest）
    API->>PWA: Push または Webhook で通知（onApprovalRequested）
    H->>PWA: 5. WYSIWYS 要約を確認し actionDigest に署名（UV=1）
    PWA->>API: POST /approvals/:id/decide
    S->>API: 6. ポーリングまたは SSE で 1 回限りの Approval-Proof を取得
    S->>API: 7. 同一リクエストへ Approval-Proof + Idempotency-Key を付けて再送
    API-->>S: 200 OK（Approval-Proof を原子的に消費）
    H->>API: 1 タップ緊急停止（POST /mandates/:rootId/revoke）
    API-->>S: ルートと配下の全 Sub-Mandate を O(1) で即時 401 失効
```

---

## 1 分クイックスタート

### 10 ステップのリファレンスデモを実行する

```bash
npm install
npm run build
npm run demo
```

`examples/reference-server` を起動し、パスキー登録、Root Mandate 発行、オフライン Sub-Mandate 縮小、通常操作の `200 OK`、権限外の `403`、Step-Up の `428`、パスキー承認、SSE による 1 回限り再開、プルーフ再利用の `403`、承認後本文改ざんの `403`、そして O(1) ルート緊急停止による `401` までを一括で確認できます。

### サーバーエンドポイントを保護する（Node 20+ / Cloudflare Workers / Deno / Bun）

```ts
import { MemoryStore, PassgrantServer, jsonResponse } from "@passgrant/core";
import { handleApproverWebRequest } from "@passgrant/approver-web";

const passgrant = new PassgrantServer({
  rpId: "api.example.com",
  expectedOrigins: ["https://api.example.com"],
  baseUrl: "https://api.example.com",
  store: new MemoryStore(), // 本番 SQLite / D1 スキーマは sql/0001_init.sql
});

export const deployHandler = passgrant.protect(
  {
    scope: "deployments:prod",
    buildSummary: () => ({
      title: "リリース v2.6.0 を本番環境へデプロイ",
      resource: "prod-cluster",
      risk: "high",
    }),
  },
  async (_req, ctx) => jsonResponse({ deployed: true, approvalId: ctx.approvalId }),
);
```

### エージェントから呼び出す（TypeScript または Python 3 標準ライブラリ単体）

```ts
import { PassgrantAgentClient } from "@passgrant/core";

const subKey = await PassgrantAgentClient.createKeyPair("Ed25519");
const { childChain } = await rootClient.delegateSubMandate({
  childPublicKey: subKey.publicJwk,
  scopes: ["repo:read"],
  stepUpScopes: ["deployments:prod"],
  expiresAt: Math.floor(Date.now() / 1000) + 600,
});

const subClient = new PassgrantAgentClient({ keyPair: subKey, chain: childChain });
const resp = await subClient.fetch("https://api.example.com/api/v1/deployments", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ release: "v2.6.0" }),
  waitMode: "sse",
  onApprovalRequired: (info) => console.log(info.verificationCode, info.approvalUrl),
});
```

```python
# Python 3.10+ 標準ライブラリのみ（外部 pip 依存ゼロ、純 Python RFC 8032 Ed25519）
from passgrant import AgentKeyPair, PassgrantAgentClient

client = PassgrantAgentClient(key_pair=AgentKeyPair.from_private_jwk(jwk), chain=chain)
resp = client.request(
    "https://api.example.com/api/v1/deployments",
    method="POST",
    body='{"release":"v2.6.0"}',
    headers={"Content-Type": "application/json"},
    on_approval_required=lambda info: print(info["verificationCode"], info["approvalUrl"]),
)
```

---

## モジュラーパッケージ構成

| パッケージ / パス | 実行時依存 | 役割 |
| --- | --- | --- |
| [`@passgrant/core`](./packages/core) | **0** | Mandate チェーン、単調縮小、WebAuthn ES256 / EdDSA、DPoP、Step-Up `428`、`PassgrantServer`、`PassgrantAgentClient`、`@passgrant/core/web-push`（VAPID + `aes128gcm`） |
| [`python/passgrant`](./python/passgrant) | **0**（標準ライブラリ） | 純 Python RFC 8032 Ed25519、JCS、Sub-Mandate 縮小、DPoP、`428` 自動ポーリングクライアントと CLI（`python3 -m passgrant`） |
| [`@passgrant/approver-web`](./packages/approver-web) | **0** | 組み込み用 Step-Up 承認 PWA（`kan-ui`、厳格 CSP + Trusted Types、JA / EN、Light / Dark、1 タップ緊急停止、Web Push Service Worker） |
| [`@passgrant/mcp`](./packages/mcp) | `@passgrant/core` | MCP サーバー・クライアント向け 1 行 Step-Up ミドルウェアと未信頼コンテンツ隔離 |
| [`@passgrant/prf-vault`](./packages/prf-vault) | **0** | WebAuthn PRF + HKDF-SHA256 + ECDH P-256 + AES-256-GCM のゼロ知識鍵ラップ・アンラップ |
| [`@passgrant/provenance`](./packages/provenance) | **0** | GitHub Release ビルドマニフェスト生成とライブ HTTPS バイト一致照合（1 バイト改ざんで Fail-Closed 拒否） |
| [`conformance/vectors.json`](./conformance/vectors.json) | なし | TypeScript と Python の双方で 100% 検証するクロス言語適合テストベクタ |
| [`sql/0001_init.sql`](./sql/0001_init.sql) | なし | 本番用 Cloudflare D1 / SQLite スキーマ |
| [`skills/passgrant/SKILL.md`](./skills/passgrant/SKILL.md) | なし | AI エージェント向けの導入・利用スキル |

---

## セキュリティモデル

- 送信者制約（DPoP）: `X-Passgrant-Mandate` が漏洩しても、末尾エージェントの秘密鍵がなければ `401` で拒否します。すべての DPoP 証明に HTTP メソッド、URL、本文の SHA-256 ハッシュ、タイムスタンプ、および 1 回限りの `jti` を結び付けます。
- 単調縮小: オフライン発行の Sub-Mandate は `scopes`、`stepUpScopes`、`expiresAt`、`maxDepth`、および `constraints` を狭めることしかできません。
- O(1) ルート緊急停止: `rootMandateId` を失効すると、オフラインで発行されたすべての Sub-Mandate を列挙せずに即座に無効化します。
- 自動更新なし: 期限切れの Mandate は拒否し、権限延長には常に利用者のパスキー再署名（`UV=1`）を必要とします。
- WYSIWYS 結合: WebAuthn の `challenge` を `actionDigest` と一致させ、HTTP メソッド、パス、本文ハッシュ、表示要約、エージェント鍵、Root Mandate、および `Idempotency-Key` を固定します。承認後の本文改ざん、プルーフ再利用、別鍵による送信はすべて `403` で拒否します。
- 厳格な承認画面 CSP: `default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; trusted-types passgrant-sw; require-trusted-types-for 'script'` を適用します。

---

## 検証とテスト

```bash
npm run check       # ビルド + tsc --noEmit + Vitest + Python unittest（RFC 8032 およびクロス言語相互検証）
npm run test:e2e    # Playwright 実ブラウザ CDP WebAuthn E2E（375px / 1280px × JA / EN × Light / Dark）
npm audit           # 脆弱性 0 件の確認
```

---

## Phase 2 計画: ネイティブ承認 SDK

Phase 1 ではオープンプロトコル仕様、ゼロ依存の TypeScript / Python SDK、クロス言語適合ベクタ、Web Push、承認 PWA、および公式拡張 3 種を提供しています。

Phase 2 では [`docs/native-approver-sdk.md`](./docs/native-approver-sdk.md) に定めた同じ HTTP / JSON 契約に対して、次のネイティブ承認プラグインを構築します。

- `PassgrantKit`（Swift: iOS / macOS の `ASAuthorizationPlatformPublicKeyCredentialProvider` と APNs Time-Sensitive 通知）
- `passgrant-kmp`（Kotlin Multiplatform: Android の `CredentialManager` と FCM 高優先度通知）
- `@passgrant/react-native`（各 OS の標準パスキーを束ねる React Native / Expo ラッパー）

---

## ライセンス

MIT ライセンスです。詳細は [LICENSE](./LICENSE) を参照してください。
