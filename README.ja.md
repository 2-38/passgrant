# passgrant

パスキーを起点とする AI エージェント委任と、非同期 Step-Up 承認のためのオープンプロトコルおよびゼロ依存 SDK です。

[English README](./README.md) · [プロトコル仕様書 (JA)](./SPEC.ja.md) · [Protocol Specification (EN)](./SPEC.md) · [ネイティブ承認 SDK 契約 (Phase 2)](./docs/native-approver-sdk.md)

---

## 解決する課題

WebAuthn / FIDO2 のパスキーは実行時の本人立会い（`UP=1`）と本人確認（`UV=1`）を必要とします。一方、自律型 AI エージェントやサブエージェントは利用者がオフラインの夜間や CI パイプラインなどのバックグラウンドでも動作します。

AI エージェントへ長寿命の API キーやベアラー資格情報をそのまま渡すと、最小権限の原則が崩れ、プロンプトインジェクションやトークン漏洩がアカウント全体の乗っ取りにつながります。

passgrant は独自暗号を作らず、確立された標準仕様だけを組み合わせてパスキーと AI エージェントを橋渡しします。具体的には WebAuthn / FIDO2（`ES256` / `EdDSA`、`UV=1` 必須）、Ed25519（RFC 8032）と ECDSA P-256、RFC 8785 JCS（決定的な JSON 正規化）と RFC 7638 JWK Thumbprint、RFC 9449 型の DPoP（`jti` リプレイ防止付きの送信者制約）、`HTTP 428 Precondition Required` と WYSIWYS の `actionDigest` および 1 回限りの `Approval-Proof`、そして RFC 8291 / 8292 Web Push（`aes128gcm` と VAPID）を組み合わせています。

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

## 実装アーキテクチャ（ハイブリッド構成）

passgrant は Signal や 1Password と同様のハイブリッド構成を採用しています。

Rust 規範コア（`crates/passgrant-core`）は `#![forbid(unsafe_code)]` を強制し、監査済みの定数時間暗号ライブラリ（RustCrypto の `ed25519-dalek`、`p256`、`sha2`、`hkdf`、`aes-gcm`、`subtle`）と秘密メモリの確実なゼロクリア（`zeroize` / `ZeroizeOnDrop`）を実装した中核です。ここから単体ネイティブ CLI（`crates/passgrant-cli`）、WASM バインディング（`crates/passgrant-wasm`）、および Phase 2 向け FFI / UniFFI 基盤（`crates/passgrant-ffi`）を統一供給します。

軽量 TypeScript 実装（`@passgrant/core`）は Cloudflare Workers やブラウザ向けに外部実行時依存ゼロの Web Crypto 実装を維持します。CI で Rust コアと `conformance/vectors.json` およびリアルタイム相互署名・検証を常時 100% 照合します。

純 Python フォールバック（`python/passgrant`）はネイティブバイナリを配置できない環境向けの依存ゼロ実装です。純 Python の任意精度整数演算には定数時間の保証がないため、ネイティブ実行できる本番環境では Rust 単体 CLI（`passgrant`）または `passgrant-core` ベースの FFI バインディングの利用を推奨します。

---

## 1 分クイックスタート

### 単体ネイティブ CLI（Rust、Node.js・Python 不要）

```bash
cargo build --release -p passgrant-cli
./target/release/passgrant keygen --out agent.jwk --public-out agent.pub.jwk   # 権限 0600 で保存し JKT のみ表示
./target/release/passgrant verify-vectors conformance/vectors.json
./target/release/passgrant request https://api.example.com/api/v1/deployments \
  --key agent.jwk --chain chain.json --method POST --body '{"release":"v2.6.0"}'
```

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
| [`crates/passgrant-core`](./crates/passgrant-core) | RustCrypto（`#![forbid(unsafe_code)]`） | Rust 規範コア: JCS、JKT、WebAuthn ES256（DER / raw 両対応）・EdDSA、Mandate チェーン、単調縮小、O(1) 緊急停止、DPoP、Step-Up `428`、PRF Vault、Fail-Closed ビルド照合、`zeroize` |
| [`crates/passgrant-cli`](./crates/passgrant-cli) | 単体ネイティブバイナリ | ランタイム不要 CLI（`passgrant`）: `keygen`（`0600`）、`jkt`、`attenuate`、`dpop-sign`、`verify-chain`、`verify-action`、`verify-vectors`、`prf-wrap` / `prf-unwrap`、`request`（428 自動待機）、`verify-manifest` |
| [`crates/passgrant-wasm`](./crates/passgrant-wasm) | `wasm-bindgen` | `passgrant-core` を包む選択式 `wasm32-unknown-unknown` バインディング |
| [`crates/passgrant-ffi`](./crates/passgrant-ffi) | 安全な Rust + UniFFI UDL | Phase 2 の Swift（`PassgrantKit`）、Kotlin Multiplatform（`passgrant-kmp`）、React Native、Python ネイティブ向け FFI 契約ファサード |
| [`@passgrant/core`](./packages/core) | **0** | Workers / ブラウザ / Node 向けの軽量 Web Crypto 実装（Mandate、WebAuthn、DPoP、Step-Up `428`、`PassgrantServer`、`PassgrantAgentClient`、`web-push`） |
| [`python/passgrant`](./python/passgrant) | **0**（標準ライブラリ） | ネイティブ実行不可環境向けの純 Python フォールバックと CLI（`python3 -m passgrant`）。定数時間保証がないため、ネイティブ実行できる本番環境では Rust CLI または FFI を推奨します |
| [`@passgrant/approver-web`](./packages/approver-web) | **0** | 組み込み用 Step-Up 承認 PWA（`kan-ui`、厳格 CSP + Trusted Types、JA / EN、Light / Dark、1 タップ緊急停止、Web Push Service Worker） |
| [`@passgrant/mcp`](./packages/mcp) | `@passgrant/core` | MCP サーバー・クライアント向け 1 行 Step-Up ミドルウェアと未信頼コンテンツ隔離 |
| [`@passgrant/prf-vault`](./packages/prf-vault) | **0** | WebAuthn PRF + HKDF-SHA256 + ECDH P-256 + AES-256-GCM のゼロ知識鍵ラップ・アンラップ（`passgrant-core` と完全相互復号） |
| [`@passgrant/provenance`](./packages/provenance) | **0** | GitHub Release ビルドマニフェスト生成とライブ HTTPS バイト一致照合（1 バイト改ざんで Fail-Closed 拒否） |
| [`conformance/vectors.json`](./conformance/vectors.json) | なし | Rust・TypeScript・Python の 3 実装で 100% 検証するクロス言語適合テストベクタ |
| [`sql/0001_init.sql`](./sql/0001_init.sql) | なし | 本番用 Cloudflare D1 / SQLite スキーマ |
| [`skills/passgrant/SKILL.md`](./skills/passgrant/SKILL.md) | なし | AI エージェント向けの導入・利用スキル |

---

## セキュリティモデル

送信者制約（DPoP）により、`X-Passgrant-Mandate` が漏洩しても末尾エージェントの秘密鍵がなければ `401` で拒否します。すべての DPoP 証明に HTTP メソッド、URL、本文の SHA-256 ハッシュ、タイムスタンプ、および 1 回限りの `jti` を結び付けます。

単調縮小と O(1) ルート緊急停止により、オフライン発行の Sub-Mandate は `scopes`、`stepUpScopes`、`expiresAt`、`maxDepth`、および `constraints` を狭めることしかできません。`rootMandateId` を失効すると、オフラインで発行されたすべての Sub-Mandate を列挙せずに即座に無効化します。

期限切れの Mandate は自動更新せず拒否するため、権限延長には常に利用者のパスキー再署名（`UV=1`）が必要です。また WYSIWYS 結合により WebAuthn の `challenge` を `actionDigest` と一致させ、HTTP メソッド、パス、本文ハッシュ、表示要約、エージェント鍵、Root Mandate、および `Idempotency-Key` を固定します。承認後の本文改ざん、プルーフ再利用、別鍵による送信はすべて `403` で拒否します。

承認 Web 画面には厳格な CSP（`default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; trusted-types passgrant-sw; require-trusted-types-for 'script'`）を適用します。

---

## 検証とテスト

```bash
cargo test --workspace                                        # Rust 規範コア・CLI・FFI テスト
cargo clippy --workspace --all-targets -- -D warnings         # Rust 厳格 lint 検査
cargo check -p passgrant-wasm --target wasm32-unknown-unknown # WASM ビルド検証
npm run check                                                 # ビルド + tsc --noEmit + Vitest + Python unittest
npm run test:interop                                          # Rust / TypeScript / Python 3 者相互検証（PRF / ECDH を含む）
npm run test:e2e                                              # Playwright 実ブラウザ CDP WebAuthn E2E（375px / 1280px × JA / EN × Light / Dark）
npm audit                                                     # 脆弱性 0 件の確認
```

---

## Phase 2 計画: ネイティブ承認 SDK

Phase 1 ではオープンプロトコル仕様、Rust 規範コアと単体 CLI、WASM / FFI 基盤、ゼロ依存の TypeScript / Python SDK、クロス言語適合ベクタ、Web Push、承認 PWA、および公式拡張 3 種を提供しています。

Phase 2 では [`docs/native-approver-sdk.md`](./docs/native-approver-sdk.md) に定めた同じ HTTP / JSON 契約と `crates/passgrant-ffi` の UniFFI スキーマに対して、Swift 製の `PassgrantKit`（iOS / macOS の `ASAuthorizationPlatformPublicKeyCredentialProvider` と APNs Time-Sensitive 通知）、Kotlin Multiplatform 製の `passgrant-kmp`（Android の `CredentialManager` と FCM 高優先度通知）、および `@passgrant/react-native` を構築します。

---

## Feedback / 要望・不具合報告

不具合報告や機能要望は、人間・AI エージェントのどちらからでも統一窓口へ送れます（個人情報や API キーなどの秘密情報は含めないでください）。

- 仕様・Web 案内: https://kan.2-38.com/feedback
- AI エージェント向けスキル: https://kan.2-38.com/SKILL.md
- 公開 MCP: `https://kan.2-38.com/mcp`（`get_feedback_challenge` → `submit_feedback`、`project: "kandotrun/passgrant"`）

## ライセンス

MIT ライセンスです。詳細は [LICENSE](./LICENSE) を参照してください。
