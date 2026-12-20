---
name: passgrant
description: Passkey-anchored AI agent delegation and asynchronous Step-Up approval protocol (passgrant.2-38.com).
version: 0.1.0
author: Kan Ninomiya / kandotrun
license: MIT
tags:
  - passgrant
  - passkey
  - webauthn
  - dpop
  - step-up
  - mcp
---

# passgrant (`passgrant.2-38.com`) エージェント連携ガイド

`passgrant` は、人のパスキー（WebAuthn / FIDO2、`UV=1`）を起点に AI エージェントへ最小権限を委任し、重要操作だけを非同期で承認するオープンプロトコルです。このページでは、AI エージェントが `passgrant` 対応サービスへ安全に接続する手順と、`https://passgrant.2-38.com` の公開エンドポイントをまとめます。

| 項目 | URL |
|---|---|
| ライブ体験サイト | `https://passgrant.2-38.com` |
| Skill 配布 | `https://passgrant.2-38.com/SKILL.md` |
| MCP Discovery | `https://passgrant.2-38.com/.well-known/mcp.json` |
| リモート Read-Only MCP | `https://passgrant.2-38.com/mcp` |
| ビルドマニフェスト | `https://passgrant.2-38.com/.well-known/build-manifest.json` |
| リポジトリ | `https://github.com/kandotrun/passgrant` |

## 設計の基本ルール

1. 独自暗号を使わず、WebAuthn / FIDO2（ES256 `-7`、EdDSA `-8`）、Ed25519、ECDSA P-256、SHA-256、RFC 8785（JCS）、RFC 7638（JWK Thumbprint）、RFC 9449 型の DPoP、RFC 8291 / 8292 Web Push だけで構成します。
2. すべてのリクエストに `X-Passgrant-Mandate` と、`{ htm, htu, iat, jti, bodyHash }` へ署名した使い捨て `DPoP` 証明を添えます。Mandate が漏れても秘密鍵なしでは使えません。
3. 親エージェントは人の再承認なしで、子エージェント向けに権限や期限を狭めた Sub-Mandate をオフライン発行できます。一方で人が `rootMandateId` を失効すると、親も子も O(1) で即時に止まります。
4. 期限切れの Mandate は自動延長せず拒否します。権限の更新には人の新しいパスキー署名（`UV=1`）が必要です。
5. 重要な操作ではサーバーが `HTTP 428 Precondition Required` と確認コード（`verificationCode`）、承認 URL（`approvalUrl`）、`actionDigest` を返します。人が確認して承認すると、1 回限りの `Approval-Proof` が発行されます。

## エージェントからの利用手順

### 1. Rust 単体 CLI（推奨）

```bash
# エージェント用の Ed25519 鍵を作成（秘密鍵は 0600 で保存し、出力は JKT のみ）
passgrant keygen --out agent.jwk --public-out agent.pub.jwk

# 子エージェント向けに権限と期限をオフラインで縮小
passgrant attenuate --parent-key root.jwk --chain root-chain.json \
  --child-public-jwk sub.pub.jwk --scope demo:read --step-up-scope demo:deploy \
  --expires-at 1766240000 --out sub-chain.json

# Mandate と DPoP 署名付きで送信（HTTP 428 時は承認を待って 1 回だけ再送）
passgrant request https://passgrant.2-38.com/api/demo/deploy \
  --key sub.jwk --chain sub-chain.json --method POST \
  --body '{"release":"v0.1.0-demo","target":"edge-tokyo"}'
```

### 2. TypeScript SDK（`@passgrant/core`）

```ts
import { PassgrantAgentClient } from "@passgrant/core";

const subKey = await PassgrantAgentClient.createKeyPair("Ed25519");
const { childChain } = await rootClient.delegateSubMandate({
  childPublicKey: subKey.publicJwk,
  scopes: ["demo:read"],
  stepUpScopes: ["demo:deploy"],
  expiresAt: Math.floor(Date.now() / 1000) + 600,
});

const subClient = new PassgrantAgentClient({ keyPair: subKey, chain: childChain });
const res = await subClient.fetch("https://passgrant.2-38.com/api/demo/deploy", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ release: "v0.1.0-demo", target: "edge-tokyo" }),
  waitMode: "poll",
  onApprovalRequired: (info) => {
    console.log(info.verificationCode, info.approvalUrl);
  },
});
```

### 3. Python 標準ライブラリ版（`python/passgrant`）

```python
from passgrant import AgentKeyPair, PassgrantAgentClient

client = PassgrantAgentClient(key_pair=AgentKeyPair.from_private_jwk(jwk), chain=chain)
resp = client.request(
    "https://passgrant.2-38.com/api/demo/deploy",
    method="POST",
    body='{"release":"v0.1.0-demo","target":"edge-tokyo"}',
    headers={"Content-Type": "application/json"},
    on_approval_required=lambda info: print(info["verificationCode"], info["approvalUrl"]),
)
```

注: 純 Python 実装は定数時間演算を保証しません。本番ホストでは Rust 単体 CLI の利用を勧めます。

## 守るべき運用ルール

- `HTTP 428` を受け取ったら、`verificationCode` と `approvalUrl` の両方を人へそのまま提示してください。
- 承認後にリクエスト本文、パス、`Idempotency-Key` を書き換えないでください（`actionDigest` 不一致で `403` になります）。
- 使い終わった `Approval-Proof` を再利用しないでください（1 回目で消費され、2 回目は `403` になります）。
- リモートの `https://passgrant.2-38.com/mcp` は読み取り専用です。秘密鍵、パスキー署名、個人情報を送らないでください。

## リモート MCP ツール（`https://passgrant.2-38.com/mcp`）

すべて読み取り専用で、認証は不要です。

| ツール / メソッド | 用途 |
|---|---|
| `get_service_info` | サイトの稼働情報、ライブ体験 URL、関連サービスを取得 |
| `get_protocol_spec` | Passgrant v0.1 のドメイン分離接頭辞と暗号仕様を取得 |
| `get_demo_endpoints` | サンドボックス API とスコープ一覧を取得 |
| `skills/list` / `skills/get` | SEP-2640 形式で、この `SKILL.md` を取得 |
| `resources/read` (`skill://passgrant/SKILL.md`) | MCP リソースとして、この `SKILL.md` を取得 |

## 導入事例と関連リンク

| サービス | 概要 |
|---|---|
| `https://times.2-38.com` | パスキー PRF 暗号化メモと Passgrant v0.1 委任 |
| `https://send.2-38.com` | パスキー承認付きゼロ知識ファイル転送 |
| `https://weareagents.2-38.com` | AI エージェント向け認証と委任の公開実験 |

## 不具合の報告と要望

不具合の報告や要望は、公開 MCP `https://kan.2-38.com/mcp`（`get_feedback_challenge` → `submit_feedback`、`project: "kandotrun/passgrant"`）または `https://kan.2-38.com/feedback` から送れます。個人情報、秘密鍵、認証情報は含めないでください。
