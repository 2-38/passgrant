# Passgrant プロトコル仕様書 v0.1

状態は Draft v0.1（規範仕様）、ライセンスは MIT、クロス言語適合テストベクタは [`conformance/vectors.json`](./conformance/vectors.json) です。

この仕様書における「必須（MUST）」「禁止（MUST NOT）」「推奨（SHOULD）」「非推奨（SHOULD NOT）」「任意（MAY）」は、RFC 2119 および RFC 8174 に従って解釈します。

---

## 1. 目的と設計方針

WebAuthn / FIDO2 のパスキーは実行時点の本人立会い（User Presence: `UP=1`）と本人確認（User Verification: `UV=1`）を前提とする一方、自律型 AI エージェントやサブエージェントは利用者がオフラインの夜間やバックグラウンドでも動作します。Passgrant は独自の暗号方式を作らず既存の標準技術を組み合わせてこの前提の違いを解消します。

暗号プリミティブには WebAuthn / FIDO2（ES256 `-7`、EdDSA `-8`）、Ed25519（RFC 8032）、ECDSA P-256、SHA-256、RFC 8785（JCS）、RFC 7638（JWK Thumbprint）、RFC 9449 型の DPoP、および RFC 8291 / 8292 Web Push（`aes128gcm` と VAPID）のみを使用します。

すべてのリクエストには Mandate チェーンと、末尾のエージェントの秘密鍵で署名した新しい DPoP 証明の両方を付けなければなりません。Mandate トークンが漏洩しただけでは実行できない送信者制約の設計です。

親エージェントは利用者にパスキー入力を求めず、権限を狭めた Sub-Mandate をオフラインで発行できます。`rootMandateId` を失効すると、ルートエージェントとオフラインで発行された配下の Sub-Mandate がすべて O(1) で無効になります。

Mandate には固定の有効期限（`expiresAt`）を設定します。期限切れの Mandate は拒否しなければならず、自動更新は行いません。延長するには利用者がパスキーで再署名する必要があります。

影響の大きい操作ではサーバーが `HTTP 428 Precondition Required` を返し、リクエスト内容、人間に表示する要約、エージェント鍵、および `Idempotency-Key` を `actionDigest` へ結合して WebAuthn の `challenge`（`UV=1`）で直接署名します。承認が完了すると短命かつ 1 回限りの `Approval-Proof` を発行します。利用者の識別子（`subject`）には不透明なハンドルを使用し、氏名やメールアドレスなどの個人情報は要求しません。

---

## 2. 暗号プリミティブとドメイン分離

Passgrant でハッシュ化または署名する JSON オブジェクトはすべて RFC 8785 JSON Canonicalization Scheme（JCS）で正規化し、UTF-8 バイト列として処理しなければなりません。JSON と HTTP ヘッダ内のバイナリ値はすべてパディングなしの base64url（RFC 4648 Section 5）で表現します。

### 2.1 ドメイン分離プレフィックス

| 用途 | UTF-8 プレフィックス | ハッシュまたは署名対象 |
| --- | --- | --- |
| Mandate ダイジェストと署名 | `passgrant:mandate:v1:` | Root WebAuthn `challenge` は `SHA-256(prefix \|\| JCS(payload))`、Sub-Mandate 署名は `prefix \|\| JCS(payload)` |
| Step-Up アクションダイジェスト | `passgrant:action:v1:` | `base64url(SHA-256(prefix \|\| JCS(actionInput)))` |
| DPoP 証明の署名 | `passgrant:dpop:v1:` | `prefix \|\| JCS(dpopPayload)` への直接署名 |
| 確認コード | `passgrant:vcode:v1:` | `SHA-256(prefix \|\| actionDigest)` の先頭 40 ビットを 8 文字（`XXXX-XXXX`）へ変換 |
| 緊急停止の失効チャレンジ | `passgrant:revoke:v1:` | `base64url(SHA-256(prefix \|\| mandateId))` |

### 2.2 エージェント鍵の Thumbprint（`agentJkt`）

`agentJkt` は RFC 7638 の SHA-256 JWK Thumbprint をパディングなしの base64url で計算しなければなりません。Ed25519（`kty: "OKP"`、`crv: "Ed25519"`）では `base64url(SHA-256(JCS({ crv, kty, x })))` を、P-256（`kty: "EC"`、`crv: "P-256"`）では `base64url(SHA-256(JCS({ crv, kty, x, y })))` を計算します。

### 2.3 確認コード（`verificationCode`）

エージェントの端末と承認用デバイスの間で別のリクエストへすり替えられる被害を防ぐため、実装は `actionDigest` から決定的かつ読み誤りにくい 8 文字の確認コードを導出しなければなりません。まず `H = SHA-256(UTF-8("passgrant:vcode:v1:" || actionDigest))` を計算し、先頭 5 バイト（`H[0..4]`）をビッグエンディアンの符号なし 40 ビット整数として解釈します。次に上位ビットから 5 ビットずつ 8 個のインデックスへ分割し、32 文字のアルファベット `23456789ABCDEFGHJKLMNPQRSTUVWXYZ` へ対応づけて `XXXX-XXXX` の形式で整形します。

---

## 3. Mandate モデル

### 3.1 Root Mandate（`depth: 0`）

Root Mandate はパスキーを持つ利用者からルート AI エージェントへの権限委任を表します。

```json
{
  "v": 1,
  "mandateId": "mnd_...",
  "rootMandateId": "mnd_...",
  "depth": 0,
  "subject": "sub_opaque_handle",
  "rpId": "example.com",
  "agentJkt": "<RFC 7638 JWK Thumbprint>",
  "scopes": ["repo:read"],
  "stepUpScopes": ["deployments:prod"],
  "constraints": {
    "maxAmount": 50000,
    "currency": "JPY",
    "allowedPaths": ["/api/v1/"],
    "allowedMethods": ["GET", "POST"],
    "allowedHosts": ["example.com"]
  },
  "maxDepth": 2,
  "issuedAt": 1766200000,
  "expiresAt": 1766286400
}
```

Root Mandate では `v` が `1`、`rootMandateId` が `mandateId` と一致、`depth` が `0`、かつ `expiresAt` が `issuedAt` より大きい整数でなければなりません。サーバーは期限切れの Mandate を自動更新してはなりません。

Root Mandate のエンベロープは `{ payload, agentPublicKey, proof: { type: "webauthn", assertion } }` の構造を取り、検証側は `jwkThumbprint(agentPublicKey) === payload.agentJkt` を確認しなければなりません。WebAuthn のアサーションは ES256（`-7`、厳格な ASN.1 DER 解析を伴う）または EdDSA（`-8`）で暗号的に検証し、`clientDataJSON.type === "webauthn.get"`、`clientDataJSON.challenge === base64url(SHA-256("passgrant:mandate:v1:" || JCS(payload)))`、`clientDataJSON.origin` が許可リストに含まれ `crossOrigin` が `true` でないこと、`authenticatorData.rpIdHash === SHA-256(rpId)`、および `UP=1`（`flags & 0x01`）かつ `UV=1`（`flags & 0x04`）をすべて満たさなければなりません。

### 3.2 Sub-Mandate（`depth >= 1`）と単調縮小

親エージェントは `parentMandateId` と `depth = parent.depth + 1` を付与した子ペイロードへ、親エージェント自身の秘密鍵（既定は `Ed25519`、`ES256` にも対応）で `UTF-8("passgrant:mandate:v1:" || JCS(childPayload))` に署名することでオフラインで Sub-Mandate を発行できます。

サーバーはすべてのリクエストでチェーン `[root, sub_1, ..., sub_k]` を先頭から検証し、各段階で単調縮小（Monotonic Attenuation）を強制しなければなりません。具体的には `child.v === 1`、`child.rootMandateId === parent.rootMandateId`、`child.parentMandateId === parent.mandateId`、`child.subject === parent.subject`、`child.rpId === parent.rpId` を検証します。さらに `child.depth === parent.depth + 1`、`child.depth <= root.maxDepth`、`child.depth <= parent.maxDepth`、`0 <= child.maxDepth <= parent.maxDepth`、`child.issuedAt >= parent.issuedAt`、および `child.issuedAt < child.expiresAt <= parent.expiresAt` を検証します。

スコープについては `child.scopes ⊆ parent.scopes` かつ `child.stepUpScopes ⊆ parent.stepUpScopes` を満たさなければならず、親にないスコープの追加や `stepUpScopes` から `scopes` への昇格は禁止です。署名検証では `child.proof.signature` が `parent.agentPublicKey` で検証でき、かつ `jwkThumbprint(child.agentPublicKey)` が `child.payload.agentJkt` と一致することを確認します。

`constraints` の縮小規則は次の表のとおりです。親に設定されたその他の未知の制約キーは子でも同一の値を保持しなければならず、削除や変更は拒否します。

| 制約キー | 単調縮小の条件 |
| --- | --- |
| `maxAmount` | 親に設定されている場合、子にも設定され `0 <= child.maxAmount <= parent.maxAmount` |
| `currency` | 親に設定されている場合、子も同じ値 |
| `maxRequests` | 親に設定されている場合、子にも設定され `0 <= child.maxRequests <= parent.maxRequests` |
| `allowedHosts` | 親に設定されている場合、`child.allowedHosts ⊆ parent.allowedHosts` |
| `allowedMethods` | 親に設定されている場合、大文字小文字を区別せず `child.allowedMethods ⊆ parent.allowedMethods` |
| `allowedPaths` | 親に設定されている場合、子の各パスがいずれかの親パスと一致するか配下のサブパス |

### 3.3 O(1) ルート緊急停止（Kill Switch）

サーバーは Mandate チェーンを受け入れる前に `RevocationStore.isRevoked(root.rootMandateId)` とチェーン内の各 `sub.mandateId` の失効状態を確認しなければなりません。`POST /mandates/:id/revoke`（`base64url(SHA-256("passgrant:revoke:v1:" || mandateId))` に対する `UV=1` のパスキー署名、または明示的に認証された管理者セッションで認可）で `rootMandateId` を失効すると、ルートエージェントおよびオフラインで発行された配下のすべての Sub-Mandate を O(1) の参照で即座に拒否しなければなりません。

---

## 4. 送信者制約付きリクエスト証明（DPoP）

エージェントが送るすべての HTTP リクエストには、`X-Passgrant-Mandate`（`base64url(UTF-8(JSON(MandateChain)))`）と `DPoP`（`<base64url(UTF-8(JCS(dpopPayload)))>.<base64url(signature)>`）の両ヘッダを付けなければなりません。

`dpopPayload` の形式は次のとおりです。

```json
{
  "htm": "POST",
  "htu": "https://api.example/api/v1/deployments?dryRun=0",
  "iat": 1766200200,
  "jti": "jti_random_unique_id",
  "bodyHash": "<base64url(SHA-256(rawRequestBodyBytes))>"
}
```

検証では `htm` が HTTP メソッドと一致すること（大文字小文字は区別しません）、`htu` がフラグメント（`#...`）を除いたリクエスト URL と一致すること、`bodyHash` がリクエスト本文の生バイト列の `base64url(SHA-256(...))`（空本文は 0 バイトの SHA-256）と一致することを確認します。あわせて `iat` が許容鮮度（既定 60 秒）とクロックずれ（既定 15 秒）の範囲内であること、`signature` が末尾の Mandate の `agentPublicKey` により `UTF-8("passgrant:dpop:v1:" || JCS(dpopPayload))` に対して検証できること、および `JtiStore.consumeJti("${leafAgentJkt}:${jti}")` が原子的に成功し再利用された `jti` をリプレイとして `401` で拒否することを確認しなければなりません。

---

## 5. 非同期 Step-Up 承認（WYSIWYS と 1 回限り再開）

### 5.1 アクションダイジェスト（`actionDigest`）

エージェントが `stepUpScopes` に該当する操作（または `alwaysStepUp: true` のルート）を有効な `Approval-Proof` なしで呼び出した場合、サーバーは次の式で `actionDigest` を計算します。`path` にはパス名とクエリ文字列を含め、`summary` には承認画面で人間に提示する構造化オブジェクトそのものを使用します。

```text
actionDigest = base64url(SHA-256("passgrant:action:v1:" || JCS({
  rpId,
  method,
  path,
  bodyHash,
  summary,
  agentJkt,
  rootMandateId,
  idempotencyKey
})))
```

### 5.2 `HTTP 428 Precondition Required`

サーバーは `HTTP 428 Precondition Required`、`Cache-Control: no-store`、`Idempotency-Key: <effectiveIdempotencyKey>`、および次の JSON を返さなければなりません。同時に `onApprovalRequested(record)` フックを呼び出し、Web Push（RFC 8291 / 8292）、APNs、FCM、Slack、Webhook などを通じて利用者へ通知できるようにします。

```json
{
  "error": "approval_required",
  "approvalId": "apr_...",
  "approvalUrl": "https://approve.example/approve/apr_...",
  "verificationCode": "XXXX-XXXX",
  "actionDigest": "<base64url>",
  "summary": { "title": "...", "risk": "high" },
  "expiresAt": 1766200500,
  "pollUrl": "https://api.example/approvals/apr_.../status",
  "eventsUrl": "https://api.example/approvals/apr_.../events",
  "retryAfterMs": 2000
}
```

### 5.3 承認クライアント共通エンドポイント

Web 承認 PWA とネイティブ承認クライアント（iOS `PassgrantKit`、Android `passgrant-kmp`、React Native）は同じ HTTP / JSON エンドポイントを使用します。

`GET /approvals/:id` は承認待ちレコード（`verificationCode`、`actionDigest`、`summary`、`expiresAt`、`rootMandateId`、`revokeChallenge`）と WebAuthn 要求オプション（`rpId`、`challenge = actionDigest`、`userVerification: "required"`、`allowCredentials`）を返します。

`POST /approvals/:id/decide` は `{ decision: "approve" | "reject", assertion }` を受け取ります。サーバーは `challenge === record.actionDigest` かつ `UV=1` で WebAuthn アサーションを検証し、クレデンシャルが `record.subject` と `record.rpId` に属することを確認しなければなりません。`decision === "reject"` の場合は状態を `rejected` として記録し `approvalProof` を発行してはなりません。`decision === "approve"` の場合は `(approvalId, actionDigest, agentJkt, idempotencyKey)` に結び付く高エントロピー・短命・1 回限りの `approvalProof` を発行し、消費判定用ストアには `SHA-256(approvalProof)` のみを保存します。

### 5.4 エージェントの待機と原子的な 1 回限り再開

非常駐・サーバーレスエージェントは `GET /approvals/:id/status` でポーリングし、常駐エージェントは `GET /approvals/:id/events`（SSE）で `event: status` を受信します。いずれのエンドポイントも DPoP と Mandate で認証し、要求元の `leafAgentJkt` と `rootMandateId` が承認レコードと一致する場合のみ応答します。

承認後、エージェントは元の HTTP リクエストと完全に同一のメソッド、パス、本文に対して `Approval-Proof`、`Idempotency-Key`、新しい `DPoP`、および `X-Passgrant-Mandate` を付けて再送します。ミドルウェアは受信リクエストから `actionDigest` を再計算し、未消費かつ有効期限内で `(actionDigest, leafAgentJkt, idempotencyKey)` がすべて一致する場合にのみ、保存された `SHA-256(approvalProof)` を原子的に消費します。本文の改ざん、2 回目の再利用、別鍵による送信、または別の `Idempotency-Key` はすべて `403` で拒否しなければなりません。

---

## 6. Web Push 通知トランスポート（RFC 8291 / 8292）

Web Push を使用するサーバーは RFC 8292 の VAPID（`Authorization: vapid t=<ES256 JWT>, k=<base64url P-256 公開鍵>`）でプッシュサービスへ認証し、ペイロードを RFC 8291 の `aes128gcm`（一時 ECDH P-256 + HKDF-SHA256 + AES-128-GCM）でエンドツーエンド暗号化しなければなりません。プッシュ通知の本文には `title`、`verificationCode`、`approvalUrl` など最小限の非機密情報のみを含めることを推奨します。

---

## 7. セキュリティ上の考慮事項

`UV=0`、DPoP 欠如、期限切れ Mandate、および未知の制約キーの削除はすべて fail-closed で拒否しなければならず、暗黙のダウングレードを許してはなりません。

Web 承認 PWA では `script-src 'self'`、`style-src 'self'`、`frame-ancestors 'none'`、および Trusted Types を強制し、WYSIWYS 表示に対する XSS やクリックジャッキングを防がなければなりません。

MCP や外部ツール連携では外部テキストをランダムな境界エンベロープで隔離し、間接プロンプトインジェクションによって意図しない承認要求が起きないようにすることを推奨します。公開中の承認 Web アプリは不変の GitHub Release マニフェストと 1 バイト単位で照合し、不一致があれば fail-closed で停止することを推奨します。

ネイティブ実行できる本番環境の署名・検証実装では、定数時間の監査済み暗号プリミティブと秘密メモリの確実なゼロクリアを用いることを推奨します（規範 Rust コア `crates/passgrant-core` は `#![forbid(unsafe_code)]`、RustCrypto、および `zeroize` でこれを実装しています）。純 Python 整数演算を用いた `python/passgrant` はネイティブバイナリを利用できない環境向けのフォールバックであり、定数時間保証を持たないため、本番環境では Rust 単体 CLI または FFI バインディングの利用を推奨します。
