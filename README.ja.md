[English](./README.md) · **日本語**

<img src="./apps/site/public/icon.svg" align="right" width="64" height="64" alt="">
<a id="解決する課題"></a>

# passgrant

**AI エージェントに任せる操作と期限を決めて、パスキーで署名します。**

たとえば、権限の確認はエージェントに任せ、本番へのデプロイはその都度ブラウザで内容を確認してパスキーで承認できます。

[ブラウザでパスキーを使って試す](https://passgrant.2-38.com/#sandbox) · [パスキー不要のローカルデモ](#ローカルで試す) · [プロトコル仕様書](./SPEC.ja.md)

passgrant は API の操作を委任するためのオープンプロトコルと SDK です。エージェントは自分の鍵でリクエストに署名するので、長期間使える API キーを渡さずに済みます。

<a id="1-分クイックスタート"></a>
<a id="10-ステップのリファレンスデモを実行する"></a>

## ローカルで試す

Git、Node.js 22、npm があれば[デモ](./examples/reference-server/src/demo.ts)を実行できます。ローカルでサーバーを起動し、パスキーの操作を自動で再現します。デプロイはメモリに記録するだけなので、実際のパスキーやデプロイ先のアカウントは不要です。

```bash
git clone --depth 1 https://github.com/kandotrun/passgrant.git
cd passgrant
npm ci
npm run build
npm run demo
```

最後に `ALL 10 DEMO CHECKPOINTS PASSED!` と表示されれば成功です。途中でエラーが出るのは、許可していない操作をサーバーが拒否することも確かめるためです。

| エージェントの操作 | サーバーの応答 |
| --- | --- |
| `GET /api/v1/status` | エージェントの権限をすぐに返します（`200`）。 |
| `POST /api/v1/admin/purge` | 権限の範囲外なので拒否します（`403`）。 |
| `POST /api/v1/deployments` | v2.5.0 の本番環境へのデプロイに承認を求めます（`428`）。承認後に同じリクエストを再送すると、1 回だけ受け付けます（`200`）。 |
| 承認を再利用する、または承認後に本文を書き換える | 拒否します（`403`）。 |
| 権限を取り消した後にもう一度状態を確認する | 読み取りも拒否します（`401`）。 |

<a id="処理フローと構成"></a>
<a id="サーバーエンドポイントを保護するnode-20--cloudflare-workers--deno--bun"></a>
<a id="エージェントから呼び出すtypescript-または-python-3-標準ライブラリ単体"></a>

## ブラウザで承認する流れ

[サーバーの実装例](./examples/reference-server/src/server.ts)では `PassgrantServer.protect` でルートごとに必要な権限を指定します。デモでサブエージェントに渡す権限は次のとおりです。

```json
{
  "scopes": ["repo:read"],
  "stepUpScopes": ["deployments:prod"]
}
```

`deployments:prod` は `stepUpScopes` にだけ指定します。既定では `scopes` にも含めると承認なしで実行できるためです。`scopes` に含まれていても毎回承認を求めるには、ルートに `alwaysStepUp: true` を指定します。

1. サーバーが HTTP `428` を返すと、エージェントは [`PassgrantAgentClient.fetch`](./packages/core/src/client.ts) の `onApprovalRequired` で承認用 URL と確認コードを受け取ります。
2. 利用者は URL をブラウザで開き、[承認画面](./packages/approver-web)でコードを照合します。バージョンとデプロイ先を確認し、意図した内容ならパスキーで承認します。
3. クライアントは SSE またはポーリングで承認を待ちます。承認後は同じ `Idempotency-Key` に新しい DPoP 証明と 1 回限りの `Approval-Proof` を添えて同じリクエストを再送します。

<a id="実装アーキテクチャハイブリッド構成"></a>
<a id="モジュラーパッケージ構成"></a>
<a id="phase-2-計画-ネイティブ承認-sdk"></a>

## 実装ガイド

[SDK デモ](./examples/sdk/README.ja.md)では、通知を開いた後に本人が承認・拒否した場合と、エージェントが待機を中断してから本人が承認した場合の実行回数を比べられます。これらの新機能は未配布です。リポジトリのソースから試してください。

- [TypeScript と Python asyncio で待機を中断する](./docs/agent-cancellation.ja.md)
- [Node.js HTTP、Express 5、Fastify 5 でルートを保護する](./packages/adapters/README.ja.md#nodejs-httpexpress-5fastify-5-でデプロイを承認する)
- **サーバーとエージェント** · [TypeScript と Python の使用例](./skills/passgrant/SKILL.md)を参照してください。[TypeScript 版](./packages/core)は Web Crypto を使い、実行時に外部パッケージを必要としません。本番では[データベースとフレームワークのアダプター](./packages/adapters/README.ja.md)や [D1 / SQLite のスキーマ](./sql/0001_init.sql)を参考に、デモの `MemoryStore` をサーバー間で共有できる永続ストレージに置き換えてください。
- **承認画面** · [Swift、Kotlin Multiplatform、React Native の SDK](./sdks/README.ja.md)、[共通の HTTP 仕様](./docs/native-approver-sdk.md)、[Web Push の実装](./packages/core/src/web-push)を参照してください。
- **プロトコル** · v0.1 の仕様案は[日本語](./SPEC.ja.md)と[英語](./SPEC.md)で読めます。[WASM](./crates/passgrant-wasm) と [FFI](./crates/passgrant-ffi) は [Rust の参照実装](./crates/passgrant-core)を使います。言語間の互換性は[共通のテストベクタ](./conformance/vectors.json)で確認できます。
- **拡張機能** · [MCP ツールの保護](./packages/mcp)、[WebAuthn PRF による鍵の暗号化](./packages/prf-vault)、[配信ファイルとビルドマニフェストの照合](./packages/provenance)

<a id="単体ネイティブ-clirustnodejspython-不要"></a>

### Rust の単体 CLI

リポジトリのルートで安定版 Rust を使って [CLI](./crates/passgrant-cli) をビルドします。Node.js や Python は不要です。

```bash
cargo build --release -p passgrant-cli
./target/release/passgrant verify-vectors conformance/vectors.json
```

エージェントの鍵を作るときはリポジトリの外に未使用のファイル名を指定します。秘密鍵の JWK は公開しないでください。Unix では権限 `0600` で保存します。画面には鍵の識別子（JWK Thumbprint）だけが表示されます。

```bash
./target/release/passgrant keygen --out ../agent.jwk --public-out ../agent.pub.jwk
```

鍵を作っただけでは API を操作する権限はありません。[`passgrant request`](./skills/passgrant/SKILL.md) を使うには、その鍵に対して署名済みの委任チェーンを取得し、利用する API の URL を指定してください。

#### API に送信せずに権限を確認する

リポジトリの直下で次のコマンドを実行すると、Rust のソースから CLI をビルドして架空の委任を検証できます。エージェントの秘密鍵は不要です。

```bash
cargo run -q -p passgrant-cli --example preview_fixture
cargo run -q -p passgrant-cli -- preview \
  --chain target/preview/chain.json --credentials target/preview/credential.json \
  --rp-id api.example.com --origin https://api.example.com \
  --scope repo:read --method GET --url https://api.example.com/repos \
  --simulate-at 1766200200 --json
```

この例では読み取りに個別の承認は不要と見込まれます（`direct`、終了コード 0）。同じ委任で `--scope repo:write --method POST` に変えると個別の承認が必要です（`step_up`、終了コード 2）。説明を読むには `--json` を外します。

`--simulate-at` はテスト用の時刻を指定します。現在の権限を見積もるにはこの指定を外し、署名済みの委任チェーン全体と信頼できる公開資格情報を使ってください。失効の確認は `--revoked` で指定した ID に限ります。この確認で権限は増えません。実際に承認や実行ができるかどうかはサーバーが判断します。[判定と終了コードの一覧](./examples/preview/README.md)

## セキュリティモデル

- 最初の委任状（Root Mandate）にはパスキーで本人確認（`UV=1`）をして署名します。親エージェントはオフラインでもサブエージェントに権限を委任できます。権限、期限、委任の深さや制約は親の範囲を超えられません。期限の延長にはパスキーでの再署名が必要です。最初の委任を取り消すと、配下のエージェントを列挙せずにすべての委任を無効にできます。
- 委任チェーンの末尾のエージェントはリクエストごとに HTTP メソッド、URL、本文のハッシュ、時刻、一意の `jti` に DPoP で署名します。委任状と秘密鍵の両方を保護してください。
- 承認画面の要約は実際のリクエストから作成してください。パスキーで WebAuthn のチャレンジ `actionDigest` に署名すると、要約とリクエスト、エージェントの鍵、Root Mandate、冪等性キーが結び付きます。承認画面では [CSP と Trusted Types の要件](./SPEC.ja.md#7-セキュリティ上の考慮事項)を守ってください。
- [Python 3.10 以降のクライアント](./python/passgrant)は標準ライブラリだけで動きます。整数演算にかかる時間が一定とは限らないため、ネイティブバイナリを実行できる環境では Rust CLI を推奨します。

<a id="検証とテスト"></a>

## 開発と検証

デモの実行と CLI のビルドを済ませ、Python 3.12、Clippy、WASM ターゲットを用意します。Playwright のテストでは Chromium の仮想認証器を使います。

```bash
rustup target add wasm32-unknown-unknown
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p passgrant-wasm --target wasm32-unknown-unknown
npm run check
npm run test:interop
npx playwright install chromium
npm run test:e2e
npm audit
```

## Feedback / 要望・不具合報告

利用者も AI エージェントも[共通の受付ページと API](https://kan.2-38.com/feedback)から不具合や機能要望を送れます。送信内容は非公開です。個人情報や API キーなどの秘密情報は含めないでください。脆弱性の詳細は公開 Issue に書かないでください。

AI エージェントは[フィードバック用スキル](https://kan.2-38.com/SKILL.md)または公開 MCP `https://kan.2-38.com/mcp` を利用できます。MCP では `get_feedback_challenge` の後に `project: "kandotrun/passgrant"` を指定して `submit_feedback` を呼び出します。

## ライセンス

[MIT](./LICENSE)
