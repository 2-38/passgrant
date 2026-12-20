# SDK を組み合わせて試す

TypeScript を直接実行できる Node.js 22.18 以降と npm を使います。新機能は未配布です。クローンしたリポジトリのルートで次のコマンドを実行してください。

```bash
npm ci
npm ci --prefix sdks/react-native
npm run demo:sdk
```

最後のコマンドで core、アダプター、React Native SDK をソースからビルドし、[デモ](./demo.ts)の型をチェックして実行します。デモはケースごとにテスト用のパスキーと `MemoryStore` を用意し、通信先をローカルの HTTP サーバーに限定します。実機やプッシュ通知サービス、デプロイ先のアカウントは不要です。

1. `PassgrantAgentClient` が架空のデプロイを要求すると、[Node HTTP アダプター](../../packages/adapters/README.ja.md#nodejs-http)が HTTP 428 を返します。
2. デモは応答の一部から模擬通知を作ります。[React Native SDK](../../sdks/README.ja.md) の `parsePushPayload` で通知を読み取り、`fetchApprovalFromPush` で承認待ちの操作を取得します。通知を開いた時点では本人の判断を示す署名もデプロイも 0 回です。
3. 本人がボタンを押す操作を別に再現します。承認後にエージェントがリクエストを再送したときだけ、デプロイの実行回数が増えます。

| 操作 | デプロイの実行回数 |
| --- | ---: |
| 承認する | 1 |
| 拒否する | 0 |
| `AbortSignal` で待機を中断した後に承認する | 0 |

最後の例では最初のポーリングで承認待ちを確認し、エージェントの待機を中断します。デモは `AbortError` を確認してから承認します。[待機を中断](../../docs/agent-cancellation.ja.md)してもサーバーには承認待ちの操作が残ります。送信済みの操作は取り消せません。

各ケースの通信には 10 秒の制限があります。検証に失敗すると終了コードは 0 以外になります。成功時も失敗時もサーバーは終了します。
