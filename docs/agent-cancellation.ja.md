# エージェントの承認待ちを止める

[English](agent-cancellation.md)

デプロイごとに停止ボタンを用意すると、ほかのジョブを動かしたまま一つの承認待ちを止められます。
中断後は SDK が承認状況の問い合わせや再送を新たに始めることはありません。
**すでに送信した操作やサーバー上の承認は取り消せません。**
もう一度実行する前にデプロイの状態を確認してください。

次の例ではエージェントの鍵ペアと委任チェーンを設定したクライアントを使います。
`url` にデプロイ先の API の URL を渡します。
利用者がキャンセルを選んだら `keepWaiting` は `false`、`keep_waiting` は `False` を返してください。
別の停止ボタンを設ける場合はジョブごとに `stop` や `task` を保持し、ボタンから `stop.abort()` や `task.cancel()` を呼び出してください。

## TypeScript

この例で必要なのは `@passgrant/core` だけです。ビルドには Git、Node.js 22、npm を使います。
アプリの親ディレクトリから始めます。`my-app` はアプリの `package.json` があるディレクトリ名に置き換えてください。
すでに `my-app` と同じ階層に [passgrant](https://github.com/kandotrun/passgrant) をクローンしていれば、`git clone` は省略してください。

```bash
git clone --depth 1 https://github.com/kandotrun/passgrant.git
cd passgrant
npm ci
npx tsc -b packages/core
core=$(npm pack --silent ./packages/core)

cd ../my-app
npm install "../passgrant/$core"
```

再インストールに備えて `.tgz` ファイルはその場所に残してください。
次の例は Node.js 20 以降か Web Crypto が使えるブラウザーで実行してください。

```ts
import { PassgrantAgentClient } from "@passgrant/core";

export async function deploy(client: PassgrantAgentClient, url: string,
                             keepWaiting: () => Promise<boolean>) {
  const stop = new AbortController();
  try {
    return await client.fetch(url, {
      method: "POST", body: "release", signal: stop.signal,
      approvalTimeoutMs: 60_000, timeoutMs: 90_000,
      async onApprovalRequired() {
        if (!(await keepWaiting())) stop.abort();
      },
    });
  } catch (error) {
    if (stop.signal.aborted && error === stop.signal.reason) return;
    throw error;
  }
}
```

既定の方式はポーリングです。`waitMode: "sse"` を指定すると、サーバーが対応していればイベントストリームを使います。
中断すると `signal.reason`（通常は `AbortError`）で失敗します。
`timeoutMs` は初回の署名から最終応答のヘッダーを受け取るまでの上限です。超過すると `request_timeout` になります。
実行中のコールバックの後始末は呼び出し側で行ってください。

## Python 3.10 以降

リポジトリのルートで `python -m pip install ./python` を実行するか、wheel をインストールします。
コンストラクターの引数は同期版の `PassgrantAgentClient` と同じです。

```python
import asyncio
from passgrant import AsyncPassgrantAgentClient

async def deploy(client: AsyncPassgrantAgentClient, url, keep_waiting):
    async def notify(info):
        if not await keep_waiting():
            task.cancel()

    task = asyncio.create_task(client.request(
        url, "POST", b"release", approval_timeout_seconds=60,
        on_approval_required=notify,
    ))
    return await task
```

呼び出し元で `asyncio.CancelledError` を処理してください。Python 版はポーリングのみです。
同期の通知コールバックはイベントループ上で動くので、短い処理に限ってください。
署名と urllib の通信はそれぞれスレッドで実行します。
進行中の通信は完了するか、ソケットがタイムアウトするまで続くことがあります（`timeout_seconds` の既定値は 30 秒）。

## HTTP 428 を受け取ったとき

TypeScript と Python のクライアントおよび Rust の `passgrant request` は既定で最大 5 分間承認を待ちます。
再送を通信処理に渡す直前まで、待機時間と応答の `expiresAt` を確認します。
ポーリングの応答や再送の署名が期限に間に合わなければ再送しません。非同期 Python では通信スレッドの実行待ちにも同じ期限が適用されます。
送信開始後は通信自体のタイムアウトと、設定したリクエスト全体のタイムアウトが適用されます。
SDK では `PassgrantError.code` で待機時間切れ（`approval_timeout`）、拒否（`approval_rejected`）、承認の期限切れ（`approval_expired`）を区別できます。
不正な期限が返ると処理を止めます。再送には空でない文字列の承認証明が必要です。
Rust CLI の 428 応答にはプロトコルで定めた必須項目がすべて必要です。

承認後は初回と同じ HTTP メソッド、本文、アプリケーションのヘッダー、`Idempotency-Key` を使います。
新しい DPoP と `Approval-Proof` を付けて、最大 1 回再送します。
専用オプションで指定したキーが優先です。オプションを省略すると、ヘッダーのキーを使います。両方を省略するとクライアントがキーを生成します。ヘッダー名の大文字と小文字は区別しません。
428 応答にキーがなければ初回のキーを使います。異なるキーが返った場合は、承認状況を問い合わせる前に処理を止めます。

## 承認状況の URL とリダイレクト

自動ポーリングと SSE には初回の API と同じオリジンの絶対 HTTP(S) URL が必要です。
クライアントはスキーム、正規化したホスト名、既定値を含むポートを照合し、認証情報を含む URL を拒否します。
人が開く承認画面の `approvalUrl` には別のオリジンを使えます。

- 署名付きリクエストはリダイレクトを追いません。API がリダイレクトする構成では、クライアントに最終 URL を設定し、承認状況の URL にも直接アクセスできるようにしてください。ブラウザーの Fetch ではリダイレクトが opaque レスポンスとして返ることがあります。
- 別オリジンの承認状況エンドポイントを複数の API で共用している場合は、各 API と同じオリジンで提供するか、プロキシを設けてください。アプリケーションで宛先を検証して 428 を処理する場合は、`autoWaitForApproval: false`、`auto_wait_for_approval=False`、または `passgrant request --no-wait` を指定します。
- 独自のトランスポートを使う場合は、途中のどの層でもリダイレクトを追わず、署名対象の URL、HTTP メソッド、本文、ヘッダーをそのまま送信してください。中断に対応する場合は、その通知を通信処理まで伝えてください。TypeScript の独自 Fetch では `redirect: "manual"` と渡された `signal` の両方に従ってください。Python は署名付きリクエストに専用の urllib オープナーを使います。
