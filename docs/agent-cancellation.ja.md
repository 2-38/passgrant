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

両 SDK とも通知と承認待ちの制限時間は既定で 5 分です。
`PassgrantError.code` で時間切れ（`approval_timeout`）、拒否（`approval_rejected`）、承認の期限切れ（`approval_expired`）を区別できます。
承認後は同じ本文と有効な冪等性キーを使い、DPoP を作り直して一度だけ再送します。
自分で 428 を処理する場合は `autoWaitForApproval: false` または `auto_wait_for_approval=False` を指定してください。
