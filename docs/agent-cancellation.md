# Cancel an agent request

[日本語](agent-cancellation.ja.md)

Give each deployment its own stop control. After cancellation the SDK starts no
new polls or replay. **Stopping the wait cannot undo a request already sent**
or revoke an approval on the server. Check the deployment status before retrying.

Use a client configured with your agent key pair and mandate chain. Pass the
deployment endpoint as `url`. The examples stop when the operator selects Cancel
in the approval prompt. For a separate Stop button, keep the controller or task
in the job's UI and call the same cancellation method there.

## TypeScript

Install with `npm install @passgrant/core`. Use Node.js 20+ or a browser with Web Crypto.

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

The default is polling. Set `waitMode: "sse"` to use the event stream when
available. Cancellation rejects with the signal reason (normally `AbortError`).
The optional `timeoutMs` covers signing through final response headers
(`request_timeout`). An already running callback must handle its own cleanup.

## Python 3.10+

Install with `python -m pip install ./python` from the repository root, or
install the wheel. Use the same constructor arguments as `PassgrantAgentClient`.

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

Handle `asyncio.CancelledError` in the calling job. Python polls only. A
synchronous notification runs on the event loop, so keep it brief. Signing and
urllib run separately in threads. An active urllib call can continue until it
finishes or hits its socket timeout (`timeout_seconds`, default 30 seconds).

## Handling HTTP 428

Both clients allow five minutes by default for notification and approval.
`PassgrantError.code` distinguishes `approval_timeout`, `approval_rejected`
and `approval_expired`. Approval triggers at most one replay with the same
body, the effective idempotency key and a fresh DPoP proof. To handle 428
yourself, set `autoWaitForApproval: false` or `auto_wait_for_approval=False`.
