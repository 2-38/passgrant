# Try the SDKs together

Use Node.js 22.18+ with native TypeScript support and npm. From the root of a fresh checkout, build the unreleased SDKs from source and run [demo.ts](./demo.ts).

```bash
npm ci
npm ci --prefix sdks/react-native
npm run demo:sdk
```

The last command builds core, adapters and the React Native SDK, then typechecks and runs the example. The demo uses loopback HTTP, a simulated passkey and a fresh `MemoryStore` per case. It needs no device, push service or deployment account.

1. `PassgrantAgentClient` requests a mock deployment. The [Node HTTP adapter](../../packages/adapters/README.md#nodejs-http) responds with HTTP 428.
2. The demo turns selected fields into a simulated notification. The [React Native SDK](../../sdks/README.md) parses it with `parsePushPayload` and loads the pending request with `fetchApprovalFromPush`. Opening it produces zero decision signatures and zero deployments.
3. A separate simulated button tap approves or rejects the operation. Only an approved retry reaches the deployment counter.

| Case | Expected executions |
| --- | ---: |
| Approve | 1 |
| Reject | 0 |
| Stop waiting with `AbortSignal`, then approve | 0 |

In the last case the agent stops on the first pending poll. The demo waits for `AbortError` before approving. [Stopping the agent](../../docs/agent-cancellation.md) leaves the server request pending. It cannot undo an operation already sent.

A failed check exits with a nonzero status. Each case has a 10-second request deadline and closes its server on exit.
