**English** · [日本語](./README.ja.md)

<img src="./apps/site/public/icon.svg" align="right" width="64" height="64" alt="">
<a id="why-passgrant"></a>

# passgrant

**Choose what an AI agent can do and for how long, then sign the grant with your passkey.**

For example, let the agent check its own permissions without prompting you, but require your passkey in the browser for every production deployment.

[Try it in your browser with a passkey](https://passgrant.2-38.com/#sandbox) · [Run locally without a passkey](#quick-start) · [Protocol spec](./SPEC.md)

passgrant provides an open protocol and SDKs for delegating API access. The agent signs requests with its own key, so you don't have to share a long-lived API key.

<a id="1-minute-quickstart"></a>
<a id="run-the-complete-10-step-reference-demo"></a>

## Quick start

Run the [reference demo](./examples/reference-server/src/demo.ts) with Git, Node.js 22 and npm. It starts a local server, simulates the passkey and records a mock deployment in memory. You don't need a passkey or a deployment account.

```bash
git clone --depth 1 https://github.com/kandotrun/passgrant.git
cd passgrant
npm ci
npm run build
npm run demo
```

Look for `ALL 10 DEMO CHECKPOINTS PASSED!` at the end. The errors along the way are intentional.

| Agent request | What the server does |
| --- | --- |
| `GET /api/v1/status` | Returns the agent's permissions immediately (`200`). |
| `POST /api/v1/admin/purge` | Rejects an operation outside the grant (`403`). |
| `POST /api/v1/deployments` | Requests approval for v2.5.0 in production (`428`), then accepts the approved retry once (`200`). |
| Reuse the approval or change the body after approval | Rejects the request (`403`). |
| Check status again after revocation | Rejects even the read request (`401`). |

<a id="architecture"></a>
<a id="protect-an-endpoint-typescript--node-20-cloudflare-workers-deno-bun"></a>
<a id="call-from-an-agent-typescript-or-zero-dependency-python-3"></a>

## How approval works

The [reference server](./examples/reference-server/src/server.ts) uses `PassgrantServer.protect` to assign a scope to each route. The demo separates routine actions from those requiring approval in the sub-agent's grant.

```json
{
  "scopes": ["repo:read"],
  "stepUpScopes": ["deployments:prod"]
}
```

Keep `deployments:prod` out of `scopes`. By default a direct grant takes precedence. Set `alwaysStepUp: true` on a route to require approval even for agents with direct access.

1. On HTTP `428`, [`PassgrantAgentClient.fetch`](./packages/core/src/client.ts) gives the agent an approval URL and verification code via `onApprovalRequired`.
2. Open the URL in the [web approver](./packages/approver-web), match the code and check the release and environment. Approve with your passkey only if they match your intent.
3. The client waits via SSE or polling, then retries the same request with the original `Idempotency-Key`, a fresh DPoP proof and a single-use `Approval-Proof`.

<a id="implementation-architecture-hybrid-core"></a>
<a id="modular-packages"></a>
<a id="phase-2-roadmap-native-mobile-approver-sdks"></a>

## Integration guides

Run the [SDK demo](./examples/sdk/README.md) to compare execution counts after approval, rejection and approval after the agent stops waiting. These features are unreleased. Use the source checkout for the following guides.

- [Cancel a wait in TypeScript or Python asyncio](./docs/agent-cancellation.md)
- [Protect a route with Node.js HTTP, Express 5 or Fastify 5](./packages/adapters/README.md#protect-a-deployment-with-nodejs-http-express-5-or-fastify-5)
- **Server and agent** · Start with the [TypeScript and Python examples](./skills/passgrant/SKILL.md). The [TypeScript core](./packages/core) uses Web Crypto with no external runtime dependencies. Replace the demo's `MemoryStore` with a shared persistent store using the [database and framework adapters](./packages/adapters/README.md) and [D1/SQLite schema](./sql/0001_init.sql).
- **Approval UI** · See the [Swift, Kotlin Multiplatform and React Native SDKs](./sdks/README.md), their [HTTP contract](./docs/native-approver-sdk.md) and [Web Push support](./packages/core/src/web-push).
- **Protocol** · Read the v0.1 draft in [English](./SPEC.md) or [Japanese](./SPEC.ja.md). The [Rust core](./crates/passgrant-core) is the reference implementation for [WASM](./crates/passgrant-wasm) and [FFI](./crates/passgrant-ffi). Compare implementations with the [conformance vectors](./conformance/vectors.json).
- **Extensions** · [Protect MCP tools](./packages/mcp), [wrap keys with WebAuthn PRF](./packages/prf-vault) or [verify deployed files against a build manifest](./packages/provenance).

<a id="standalone-native-cli-rust--no-nodejs-or-python-required"></a>

### Standalone Rust CLI

From the repository root, build the [CLI](./crates/passgrant-cli) with stable Rust. It runs without Node.js or Python.

```bash
cargo build --release -p passgrant-cli
./target/release/passgrant verify-vectors conformance/vectors.json
```

To create an agent key pair, choose unused paths outside the repository. Keep the private JWK secret (mode `0600` on Unix). The CLI prints the key thumbprint.

```bash
./target/release/passgrant keygen --out ../agent.jwk --public-out ../agent.pub.jwk
```

Before using [`passgrant request`](./skills/passgrant/SKILL.md), obtain a signed mandate chain for that key and use your own API URL. Key generation alone grants no access.

#### Preview one operation offline

Run this from the repository root to build the CLI from source and check a fictional grant. No agent key is needed.

```bash
cargo run -q -p passgrant-cli --example preview_fixture
cargo run -q -p passgrant-cli -- preview \
  --chain target/preview/chain.json --credentials target/preview/credential.json \
  --rp-id api.example.com --origin https://api.example.com \
  --scope repo:read --method GET --url https://api.example.com/repos \
  --simulate-at 1766200200 --json
```

Reading looks direct (`direct`, exit 0). Change the same command to `--scope repo:write --method POST` to see the approval requirement (`step_up`, exit 2). Omit `--json` for a short explanation.

For a current estimate, omit the fixture's `--simulate-at` time and supply your full signed chain and trusted public credentials. Only IDs you list with `--revoked` are checked for revocation. The estimate grants no access and guarantees neither approval nor execution. See [decisions and exit codes](./examples/preview/README.md).

## Security model

- Sign the initial grant (Root Mandate) with a passkey and user verification (`UV=1`). Sub-agents can receive narrower grants offline, subject to the parent's scopes, expiry, delegation depth and constraints. Expiry requires a new passkey signature. Revoking the root invalidates all descendants without enumerating them.
- Every request needs a fresh DPoP signature from the last agent in the chain over the method, URL, body hash, timestamp and unique `jti`. Protect the private key as well as the mandate.
- Build the approval summary from the actual request. The passkey signs `actionDigest` as the WebAuthn challenge, binding the summary to the request, agent key, root mandate and idempotency key. Preserve the web approver's [CSP and Trusted Types requirements](./SPEC.md#7-security-considerations).
- The [Python 3.10+ fallback](./python/passgrant) uses only the standard library. Its integer arithmetic has no constant-time guarantee. Prefer the Rust CLI where native binaries are available.

<a id="verification--tests"></a>

## Development and verification

After the quick start and CLI build, use Python 3.12, Clippy and the WASM target for the full suite. The Playwright test uses Chromium's virtual authenticator.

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

## Feedback & Feature Requests

People and AI agents can send bug reports and feature requests through the [feedback guide and API](https://kan.2-38.com/en/feedback). Submissions are private. Leave out personal data, secrets and credentials. Keep vulnerability details out of public issues.

Agents can follow the [feedback skill](https://kan.2-38.com/SKILL.md) or use the public MCP endpoint `https://kan.2-38.com/mcp` (`get_feedback_challenge` → `submit_feedback` with `project: "kandotrun/passgrant"`).

## License

[MIT](./LICENSE)
