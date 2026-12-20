# passgrant

**Passkey-anchored AI agent delegation & asynchronous step-up approval protocol and zero-dependency SDK.**

[日本語版 README](./README.ja.md) · [Protocol Specification (EN)](./SPEC.md) · [プロトコル仕様書 (JA)](./SPEC.ja.md) · [Native Approver SDK Contract (Phase 2)](./docs/native-approver-sdk.md)

---

## Why passgrant?

WebAuthn / FIDO2 Passkeys require real-time human presence (`UP=1`) and verification (`UV=1`). Autonomous AI agents and sub-agents, however, run in the background, overnight, or inside CI pipelines while the human operator is offline.

Handing an AI agent a long-lived API key or bearer token breaks least privilege and turns any prompt injection or token leak into full account compromise.

**passgrant** bridges Passkeys and autonomous AI agents using **zero custom cryptography** — composing only established open standards:

- **WebAuthn / FIDO2** (`ES256` / `EdDSA`, `UV=1` required)
- **Ed25519** (RFC 8032) & **ECDSA P-256**
- **RFC 8785 JCS** (deterministic JSON canonicalization) & **RFC 7638 JWK Thumbprints**
- **RFC 9449-style DPoP** (sender-constrained per-request proofs with `jti` replay protection)
- **HTTP 428 Precondition Required** + **WYSIWYS `actionDigest`** + one-time `Approval-Proof`
- **RFC 8291 / 8292 Web Push** (`aes128gcm` + VAPID)

---

## Architecture

```mermaid
sequenceDiagram
    participant H as Human (Passkey)
    participant R as Root Agent
    participant S as Sub-Agent
    participant API as Resource Server (@passgrant/core)
    participant PWA as Approver PWA (@passgrant/approver-web)

    H->>R: 1. Sign Root Mandate (WebAuthn UV=1, fixed TTL)
    R->>S: 2. Issue Sub-Mandate offline (Monotonic Attenuation)
    S->>API: 3. Normal request + MandateChain + DPoP
    API-->>S: 200 OK (within scopes & constraints)
    S->>API: 4. Sensitive request (stepUpScope) + Idempotency-Key
    API-->>S: HTTP 428 approval_required (verificationCode, actionDigest)
    API->>PWA: Push / Webhook notification (onApprovalRequested)
    H->>PWA: 5. Inspect WYSIWYS summary & sign actionDigest (UV=1)
    PWA->>API: POST /approvals/:id/decide
    S->>API: 6. Poll /status or SSE /events -> receives one-time Approval-Proof
    S->>API: 7. Replay exact request + Approval-Proof + Idempotency-Key
    API-->>S: 200 OK (atomically consumes Approval-Proof)
    H->>API: Emergency 1-tap Kill Switch (POST /mandates/:rootId/revoke)
    API-->>S: O(1) instant 401 mandate_revoked for Root & all Sub-Mandates
```

---

## Implementation Architecture (Hybrid Core)

passgrant follows a Signal / 1Password-style hybrid implementation model:

- **Normative Rust Core (`crates/passgrant-core`)**: `#![forbid(unsafe_code)]`, audited constant-time RustCrypto (`ed25519-dalek`, `p256`, `sha2`, `hkdf`, `aes-gcm`, `subtle`), and guaranteed memory zeroization (`zeroize` / `ZeroizeOnDrop`) for all private keys, shared secrets, and vault keys. Powers the **standalone native CLI (`crates/passgrant-cli`)**, **WASM bindings (`crates/passgrant-wasm`)**, and **Phase 2 UniFFI / FFI facade (`crates/passgrant-ffi`)**.
- **Zero-Dependency TypeScript (`@passgrant/core`)**: Ultra-lightweight Web Crypto implementation with **0 external runtime dependencies**, maintained for Cloudflare Workers, browsers, Node.js, Deno, and Bun. Continuously cross-verified 100% against the Rust core in CI.
- **Pure-Python Fallback (`python/passgrant`)**: Zero-dependency Python 3 standard-library client for environments where native binaries cannot be installed. *Security note:* pure Python arbitrary-precision integer arithmetic does not provide constant-time side-channel guarantees; for production hosts that can run native binaries, prefer the standalone Rust CLI (`passgrant`) or upcoming FFI bindings backed by `passgrant-core`.

---

## 1-Minute Quickstart

### Standalone Native CLI (Rust — No Node.js or Python Required)

```bash
cargo build --release -p passgrant-cli
./target/release/passgrant keygen --out agent.jwk --public-out agent.pub.jwk   # chmod 0600, prints JKT only
./target/release/passgrant verify-vectors conformance/vectors.json
./target/release/passgrant request https://api.example.com/api/v1/deployments \
  --key agent.jwk --chain chain.json --method POST --body '{"release":"v2.6.0"}'
```

### Run the Complete 10-Step Reference Demo

```bash
npm install
npm run build
npm run demo
```

This runs the full lifecycle end-to-end against `examples/reference-server`:
Passkey enrollment -> Root Mandate -> offline Sub-Mandate attenuation -> normal `200 OK` -> out-of-scope `403` -> Step-Up `428` -> Passkey approval -> SSE one-time resume `200 OK` -> proof replay `403` -> post-approval body tamper `403` -> O(1) Root Kill Switch `401`.

### Protect an Endpoint (TypeScript — Node 20+, Cloudflare Workers, Deno, Bun)

```ts
import { MemoryStore, PassgrantServer, jsonResponse } from "@passgrant/core";
import { handleApproverWebRequest } from "@passgrant/approver-web";

const passgrant = new PassgrantServer({
  rpId: "api.example.com",
  expectedOrigins: ["https://api.example.com"],
  baseUrl: "https://api.example.com",
  store: new MemoryStore(), // Production SQLite/D1 schema in sql/0001_init.sql
});

export const deployHandler = passgrant.protect(
  {
    scope: "deployments:prod",
    buildSummary: () => ({
      title: "Deploy release v2.6.0 to production",
      resource: "prod-cluster",
      risk: "high",
    }),
  },
  async (_req, ctx) => jsonResponse({ deployed: true, approvalId: ctx.approvalId }),
);
```

### Call from an Agent (TypeScript or Zero-Dependency Python 3)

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
# Python 3.10+ standard library only (0 external pip dependencies, pure-Python RFC 8032 Ed25519)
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

## Modular Packages

| Package / Path | Runtime Deps | Purpose |
| --- | --- | --- |
| [`crates/passgrant-core`](./crates/passgrant-core) | RustCrypto (`#![forbid(unsafe_code)]`) | Normative Rust core: JCS, JKT, WebAuthn ES256 (DER/raw) & EdDSA, Mandate Chains, Monotonic Attenuation, O(1) Kill Switch, DPoP, Step-Up `428`, PRF Vault, Fail-Closed Provenance, `zeroize` |
| [`crates/passgrant-cli`](./crates/passgrant-cli) | Standalone native binary | Zero-runtime CLI (`passgrant`): `keygen` (`0600`), `jkt`, `attenuate`, `dpop-sign`, `verify-chain`, `verify-action`, `verify-vectors`, `prf-wrap`/`prf-unwrap`, `request` (auto-428), `verify-manifest` |
| [`crates/passgrant-wasm`](./crates/passgrant-wasm) | `wasm-bindgen` | Optional `wasm32-unknown-unknown` bindings wrapping `passgrant-core` |
| [`crates/passgrant-ffi`](./crates/passgrant-ffi) | Safe Rust + UniFFI UDL | Flat value-type & JSON FFI contract facade for Phase 2 Swift (`PassgrantKit`), Kotlin Multiplatform (`passgrant-kmp`), React Native, and Python native bindings |
| [`@passgrant/core`](./packages/core) | **0** | Lightweight Web Crypto implementation for Workers/Browser/Node: Mandate chains, Monotonic Attenuation, WebAuthn, DPoP, Step-Up `428`, `PassgrantServer`, `PassgrantAgentClient`, `@passgrant/core/web-push` |
| [`python/passgrant`](./python/passgrant) | **0** (stdlib fallback) | Zero-dep pure-Python fallback client & CLI (`python3 -m passgrant`). Note: Python integer math is not constant-time; prefer Rust CLI / FFI in production native environments |
| [`@passgrant/approver-web`](./packages/approver-web) | **0** | Drop-in Step-Up Approval PWA (`kan-ui`, strict CSP + Trusted Types, JA/EN, Light/Dark, 1-tap Kill Switch, Web Push SW) |
| [`@passgrant/mcp`](./packages/mcp) | `@passgrant/core` | One-line MCP server/client Step-Up middleware + untrusted content isolation envelopes |
| [`@passgrant/prf-vault`](./packages/prf-vault) | **0** | WebAuthn PRF + HKDF-SHA256 + ECDH P-256 + AES-256-GCM zero-knowledge key wrap/unwrap (100% interoperable with `passgrant-core`) |
| [`@passgrant/provenance`](./packages/provenance) | **0** | Fail-closed GitHub Release build manifest generator & live HTTPS byte-exact deployment verifier |
| [`conformance/vectors.json`](./conformance/vectors.json) | — | Deterministic cross-language test vectors verified 100% by Rust, TypeScript, and Python |
| [`sql/0001_init.sql`](./sql/0001_init.sql) | — | Production Cloudflare D1 / SQLite schema |
| [`skills/passgrant/SKILL.md`](./skills/passgrant/SKILL.md) | — | Concise AI agent skill for integrating and operating passgrant |

---

## Security Model

- **Sender-constrained (DPoP):** Stealing `X-Passgrant-Mandate` without the leaf agent's private key yields `401`. Every DPoP proof binds HTTP method, URL, SHA-256 body hash, timestamp, and single-use `jti`.
- **Monotonic Attenuation:** Offline Sub-Mandates can only narrow `scopes`, `stepUpScopes`, `expiresAt`, `maxDepth`, and `constraints` (`maxAmount`, `currency`, `allowedHosts`, `allowedMethods`, `allowedPaths`, and fail-closed custom constraints).
- **O(1) Root Kill Switch:** Revoking `rootMandateId` immediately blocks the root agent and all offline-issued descendant Sub-Mandates without needing to enumerate them.
- **No Auto-Renewal:** Expired mandates fail closed; extending authority always requires a fresh human Passkey signature (`UV=1`).
- **WYSIWYS Binding:** The WebAuthn `challenge` equals `actionDigest`, binding the exact HTTP method, path, body hash, displayed human summary, agent key, root mandate, and `Idempotency-Key`. Post-approval tampering, replay, or key substitution is rejected (`403`).
- **Strict Web Approver CSP:** `default-src 'none'; script-src 'self'; style-src 'self'; frame-ancestors 'none'; trusted-types passgrant-sw; require-trusted-types-for 'script'`.

---

## Verification & Tests

```bash
cargo test --workspace                                        # Rust normative core, CLI, and FFI test suite
cargo clippy --workspace --all-targets -- -D warnings         # Strict Rust lint check
cargo check -p passgrant-wasm --target wasm32-unknown-unknown # WASM target verification
npm run check                                                 # Build + tsc --noEmit + Vitest + Python unittest
npm run test:interop                                          # 3-way Rust <-> TypeScript <-> Python cross-verification (including PRF/ECDH)
npm run test:e2e                                              # Playwright real-browser CDP WebAuthn E2E (375px & 1280px x JA/EN x Light/Dark)
npm audit                                                     # 0 vulnerabilities
```

---

## Phase 2 Roadmap: Native Mobile Approver SDKs

Phase 1 ships the full open protocol, zero-dependency TypeScript & Python SDKs, cross-language conformance vectors, Web Push, Approver PWA, and official extensions.

Phase 2 builds native mobile approver plugins against the **exact same HTTP/JSON contract** documented in [`docs/native-approver-sdk.md`](./docs/native-approver-sdk.md):

- **`PassgrantKit`** (Swift — iOS/macOS `ASAuthorizationPlatformPublicKeyCredentialProvider` + APNs time-sensitive notifications)
- **`passgrant-kmp`** (Kotlin Multiplatform — Android `CredentialManager` + FCM high-priority notifications)
- **`@passgrant/react-native`** (Unified React Native / Expo wrapper over native platform passkeys)

---

## Feedback & Feature Requests

Both humans and AI agents can submit bug reports or feature requests through the unified intake (please do not include personal data, secrets, or credentials):

- Guide & API spec: https://kan.2-38.com/en/feedback
- Agent skill: https://kan.2-38.com/SKILL.md
- Public MCP: `https://kan.2-38.com/mcp` (`get_feedback_challenge` → `submit_feedback` with `project: "kandotrun/passgrant"`)

## License

MIT — see [LICENSE](./LICENSE).
