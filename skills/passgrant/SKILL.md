---
name: passgrant
description: Integrate or operate passgrant (Passkey-anchored AI agent delegation, offline Sub-Mandate attenuation, DPoP sender-constrained requests, and HTTP 428 asynchronous Step-Up approval) using the standalone Rust CLI (`passgrant`), TypeScript/JavaScript (`@passgrant/core`), or Python 3 fallback.
---

# passgrant — AI Agent Integration Skill

Use this skill when building services that accept Passkey-delegated AI agent traffic or when operating an AI agent client that needs scoped authority and asynchronous human Step-Up approval.

## 1. Core Concepts

- **Root Mandate (`depth: 0`)**: Signed by the human operator's Passkey (`UV=1`) over `base64url(SHA-256("passgrant:mandate:v1:" || JCS(payload)))`. Fixed expiry (`expiresAt`); no auto-renewal.
- **Sub-Mandate (`depth >= 1`)**: Offline attenuation signed by the parent agent's Ed25519 (or P-256) key. Strictly narrower `scopes`, `stepUpScopes`, `expiresAt`, `maxDepth`, and `constraints`.
- **O(1) Kill Switch**: Revoking `rootMandateId` immediately invalidates the root agent and every offline-issued Sub-Mandate.
- **DPoP**: Every request carries `X-Passgrant-Mandate` + fresh `DPoP` proof signed by the leaf agent key over `{ htm, htu, iat, jti, bodyHash }`.
- **Step-Up (`HTTP 428`)**: Protected actions return `HTTP 428 Precondition Required` with `{ approvalId, approvalUrl, verificationCode, actionDigest, pollUrl, eventsUrl, retryAfterMs }`. Wait until approved, then replay the exact request with `Approval-Proof` + `Idempotency-Key`.

## 2. Protecting a Server Route (TypeScript / Node / Workers / Deno / Bun)

```ts
import { MemoryStore, PassgrantServer, jsonResponse } from "@passgrant/core";
import { handleApproverWebRequest } from "@passgrant/approver-web";

const passgrant = new PassgrantServer({
  rpId: "api.example.com",
  expectedOrigins: ["https://api.example.com"],
  baseUrl: "https://api.example.com",
  store: new MemoryStore(), // or Cloudflare D1 / SQLite using sql/0001_init.sql
  onApprovalRequested: async (record) => {
    // Send Web Push (@passgrant/core/web-push), Slack, or webhook
  },
});

const deployRoute = passgrant.protect(
  {
    scope: "deployments:prod",
    buildSummary: (ctx) => ({
      title: "Deploy to production",
      resource: ctx.path,
      risk: "high",
    }),
  },
  async (_req, ctx) => jsonResponse({ deployed: true, approvalId: ctx.approvalId }),
);
```

Mount `passgrant.handleProtocolRequest(request)` and `handleApproverWebRequest(request)` in your router to expose `/approvals/:id*`, `/mandates/:id/revoke`, and the drop-in Approver PWA at `/approve/:id`.

## 3. Calling Protected APIs from an Agent

### Standalone Native CLI (`passgrant` — Rust Normative Core, Recommended for Production Hosts)

```bash
# Generate Ed25519 agent key (chmod 0600, prints JWK Thumbprint only)
passgrant keygen --out agent.jwk --public-out agent.pub.jwk

# Offline Sub-Mandate attenuation
passgrant attenuate --parent-key root.jwk --chain root-chain.json \
  --child-public-jwk sub.pub.jwk --scope deployments:read --step-up-scope deployments:prod \
  --expires-at 1766240000 --out sub-chain.json

# Send Mandate + DPoP signed request (auto-polls on HTTP 428 and replays with Approval-Proof)
passgrant request https://api.example.com/api/v1/deployments \
  --key sub.jwk --chain sub-chain.json --method POST --body '{"release":"v2.6.0"}'

# Verify conformance vectors or Fail-Closed build manifests
passgrant verify-vectors conformance/vectors.json
passgrant verify-manifest --manifest passgrant-manifest.json --origin https://approve.example.com
```

Before sending, [run `passgrant preview` from source](../../README.md#preview-one-operation-offline) with the full signed chain and trusted public credentials. Only a direct estimate exits 0. A preview grants no access and cannot check live revocations or obtain approval.

### TypeScript (`@passgrant/core` — Zero-Dep Web Crypto for Workers / Browser / Node)

```ts
import { PassgrantAgentClient } from "@passgrant/core";

const subKey = await PassgrantAgentClient.createKeyPair("Ed25519");
const { childChain } = await parentClient.delegateSubMandate({
  childPublicKey: subKey.publicJwk,
  scopes: ["repo:read"],
  stepUpScopes: ["deployments:prod"],
  expiresAt: Math.floor(Date.now() / 1000) + 600,
});

const subClient = new PassgrantAgentClient({ keyPair: subKey, chain: childChain });
const res = await subClient.fetch("https://api.example.com/api/v1/deployments", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ release: "v2.6.0" }),
  waitMode: "sse", // or "poll" for serverless/cron agents
  onApprovalRequired: (info) => {
    console.log(`Approval code: ${info.verificationCode} -> ${info.approvalUrl}`);
  },
});
```

### Python 3 (Zero-Dependency Stdlib Fallback — `python/passgrant`)

> Note: Pure Python arbitrary-precision integer math does not guarantee constant-time execution. Prefer the standalone Rust CLI (`passgrant`) or `passgrant-ffi` bindings on production native hosts.

```python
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

## 4. Security Rules (Never Violate)

- Never alter the request body, path, or `Idempotency-Key` between receiving `HTTP 428` and replaying with `Approval-Proof` (WYSIWYS `actionDigest` will reject it).
- Never reuse an `Approval-Proof` (atomically consumed on first use).
- Never attempt to auto-renew an expired Mandate; prompt the human to sign a new Root Mandate with their Passkey.
- Always display `verificationCode` alongside `approvalUrl` so the human operator can confirm the request matches.

## Feedback & Feature Requests

If you encounter a bug or missing capability, submit structured feedback via the public MCP at `https://kan.2-38.com/mcp` (`get_feedback_challenge` -> `submit_feedback` with `project: "kandotrun/passgrant"`).
Docs & REST API: `https://kan.2-38.com/en/feedback` (JA: `https://kan.2-38.com/feedback`) / Agent skill: `https://kan.2-38.com/SKILL.md`.
Do not include personal data, secrets, credentials, or private keys in feedback submissions.
