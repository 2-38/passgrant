# Passgrant Protocol Specification v0.1

**Status:** Draft v0.1 (Normative)
**License:** MIT
**Conformance Vectors:** [`conformance/vectors.json`](./conformance/vectors.json)

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHOULD**, **SHOULD NOT**, and **MAY** in this document are to be interpreted as described in RFC 2119 and RFC 8174.

---

## 1. Purpose and Design Principles

WebAuthn / FIDO2 Passkeys require real-time User Presence (`UP=1`) and User Verification (`UV=1`), whereas autonomous AI agents and sub-agents execute asynchronously in the background while the human operator is offline. Passgrant resolves this structural tension by composing established open cryptographic standards with zero custom cryptography:

1. **No custom cryptography:** Built exclusively on WebAuthn / FIDO2 (ES256 `-7`, EdDSA `-8`), Ed25519 (RFC 8032), ECDSA P-256, SHA-256, RFC 8785 (JCS), RFC 7638 (JWK Thumbprint), RFC 9449-style DPoP, and RFC 8291/8292 Web Push (`aes128gcm` + VAPID).
2. **Sender-constrained delegation:** Every request MUST carry both a Mandate Chain and a fresh DPoP proof signed by the leaf agent key. A leaked mandate alone is unusable.
3. **Offline Monotonic Attenuation with O(1) Kill Switch:** Parent agents MAY delegate narrower Sub-Mandates offline without prompting the human. Revoking `rootMandateId` invalidates the root agent and all offline-issued descendant Sub-Mandates in O(1).
4. **No auto-renewal:** Mandates carry a fixed `expiresAt`. Expired mandates MUST be rejected; renewing authority requires a fresh Passkey signature from the human operator.
5. **WYSIWYS Asynchronous Step-Up:** High-impact actions return `HTTP 428 Precondition Required` and bind the exact HTTP request, structured human summary, agent key, and `Idempotency-Key` into an `actionDigest` signed directly as the WebAuthn `challenge` (`UV=1`). Approval yields a short-lived, single-use `Approval-Proof`.
6. **Zero PII required:** Subjects are opaque handles (`subject`).

---

## 2. Cryptographic Primitives & Domain Separation

All JSON structures hashed or signed by Passgrant MUST be canonicalized using **RFC 8785 JSON Canonicalization Scheme (JCS)** and encoded as UTF-8 bytes. All binary encodings in JSON and HTTP headers MUST use unpadded **base64url** (RFC 4648 Section 5).

### 2.1 Domain-Separated Prefixes

| Purpose | UTF-8 Prefix | Hash / Signing Operation |
| --- | --- | --- |
| Mandate digest & signing | `passgrant:mandate:v1:` | `SHA-256(prefix \|\| JCS(payload))` (Root WebAuthn challenge); direct signature over `prefix \|\| JCS(payload)` (Sub-Mandate) |
| Step-Up action digest | `passgrant:action:v1:` | `base64url(SHA-256(prefix \|\| JCS(actionInput)))` |
| DPoP proof signing | `passgrant:dpop:v1:` | Direct signature over `prefix \|\| JCS(dpopPayload)` |
| Verification code | `passgrant:vcode:v1:` | `SHA-256(prefix \|\| actionDigest)` (top 40 bits -> 8 Crockford-like chars `XXXX-XXXX`) |
| Kill Switch revoke challenge | `passgrant:revoke:v1:` | `base64url(SHA-256(prefix \|\| mandateId))` |

### 2.2 Agent Key Thumbprint (`agentJkt`)

`agentJkt` MUST be computed as the **RFC 7638 SHA-256 JWK Thumbprint** encoded as unpadded base64url:
- For Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`): `base64url(SHA-256(JCS({ crv, kty, x })))`
- For P-256 (`kty: "EC"`, `crv: "P-256"`): `base64url(SHA-256(JCS({ crv, kty, x, y })))`

### 2.3 Verification Code (`verificationCode`)

To prevent out-of-band phishing between an agent terminal and a human approver device, implementations MUST derive a deterministic 8-character code from `actionDigest`:

1. Compute `H = SHA-256(UTF-8("passgrant:vcode:v1:" || actionDigest))`.
2. Interpret the first 5 bytes (`H[0..4]`) as an unsigned 40-bit big-endian integer.
3. Split into eight 5-bit indices (MSB first) mapping into the 32-character unambiguous alphabet `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`.
4. Format as `XXXX-XXXX`.

---

## 3. Mandate Model

### 3.1 Root Mandate (`depth: 0`)

A Root Mandate delegates authority from a human Passkey holder to a root AI agent.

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

Normative rules:
- `v` MUST equal `1`.
- `rootMandateId` MUST equal `mandateId` and `depth` MUST equal `0`.
- `expiresAt` MUST be strictly greater than `issuedAt`. Servers MUST NOT auto-renew expired mandates.
- The Root Mandate Envelope carries `{ payload, agentPublicKey, proof: { type: "webauthn", assertion } }`.
- Verifiers MUST check `jwkThumbprint(agentPublicKey) === payload.agentJkt`.
- The WebAuthn assertion MUST pass full cryptographic verification (ES256 `-7` with strict ASN.1 DER parsing, or EdDSA `-8`) with:
  - `clientDataJSON.type === "webauthn.get"`
  - `clientDataJSON.challenge === base64url(SHA-256("passgrant:mandate:v1:" || JCS(payload)))`
  - `clientDataJSON.origin` in server allowlist and `crossOrigin !== true`
  - `authenticatorData.rpIdHash === SHA-256(rpId)`
  - `UP=1` (`flags & 0x01`) and `UV=1` (`flags & 0x04`).

### 3.2 Sub-Mandate (`depth >= 1`) & Monotonic Attenuation

A parent agent MAY issue a Sub-Mandate offline to a child sub-agent by adding `parentMandateId` and `depth = parent.depth + 1`, signing `UTF-8("passgrant:mandate:v1:" || JCS(childPayload))` with the parent agent's private key (`Ed25519` default or `ES256`).

On every request, the server MUST walk the chain `[root, sub_1, ..., sub_k]` and enforce **Monotonic Attenuation** at every step:
1. `child.v === 1`, `child.rootMandateId === parent.rootMandateId`, `child.parentMandateId === parent.mandateId`, `child.subject === parent.subject`, `child.rpId === parent.rpId`.
2. `child.depth === parent.depth + 1`, `child.depth <= root.maxDepth`, `child.depth <= parent.maxDepth`, and `0 <= child.maxDepth <= parent.maxDepth`.
3. `child.issuedAt >= parent.issuedAt` and `child.issuedAt < child.expiresAt <= parent.expiresAt`.
4. `child.scopes ⊆ parent.scopes` (a child MUST NOT add new scopes or promote a `stepUpScope` into `scopes`).
5. `child.stepUpScopes ⊆ parent.stepUpScopes`.
6. **Constraints attenuation:**
   - `maxAmount`: finite non-negative number (`>= 0`); if defined on parent, MUST be defined on child with `0 <= child.maxAmount <= parent.maxAmount` (if defined on child without a parent limit, MUST still be finite and `>= 0`). JSON `null` is treated as unset across SDKs.
   - `currency`: if defined on parent, MUST equal parent's `currency`.
   - `maxRequests`: non-negative integer (`>= 0`; JSON floats are rejected in typed SDKs such as Rust and Python); if defined on parent, MUST be defined on child with `0 <= child.maxRequests <= parent.maxRequests` (if defined on child without a parent limit, MUST still be a non-negative integer). JSON `null` is treated as unset across SDKs.
   - `allowedHosts`: if defined on parent, `child.allowedHosts ⊆ parent.allowedHosts`.
   - `allowedMethods`: if defined on parent, `child.allowedMethods ⊆ parent.allowedMethods` (case-insensitive).
   - `allowedPaths`: if defined on parent, every child path MUST equal or be a stricter sub-path of at least one parent path prefix.
   - Any unknown/custom constraint key defined on parent MUST be preserved identically on child (fail-closed).
7. Signature verification: `child.proof.signature` MUST verify under `parent.agentPublicKey`, and `jwkThumbprint(child.agentPublicKey)` MUST equal `child.payload.agentJkt`.

### 3.3 O(1) Root Kill Switch

Before accepting any Mandate Chain, the server MUST check `RevocationStore.isRevoked(root.rootMandateId)` (and each `sub.mandateId` in the chain). Revoking `rootMandateId` via `POST /mandates/:id/revoke` (authenticated by Passkey assertion over `base64url(SHA-256("passgrant:revoke:v1:" || mandateId))` with `UV=1`, or an explicitly authorized operator session) MUST immediately reject the Root Mandate and every offline-issued descendant Sub-Mandate in O(1) lookup time.

---

## 4. Sender-Constrained Request Proof (DPoP)

Every HTTP request from an agent MUST include:
- `X-Passgrant-Mandate`: `base64url(UTF-8(JSON(MandateChain)))`
- `DPoP`: `<base64url(UTF-8(JCS(dpopPayload)))>.<base64url(signature)>`

Where `dpopPayload` is:

```json
{
  "htm": "POST",
  "htu": "https://api.example/api/v1/deployments?dryRun=0",
  "iat": 1766200200,
  "jti": "jti_random_unique_id",
  "bodyHash": "<base64url(SHA-256(rawRequestBodyBytes))>"
}
```

Verification rules:
- `htm` MUST match the HTTP method (case-insensitive).
- `htu` MUST match the request URL with any `#fragment` stripped.
- `bodyHash` MUST equal `base64url(SHA-256(rawRequestBodyBytes))` (empty body hashes 0 bytes).
- `iat` MUST be within allowed freshness (`now - iat <= maxAge`, default 60s) and clock skew (`iat <= now + 15s`).
- `signature` MUST verify over `UTF-8("passgrant:dpop:v1:" || JCS(dpopPayload))` using the leaf mandate's `agentPublicKey`.
- `JtiStore.consumeJti("${leafAgentJkt}:${jti}")` MUST succeed atomically; duplicate `jti` MUST be rejected as a replay (`401`).

---

## 5. Asynchronous Step-Up Approval (WYSIWYS + One-Time Resume)

### 5.1 Action Digest

When an agent invokes a route requiring a scope present in `stepUpScopes` (or configured with `alwaysStepUp: true`) without a valid `Approval-Proof`, the server computes:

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

Where `path` includes pathname and query string, and `summary` is the exact structured object rendered to the human approver.

### 5.2 HTTP 428 Precondition Required

The server MUST respond with **`HTTP 428 Precondition Required`**, `Cache-Control: no-store`, `Idempotency-Key: <effectiveIdempotencyKey>`, and JSON body:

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

Simultaneously, the server invokes `onApprovalRequested(record)` so operators can push notifications via Web Push (RFC 8291/8292), APNs, FCM, Slack, or webhooks.

### 5.3 Common Approver Endpoints (Web PWA & Native SDKs)

All approver clients (Web PWA, iOS `PassgrantKit`, Android `passgrant-kmp`, React Native) share the same HTTP/JSON contract:

- `GET /approvals/:id` — Returns the pending approval metadata (`verificationCode`, `actionDigest`, `summary`, `expiresAt`, `rootMandateId`, `revokeChallenge`) and WebAuthn request options (`rpId`, `challenge = actionDigest`, `userVerification: "required"`, `allowCredentials`).
- `POST /approvals/:id/decide` — Accepts `{ decision: "approve" | "reject", assertion }`. The server MUST verify the WebAuthn assertion with `challenge === record.actionDigest` and `UV=1`, and verify that the credential belongs to `record.subject` and `record.rpId`.
  - If `decision === "reject"`, the server marks the approval `rejected` and MUST NOT issue an `approvalProof`.
  - If `decision === "approve"`, the server issues a high-entropy, short-lived, single-use `approvalProof` bound to `(approvalId, actionDigest, agentJkt, idempotencyKey)` and stores only `SHA-256(approvalProof)` for atomic consumption.

### 5.4 Agent Wait & Atomic One-Time Resume

- **Polling (serverless / ephemeral agents):** `GET /approvals/:id/status` (DPoP + Mandate authenticated; server MUST verify requester's `leafAgentJkt` and `rootMandateId` match the approval record).
- **SSE (persistent agents):** `GET /approvals/:id/events` (same authentication; emits `event: status` on decision).
- **Resume:** The agent replays the exact original HTTP request with:
  - `Approval-Proof: <approvalProof>`
  - `Idempotency-Key: <idempotencyKey>`
  - Fresh `DPoP` proof and `X-Passgrant-Mandate` header.
- The middleware recomputes `actionDigest` from the incoming request and atomically consumes the stored `SHA-256(approvalProof)` ONLY IF it is unconsumed, unexpired, and matches `(actionDigest, leafAgentJkt, idempotencyKey)`. Any body tampering, second use (replay), different agent key, or different `Idempotency-Key` MUST fail with `403`.

---

## 6. Web Push Notification Transport (RFC 8291 / 8292)

Servers using Web Push MUST authenticate to push services using **RFC 8292 VAPID** (`ES256` JWT in `Authorization: vapid t=<jwt>, k=<base64url-p256-pub>`) and encrypt payloads end-to-end using **RFC 8291 `aes128gcm`** (ephemeral ECDH P-256 + HKDF-SHA256 + AES-128-GCM). Push notifications SHOULD include only minimal non-sensitive metadata (`title`, `verificationCode`, `approvalUrl`).

---

## 7. Security Considerations

- **No silent downgrade:** Servers MUST reject `UV=0`, missing DPoP, expired mandates, or unknown custom constraint removals (fail-closed).
- **Strict CSP for Web Approvers:** Web approval UIs MUST enforce `script-src 'self'`, `style-src 'self'`, `frame-ancestors 'none'`, and Trusted Types to prevent XSS or clickjacking against the WYSIWYS approval summary.
- **Untrusted external data:** MCP and tool integrations SHOULD isolate external content with randomized boundary envelopes so indirect prompt injection cannot coerce an agent into requesting unauthorized actions without human review.
- **Deployment provenance:** Operators SHOULD verify live web approver deployments byte-for-byte against immutable GitHub Release manifests (fail-closed on any 1-byte mismatch).
- **Constant-time implementations & memory zeroization:** Production native verifiers and signers SHOULD use constant-time audited cryptographic primitives and explicit secret memory zeroization (as implemented in the normative Rust core `crates/passgrant-core` with `#![forbid(unsafe_code)]`, RustCrypto, and `zeroize`). Pure-language fallback implementations such as pure Python arbitrary-precision integer arithmetic (`python/passgrant`) do not provide constant-time side-channel guarantees and SHOULD be reserved for environments where native binaries or Web Crypto are unavailable.
