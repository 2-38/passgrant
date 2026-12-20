# Passgrant Native Approver SDK Contract (Phase 2)

This document defines the shared protocol contract for official Phase 2 native mobile approver SDK plugins:

- **`PassgrantKit`** (Swift / iOS / macOS — `AuthenticationServices`)
- **`passgrant-kmp`** (Kotlin Multiplatform / Android — `androidx.credentials.CredentialManager`)
- **`@passgrant/react-native`** (React Native / Expo bridge wrapping `PassgrantKit` and `passgrant-kmp`)

All native plugins communicate with the exact same HTTP/JSON endpoints exposed by `@passgrant/core` (`PassgrantServer.handleProtocolRequest`), requiring zero backend changes when upgrading from `@passgrant/approver-web` PWA to native mobile apps.

---

## 1. Common HTTP / JSON Contract

### 1.1 Fetch Pending Approval

`GET /approvals/:approvalId`

Response (`200 OK`, `Cache-Control: no-store`):

```json
{
  "approvalId": "apr_demo_001",
  "rootMandateId": "mnd_...",
  "mandateId": "sub_...",
  "rootMandateRevoked": false,
  "revokeChallenge": "<base64url SHA-256('passgrant:revoke:v1:' || rootMandateId)>",
  "agentName": "Nightly Release Bot",
  "agentJkt": "<RFC 7638 JWK Thumbprint>",
  "verificationCode": "XXXX-XXXX",
  "actionDigest": "<base64url SHA-256('passgrant:action:v1:' || JCS(actionInput))>",
  "method": "POST",
  "path": "/api/v1/deployments",
  "scope": "deployments:prod",
  "summary": {
    "title": "Deploy v2.6.0 to production",
    "description": "Production rollout requested via delegated mandate.",
    "resource": "cluster/production",
    "amount": "4,800 JPY",
    "risk": "high",
    "fields": [
      { "label": "Release", "value": "v2.6.0" }
    ]
  },
  "status": "pending",
  "createdAt": 1766200000,
  "expiresAt": 1766200300,
  "webauthn": {
    "rpId": "example.com",
    "challenge": "<equals actionDigest>",
    "userVerification": "required",
    "timeout": 300000,
    "allowCredentials": [
      { "type": "public-key", "id": "<base64url credentialId>" }
    ]
  }
}
```

### 1.2 Submit Decision (Approve / Reject)

`POST /approvals/:approvalId/decide`

Request body:

```json
{
  "decision": "approve",
  "assertion": {
    "credentialId": "<base64url>",
    "clientDataJSON": "<base64url>",
    "authenticatorData": "<base64url>",
    "signature": "<base64url>",
    "userHandle": "<optional base64url>"
  }
}
```

### 1.3 O(1) Emergency Kill Switch

`POST /mandates/:rootMandateId/revoke`

Request body:

```json
{
  "reason": "kill_switch_from_native_app",
  "assertion": {
    "credentialId": "<base64url>",
    "clientDataJSON": "<base64url>",
    "authenticatorData": "<base64url>",
    "signature": "<base64url>"
  }
}
```

The native Passkey assertion challenge MUST equal `revokeChallenge` (`base64url(SHA-256("passgrant:revoke:v1:" || rootMandateId))`).

---

## 2. OS Native Passkey Integration Rules

### 2.1 iOS / macOS (`PassgrantKit` — Swift)

- Use `ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: webauthn.rpId)`.
- Pass `challenge = Data(base64UrlDecoded: webauthn.challenge)` so the OS encodes the exact `actionDigest` (or `revokeChallenge`) into `clientDataJSON.challenge`.
- Set `request.userVerificationPreference = .required` (server rejects `UV=0`).
- Populate `request.allowedCredentials` from `webauthn.allowCredentials`.
- Ensure the RP hosts `/.well-known/apple-app-site-association` with `webcredentials.apps` matching the app's Team ID and Bundle ID so `clientDataJSON.origin` is accepted in the server's `expectedOrigins` (format `https://<rpId>`).

### 2.2 Android (`passgrant-kmp` — Kotlin Multiplatform)

- Use `androidx.credentials.CredentialManager` with `GetPublicKeyCredentialOption(requestJson)`.
- Construct `requestJson` directly from the `webauthn` object returned by `GET /approvals/:id` with `"userVerification": "required"`.
- Ensure the RP hosts `/.well-known/assetlinks.json` declaring `delegate_permission/common.get_login_creds` for the app package and SHA-256 signing certificate fingerprint.
- Add `android:apk-key-hash:<base64url-sha256-cert>` to `PassgrantServerOptions.expectedOrigins`.

### 2.3 React Native (`@passgrant/react-native`)

- Exposes a single async API:
  - `fetchApproval(baseUrl, approvalId)`
  - `decideApproval(baseUrl, approvalId, "approve" | "reject")`
  - `revokeRootMandate(baseUrl, rootMandateId, revokeChallenge)`
- Delegates Passkey UI strictly to native `ASAuthorizationController` / `CredentialManager` (never embeds WebViews for WebAuthn).

---

## 3. Push Notification Payload Contract (APNs / FCM)

`@passgrant/core` invokes the configured `onApprovalRequested(record)` callback. The application chooses the delivery channel and builds its payload. The Web Push helper accepts a caller-provided payload. The site's Web Push message has an ID, URL, verification code, title and body, but no native version field. Build the versioned envelope below in your sender. Never serialize the entire record.

### Loading a record on tap

All three clients expose `fetchApprovalFromPush` on the client instance. Pass the result of `PassgrantPushPayload.parse(userInfo:)`, `FcmPayloadParser.parse(data)` or `parsePushPayload(notification)`. See the [installation and usage examples](../sdks/README.md) and [shared test fields](../sdks/push-example.json).

- The minimal APNs envelope is `{"passgrant":{"v":1,"approvalId":"apr_demo_001"}}`. For FCM use `{"passgrant_v":"1","approvalId":"apr_demo_001"}` as the data map. The ID uses the core ID alphabet (`A-Z a-z 0-9 _ -`). A version and ID identify a record but cannot independently confirm its digest.
- The client issues one `GET /approvals/:id` against the administrator-configured base URL. Never use `approvalUrl` or alert text to choose a server or populate the review screen. Configure transports to refuse redirects, especially custom KMP transports and native networking layers that ignore fetch redirect options.
- The client runs the existing `fetchApproval` integrity checks and requires the returned ID to match. Any supplied `actionDigest`, `verificationCode`, `rpId` (compared with `webauthn.rpId`) and `expiresAt` must match exactly after parsing. String comparisons are case-sensitive. Omit unused fields. Empty, malformed or fractional hints are invalid.
- Time is integer Unix seconds, including decimal strings in FCM. After fetching, the client reads the clock (`nowSeconds` in tests). It returns a record only if its status is `pending`, its root is unrevoked and `expiresAt > nowSeconds()`. Equality is expired. The shared example uses a fixed test clock of 1766200299.
- Clear stale UI on failure. Show the fetched action, summary and code. Recheck availability before acting if the screen stays open. Only an explicit choice after review may start the existing passkey and decision flow. This lookup never signs, decides or revokes.

### APNs Payload

```json
{
  "aps": {
    "alert": {
      "title": "Passgrant Approval Required",
      "body": "[K7M2-P9QX] Deploy v2.6.0 to production"
    },
    "sound": "default",
    "interruption-level": "time-sensitive",
    "category": "PASSGRANT_STEP_UP"
  },
  "passgrant": {
    "v": 1,
    "approvalId": "apr_demo_001",
    "approvalUrl": "https://approve.example/approve/apr_demo_001",
    "verificationCode": "K7M2-P9QX",
    "expiresAt": 1766200300
  }
}
```

### FCM Data Payload

```json
{
  "message": {
    "token": "<fcm_device_token>",
    "android": { "priority": "HIGH" },
    "data": {
      "passgrant_v": "1",
      "approvalId": "apr_demo_001",
      "approvalUrl": "https://approve.example/approve/apr_demo_001",
      "verificationCode": "K7M2-P9QX",
      "title": "Deploy v2.6.0 to production",
      "expiresAt": "1766200300"
    }
  }
}
```

**Security invariant:** Push payloads MUST NOT contain `approvalProof` or mandate secrets. Tapping a notification MUST fetch the full WYSIWYS approval record via `GET /approvals/:id` over TLS and require local biometric/Passkey verification (`UV=1`) before deciding.

---

## 4. Shared Rust Core & UniFFI Binding Foundation (`crates/passgrant-ffi`)

To eliminate duplicated cryptography and guarantee identical RFC 8785 JCS, `actionDigest`, `verificationCode`, Mandate attenuation, DPoP, and PRF Vault behavior across iOS, Android, React Native, and native Python clients, Phase 2 SDKs bind directly to `crates/passgrant-ffi` (which wraps the `#![forbid(unsafe_code)]` normative core `crates/passgrant-core`).

- **UniFFI Schema:** [`crates/passgrant-ffi/src/passgrant.udl`](../crates/passgrant-ffi/src/passgrant.udl) defines the flat value types (`FfiKeyPairSummary`, `FfiActionDigestResult`, `FfiDpopResult`, `FfiVerifiedMandateSummary`, `FfiVerifiedAssertionSummary`, `FfiError`) and JSON-contract functions.
- **Zeroized Secrets:** Private keys (`FfiKeyPairSummary.private_jwk_json`, `AgentKeyPair`, `EcdhKeyPair`) and unwrapped vault buffers use `zeroize` / `ZeroizeOnDrop` inside Rust memory.
- **Target Mapping:**
  - **Swift (`PassgrantKit`)**: `uniffi-bindgen generate --language swift` over `passgrant.udl`, paired with `ASAuthorizationPlatformPublicKeyCredentialProvider` for OS Passkey prompts.
  - **Kotlin Multiplatform (`passgrant-kmp`)**: `uniffi-bindgen generate --language kotlin` over `passgrant.udl`, paired with Android `CredentialManager`.
  - **React Native (`@passgrant/react-native`)**: JSI / TurboModule bridge calling the generated Swift & Kotlin modules.
  - **Python Native Bindings**: `uniffi-bindgen generate --language python` (or PyO3) over `passgrant-ffi` as the constant-time production upgrade path from the pure-Python `python/passgrant` fallback.
