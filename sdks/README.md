# Passgrant Native Approver SDKs (Phase 2)

Official native mobile approver SDKs for Passgrant v0.1 asynchronous Step-Up approval and O(1) Root Mandate Kill Switch.

| Platform | Package | Directory | Native Passkey Layer | Push Parser |
| --- | --- | --- | --- | --- |
| iOS 16+ / macOS 13+ | `PassgrantKit` (SwiftPM / Swift 6) | [`sdks/swift`](./swift) | `AuthenticationServices` (`ASAuthorizationPasskeyProvider`) + SwiftUI `PassgrantApprovalSheet` | APNs `userInfo` (`PassgrantPushPayload`) |
| Android / JVM / iOS KMP | `passgrant-kmp` (Gradle / Kotlin Multiplatform) | [`sdks/kmp`](./kmp) | Android `CredentialManager` (`CredentialManagerPasskeyAuthenticator`) + `IosPasskeyBridge` | FCM `data` map (`FcmPayloadParser`) |
| React Native / Expo | `@passgrant/react-native` (TypeScript, 0 runtime deps) | [`sdks/react-native`](./react-native) | `createReactNativePasskeyDriver` / `createNativeModuleDriver` + `usePassgrantApproval` | Unified APNs / FCM / Expo (`parsePushPayload`) |

All three SDKs talk to the exact same Passgrant v0.1 HTTP/JSON endpoints (`GET /approvals/:id`, `POST /approvals/:id/decide`, `POST /mandates/:rootMandateId/revoke`) exposed by `@passgrant/core`, and enforce local fail-closed cryptographic checks before invoking OS Passkey UI:

- `webauthn.userVerification === "required"` (`UV=1`, never downgraded)
- `webauthn.challenge === actionDigest`
- `deriveVerificationCode(actionDigest) === verificationCode` (`XXXX-XXXX`)
- `computeRevokeChallenge(rootMandateId) === revokeChallenge`
- Constant-time `actionDigest` comparison against `expectedActionDigest` (from push payload or local RFC 8785 JCS recomputation)

---

## 1. Swift (`PassgrantKit` / Swift Package Manager)

### Installation

Add `PassgrantKit` to your `Package.swift` (iOS 16+ / macOS 13+, Swift 6):

```swift
dependencies: [
    .package(url: "https://github.com/kandotrun/passgrant.git", from: "0.1.0")
]
```

Or add the local package at `sdks/swift` in Xcode (`File > Add Package Dependencies... > Add Local...`).

### Quick Start

```swift
import PassgrantKit
import SwiftUI

let passkeyProvider = ASAuthorizationPasskeyProvider { window }
let client = PassgrantApproverClient(
    baseURL: URL(string: "https://api.example.com")!,
    passkeyProvider: passkeyProvider
)

// 1. Parse APNs userInfo safely (enforces zero-secret push invariant)
let push = try PassgrantPushPayload.parse(userInfo: userInfo)

// 2. Present the built-in localized SwiftUI approval sheet (EN / JA)
let viewModel = PassgrantApprovalViewModel(
    client: client,
    approvalId: push.approvalId,
    expectedActionDigest: push.actionDigest
)

PassgrantApprovalSheet(viewModel: viewModel, locale: .system) { outcome in
    print("Approval finished:", outcome)
}
```

### Tests

```bash
cd sdks/swift
swift build && swift test
```

---

## 2. Kotlin Multiplatform (`passgrant-kmp` / Gradle)

### Module Layout

- `commonMain`: Pure Kotlin RFC 8785 JCS, SHA-256, Base64URL, `PassgrantDigest`, protocol models, `HttpTransport`, `PasskeyAuthenticator`, `PassgrantApproverClient`
- `jvmMain`: `JavaHttpTransport` (`java.net.http.HttpClient`)
- `androidMain`: `CredentialManagerRequestBuilder`, `CredentialManagerResponseParser`, `CredentialManagerPasskeyAuthenticator`, `FcmPayloadParser`
- `iosMain`: `IosPasskeyBridge` and `IosPasskeyAuthenticator` for delegating to Swift `PassgrantKit`

### Quick Start (Android `CredentialManager` + FCM)

```kotlin
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import com.passgrant.sdk.*

// 1. Parse FCM RemoteMessage.data
val push = FcmPayloadParser.parse(remoteMessage.data)

// 2. Connect Android CredentialManager with UV=1
val authenticator = CredentialManagerPasskeyAuthenticator { requestJson ->
    val option = GetPublicKeyCredentialOption(requestJson)
    val result = credentialManager.getCredential(activity, GetCredentialRequest(listOf(option)))
    (result.credential as PublicKeyCredential).authenticationResponseJson
}

val client = PassgrantApproverClient(
    baseUrl = "https://api.example.com",
    httpTransport = myHttpTransport,
    passkeyAuthenticator = authenticator
)

// 3. Fetch, verify locally, and approve with Passkey (or trigger Kill Switch)
val record = client.fetchApproval(push.approvalId, expectedActionDigest = push.actionDigest)
val decision = client.approve(record)
// Emergency O(1) Kill Switch:
// client.revokeRootMandate(record.rootMandateId, rpId = record.webauthn.rpId)
```

### Tests

```bash
cd sdks/kmp
gradle jvmTest
```

---

## 3. React Native / Expo (`@passgrant/react-native`)

Zero external runtime dependencies (only peer `react` / `react-native`). Works in Hermes, JSC, and Node.js without WebView hacks or native crypto polyfills.

### Installation

```bash
npm install @passgrant/react-native
```

### Quick Start

```tsx
import { Passkey } from "react-native-passkey";
import {
  PassgrantApproverClient,
  createReactNativePasskeyDriver,
  parsePushPayload,
  usePassgrantApproval,
} from "@passgrant/react-native";

const client = new PassgrantApproverClient({
  baseUrl: "https://api.example.com",
  passkeyDriver: createReactNativePasskeyDriver(Passkey),
});

// Or bridge directly to Swift PassgrantKit / Kotlin passgrant-kmp via NativeModules:
// passkeyDriver: createNativeModuleDriver(NativeModules.PassgrantPasskey)

const push = parsePushPayload(notification);

export function ApprovalScreen() {
  const {
    record,
    status,
    confirmVerificationCode,
    approve,
    reject,
    revokeRootMandate,
  } = usePassgrantApproval({
    client,
    approvalId: push.approvalId,
    expectedActionDigest: push.actionDigest,
  });

  // Render record.verificationCode (XXXX-XXXX), record.summary, and actions
  return null;
}
```

### Tests

```bash
cd sdks/react-native
npm ci && npm run typecheck && npm test && npm audit
```

---

## 4. Platform Domain Binding (Required for Native Passkeys)

### iOS / macOS: Associated Domains (`apple-app-site-association`)

Host `https://<rpId>/.well-known/apple-app-site-association` with `Content-Type: application/json`:

```json
{
  "webcredentials": {
    "apps": ["TEAMID1234.com.example.passgrant.approver"]
  }
}
```

Add the `webcredentials:<rpId>` entitlement in Xcode Signing & Capabilities. Apple `AuthenticationServices` emits `clientDataJSON.origin = "https://<rpId>"`, which MUST be in the server's `expectedOrigins`.

### Android: Digital Asset Links (`assetlinks.json`)

Host `https://<rpId>/.well-known/assetlinks.json`:

```json
[
  {
    "relation": ["delegate_permission/common.get_login_creds"],
    "target": {
      "namespace": "android_app",
      "package_name": "com.example.passgrant.approver",
      "sha256_cert_fingerprints": [
        "AA:BB:CC:DD:...:FF"
      ]
    }
  }
]
```

Add `android:apk-key-hash:<base64url-sha256-cert>` to `PassgrantServerOptions.expectedOrigins` on the backend.

---

## 5. Push Notification Payload Contract (APNs / FCM)

Push notifications carry minimal non-sensitive metadata only. **Push payloads MUST NEVER include `approvalProof`, mandates, or private keys** — all three SDK parsers reject any payload containing secret keys.

### APNs Example

```json
{
  "aps": {
    "alert": {
      "title": "Passgrant Approval Required",
      "body": "[KHPP-59FT] Deploy release v2.4.0 to production"
    },
    "sound": "default",
    "interruption-level": "time-sensitive",
    "category": "PASSGRANT_STEP_UP"
  },
  "passgrant": {
    "v": 1,
    "approvalId": "apr_...",
    "approvalUrl": "https://approve.example.com/approve/apr_...",
    "rpId": "example.com",
    "verificationCode": "KHPP-59FT",
    "actionDigest": "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
    "expiresAt": 1766200300
  }
}
```

### FCM Data Payload Example

```json
{
  "message": {
    "token": "<fcm_device_token>",
    "android": { "priority": "HIGH" },
    "data": {
      "passgrant_v": "1",
      "approvalId": "apr_...",
      "approvalUrl": "https://approve.example.com/approve/apr_...",
      "rpId": "example.com",
      "verificationCode": "KHPP-59FT",
      "actionDigest": "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
      "title": "Deploy release v2.4.0 to production",
      "expiresAt": "1766200300"
    }
  }
}
```
