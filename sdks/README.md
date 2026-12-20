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

Existing tags lack the root SwiftPM manifest and the new push API. Check out a revision containing this change into a sibling directory named `passgrant`. In your Swift 6 package (iOS 16+ or macOS 13+), add the dependency and product as shown below. You can also add `sdks/swift` directly in Xcode.

```swift
dependencies: [.package(path: "../passgrant")],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "PassgrantKit", package: "passgrant")
    ])
]
```

To use Git, replace the local dependency with `.package(url: "https://github.com/kandotrun/passgrant.git", revision: "<commit SHA>")`, substituting the full SHA of that revision. Run this separate consumer from the repository root on macOS. Its mock API returns HTTP 410 to demonstrate an unavailable approval.

```sh
swift run --package-path sdks/examples/swift PushExample
```

### Quick Start

```swift
import Foundation
import PassgrantKit

func loadForDisplay(
    _ userInfo: [AnyHashable: Any], client: PassgrantApproverClient
) async throws -> PassgrantApprovalRecord {
    let push = try PassgrantPushPayload.parse(userInfo: userInfo)
    return try await client.fetchApprovalFromPush(push)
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

### Quick Start (FCM)

For a JVM project, add `includeBuild("../passgrant/sdks/kmp")` to `settings.gradle.kts` and `implementation("com.passgrant:passgrant-kmp:0.1.0")` to the consumer dependencies. Pass the FCM data map and an app-configured client.

```kotlin
import com.passgrant.sdk.*

suspend fun loadForDisplay(data: Map<String, String>, client: PassgrantApproverClient): ApprovalRecord {
    val push = FcmPayloadParser.parse(data)
    return client.fetchApprovalFromPush(push)
}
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

Build the current checkout. Run the second command from your React Native app with React installed.

```sh
(cd ../passgrant/sdks/react-native && npm ci && npm run build && npm pack)
npm install ../passgrant/sdks/react-native/passgrant-react-native-0.1.0.tgz
```

### Quick Start

```ts
import { PassgrantApproverClient, parsePushPayload } from "@passgrant/react-native";

export async function loadForDisplay(notification: unknown, client: PassgrantApproverClient) {
  const push = parsePushPayload(notification);
  return client.fetchApprovalFromPush(push);
}
```

To try the installed package with a mock GET and clock, copy the example and fixture into the app and run them with Node.js 22.

```sh
mkdir -p examples
cp ../passgrant/sdks/examples/push.mjs examples/
cp ../passgrant/sdks/push-example.json .
node examples/push.mjs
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

Configure the API base URL in the app and disable redirects in your transport. On tap, clear any previous record and call `loadForDisplay`. A v1 notification needs only `approvalId` in addition to the version. The client ignores `approvalUrl`, checks the returned ID and any supplied digest, verification code, RP ID and expiry, and accepts only pending, unrevoked records whose expiry is strictly later than the current Unix second. See the [shared example](push-example.json) and [contract](../docs/native-approver-sdk.md#3-push-notification-payload-contract-apns--fcm).

Display the fetched summary, action and verification code. On failure keep decision controls disabled. Only after the person checks the details and chooses an action should the app call a decision API with its configured passkey provider. Never sign, decide or revoke from the notification handler.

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
    "approvalId": "apr_demo_001",
    "approvalUrl": "https://approve.example.com/approve/apr_demo_001",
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
      "approvalId": "apr_demo_001",
      "approvalUrl": "https://approve.example.com/approve/apr_demo_001",
      "rpId": "example.com",
      "verificationCode": "KHPP-59FT",
      "actionDigest": "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
      "title": "Deploy release v2.4.0 to production",
      "expiresAt": "1766200300"
    }
  }
}
```
