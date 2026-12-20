# Passgrant ネイティブ承認 SDK 導入ガイド（Phase 2）

Passgrant v0.1 の非同期ステップアップ承認と O(1) 緊急停止（Kill Switch）を、モバイルアプリから利用するための公式ネイティブ承認 SDK です。

| 対象環境 | パッケージ | 配置先 | パスキー連携 | 通知パーサ |
| --- | --- | --- | --- | --- |
| iOS 16+ / macOS 13+ | `PassgrantKit`（SwiftPM / Swift 6） | [`sdks/swift`](./swift) | `AuthenticationServices`（`ASAuthorizationPasskeyProvider`）と SwiftUI `PassgrantApprovalSheet` | APNs `userInfo`（`PassgrantPushPayload`） |
| Android / JVM / iOS KMP | `passgrant-kmp`（Gradle / Kotlin Multiplatform） | [`sdks/kmp`](./kmp) | Android `CredentialManager`（`CredentialManagerPasskeyAuthenticator`）と `IosPasskeyBridge` | FCM `data` マップ（`FcmPayloadParser`） |
| React Native / Expo | `@passgrant/react-native`（TypeScript、外部実行依存ゼロ） | [`sdks/react-native`](./react-native) | `createReactNativePasskeyDriver` / `createNativeModuleDriver` と `usePassgrantApproval` | APNs / FCM / Expo 共通（`parsePushPayload`） |

3 つの SDK はすべて `@passgrant/core` の HTTP / JSON 契約（`GET /approvals/:id`、`POST /approvals/:id/decide`、`POST /mandates/:rootMandateId/revoke`）にそのまま接続します。バックエンド側を変更する必要はありません。

OS のパスキー画面を開く前に、各 SDK は次の暗号検証を端末内で必ず実行し、1 つでも一致しない場合は処理を止めます。

- `webauthn.userVerification` が `"required"`（`UV=1`）であること
- `webauthn.challenge` が `actionDigest` と一致すること
- `actionDigest` から再計算した確認コードが `verificationCode`（`XXXX-XXXX`）と一致すること
- `rootMandateId` から再計算した失効チャレンジが `revokeChallenge` と一致すること
- 通知やローカル計算で渡した `expectedActionDigest` がある場合、`actionDigest` と定数時間で一致すること

---

## 1. Swift（`PassgrantKit` / Swift Package Manager）

### 導入手順

`Package.swift` に `PassgrantKit`（iOS 16+ / macOS 13+、Swift 6 対応）を追加します。

```swift
dependencies: [
    .package(url: "https://github.com/kandotrun/passgrant.git", from: "0.1.0")
]
```

ローカルのソースから試す場合は、Xcode の `File > Add Package Dependencies... > Add Local...` で `sdks/swift` を選びます。

### 使い方

```swift
import PassgrantKit
import SwiftUI

let passkeyProvider = ASAuthorizationPasskeyProvider { window }
let client = PassgrantApproverClient(
    baseURL: URL(string: "https://api.example.com")!,
    passkeyProvider: passkeyProvider
)

// 1. APNs の userInfo を安全に解析（秘密情報の混入を拒否）
let push = try PassgrantPushPayload.parse(userInfo: userInfo)

// 2. 日英対応の SwiftUI 承認シートを表示
let viewModel = PassgrantApprovalViewModel(
    client: client,
    approvalId: push.approvalId,
    expectedActionDigest: push.actionDigest
)

PassgrantApprovalSheet(viewModel: viewModel, locale: .system) { outcome in
    print("承認結果:", outcome)
}
```

### テストの実行

```bash
cd sdks/swift
swift build && swift test
```

---

## 2. Kotlin Multiplatform（`passgrant-kmp` / Gradle）

### ソースセット構成

- `commonMain`: 純 Kotlin の RFC 8785 JCS、SHA-256、Base64URL、`PassgrantDigest`、プロトコルモデル、`HttpTransport`、`PasskeyAuthenticator`、`PassgrantApproverClient`
- `jvmMain`: `java.net.http.HttpClient` を使う `JavaHttpTransport`
- `androidMain`: `CredentialManagerRequestBuilder`、`CredentialManagerResponseParser`、`CredentialManagerPasskeyAuthenticator`、`FcmPayloadParser`
- `iosMain`: Swift `PassgrantKit` 側へ橋渡しする `IosPasskeyBridge` と `IosPasskeyAuthenticator`

### 使い方（Android `CredentialManager` と FCM）

```kotlin
import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import com.passgrant.sdk.*

// 1. FCM の RemoteMessage.data を解析
val push = FcmPayloadParser.parse(remoteMessage.data)

// 2. UV=1 を強制して Android CredentialManager に接続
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

// 3. 承認情報を取得してローカル検証後、パスキーで承認
val record = client.fetchApproval(push.approvalId, expectedActionDigest = push.actionDigest)
val decision = client.approve(record)
// 緊急停止（O(1) Kill Switch）:
// client.revokeRootMandate(record.rootMandateId, rpId = record.webauthn.rpId)
```

### テストの実行

```bash
cd sdks/kmp
gradle jvmTest
```

---

## 3. React Native / Expo（`@passgrant/react-native`）

実行時の外部依存はなく、peer 依存の `react` と `react-native` だけで動きます。WebView に頼らず OS 標準のパスキー UI を使う設計です。SHA-256 と Base64URL を純 TypeScript で実装しているため、Hermes・JSC・Node.js のいずれでも暗号ポリフィルなしで動作します。

### 導入手順

```bash
npm install @passgrant/react-native
```

### 使い方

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

// Swift PassgrantKit / Kotlin passgrant-kmp を NativeModules 経由で直接呼ぶ場合:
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

  // record.verificationCode（XXXX-XXXX）や record.summary、操作ボタンを描画
  return null;
}
```

### テストの実行

```bash
cd sdks/react-native
npm ci && npm run typecheck && npm test && npm audit
```

---

## 4. ドメイン紐づけ設定（ネイティブパスキーに必須）

### iOS / macOS: Associated Domains（`apple-app-site-association`）

`https://<rpId>/.well-known/apple-app-site-association` を `Content-Type: application/json` で配信します。

```json
{
  "webcredentials": {
    "apps": ["TEAMID1234.com.example.passgrant.approver"]
  }
}
```

Xcode の Signing & Capabilities で `webcredentials:<rpId>` を追加します。Apple の `AuthenticationServices` は `clientDataJSON.origin` に `"https://<rpId>"` を設定するため、サーバー側の `expectedOrigins` に含めてください。

### Android: Digital Asset Links（`assetlinks.json`）

`https://<rpId>/.well-known/assetlinks.json` を配信します。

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

バックエンドの `PassgrantServerOptions.expectedOrigins` に `android:apk-key-hash:<署名証明書SHA-256のbase64url>` を登録します。

---

## 5. プッシュ通知ペイロード形式（APNs / FCM）

プッシュ通知には最小限のメタデータだけを載せます。**`approvalProof` や委任状、秘密鍵をプッシュ通知へ含めてはいけません。** 3 つの SDK パーサは秘密情報のキーを検出した時点で例外を送出して拒否します。

### APNs の例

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

### FCM データペイロードの例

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
