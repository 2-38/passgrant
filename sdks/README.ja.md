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

既存のタグにはルートの SwiftPM マニフェストも新しい通知 API もありません。この変更を含む版をアプリと同じ親ディレクトリの `passgrant` に置きます。Swift 6 のアプリ（iOS 16 以上または macOS 13 以上）の `Package.swift` に次の依存関係を追加してください。Xcode では `sdks/swift` を直接追加することもできます。

```swift
dependencies: [.package(path: "../passgrant")],
targets: [
    .target(name: "MyApp", dependencies: [
        .product(name: "PassgrantKit", package: "passgrant")
    ])
]
```

Git から取得するときは依存先を `.package(url: "https://github.com/kandotrun/passgrant.git", revision: "<commit SHA>")` に替え、対象のコミットの SHA を省略せずに指定します。macOS でリポジトリのルートから次のコマンドを実行すると、別のパッケージから SDK を呼び出せます。模擬 API の応答は承認できないことを示す HTTP 410 です。

```sh
swift run --package-path sdks/examples/swift PushExample
```

### 使い方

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

### 使い方（FCM）

JVM プロジェクトでは `settings.gradle.kts` に `includeBuild("../passgrant/sdks/kmp")` を追加します。利用側の依存関係に `implementation("com.passgrant:passgrant-kmp:0.1.0")` を指定してください。関数には FCM のデータとアプリで設定したクライアントを渡します。

```kotlin
import com.passgrant.sdk.*

suspend fun loadForDisplay(data: Map<String, String>, client: PassgrantApproverClient): ApprovalRecord {
    val push = FcmPayloadParser.parse(data)
    return client.fetchApprovalFromPush(push)
}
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

この変更を含む版からパッケージを作ります。2 行目は React を導入済みのアプリで実行します。

```sh
(cd ../passgrant/sdks/react-native && npm ci && npm run build && npm pack)
npm install ../passgrant/sdks/react-native/passgrant-react-native-0.1.0.tgz
```

### 使い方

```ts
import { PassgrantApproverClient, parsePushPayload } from "@passgrant/react-native";

export async function loadForDisplay(notification: unknown, client: PassgrantApproverClient) {
  const push = parsePushPayload(notification);
  return client.fetchApprovalFromPush(push);
}
```

インストールしたパッケージを試すには次の例と通知データをアプリにコピーして Node.js 22 で実行します。通信と時計は模擬実装です。

```sh
mkdir -p examples
cp ../passgrant/sdks/examples/push.mjs examples/
cp ../passgrant/sdks/push-example.json .
node examples/push.mjs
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

管理者が指定した API の URL をアプリに設定し、通信時のリダイレクトを無効にします。通知を開いたら前の記録を画面から消し、`loadForDisplay` を呼びます。通知にはバージョン 1 と `approvalId` だけでも構いません。SDK は通知の `approvalUrl` を使わず、取得した記録の ID を照合します。通知にダイジェスト、確認コード、RP ID、期限があればそれぞれ照合します。

SDK が返すのは保留中でルート委任が失効しておらず、期限が現在の Unix 時刻（秒）より後の記録だけです。[共通の通知例](push-example.json) と [通知仕様](../docs/native-approver-sdk.md#3-push-notification-payload-contract-apns--fcm) も参照してください。

取得した記録の要約、操作内容、確認コードを画面に表示します。取得や照合に失敗した場合は承認ボタンを無効にしてください。本人が内容を確認して操作を選んだ後に、アプリで設定したパスキーを使って決定 API を呼びます。通知の処理中に署名、承認、拒否、失効を実行してはいけません。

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
    "approvalId": "apr_demo_001",
    "approvalUrl": "https://approve.example.com/approve/apr_demo_001",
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
