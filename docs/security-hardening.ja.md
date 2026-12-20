# Passgrant セキュリティ強化・検証ガイド

本書は Passgrant の脅威モデル、Fail-Closed 設計の不変条件、Rust コアの `proptest` および `cargo-fuzz` による検証手順、`passgrant-cli` の OS キーチェーン保護、ならびに署名付きビルドマニフェストと GitHub Artifact Attestation / Sigstore DSSE バンドルの検証仕様を説明します。

---

## 1. 脅威モデルと中核の不変条件

Passgrant は高権限な AI エージェント委任を次の 4 つのセキュリティ境界で防御します。

| 境界 | 想定する脅威 | 導入した防御策 |
| --- | --- | --- |
| 正規化・パーサ (`passgrant-core`) | Rust と JS/Python 間での JCS 解釈差分、不正な ASN.1 DER 署名、切り詰められた WebAuthn 入力、時刻や委任深度の整数オーバーフロー | `#![forbid(unsafe_code)]`、`serde_json` の `float_roundtrip`、厳格な DER 長と非負整数チェック、飽和・検査付き算術演算、`proptest`・`cargo-fuzz`・決定論的コーパス回帰 |
| 委任の単調縮小 (`mandate.rs`) | スコープ昇格、`stepUpScopes` の通常スコープ化、有効期限の延長、深度上限の超過、制約の緩和、パス前方一致のすり抜け | ランダムな親・子組に対する数学的な単調縮小検証。未知のカスタム制約は Fail-Closed で拒否 |
| エージェント秘密鍵 (`passgrant-cli` / `passgrant-core`) | `ps` のコマンドライン引数・標準出力・エラー文からの秘密漏えい、緩いファイル権限、ヒープ上の秘密残留 | `AgentKeyPair`・`PrivateJwk`・`EcdhKeyPair` の `ZeroizeOnDrop`、`Debug` 出力のマスク、標準入力限定の OS キーチェーン連携、`0600` ファイル権限、`--key-storage keychain` の Fail-Closed 拒否 |
| リリースと配備のサプライチェーン (`@passgrant/provenance` / `passgrant-core`) | CDN 改ざん、未署名または偽造されたマニフェスト、未知の署名鍵、別リポジトリのワークフローなりすまし、1 バイトの資産差し替え | ドメイン分離 (`passgrant:manifest:v1:`) 付き Ed25519 / ECDSA P-256 マニフェスト署名と公開鍵ピンニング、GitHub Artifact Attestation の Sigstore DSSE PAE 検証、定数時間 SHA-256 資産照合 |

### `proptest` が実際に検出した不具合

RFC 8785 JCS のべき等性を検証するプロパティテストで、`float_roundtrip` 機能を有効にしていない `serde_json` が極小指数部の IEEE-754 浮動小数点数（例: `3.7623069051959466e-235`）を ECMAScript の `JSON.parse` と 1 ULP 異なる値として読み込む問題を検出しました。そのまま放置すると Rust と TypeScript で JCS 正規化出力が食い違う恐れがありました。`Cargo.toml` で `serde_json = { version = "1.0", features = ["float_roundtrip"] }` を有効にし、この差分を解消しています。

---

## 2. プロパティベーステスト (`proptest`) とファジング (`fuzz/`)

### 2.1 プロパティベーステスト (`crates/passgrant-core/tests/proptest_security.rs`)

安定版 Rust で全プロパティテストを実行できます。

```bash
cargo test -p passgrant-core --test proptest_security
```

各プロパティで数百件のランダム入力を生成し、次の 5 領域を検証します。

1. RFC 8785 JCS 正規化について、オブジェクトのキー順を入れ替えても出力が一致すること、UTF-16 コード単位順（BMP およびサロゲートペアの絵文字を含む）と制御文字エスケープ、`-0.0` の `0` への正規化、`i64`/`u64`/`f64` 境界値の決定性、再パース後のべき等性を検証します。
2. WebAuthn ASN.1 DER / COSE / `authenticatorData` / `clientDataJSON` について、任意のバイト列、切り詰められた DER、冗長な長表現、負の DER 整数、末尾の余剰バイト、`-7` と `-8` 以外の COSE アルゴリズム ID、`UP=0`、`UV=0`、`signCount` の逆行に対してパニックせず `Err` で Fail-Closed になることを検証します。正当な 64 バイト P-256 P1363 署名は `p1363_to_der -> der_to_p1363` で可逆です。
3. Sub-Mandate 単調縮小について、ランダムな親・子の `scopes`、`stepUpScopes`、`depth`、`maxDepth`、`issuedAt`、`expiresAt`、`maxAmount`、`currency`、`maxRequests`、`allowedHosts`、`allowedMethods`、`allowedPaths`、カスタム制約の組み合わせを生成します。親にない権限や緩い制約を含む子は 100% 拒否され、真に縮小した子だけを受理します。
4. DPoP と WYSIWYS `actionDigest` について、HTTP メソッド、URL、本文の 1 ビット、署名の 1 ビット、`summary`、`agentJkt`、`idempotencyKey` のいずれを変更してもダイジェスト一致または DPoP 検証が失敗し、`jti` の再送も Fail-Closed で拒否されます。
5. PRF Vault および ECDH P-256 + AES-256-GCM について、任意の平文で往復復号できる一方、暗号文・IV・PRF 出力の 1 ビット反転や AAD コンテキスト不一致では 100% 復号に失敗します。あわせて `AgentKeyPair`・`PrivateJwk`・`EcdhKeyPair` が `ZeroizeOnDrop` を実装し、`Debug` 出力が秘密値を `[REDACTED]` にマスクすることを検証します。

### 2.2 `cargo-fuzz` ターゲットと決定論的回帰テスト

独立した `fuzz/` クレート（`fuzz/Cargo.toml` はルートワークスペースから分離しており、安定版 Rust ビルドを妨げません）には、`passgrant_core::fuzz_harness` と `fuzz/corpus/` のシードコーパスを用いる 4 本の libFuzzer ターゲットを用意しています。

- `fuzz_jcs`: 任意の UTF-8/JSON とバイト列を RFC 8785 JCS 正規化とべき等性検査に投入します。
- `fuzz_webauthn_verify`: 任意のバイト列を `der_to_p1363`、ES256/EdDSA の `verify_webauthn_assertion`、JSON デシリアライズへ投入します。
- `fuzz_mandate_chain`: 任意のバイト列を `decode_mandate_chain_header`、`verify_mandate_chain`、`verify_sub_mandate_hops`、`assert_monotonic_attenuation` へ投入します。
- `fuzz_dpop_and_prf`: 任意のバイト列を `verify_dpop_proof`、`verify_dpop_signature_only`、`unwrap_secret_with_prf`、`unwrap_secret_from_ecdh_envelope`、`wrap_secret_for_ecdh_recipient` へ投入します。

#### 継続ファジングの実行手順（Nightly Rust + `cargo-fuzz`）

```bash
cargo +nightly install cargo-fuzz
cd fuzz
cargo +nightly fuzz run fuzz_jcs -- -max_total_time=60
cargo +nightly fuzz run fuzz_webauthn_verify -- -max_total_time=60
cargo +nightly fuzz run fuzz_mandate_chain -- -max_total_time=60
cargo +nightly fuzz run fuzz_dpop_and_prf -- -max_total_time=60
```

#### 決定論的コーパスおよび変異回帰テスト（安定版 Rust / CI）

CI では毎回、全シードコーパスに加えて 10,000 件以上の決定論的な擬似乱数変異入力を安定版 Rust で実行します。

```bash
cargo test -p passgrant-core --test fuzz_regression
```

---

## 3. `passgrant-cli` の OS キーチェーン保護

`passgrant-cli` は秘密鍵の保管先を `KeyStorage` トレイト（`crates/passgrant-cli/src/key_storage.rs`）で抽象化しています。`#![forbid(unsafe_code)]` を維持し、ネイティブ C ライブラリ依存を持たないため、Linux・musl・macOS で安定してビルドできます。

### 3.1 保管モード (`--key-storage`)

| モード | 動作 |
| --- | --- |
| `auto`（既定） | 出力先が `keychain:<service>/<account>` または `keygen` で `--out` 省略時に OS キーチェーンを使用します。キーリング未起動のヘッドレス環境では `$PASSGRANT_KEY_DIR`（未設定時は `$XDG_CONFIG_HOME/passgrant/keys` または `$HOME/.config/passgrant/keys`）配下の `0600` ファイルへ自動でフォールバックし、選択された保管モードを標準エラー出力へ明示します。明示的なファイルパス（`--out /path/to/agent.jwk`）には `0600` ファイルを書き出します。 |
| `keychain` | OS キーチェーン（macOS Keychain または Linux Secret Service）を必須とします。利用できない場合はエラーで終了し、平文ファイルへは書き出しません（Fail-Closed）。 |
| `file` | `0600` ファイル保管だけを使用し、`keychain:` 参照を拒否します。 |

### 3.2 OS バックエンドと秘密の保護

- macOS (`macos-keychain`) では `/usr/bin/security -i`（対話型標準入力モード）を使い、base64url 符号化済みペイロード（`pgjwk1:<base64url>`）を標準入力経由で渡します。秘密鍵バイトはプロセス引数（`ps`）に現れません。
- Linux (`linux-secret-service`) では `DBUS_SESSION_BUS_ADDRESS` と `secret-tool`（libsecret / Secret Service）が到達可能な場合に限り、秘密鍵を標準入力だけで受け渡します。
- ゼロ化とマスクの観点では、読み込んだ秘密 JWK 文字列および構造体はすべて `Zeroizing` / `ZeroizeOnDrop` で管理し、パース失敗時のエラー文字列からも秘密値（`d`）を伏せます。キーチェーン参照の `<service>` と `<account>` は `[A-Za-z0-9._-@:]` のみを許可し、ディレクトリトラバーサル（`..`）を拒否します。

### 3.3 CLI の利用例

鍵を扱う全サブコマンド（`keygen`、`jkt`、`attenuate`、`dpop-sign`、`request`、`prf-unwrap`）で、ファイルパスと `keychain:<service>/<account>` の両方を利用できます。

```bash
# OS キーチェーンへ Ed25519 秘密鍵を保存（利用不可なら Fail-Closed で終了）
passgrant keygen --alg ed25519 --key-storage keychain --out keychain:passgrant/prod-agent --public-out agent.pub.jwk

# ヘッドレス Linux サーバーでも安全に 0600 フォールバックする auto モード
passgrant keygen --alg ed25519 --key-storage auto --out keychain:passgrant/server-agent --public-out server.pub.jwk

# 秘密鍵を露出せずキーチェーンから JWK thumbprint を計算
passgrant jkt keychain:passgrant/prod-agent --key-storage keychain

# キーチェーン上の親鍵で Sub-Mandate をオフライン発行
passgrant attenuate \
  --parent-key keychain:passgrant/prod-agent \
  --key-storage auto \
  --chain root-chain.json \
  --child-public-jwk child.pub.jwk \
  --scope deployments:read \
  --expires-at 1800000000 \
  --out sub-chain.json

# キーチェーン上の鍵で DPoP 署名または Step-Up 対応 HTTP リクエストを実行
passgrant dpop-sign --key keychain:passgrant/prod-agent --method POST --url https://api.example/v1/deploy --body '{}'
passgrant request https://api.example/v1/deploy --key keychain:passgrant/prod-agent --chain sub-chain.json --method POST --body '{}'
```

---

## 4. 署名付きビルドマニフェストと GitHub Attestation 検証

`crates/passgrant-core`（Rust）と `@passgrant/provenance`（TypeScript、外部ランタイム依存 0）の両方で、バイト単位に互換なオフライン Fail-Closed 検証を実装しています。

1. 署名付きビルドマニフェスト (`SignedReleaseManifest`)
2. GitHub Artifact Attestation / Sigstore DSSE バンドル (`SigstoreAttestationBundle`)

### 4.1 署名付きマニフェストの仕様

署名対象バイト列はドメイン分離と RFC 8785 JCS 正規化で決定論的に構成します。

```text
signing_input = UTF8("passgrant:manifest:v1:" || JCS(manifest))
manifest_digest = lowercase_hex(SHA256(signing_input))
```

```json
{
  "v": 1,
  "manifest": {
    "v": 1,
    "repository": "kandotrun/passgrant",
    "commitSha": "0123456789abcdef0123456789abcdef01234567",
    "tag": "v0.1.0",
    "builtAt": "2026-12-21T00:00:00Z",
    "assets": [
      {
        "path": "/assets/approver.js",
        "sha256": "59fba2dacab7a91de8ccd2a603091d9da6886f32091b65356ef21dca40b4844a",
        "bytes": 32,
        "contentType": "application/javascript"
      }
    ]
  },
  "signature": {
    "alg": "Ed25519",
    "keyId": "<RFC 7638 JWK thumbprint または明示的なピンニング keyId>",
    "signature": "<unpadded base64url 形式の Ed25519 または ES256 署名>"
  }
}
```

検証では次の条件をすべて Fail-Closed で検査します。

- `pinnedKeys` が 1 件以上指定されていること（`empty_pinned_keys`）。
- `signature.keyId` がピンニング済み公開鍵の `keyId` と定数時間で一致すること（`unknown_signing_key`）。
- 署名アルゴリズムと公開鍵種別が一致すること（`Ed25519` は `OKP/Ed25519`、`ES256` は `EC/P-256`、`algorithm_mismatch`）。
- 任意指定の `expectedRepository`、`expectedTag`、`expectedCommitSha` が一致すること。
- `signing_input` に対する暗号署名が正当であること（`ES256` は 64 バイト IEEE P1363 と ASN.1 DER の両方に対応）。

### 4.2 GitHub Artifact Attestation / Sigstore DSSE 検証

DSSE v1 仕様の Pre-Authentication Encoding（PAE）を計算して検証します。

```text
PAE(payloadType, payload) = "DSSEv1 " || len(payloadType) || " " || payloadType || " " || len(payload) || " " || payload
```

検証では次の条件をすべて Fail-Closed で検査します。

- `dsseEnvelope.payloadType` が `application/vnd.in-toto+json` であり、`signatures` が空でないこと。
- `pinnedKeys` の公開鍵により DSSE PAE の暗号署名（Ed25519 または ES256 raw/DER）が成立すること。
- ペイロードの `_type` が `https://in-toto.io/Statement/v1` であり、`predicateType` が期待値（既定 `https://slsa.dev/provenance/v1`）と一致すること。
- `subject` 配列に期待する `digest.sha256`（および任意指定の成果物名）が定数時間で一致するエントリがあること。
- `predicate.buildDefinition.externalParameters.workflow.repository` を `owner/repo` へ正規化した値が期待リポジトリと一致すること。任意指定のワークフローパス、Git ref、ビルダー ID も一致すること。

### 4.3 検証コードと CLI の実行例

#### CLI (`passgrant verify-manifest`)

```bash
passgrant verify-manifest \
  --manifest passgrant-manifest.signed.json \
  --origin https://approve.passgrant.example \
  --pinned-key release-signer.pub.jwk \
  --attestation attestation.sigstore.json \
  --expected-repo kandotrun/passgrant \
  --expected-workflow .github/workflows/release.yml \
  --expected-ref refs/tags/v0.1.0
```

#### TypeScript (`@passgrant/provenance`)

```ts
import {
  verifyGitHubAttestationBundle,
  verifySignedLiveDeploymentProvenance,
} from "@passgrant/provenance";

await verifySignedLiveDeploymentProvenance({
  liveOrigin: "https://approve.passgrant.example",
  signedManifest,
  pinnedKeys: [{ publicKeyJwk: pinnedReleaseKey }],
  expectedRepository: "kandotrun/passgrant",
});

await verifyGitHubAttestationBundle({
  bundle: attestationBundle,
  pinnedKeys: [{ publicKeyJwk: pinnedReleaseKey }],
  expectedSubjectSha256: manifestFileSha256,
  expectedRepository: "kandotrun/passgrant",
  expectedWorkflowPath: ".github/workflows/release.yml",
});
```

#### Rust (`passgrant-core`)

```rust
use passgrant_core::{
    verify_github_attestation_bundle, verify_signed_release_manifest,
    PinnedPublicKey, VerifyGitHubAttestationParams, VerifySignedManifestParams,
};

let verified = verify_signed_release_manifest(&VerifySignedManifestParams {
    signed: &signed_manifest,
    pinned_keys: &[PinnedPublicKey {
        key_id: None,
        public_key_jwk: pinned_pub_jwk.clone(),
    }],
    expected_repository: Some("kandotrun/passgrant"),
    expected_tag: Some("v0.1.0"),
    expected_commit_sha: None,
})?;
```

---

## 5. CI セキュリティゲート (`.github/workflows/security-ci.yml`)

すべてのプルリクエストおよび `main` への push で、専用のセキュリティワークフローが次の項目を実行します。

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`（単体テスト、準拠テストベクタ、`proptest`、10,000 件以上の決定論的ファズ回帰、CLI キーチェーンとフォールバック、署名付きマニフェストおよび DSSE テスト）
- `cargo check -p passgrant-wasm --target wasm32-unknown-unknown`
- `passgrant-core` と `passgrant-cli` の `#![forbid(unsafe_code)]` 静的チェック
- `cargo audit` による依存クレートの脆弱性検査
- `@passgrant/provenance` のビルド、外部依存ゼロ検査、Vitest セキュリティテスト
- ヘッドレス環境での CLI キーチェーン Fail-Closed スモークテストと 3 言語相互運用テスト（`npm run test:interop`）
