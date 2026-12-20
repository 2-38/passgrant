# Passgrant Security Hardening & Verification Guide

This document defines the threat model, Fail-Closed security invariants, property-based testing (`proptest`) and fuzzing harnesses (`cargo-fuzz`), OS keychain key storage for `passgrant-cli`, and offline cryptographic verification for signed build manifests and GitHub Artifact Attestation / Sigstore DSSE bundles.

---

## 1. Threat Model & Core Invariants

Passgrant protects high-privilege AI agent delegation across four security boundaries:

| Boundary | Threat | Hardened Control |
| --- | --- | --- |
| **Canonicalization & Parsing (`passgrant-core`)** | Differential JCS parsing between Rust and JS/Python, malformed ASN.1 DER signatures, truncated WebAuthn payloads, integer overflows in timestamps or mandate depth | `#![forbid(unsafe_code)]`, `serde_json` `float_roundtrip`, strict DER length and positive-integer checks, checked/saturating arithmetic, `proptest` + `cargo-fuzz` + deterministic corpus regression |
| **Delegation Attenuation (`mandate.rs`)** | Scope escalation, promoting `stepUpScopes` to normal scopes, expiry extension, depth overflow, constraint relaxation, path-prefix bypass | Mathematical monotonic attenuation verified over randomized parent/child pairs; Fail-Closed on unknown custom constraints |
| **Agent Key Material (`passgrant-cli` & `passgrant-core`)** | Secret leakage via `ps` argv, stdout/stderr error messages, world-readable files, or heap residue | `ZeroizeOnDrop` on `AgentKeyPair`, `PrivateJwk`, and `EcdhKeyPair`; redacted `Debug` output; stdin-only OS keychain transport; `0600` file permissions; Fail-Closed `--key-storage keychain` |
| **Release & Deployment Supply Chain (`@passgrant/provenance`, `passgrant-core`)** | Compromised CDN, unsigned or forged build manifest, rogue signing key, cross-repository workflow spoofing, 1-byte asset substitution | Domain-separated (`passgrant:manifest:v1:`) Ed25519 / ECDSA P-256 manifest signatures with pinned keys, Sigstore DSSE PAE verification of GitHub Artifact Attestations, constant-time SHA-256 asset checks |

### Real Defect Caught by `proptest`

During property-based testing of RFC 8785 JCS idempotency, `proptest` found that `serde_json` without the `float_roundtrip` feature parsed extreme negative-exponent IEEE-754 numbers (such as `3.7623069051959466e-235`) 1 ULP differently from ECMAScript `JSON.parse`, which could cause JCS canonical output divergence between Rust and TypeScript. Enabling `serde_json = { version = "1.0", features = ["float_roundtrip"] }` eliminated this discrepancy completely.

---

## 2. Property-Based Testing (`proptest`) & Fuzzing (`fuzz/`)

### 2.1 Property-Based Tests (`crates/passgrant-core/tests/proptest_security.rs`)

Run the full property suite on stable Rust:

```bash
cargo test -p passgrant-core --test proptest_security
```

Verified properties across hundreds of randomized cases per property:

1. **RFC 8785 JCS Canonicalization**: Key-order shuffle invariance, UTF-16 code unit ordering (BMP and astral-plane surrogate pairs), control-character escaping, `-0.0` normalization to `0`, boundary `i64`/`u64`/`f64` determinism, and idempotency (`parse -> canonicalize -> parse -> canonicalize`).
2. **WebAuthn ASN.1 DER / COSE / `authenticatorData` / `clientDataJSON`**: Zero panics and Fail-Closed `Err` on arbitrary bytes, truncated DER, non-canonical lengths, negative DER integers, trailing bytes, unsupported COSE algorithm IDs (anything other than `-7` or `-8`), `UP=0`, `UV=0`, and `signCount` regression. Lossless round-trip for valid 64-byte P-256 P1363 signatures through `p1363_to_der -> der_to_p1363`.
3. **Sub-Mandate Monotonic Attenuation**: Randomized parent and child scopes, `stepUpScopes`, `depth`, `maxDepth`, `issuedAt`, `expiresAt`, `maxAmount`, `currency`, `maxRequests`, `allowedHosts`, `allowedMethods`, `allowedPaths`, and custom constraints. Any privilege or constraint escalation is rejected 100% of the time; strictly attenuated children are accepted 100% of the time.
4. **DPoP & WYSIWYS `actionDigest`**: Any 1-bit flip or field mutation in HTTP method, URL, body bytes, signature bytes, `summary`, `agentJkt`, or `idempotencyKey` breaks digest equality or fails DPoP verification, and `jti` replay fails closed.
5. **PRF Vault & ECDH P-256 + AES-256-GCM**: Random plaintext round-trip, 100% decryption failure on 1-bit ciphertext/IV/PRF tampering or AAD context mismatch, and compile-time `ZeroizeOnDrop` plus `[REDACTED]` `Debug` verification for `AgentKeyPair`, `PrivateJwk`, and `EcdhKeyPair`.

### 2.2 `cargo-fuzz` Targets & Deterministic Regression Suite

The standalone `fuzz/` crate (`fuzz/Cargo.toml`, excluded from the root workspace so stable Rust builds remain unaffected) provides four libFuzzer targets backed by `passgrant_core::fuzz_harness` and curated seed corpora in `fuzz/corpus/`:

- `fuzz_jcs`: Arbitrary UTF-8/JSON and binary strings through RFC 8785 JCS canonicalization and idempotency assertions.
- `fuzz_webauthn_verify`: Arbitrary bytes through `der_to_p1363`, ES256/EdDSA `verify_webauthn_assertion`, and JSON assertion deserialization.
- `fuzz_mandate_chain`: Arbitrary bytes through `decode_mandate_chain_header`, `verify_mandate_chain`, `verify_sub_mandate_hops`, and `assert_monotonic_attenuation`.
- `fuzz_dpop_and_prf`: Arbitrary bytes through `verify_dpop_proof`, `verify_dpop_signature_only`, `unwrap_secret_with_prf`, `unwrap_secret_from_ecdh_envelope`, and `wrap_secret_for_ecdh_recipient`.

#### Running Continuous Fuzzing (Nightly Rust + `cargo-fuzz`)

```bash
cargo +nightly install cargo-fuzz
cd fuzz
cargo +nightly fuzz run fuzz_jcs -- -max_total_time=60
cargo +nightly fuzz run fuzz_webauthn_verify -- -max_total_time=60
cargo +nightly fuzz run fuzz_mandate_chain -- -max_total_time=60
cargo +nightly fuzz run fuzz_dpop_and_prf -- -max_total_time=60
```

#### Running Deterministic Corpus & Mutation Regression (Stable Rust / CI)

Every CI run executes all seed corpus artifacts plus 10,000+ deterministic PRNG-mutated edge cases on stable Rust:

```bash
cargo test -p passgrant-core --test fuzz_regression
```

---

## 3. `passgrant-cli` OS Keychain Protection

`passgrant-cli` abstracts private key storage behind the `KeyStorage` trait (`crates/passgrant-cli/src/key_storage.rs`) with `#![forbid(unsafe_code)]` and zero native C library dependencies, enabling clean builds on Linux, musl, and macOS.

### 3.1 Storage Modes (`--key-storage`)

| Mode | Behavior |
| --- | --- |
| `auto` (default) | Uses OS keychain when targeting `keychain:<service>/<account>` (or when `--out` is omitted in `keygen`). On headless servers where no keyring session is active, automatically falls back to a `0600` file under `$PASSGRANT_KEY_DIR` (or `$XDG_CONFIG_HOME/passgrant/keys`, `$HOME/.config/passgrant/keys`) and prints the active storage mode to `stderr`. Explicit file paths (`--out /path/to/agent.jwk`) write `0600` files directly. |
| `keychain` | Strictly requires the OS keychain backend (`macOS Keychain` or `Linux Secret Service`). If the keyring is unavailable, exits Fail-Closed with an error and **never** writes a plaintext file. |
| `file` | Uses `0600` filesystem storage only and rejects `keychain:` references. |

### 3.2 Platform Backends & Secret Handling

- **macOS (`macos-keychain`)**: Uses `/usr/bin/security -i` (interactive stdin) with base64url-encoded JWK payloads (`pgjwk1:<base64url>`). Private key bytes never appear in process `argv` (`ps`).
- **Linux (`linux-secret-service`)**: Uses `secret-tool` (libsecret / D-Bus Secret Service) when `DBUS_SESSION_BUS_ADDRESS` and the keyring daemon are reachable, piping secret bytes exclusively via `stdin`.
- **Zeroization & Redaction**: All loaded private JWK strings and structs are wrapped in `Zeroizing` / `ZeroizeOnDrop`. Parse errors are redacted so secret bytes (`d`) never appear in `stdout`, `stderr`, or logs. Keychain URI components (`<service>` and `<account>`) allow only `[A-Za-z0-9._-@:]` and reject path traversal (`..`).

### 3.3 CLI Usage Examples

Every key-bearing subcommand (`keygen`, `jkt`, `attenuate`, `dpop-sign`, `request`, `prf-unwrap`) accepts both filesystem paths and `keychain:<service>/<account>` references:

```bash
# Store a new Ed25519 agent key strictly in the OS keychain (Fail-Closed if unavailable)
passgrant keygen --alg ed25519 --key-storage keychain --out keychain:passgrant/prod-agent --public-out agent.pub.jwk

# Store with automatic 0600 fallback on headless Linux servers
passgrant keygen --alg ed25519 --key-storage auto --out keychain:passgrant/server-agent --public-out server.pub.jwk

# Compute JWK thumbprint from keychain without exposing private key bytes
passgrant jkt keychain:passgrant/prod-agent --key-storage keychain

# Issue an offline attenuated Sub-Mandate using a parent key in the keychain
passgrant attenuate \
  --parent-key keychain:passgrant/prod-agent \
  --key-storage auto \
  --chain root-chain.json \
  --child-public-jwk child.pub.jwk \
  --scope deployments:read \
  --expires-at 1800000000 \
  --out sub-chain.json

# Sign a DPoP proof or execute an authenticated Step-Up HTTP request
passgrant dpop-sign --key keychain:passgrant/prod-agent --method POST --url https://api.example/v1/deploy --body '{}'
passgrant request https://api.example/v1/deploy --key keychain:passgrant/prod-agent --chain sub-chain.json --method POST --body '{}'
```

---

## 4. Signed Build Manifests & GitHub Attestation Verification

Both `crates/passgrant-core` (Rust) and `@passgrant/provenance` (TypeScript, zero external runtime dependencies) implement byte-for-byte compatible offline Fail-Closed verification for:

1. **Signed Release Build Manifests (`SignedReleaseManifest`)**
2. **GitHub Artifact Attestation / Sigstore DSSE Bundles (`SigstoreAttestationBundle`)**

### 4.1 Signed Manifest Wire Format

Signing input uses domain separation and RFC 8785 JCS canonicalization:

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
    "keyId": "<RFC 7638 JWK thumbprint or explicit pinned keyId>",
    "signature": "<unpadded base64url Ed25519 or ES256 signature>"
  }
}
```

Verification enforces (Fail-Closed):

- Non-empty `pinnedKeys` allowlist (`empty_pinned_keys`).
- Constant-time `signature.keyId` match against pinned keys (`unknown_signing_key`).
- Strict algorithm-to-key-type binding (`Ed25519` with `OKP/Ed25519`, `ES256` with `EC/P-256`; `algorithm_mismatch`).
- Optional policy pinning for `expectedRepository`, `expectedTag`, and `expectedCommitSha`.
- Cryptographic signature verification (supporting both 64-byte IEEE P1363 and ASN.1 DER for `ES256`).

### 4.2 GitHub Artifact Attestation / Sigstore DSSE Verification

Verification computes standard DSSE v1 Pre-Authentication Encoding (PAE):

```text
PAE(payloadType, payload) = "DSSEv1 " || len(payloadType) || " " || payloadType || " " || len(payload) || " " || payload
```

Verification enforces (Fail-Closed):

- `dsseEnvelope.payloadType == "application/vnd.in-toto+json"` and non-empty `signatures`.
- Cryptographic verification of the DSSE PAE signature against `pinnedKeys` (Ed25519 or ES256 raw/DER).
- `statement._type == "https://in-toto.io/Statement/v1"` and `predicateType` match (default `https://slsa.dev/provenance/v1`).
- Constant-time match of subject `digest.sha256` (and optional subject name).
- Repository identity match (`predicate.buildDefinition.externalParameters.workflow.repository`, normalized to `owner/repo`) plus optional workflow path, Git ref, and builder ID pinning.

### 4.3 Verification Examples (CLI, TypeScript, Rust)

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

## 5. CI Security Gates (`.github/workflows/security-ci.yml`)

Every pull request and push to `main` executes the dedicated security workflow:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace` (unit tests, conformance vectors, `proptest` properties, 10,000+ deterministic fuzz regressions, CLI keychain/fallback tests, signed manifest & DSSE tests)
- `cargo check -p passgrant-wasm --target wasm32-unknown-unknown`
- `#![forbid(unsafe_code)]` static guard across `passgrant-core` and `passgrant-cli`
- `cargo audit` dependency advisory check
- `@passgrant/provenance` TypeScript build, zero-dependency verification, and Vitest security tests
- Headless CLI Fail-Closed keychain smoke tests and 3-way Rust <-> TypeScript <-> Python interop verification (`npm run test:interop`)
