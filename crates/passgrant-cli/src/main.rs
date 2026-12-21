#![forbid(unsafe_code)]

mod key_storage;
mod preview;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use key_storage::{write_secret_file, KeyManager, KeyStorageMode};
use passgrant_core::{
    base64url_decode, compute_action_digest, compute_body_hash, compute_jwk_thumbprint,
    create_dpop_proof, derive_verification_code, encode_mandate_chain_header, issue_sub_mandate,
    random_id, sha256_hex, unwrap_secret_from_ecdh_envelope, unwrap_secret_with_prf,
    verify_conformance_vectors_str, verify_dpop_proof, verify_dpop_signature_only,
    verify_github_attestation_bundle, verify_mandate_chain, verify_manifest_assets,
    verify_signed_release_manifest, verify_sub_mandate_hops, wrap_secret_for_ecdh_recipient,
    wrap_secret_with_prf, ActionDigestInput, ActionSummary, AgentKeyAlgorithm, AgentKeyPair,
    ApprovalRequiredPayload, CreateDpopParams, CredentialStore, EcdhKeyPair, EcdhWrappedEnvelope,
    IssueSubMandateParams, MandateChain, MandateConstraints, MandateEnvelope, MemoryStore,
    PassgrantError, PinnedPublicKey, PrfWrappedBlob, PublicJwk, ReleaseBuildManifest,
    RevocationStore, SignedReleaseManifest, SigstoreAttestationBundle, StoredCredential,
    VerifyDpopParams, VerifyGitHubAttestationParams, VerifyMandateChainParams,
    VerifySignedManifestParams, DEFAULT_DPOP_CLOCK_SKEW_SECONDS, DEFAULT_DPOP_MAX_AGE_SECONDS,
};
use serde::Deserialize;
use serde_json::json;
use url::Url;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "passgrant",
    version,
    about = "Standalone native CLI for the Passgrant protocol (Rust normative core)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyAlgArg {
    Ed25519,
    Es256,
    #[value(name = "ecdh-p256")]
    EcdhP256,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new keypair; stores private key in OS keychain or 0600 file and prints only the JWK Thumbprint
    Keygen {
        /// Key algorithm: ed25519 (default), es256, or ecdh-p256
        #[arg(long, value_enum, default_value_t = KeyAlgArg::Ed25519)]
        alg: KeyAlgArg,
        /// Private key storage backend: auto (keychain with 0600 fallback), keychain (fail-closed), or file (0600)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
        /// Output file path or keychain reference ('keychain:<service>/<account>')
        #[arg(long, short = 'o')]
        out: Option<String>,
        /// Optional output path for the public JWK JSON (or raw P-256 JSON for ecdh-p256)
        #[arg(long)]
        public_out: Option<PathBuf>,
        /// Overwrite existing output file or keychain item
        #[arg(long)]
        force: bool,
    },
    /// Compute RFC 7638 SHA-256 JWK Thumbprint (jkt) from a JWK file or keychain reference
    Jkt {
        /// Path to public/private JWK JSON file, or 'keychain:<service>/<account>'
        jwk_path: String,
        /// Key storage mode when resolving the reference (auto, keychain, or file)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
    },
    /// Issue an offline attenuated Sub-Mandate signed by the parent agent key
    Attenuate {
        /// Parent agent private JWK file path or 'keychain:<service>/<account>'
        #[arg(long)]
        parent_key: String,
        /// Key storage mode when loading --parent-key (auto, keychain, or file)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
        /// Parent MandateChain JSON file
        #[arg(long)]
        chain: PathBuf,
        /// Child agent public JWK JSON file
        #[arg(long)]
        child_public_jwk: PathBuf,
        /// Allowed scope (repeatable)
        #[arg(long = "scope")]
        scopes: Vec<String>,
        /// Allowed step-up scope (repeatable)
        #[arg(long = "step-up-scope")]
        step_up_scopes: Vec<String>,
        /// Optional constraints JSON string or @filepath
        #[arg(long)]
        constraints: Option<String>,
        /// Optional maxDepth (must be <= parent maxDepth)
        #[arg(long)]
        max_depth: Option<u32>,
        /// Optional explicit Sub-Mandate ID
        #[arg(long)]
        mandate_id: Option<String>,
        /// Optional Unix timestamp for issuedAt (defaults to current time)
        #[arg(long)]
        issued_at: Option<i64>,
        /// Unix timestamp expiry (must be <= parent expiresAt)
        #[arg(long)]
        expires_at: i64,
        /// Optional output path for resulting MandateChain JSON (defaults to stdout)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Create a sender-constrained DPoP proof
    DpopSign {
        /// Agent private JWK file path or 'keychain:<service>/<account>'
        #[arg(long)]
        key: String,
        /// Key storage mode when loading --key (auto, keychain, or file)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
        /// HTTP method (e.g. GET, POST)
        #[arg(long, default_value = "GET")]
        method: String,
        /// Request URL
        #[arg(long)]
        url: String,
        /// Request body string
        #[arg(long)]
        body: Option<String>,
        /// Request body file path
        #[arg(long)]
        body_file: Option<PathBuf>,
        /// Optional Unix timestamp for iat (defaults to current time)
        #[arg(long)]
        iat: Option<i64>,
        /// Optional explicit jti
        #[arg(long)]
        jti: Option<String>,
        /// Print full JSON { proof, payload } instead of raw proof string
        #[arg(long)]
        json: bool,
    },
    /// Verify a DPoP proof signature and claims
    VerifyDpop {
        /// Compact DPoP proof string
        #[arg(long)]
        proof: String,
        /// Public JWK JSON file
        #[arg(long)]
        public_jwk: PathBuf,
        /// Expected HTTP method (required unless --signature-only)
        #[arg(long)]
        method: Option<String>,
        /// Expected request URL (required unless --signature-only)
        #[arg(long)]
        url: Option<String>,
        /// Expected request body string
        #[arg(long)]
        body: Option<String>,
        /// Expected request body file
        #[arg(long)]
        body_file: Option<PathBuf>,
        /// Override current Unix timestamp
        #[arg(long)]
        now: Option<i64>,
        /// Only verify cryptographic signature without freshness/URL/body checks
        #[arg(long)]
        signature_only: bool,
    },
    /// Estimate one operation offline using a full signed chain (never grants access)
    Preview(preview::Args),
    /// Verify a Mandate Chain (Root WebAuthn + Sub-Mandates + Monotonic Attenuation + Kill Switch)
    VerifyChain {
        /// Path to MandateChain JSON file
        #[arg(long)]
        chain: PathBuf,
        /// Expected RP ID
        #[arg(long)]
        rp_id: String,
        /// Allowed WebAuthn origin (repeatable)
        #[arg(long = "origin")]
        origins: Vec<String>,
        /// Path to JSON file containing StoredCredential or Vec<StoredCredential>
        #[arg(long)]
        credentials: Option<PathBuf>,
        /// Revoked mandate IDs to enforce O(1) Kill Switch (repeatable)
        #[arg(long = "revoked")]
        revoked: Vec<String>,
        /// Override current Unix timestamp
        #[arg(long)]
        now: Option<i64>,
        /// Verify Sub-Mandate attenuation and agent signatures only (skip Root WebAuthn credential lookup)
        #[arg(long)]
        sub_mandates_only: bool,
    },
    /// Compute and optionally verify WYSIWYS Step-Up actionDigest and verificationCode
    VerifyAction {
        /// Path to ActionDigestInput JSON file
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long)]
        rp_id: Option<String>,
        #[arg(long)]
        method: Option<String>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        body: Option<String>,
        #[arg(long)]
        body_hash: Option<String>,
        /// JSON string for ActionSummary
        #[arg(long)]
        summary: Option<String>,
        #[arg(long)]
        agent_jkt: Option<String>,
        #[arg(long)]
        root_mandate_id: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Optional expected actionDigest to assert equality (fails closed on mismatch)
        #[arg(long)]
        expected_digest: Option<String>,
        /// Optional expected verificationCode to assert equality (fails closed on mismatch)
        #[arg(long)]
        expected_code: Option<String>,
    },
    /// Verify all deterministic cross-language vectors in conformance/vectors.json
    VerifyVectors {
        /// Path to vectors.json
        path: PathBuf,
    },
    /// Wrap a secret using WebAuthn PRF (HKDF-SHA256+AES-256-GCM) or ECDH P-256 (@passgrant/prf-vault compatible)
    PrfWrap {
        /// Base64url-encoded 32+ byte WebAuthn PRF output
        #[arg(long)]
        prf_b64url: Option<String>,
        /// Hex-encoded 32+ byte WebAuthn PRF output
        #[arg(long)]
        prf_hex: Option<String>,
        /// Recipient raw base64url 65-byte P-256 public key (enables ECDH-P256 mode)
        #[arg(long)]
        recipient_pub: Option<String>,
        /// Context / AAD string bound to encryption
        #[arg(long)]
        context: String,
        /// Plaintext secret string
        #[arg(long)]
        secret: Option<String>,
        /// Path to file containing plaintext secret bytes
        #[arg(long)]
        secret_file: Option<PathBuf>,
        /// Optional base64url 32-byte salt (PRF mode only)
        #[arg(long)]
        salt_b64url: Option<String>,
        /// Optional base64url 12-byte IV (PRF mode only)
        #[arg(long)]
        iv_b64url: Option<String>,
        /// Optional output path for wrapped JSON blob (defaults to stdout)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Unwrap a PRF or ECDH P-256 wrapped secret (@passgrant/prf-vault compatible)
    PrfUnwrap {
        /// Path to wrapped JSON blob/envelope file
        #[arg(long)]
        blob: PathBuf,
        /// Base64url-encoded WebAuthn PRF output
        #[arg(long)]
        prf_b64url: Option<String>,
        /// Hex-encoded WebAuthn PRF output
        #[arg(long)]
        prf_hex: Option<String>,
        /// Recipient P-256 private JWK file path or 'keychain:<service>/<account>' (enables ECDH-P256 mode)
        #[arg(long)]
        recipient_key: Option<String>,
        /// Key storage mode when loading --recipient-key (auto, keychain, or file)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
        /// Expected AAD context label (fails closed on mismatch)
        #[arg(long)]
        expected_context: Option<String>,
        /// Optional output path for unwrapped secret bytes (written 0600 on Unix)
        #[arg(long, short = 'o')]
        out: Option<PathBuf>,
    },
    /// Send a Mandate + DPoP signed HTTP request with automatic HTTP 428 Step-Up polling & Approval-Proof replay
    Request {
        /// Target URL
        url: String,
        /// Leaf agent private JWK file path or 'keychain:<service>/<account>'
        #[arg(long)]
        key: String,
        /// Key storage mode when loading --key (auto, keychain, or file)
        #[arg(long, value_enum, default_value_t = KeyStorageMode::Auto)]
        key_storage: KeyStorageMode,
        /// MandateChain JSON file
        #[arg(long)]
        chain: PathBuf,
        /// HTTP method
        #[arg(long, default_value = "GET")]
        method: String,
        /// Additional HTTP header in 'Name: Value' format (repeatable)
        #[arg(long = "header", short = 'H')]
        headers: Vec<String>,
        /// Request body string
        #[arg(long)]
        body: Option<String>,
        /// Request body file path
        #[arg(long)]
        body_file: Option<PathBuf>,
        /// Content-Type header when body is provided
        #[arg(long, default_value = "application/json")]
        content_type: String,
        /// Override the Idempotency-Key header (a key is generated if neither is set)
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Do not wait on HTTP 428; print 428 response and exit
        #[arg(long)]
        no_wait: bool,
        /// Maximum seconds to wait for human Step-Up approval
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Fail-Closed verification of a ReleaseBuildManifest (or SignedReleaseManifest + DSSE attestation) against a live HTTPS origin or local directory
    VerifyManifest {
        /// Path to passgrant-manifest.json (either plain ReleaseBuildManifest or SignedReleaseManifest)
        #[arg(long)]
        manifest: PathBuf,
        /// Live deployment origin (HTTPS required unless --allow-http-localhost is set)
        #[arg(long)]
        origin: Option<String>,
        /// Local build directory containing the deployed asset files
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Allow http://localhost or http://127.0.0.1 for local testing
        #[arg(long)]
        allow_http_localhost: bool,
        /// Pinned public JWK JSON file(s) for offline cryptographic signature / DSSE attestation verification (repeatable)
        #[arg(long = "pinned-key")]
        pinned_keys: Vec<PathBuf>,
        /// Optional Sigstore / GitHub Artifact Attestation DSSE bundle JSON covering the manifest file
        #[arg(long)]
        attestation: Option<PathBuf>,
        /// Expected GitHub repository ('owner/repo') enforced fail-closed
        #[arg(long)]
        expected_repo: Option<String>,
        /// Expected GitHub Actions workflow path (e.g. '.github/workflows/release.yml') for attestation verification
        #[arg(long)]
        expected_workflow: Option<String>,
        /// Expected Git ref (e.g. 'refs/tags/v0.1.0') for attestation verification
        #[arg(long)]
        expected_ref: Option<String>,
    },
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_public_jwk(path: &Path) -> Result<PublicJwk, String> {
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?,
    );
    serde_json::from_str(&raw).map_err(|e| format!("Invalid public JWK JSON: {e}"))
}

fn read_body_opt(
    body: Option<String>,
    body_file: Option<PathBuf>,
) -> Result<Option<Vec<u8>>, String> {
    if let Some(p) = body_file {
        let bytes =
            fs::read(&p).map_err(|e| format!("Failed to read body file '{}': {e}", p.display()))?;
        return Ok(Some(bytes));
    }
    Ok(body.map(String::into_bytes))
}

fn parse_prf_bytes(
    prf_b64url: Option<String>,
    prf_hex: Option<String>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(b64) = prf_b64url {
        let bytes = base64url_decode(&b64).map_err(|e| e.to_string())?;
        return Ok(Zeroizing::new(bytes));
    }
    if let Some(h) = prf_hex {
        let bytes = hex::decode(h.trim()).map_err(|e| format!("Invalid --prf-hex: {e}"))?;
        return Ok(Zeroizing::new(bytes));
    }
    Err("Provide either --prf-b64url or --prf-hex".to_string())
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CredentialsFile {
    Many(Vec<StoredCredential>),
    One(Box<StoredCredential>),
}

#[derive(Deserialize)]
struct ApprovalStatusResponse {
    status: String,
    #[serde(rename = "approvalProof")]
    approval_proof: Option<String>,
}

fn signed_http_origin(raw: &str) -> Option<url::Origin> {
    let (_, rest) = raw.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty()
        || authority.contains('@')
        || raw.contains(|c: char| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let url = Url::parse(raw).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin())
}

enum IdempotencyEcho {
    Missing,
    Value(String),
    Invalid,
}

fn prepare_signed_http(
    agent: &ureq::Agent,
    key_pair: &AgentKeyPair,
    chain_header: &str,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(String, String)],
) -> Result<ureq::Request, String> {
    let (dpop, _) = create_dpop_proof(CreateDpopParams {
        key_pair,
        method,
        url,
        body,
        iat: now_unix(),
        jti: None,
    })
    .map_err(|e| e.to_string())?;

    let mut req = agent
        .request(method, url)
        .set("X-Passgrant-Mandate", chain_header)
        .set("DPoP", &dpop);
    for (k, v) in extra_headers {
        req = req.set(k, v);
    }
    Ok(req)
}

fn send_signed_http(
    req: ureq::Request,
    body: Option<&[u8]>,
) -> Result<(u16, IdempotencyEcho, String), String> {
    let resp = match body {
        Some(bytes)
            if !req.method().eq_ignore_ascii_case("GET")
                && !req.method().eq_ignore_ascii_case("HEAD") =>
        {
            req.send_bytes(bytes)
        }
        _ => req.call(),
    };

    let (response, http_error) = match resp {
        Ok(response) => (response, false),
        Err(ureq::Error::Status(_, response)) => (response, true),
        Err(ureq::Error::Transport(t)) => return Err(format!("HTTP transport error: {t}")),
    };
    let status = response.status();
    // ureq omits undecodable values from header(), so count the names separately.
    let echo = match response
        .headers_names()
        .iter()
        .filter(|name| *name == "idempotency-key")
        .count()
    {
        0 => IdempotencyEcho::Missing,
        1 => response
            .header("Idempotency-Key")
            .map_or(IdempotencyEcho::Invalid, |value| {
                IdempotencyEcho::Value(value.to_owned())
            }),
        _ => IdempotencyEcho::Invalid,
    };
    let text = match response.into_string() {
        Ok(text) => text,
        Err(_) if http_error => String::new(),
        Err(e) => return Err(format!("Failed reading response body: {e}")),
    };
    Ok((status, echo, text))
}

fn run(cli: Cli) -> Result<(), String> {
    run_with_key_manager(cli, &KeyManager::system_default())
}

fn run_with_key_manager(cli: Cli, key_manager: &KeyManager) -> Result<(), String> {
    run_with_clock(cli, key_manager, SystemTime::now)
}

fn run_with_clock(
    cli: Cli,
    key_manager: &KeyManager,
    wall_clock: impl Fn() -> SystemTime,
) -> Result<(), String> {
    match cli.command {
        Commands::Keygen {
            alg,
            key_storage,
            out,
            public_out,
            force,
        } => match alg {
            KeyAlgArg::Ed25519 | KeyAlgArg::Es256 => {
                let key_alg = match alg {
                    KeyAlgArg::Ed25519 => AgentKeyAlgorithm::Ed25519,
                    KeyAlgArg::Es256 => AgentKeyAlgorithm::ES256,
                    KeyAlgArg::EcdhP256 => unreachable!(),
                };
                let pair = AgentKeyPair::generate(key_alg).map_err(|e| e.to_string())?;
                let priv_jwk = pair.to_private_jwk();
                let outcome =
                    key_manager.store_private_jwk(key_storage, out.as_deref(), &priv_jwk, force)?;
                eprintln!(
                    "[passgrant] key storage: {} -> {}",
                    outcome.mode_label, outcome.location
                );

                if let Some(pub_path) = public_out {
                    let pub_json = serde_json::to_string_pretty(pair.public_jwk())
                        .map_err(|e| format!("Serialize error: {e}"))?;
                    fs::write(&pub_path, pub_json)
                        .map_err(|e| format!("Failed to write '{}': {e}", pub_path.display()))?;
                }
                // Print ONLY the JWK Thumbprint (never secrets)
                println!("{}", pair.jkt());
                Ok(())
            }
            KeyAlgArg::EcdhP256 => {
                let pair = EcdhKeyPair::generate().map_err(|e| e.to_string())?;
                let priv_jwk = pair.to_private_jwk();
                let outcome =
                    key_manager.store_private_jwk(key_storage, out.as_deref(), &priv_jwk, force)?;
                eprintln!(
                    "[passgrant] key storage: {} -> {}",
                    outcome.mode_label, outcome.location
                );
                let pub_jwk = priv_jwk.to_public_jwk();
                let jkt = compute_jwk_thumbprint(&pub_jwk).map_err(|e| e.to_string())?;
                if let Some(pub_path) = public_out {
                    let pub_json = serde_json::to_string_pretty(&json!({
                        "publicKeyRaw": pair.public_key_raw(),
                        "publicJwk": pub_jwk,
                        "jkt": jkt,
                    }))
                    .map_err(|e| format!("Serialize error: {e}"))?;
                    fs::write(&pub_path, pub_json)
                        .map_err(|e| format!("Failed to write '{}': {e}", pub_path.display()))?;
                }
                println!("{jkt}");
                Ok(())
            }
        },

        Commands::Jkt {
            jwk_path,
            key_storage,
        } => {
            let pub_jwk = key_manager.load_public_jwk(key_storage, &jwk_path)?;
            let jkt = compute_jwk_thumbprint(&pub_jwk).map_err(|e| e.to_string())?;
            println!("{jkt}");
            Ok(())
        }

        Commands::Attenuate {
            parent_key,
            key_storage,
            chain,
            child_public_jwk,
            scopes,
            step_up_scopes,
            constraints,
            max_depth,
            mandate_id,
            issued_at,
            expires_at,
            out,
        } => {
            let priv_jwk = key_manager.load_private_jwk(key_storage, &parent_key)?;
            let parent_pair =
                AgentKeyPair::from_private_jwk(&priv_jwk).map_err(|e| e.to_string())?;
            let chain_raw = fs::read_to_string(&chain)
                .map_err(|e| format!("Failed to read chain '{}': {e}", chain.display()))?;
            let mut parent_chain: MandateChain =
                serde_json::from_str(&chain_raw).map_err(|e| format!("Invalid chain JSON: {e}"))?;
            let leaf = parent_chain
                .last()
                .ok_or_else(|| "Parent chain must not be empty".to_string())?;
            let child_pub = read_public_jwk(&child_public_jwk)?;

            let parsed_constraints: Option<MandateConstraints> = match constraints {
                Some(raw) => {
                    let json_str = if let Some(path) = raw.strip_prefix('@') {
                        fs::read_to_string(path)
                            .map_err(|e| format!("Failed to read constraints file '{path}': {e}"))?
                    } else {
                        raw
                    };
                    Some(
                        serde_json::from_str(&json_str)
                            .map_err(|e| format!("Invalid constraints JSON: {e}"))?,
                    )
                }
                None => None,
            };

            let sub = issue_sub_mandate(IssueSubMandateParams {
                parent: leaf,
                parent_key_pair: &parent_pair,
                child_agent_public_key: child_pub,
                mandate_id,
                scopes,
                step_up_scopes,
                constraints: parsed_constraints,
                max_depth,
                issued_at: issued_at.unwrap_or_else(now_unix),
                expires_at,
            })
            .map_err(|e| e.to_string())?;

            parent_chain.push(MandateEnvelope::Sub(sub));
            let rendered = serde_json::to_string_pretty(&parent_chain)
                .map_err(|e| format!("Serialize error: {e}"))?;
            if let Some(out_path) = out {
                fs::write(&out_path, rendered)
                    .map_err(|e| format!("Failed to write '{}': {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }

        Commands::DpopSign {
            key,
            key_storage,
            method,
            url,
            body,
            body_file,
            iat,
            jti,
            json: as_json,
        } => {
            let priv_jwk = key_manager.load_private_jwk(key_storage, &key)?;
            let pair = AgentKeyPair::from_private_jwk(&priv_jwk).map_err(|e| e.to_string())?;
            let body_bytes = read_body_opt(body, body_file)?;
            let (proof, payload) = create_dpop_proof(CreateDpopParams {
                key_pair: &pair,
                method: &method,
                url: &url,
                body: body_bytes.as_deref(),
                iat: iat.unwrap_or_else(now_unix),
                jti,
            })
            .map_err(|e| e.to_string())?;

            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "proof": proof, "payload": payload }))
                        .map_err(|e| format!("Serialize error: {e}"))?
                );
            } else {
                println!("{proof}");
            }
            Ok(())
        }

        Commands::VerifyDpop {
            proof,
            public_jwk,
            method,
            url,
            body,
            body_file,
            now,
            signature_only,
        } => {
            let pub_jwk = read_public_jwk(&public_jwk)?;
            if signature_only {
                let (ok, payload) =
                    verify_dpop_signature_only(&proof, &pub_jwk).map_err(|e| e.to_string())?;
                if !ok {
                    return Err("DPoP signature verification failed".to_string());
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "ok": true, "payload": payload }))
                        .map_err(|e| format!("Serialize error: {e}"))?
                );
                return Ok(());
            }
            let expected_method =
                method.ok_or_else(|| "--method is required unless --signature-only".to_string())?;
            let expected_url =
                url.ok_or_else(|| "--url is required unless --signature-only".to_string())?;
            let body_bytes = read_body_opt(body, body_file)?;
            let expected_body_hash = compute_body_hash(body_bytes.as_deref());
            let jkt = compute_jwk_thumbprint(&pub_jwk).map_err(|e| e.to_string())?;
            let mut store = MemoryStore::new();
            let payload = verify_dpop_proof(VerifyDpopParams {
                proof: &proof,
                expected_method: &expected_method,
                expected_url: &expected_url,
                expected_body_hash: &expected_body_hash,
                public_jwk: &pub_jwk,
                agent_jkt: &jkt,
                jti_store: &mut store,
                now: now.unwrap_or_else(now_unix),
                max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
                clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
            })
            .map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "ok": true, "payload": payload }))
                    .map_err(|e| format!("Serialize error: {e}"))?
            );
            Ok(())
        }

        Commands::Preview(_) => unreachable!("preview runs before key storage setup"),
        Commands::VerifyChain {
            chain,
            rp_id,
            origins,
            credentials,
            revoked,
            now,
            sub_mandates_only,
        } => {
            let raw = fs::read_to_string(&chain)
                .map_err(|e| format!("Failed to read chain '{}': {e}", chain.display()))?;
            let parsed_chain: MandateChain =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid chain JSON: {e}"))?;
            let ts = now.unwrap_or_else(now_unix);

            let mut rev_store = MemoryStore::new();
            for id in &revoked {
                rev_store.revoke(id, ts, Some("cli_revoked".to_string()));
            }

            let verified = if sub_mandates_only {
                let root = match parsed_chain.first() {
                    Some(MandateEnvelope::Root(r)) => r,
                    _ => return Err("First element must be a Root Mandate".to_string()),
                };
                if root.payload.rp_id != rp_id {
                    return Err(format!(
                        "Root Mandate rpId mismatch: expected {rp_id}, got {}",
                        root.payload.rp_id
                    ));
                }
                verify_sub_mandate_hops(root, &parsed_chain[1..], &rev_store, ts)
                    .map_err(|e| e.to_string())?
            } else {
                let cred_path = credentials.ok_or_else(|| {
                    "--credentials <path> is required (or pass --sub-mandates-only)".to_string()
                })?;
                let cred_raw = fs::read_to_string(&cred_path).map_err(|e| {
                    format!("Failed to read credentials '{}': {e}", cred_path.display())
                })?;
                let parsed_creds: CredentialsFile = serde_json::from_str(&cred_raw)
                    .map_err(|e| format!("Invalid credentials JSON: {e}"))?;
                let mut cred_store = MemoryStore::new();
                match parsed_creds {
                    CredentialsFile::Many(list) => {
                        for c in list {
                            cred_store.save_credential(c);
                        }
                    }
                    CredentialsFile::One(c) => cred_store.save_credential(*c),
                }
                verify_mandate_chain(VerifyMandateChainParams {
                    chain: &parsed_chain,
                    expected_rp_id: &rp_id,
                    expected_origins: &origins,
                    credential_store: &mut cred_store,
                    revocation_store: &rev_store,
                    now: ts,
                    update_sign_count: false,
                })
                .map_err(|e| e.to_string())?
            };

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "depth": verified.depth,
                    "subject": verified.subject,
                    "rpId": verified.rp_id,
                    "rootMandateId": verified.root_mandate_id,
                    "leafMandateId": verified.leaf_mandate_id,
                    "leafAgentJkt": verified.leaf_agent_jkt,
                    "scopes": verified.scopes,
                    "stepUpScopes": verified.step_up_scopes,
                    "expiresAt": verified.expires_at,
                }))
                .map_err(|e| format!("Serialize error: {e}"))?
            );
            Ok(())
        }

        Commands::VerifyAction {
            input,
            rp_id,
            method,
            path,
            body,
            body_hash,
            summary,
            agent_jkt,
            root_mandate_id,
            idempotency_key,
            expected_digest,
            expected_code,
        } => {
            let action_input: ActionDigestInput = if let Some(p) = input {
                let raw = fs::read_to_string(&p)
                    .map_err(|e| format!("Failed to read '{}': {e}", p.display()))?;
                serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid ActionDigestInput JSON: {e}"))?
            } else {
                let bh = match body_hash {
                    Some(h) => h,
                    None => compute_body_hash(body.as_deref().map(str::as_bytes)),
                };
                let summary_val: ActionSummary =
                    serde_json::from_str(&summary.ok_or_else(|| {
                        "--summary is required when --input is omitted".to_string()
                    })?)
                    .map_err(|e| format!("Invalid --summary JSON: {e}"))?;
                ActionDigestInput {
                    rp_id: rp_id.ok_or("--rp-id is required")?,
                    method: method.ok_or("--method is required")?.to_uppercase(),
                    path: path.ok_or("--path is required")?,
                    body_hash: bh,
                    summary: summary_val,
                    agent_jkt: agent_jkt.ok_or("--agent-jkt is required")?,
                    root_mandate_id: root_mandate_id.ok_or("--root-mandate-id is required")?,
                    idempotency_key: idempotency_key.ok_or("--idempotency-key is required")?,
                }
            };

            let digest = compute_action_digest(&action_input).map_err(|e| e.to_string())?;
            let code = derive_verification_code(&digest);

            if let Some(ref exp) = expected_digest {
                if exp != &digest {
                    return Err(format!(
                        "actionDigest mismatch: expected {exp}, computed {digest}"
                    ));
                }
            }
            if let Some(ref exp) = expected_code {
                if exp != &code {
                    return Err(format!(
                        "verificationCode mismatch: expected {exp}, computed {code}"
                    ));
                }
            }

            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "actionDigest": digest,
                    "verificationCode": code,
                }))
                .map_err(|e| format!("Serialize error: {e}"))?
            );
            Ok(())
        }

        Commands::VerifyVectors { path } => {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
            let report = verify_conformance_vectors_str(&raw).map_err(|e| e.to_string())?;
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("Serialize error: {e}"))?
            );
            Ok(())
        }

        Commands::PrfWrap {
            prf_b64url,
            prf_hex,
            recipient_pub,
            context,
            secret,
            secret_file,
            salt_b64url,
            iv_b64url,
            out,
        } => {
            let plaintext = Zeroizing::new(match (secret, secret_file) {
                (_, Some(p)) => {
                    fs::read(&p).map_err(|e| format!("Failed to read '{}': {e}", p.display()))?
                }
                (Some(s), None) => s.into_bytes(),
                (None, None) => return Err("Provide --secret or --secret-file".to_string()),
            });

            let rendered = if let Some(pub_raw) = recipient_pub {
                let env = wrap_secret_for_ecdh_recipient(&pub_raw, &plaintext, &context)
                    .map_err(|e| e.to_string())?;
                serde_json::to_string_pretty(&env).map_err(|e| format!("Serialize error: {e}"))?
            } else {
                let prf = parse_prf_bytes(prf_b64url, prf_hex)?;
                let salt = match salt_b64url {
                    Some(s) => Some(base64url_decode(&s).map_err(|e| e.to_string())?),
                    None => None,
                };
                let iv = match iv_b64url {
                    Some(v) => Some(base64url_decode(&v).map_err(|e| e.to_string())?),
                    None => None,
                };
                let blob = wrap_secret_with_prf(
                    &prf,
                    &plaintext,
                    &context,
                    salt.as_deref(),
                    iv.as_deref(),
                )
                .map_err(|e| e.to_string())?;
                serde_json::to_string_pretty(&blob).map_err(|e| format!("Serialize error: {e}"))?
            };

            if let Some(out_path) = out {
                fs::write(&out_path, rendered)
                    .map_err(|e| format!("Failed to write '{}': {e}", out_path.display()))?;
            } else {
                println!("{rendered}");
            }
            Ok(())
        }

        Commands::PrfUnwrap {
            blob,
            prf_b64url,
            prf_hex,
            recipient_key,
            key_storage,
            expected_context,
            out,
        } => {
            let raw = fs::read_to_string(&blob)
                .map_err(|e| format!("Failed to read '{}': {e}", blob.display()))?;
            let plaintext = if let Some(key_ref) = recipient_key {
                let priv_jwk = key_manager.load_private_jwk(key_storage, &key_ref)?;
                let ecdh = EcdhKeyPair::from_private_jwk(&priv_jwk).map_err(|e| e.to_string())?;
                let env: EcdhWrappedEnvelope = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid ECDH envelope JSON: {e}"))?;
                unwrap_secret_from_ecdh_envelope(&ecdh, &env, expected_context.as_deref())
                    .map_err(|e| e.to_string())?
            } else {
                let prf = parse_prf_bytes(prf_b64url, prf_hex)?;
                let prf_blob: PrfWrappedBlob = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid PRF blob JSON: {e}"))?;
                unwrap_secret_with_prf(&prf, &prf_blob, expected_context.as_deref())
                    .map_err(|e| e.to_string())?
            };

            if let Some(out_path) = out {
                write_secret_file(&out_path, &plaintext, true)?;
            } else {
                let text = String::from_utf8(plaintext.to_vec())
                    .map_err(|_| "Unwrapped secret is binary; use --out <path>".to_string())?;
                print!("{text}");
            }
            Ok(())
        }

        Commands::Request {
            url,
            key,
            key_storage,
            chain,
            method,
            headers,
            body,
            body_file,
            content_type,
            idempotency_key,
            no_wait,
            timeout_secs,
        } => {
            let priv_jwk = key_manager.load_private_jwk(key_storage, &key)?;
            let pair = AgentKeyPair::from_private_jwk(&priv_jwk).map_err(|e| e.to_string())?;
            let chain_raw = fs::read_to_string(&chain)
                .map_err(|e| format!("Failed to read '{}': {e}", chain.display()))?;
            let parsed_chain: MandateChain =
                serde_json::from_str(&chain_raw).map_err(|e| format!("Invalid chain JSON: {e}"))?;
            let chain_header =
                encode_mandate_chain_header(&parsed_chain).map_err(|e| e.to_string())?;
            let body_bytes = read_body_opt(body, body_file)?;
            let method_upper = method.to_uppercase();
            let mut req_headers: Vec<(String, String)> = Vec::new();
            let mut header_idem = None;
            for h in &headers {
                let (name, val) = h
                    .split_once(':')
                    .ok_or_else(|| format!("Invalid header '{h}'; expected 'Name: Value'"))?;
                let name = name.trim();
                if name.eq_ignore_ascii_case("Idempotency-Key") {
                    header_idem = Some(val.trim().to_string());
                } else if !name.eq_ignore_ascii_case("DPoP")
                    && !name.eq_ignore_ascii_case("X-Passgrant-Mandate")
                {
                    req_headers.push((name.to_string(), val.trim().to_string()));
                }
            }
            if body_bytes.is_some()
                && !req_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                req_headers.push(("Content-Type".to_string(), content_type));
            }
            let idem = idempotency_key
                .map(|key| key.trim_matches([' ', '\t']).to_string())
                .or(header_idem)
                .unwrap_or_else(|| random_id("idk", 16));
            req_headers.push(("Idempotency-Key".to_string(), idem.clone()));

            let agent = ureq::AgentBuilder::new()
                .redirects(0)
                .timeout(Duration::from_secs(30))
                .build();

            let request = prepare_signed_http(
                &agent,
                &pair,
                &chain_header,
                &method_upper,
                &url,
                body_bytes.as_deref(),
                &req_headers,
            )?;
            let (status, resp_idem, resp_text) = send_signed_http(request, body_bytes.as_deref())?;

            if status != 428 || no_wait {
                println!("{resp_text}");
                return if (200..300).contains(&status) {
                    Ok(())
                } else {
                    Err(format!("HTTP {status}"))
                };
            }

            let info: ApprovalRequiredPayload = serde_json::from_str(&resp_text)
                .map_err(|e| format!("Unexpected HTTP 428 body: {e}"))?;
            if info.error != "approval_required" {
                return Err(format!("Unexpected HTTP 428 error: {}", info.error));
            }
            match resp_idem {
                IdempotencyEcho::Missing => {}
                IdempotencyEcho::Value(value) if value == idem => {}
                _ => return Err("HTTP 428 changed the Idempotency-Key".to_string()),
            }
            const MAX_SAFE_TIMESTAMP: i64 = (1 << 53) - 1;
            if !(0..=MAX_SAFE_TIMESTAMP).contains(&info.expires_at) {
                return Err("Invalid approval expiry".to_string());
            }
            let origin = signed_http_origin(&url);
            if origin.is_none() || signed_http_origin(&info.poll_url) != origin {
                return Err("Approval status URL must use the original HTTP(S) origin".to_string());
            }
            eprintln!(
                "[passgrant] Step-Up approval required: code={} url={}",
                info.verification_code, info.approval_url
            );

            let started = Instant::now();
            let timeout = Duration::from_secs(timeout_secs);
            let expiry = Duration::from_secs(info.expires_at as u64);
            let remaining = || {
                let timeout_left = timeout.saturating_sub(started.elapsed());
                let now = wall_clock().duration_since(UNIX_EPOCH).unwrap_or_default();
                let expiry_left = expiry.saturating_sub(now);
                if expiry_left.is_zero() {
                    Err("Approval request expired".to_string())
                } else if timeout_left.is_zero() {
                    Err("Timed out waiting for human Step-Up approval".to_string())
                } else {
                    Ok(timeout_left.min(expiry_left))
                }
            };
            let poll_interval = Duration::from_millis(info.retry_after_ms.max(50));
            let approval_proof = loop {
                remaining()?;
                let request = prepare_signed_http(
                    &agent,
                    &pair,
                    &chain_header,
                    "GET",
                    &info.poll_url,
                    None,
                    &[],
                )?;
                let poll = send_signed_http(request, None);
                remaining()?;
                let (p_status, _, p_text) = poll?;
                if !(200..300).contains(&p_status) {
                    return Err(format!("Approval poll failed (HTTP {p_status}): {p_text}"));
                }
                let st: ApprovalStatusResponse = serde_json::from_str(&p_text)
                    .map_err(|e| format!("Invalid poll status JSON: {e}"))?;
                match st.status.as_str() {
                    "approved" => {
                        break st
                            .approval_proof
                            .filter(|proof| !proof.trim().is_empty())
                            .ok_or_else(|| "Invalid approval proof".to_string())?;
                    }
                    "rejected" => return Err("Human approver rejected the action".to_string()),
                    "expired" => return Err("Approval request expired".to_string()),
                    _ => {}
                }
                thread::sleep(poll_interval.min(remaining()?));
            };

            let mut retry_headers: Vec<(String, String)> = req_headers
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("Approval-Proof"))
                .collect();
            retry_headers.push(("Approval-Proof".to_string(), approval_proof));

            remaining()?;
            let replay = prepare_signed_http(
                &agent,
                &pair,
                &chain_header,
                &method_upper,
                &url,
                body_bytes.as_deref(),
                &retry_headers,
            )?;
            remaining()?;
            let (final_status, _, final_text) = send_signed_http(replay, body_bytes.as_deref())?;
            println!("{final_text}");
            if (200..300).contains(&final_status) {
                Ok(())
            } else {
                Err(format!("Resumed request failed with HTTP {final_status}"))
            }
        }

        Commands::VerifyManifest {
            manifest,
            origin,
            dir,
            allow_http_localhost,
            pinned_keys,
            attestation,
            expected_repo,
            expected_workflow,
            expected_ref,
        } => {
            let raw_bytes = fs::read(&manifest)
                .map_err(|e| format!("Failed to read '{}': {e}", manifest.display()))?;
            let raw = std::str::from_utf8(&raw_bytes)
                .map_err(|_| format!("Manifest '{}' is not valid UTF-8", manifest.display()))?;

            let mut loaded_pins: Vec<PinnedPublicKey> = Vec::with_capacity(pinned_keys.len());
            for p in &pinned_keys {
                let pub_jwk = read_public_jwk(p)?;
                loaded_pins.push(PinnedPublicKey {
                    key_id: None,
                    public_key_jwk: pub_jwk,
                });
            }

            let raw_val: serde_json::Value =
                serde_json::from_str(raw).map_err(|e| format!("Invalid manifest JSON: {e}"))?;
            let is_signed_envelope =
                raw_val.get("manifest").is_some() && raw_val.get("signature").is_some();

            let parsed: ReleaseBuildManifest = if is_signed_envelope {
                let signed: SignedReleaseManifest = serde_json::from_value(raw_val)
                    .map_err(|e| format!("Invalid SignedReleaseManifest JSON: {e}"))?;
                verify_signed_release_manifest(&VerifySignedManifestParams {
                    signed: &signed,
                    pinned_keys: &loaded_pins,
                    expected_repository: expected_repo.as_deref(),
                    expected_tag: None,
                    expected_commit_sha: None,
                })
                .map_err(|e| e.to_string())?;
                signed.manifest
            } else {
                let plain: ReleaseBuildManifest = serde_json::from_value(raw_val)
                    .map_err(|e| format!("Invalid manifest JSON: {e}"))?;
                if !pinned_keys.is_empty() && attestation.is_none() {
                    return Err(
                        "Pinned keys provided, but manifest is unsigned (expected SignedReleaseManifest or --attestation)"
                            .to_string(),
                    );
                }
                if let Some(ref repo) = expected_repo {
                    if !plain.repository.eq_ignore_ascii_case(repo) {
                        return Err(format!(
                            "Manifest repository '{}' does not match --expected-repo '{repo}'",
                            plain.repository
                        ));
                    }
                }
                plain
            };

            if let Some(att_path) = attestation {
                let att_raw = fs::read_to_string(&att_path)
                    .map_err(|e| format!("Failed to read '{}': {e}", att_path.display()))?;
                let bundle: SigstoreAttestationBundle = serde_json::from_str(&att_raw)
                    .map_err(|e| format!("Invalid attestation bundle JSON: {e}"))?;
                let subject_sha256 = sha256_hex(&raw_bytes);
                let repo = expected_repo
                    .as_deref()
                    .unwrap_or(parsed.repository.as_str());
                verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
                    bundle: &bundle,
                    pinned_keys: &loaded_pins,
                    expected_subject_sha256: &subject_sha256,
                    expected_subject_name: None,
                    expected_predicate_type: None,
                    expected_repository: repo,
                    expected_workflow_path: expected_workflow.as_deref(),
                    expected_workflow_ref: expected_ref.as_deref(),
                    expected_builder_id: None,
                })
                .map_err(|e| e.to_string())?;
            }

            let result = match (origin, dir) {
                (Some(orig), None) => {
                    let parsed_url =
                        Url::parse(&orig).map_err(|e| format!("Invalid --origin URL: {e}"))?;
                    let host = parsed_url.host_str().unwrap_or("");
                    let is_local = host == "localhost" || host == "127.0.0.1" || host == "[::1]";
                    if parsed_url.scheme() != "https"
                        && !(allow_http_localhost && is_local && parsed_url.scheme() == "http")
                    {
                        return Err(format!(
                            "Live deployment verification requires HTTPS (got {})",
                            parsed_url.scheme()
                        ));
                    }
                    let clean_origin = orig.trim_end_matches('/').to_string();
                    let agent = ureq::AgentBuilder::new()
                        .redirects(0)
                        .timeout(Duration::from_secs(30))
                        .build();
                    verify_manifest_assets(&parsed, &clean_origin, |asset_path| {
                        let full_url = format!("{clean_origin}{asset_path}");
                        let resp = agent
                            .get(&full_url)
                            .set("Cache-Control", "no-cache")
                            .call()
                            .map_err(|e| {
                                PassgrantError::forbidden(
                                    "unexpected_http_status",
                                    format!("Failed fetching {asset_path}: {e}"),
                                )
                            })?;
                        if resp.status() != 200 {
                            return Err(PassgrantError::forbidden(
                                "unexpected_http_status",
                                format!(
                                    "Expected HTTP 200 for {asset_path}, got {}",
                                    resp.status()
                                ),
                            ));
                        }
                        let ct = resp.header("Content-Type").map(ToString::to_string);
                        let mut reader = resp.into_reader();
                        let mut buf = Vec::new();
                        std::io::Read::read_to_end(&mut reader, &mut buf).map_err(|e| {
                            PassgrantError::forbidden(
                                "read_failed",
                                format!("Failed reading bytes for {asset_path}: {e}"),
                            )
                        })?;
                        Ok((buf, ct))
                    })
                    .map_err(|e| e.to_string())?
                }
                (None, Some(local_dir)) => {
                    let origin_label = format!("file://{}", local_dir.display());
                    verify_manifest_assets(&parsed, &origin_label, |asset_path| {
                        let rel = asset_path.trim_start_matches('/');
                        let file_path = if rel.is_empty() {
                            local_dir.join("index.html")
                        } else {
                            local_dir.join(rel)
                        };
                        let bytes = fs::read(&file_path).map_err(|e| {
                            PassgrantError::forbidden(
                                "missing_asset",
                                format!("Failed reading '{}': {e}", file_path.display()),
                            )
                        })?;
                        Ok((bytes, None))
                    })
                    .map_err(|e| e.to_string())?
                }
                _ => {
                    return Err("Specify exactly one of --origin <url> or --dir <path>".to_string());
                }
            };

            println!(
                "{}",
                serde_json::to_string_pretty(&result)
                    .map_err(|e| format!("Serialize error: {e}"))?
            );
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        // Clap diagnostics can echo sensitive arguments. Keep preview failures redacted.
        Err(error)
            if error.use_stderr()
                && std::env::args_os()
                    .nth(1)
                    .is_some_and(|arg| arg == "preview") =>
        {
            return ExitCode::from(preview::invalid_arguments());
        }
        Err(error) => error.exit(),
    };
    if let Commands::Preview(args) = cli.command {
        return ExitCode::from(args.run());
    }
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_keygen_creates_0600_private_key_and_jkt_matches() {
        let dir = std::env::temp_dir().join(format!("passgrant-cli-test-{}", random_id("t", 8)));
        fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("agent.jwk");
        let pub_path = dir.join("agent.pub.jwk");

        run(Cli::parse_from([
            "passgrant",
            "keygen",
            "--out",
            priv_path.to_str().unwrap(),
            "--public-out",
            pub_path.to_str().unwrap(),
        ]))
        .unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&priv_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let priv_jwk = KeyManager::system_default()
            .load_private_jwk(KeyStorageMode::File, priv_path.to_str().unwrap())
            .unwrap();
        let pub_jwk = read_public_jwk(&pub_path).unwrap();
        assert_eq!(
            compute_jwk_thumbprint(&priv_jwk.to_public_jwk()).unwrap(),
            compute_jwk_thumbprint(&pub_jwk).unwrap()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_vectors_succeeds_on_repo_vectors() {
        let vectors_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/vectors.json");
        run(Cli::parse_from([
            "passgrant",
            "verify-vectors",
            vectors_path.to_str().unwrap(),
        ]))
        .unwrap();
    }

    #[test]
    fn cli_prf_ecdh_and_manifest_commands_work_end_to_end() {
        let dir = std::env::temp_dir().join(format!("passgrant-cli-e2e-{}", random_id("t", 8)));
        fs::create_dir_all(&dir).unwrap();

        // 1. PRF wrap / unwrap
        let prf_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let blob_path = dir.join("prf.blob.json");
        let out_secret = dir.join("unwrapped.txt");
        run(Cli::parse_from([
            "passgrant",
            "prf-wrap",
            "--prf-hex",
            prf_hex,
            "--context",
            "vault:cli-test",
            "--secret",
            "top-secret-agent-seed",
            "--out",
            blob_path.to_str().unwrap(),
        ]))
        .unwrap();
        run(Cli::parse_from([
            "passgrant",
            "prf-unwrap",
            "--prf-hex",
            prf_hex,
            "--blob",
            blob_path.to_str().unwrap(),
            "--expected-context",
            "vault:cli-test",
            "--out",
            out_secret.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(
            fs::read_to_string(&out_secret).unwrap(),
            "top-secret-agent-seed"
        );

        // 2. ECDH P-256 wrap / unwrap
        let ecdh_priv = dir.join("ecdh.jwk");
        let ecdh_pub = dir.join("ecdh.pub.json");
        run(Cli::parse_from([
            "passgrant",
            "keygen",
            "--alg",
            "ecdh-p256",
            "--out",
            ecdh_priv.to_str().unwrap(),
            "--public-out",
            ecdh_pub.to_str().unwrap(),
        ]))
        .unwrap();
        let pub_meta: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&ecdh_pub).unwrap()).unwrap();
        let pub_raw = pub_meta["publicKeyRaw"].as_str().unwrap();
        let env_path = dir.join("ecdh.env.json");
        let ecdh_out = dir.join("ecdh.unwrapped.txt");
        run(Cli::parse_from([
            "passgrant",
            "prf-wrap",
            "--recipient-pub",
            pub_raw,
            "--context",
            "pair:cli-test",
            "--secret",
            "paired-secret-123",
            "--out",
            env_path.to_str().unwrap(),
        ]))
        .unwrap();
        run(Cli::parse_from([
            "passgrant",
            "prf-unwrap",
            "--recipient-key",
            ecdh_priv.to_str().unwrap(),
            "--blob",
            env_path.to_str().unwrap(),
            "--expected-context",
            "pair:cli-test",
            "--out",
            ecdh_out.to_str().unwrap(),
        ]))
        .unwrap();
        assert_eq!(fs::read_to_string(&ecdh_out).unwrap(), "paired-secret-123");

        // 3. Fail-Closed verify-manifest against local directory
        let site_dir = dir.join("site");
        fs::create_dir_all(site_dir.join("assets")).unwrap();
        let js_bytes = b"console.log('passgrant-rust-cli');";
        fs::write(site_dir.join("assets/app.js"), js_bytes).unwrap();
        let manifest = passgrant_core::generate_release_manifest(
            "kandotrun/passgrant",
            "0123456789abcdef0123456789abcdef01234567",
            "v0.1.0",
            "2026-12-21T00:00:00Z",
            &[passgrant_core::ManifestFileInput {
                path: "/assets/app.js",
                content: js_bytes,
                content_type: Some("application/javascript"),
            }],
        )
        .unwrap();
        let manifest_path = dir.join("passgrant-manifest.json");
        fs::write(
            &manifest_path,
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        run(Cli::parse_from([
            "passgrant",
            "verify-manifest",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--dir",
            site_dir.to_str().unwrap(),
        ]))
        .unwrap();

        // 1-byte tamper MUST fail closed
        fs::write(
            site_dir.join("assets/app.js"),
            b"console.log('passgrant-rust-clX');",
        )
        .unwrap();
        assert!(run(Cli::parse_from([
            "passgrant",
            "verify-manifest",
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--dir",
            site_dir.to_str().unwrap(),
        ]))
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_request_enforces_replay_policy() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let dir = std::env::temp_dir().join(format!("passgrant-cli-http-{}", random_id("t", 8)));
        fs::create_dir_all(&dir).unwrap();

        let agent_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let key_path = dir.join("agent.jwk");
        fs::write(
            &key_path,
            serde_json::to_string(&agent_key.to_private_jwk()).unwrap(),
        )
        .unwrap();

        let now = now_unix();
        let root_payload =
            passgrant_core::create_root_mandate_payload(passgrant_core::CreateRootMandateParams {
                mandate_id: Some("mnd_http_1".to_string()),
                subject: "sub_http".to_string(),
                rp_id: "localhost".to_string(),
                agent_jkt: agent_key.jkt().to_string(),
                scopes: vec!["deploy:read".to_string()],
                step_up_scopes: vec!["deploy:prod".to_string()],
                constraints: MandateConstraints::default(),
                max_depth: 1,
                issued_at: now - 10,
                expires_at: now + 3600,
            })
            .unwrap();
        let chain = vec![MandateEnvelope::Root(passgrant_core::RootMandateEnvelope {
            payload: root_payload,
            agent_public_key: agent_key.public_jwk().clone(),
            proof: passgrant_core::RootMandateProof {
                proof_type: "webauthn".to_string(),
                assertion: passgrant_core::WebAuthnAssertionPayload {
                    credential_id: "c".to_string(),
                    client_data_json: String::new(),
                    authenticator_data: String::new(),
                    signature: String::new(),
                    user_handle: None,
                },
            },
        })];
        let chain_path = dir.join("chain.json");
        fs::write(&chain_path, serde_json::to_string(&chain).unwrap()).unwrap();

        const REQUEST_BODY: &str = r#"{"release":"v2.5.0"}"#;
        for (case, steps, expected) in [
            ("matching", 3, None),
            ("absent", 3, None),
            ("mismatch", 1, Some("changed the Idempotency-Key")),
            ("duplicate-echo", 1, Some("changed the Idempotency-Key")),
            ("no-wait", 1, Some("HTTP 428")),
            ("other-port", 1, Some("original HTTP(S) origin")),
            ("credentials", 1, Some("original HTTP(S) origin")),
            ("unsafe-scheme", 1, Some("original HTTP(S) origin")),
            ("initial-redirect", 1, Some("HTTP 307")),
            ("poll-redirect", 2, Some("Approval poll failed (HTTP 307)")),
            ("missing-approvalId", 1, Some("missing field")),
            ("missing-actionDigest", 1, Some("missing field")),
            ("missing-summary", 1, Some("missing field")),
            ("missing-expiresAt", 1, Some("missing field")),
            ("nonnumeric-expiry", 1, Some("Unexpected HTTP 428 body")),
            ("negative-expiry", 1, Some("Invalid approval expiry")),
            ("empty-proof", 2, Some("Invalid approval proof")),
            ("nonstr-proof", 2, Some("Invalid poll status JSON")),
            ("expired", 1, Some("Approval request expired")),
            ("late-expiry", 2, Some("Approval request expired")),
            ("late-timeout", 2, Some("Timed out waiting")),
            ("late-before-send", 2, Some("Approval request expired")),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let base_url = format!("http://{addr}");
            let redirect = format!("Location: {base_url}/redirect-target\r\n");
            let poll_url = match case {
                "other-port" => format!(
                    "http://127.0.0.1:{}/status",
                    if addr.port() == 1 { 2 } else { 1 }
                ),
                "credentials" => format!("http://user@{addr}/status"),
                "unsafe-scheme" => "file:///status".to_string(),
                _ => format!("{base_url}/status"),
            };
            let server = thread::spawn(move || {
                let expiry = match case {
                    "expired" => now_unix() - 1,
                    "late-expiry" => now_unix() + 2,
                    _ => now_unix() + 60,
                };
                let mut first_proof = String::new();
                for step in 0..steps {
                    let accept_start = Instant::now();
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(err)
                                if err.kind() == std::io::ErrorKind::WouldBlock
                                    && accept_start.elapsed() < Duration::from_secs(5) =>
                            {
                                thread::sleep(Duration::from_millis(5));
                            }
                            Err(err) => panic!("{case}: missing signed request {step}: {err}"),
                        }
                    };
                    stream
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut reader = BufReader::new(&mut stream);
                    let mut start_line = String::new();
                    reader.read_line(&mut start_line).unwrap();
                    let mut headers = std::collections::HashMap::new();
                    loop {
                        let mut line = String::new();
                        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                        if line == "\r\n" {
                            break;
                        }
                        let (name, value) = line.split_once(':').unwrap();
                        assert!(headers
                            .insert(name.to_ascii_lowercase(), value.trim().to_string())
                            .is_none());
                    }
                    assert!(headers.contains_key("x-passgrant-mandate"));
                    let dpop = &headers["dpop"];
                    if step == 1 {
                        assert!(start_line.starts_with("GET /status HTTP/"));
                    } else {
                        assert!(start_line.starts_with("POST /deploy HTTP/"));
                        assert_eq!(headers["idempotency-key"], "idk_fixed_1");
                        assert_eq!(headers["x-job"], "deploy");
                        let mut bytes = vec![0; headers["content-length"].parse().unwrap()];
                        reader.read_exact(&mut bytes).unwrap();
                        assert_eq!(bytes, REQUEST_BODY.as_bytes());
                        if step == 0 {
                            first_proof.clone_from(dpop);
                        } else {
                            assert_ne!(*dpop, first_proof);
                            assert_eq!(headers["approval-proof"], "fixture");
                        }
                    }

                    let (status, extra, body) = match (case, step) {
                        ("initial-redirect", 0) | ("poll-redirect", 1) => {
                            ("307 Temporary Redirect", redirect.as_str(), String::new())
                        }
                        (_, 0) => {
                            let echo = match case {
                                "matching" => "iDeMpOtEnCy-kEy: idk_fixed_1\r\n",
                                "mismatch" | "no-wait" => "iDeMpOtEnCy-kEy: other_key\r\n",
                                "duplicate-echo" => {
                                    "iDeMpOtEnCy-kEy: idk_fixed_1\r\nIdempotency-Key: other_key\r\n"
                                }
                                _ => "",
                            };
                            let mut payload = json!({
                                "error": "approval_required",
                                "approvalId": "fixture",
                                "actionDigest": "fixture",
                                "summary": { "title": "Deploy" },
                                "approvalUrl": "https://human.invalid/approve",
                                "verificationCode": "KHPP-59FT",
                                "expiresAt": expiry,
                                "pollUrl": poll_url,
                                "retryAfterMs": 50
                            });
                            if let Some(field) = case.strip_prefix("missing-") {
                                payload.as_object_mut().unwrap().remove(field);
                            }
                            if case == "nonnumeric-expiry" {
                                payload["expiresAt"] = json!("invalid");
                            } else if case == "negative-expiry" {
                                payload["expiresAt"] = json!(-1);
                            }
                            ("428 Precondition Required", echo, payload.to_string())
                        }
                        (_, 1) => {
                            if case == "late-expiry" {
                                while now_unix() < expiry {
                                    thread::sleep(Duration::from_millis(10));
                                }
                            }
                            if case == "late-timeout" {
                                thread::sleep(Duration::from_millis(1150));
                            }
                            let proof = match case {
                                "empty-proof" => json!(" "),
                                "nonstr-proof" => json!(17),
                                _ => json!("fixture"),
                            };
                            (
                                "200 OK",
                                "",
                                json!({"status":"approved","approvalProof":proof}).to_string(),
                            )
                        }
                        _ => ("200 OK", "", r#"{"deployed":true}"#.to_string()),
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    ).unwrap();
                }
                listener
            });

            let url = format!("{base_url}/deploy");
            let mut args = vec![
                "passgrant",
                "request",
                &url,
                "--key",
                key_path.to_str().unwrap(),
                "--chain",
                chain_path.to_str().unwrap(),
                "--method",
                "POST",
                "--body",
                REQUEST_BODY,
                "--header",
                "iDeMpOtEnCy-KeY: idk_fixed_1",
                "--header",
                "X-Job: deploy",
                "--timeout-secs",
                if case == "late-timeout" { "1" } else { "10" },
            ];
            if case == "no-wait" {
                args.push("--no-wait");
            }
            let checks = std::cell::Cell::new(0);
            let final_check = if case == "late-before-send" { 4 } else { 5 };
            let result =
                run_with_clock(Cli::parse_from(args), &KeyManager::system_default(), || {
                    checks.set(checks.get() + 1);
                    if checks.get() >= final_check {
                        SystemTime::now() + Duration::from_secs(120)
                    } else {
                        SystemTime::now()
                    }
                });
            let listener = server.join().unwrap();
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock,
                "{case}"
            );
            if let Some(message) = expected {
                let error = result.unwrap_err();
                assert!(error.contains(message), "{case}: {error}");
            } else {
                assert!(result.is_ok(), "{case}: {result:?}");
            }
            if case == "late-before-send" || case == "matching" {
                assert_eq!(checks.get(), 4, "{case}");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_keychain_backend_supports_keygen_jkt_attenuate_dpop_sign_and_request() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let dir =
            std::env::temp_dir().join(format!("passgrant-cli-keychain-{}", random_id("t", 8)));
        fs::create_dir_all(&dir).unwrap();
        let fallback_dir = dir.join("fallback");
        let km = KeyManager::new(
            Box::new(key_storage::MemoryKeyStorage::new(true)),
            fallback_dir.clone(),
        );

        let root_ref = "keychain:passgrant-test/root-agent";
        let child_ref = "keychain:passgrant-test/child-agent";
        let root_pub_path = dir.join("root.pub.jwk");
        let child_pub_path = dir.join("child.pub.jwk");

        // 1. keygen into OS keychain (zero files written to fallback_dir)
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--alg",
                "ed25519",
                "--key-storage",
                "keychain",
                "--out",
                root_ref,
                "--public-out",
                root_pub_path.to_str().unwrap(),
            ]),
            &km,
        )
        .unwrap();
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--alg",
                "es256",
                "--key-storage",
                "auto",
                "--out",
                child_ref,
                "--public-out",
                child_pub_path.to_str().unwrap(),
            ]),
            &km,
        )
        .unwrap();
        assert!(
            !fallback_dir.exists(),
            "OS keychain mode must not write fallback files when keychain is available"
        );

        // Overwrite without --force must fail closed
        assert!(run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--key-storage",
                "keychain",
                "--out",
                root_ref,
            ]),
            &km,
        )
        .is_err());

        // 2. jkt directly from keychain reference
        run_with_key_manager(
            Cli::parse_from(["passgrant", "jkt", root_ref, "--key-storage", "keychain"]),
            &km,
        )
        .unwrap();
        let root_pub = read_public_jwk(&root_pub_path).unwrap();
        let root_jkt = compute_jwk_thumbprint(&root_pub).unwrap();

        // 3. attenuate using parent key stored in keychain
        let now = now_unix();
        let root_payload =
            passgrant_core::create_root_mandate_payload(passgrant_core::CreateRootMandateParams {
                mandate_id: Some("mnd_kc_root".to_string()),
                subject: "sub_kc".to_string(),
                rp_id: "localhost".to_string(),
                agent_jkt: root_jkt,
                scopes: vec!["deploy:read".to_string(), "repo:read".to_string()],
                step_up_scopes: vec!["deploy:prod".to_string()],
                constraints: MandateConstraints::default(),
                max_depth: 2,
                issued_at: now - 10,
                expires_at: now + 3600,
            })
            .unwrap();
        let root_chain = vec![MandateEnvelope::Root(passgrant_core::RootMandateEnvelope {
            payload: root_payload,
            agent_public_key: root_pub,
            proof: passgrant_core::RootMandateProof {
                proof_type: "webauthn".to_string(),
                assertion: passgrant_core::WebAuthnAssertionPayload {
                    credential_id: "c".to_string(),
                    client_data_json: String::new(),
                    authenticator_data: String::new(),
                    signature: String::new(),
                    user_handle: None,
                },
            },
        })];
        let root_chain_path = dir.join("root-chain.json");
        let sub_chain_path = dir.join("sub-chain.json");
        fs::write(
            &root_chain_path,
            serde_json::to_string(&root_chain).unwrap(),
        )
        .unwrap();

        let expires_str = (now + 1800).to_string();
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "attenuate",
                "--parent-key",
                root_ref,
                "--key-storage",
                "keychain",
                "--chain",
                root_chain_path.to_str().unwrap(),
                "--child-public-jwk",
                child_pub_path.to_str().unwrap(),
                "--scope",
                "deploy:read",
                "--expires-at",
                &expires_str,
                "--out",
                sub_chain_path.to_str().unwrap(),
            ]),
            &km,
        )
        .unwrap();

        // Verify attenuated sub-mandate signature cryptographically
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "verify-chain",
                "--chain",
                sub_chain_path.to_str().unwrap(),
                "--rp-id",
                "localhost",
                "--sub-mandates-only",
            ]),
            &km,
        )
        .unwrap();

        // 4. dpop-sign using child key stored in keychain
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "dpop-sign",
                "--key",
                child_ref,
                "--key-storage",
                "keychain",
                "--method",
                "POST",
                "--url",
                "https://api.example/v1/deploy",
                "--body",
                r#"{"ok":true}"#,
            ]),
            &km,
        )
        .unwrap();

        // 5. request using child key stored in keychain
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 8192];
            let n = stream.read(&mut buf).unwrap();
            let req_str = String::from_utf8_lossy(&buf[..n]);
            assert!(req_str.contains("DPoP:") || req_str.contains("dpop:"));
            let body = r#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let target_url = format!("http://{addr}/api/v1/ping");
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "request",
                &target_url,
                "--key",
                child_ref,
                "--key-storage",
                "keychain",
                "--chain",
                sub_chain_path.to_str().unwrap(),
                "--method",
                "GET",
            ]),
            &km,
        )
        .unwrap();
        server_handle.join().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_headless_keychain_fails_closed_while_auto_falls_back_to_0600_file() {
        let dir =
            std::env::temp_dir().join(format!("passgrant-cli-headless-{}", random_id("t", 8)));
        fs::create_dir_all(&dir).unwrap();
        let fallback_dir = dir.join("fallback-keys");
        let km = KeyManager::new(
            Box::new(key_storage::MemoryKeyStorage::new(false)),
            fallback_dir.clone(),
        );

        let kc_ref = "keychain:passgrant-headless/agent-1";

        // 1. Explicit --key-storage keychain MUST fail closed and write NO file
        let err = run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--key-storage",
                "keychain",
                "--out",
                kc_ref,
            ]),
            &km,
        )
        .unwrap_err();
        assert!(err.contains("failing closed"));
        assert!(
            !fallback_dir.exists(),
            "Fail-closed keychain error must NEVER create a plaintext fallback file"
        );

        // 2. --key-storage auto MUST safely fall back to 0600 file and work across commands
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--key-storage",
                "auto",
                "--out",
                kc_ref,
            ]),
            &km,
        )
        .unwrap();
        let expected_fallback = fallback_dir.join("passgrant-headless").join("agent-1.jwk");
        assert!(expected_fallback.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&expected_fallback)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Subsequent jkt and dpop-sign resolve the fallback automatically in auto mode
        run_with_key_manager(
            Cli::parse_from(["passgrant", "jkt", kc_ref, "--key-storage", "auto"]),
            &km,
        )
        .unwrap();
        run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "dpop-sign",
                "--key",
                kc_ref,
                "--key-storage",
                "auto",
                "--method",
                "GET",
                "--url",
                "https://api.example/status",
            ]),
            &km,
        )
        .unwrap();

        // Explicit --key-storage keychain still fails closed on load even when fallback file exists
        assert!(run_with_key_manager(
            Cli::parse_from(["passgrant", "jkt", kc_ref, "--key-storage", "keychain"]),
            &km,
        )
        .is_err());

        // Path traversal in keychain URI must be rejected
        assert!(run_with_key_manager(
            Cli::parse_from([
                "passgrant",
                "keygen",
                "--key-storage",
                "auto",
                "--out",
                "keychain:../etc/passwd",
            ]),
            &km,
        )
        .is_err());

        // Corrupted private key file error must NOT leak secret contents
        let secret_marker = "SUPER_SECRET_D_VALUE_DO_NOT_LEAK_998877";
        let bad_file = dir.join("corrupted.jwk");
        fs::write(&bad_file, format!(r#"{{"d":"{secret_marker}", broken"#)).unwrap();
        let parse_err = km
            .load_private_jwk(KeyStorageMode::File, bad_file.to_str().unwrap())
            .unwrap_err();
        assert!(!parse_err.contains(secret_marker));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_verify_manifest_enforces_pinned_signature_and_dsse_attestation() {
        let dir =
            std::env::temp_dir().join(format!("passgrant-cli-signed-m-{}", random_id("t", 8)));
        fs::create_dir_all(dir.join("site/assets")).unwrap();
        let js_bytes = b"console.log('signed-release');";
        fs::write(dir.join("site/assets/app.js"), js_bytes).unwrap();

        let signing_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let wrong_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
        let pub_key_path = dir.join("release-signer.pub.jwk");
        let wrong_key_path = dir.join("wrong-signer.pub.jwk");
        fs::write(
            &pub_key_path,
            serde_json::to_string_pretty(signing_key.public_jwk()).unwrap(),
        )
        .unwrap();
        fs::write(
            &wrong_key_path,
            serde_json::to_string_pretty(wrong_key.public_jwk()).unwrap(),
        )
        .unwrap();

        let manifest = passgrant_core::generate_release_manifest(
            "kandotrun/passgrant",
            "0123456789abcdef0123456789abcdef01234567",
            "v0.1.0",
            "2026-12-21T00:00:00Z",
            &[passgrant_core::ManifestFileInput {
                path: "/assets/app.js",
                content: js_bytes,
                content_type: Some("application/javascript"),
            }],
        )
        .unwrap();
        let signed = passgrant_core::sign_release_manifest(manifest, &signing_key, None).unwrap();
        let signed_bytes = serde_json::to_vec_pretty(&signed).unwrap();
        let signed_path = dir.join("passgrant-manifest.signed.json");
        fs::write(&signed_path, &signed_bytes).unwrap();

        let statement = passgrant_core::InTotoStatement {
            statement_type: passgrant_core::IN_TOTO_STATEMENT_V1_TYPE.to_string(),
            subject: vec![passgrant_core::InTotoSubject {
                name: "passgrant-manifest.signed.json".to_string(),
                digest: passgrant_core::InTotoSubjectDigest {
                    sha256: sha256_hex(&signed_bytes),
                },
            }],
            predicate_type: passgrant_core::SLSA_PROVENANCE_V1_PREDICATE_TYPE.to_string(),
            predicate: json!({
                "buildDefinition": {
                    "externalParameters": {
                        "workflow": {
                            "repository": "https://github.com/kandotrun/passgrant",
                            "ref": "refs/tags/v0.1.0",
                            "path": ".github/workflows/release.yml"
                        }
                    }
                }
            }),
        };
        let bundle =
            passgrant_core::create_signed_attestation_bundle(&statement, &signing_key, None)
                .unwrap();
        let bundle_path = dir.join("attestation.sigstore.json");
        fs::write(&bundle_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();

        // Clean verification succeeds
        run(Cli::parse_from([
            "passgrant",
            "verify-manifest",
            "--manifest",
            signed_path.to_str().unwrap(),
            "--dir",
            dir.join("site").to_str().unwrap(),
            "--pinned-key",
            pub_key_path.to_str().unwrap(),
            "--attestation",
            bundle_path.to_str().unwrap(),
            "--expected-repo",
            "kandotrun/passgrant",
            "--expected-workflow",
            ".github/workflows/release.yml",
            "--expected-ref",
            "refs/tags/v0.1.0",
        ]))
        .unwrap();

        // Unknown pinned key fails closed
        assert!(run(Cli::parse_from([
            "passgrant",
            "verify-manifest",
            "--manifest",
            signed_path.to_str().unwrap(),
            "--dir",
            dir.join("site").to_str().unwrap(),
            "--pinned-key",
            wrong_key_path.to_str().unwrap(),
        ]))
        .is_err());

        // Wrong expected repository fails closed
        assert!(run(Cli::parse_from([
            "passgrant",
            "verify-manifest",
            "--manifest",
            signed_path.to_str().unwrap(),
            "--dir",
            dir.join("site").to_str().unwrap(),
            "--pinned-key",
            pub_key_path.to_str().unwrap(),
            "--attestation",
            bundle_path.to_str().unwrap(),
            "--expected-repo",
            "attacker/passgrant",
        ]))
        .is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
