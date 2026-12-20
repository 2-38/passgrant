#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use passgrant_core::{
    base64url_decode, compute_action_digest, compute_body_hash, compute_jwk_thumbprint,
    create_dpop_proof, derive_verification_code, encode_mandate_chain_header, issue_sub_mandate,
    random_id, unwrap_secret_from_ecdh_envelope, unwrap_secret_with_prf,
    verify_conformance_vectors_str, verify_dpop_proof, verify_dpop_signature_only,
    verify_mandate_chain, verify_manifest_assets, verify_sub_mandate_hops,
    wrap_secret_for_ecdh_recipient, wrap_secret_with_prf, ActionDigestInput, ActionSummary,
    AgentKeyAlgorithm, AgentKeyPair, ApprovalRequiredPayload, CreateDpopParams, CredentialStore,
    EcdhKeyPair, EcdhWrappedEnvelope, IssueSubMandateParams, MandateChain, MandateConstraints,
    MandateEnvelope, MemoryStore, PassgrantError, PrfWrappedBlob, PrivateJwk, PublicJwk,
    ReleaseBuildManifest, RevocationStore, StoredCredential, VerifyDpopParams,
    VerifyMandateChainParams, DEFAULT_DPOP_CLOCK_SKEW_SECONDS, DEFAULT_DPOP_MAX_AGE_SECONDS,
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
    /// Generate a new keypair; writes private key with 0600 permissions and prints only the JWK Thumbprint
    Keygen {
        /// Key algorithm: ed25519 (default), es256, or ecdh-p256
        #[arg(long, value_enum, default_value_t = KeyAlgArg::Ed25519)]
        alg: KeyAlgArg,
        /// Output path for the private JWK JSON (written with 0600 permissions on Unix)
        #[arg(long, short = 'o', default_value = "passgrant-agent.jwk")]
        out: PathBuf,
        /// Optional output path for the public JWK JSON (or raw P-256 JSON for ecdh-p256)
        #[arg(long)]
        public_out: Option<PathBuf>,
        /// Overwrite existing output file
        #[arg(long)]
        force: bool,
    },
    /// Compute RFC 7638 SHA-256 JWK Thumbprint (jkt) from a public or private JWK file
    Jkt {
        /// Path to public or private JWK JSON file
        jwk_path: PathBuf,
    },
    /// Issue an offline attenuated Sub-Mandate signed by the parent agent key
    Attenuate {
        /// Parent agent private JWK JSON file
        #[arg(long)]
        parent_key: PathBuf,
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
        /// Agent private JWK JSON file
        #[arg(long)]
        key: PathBuf,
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
        /// Recipient P-256 private JWK JSON file (enables ECDH-P256 mode)
        #[arg(long)]
        recipient_key: Option<PathBuf>,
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
        /// Leaf agent private JWK JSON file
        #[arg(long)]
        key: PathBuf,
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
        /// Explicit Idempotency-Key header (generated randomly if omitted)
        #[arg(long)]
        idempotency_key: Option<String>,
        /// Do not wait on HTTP 428; print 428 response and exit
        #[arg(long)]
        no_wait: bool,
        /// Maximum seconds to wait for human Step-Up approval
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Fail-Closed verification of a ReleaseBuildManifest against a live HTTPS origin or local directory
    VerifyManifest {
        /// Path to passgrant-manifest.json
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
    },
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn write_secret_file(path: &Path, bytes: &[u8], force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "Refusing to overwrite existing file '{}' (pass --force to overwrite)",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create parent directory: {e}"))?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to chmod 0600 '{}': {e}", path.display()))?;
    }

    #[cfg(not(unix))]
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .map_err(|e| format!("Failed to open '{}': {e}", path.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("Failed to write '{}': {e}", path.display()))?;
    }

    Ok(())
}

fn read_private_jwk(path: &Path) -> Result<PrivateJwk, String> {
    let raw = Zeroizing::new(
        fs::read_to_string(path)
            .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?,
    );
    serde_json::from_str(&raw).map_err(|e| format!("Invalid private JWK JSON: {e}"))
}

fn read_public_jwk(path: &Path) -> Result<PublicJwk, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read '{}': {e}", path.display()))?;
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

fn send_signed_http(
    agent: &ureq::Agent,
    key_pair: &AgentKeyPair,
    chain_header: &str,
    method: &str,
    url: &str,
    body: Option<&[u8]>,
    extra_headers: &[(String, String)],
) -> Result<(u16, Option<String>, String), String> {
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

    let resp = match body {
        Some(bytes)
            if !method.eq_ignore_ascii_case("GET") && !method.eq_ignore_ascii_case("HEAD") =>
        {
            req.send_bytes(bytes)
        }
        _ => req.call(),
    };

    match resp {
        Ok(r) => {
            let status = r.status();
            let idem = r.header("Idempotency-Key").map(ToString::to_string);
            let text = r
                .into_string()
                .map_err(|e| format!("Failed reading response body: {e}"))?;
            Ok((status, idem, text))
        }
        Err(ureq::Error::Status(code, r)) => {
            let idem = r.header("Idempotency-Key").map(ToString::to_string);
            let text = r.into_string().unwrap_or_default();
            Ok((code, idem, text))
        }
        Err(ureq::Error::Transport(t)) => Err(format!("HTTP transport error: {t}")),
    }
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Commands::Keygen {
            alg,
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
                let priv_json = Zeroizing::new(
                    serde_json::to_string_pretty(&priv_jwk)
                        .map_err(|e| format!("Serialize error: {e}"))?,
                );
                write_secret_file(&out, priv_json.as_bytes(), force)?;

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
                let priv_json = Zeroizing::new(
                    serde_json::to_string_pretty(&priv_jwk)
                        .map_err(|e| format!("Serialize error: {e}"))?,
                );
                write_secret_file(&out, priv_json.as_bytes(), force)?;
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

        Commands::Jkt { jwk_path } => {
            let pub_jwk = read_public_jwk(&jwk_path)?;
            let jkt = compute_jwk_thumbprint(&pub_jwk).map_err(|e| e.to_string())?;
            println!("{jkt}");
            Ok(())
        }

        Commands::Attenuate {
            parent_key,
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
            let priv_jwk = read_private_jwk(&parent_key)?;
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
            method,
            url,
            body,
            body_file,
            iat,
            jti,
            json: as_json,
        } => {
            let priv_jwk = read_private_jwk(&key)?;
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
            expected_context,
            out,
        } => {
            let raw = fs::read_to_string(&blob)
                .map_err(|e| format!("Failed to read '{}': {e}", blob.display()))?;
            let plaintext = if let Some(key_path) = recipient_key {
                let priv_jwk = read_private_jwk(&key_path)?;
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
            let priv_jwk = read_private_jwk(&key)?;
            let pair = AgentKeyPair::from_private_jwk(&priv_jwk).map_err(|e| e.to_string())?;
            let chain_raw = fs::read_to_string(&chain)
                .map_err(|e| format!("Failed to read '{}': {e}", chain.display()))?;
            let parsed_chain: MandateChain =
                serde_json::from_str(&chain_raw).map_err(|e| format!("Invalid chain JSON: {e}"))?;
            let chain_header =
                encode_mandate_chain_header(&parsed_chain).map_err(|e| e.to_string())?;
            let body_bytes = read_body_opt(body, body_file)?;
            let method_upper = method.to_uppercase();
            let idem = idempotency_key.unwrap_or_else(|| random_id("idk", 16));

            let mut req_headers: Vec<(String, String)> = Vec::new();
            for h in &headers {
                let (name, val) = h
                    .split_once(':')
                    .ok_or_else(|| format!("Invalid header '{h}'; expected 'Name: Value'"))?;
                req_headers.push((name.trim().to_string(), val.trim().to_string()));
            }
            if body_bytes.is_some()
                && !req_headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                req_headers.push(("Content-Type".to_string(), content_type));
            }
            req_headers.push(("Idempotency-Key".to_string(), idem.clone()));

            let agent = ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(30))
                .build();

            let (status, resp_idem, resp_text) = send_signed_http(
                &agent,
                &pair,
                &chain_header,
                &method_upper,
                &url,
                body_bytes.as_deref(),
                &req_headers,
            )?;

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
            let effective_idem = resp_idem.unwrap_or(idem);
            eprintln!(
                "[passgrant] Step-Up approval required: code={} url={}",
                info.verification_code, info.approval_url
            );

            let deadline = Instant::now() + Duration::from_secs(timeout_secs);
            let poll_interval = Duration::from_millis(info.retry_after_ms.max(50));
            let approval_proof = loop {
                if Instant::now() >= deadline {
                    return Err("Timed out waiting for human Step-Up approval".to_string());
                }
                let (p_status, _, p_text) = send_signed_http(
                    &agent,
                    &pair,
                    &chain_header,
                    "GET",
                    &info.poll_url,
                    None,
                    &[],
                )?;
                if !(200..300).contains(&p_status) {
                    return Err(format!("Approval poll failed (HTTP {p_status}): {p_text}"));
                }
                let st: ApprovalStatusResponse = serde_json::from_str(&p_text)
                    .map_err(|e| format!("Invalid poll status JSON: {e}"))?;
                match st.status.as_str() {
                    "approved" => {
                        if let Some(proof) = st.approval_proof {
                            break proof;
                        }
                    }
                    "rejected" => return Err("Human approver rejected the action".to_string()),
                    "expired" => return Err("Approval request expired".to_string()),
                    _ => {}
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(poll_interval.min(remaining));
            };

            let mut retry_headers: Vec<(String, String)> = req_headers
                .into_iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("Idempotency-Key"))
                .collect();
            retry_headers.push(("Idempotency-Key".to_string(), effective_idem));
            retry_headers.push(("Approval-Proof".to_string(), approval_proof));

            let (final_status, _, final_text) = send_signed_http(
                &agent,
                &pair,
                &chain_header,
                &method_upper,
                &url,
                body_bytes.as_deref(),
                &retry_headers,
            )?;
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
        } => {
            let raw = fs::read_to_string(&manifest)
                .map_err(|e| format!("Failed to read '{}': {e}", manifest.display()))?;
            let parsed: ReleaseBuildManifest =
                serde_json::from_str(&raw).map_err(|e| format!("Invalid manifest JSON: {e}"))?;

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
    let cli = Cli::parse();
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

        let priv_jwk = read_private_jwk(&priv_path).unwrap();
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
    fn cli_request_handles_http_428_poll_and_approval_proof_replay() {
        use std::io::{Read, Write};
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

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let server_base = base_url.clone();

        let server_handle = thread::spawn(move || {
            for step in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap();
                let req_str = String::from_utf8_lossy(&buf[..n]);
                assert!(req_str.contains("DPoP:") || req_str.contains("dpop:"));
                assert!(
                    req_str.contains("X-Passgrant-Mandate:")
                        || req_str.contains("x-passgrant-mandate:")
                );

                let (status_line, extra_hdr, body) = match step {
                    0 => {
                        let body = json!({
                            "error": "approval_required",
                            "approvalId": "apr_mock_1",
                            "approvalUrl": format!("{server_base}/approve/apr_mock_1"),
                            "verificationCode": "KHPP-59FT",
                            "actionDigest": "mock_digest",
                            "summary": { "title": "Deploy prod", "risk": "high" },
                            "expiresAt": now + 300,
                            "pollUrl": format!("{server_base}/approvals/apr_mock_1/status"),
                            "retryAfterMs": 50
                        })
                        .to_string();
                        (
                            "HTTP/1.1 428 Precondition Required",
                            "Idempotency-Key: idk_fixed_1\r\n",
                            body,
                        )
                    }
                    1 => (
                        "HTTP/1.1 200 OK",
                        "",
                        json!({
                            "status": "approved",
                            "approvalProof": "apf_mock_proof_12345"
                        })
                        .to_string(),
                    ),
                    _ => {
                        assert!(
                            req_str.contains("Approval-Proof: apf_mock_proof_12345")
                                || req_str.contains("approval-proof: apf_mock_proof_12345")
                        );
                        assert!(
                            req_str.contains("Idempotency-Key: idk_fixed_1")
                                || req_str.contains("idempotency-key: idk_fixed_1")
                        );
                        (
                            "HTTP/1.1 200 OK",
                            "",
                            json!({ "deployed": true }).to_string(),
                        )
                    }
                };
                let resp = format!(
                    "{status_line}\r\nContent-Type: application/json\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let target_url = format!("{base_url}/api/v1/deployments");
        run(Cli::parse_from([
            "passgrant",
            "request",
            &target_url,
            "--key",
            key_path.to_str().unwrap(),
            "--chain",
            chain_path.to_str().unwrap(),
            "--method",
            "POST",
            "--body",
            r#"{"release":"v2.5.0"}"#,
            "--idempotency-key",
            "idk_fixed_1",
            "--timeout-secs",
            "10",
        ]))
        .unwrap();

        server_handle.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }
}
