#![forbid(unsafe_code)]

//! Safe Rust FFI / UniFFI contract facade for Phase 2 mobile & multi-language SDKs
//! (`PassgrantKit` Swift, `passgrant-kmp` Kotlin Multiplatform, React Native, Python native).
//!
//! Every exported function uses flat value types + JSON contracts matching `src/passgrant.udl`,
//! so UniFFI scaffolding can expose them directly without leaking Rust-specific generics or lifetimes.

use passgrant_core::{
    canonicalize_value, compute_action_digest as core_action_digest,
    compute_body_hash as core_body_hash, compute_jwk_thumbprint as core_jkt,
    compute_mandate_digest as core_mandate_digest,
    compute_revoke_challenge as core_revoke_challenge, create_dpop_proof as core_create_dpop,
    derive_verification_code, issue_sub_mandate, unwrap_secret_from_ecdh_envelope,
    unwrap_secret_with_prf, verify_mandate_chain as core_verify_chain,
    verify_webauthn_assertion as core_verify_assertion, wrap_secret_for_ecdh_recipient,
    wrap_secret_with_prf, ActionDigestInput, AgentKeyAlgorithm, AgentKeyPair, CreateDpopParams,
    CredentialStore, EcdhKeyPair, EcdhWrappedEnvelope, IssueSubMandateParams, MandateChain,
    MandateConstraints, MandateEnvelope, MandatePayload, MemoryStore, PassgrantError,
    PrfWrappedBlob, PrivateJwk, PublicJwk, RevocationStore, StoredCredential,
    VerifyAssertionParams, VerifyMandateChainParams, WebAuthnAssertionPayload,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Canonical UniFFI UDL interface definition embedded for build-time codegen & contract tests.
pub const UNIFFI_UDL_SCHEMA: &str = include_str!("passgrant.udl");

#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FfiError {
    #[error("invalid input ({code}): {message}")]
    InvalidInput { code: String, message: String },
    #[error("crypto failure ({code}): {message}")]
    CryptoFailure { code: String, message: String },
    #[error("verification failed ({code}): {message}")]
    VerificationFailed { code: String, message: String },
    #[error("revoked ({code}): {message}")]
    Revoked { code: String, message: String },
    #[error("expired ({code}): {message}")]
    Expired { code: String, message: String },
    #[error("replay detected ({code}): {message}")]
    ReplayDetected { code: String, message: String },
}

impl From<PassgrantError> for FfiError {
    fn from(err: PassgrantError) -> Self {
        match err.code.as_str() {
            "mandate_revoked" => FfiError::Revoked {
                code: err.code,
                message: err.message,
            },
            "mandate_expired" | "dpop_expired" | "approval_expired" => FfiError::Expired {
                code: err.code,
                message: err.message,
            },
            "dpop_replay" | "invalid_or_consumed_approval_proof" => FfiError::ReplayDetected {
                code: err.code,
                message: err.message,
            },
            c if err.status == 400 || c.starts_with("invalid_") || c.starts_with("jcs_") => {
                FfiError::InvalidInput {
                    code: err.code,
                    message: err.message,
                }
            }
            c if c.contains("decrypt") || c.contains("encrypt") || c.contains("hkdf") => {
                FfiError::CryptoFailure {
                    code: err.code,
                    message: err.message,
                }
            }
            _ => FfiError::VerificationFailed {
                code: err.code,
                message: err.message,
            },
        }
    }
}

pub type FfiResult<T> = std::result::Result<T, FfiError>;

fn invalid_json(e: serde_json::Error) -> FfiError {
    FfiError::InvalidInput {
        code: "invalid_json".to_string(),
        message: e.to_string(),
    }
}

/// Generated keypair result; `private_jwk_json` is zeroized on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct FfiKeyPairSummary {
    #[zeroize(skip)]
    pub algorithm: String,
    #[zeroize(skip)]
    pub jkt: String,
    #[zeroize(skip)]
    pub public_jwk_json: String,
    pub private_jwk_json: String,
}

impl std::fmt::Debug for FfiKeyPairSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FfiKeyPairSummary")
            .field("algorithm", &self.algorithm)
            .field("jkt", &self.jkt)
            .field("private_jwk_json", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiActionDigestResult {
    pub action_digest: String,
    pub verification_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiDpopResult {
    pub proof: String,
    pub payload_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiVerifiedMandateSummary {
    pub depth: u32,
    pub subject: String,
    pub rp_id: String,
    pub root_mandate_id: String,
    pub leaf_mandate_id: String,
    pub leaf_agent_jkt: String,
    pub scopes: Vec<String>,
    pub step_up_scopes: Vec<String>,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiVerifiedAssertionSummary {
    pub credential_id: String,
    pub sign_count: u32,
    pub user_present: bool,
    pub user_verified: bool,
}

pub fn canonicalize_json(json_str: &str) -> FfiResult<String> {
    let val: Value = serde_json::from_str(json_str).map_err(invalid_json)?;
    Ok(canonicalize_value(&val)?)
}

pub fn compute_jwk_thumbprint(public_jwk_json: &str) -> FfiResult<String> {
    let jwk: PublicJwk = serde_json::from_str(public_jwk_json).map_err(invalid_json)?;
    Ok(core_jkt(&jwk)?)
}

pub fn generate_agent_keypair(algorithm: &str) -> FfiResult<FfiKeyPairSummary> {
    let alg = match algorithm {
        "Ed25519" | "ed25519" => AgentKeyAlgorithm::Ed25519,
        "ES256" | "es256" => AgentKeyAlgorithm::ES256,
        other => {
            return Err(FfiError::InvalidInput {
                code: "unsupported_algorithm".to_string(),
                message: format!("Unsupported algorithm '{other}'; expected Ed25519 or ES256"),
            });
        }
    };
    let pair = AgentKeyPair::generate(alg)?;
    let pub_json = serde_json::to_string(pair.public_jwk()).map_err(invalid_json)?;
    let priv_jwk = pair.to_private_jwk();
    let priv_json = serde_json::to_string(&priv_jwk).map_err(invalid_json)?;
    Ok(FfiKeyPairSummary {
        algorithm: match alg {
            AgentKeyAlgorithm::Ed25519 => "Ed25519".to_string(),
            AgentKeyAlgorithm::ES256 => "ES256".to_string(),
        },
        jkt: pair.jkt().to_string(),
        public_jwk_json: pub_json,
        private_jwk_json: priv_json,
    })
}

pub fn compute_mandate_digest(mandate_payload_json: &str) -> FfiResult<String> {
    let payload: MandatePayload =
        serde_json::from_str(mandate_payload_json).map_err(invalid_json)?;
    Ok(core_mandate_digest(&payload)?)
}

pub fn compute_action_digest_and_code(action_input_json: &str) -> FfiResult<FfiActionDigestResult> {
    let input: ActionDigestInput = serde_json::from_str(action_input_json).map_err(invalid_json)?;
    let action_digest = core_action_digest(&input)?;
    let verification_code = derive_verification_code(&action_digest);
    Ok(FfiActionDigestResult {
        action_digest,
        verification_code,
    })
}

pub fn compute_revoke_challenge(mandate_id: &str) -> String {
    core_revoke_challenge(mandate_id)
}

pub fn compute_body_hash(body: &[u8]) -> String {
    core_body_hash(Some(body))
}

pub fn create_dpop_proof(
    private_jwk_json: &str,
    method: &str,
    url: &str,
    body: &[u8],
    iat: i64,
    jti: Option<String>,
) -> FfiResult<FfiDpopResult> {
    let priv_jwk: PrivateJwk = serde_json::from_str(private_jwk_json).map_err(invalid_json)?;
    let pair = AgentKeyPair::from_private_jwk(&priv_jwk)?;
    let (proof, payload) = core_create_dpop(CreateDpopParams {
        key_pair: &pair,
        method,
        url,
        body: Some(body),
        iat,
        jti,
    })?;
    let payload_json = serde_json::to_string(&payload).map_err(invalid_json)?;
    Ok(FfiDpopResult {
        proof,
        payload_json,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn issue_sub_mandate_json(
    parent_envelope_json: &str,
    parent_private_jwk_json: &str,
    child_public_jwk_json: &str,
    scopes: Vec<String>,
    step_up_scopes: Vec<String>,
    constraints_json: Option<String>,
    max_depth: Option<u32>,
    mandate_id: Option<String>,
    issued_at: i64,
    expires_at: i64,
) -> FfiResult<String> {
    let parent: MandateEnvelope =
        serde_json::from_str(parent_envelope_json).map_err(invalid_json)?;
    let parent_priv: PrivateJwk =
        serde_json::from_str(parent_private_jwk_json).map_err(invalid_json)?;
    let parent_pair = AgentKeyPair::from_private_jwk(&parent_priv)?;
    let child_pub: PublicJwk = serde_json::from_str(child_public_jwk_json).map_err(invalid_json)?;
    let constraints: Option<MandateConstraints> = match constraints_json {
        Some(raw) => Some(serde_json::from_str(&raw).map_err(invalid_json)?),
        None => None,
    };

    let sub = issue_sub_mandate(IssueSubMandateParams {
        parent: &parent,
        parent_key_pair: &parent_pair,
        child_agent_public_key: child_pub,
        mandate_id,
        scopes,
        step_up_scopes,
        constraints,
        max_depth,
        issued_at,
        expires_at,
    })?;
    serde_json::to_string(&sub).map_err(invalid_json)
}

pub fn verify_mandate_chain(
    chain_json: &str,
    expected_rp_id: &str,
    expected_origins: Vec<String>,
    credentials_json: &str,
    revoked_ids: Vec<String>,
    now: i64,
) -> FfiResult<FfiVerifiedMandateSummary> {
    let chain: MandateChain = serde_json::from_str(chain_json).map_err(invalid_json)?;
    let creds: Vec<StoredCredential> =
        serde_json::from_str(credentials_json).map_err(invalid_json)?;
    let mut cred_store = MemoryStore::new();
    for c in creds {
        cred_store.save_credential(c);
    }
    let mut rev_store = MemoryStore::new();
    for id in revoked_ids {
        rev_store.revoke(&id, now, None);
    }

    let verified = core_verify_chain(VerifyMandateChainParams {
        chain: &chain,
        expected_rp_id,
        expected_origins: &expected_origins,
        credential_store: &mut cred_store,
        revocation_store: &rev_store,
        now,
        update_sign_count: false,
    })?;

    Ok(FfiVerifiedMandateSummary {
        depth: verified.depth,
        subject: verified.subject,
        rp_id: verified.rp_id,
        root_mandate_id: verified.root_mandate_id,
        leaf_mandate_id: verified.leaf_mandate_id,
        leaf_agent_jkt: verified.leaf_agent_jkt,
        scopes: verified.scopes,
        step_up_scopes: verified.step_up_scopes,
        expires_at: verified.expires_at,
    })
}

pub fn verify_webauthn_assertion(
    assertion_json: &str,
    credential_json: &str,
    expected_challenge: &str,
    expected_rp_id: &str,
    expected_origins: Vec<String>,
) -> FfiResult<FfiVerifiedAssertionSummary> {
    let assertion: WebAuthnAssertionPayload =
        serde_json::from_str(assertion_json).map_err(invalid_json)?;
    let credential: StoredCredential =
        serde_json::from_str(credential_json).map_err(invalid_json)?;
    let verified = core_verify_assertion(&VerifyAssertionParams {
        assertion: &assertion,
        credential: &credential,
        expected_challenge,
        expected_rp_id,
        expected_origins: &expected_origins,
    })?;
    Ok(FfiVerifiedAssertionSummary {
        credential_id: verified.credential_id,
        sign_count: verified.sign_count,
        user_present: verified.user_present,
        user_verified: verified.user_verified,
    })
}

pub fn wrap_secret_with_prf_json(
    prf_output: &[u8],
    plaintext: &[u8],
    context: &str,
) -> FfiResult<String> {
    let blob = wrap_secret_with_prf(prf_output, plaintext, context, None, None)?;
    serde_json::to_string(&blob).map_err(invalid_json)
}

pub fn unwrap_secret_with_prf_json(
    prf_output: &[u8],
    blob_json: &str,
    expected_context: Option<String>,
) -> FfiResult<Vec<u8>> {
    let blob: PrfWrappedBlob = serde_json::from_str(blob_json).map_err(invalid_json)?;
    let plain = unwrap_secret_with_prf(prf_output, &blob, expected_context.as_deref())?;
    Ok(plain.to_vec())
}

pub fn wrap_secret_for_ecdh_json(
    recipient_public_key_raw: &str,
    plaintext: &[u8],
    context: &str,
) -> FfiResult<String> {
    let env = wrap_secret_for_ecdh_recipient(recipient_public_key_raw, plaintext, context)?;
    serde_json::to_string(&env).map_err(invalid_json)
}

pub fn unwrap_secret_from_ecdh_json(
    recipient_private_jwk_json: &str,
    envelope_json: &str,
    expected_context: Option<String>,
) -> FfiResult<Vec<u8>> {
    let priv_jwk: PrivateJwk =
        serde_json::from_str(recipient_private_jwk_json).map_err(invalid_json)?;
    let ecdh = EcdhKeyPair::from_private_jwk(&priv_jwk)?;
    let env: EcdhWrappedEnvelope = serde_json::from_str(envelope_json).map_err(invalid_json)?;
    let plain = unwrap_secret_from_ecdh_envelope(&ecdh, &env, expected_context.as_deref())?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use passgrant_core::{random_bytes, sign_webauthn_assertion, CoseAlgorithm, FLAG_UP, FLAG_UV};

    #[test]
    fn ffi_contract_roundtrip_and_udl_schema_present() {
        assert!(UNIFFI_UDL_SCHEMA.contains("namespace passgrant_ffi"));
        assert!(UNIFFI_UDL_SCHEMA.contains("verify_mandate_chain"));

        // Keygen + JKT + DPoP
        let kp = generate_agent_keypair("Ed25519").unwrap();
        assert_eq!(compute_jwk_thumbprint(&kp.public_jwk_json).unwrap(), kp.jkt);

        let dpop = create_dpop_proof(
            &kp.private_jwk_json,
            "POST",
            "https://api.example/v1/deploy",
            br#"{"env":"prod"}"#,
            1_766_200_200,
            Some("jti_ffi_test_01".to_string()),
        )
        .unwrap();
        assert!(dpop.proof.contains('.'));

        // ActionDigest + VerificationCode
        let action = compute_action_digest_and_code(
            r#"{
                "rpId":"passgrant.example",
                "method":"POST",
                "path":"/api/v1/deployments?dryRun=0",
                "bodyHash":"r4rTlRC1puGILQw01NfC_a4vDMMdSGrBslWbhcyRsB0",
                "summary":{"title":"Deploy release v2.4.0 to production","agentName":"nightly-release-bot","resource":"prod-cluster-tokyo","risk":"high"},
                "agentJkt":"FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
                "rootMandateId":"mnd_root_001",
                "idempotencyKey":"idk_deploy_v240_001"
            }"#,
        )
        .unwrap();
        assert_eq!(
            action.action_digest,
            "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
        );
        assert_eq!(action.verification_code, "KHPP-59FT");

        // WebAuthn assertion via FFI JSON contract
        let passkey = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
        let cred = StoredCredential {
            credential_id: "cred_ffi_1".to_string(),
            subject: "sub_ffi".to_string(),
            rp_id: "passgrant.example".to_string(),
            alg: CoseAlgorithm::Es256,
            public_key_jwk: passkey.public_jwk().clone(),
            sign_count: 0,
            label: None,
            created_at: 1_766_200_000,
            last_used_at: None,
        };
        let assertion = sign_webauthn_assertion(
            &passkey,
            "cred_ffi_1",
            "passgrant.example",
            "https://passgrant.example",
            &action.action_digest,
            FLAG_UP | FLAG_UV,
            1,
            true,
        )
        .unwrap();
        let verified = verify_webauthn_assertion(
            &serde_json::to_string(&assertion).unwrap(),
            &serde_json::to_string(&cred).unwrap(),
            &action.action_digest,
            "passgrant.example",
            vec!["https://passgrant.example".to_string()],
        )
        .unwrap();
        assert!(verified.user_verified);

        // PRF & ECDH wrap/unwrap via FFI
        let prf = random_bytes(32);
        let blob_json = wrap_secret_with_prf_json(&prf, b"ffi-secret", "ctx:1").unwrap();
        let plain =
            unwrap_secret_with_prf_json(&prf, &blob_json, Some("ctx:1".to_string())).unwrap();
        assert_eq!(plain, b"ffi-secret");

        let ecdh = EcdhKeyPair::generate().unwrap();
        let env_json =
            wrap_secret_for_ecdh_json(ecdh.public_key_raw(), b"ecdh-secret", "pair:1").unwrap();
        let ecdh_priv_json = serde_json::to_string(&ecdh.to_private_jwk()).unwrap();
        let plain2 =
            unwrap_secret_from_ecdh_json(&ecdh_priv_json, &env_json, Some("pair:1".to_string()))
                .unwrap();
        assert_eq!(plain2, b"ecdh-secret");
    }
}
