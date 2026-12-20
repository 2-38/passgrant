use std::collections::BTreeSet;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::base64url::{base64url_decode, base64url_encode, constant_time_str_eq};
use crate::crypto::{compute_jwk_thumbprint, sha256_hex, verify_with_public_jwk, AgentKeyPair};
use crate::error::{PassgrantError, Result};
use crate::jcs::canonicalize_serializable;
use crate::types::{AgentKeyAlgorithm, PublicJwk};
use crate::webauthn::der_to_p1363;

/// Domain separation prefix for signed ReleaseBuildManifest payloads.
pub const DOMAIN_MANIFEST_V1: &str = "passgrant:manifest:v1:";
/// Standard Sigstore Bundle v0.3 media type.
pub const SIGSTORE_BUNDLE_MEDIA_TYPE_V03: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
/// Standard in-toto DSSE payload type.
pub const IN_TOTO_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Standard in-toto Statement v1 `_type`.
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
/// Default SLSA Provenance v1 `predicateType`.
pub const SLSA_PROVENANCE_V1_PREDICATE_TYPE: &str = "https://slsa.dev/provenance/v1";

/// Identical schema to `@passgrant/provenance`'s `ProvenanceAssetEntry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceAssetEntry {
    pub path: String,
    pub sha256: String,
    pub bytes: usize,
    #[serde(rename = "contentType", skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// Identical schema to `@passgrant/provenance`'s `ReleaseBuildManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseBuildManifest {
    pub v: u32,
    pub repository: String,
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    pub tag: String,
    #[serde(rename = "builtAt")]
    pub built_at: String,
    pub assets: Vec<ProvenanceAssetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerificationResult {
    pub ok: bool,
    pub repository: String,
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    pub tag: String,
    #[serde(rename = "checkedCount")]
    pub checked_count: usize,
    pub origin: String,
}

pub struct ManifestFileInput<'a> {
    pub path: &'a str,
    pub content: &'a [u8],
    pub content_type: Option<&'a str>,
}

/// Pinned public key entry for offline Fail-Closed manifest & attestation verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedPublicKey {
    #[serde(rename = "keyId", skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: PublicJwk,
}

impl PinnedPublicKey {
    pub fn effective_key_id(&self) -> Result<String> {
        match &self.key_id {
            Some(id) if !id.trim().is_empty() => Ok(id.clone()),
            _ => compute_jwk_thumbprint(&self.public_key_jwk),
        }
    }
}

/// Cryptographic signature block attached to a `SignedReleaseManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestSignature {
    pub alg: AgentKeyAlgorithm,
    #[serde(rename = "keyId")]
    pub key_id: String,
    /// Unpadded base64url signature (64-byte raw Ed25519 or P-256 P1363; ASN.1 DER also accepted for ES256 verify).
    pub signature: String,
}

/// Cryptographically signed wrapper around `ReleaseBuildManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReleaseManifest {
    pub v: u32,
    pub manifest: ReleaseBuildManifest,
    pub signature: ManifestSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifestVerificationResult {
    pub ok: bool,
    pub repository: String,
    #[serde(rename = "commitSha")]
    pub commit_sha: String,
    pub tag: String,
    #[serde(rename = "manifestDigest")]
    pub manifest_digest: String,
    #[serde(rename = "verifiedKeyId")]
    pub verified_key_id: String,
    pub alg: AgentKeyAlgorithm,
}

pub struct VerifySignedManifestParams<'a> {
    pub signed: &'a SignedReleaseManifest,
    pub pinned_keys: &'a [PinnedPublicKey],
    pub expected_repository: Option<&'a str>,
    pub expected_tag: Option<&'a str>,
    pub expected_commit_sha: Option<&'a str>,
}

/// DSSE signature entry inside a Sigstore / GitHub Artifact Attestation bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseSignatureEntry {
    #[serde(default)]
    pub keyid: String,
    pub sig: String,
}

/// DSSE envelope (`application/vnd.in-toto+json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignatureEntry>,
}

/// Sigstore / GitHub Artifact Attestation bundle containing a DSSE envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SigstoreAttestationBundle {
    #[serde(rename = "mediaType", skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    #[serde(
        rename = "verificationMaterial",
        skip_serializing_if = "Option::is_none"
    )]
    pub verification_material: Option<Value>,
    #[serde(rename = "dsseEnvelope")]
    pub dsse_envelope: DsseEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubjectDigest {
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: InTotoSubjectDigest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: Value,
}

pub struct VerifyGitHubAttestationParams<'a> {
    pub bundle: &'a SigstoreAttestationBundle,
    pub pinned_keys: &'a [PinnedPublicKey],
    pub expected_subject_sha256: &'a str,
    pub expected_subject_name: Option<&'a str>,
    pub expected_predicate_type: Option<&'a str>,
    pub expected_repository: &'a str,
    pub expected_workflow_path: Option<&'a str>,
    pub expected_workflow_ref: Option<&'a str>,
    pub expected_builder_id: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedAttestationResult {
    pub ok: bool,
    #[serde(rename = "subjectName")]
    pub subject_name: String,
    #[serde(rename = "subjectSha256")]
    pub subject_sha256: String,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub repository: String,
    #[serde(rename = "workflowPath", skip_serializing_if = "Option::is_none")]
    pub workflow_path: Option<String>,
    #[serde(rename = "workflowRef", skip_serializing_if = "Option::is_none")]
    pub workflow_ref: Option<String>,
    #[serde(rename = "builderId", skip_serializing_if = "Option::is_none")]
    pub builder_id: Option<String>,
    #[serde(rename = "verifiedKeyId")]
    pub verified_key_id: String,
}

/// Deterministically builds a `ReleaseBuildManifest` matching `@passgrant/provenance`.
pub fn generate_release_manifest(
    repository: &str,
    commit_sha: &str,
    tag: &str,
    built_at: &str,
    files: &[ManifestFileInput<'_>],
) -> Result<ReleaseBuildManifest> {
    if !is_valid_repository(repository) {
        return Err(PassgrantError::bad_request(
            "invalid_repository",
            "Repository must be in 'owner/repo' format",
        ));
    }
    if commit_sha.len() != 40 || !commit_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PassgrantError::bad_request(
            "invalid_commit_sha",
            "commitSha must be a 40-char hex SHA-1",
        ));
    }
    if files.is_empty() {
        return Err(PassgrantError::bad_request(
            "empty_manifest",
            "Manifest must contain at least one asset",
        ));
    }

    let mut sorted: Vec<&ManifestFileInput<'_>> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(b.path));

    let mut seen = BTreeSet::new();
    let mut assets = Vec::with_capacity(sorted.len());
    for file in sorted {
        if !file.path.starts_with('/') {
            return Err(PassgrantError::bad_request(
                "invalid_asset_path",
                format!("Asset path must start with '/': {}", file.path),
            ));
        }
        if !seen.insert(file.path) {
            return Err(PassgrantError::bad_request(
                "duplicate_asset_path",
                format!("Duplicate asset path: {}", file.path),
            ));
        }
        assets.push(ProvenanceAssetEntry {
            path: file.path.to_string(),
            sha256: sha256_hex(file.content),
            bytes: file.content.len(),
            content_type: file.content_type.map(ToString::to_string),
        });
    }

    Ok(ReleaseBuildManifest {
        v: 1,
        repository: repository.to_string(),
        commit_sha: commit_sha.to_ascii_lowercase(),
        tag: tag.to_string(),
        built_at: built_at.to_string(),
        assets,
    })
}

/// Validates structural invariants of a `ReleaseBuildManifest` (fail-closed).
pub fn validate_manifest_structure(manifest: &ReleaseBuildManifest) -> Result<()> {
    if manifest.v != 1 || manifest.assets.is_empty() {
        return Err(PassgrantError::bad_request(
            "invalid_manifest",
            "Malformed or empty ReleaseBuildManifest",
        ));
    }
    if !is_valid_repository(&manifest.repository) {
        return Err(PassgrantError::bad_request(
            "invalid_repository",
            "Manifest repository must be in 'owner/repo' format",
        ));
    }
    if manifest.commit_sha.len() != 40
        || !manifest.commit_sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PassgrantError::bad_request(
            "invalid_commit_sha",
            "Manifest commitSha must be a 40-char hex SHA-1",
        ));
    }
    for entry in &manifest.assets {
        if !entry.path.starts_with('/')
            || entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(PassgrantError::bad_request(
                "invalid_manifest_entry",
                format!("Invalid manifest entry for {}", entry.path),
            ));
        }
    }
    Ok(())
}

/// Computes the domain-separated RFC 8785 JCS signing input for a `ReleaseBuildManifest`.
pub fn manifest_signing_input(manifest: &ReleaseBuildManifest) -> Result<Vec<u8>> {
    validate_manifest_structure(manifest)?;
    let canonical = canonicalize_serializable(manifest)?;
    Ok(format!("{DOMAIN_MANIFEST_V1}{canonical}").into_bytes())
}

/// Computes the deterministic lowercase SHA-256 hex digest of a canonicalized `ReleaseBuildManifest`.
pub fn compute_manifest_digest(manifest: &ReleaseBuildManifest) -> Result<String> {
    Ok(sha256_hex(&manifest_signing_input(manifest)?))
}

/// Cryptographically signs a `ReleaseBuildManifest` using Ed25519 or ECDSA P-256 (`ES256`).
pub fn sign_release_manifest(
    manifest: ReleaseBuildManifest,
    signing_key: &AgentKeyPair,
    key_id: Option<String>,
) -> Result<SignedReleaseManifest> {
    let input = manifest_signing_input(&manifest)?;
    let sig = signing_key.sign(&input)?;
    let effective_key_id = key_id.unwrap_or_else(|| signing_key.jkt().to_string());
    Ok(SignedReleaseManifest {
        v: 1,
        manifest,
        signature: ManifestSignature {
            alg: signing_key.algorithm(),
            key_id: effective_key_id,
            signature: base64url_encode(&sig),
        },
    })
}

/// Offline Fail-Closed verification of a `SignedReleaseManifest` against pinned public keys.
pub fn verify_signed_release_manifest(
    params: &VerifySignedManifestParams<'_>,
) -> Result<SignedManifestVerificationResult> {
    if params.signed.v != 1 {
        return Err(PassgrantError::forbidden(
            "invalid_signed_manifest",
            "SignedReleaseManifest version must be 1",
        ));
    }
    validate_manifest_structure(&params.signed.manifest)?;

    if params.pinned_keys.is_empty() {
        return Err(PassgrantError::forbidden(
            "empty_pinned_keys",
            "At least one pinned public key is required for Fail-Closed verification",
        ));
    }

    if let Some(expected_repo) = params.expected_repository {
        if normalize_repository_id(&params.signed.manifest.repository)
            != normalize_repository_id(expected_repo)
        {
            return Err(PassgrantError::forbidden(
                "repository_mismatch",
                format!(
                    "Manifest repository '{}' does not match expected '{expected_repo}'",
                    params.signed.manifest.repository
                ),
            ));
        }
    }
    if let Some(expected_tag) = params.expected_tag {
        if params.signed.manifest.tag != expected_tag {
            return Err(PassgrantError::forbidden(
                "tag_mismatch",
                format!(
                    "Manifest tag '{}' does not match expected '{expected_tag}'",
                    params.signed.manifest.tag
                ),
            ));
        }
    }
    if let Some(expected_commit) = params.expected_commit_sha {
        if !constant_time_str_eq(
            &params.signed.manifest.commit_sha.to_ascii_lowercase(),
            &expected_commit.to_ascii_lowercase(),
        ) {
            return Err(PassgrantError::forbidden(
                "commit_sha_mismatch",
                "Manifest commitSha does not match expected commit",
            ));
        }
    }

    let mut matched_key: Option<(&PinnedPublicKey, String)> = None;
    for candidate in params.pinned_keys {
        let cid = candidate.effective_key_id()?;
        if constant_time_str_eq(&cid, &params.signed.signature.key_id) {
            matched_key = Some((candidate, cid));
            break;
        }
    }
    let (pinned, verified_key_id) = matched_key.ok_or_else(|| {
        PassgrantError::forbidden(
            "unknown_signing_key",
            format!(
                "Manifest signing keyId '{}' is not in pinned keys",
                params.signed.signature.key_id
            ),
        )
    })?;

    assert_alg_matches_jwk(params.signed.signature.alg, &pinned.public_key_jwk)?;

    let signing_input = manifest_signing_input(&params.signed.manifest)?;
    let raw_sig = base64url_decode(&params.signed.signature.signature).map_err(|_| {
        PassgrantError::forbidden(
            "invalid_manifest_signature",
            "Invalid base64url encoding in manifest signature",
        )
    })?;
    let verified =
        verify_signature_bytes_with_jwk(&pinned.public_key_jwk, &raw_sig, &signing_input)?;
    if !verified {
        return Err(PassgrantError::forbidden(
            "invalid_manifest_signature",
            "Manifest cryptographic signature verification failed",
        ));
    }

    Ok(SignedManifestVerificationResult {
        ok: true,
        repository: params.signed.manifest.repository.clone(),
        commit_sha: params.signed.manifest.commit_sha.clone(),
        tag: params.signed.manifest.tag.clone(),
        manifest_digest: sha256_hex(&signing_input),
        verified_key_id,
        alg: params.signed.signature.alg,
    })
}

/// Computes the DSSE v1 Pre-Authentication Encoding (PAE) per the DSSE / Sigstore specification:
/// `DSSEv1 <len(type)> <type> <len(payload)> <payload>`.
pub fn dsse_pre_auth_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Creates a signed Sigstore / GitHub Artifact Attestation DSSE bundle for an in-toto Statement v1.
pub fn create_signed_attestation_bundle(
    statement: &InTotoStatement,
    signing_key: &AgentKeyPair,
    key_id: Option<String>,
) -> Result<SigstoreAttestationBundle> {
    let payload_bytes = serde_json::to_vec(statement).map_err(|e| {
        PassgrantError::bad_request(
            "invalid_statement",
            format!("Failed to serialize in-toto statement: {e}"),
        )
    })?;
    let pae = dsse_pre_auth_encoding(IN_TOTO_PAYLOAD_TYPE, &payload_bytes);
    let sig = signing_key.sign(&pae)?;
    let kid = key_id.unwrap_or_else(|| signing_key.jkt().to_string());
    Ok(SigstoreAttestationBundle {
        media_type: Some(SIGSTORE_BUNDLE_MEDIA_TYPE_V03.to_string()),
        verification_material: None,
        dsse_envelope: DsseEnvelope {
            payload_type: IN_TOTO_PAYLOAD_TYPE.to_string(),
            payload: STANDARD.encode(&payload_bytes),
            signatures: vec![DsseSignatureEntry {
                keyid: kid,
                sig: STANDARD.encode(&sig),
            }],
        },
    })
}

/// Offline Fail-Closed verification of a GitHub Artifact Attestation / Sigstore DSSE bundle.
/// Verifies:
/// 1. DSSE envelope structure and PAE cryptographic signature (Ed25519 or ES256 raw/DER) against pinned keys.
/// 2. in-toto Statement v1 `_type` and `predicateType`.
/// 3. Subject SHA-256 digest (and optional subject name) in constant time.
/// 4. GitHub repository identity and optional workflow path / ref / builder ID.
pub fn verify_github_attestation_bundle(
    params: &VerifyGitHubAttestationParams<'_>,
) -> Result<VerifiedAttestationResult> {
    if params.pinned_keys.is_empty() {
        return Err(PassgrantError::forbidden(
            "empty_pinned_keys",
            "At least one pinned public key is required to verify DSSE attestation",
        ));
    }

    let env = &params.bundle.dsse_envelope;
    if env.payload_type != IN_TOTO_PAYLOAD_TYPE {
        return Err(PassgrantError::forbidden(
            "invalid_payload_type",
            format!(
                "Expected DSSE payloadType '{IN_TOTO_PAYLOAD_TYPE}', got '{}'",
                env.payload_type
            ),
        ));
    }
    if env.signatures.is_empty() {
        return Err(PassgrantError::forbidden(
            "missing_attestation_signature",
            "DSSE envelope contains no signatures",
        ));
    }

    let payload_bytes = decode_standard_b64(&env.payload).map_err(|_| {
        PassgrantError::forbidden(
            "invalid_attestation_payload",
            "Invalid base64 in DSSE payload",
        )
    })?;
    let pae = dsse_pre_auth_encoding(&env.payload_type, &payload_bytes);

    // Precompute effective key IDs for pinned keys
    let mut resolved_pins: Vec<(&PinnedPublicKey, String)> =
        Vec::with_capacity(params.pinned_keys.len());
    for pin in params.pinned_keys {
        resolved_pins.push((pin, pin.effective_key_id()?));
    }

    let mut verified_key_id: Option<String> = None;
    let mut saw_known_key = false;

    for sig_entry in &env.signatures {
        let sig_bytes = decode_standard_b64(&sig_entry.sig).map_err(|_| {
            PassgrantError::forbidden(
                "invalid_attestation_signature",
                "Invalid base64 in DSSE signature",
            )
        })?;

        if !sig_entry.keyid.is_empty() {
            for (pin, cid) in &resolved_pins {
                if constant_time_str_eq(cid, &sig_entry.keyid) {
                    saw_known_key = true;
                    if verify_signature_bytes_with_jwk(&pin.public_key_jwk, &sig_bytes, &pae)? {
                        verified_key_id = Some(cid.clone());
                        break;
                    }
                }
            }
        } else {
            saw_known_key = true;
            for (pin, cid) in &resolved_pins {
                if verify_signature_bytes_with_jwk(&pin.public_key_jwk, &sig_bytes, &pae)? {
                    verified_key_id = Some(cid.clone());
                    break;
                }
            }
        }
        if verified_key_id.is_some() {
            break;
        }
    }

    let verified_key_id = match verified_key_id {
        Some(kid) => kid,
        None if !saw_known_key => {
            return Err(PassgrantError::forbidden(
                "unknown_signing_key",
                "No DSSE signature keyid matches any pinned public key",
            ));
        }
        None => {
            return Err(PassgrantError::forbidden(
                "invalid_attestation_signature",
                "DSSE PAE signature verification failed",
            ));
        }
    };

    let statement: InTotoStatement = serde_json::from_slice(&payload_bytes).map_err(|_| {
        PassgrantError::forbidden(
            "invalid_attestation_payload",
            "Malformed in-toto Statement JSON in DSSE payload",
        )
    })?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1_TYPE {
        return Err(PassgrantError::forbidden(
            "invalid_statement_type",
            format!(
                "Expected in-toto Statement v1, got '{}'",
                statement.statement_type
            ),
        ));
    }

    let expected_pred = params
        .expected_predicate_type
        .unwrap_or(SLSA_PROVENANCE_V1_PREDICATE_TYPE);
    if statement.predicate_type != expected_pred {
        return Err(PassgrantError::forbidden(
            "predicate_type_mismatch",
            format!(
                "Attestation predicateType '{}' does not match expected '{expected_pred}'",
                statement.predicate_type
            ),
        ));
    }

    let expected_sha = params.expected_subject_sha256.to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PassgrantError::bad_request(
            "invalid_subject_sha256",
            "Expected subject SHA-256 must be a 64-char hex digest",
        ));
    }
    let matched_subject = statement
        .subject
        .iter()
        .find(|s| {
            let digest_ok =
                constant_time_str_eq(&s.digest.sha256.to_ascii_lowercase(), &expected_sha);
            let name_ok = params
                .expected_subject_name
                .is_none_or(|expected| s.name == expected);
            digest_ok && name_ok
        })
        .ok_or_else(|| {
            PassgrantError::forbidden(
                "subject_digest_mismatch",
                "Attestation subject SHA-256 (or name) does not match expected artifact",
            )
        })?;

    let workflow = statement
        .predicate
        .get("buildDefinition")
        .and_then(|bd| bd.get("externalParameters"))
        .and_then(|ep| ep.get("workflow"));

    let raw_repo = workflow
        .and_then(|w| w.get("repository"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PassgrantError::forbidden(
                "repository_mismatch",
                "Attestation predicate missing buildDefinition.externalParameters.workflow.repository",
            )
        })?;

    let normalized_actual_repo = normalize_repository_id(raw_repo);
    let normalized_expected_repo = normalize_repository_id(params.expected_repository);
    if normalized_actual_repo != normalized_expected_repo {
        return Err(PassgrantError::forbidden(
            "repository_mismatch",
            format!(
                "Attestation repository '{raw_repo}' does not match expected '{}'",
                params.expected_repository
            ),
        ));
    }

    let actual_workflow_path = workflow
        .and_then(|w| w.get("path"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if let Some(expected_wf) = params.expected_workflow_path {
        if actual_workflow_path.as_deref() != Some(expected_wf) {
            return Err(PassgrantError::forbidden(
                "workflow_mismatch",
                format!(
                    "Attestation workflow path '{actual_workflow_path:?}' does not match expected '{expected_wf}'"
                ),
            ));
        }
    }

    let actual_workflow_ref = workflow
        .and_then(|w| w.get("ref"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if let Some(expected_ref) = params.expected_workflow_ref {
        if actual_workflow_ref.as_deref() != Some(expected_ref) {
            return Err(PassgrantError::forbidden(
                "workflow_ref_mismatch",
                format!(
                    "Attestation workflow ref '{actual_workflow_ref:?}' does not match expected '{expected_ref}'"
                ),
            ));
        }
    }

    let actual_builder_id = statement
        .predicate
        .get("runDetails")
        .and_then(|rd| rd.get("builder"))
        .and_then(|b| b.get("id"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    if let Some(expected_builder) = params.expected_builder_id {
        if actual_builder_id.as_deref() != Some(expected_builder) {
            return Err(PassgrantError::forbidden(
                "builder_mismatch",
                format!(
                    "Attestation builder id '{actual_builder_id:?}' does not match expected '{expected_builder}'"
                ),
            ));
        }
    }

    Ok(VerifiedAttestationResult {
        ok: true,
        subject_name: matched_subject.name.clone(),
        subject_sha256: matched_subject.digest.sha256.to_ascii_lowercase(),
        predicate_type: statement.predicate_type,
        repository: normalized_actual_repo,
        workflow_path: actual_workflow_path,
        workflow_ref: actual_workflow_ref,
        builder_id: actual_builder_id,
        verified_key_id,
    })
}

/// Verifies every asset in `manifest` using a caller-supplied byte loader `(bytes, optional_content_type)`.
/// Fails closed on any missing asset, 1-byte length or SHA-256 mismatch, or Content-Type mismatch.
pub fn verify_manifest_assets<F>(
    manifest: &ReleaseBuildManifest,
    origin: &str,
    mut load_asset: F,
) -> Result<ProvenanceVerificationResult>
where
    F: FnMut(&str) -> Result<(Vec<u8>, Option<String>)>,
{
    validate_manifest_structure(manifest)?;

    for entry in &manifest.assets {
        let (raw_bytes, actual_ct) = load_asset(&entry.path)?;
        if raw_bytes.len() != entry.bytes {
            return Err(PassgrantError::forbidden(
                "byte_length_mismatch",
                format!(
                    "Byte length mismatch for {}: expected {}, got {}",
                    entry.path,
                    entry.bytes,
                    raw_bytes.len()
                ),
            ));
        }
        let actual_sha = sha256_hex(&raw_bytes);
        if !constant_time_str_eq(&actual_sha, &entry.sha256) {
            return Err(PassgrantError::forbidden(
                "sha256_mismatch",
                format!(
                    "SHA-256 mismatch for {}: expected {}, got {}",
                    entry.path, entry.sha256, actual_sha
                ),
            ));
        }
        if let Some(ref expected_ct) = entry.content_type {
            if let Some(actual) = actual_ct {
                if !actual
                    .to_ascii_lowercase()
                    .starts_with(&expected_ct.to_ascii_lowercase())
                {
                    return Err(PassgrantError::forbidden(
                        "content_type_mismatch",
                        format!(
                            "Content-Type mismatch for {}: expected {}, got {}",
                            entry.path, expected_ct, actual
                        ),
                    ));
                }
            }
        }
    }

    Ok(ProvenanceVerificationResult {
        ok: true,
        repository: manifest.repository.clone(),
        commit_sha: manifest.commit_sha.clone(),
        tag: manifest.tag.clone(),
        checked_count: manifest.assets.len(),
        origin: origin.to_string(),
    })
}

fn assert_alg_matches_jwk(alg: AgentKeyAlgorithm, jwk: &PublicJwk) -> Result<()> {
    match (alg, jwk.kty.as_str(), jwk.crv.as_str()) {
        (AgentKeyAlgorithm::Ed25519, "OKP", "Ed25519")
        | (AgentKeyAlgorithm::ES256, "EC", "P-256") => Ok(()),
        _ => Err(PassgrantError::forbidden(
            "algorithm_mismatch",
            format!(
                "Signature algorithm {:?} does not match pinned public key {}/{}",
                alg, jwk.kty, jwk.crv
            ),
        )),
    }
}

fn verify_signature_bytes_with_jwk(
    jwk: &PublicJwk,
    raw_sig: &[u8],
    message: &[u8],
) -> Result<bool> {
    if jwk.kty != "EC" || jwk.crv != "P-256" {
        return verify_with_public_jwk(jwk, raw_sig, message);
    }

    // P1363 can start with the DER sequence tag, and a DER sequence can be 64 bytes.
    if raw_sig.len() == 64 && verify_with_public_jwk(jwk, raw_sig, message)? {
        return Ok(true);
    }
    let Ok(p1363) = der_to_p1363(raw_sig) else {
        return Ok(false);
    };
    verify_with_public_jwk(jwk, &p1363, message)
}

fn decode_standard_b64(input: &str) -> std::result::Result<Vec<u8>, base64::DecodeError> {
    let trimmed = input.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
}

fn normalize_repository_id(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        return rest.to_ascii_lowercase();
    }
    if let Some(rest) = trimmed.strip_prefix("http://github.com/") {
        return rest.to_ascii_lowercase();
    }
    trimmed.to_ascii_lowercase()
}

fn is_valid_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return false;
    }
    let valid_part = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    valid_part(owner) && valid_part(name)
}
