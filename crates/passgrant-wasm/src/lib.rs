//! Thin WebAssembly bindings wrapping `passgrant-core` for `wasm32-unknown-unknown`.

use passgrant_core::{
    base64url_decode, canonicalize_value, compute_action_digest, compute_body_hash,
    compute_jwk_thumbprint, compute_mandate_digest, compute_revoke_challenge, create_dpop_proof,
    derive_verification_code, issue_sub_mandate, unwrap_secret_with_prf,
    verify_conformance_vectors_str, verify_dpop_signature_only, verify_mandate_chain,
    verify_webauthn_assertion, wrap_secret_with_prf, ActionDigestInput, AgentKeyPair,
    CreateDpopParams, CredentialStore, IssueSubMandateParams, MandateChain, MandateConstraints,
    MandateEnvelope, MandatePayload, MemoryStore, PrfWrappedBlob, PrivateJwk, PublicJwk,
    RevocationStore, StoredCredential, VerifyAssertionParams, VerifyMandateChainParams,
    WebAuthnAssertionPayload,
};
use serde::Deserialize;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

fn js_err(msg: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

#[wasm_bindgen]
pub fn canonicalize_json(json_str: &str) -> Result<String, JsValue> {
    let val: Value = serde_json::from_str(json_str).map_err(js_err)?;
    canonicalize_value(&val).map_err(js_err)
}

#[wasm_bindgen]
pub fn jwk_thumbprint(public_jwk_json: &str) -> Result<String, JsValue> {
    let jwk: PublicJwk = serde_json::from_str(public_jwk_json).map_err(js_err)?;
    compute_jwk_thumbprint(&jwk).map_err(js_err)
}

#[wasm_bindgen]
pub fn mandate_digest(payload_json: &str) -> Result<String, JsValue> {
    let payload: MandatePayload = serde_json::from_str(payload_json).map_err(js_err)?;
    compute_mandate_digest(&payload).map_err(js_err)
}

#[wasm_bindgen]
pub fn action_digest(input_json: &str) -> Result<String, JsValue> {
    let input: ActionDigestInput = serde_json::from_str(input_json).map_err(js_err)?;
    compute_action_digest(&input).map_err(js_err)
}

#[wasm_bindgen]
pub fn verification_code(action_digest_str: &str) -> String {
    derive_verification_code(action_digest_str)
}

#[wasm_bindgen]
pub fn revoke_challenge(mandate_id: &str) -> String {
    compute_revoke_challenge(mandate_id)
}

#[wasm_bindgen]
pub fn body_hash(body: &[u8]) -> String {
    compute_body_hash(Some(body))
}

#[wasm_bindgen]
pub fn create_dpop_proof_json(
    private_jwk_json: &str,
    method: &str,
    url: &str,
    body: &[u8],
    iat: f64,
    jti: Option<String>,
) -> Result<String, JsValue> {
    let priv_jwk: PrivateJwk = serde_json::from_str(private_jwk_json).map_err(js_err)?;
    let pair = AgentKeyPair::from_private_jwk(&priv_jwk).map_err(js_err)?;
    let (proof, payload) = create_dpop_proof(CreateDpopParams {
        key_pair: &pair,
        method,
        url,
        body: Some(body),
        iat: iat as i64,
        jti,
    })
    .map_err(js_err)?;
    serde_json::to_string(&json!({ "proof": proof, "payload": payload })).map_err(js_err)
}

#[wasm_bindgen]
pub fn verify_dpop_signature_json(proof: &str, public_jwk_json: &str) -> Result<String, JsValue> {
    let pub_jwk: PublicJwk = serde_json::from_str(public_jwk_json).map_err(js_err)?;
    let (ok, payload) = verify_dpop_signature_only(proof, &pub_jwk).map_err(js_err)?;
    serde_json::to_string(&json!({ "ok": ok, "payload": payload })).map_err(js_err)
}

#[derive(Deserialize)]
struct WasmSubMandateRequest {
    parent: MandateEnvelope,
    #[serde(rename = "parentPrivateJwk")]
    parent_private_jwk: PrivateJwk,
    #[serde(rename = "childPublicJwk")]
    child_public_jwk: PublicJwk,
    #[serde(rename = "mandateId")]
    mandate_id: Option<String>,
    scopes: Vec<String>,
    #[serde(rename = "stepUpScopes", default)]
    step_up_scopes: Vec<String>,
    constraints: Option<MandateConstraints>,
    #[serde(rename = "maxDepth")]
    max_depth: Option<u32>,
    #[serde(rename = "issuedAt")]
    issued_at: i64,
    #[serde(rename = "expiresAt")]
    expires_at: i64,
}

#[wasm_bindgen]
pub fn issue_sub_mandate_json(request_json: &str) -> Result<String, JsValue> {
    let req: WasmSubMandateRequest = serde_json::from_str(request_json).map_err(js_err)?;
    let parent_pair = AgentKeyPair::from_private_jwk(&req.parent_private_jwk).map_err(js_err)?;
    let sub = issue_sub_mandate(IssueSubMandateParams {
        parent: &req.parent,
        parent_key_pair: &parent_pair,
        child_agent_public_key: req.child_public_jwk,
        mandate_id: req.mandate_id,
        scopes: req.scopes,
        step_up_scopes: req.step_up_scopes,
        constraints: req.constraints,
        max_depth: req.max_depth,
        issued_at: req.issued_at,
        expires_at: req.expires_at,
    })
    .map_err(js_err)?;
    serde_json::to_string(&sub).map_err(js_err)
}

#[derive(Deserialize)]
struct WasmVerifyAssertionRequest {
    assertion: WebAuthnAssertionPayload,
    credential: StoredCredential,
    #[serde(rename = "expectedChallenge")]
    expected_challenge: String,
    #[serde(rename = "expectedRpId")]
    expected_rp_id: String,
    #[serde(rename = "expectedOrigins")]
    expected_origins: Vec<String>,
}

#[wasm_bindgen]
pub fn verify_webauthn_assertion_json(request_json: &str) -> Result<String, JsValue> {
    let req: WasmVerifyAssertionRequest = serde_json::from_str(request_json).map_err(js_err)?;
    let verified = verify_webauthn_assertion(&VerifyAssertionParams {
        assertion: &req.assertion,
        credential: &req.credential,
        expected_challenge: &req.expected_challenge,
        expected_rp_id: &req.expected_rp_id,
        expected_origins: &req.expected_origins,
    })
    .map_err(js_err)?;
    serde_json::to_string(&json!({
        "credentialId": verified.credential_id,
        "signCount": verified.sign_count,
        "userPresent": verified.user_present,
        "userVerified": verified.user_verified,
    }))
    .map_err(js_err)
}

#[derive(Deserialize)]
struct WasmVerifyChainRequest {
    chain: MandateChain,
    #[serde(rename = "expectedRpId")]
    expected_rp_id: String,
    #[serde(rename = "expectedOrigins")]
    expected_origins: Vec<String>,
    credentials: Vec<StoredCredential>,
    #[serde(default)]
    revoked: Vec<String>,
    now: i64,
}

#[wasm_bindgen]
pub fn verify_mandate_chain_json(request_json: &str) -> Result<String, JsValue> {
    let req: WasmVerifyChainRequest = serde_json::from_str(request_json).map_err(js_err)?;
    let mut cred_store = MemoryStore::new();
    for c in req.credentials {
        cred_store.save_credential(c);
    }
    let mut rev_store = MemoryStore::new();
    for id in req.revoked {
        rev_store.revoke(&id, req.now, None);
    }
    let verified = verify_mandate_chain(VerifyMandateChainParams {
        chain: &req.chain,
        expected_rp_id: &req.expected_rp_id,
        expected_origins: &req.expected_origins,
        credential_store: &mut cred_store,
        revocation_store: &rev_store,
        now: req.now,
        update_sign_count: false,
    })
    .map_err(js_err)?;
    serde_json::to_string(&json!({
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
    .map_err(js_err)
}

#[wasm_bindgen]
pub fn prf_wrap_json(prf_b64url: &str, plaintext: &[u8], context: &str) -> Result<String, JsValue> {
    let prf = Zeroizing::new(base64url_decode(prf_b64url).map_err(js_err)?);
    let blob = wrap_secret_with_prf(&prf, plaintext, context, None, None).map_err(js_err)?;
    serde_json::to_string(&blob).map_err(js_err)
}

#[wasm_bindgen]
pub fn prf_unwrap_bytes(
    prf_b64url: &str,
    blob_json: &str,
    expected_context: Option<String>,
) -> Result<Vec<u8>, JsValue> {
    let prf = Zeroizing::new(base64url_decode(prf_b64url).map_err(js_err)?);
    let blob: PrfWrappedBlob = serde_json::from_str(blob_json).map_err(js_err)?;
    let plain = unwrap_secret_with_prf(&prf, &blob, expected_context.as_deref()).map_err(js_err)?;
    Ok(plain.to_vec())
}

#[wasm_bindgen]
pub fn verify_conformance_vectors_json(vectors_json: &str) -> Result<String, JsValue> {
    let report = verify_conformance_vectors_str(vectors_json).map_err(js_err)?;
    serde_json::to_string(&report).map_err(js_err)
}
