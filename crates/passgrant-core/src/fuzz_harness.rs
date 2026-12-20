//! Shared fuzzing harnesses invoked by both `cargo-fuzz` (`fuzz/fuzz_targets/*`)
//! and deterministic stable-Rust regression tests (`tests/fuzz_regression.rs`).
//!
//! Every entry point MUST:
//! - Never panic on any arbitrary byte sequence (Fail-Closed).
//! - Enforce structural and cryptographic invariants whenever parsing succeeds.

use crate::base64url::base64url_encode;
use crate::crypto::AgentKeyPair;
use crate::dpop::{
    compute_body_hash, verify_dpop_proof, verify_dpop_signature_only, VerifyDpopParams,
    DEFAULT_DPOP_CLOCK_SKEW_SECONDS, DEFAULT_DPOP_MAX_AGE_SECONDS,
};
use crate::jcs::canonicalize_value;
use crate::mandate::{
    assert_monotonic_attenuation, decode_mandate_chain_header, verify_mandate_chain,
    verify_sub_mandate_hops, VerifyMandateChainParams,
};
use crate::prf_vault::{
    unwrap_secret_from_ecdh_envelope, unwrap_secret_with_prf, wrap_secret_for_ecdh_recipient,
    EcdhKeyPair, EcdhWrappedEnvelope, PrfWrappedBlob,
};
use crate::store::{CredentialStore, MemoryStore};
use crate::types::{
    CoseAlgorithm, MandateChain, MandateEnvelope, StoredCredential, WebAuthnAssertionPayload,
};
use crate::webauthn::{
    der_to_p1363, p1363_to_der, verify_webauthn_assertion, VerifyAssertionParams,
};

/// Fuzz harness for RFC 8785 JCS canonicalization.
pub fn fuzz_jcs(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(text) {
            if let Ok(canonical) = canonicalize_value(&val) {
                let reparsed: serde_json::Value = serde_json::from_str(&canonical)
                    .expect("JCS canonical output must always be valid JSON");
                let recanonical = canonicalize_value(&reparsed)
                    .expect("re-canonicalizing JCS output must never fail");
                assert_eq!(canonical, recanonical, "JCS must be idempotent");
            }
        }
    }

    // Arbitrary lossy string must always canonicalize into valid JSON without panicking.
    let s = String::from_utf8_lossy(data).into_owned();
    let canonical_str = canonicalize_value(&serde_json::Value::String(s))
        .expect("canonicalizing a string must never fail");
    let _: serde_json::Value = serde_json::from_str(&canonical_str)
        .expect("canonicalized string must always parse as valid JSON");
}

/// Fuzz harness for WebAuthn DER/P1363, `authenticatorData`, `clientDataJSON`, and assertion verification.
pub fn fuzz_webauthn_verify(data: &[u8]) {
    // 1. Direct ASN.1 DER parser fuzzing + round-trip invariant on accepted DER
    if let Ok(p1363) = der_to_p1363(data) {
        let re_encoded = p1363_to_der(&p1363);
        let roundtrip =
            der_to_p1363(&re_encoded).expect("canonical re-encoded DER must always decode");
        assert_eq!(p1363, roundtrip, "DER -> P1363 -> DER round-trip mismatch");
    }

    // 2. Deterministic fixed test keys for ES256 & EdDSA verification paths
    let es_key = AgentKeyPair::from_p256_secret_bytes(&[0x11u8; 32])
        .expect("fixed P-256 test key must be valid");
    let ed_key = AgentKeyPair::from_ed25519_seed(&[0x22u8; 32])
        .expect("fixed Ed25519 test key must be valid");

    let rp_id = "fuzz.passgrant.example";
    let origins = vec!["https://fuzz.passgrant.example".to_string()];

    let es_cred = StoredCredential {
        credential_id: "cred_fuzz_es".to_string(),
        subject: "sub_fuzz".to_string(),
        rp_id: rp_id.to_string(),
        alg: CoseAlgorithm::Es256,
        public_key_jwk: es_key.public_jwk().clone(),
        sign_count: 1,
        label: None,
        created_at: 1_766_200_000,
        last_used_at: None,
    };
    let ed_cred = StoredCredential {
        credential_id: "cred_fuzz_ed".to_string(),
        subject: "sub_fuzz".to_string(),
        rp_id: rp_id.to_string(),
        alg: CoseAlgorithm::EdDsa,
        public_key_jwk: ed_key.public_jwk().clone(),
        sign_count: 1,
        label: None,
        created_at: 1_766_200_000,
        last_used_at: None,
    };

    // Split arbitrary bytes into (clientData, authData, signature)
    let len = data.len();
    let split1 = len / 3;
    let split2 = (len * 2) / 3;
    let part_client = &data[..split1];
    let part_auth = &data[split1..split2];
    let part_sig = &data[split2..];

    let encoded_assertion_es = WebAuthnAssertionPayload {
        credential_id: "cred_fuzz_es".to_string(),
        client_data_json: base64url_encode(part_client),
        authenticator_data: base64url_encode(part_auth),
        signature: base64url_encode(part_sig),
        user_handle: None,
    };
    let _ = verify_webauthn_assertion(&VerifyAssertionParams {
        assertion: &encoded_assertion_es,
        credential: &es_cred,
        expected_challenge: "fuzz_challenge",
        expected_rp_id: rp_id,
        expected_origins: &origins,
    });

    let encoded_assertion_ed = WebAuthnAssertionPayload {
        credential_id: "cred_fuzz_ed".to_string(),
        ..encoded_assertion_es
    };
    let _ = verify_webauthn_assertion(&VerifyAssertionParams {
        assertion: &encoded_assertion_ed,
        credential: &ed_cred,
        expected_challenge: "fuzz_challenge",
        expected_rp_id: rp_id,
        expected_origins: &origins,
    });

    // 3. Raw JSON deserialized assertion payload
    if let Ok(parsed) = serde_json::from_slice::<WebAuthnAssertionPayload>(data) {
        let _ = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &parsed,
            credential: &es_cred,
            expected_challenge: "fuzz_challenge",
            expected_rp_id: rp_id,
            expected_origins: &origins,
        });
    }
}

/// Fuzz harness for Mandate chain decoding, verification, and monotonic attenuation.
pub fn fuzz_mandate_chain(data: &[u8]) {
    let rp_id = "fuzz.passgrant.example";
    let origins = vec!["https://fuzz.passgrant.example".to_string()];
    let now = 1_766_200_500i64;

    let es_key = AgentKeyPair::from_p256_secret_bytes(&[0x33u8; 32])
        .expect("fixed P-256 test key must be valid");
    let mut store = MemoryStore::new();
    store.save_credential(StoredCredential {
        credential_id: "cred_fuzz".to_string(),
        subject: "sub_fuzz".to_string(),
        rp_id: rp_id.to_string(),
        alg: CoseAlgorithm::Es256,
        public_key_jwk: es_key.public_jwk().clone(),
        sign_count: 0,
        label: None,
        created_at: 1_766_200_000,
        last_used_at: None,
    });
    let rev_store = MemoryStore::new();

    // 1. Header decoding (raw string + base64url-wrapped)
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = decode_mandate_chain_header(s);
    }
    let _ = decode_mandate_chain_header(&base64url_encode(data));

    // 2. Direct JSON MandateChain verification + pairwise monotonic attenuation
    if let Ok(chain) = serde_json::from_slice::<MandateChain>(data) {
        let _ = verify_mandate_chain(VerifyMandateChainParams {
            chain: &chain,
            expected_rp_id: rp_id,
            expected_origins: &origins,
            credential_store: &mut store,
            revocation_store: &rev_store,
            now,
            update_sign_count: false,
        });

        if let Some(MandateEnvelope::Root(root)) = chain.first() {
            let _ = verify_sub_mandate_hops(root, &chain[1..], &rev_store, now);
            for pair in chain.windows(2) {
                if let MandateEnvelope::Sub(child) = &pair[1] {
                    let parent_payload = pair[0].payload();
                    let _ = assert_monotonic_attenuation(
                        &parent_payload,
                        &child.payload,
                        root.payload.max_depth,
                    );
                }
            }
        }
    }
}

/// Fuzz harness for DPoP proof verification and PRF/ECDH vault unwrapping.
pub fn fuzz_dpop_and_prf(data: &[u8]) {
    let ed_key = AgentKeyPair::from_ed25519_seed(&[0x44u8; 32])
        .expect("fixed Ed25519 test key must be valid");
    let es_key = AgentKeyPair::from_p256_secret_bytes(&[0x55u8; 32])
        .expect("fixed P-256 test key must be valid");
    let ecdh_key =
        EcdhKeyPair::from_secret_bytes(&[0x66u8; 32]).expect("fixed ECDH test key must be valid");

    let expected_body_hash = compute_body_hash(Some(data));
    let now = 1_766_200_500i64;

    // 1. Arbitrary UTF-8 DPoP proof strings
    if let Ok(raw_proof) = std::str::from_utf8(data) {
        let mut store = MemoryStore::new();
        let _ = verify_dpop_proof(VerifyDpopParams {
            proof: raw_proof,
            expected_method: "POST",
            expected_url: "https://fuzz.passgrant.example/api/v1/action",
            expected_body_hash: &expected_body_hash,
            public_jwk: ed_key.public_jwk(),
            agent_jkt: ed_key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        let _ = verify_dpop_signature_only(raw_proof, ed_key.public_jwk());
        let _ = verify_dpop_signature_only(raw_proof, es_key.public_jwk());
    }

    // 2. Synthesized `<b64url(payload)>.<b64url(sig)>` structure to reach deep JSON/sig checks
    let mid = data.len() / 2;
    let synth_proof = format!(
        "{}.{}",
        base64url_encode(&data[..mid]),
        base64url_encode(&data[mid..])
    );
    let mut store2 = MemoryStore::new();
    let _ = verify_dpop_proof(VerifyDpopParams {
        proof: &synth_proof,
        expected_method: "POST",
        expected_url: "https://fuzz.passgrant.example/api/v1/action",
        expected_body_hash: &expected_body_hash,
        public_jwk: es_key.public_jwk(),
        agent_jkt: es_key.jkt(),
        jti_store: &mut store2,
        now,
        max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
        clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
    });

    // 3. PRF Vault JSON unwrap fuzzing
    let fixed_prf = [0x77u8; 32];
    if let Ok(blob) = serde_json::from_slice::<PrfWrappedBlob>(data) {
        let _ = unwrap_secret_with_prf(&fixed_prf, &blob, Some("fuzz:ctx"));
        let _ = unwrap_secret_with_prf(data, &blob, None);
    }

    // 4. ECDH Vault JSON unwrap & recipient key parser fuzzing
    if let Ok(env) = serde_json::from_slice::<EcdhWrappedEnvelope>(data) {
        let _ = unwrap_secret_from_ecdh_envelope(&ecdh_key, &env, Some("fuzz:ctx"));
        let _ = unwrap_secret_from_ecdh_envelope(&ecdh_key, &env, None);
    }
    let _ = wrap_secret_for_ecdh_recipient(&base64url_encode(data), b"test", "fuzz:ctx");
}
