#![forbid(unsafe_code)]

//! Property-based security verification suite (`proptest`) for `passgrant-core`.
//!
//! Verifies mathematical and Fail-Closed security invariants across hundreds of
//! randomized inputs per property:
//! 1. RFC 8785 JCS canonicalization: key-order shuffle invariance, Unicode/escape/boundary numbers, zero panics.
//! 2. WebAuthn ASN.1 DER / COSE / authenticatorData / clientDataJSON parsers: zero panics & Fail-Closed on arbitrary bytes.
//! 3. Sub-Mandate monotonic attenuation: 100% rejection of any privilege/expiry/depth/constraint escalation.
//! 4. DPoP & WYSIWYS actionDigest: 100% sensitivity to any 1-bit or field tampering.
//! 5. PRF Vault & ECDH P-256 + AES-256-GCM: 100% tamper rejection & ZeroizeOnDrop guarantees.

use std::collections::BTreeSet;

use passgrant_core::{
    assert_monotonic_attenuation, base64url_decode, base64url_encode, canonicalize_value,
    compute_action_digest, compute_body_hash, create_dpop_proof, der_to_p1363,
    derive_verification_code, p1363_to_der, sign_webauthn_assertion,
    unwrap_secret_from_ecdh_envelope, unwrap_secret_with_prf, verify_dpop_proof,
    verify_webauthn_assertion, wrap_secret_for_ecdh_recipient, wrap_secret_with_prf,
    ActionDigestInput, ActionSummary, ActionSummaryField, AgentKeyAlgorithm, AgentKeyPair,
    CoseAlgorithm, EcdhKeyPair, MandateConstraints, MandatePayload, MemoryStore, PrivateJwk,
    RootMandatePayload, StoredCredential, SubMandatePayload, VerifyAssertionParams,
    VerifyDpopParams, WebAuthnAssertionPayload, DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
    DEFAULT_DPOP_MAX_AGE_SECONDS, FLAG_UP, FLAG_UV,
};
use proptest::prelude::*;
use serde_json::{json, Map, Number, Value};
use zeroize::ZeroizeOnDrop;

// ============================================================================
// Strategies
// ============================================================================

fn arb_json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| Value::Number(Number::from(n))),
        any::<u64>().prop_map(|n| Value::Number(Number::from(n))),
        // Include -0.0, 0.0, subnormals, normal finite floats
        prop_oneof![
            Just(-0.0_f64),
            Just(0.0_f64),
            Just(1e-308_f64),
            Just(-1e-308_f64),
            Just(1e20_f64),
            Just(1e21_f64),
            any::<f64>().prop_filter("finite float", |f| f.is_finite()),
        ]
        .prop_filter_map("valid json number", |f| Number::from_f64(f).map(Value::Number)),
        // Unicode strings including control chars, quotes, backslashes, BMP & non-BMP emoji (UTF-16 surrogate pairs)
        prop_oneof![
            ".*",
            "[\u{0000}-\u{0020}\"\\\\\u{007f}\u{0080}\u{00ff}\u{e000}\u{ffff}\u{10000}\u{1f600}\u{1f680}a-zA-Z0-9]{0,24}",
        ]
        .prop_map(Value::String),
    ]
}

fn arb_json_value() -> impl Strategy<Value = Value> {
    arb_json_leaf().prop_recursive(4, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::vec(
                (
                    prop_oneof![
                        "[a-zA-Z0-9_]{0,12}",
                        "[\u{0001}-\u{0020}\"\\\\\u{e000}\u{ffff}\u{1f600}a-z]{1,8}",
                    ],
                    inner,
                ),
                0..6,
            )
            .prop_map(|entries| {
                let mut m = Map::new();
                for (k, v) in entries {
                    m.insert(k, v);
                }
                Value::Object(m)
            }),
        ]
    })
}

fn arb_scope_name() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "repo:read".to_string(),
        "repo:write".to_string(),
        "deployments:read".to_string(),
        "deployments:staging".to_string(),
        "deployments:prod".to_string(),
        "billing:read".to_string(),
        "billing:transfer".to_string(),
        "secrets:read".to_string(),
        "admin:delete".to_string(),
    ])
}

fn arb_scope_set() -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set(arb_scope_name(), 0..=6).prop_map(|s| s.into_iter().collect())
}

fn arb_host_set() -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set(
        prop::sample::select(vec![
            "api.example".to_string(),
            "staging.example".to_string(),
            "billing.example".to_string(),
            "evil.example".to_string(),
        ]),
        1..=4,
    )
    .prop_map(|s| s.into_iter().collect())
}

fn arb_method_set() -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set(
        prop::sample::select(vec![
            "GET".to_string(),
            "POST".to_string(),
            "PUT".to_string(),
            "DELETE".to_string(),
            "PATCH".to_string(),
        ]),
        1..=4,
    )
    .prop_map(|s| s.into_iter().collect())
}

fn arb_path_set() -> impl Strategy<Value = Vec<String>> {
    prop::collection::btree_set(
        prop::sample::select(vec![
            "/api/v1/".to_string(),
            "/api/v1/deployments".to_string(),
            "/api/v1/deployments/123".to_string(),
            "/api/v1-evil".to_string(),
            "/api/v2/admin".to_string(),
            "/billing".to_string(),
        ]),
        1..=4,
    )
    .prop_map(|s| s.into_iter().collect())
}

fn flip_one_bit(bytes: &[u8], bit_index: usize) -> Vec<u8> {
    assert!(!bytes.is_empty());
    let mut out = bytes.to_vec();
    let total_bits = out.len() * 8;
    let idx = bit_index % total_bits;
    out[idx / 8] ^= 1u8 << (idx % 8);
    out
}

fn make_test_cred(
    key: &AgentKeyPair,
    cred_id: &str,
    rp_id: &str,
    sign_count: u32,
) -> StoredCredential {
    let alg = match key.algorithm() {
        AgentKeyAlgorithm::ES256 => CoseAlgorithm::Es256,
        AgentKeyAlgorithm::Ed25519 => CoseAlgorithm::EdDsa,
    };
    StoredCredential {
        credential_id: cred_id.to_string(),
        subject: "sub_prop".to_string(),
        rp_id: rp_id.to_string(),
        alg,
        public_key_jwk: key.public_jwk().clone(),
        sign_count,
        label: None,
        created_at: 1_766_200_000,
        last_used_at: None,
    }
}

// ============================================================================
// 1. RFC 8785 JCS Canonicalization Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_jcs_key_shuffle_invariance_and_idempotency(
        entries in prop::collection::vec(
            (
                prop_oneof![
                    "[a-zA-Z0-9_]{1,10}",
                    "[\u{0001}-\u{0020}\"\\\\\u{e000}\u{ffff}\u{1f600}x]{1,6}",
                ],
                arb_json_value(),
            ),
            0..12
        ),
        rotate_by in 0usize..12,
    ) {
        // Deduplicate keys keeping the last value so both maps have identical semantics.
        let mut dedup: Vec<(String, Value)> = Vec::new();
        for (k, v) in entries {
            if let Some(existing) = dedup.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = v;
            } else {
                dedup.push((k, v));
            }
        }

        let mut forward = Map::new();
        for (k, v) in &dedup {
            forward.insert(k.clone(), v.clone());
        }

        let mut rotated_vec = dedup.clone();
        if !rotated_vec.is_empty() {
            let r = rotate_by % rotated_vec.len();
            rotated_vec.rotate_left(r);
            rotated_vec.reverse();
        }
        let mut shuffled = Map::new();
        for (k, v) in rotated_vec {
            shuffled.insert(k, v);
        }

        let c1 = canonicalize_value(&Value::Object(forward)).expect("canonicalize forward");
        let c2 = canonicalize_value(&Value::Object(shuffled)).expect("canonicalize shuffled");
        prop_assert_eq!(&c1, &c2);

        // Idempotency: parsing JCS output and re-canonicalizing yields byte-exact output.
        let reparsed: Value = serde_json::from_str(&c1).expect("JCS must be valid JSON");
        let c3 = canonicalize_value(&reparsed).expect("re-canonicalize");
        prop_assert_eq!(c1.as_bytes(), c3.as_bytes(), "c1={:?} c3={:?}", c1, c3);
    }

    #[test]
    fn prop_jcs_boundary_numbers_and_neg_zero(
        neg_zero_key in "[a-z]{1,6}",
        i in any::<i64>(),
        u in any::<u64>(),
        f in any::<f64>().prop_filter("finite", |x| x.is_finite()),
    ) {
        // -0.0 must canonicalize identically to 0
        let v_neg = json!({ &neg_zero_key: Number::from_f64(-0.0).unwrap() });
        let v_pos = json!({ &neg_zero_key: 0 });
        prop_assert_eq!(canonicalize_value(&v_neg).unwrap(), canonicalize_value(&v_pos).unwrap());

        // Arbitrary integers & finite floats must canonicalize deterministically without panic
        let payload = json!({
            "i": i,
            "u": u,
            "f": Number::from_f64(f).unwrap(),
        });
        let out1 = canonicalize_value(&payload).unwrap();
        let out2 = canonicalize_value(&payload).unwrap();
        prop_assert_eq!(&out1, &out2);
        let _: Value = serde_json::from_str(&out1).expect("canonical output must parse");
    }

    #[test]
    fn prop_jcs_arbitrary_bytes_never_panic(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(text) = std::str::from_utf8(&raw) {
            if let Ok(val) = serde_json::from_str::<Value>(text) {
                let _ = canonicalize_value(&val);
            }
        }
    }
}

// ============================================================================
// 2. WebAuthn ASN.1 DER / COSE / authenticatorData / clientDataJSON Parsers
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_der_parser_never_panics_and_roundtrips_p1363(
        raw in prop::collection::vec(any::<u8>(), 0..256),
        p1363 in prop::array::uniform32(any::<u8>()),
        p1363_s in prop::array::uniform32(any::<u8>()),
        bit_to_flip in any::<usize>(),
    ) {
        // Arbitrary random bytes must never panic
        let _ = der_to_p1363(&raw);

        // Any valid 64-byte P1363 signature round-trips losslessly through p1363_to_der -> der_to_p1363
        let mut combined = [0u8; 64];
        combined[0..32].copy_from_slice(&p1363);
        combined[32..64].copy_from_slice(&p1363_s);
        let der = p1363_to_der(&combined);
        let decoded = der_to_p1363(&der).expect("canonical DER must decode");
        prop_assert_eq!(decoded, combined);

        // Truncating any prefix of valid DER must fail closed
        for trunc_len in 0..der.len() {
            prop_assert!(der_to_p1363(&der[..trunc_len]).is_err());
        }

        // Appending trailing garbage must fail closed
        let mut with_trailing = der.clone();
        with_trailing.push(0x00);
        prop_assert!(der_to_p1363(&with_trailing).is_err());

        // Flipping 1 bit in DER either fails closed or changes decoded bytes
        let mutated = flip_one_bit(&der, bit_to_flip);
        if let Ok(decoded_mut) = der_to_p1363(&mutated) {
            prop_assert_ne!(decoded_mut, combined);
        }
    }

    #[test]
    fn prop_cose_algorithm_rejects_all_unsupported_ids(id in any::<i32>()) {
        let res: Result<CoseAlgorithm, _> = serde_json::from_value(json!(id));
        match id {
            -7 => prop_assert_eq!(res.unwrap(), CoseAlgorithm::Es256),
            -8 => prop_assert_eq!(res.unwrap(), CoseAlgorithm::EdDsa),
            _ => prop_assert!(res.is_err()),
        }
    }

    #[test]
    fn prop_webauthn_arbitrary_payload_never_panics_and_fails_closed(
        client_data in prop::collection::vec(any::<u8>(), 0..256),
        auth_data in prop::collection::vec(any::<u8>(), 0..256),
        sig in prop::collection::vec(any::<u8>(), 0..160),
        raw_b64 in any::<bool>(),
    ) {
        let key = AgentKeyPair::from_p256_secret_bytes(&[7u8; 32]).unwrap();
        let cred = make_test_cred(&key, "cred_fuzz", "passgrant.example", 10);
        let origins = vec!["https://passgrant.example".to_string()];

        let assertion = WebAuthnAssertionPayload {
            credential_id: "cred_fuzz".to_string(),
            client_data_json: if raw_b64 {
                base64url_encode(&client_data)
            } else {
                String::from_utf8_lossy(&client_data).into_owned()
            },
            authenticator_data: if raw_b64 {
                base64url_encode(&auth_data)
            } else {
                String::from_utf8_lossy(&auth_data).into_owned()
            },
            signature: if raw_b64 {
                base64url_encode(&sig)
            } else {
                String::from_utf8_lossy(&sig).into_owned()
            },
            user_handle: None,
        };

        // Must never panic; random bytes cannot forge a valid P-256 assertion.
        let res = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &assertion,
            credential: &cred,
            expected_challenge: "expected_challenge_fixed",
            expected_rp_id: "passgrant.example",
            expected_origins: &origins,
        });
        prop_assert!(res.is_err());
    }

    #[test]
    fn prop_webauthn_up_uv_and_signcount_flags_enforced(
        flags in any::<u8>(),
        stored_sc in 0u32..500,
        asserted_sc in 0u32..500,
    ) {
        let key = AgentKeyPair::from_p256_secret_bytes(&[9u8; 32]).unwrap();
        let rp_id = "flags.example";
        let origin = "https://flags.example";
        let challenge = "ch_flags_prop";
        let cred = make_test_cred(&key, "cred_flags", rp_id, stored_sc);
        let assertion = sign_webauthn_assertion(
            &key,
            "cred_flags",
            rp_id,
            origin,
            challenge,
            flags,
            asserted_sc,
            true,
        )
        .unwrap();

        let res = verify_webauthn_assertion(&VerifyAssertionParams {
            assertion: &assertion,
            credential: &cred,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &[origin.to_string()],
        });

        let up = (flags & FLAG_UP) != 0;
        let uv = (flags & FLAG_UV) != 0;
        let sc_ok = (stored_sc == 0 && asserted_sc == 0) || (asserted_sc > stored_sc);

        if up && uv && sc_ok {
            prop_assert!(res.is_ok(), "valid flags/signCount should pass: {:?}", res);
        } else {
            prop_assert!(res.is_err(), "invalid flags/signCount MUST fail closed");
        }
    }
}

// ============================================================================
// 3. Sub-Mandate Monotonic Attenuation Mathematical Invariants
// ============================================================================

fn path_covered(parent_paths: &[String], child_path: &str) -> bool {
    parent_paths.iter().any(|p| {
        child_path == p
            || (p.ends_with('/') && child_path.starts_with(p))
            || child_path.starts_with(&format!("{p}/"))
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_monotonic_attenuation_exact_mathematical_boundary(
        p_scopes in arb_scope_set(),
        c_scopes in arb_scope_set(),
        p_step_up in arb_scope_set(),
        c_step_up in arb_scope_set(),
        p_max_depth in 0u32..=6,
        c_max_depth in 0u32..=6,
        c_depth in 0u32..=8,
        p_issued in 1_700_000_000i64..1_700_010_000i64,
        p_ttl in 100i64..10_000i64,
        c_issued_delta in -500i64..5_000i64,
        c_expires_delta in -500i64..15_000i64,
        p_max_amount in 0u32..100_000u32,
        c_max_amount in prop::option::of(-1000i32..120_000i32),
        p_max_req in 1u64..1000u64,
        c_max_req in prop::option::of(0u64..1200u64),
        p_hosts in arb_host_set(),
        c_hosts in prop::option::of(arb_host_set()),
        p_methods in arb_method_set(),
        c_methods in prop::option::of(arb_method_set()),
        p_paths in arb_path_set(),
        c_paths in prop::option::of(arb_path_set()),
        keep_custom_key in any::<bool>(),
        tamper_custom_val in any::<bool>(),
    ) {
        let p_expires = p_issued + p_ttl;
        let c_issued = p_issued + c_issued_delta;
        let c_expires = p_issued + c_expires_delta;

        let mut p_extra = Map::new();
        p_extra.insert("region".to_string(), json!("ap-northeast-1"));
        let mut c_extra = Map::new();
        if keep_custom_key {
            c_extra.insert(
                "region".to_string(),
                if tamper_custom_val { json!("us-east-1") } else { json!("ap-northeast-1") },
            );
        }

        let parent = MandatePayload::Root(RootMandatePayload {
            v: 1,
            mandate_id: "mnd_root".to_string(),
            root_mandate_id: "mnd_root".to_string(),
            depth: 0,
            subject: "sub_alice".to_string(),
            rp_id: "api.example".to_string(),
            agent_jkt: "jkt_root".to_string(),
            scopes: p_scopes.clone(),
            step_up_scopes: p_step_up.clone(),
            constraints: MandateConstraints {
                max_amount: Some(f64::from(p_max_amount)),
                currency: Some("JPY".to_string()),
                allowed_hosts: Some(p_hosts.clone()),
                allowed_paths: Some(p_paths.clone()),
                allowed_methods: Some(p_methods.clone()),
                max_requests: Some(p_max_req),
                extra: p_extra,
            },
            max_depth: p_max_depth,
            issued_at: p_issued,
            expires_at: p_expires,
        });

        let child = SubMandatePayload {
            v: 1,
            mandate_id: "sub_child".to_string(),
            root_mandate_id: "mnd_root".to_string(),
            parent_mandate_id: "mnd_root".to_string(),
            depth: c_depth,
            subject: "sub_alice".to_string(),
            rp_id: "api.example".to_string(),
            agent_jkt: "jkt_child".to_string(),
            scopes: c_scopes.clone(),
            step_up_scopes: c_step_up.clone(),
            constraints: MandateConstraints {
                max_amount: c_max_amount.map(f64::from),
                currency: Some("JPY".to_string()),
                allowed_hosts: c_hosts.clone(),
                allowed_paths: c_paths.clone(),
                allowed_methods: c_methods.clone(),
                max_requests: c_max_req,
                extra: c_extra,
            },
            max_depth: c_max_depth,
            issued_at: c_issued,
            expires_at: c_expires,
        };

        let p_scope_set: BTreeSet<&str> = p_scopes.iter().map(String::as_str).collect();
        let p_step_set: BTreeSet<&str> = p_step_up.iter().map(String::as_str).collect();
        let p_host_set: BTreeSet<&str> = p_hosts.iter().map(String::as_str).collect();
        let p_method_set: BTreeSet<String> = p_methods.iter().map(|m| m.to_uppercase()).collect();

        let expected_ok = c_depth == 1
            && c_depth <= p_max_depth
            && c_max_depth <= p_max_depth
            && c_issued >= p_issued
            && c_expires > c_issued
            && c_expires <= p_expires
            && c_scopes.iter().all(|s| p_scope_set.contains(s.as_str()))
            && c_step_up.iter().all(|s| p_step_set.contains(s.as_str()))
            && c_max_amount.is_some_and(|m| m >= 0 && (m as u32) <= p_max_amount)
            && c_max_req.is_some_and(|r| r <= p_max_req)
            && c_hosts.as_ref().is_some_and(|hs| hs.iter().all(|h| p_host_set.contains(h.as_str())))
            && c_methods.as_ref().is_some_and(|ms| ms.iter().all(|m| p_method_set.contains(&m.to_uppercase())))
            && c_paths.as_ref().is_some_and(|ps| ps.iter().all(|cp| path_covered(&p_paths, cp)))
            && keep_custom_key
            && !tamper_custom_val;

        let actual = assert_monotonic_attenuation(&parent, &child, p_max_depth);
        prop_assert_eq!(actual.is_ok(), expected_ok, "result={:?}", actual);
    }

    #[test]
    fn prop_monotonic_attenuation_always_accepts_strictly_attenuated_children(
        p_scopes in arb_scope_set(),
        p_step_up in arb_scope_set(),
        p_max_depth in 1u32..=16,
        p_issued in 1_700_000_000i64..1_800_000_000i64,
        p_ttl in 60i64..86_400i64,
        p_amount in 0u32..1_000_000u32,
        p_req in 1u64..10_000u64,
        scope_mask in any::<u64>(),
        step_mask in any::<u64>(),
    ) {
        let p_expires = p_issued + p_ttl;
        let c_scopes: Vec<String> = p_scopes
            .iter()
            .enumerate()
            .filter(|(i, _)| (scope_mask >> (i % 64)) & 1 == 1)
            .map(|(_, s)| s.clone())
            .collect();
        let c_step_up: Vec<String> = p_step_up
            .iter()
            .enumerate()
            .filter(|(i, _)| (step_mask >> (i % 64)) & 1 == 1)
            .map(|(_, s)| s.clone())
            .collect();

        let parent = MandatePayload::Root(RootMandatePayload {
            v: 1,
            mandate_id: "mnd_valid_root".to_string(),
            root_mandate_id: "mnd_valid_root".to_string(),
            depth: 0,
            subject: "sub_alice".to_string(),
            rp_id: "api.example".to_string(),
            agent_jkt: "jkt_root".to_string(),
            scopes: p_scopes,
            step_up_scopes: p_step_up,
            constraints: MandateConstraints {
                max_amount: Some(f64::from(p_amount)),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/".to_string()]),
                allowed_methods: Some(vec!["GET".to_string(), "POST".to_string()]),
                max_requests: Some(p_req),
                extra: Map::new(),
            },
            max_depth: p_max_depth,
            issued_at: p_issued,
            expires_at: p_expires,
        });

        let child = SubMandatePayload {
            v: 1,
            mandate_id: "sub_valid_child".to_string(),
            root_mandate_id: "mnd_valid_root".to_string(),
            parent_mandate_id: "mnd_valid_root".to_string(),
            depth: 1,
            subject: "sub_alice".to_string(),
            rp_id: "api.example".to_string(),
            agent_jkt: "jkt_child".to_string(),
            scopes: c_scopes,
            step_up_scopes: c_step_up,
            constraints: MandateConstraints {
                max_amount: Some(f64::from(p_amount / 2)),
                currency: Some("USD".to_string()),
                allowed_hosts: Some(vec!["api.example".to_string()]),
                allowed_paths: Some(vec!["/api/v1/deployments".to_string()]),
                allowed_methods: Some(vec!["POST".to_string()]),
                max_requests: Some(p_req / 2),
                extra: Map::new(),
            },
            max_depth: p_max_depth.min(1),
            issued_at: p_issued + 1,
            expires_at: p_expires - 1,
        };

        prop_assert!(assert_monotonic_attenuation(&parent, &child, p_max_depth).is_ok());
    }
}

// ============================================================================
// 4. DPoP & WYSIWYS actionDigest Sensitivity Properties
// ============================================================================

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_dpop_rejects_any_tampered_method_url_body_or_signature_bit(
        method_idx in 0usize..4,
        path_seg in "[a-z0-9_-]{1,16}",
        query_val in "[a-z0-9_-]{1,12}",
        body in prop::collection::vec(any::<u8>(), 1..128),
        bit_index in any::<usize>(),
    ) {
        let methods = ["GET", "POST", "PUT", "DELETE"];
        let method = methods[method_idx];
        let alt_method = methods[(method_idx + 1) % methods.len()];
        let url = format!("https://api.passgrant.example/v1/{path_seg}?q={query_val}");
        let now = 1_766_200_500i64;

        let key = AgentKeyPair::from_ed25519_seed(&[42u8; 32]).unwrap();
        let (proof, _) = create_dpop_proof(passgrant_core::CreateDpopParams {
            key_pair: &key,
            method,
            url: &url,
            body: Some(&body),
            iat: now,
            jti: None,
        })
        .unwrap();

        let body_hash = compute_body_hash(Some(&body));

        // 1. Clean proof passes once, replay fails closed
        let mut store = MemoryStore::new();
        let ok_first = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: method,
            expected_url: &url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(ok_first.is_ok());

        let replay_res = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: method,
            expected_url: &url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut store,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(replay_res.is_err());

        // 2. Method tamper fails closed
        let mut s2 = MemoryStore::new();
        let method_res = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: alt_method,
            expected_url: &url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut s2,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(method_res.is_err());

        // 3. URL tamper fails closed
        let mut s3 = MemoryStore::new();
        let alt_url = format!("{url}x");
        let url_res = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: method,
            expected_url: &alt_url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut s3,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(url_res.is_err());

        // 4. 1-bit body tamper fails closed
        let mut s4 = MemoryStore::new();
        let tampered_body = flip_one_bit(&body, bit_index);
        let tampered_hash = compute_body_hash(Some(&tampered_body));
        let body_res = verify_dpop_proof(VerifyDpopParams {
            proof: &proof,
            expected_method: method,
            expected_url: &url,
            expected_body_hash: &tampered_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut s4,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(body_res.is_err());

        // 5. 1-bit signature tamper fails closed
        let mut s5 = MemoryStore::new();
        let (p_b64, sig_b64) = proof.split_once('.').unwrap();
        let sig_bytes = base64url_decode(sig_b64).unwrap();
        let tampered_sig = flip_one_bit(&sig_bytes, bit_index);
        let tampered_proof = format!("{p_b64}.{}", base64url_encode(&tampered_sig));
        let sig_res = verify_dpop_proof(VerifyDpopParams {
            proof: &tampered_proof,
            expected_method: method,
            expected_url: &url,
            expected_body_hash: &body_hash,
            public_jwk: key.public_jwk(),
            agent_jkt: key.jkt(),
            jti_store: &mut s5,
            now,
            max_age_seconds: DEFAULT_DPOP_MAX_AGE_SECONDS,
            clock_skew_seconds: DEFAULT_DPOP_CLOCK_SKEW_SECONDS,
        });
        prop_assert!(sig_res.is_err());
    }

    #[test]
    fn prop_wysiwys_action_digest_changes_on_any_field_mutation(
        rp_id in "[a-z0-9.-]{3,20}",
        method in prop::sample::select(vec!["POST".to_string(), "PUT".to_string(), "DELETE".to_string()]),
        path in "/[a-z0-9/_-]{1,20}",
        body in prop::collection::vec(any::<u8>(), 1..128),
        title in "[a-zA-Z0-9 _-]{1,24}",
        amount in "[0-9]{1,8} JPY",
        agent_jkt in "[a-zA-Z0-9_-]{16,43}",
        root_mandate_id in "mnd_[a-z0-9]{8,16}",
        idem_key in "idk_[a-z0-9]{8,16}",
        bit_index in any::<usize>(),
    ) {
        let base = ActionDigestInput {
            rp_id,
            method,
            path,
            body_hash: compute_body_hash(Some(&body)),
            summary: ActionSummary {
                title,
                description: Some("Step-up approval".to_string()),
                agent_name: Some("DeployBot".to_string()),
                resource: Some("prod".to_string()),
                amount: Some(amount),
                risk: Some("high".to_string()),
                fields: Some(vec![ActionSummaryField {
                    label: "Target".to_string(),
                    value: "cluster-a".to_string(),
                }]),
                extra: Map::new(),
            },
            agent_jkt,
            root_mandate_id,
            idempotency_key: idem_key,
        };

        let d_base = compute_action_digest(&base).unwrap();
        let code = derive_verification_code(&d_base);
        prop_assert_eq!(code.len(), 9);
        prop_assert_eq!(code.as_bytes()[4], b'-');

        // Mutate method
        let mut m_method = base.clone();
        m_method.method = if base.method == "POST" { "PATCH".to_string() } else { "POST".to_string() };
        prop_assert_ne!(compute_action_digest(&m_method).unwrap(), d_base.clone());

        // Mutate path
        let mut m_path = base.clone();
        m_path.path.push('x');
        prop_assert_ne!(compute_action_digest(&m_path).unwrap(), d_base.clone());

        // Mutate body by 1 bit
        let mut m_body = base.clone();
        m_body.body_hash = compute_body_hash(Some(&flip_one_bit(&body, bit_index)));
        prop_assert_ne!(compute_action_digest(&m_body).unwrap(), d_base.clone());

        // Mutate summary title
        let mut m_summary = base.clone();
        m_summary.summary.title.push('!');
        prop_assert_ne!(compute_action_digest(&m_summary).unwrap(), d_base.clone());

        // Mutate agentJkt
        let mut m_jkt = base.clone();
        m_jkt.agent_jkt.push('A');
        prop_assert_ne!(compute_action_digest(&m_jkt).unwrap(), d_base.clone());

        // Mutate idempotencyKey
        let mut m_idem = base.clone();
        m_idem.idempotency_key.push('Z');
        prop_assert_ne!(compute_action_digest(&m_idem).unwrap(), d_base);
    }
}

// ============================================================================
// 5. PRF Vault & ECDH P-256 + AES-256-GCM Properties & ZeroizeOnDrop
// ============================================================================

fn assert_is_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn secret_key_types_implement_zeroize_on_drop_and_redact_debug() {
    assert_is_zeroize_on_drop::<AgentKeyPair>();
    assert_is_zeroize_on_drop::<PrivateJwk>();
    assert_is_zeroize_on_drop::<EcdhKeyPair>();

    let pair = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
    let priv_jwk = pair.to_private_jwk();
    let pair_dbg = format!("{pair:?}");
    let jwk_dbg = format!("{priv_jwk:?}");
    assert!(!pair_dbg.contains(&priv_jwk.d));
    assert!(!jwk_dbg.contains(&priv_jwk.d));
    assert!(pair_dbg.contains("[REDACTED]"));
    assert!(jwk_dbg.contains("[REDACTED]"));

    let ecdh = EcdhKeyPair::generate().unwrap();
    let ecdh_jwk = ecdh.to_private_jwk();
    let ecdh_dbg = format!("{ecdh:?}");
    assert!(!ecdh_dbg.contains(&ecdh_jwk.d));
    assert!(ecdh_dbg.contains("[REDACTED]"));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn prop_prf_vault_roundtrip_and_fail_closed_on_1bit_tamper(
        prf in prop::collection::vec(any::<u8>(), 32..65),
        plaintext in prop::collection::vec(any::<u8>(), 0..512),
        context in "[a-zA-Z0-9:_-]{1,32}",
        bit_index in any::<usize>(),
    ) {
        let blob = wrap_secret_with_prf(&prf, &plaintext, &context, None, None).unwrap();
        let unwrapped = unwrap_secret_with_prf(&prf, &blob, Some(&context)).unwrap();
        prop_assert_eq!(unwrapped.as_slice(), plaintext.as_slice());

        // 1-bit ciphertext tamper -> 100% fail closed
        let ct = base64url_decode(&blob.ciphertext).unwrap();
        let mut tampered_ct = blob.clone();
        tampered_ct.ciphertext = base64url_encode(&flip_one_bit(&ct, bit_index));
        prop_assert!(unwrap_secret_with_prf(&prf, &tampered_ct, Some(&context)).is_err());

        // 1-bit IV tamper -> 100% fail closed
        let iv = base64url_decode(&blob.iv).unwrap();
        let mut tampered_iv = blob.clone();
        tampered_iv.iv = base64url_encode(&flip_one_bit(&iv, bit_index));
        prop_assert!(unwrap_secret_with_prf(&prf, &tampered_iv, Some(&context)).is_err());

        // AAD tamper -> 100% fail closed (both via expected_context and in-blob aad)
        let alt_context = format!("{context}:x");
        prop_assert!(unwrap_secret_with_prf(&prf, &blob, Some(&alt_context)).is_err());
        let mut tampered_aad = blob.clone();
        tampered_aad.aad = alt_context;
        prop_assert!(unwrap_secret_with_prf(&prf, &tampered_aad, None).is_err());

        // 1-bit PRF output tamper -> 100% fail closed
        let wrong_prf = flip_one_bit(&prf, bit_index);
        prop_assert!(unwrap_secret_with_prf(&wrong_prf, &blob, Some(&context)).is_err());
    }

    #[test]
    fn prop_ecdh_vault_roundtrip_and_fail_closed_on_1bit_tamper(
        plaintext in prop::collection::vec(any::<u8>(), 0..256),
        context in "[a-zA-Z0-9:_-]{1,32}",
        bit_index in any::<usize>(),
    ) {
        let recipient = EcdhKeyPair::from_secret_bytes(&[11u8; 32]).unwrap();
        let attacker = EcdhKeyPair::from_secret_bytes(&[22u8; 32]).unwrap();

        let env = wrap_secret_for_ecdh_recipient(recipient.public_key_raw(), &plaintext, &context)
            .unwrap();
        let unwrapped = unwrap_secret_from_ecdh_envelope(&recipient, &env, Some(&context)).unwrap();
        prop_assert_eq!(unwrapped.as_slice(), plaintext.as_slice());

        // Wrong recipient fails closed
        prop_assert!(unwrap_secret_from_ecdh_envelope(&attacker, &env, Some(&context)).is_err());

        // 1-bit ciphertext tamper fails closed
        let ct = base64url_decode(&env.ciphertext).unwrap();
        let mut tampered_ct = env.clone();
        tampered_ct.ciphertext = base64url_encode(&flip_one_bit(&ct, bit_index));
        prop_assert!(unwrap_secret_from_ecdh_envelope(&recipient, &tampered_ct, Some(&context)).is_err());

        // AAD tamper fails closed
        let alt_context = format!("{context}:tamper");
        prop_assert!(unwrap_secret_from_ecdh_envelope(&recipient, &env, Some(&alt_context)).is_err());
        let mut tampered_aad = env.clone();
        tampered_aad.aad = alt_context;
        prop_assert!(unwrap_secret_from_ecdh_envelope(&recipient, &tampered_aad, None).is_err());
    }
}
