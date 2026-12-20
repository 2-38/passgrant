#![forbid(unsafe_code)]

//! Fail-Closed unit tests for cryptographically signed ReleaseBuildManifests (Ed25519 / ES256)
//! and GitHub Artifact Attestation / Sigstore DSSE bundles in `passgrant-core`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use passgrant_core::{
    base64url_decode, base64url_encode, compute_manifest_digest, create_signed_attestation_bundle,
    dsse_pre_auth_encoding, generate_release_manifest, p1363_to_der, sha256_hex,
    sign_release_manifest, verify_github_attestation_bundle, verify_signed_release_manifest,
    AgentKeyAlgorithm, AgentKeyPair, DsseEnvelope, DsseSignatureEntry, InTotoStatement,
    InTotoSubject, InTotoSubjectDigest, ManifestFileInput, PinnedPublicKey,
    SigstoreAttestationBundle, VerifyGitHubAttestationParams, VerifySignedManifestParams,
    IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1_TYPE, SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
    SLSA_PROVENANCE_V1_PREDICATE_TYPE,
};
use serde_json::json;

fn sample_manifest() -> passgrant_core::ReleaseBuildManifest {
    generate_release_manifest(
        "kandotrun/passgrant",
        "0123456789abcdef0123456789abcdef01234567",
        "v0.1.0",
        "2026-12-21T00:00:00Z",
        &[
            ManifestFileInput {
                path: "/assets/approver.js",
                content: b"console.log('passgrant-signed');",
                content_type: Some("application/javascript"),
            },
            ManifestFileInput {
                path: "/index.html",
                content: b"<!doctype html><html><body>passgrant</body></html>",
                content_type: Some("text/html"),
            },
        ],
    )
    .unwrap()
}

#[test]
fn signed_manifest_ed25519_and_es256_verify_and_fail_closed_on_all_attacks() {
    for alg in [AgentKeyAlgorithm::Ed25519, AgentKeyAlgorithm::ES256] {
        let signing_key = AgentKeyPair::generate(alg).unwrap();
        let rogue_key = AgentKeyPair::generate(alg).unwrap();
        let manifest = sample_manifest();
        let expected_digest = compute_manifest_digest(&manifest).unwrap();
        assert_eq!(
            expected_digest, "16598c1049c7887bd37d5b18ddca45f2f16e8a0c4ea8fe68863493af17394844",
            "Rust manifest digest must match TypeScript @passgrant/provenance byte-for-byte"
        );

        let signed = sign_release_manifest(manifest, &signing_key, None).unwrap();
        let pinned = vec![PinnedPublicKey {
            key_id: None,
            public_key_jwk: signing_key.public_jwk().clone(),
        }];

        // 1. Clean offline verification passes
        let res = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &signed,
            pinned_keys: &pinned,
            expected_repository: Some("kandotrun/passgrant"),
            expected_tag: Some("v0.1.0"),
            expected_commit_sha: Some("0123456789abcdef0123456789abcdef01234567"),
        })
        .unwrap();
        assert!(res.ok);
        assert_eq!(res.manifest_digest, expected_digest);
        assert_eq!(res.verified_key_id, signing_key.jkt());
        assert_eq!(res.alg, alg);

        // 2. Empty pinned keys -> Fail-Closed
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &signed,
            pinned_keys: &[],
            expected_repository: None,
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "empty_pinned_keys");

        // 3. Unknown signing key -> Fail-Closed
        let rogue_pins = vec![PinnedPublicKey {
            key_id: None,
            public_key_jwk: rogue_key.public_jwk().clone(),
        }];
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &signed,
            pinned_keys: &rogue_pins,
            expected_repository: None,
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "unknown_signing_key");

        // 4. Repository mismatch -> Fail-Closed
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &signed,
            pinned_keys: &pinned,
            expected_repository: Some("evil/passgrant"),
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "repository_mismatch");

        // 5. 1-byte tamper in manifest asset hash -> Fail-Closed
        let mut tampered_manifest = signed.clone();
        let mut chars: Vec<char> = tampered_manifest.manifest.assets[0]
            .sha256
            .chars()
            .collect();
        chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
        tampered_manifest.manifest.assets[0].sha256 = chars.into_iter().collect();
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &tampered_manifest,
            pinned_keys: &pinned,
            expected_repository: None,
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "invalid_manifest_signature");

        // 6. 1-bit tamper in signature bytes -> Fail-Closed
        let mut tampered_sig = signed.clone();
        let mut raw_sig = base64url_decode(&tampered_sig.signature.signature).unwrap();
        raw_sig[0] ^= 0x01;
        tampered_sig.signature.signature = base64url_encode(&raw_sig);
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &tampered_sig,
            pinned_keys: &pinned,
            expected_repository: None,
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "invalid_manifest_signature");

        // 7. Algorithm downgrade / key-type mismatch -> Fail-Closed
        let mut wrong_alg = signed.clone();
        wrong_alg.signature.alg = match alg {
            AgentKeyAlgorithm::Ed25519 => AgentKeyAlgorithm::ES256,
            AgentKeyAlgorithm::ES256 => AgentKeyAlgorithm::Ed25519,
        };
        let err = verify_signed_release_manifest(&VerifySignedManifestParams {
            signed: &wrong_alg,
            pinned_keys: &pinned,
            expected_repository: None,
            expected_tag: None,
            expected_commit_sha: None,
        })
        .unwrap_err();
        assert_eq!(err.code, "algorithm_mismatch");
    }
}

#[test]
fn github_attestation_dsse_bundle_verifies_ed25519_and_es256_der_and_fails_closed() {
    let manifest_bytes = serde_json::to_vec(&sample_manifest()).unwrap();
    let manifest_sha256 = sha256_hex(&manifest_bytes);

    let statement = InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_string(),
        subject: vec![InTotoSubject {
            name: "passgrant-manifest.json".to_string(),
            digest: InTotoSubjectDigest {
                sha256: manifest_sha256.clone(),
            },
        }],
        predicate_type: SLSA_PROVENANCE_V1_PREDICATE_TYPE.to_string(),
        predicate: json!({
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {
                    "workflow": {
                        "repository": "https://github.com/kandotrun/passgrant",
                        "ref": "refs/tags/v0.1.0",
                        "path": ".github/workflows/release.yml"
                    }
                }
            },
            "runDetails": {
                "builder": {
                    "id": "https://github.com/actions/runner/github-hosted"
                }
            }
        }),
    };

    // 1. Ed25519 DSSE bundle
    let ed_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
    let bundle = create_signed_attestation_bundle(&statement, &ed_key, None).unwrap();
    let pinned_ed = vec![PinnedPublicKey {
        key_id: None,
        public_key_jwk: ed_key.public_jwk().clone(),
    }];

    let verified = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &bundle,
        pinned_keys: &pinned_ed,
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: Some("passgrant-manifest.json"),
        expected_predicate_type: None,
        expected_repository: "kandotrun/passgrant",
        expected_workflow_path: Some(".github/workflows/release.yml"),
        expected_workflow_ref: Some("refs/tags/v0.1.0"),
        expected_builder_id: Some("https://github.com/actions/runner/github-hosted"),
    })
    .unwrap();
    assert!(verified.ok);
    assert_eq!(verified.repository, "kandotrun/passgrant");
    assert_eq!(verified.verified_key_id, ed_key.jkt());

    // 2. ES256 with ASN.1 DER signature (Sigstore Cosign format)
    let es_key = AgentKeyPair::generate(AgentKeyAlgorithm::ES256).unwrap();
    let payload_bytes = serde_json::to_vec(&statement).unwrap();
    let pae = dsse_pre_auth_encoding(IN_TOTO_PAYLOAD_TYPE, &payload_bytes);
    let raw_sig: [u8; 64] = es_key.sign(&pae).unwrap().try_into().unwrap();
    let der_sig = p1363_to_der(&raw_sig);
    let der_bundle = SigstoreAttestationBundle {
        media_type: Some(SIGSTORE_BUNDLE_MEDIA_TYPE_V03.to_string()),
        verification_material: None,
        dsse_envelope: DsseEnvelope {
            payload_type: IN_TOTO_PAYLOAD_TYPE.to_string(),
            payload: STANDARD.encode(&payload_bytes),
            signatures: vec![DsseSignatureEntry {
                keyid: "github-release-es256".to_string(),
                sig: STANDARD.encode(&der_sig),
            }],
        },
    };
    let pinned_es = vec![PinnedPublicKey {
        key_id: Some("github-release-es256".to_string()),
        public_key_jwk: es_key.public_jwk().clone(),
    }];
    let verified_es = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &der_bundle,
        pinned_keys: &pinned_es,
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: Some("passgrant-manifest.json"),
        expected_predicate_type: Some(SLSA_PROVENANCE_V1_PREDICATE_TYPE),
        expected_repository: "https://github.com/kandotrun/passgrant",
        expected_workflow_path: Some(".github/workflows/release.yml"),
        expected_workflow_ref: Some("refs/tags/v0.1.0"),
        expected_builder_id: None,
    })
    .unwrap();
    assert_eq!(verified_es.verified_key_id, "github-release-es256");

    // 3. Fail-Closed on 1-byte subject digest mismatch
    let mut wrong_sha = manifest_sha256.clone();
    wrong_sha.replace_range(0..1, if wrong_sha.starts_with('0') { "1" } else { "0" });
    let err = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &bundle,
        pinned_keys: &pinned_ed,
        expected_subject_sha256: &wrong_sha,
        expected_subject_name: None,
        expected_predicate_type: None,
        expected_repository: "kandotrun/passgrant",
        expected_workflow_path: None,
        expected_workflow_ref: None,
        expected_builder_id: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "subject_digest_mismatch");

    // 4. Fail-Closed on repository mismatch
    let err = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &bundle,
        pinned_keys: &pinned_ed,
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: None,
        expected_predicate_type: None,
        expected_repository: "attacker/passgrant",
        expected_workflow_path: None,
        expected_workflow_ref: None,
        expected_builder_id: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "repository_mismatch");

    // 5. Fail-Closed on workflow path mismatch
    let err = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &bundle,
        pinned_keys: &pinned_ed,
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: None,
        expected_predicate_type: None,
        expected_repository: "kandotrun/passgrant",
        expected_workflow_path: Some(".github/workflows/other.yml"),
        expected_workflow_ref: None,
        expected_builder_id: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "workflow_mismatch");

    // 6. Fail-Closed on unknown signing key
    let unknown_key = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519).unwrap();
    let err = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &bundle,
        pinned_keys: &[PinnedPublicKey {
            key_id: None,
            public_key_jwk: unknown_key.public_jwk().clone(),
        }],
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: None,
        expected_predicate_type: None,
        expected_repository: "kandotrun/passgrant",
        expected_workflow_path: None,
        expected_workflow_ref: None,
        expected_builder_id: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "unknown_signing_key");

    // 7. Fail-Closed on 1-byte tampered DSSE payload
    let mut tampered_bundle = bundle.clone();
    let mut raw_payload = STANDARD
        .decode(&tampered_bundle.dsse_envelope.payload)
        .unwrap();
    raw_payload[5] ^= 0x01;
    tampered_bundle.dsse_envelope.payload = STANDARD.encode(&raw_payload);
    let err = verify_github_attestation_bundle(&VerifyGitHubAttestationParams {
        bundle: &tampered_bundle,
        pinned_keys: &pinned_ed,
        expected_subject_sha256: &manifest_sha256,
        expected_subject_name: None,
        expected_predicate_type: None,
        expected_repository: "kandotrun/passgrant",
        expected_workflow_path: None,
        expected_workflow_ref: None,
        expected_builder_id: None,
    })
    .unwrap_err();
    assert_eq!(err.code, "invalid_attestation_signature");
}

#[test]
fn es256_manifest_with_p1363_starting_with_der_tag_verifies_in_both_formats() {
    // This test-only key and sample_manifest deterministically produce the ambiguous prefix.
    let key = AgentKeyPair::from_p256_secret_bytes(&[200; 32]).unwrap();
    let other = AgentKeyPair::from_p256_secret_bytes(&[1; 32]).unwrap();
    let mut signed = sign_release_manifest(sample_manifest(), &key, None).unwrap();
    let raw = base64url_decode(&signed.signature.signature).unwrap();
    assert_eq!(raw.len(), 64);
    assert_eq!(raw[0], 0x30);

    let der = p1363_to_der(raw.as_slice().try_into().unwrap());
    for bytes in [&raw, &der] {
        signed.signature.signature = base64url_encode(bytes);
        let verify = |pinned: &AgentKeyPair| {
            verify_signed_release_manifest(&VerifySignedManifestParams {
                signed: &signed,
                pinned_keys: &[PinnedPublicKey {
                    // Keep the ID fixed so even the other key reaches signature verification.
                    key_id: Some(key.jkt().to_string()),
                    public_key_jwk: pinned.public_jwk().clone(),
                }],
                expected_repository: None,
                expected_tag: None,
                expected_commit_sha: None,
            })
        };
        assert!(verify(&key).unwrap().ok);
        assert_eq!(
            verify(&other).unwrap_err().code,
            "invalid_manifest_signature"
        );
    }
}
