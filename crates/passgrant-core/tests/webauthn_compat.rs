use passgrant_core::{
    base64url_decode, base64url_encode, p1363_to_der, sha256, verify_webauthn_assertion,
    CoseAlgorithm, PublicJwk, StoredCredential, VerifyAssertionParams, WebAuthnAssertionPayload,
    FLAG_UP, FLAG_UV,
};

#[test]
fn verifies_es256_raw_signature_starting_with_der_sequence_tag() {
    let rp_id = "passgrant.example";
    let challenge = "test-challenge";
    let origins = ["https://passgrant.example".to_string()];
    let credential = StoredCredential {
        credential_id: "test-credential".to_string(),
        subject: "test-subject".to_string(),
        rp_id: rp_id.to_string(),
        alg: CoseAlgorithm::Es256,
        public_key_jwk: PublicJwk {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: "D-MZBcJAQXMXWFS5WxB7AxVmnihpXDEXsArx0Zbp_To".to_string(),
            y: Some("OlsOAiN4czMa8IFMMlSaBwnirdCfY0_4MAQImoxQzlQ".to_string()),
            alg: None,
        },
        sign_count: 6,
        label: None,
        created_at: 0,
        last_used_at: None,
    };
    let mut auth_data = sha256(rp_id.as_bytes()).to_vec();
    auth_data.push(FLAG_UP | FLAG_UV);
    auth_data.extend_from_slice(&7u32.to_be_bytes());

    // Public key and signature from an offline synthetic assertion.
    let raw =
        "MKaBcBCTBRpdBLHJ2jBCGBSDGa601HJZWZuPf3gfC9kBrA2xKEKDCD-_AmaVlh7aTEf7eXC7rdOoS30dxeywMg";
    let raw_bytes: [u8; 64] = base64url_decode(raw).unwrap().try_into().unwrap();
    assert_eq!(raw_bytes[0], 0x30);

    let mut assertion = WebAuthnAssertionPayload {
        credential_id: credential.credential_id.clone(),
        client_data_json: base64url_encode(
            br#"{"type":"webauthn.get","challenge":"test-challenge","origin":"https://passgrant.example"}"#,
        ),
        authenticator_data: base64url_encode(&auth_data),
        signature: raw.to_string(),
        user_handle: None,
    };
    let verify = |assertion: &WebAuthnAssertionPayload| {
        verify_webauthn_assertion(&VerifyAssertionParams {
            assertion,
            credential: &credential,
            expected_challenge: challenge,
            expected_rp_id: rp_id,
            expected_origins: &origins,
        })
    };
    assert_eq!(verify(&assertion).unwrap().sign_count, 7);

    assertion.signature = base64url_encode(&p1363_to_der(&raw_bytes));
    assert_eq!(verify(&assertion).unwrap().sign_count, 7);

    let mut tampered = raw_bytes;
    tampered[63] ^= 1;
    assertion.signature = base64url_encode(&tampered);
    let error = verify(&assertion).unwrap_err();
    assert_eq!(error.code, "invalid_signature");
    assert_eq!(error.message, "Invalid DER sequence length");

    // These scalar encodings produce a canonical 64-byte DER sequence.
    // The verifier must reach the DER verification path when raw verification fails.
    let mut short_scalars = [0x11; 64];
    short_scalars[..6].fill(0);
    let mut short_der = p1363_to_der(&short_scalars);
    assert_eq!(short_der.len(), 64);
    assertion.signature = base64url_encode(&short_der);
    let error = verify(&assertion).unwrap_err();
    assert_eq!(error.code, "invalid_signature");
    assert_eq!(error.message, "WebAuthn signature verification failed");

    short_der[2] = 0x03; // Invalid INTEGER tag.
    assertion.signature = base64url_encode(&short_der);
    let error = verify(&assertion).unwrap_err();
    assert_eq!(error.code, "invalid_signature");
    assert_eq!(error.message, "Expected DER INTEGER tag");
}
