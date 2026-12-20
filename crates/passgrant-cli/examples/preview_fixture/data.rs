//! Synthetic WebAuthn data for the offline example and CLI tests only.
use passgrant_core::{
    build_root_mandate_envelope, compute_mandate_digest, create_root_mandate_payload,
    sign_webauthn_assertion, AgentKeyAlgorithm, AgentKeyPair, CoseAlgorithm,
    CreateRootMandateParams, MandateConstraints, MandatePayload, StoredCredential, FLAG_UP,
    FLAG_UV,
};
use std::{fs, io::Write, path::Path};

pub fn generate(dir: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let passkey = AgentKeyPair::generate(AgentKeyAlgorithm::ES256)?;
    let agent = AgentKeyPair::generate(AgentKeyAlgorithm::Ed25519)?;
    let rp_id = "api.example.com";
    let credential = StoredCredential {
        credential_id: "preview_credential".into(),
        subject: "demo".into(),
        rp_id: rp_id.into(),
        alg: CoseAlgorithm::Es256,
        public_key_jwk: passkey.public_jwk().clone(),
        sign_count: 0,
        label: None,
        created_at: 1766200000,
        last_used_at: None,
    };
    let payload = create_root_mandate_payload(CreateRootMandateParams {
        mandate_id: Some("preview_demo".into()),
        subject: credential.subject.clone(),
        rp_id: rp_id.into(),
        agent_jkt: agent.jkt().into(),
        scopes: vec!["repo:read".into()],
        step_up_scopes: vec!["repo:write".into()],
        constraints: MandateConstraints {
            allowed_hosts: Some(vec![rp_id.into()]),
            allowed_methods: Some(vec!["GET".into(), "POST".into()]),
            allowed_paths: Some(vec!["/repos".into()]),
            ..Default::default()
        },
        max_depth: 1,
        issued_at: 1766200100,
        expires_at: 1766201000,
    })?;
    let challenge = compute_mandate_digest(&MandatePayload::Root(payload.clone()))?;
    let assertion = sign_webauthn_assertion(
        &passkey,
        &credential.credential_id,
        rp_id,
        "https://api.example.com",
        &challenge,
        FLAG_UP | FLAG_UV,
        1,
        true,
    )?;
    let chain = [build_root_mandate_envelope(
        payload,
        agent.public_jwk().clone(),
        assertion,
    )];
    fs::create_dir(dir)?;
    fs::File::create_new(dir.join("credential.json"))?
        .write_all(&serde_json::to_vec(&credential)?)?;
    fs::File::create_new(dir.join("chain.json"))?.write_all(&serde_json::to_vec(&chain)?)?;
    Ok(())
}
