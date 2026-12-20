/**
 * End-to-end reference demo covering the complete passgrant lifecycle:
 * 1. Passkey enrollment & Root Mandate issuance (WebAuthn ES256, UV=1)
 * 2. Offline Sub-Mandate attenuation (Root Agent -> Release Sub-Agent)
 * 3. Scoped operation succeeds (200)
 * 4. Out-of-scope operation rejected (403)
 * 5. Step-Up protected operation returns HTTP 428 Precondition Required
 * 6. Human Passkey approval binding actionDigest (WYSIWYS)
 * 7. One-time resume with Approval-Proof + Idempotency-Key succeeds (200)
 * 8. Approval-Proof replay rejected (403)
 * 9. Body tamper with fresh Approval-Proof rejected (403)
 * 10. O(1) Root Kill Switch revokes Root & offline Sub-Mandate immediately (401)
 */

import {
  PassgrantAgentClient,
  type WebAuthnAssertionPayload,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeMandateDigest,
  computeRevokeChallenge,
  concatBytes,
  createRootMandatePayload,
  generateAgentKeyPair,
  p1363ToDer,
  sha256,
  toArrayBuffer,
  utf8ToBytes,
} from "@passgrant/core";
import { startNodeReferenceServer } from "./server.js";

async function simulatePasskeyAssertion(params: {
  credentialId: string;
  privateKey: CryptoKey;
  rpId: string;
  origin: string;
  challenge: string;
  signCount: number;
}): Promise<WebAuthnAssertionPayload> {
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({
      type: "webauthn.get",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false,
    }),
  );
  const rpIdHash = await sha256(params.rpId);
  const flags = new Uint8Array([0x05]); // UP=1 | UV=1
  const counter = new Uint8Array(4);
  new DataView(counter.buffer).setUint32(0, params.signCount, false);
  const authenticatorData = concatBytes(rpIdHash, flags, counter);

  const clientDataHash = await sha256(clientDataJSON);
  const signedData = concatBytes(authenticatorData, clientDataHash);
  const rawSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      params.privateKey,
      toArrayBuffer(signedData),
    ),
  );
  const derSig = p1363ToDer(rawSig);
  return {
    credentialId: params.credentialId,
    clientDataJSON: base64UrlEncode(clientDataJSON),
    authenticatorData: base64UrlEncode(authenticatorData),
    signature: base64UrlEncode(derSig),
  };
}

export async function runEndToEndDemo(): Promise<void> {
  const srv = await startNodeReferenceServer(0, "localhost");
  try {
    console.log(`[1/10] Reference server listening at ${srv.url}`);

    // Enroll a simulated hardware ES256 passkey for human subject
    const passkey = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const passkeyPub = await crypto.subtle.exportKey("jwk", passkey.publicKey);
    const credentialId = "cred_demo_es256_01";
    await srv.app.store.saveCredential({
      credentialId,
      subject: "sub_alice",
      rpId: "localhost",
      alg: -7,
      publicKeyJwk: { kty: "EC", crv: "P-256", x: passkeyPub.x!, y: passkeyPub.y! },
      signCount: 0,
      createdAt: Math.floor(Date.now() / 1000),
    });

    // Issue Root Mandate signed by Passkey
    const rootAgentKey = await generateAgentKeyPair("Ed25519");
    const now = Math.floor(Date.now() / 1000);
    const rootPayload = createRootMandatePayload({
      subject: "sub_alice",
      rpId: "localhost",
      agentJkt: rootAgentKey.jkt,
      scopes: ["repo:read", "logs:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: { maxAmount: 50000, currency: "JPY", allowedPaths: ["/api/v1/"] },
      maxDepth: 2,
      issuedAt: now,
      expiresAt: now + 3600,
    });
    const rootDigest = await computeMandateDigest(rootPayload);
    let signCount = 1;
    const rootAssertion = await simulatePasskeyAssertion({
      credentialId,
      privateKey: passkey.privateKey,
      rpId: "localhost",
      origin: srv.url,
      challenge: rootDigest,
      signCount: signCount++,
    });
    const rootEnvelope = buildRootMandateEnvelope({
      payload: rootPayload,
      agentPublicKey: rootAgentKey.publicJwk,
      assertion: rootAssertion,
    });
    await srv.app.store.saveMandate(rootEnvelope);

    const rootClient = new PassgrantAgentClient({
      keyPair: rootAgentKey,
      chain: [rootEnvelope],
    });

    // Offline Sub-Mandate attenuation (Root Agent -> Release Sub-Agent)
    const subAgentKey = await generateAgentKeyPair("Ed25519");
    const { childChain } = await rootClient.delegateSubMandate({
      childPublicKey: subAgentKey.publicJwk,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: { maxAmount: 10000, currency: "JPY", allowedPaths: ["/api/v1/status", "/api/v1/deployments"] },
      expiresAt: now + 600,
    });
    const subClient = new PassgrantAgentClient({ keyPair: subAgentKey, chain: childChain });
    console.log(`[2/10] Issued offline Sub-Mandate (depth=1) for sub-agent ${subAgentKey.jkt.slice(0, 12)}...`);

    // 3. Normal scoped operation -> 200
    const statusResp = await subClient.fetch(`${srv.url}/api/v1/status`);
    if (statusResp.status !== 200) throw new Error(`Expected 200 status, got ${statusResp.status}`);
    console.log(`[3/10] Normal scoped GET /api/v1/status -> 200 OK`);

    // 4. Out-of-scope operation -> 403
    const purgeResp = await subClient.fetch(`${srv.url}/api/v1/admin/purge`, {
      method: "POST",
      body: "{}",
      autoWaitForApproval: false,
    });
    if (purgeResp.status !== 403) throw new Error(`Expected 403 purge, got ${purgeResp.status}`);
    console.log(`[4/10] Out-of-scope POST /api/v1/admin/purge -> 403 Forbidden`);

    // 5-7. Step-Up protected operation -> 428 -> Passkey approve -> automatic 200 resume
    const deployBody = JSON.stringify({
      release: "v2.5.0",
      environment: "production",
      agentName: "Nightly Release Bot",
      amount: 4500,
      currency: "JPY",
    });
    let capturedProof = "";
    const fixedIdk = "idk_demo_deploy_v250";

    const deployResp = await subClient.fetch(`${srv.url}/api/v1/deployments`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: deployBody,
      idempotencyKey: fixedIdk,
      waitMode: "sse",
      onApprovalRequired: async (info) => {
        console.log(`[5/10] Step-Up HTTP 428 received: code=${info.verificationCode} url=${info.approvalUrl}`);
        const decideAssertion = await simulatePasskeyAssertion({
          credentialId,
          privateKey: passkey.privateKey,
          rpId: "localhost",
          origin: srv.url,
          challenge: info.actionDigest,
          signCount: signCount++,
        });
        const decResp = await fetch(`${srv.url}/approvals/${info.approvalId}/decide`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: "approve", assertion: decideAssertion }),
        });
        if (!decResp.ok) throw new Error(`Approval decide failed: ${decResp.status}`);
        const rec = await srv.app.store.getApproval(info.approvalId);
        capturedProof = rec?.approvalProof ?? "";
        console.log(`[6/10] Human Passkey approved actionDigest (WYSIWYS verified)`);
      },
    });
    if (deployResp.status !== 200) throw new Error(`Expected 200 after approval, got ${deployResp.status}`);
    console.log(`[7/10] Agent resumed with one-time Approval-Proof -> 200 OK`);

    // 8. Replay same Approval-Proof -> 403
    const replayResp = await subClient.sendSignedRequest(
      `${srv.url}/api/v1/deployments`,
      "POST",
      utf8ToBytes(deployBody),
      {
        "Content-Type": "application/json",
        "Idempotency-Key": fixedIdk,
        "Approval-Proof": capturedProof,
      },
    );
    if (replayResp.status !== 403) throw new Error(`Expected 403 on proof replay, got ${replayResp.status}`);
    console.log(`[8/10] Replaying consumed Approval-Proof -> 403 Rejected`);

    // 9. Body tamper after approval -> 403
    const stepUp2 = await subClient.fetch(`${srv.url}/api/v1/deployments`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: deployBody,
      idempotencyKey: "idk_demo_tamper",
      autoWaitForApproval: false,
    });
    const info2 = (await stepUp2.json()) as { approvalId: string; actionDigest: string };
    const assert2 = await simulatePasskeyAssertion({
      credentialId,
      privateKey: passkey.privateKey,
      rpId: "localhost",
      origin: srv.url,
      challenge: info2.actionDigest,
      signCount: signCount++,
    });
    await fetch(`${srv.url}/approvals/${info2.approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve", assertion: assert2 }),
    });
    const rec2 = await srv.app.store.getApproval(info2.approvalId);
    const tamperedBody = JSON.stringify({
      release: "v2.5.0-evil",
      environment: "production",
      agentName: "Nightly Release Bot",
      amount: 9999,
      currency: "JPY",
    });
    const tamperResp = await subClient.sendSignedRequest(
      `${srv.url}/api/v1/deployments`,
      "POST",
      utf8ToBytes(tamperedBody),
      {
        "Content-Type": "application/json",
        "Idempotency-Key": "idk_demo_tamper",
        "Approval-Proof": rec2!.approvalProof!,
      },
    );
    if (tamperResp.status !== 403) throw new Error(`Expected 403 on body tamper, got ${tamperResp.status}`);
    console.log(`[9/10] Body tamper after Passkey approval -> 403 Rejected (WYSIWYS)`);

    // 10. O(1) Root Kill Switch immediately revokes Root & offline Sub-Mandate
    const revokeChallenge = await computeRevokeChallenge(rootPayload.rootMandateId);
    const revokeAssertion = await simulatePasskeyAssertion({
      credentialId,
      privateKey: passkey.privateKey,
      rpId: "localhost",
      origin: srv.url,
      challenge: revokeChallenge,
      signCount: signCount++,
    });
    const revokeResp = await fetch(`${srv.url}/mandates/${rootPayload.rootMandateId}/revoke`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ assertion: revokeAssertion, reason: "demo_kill_switch" }),
    });
    if (!revokeResp.ok) throw new Error(`Kill switch failed: ${revokeResp.status}`);

    const afterKillResp = await subClient.fetch(`${srv.url}/api/v1/status`);
    if (afterKillResp.status !== 401) throw new Error(`Expected 401 after Kill Switch, got ${afterKillResp.status}`);
    console.log(`[10/10] O(1) Root Kill Switch -> offline Sub-Mandate immediately invalidated (401)`);
    console.log("ALL 10 DEMO CHECKPOINTS PASSED!");
  } finally {
    await srv.close();
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runEndToEndDemo().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
