import {
  MemoryStore,
  PassgrantAgentClient,
  PassgrantServer,
  buildRootMandateEnvelope,
  computeBodyHash,
  computeMandateDigest,
  createDpopProof,
  createRootMandatePayload,
  encodeMandateChainHeader,
  generateAgentKeyPair,
  jsonResponse,
  utf8ToBytes,
  verifyDpopProof,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { createSimulatedPasskey, signWebAuthnAssertion, toStoredCredential } from "./helpers.js";

describe("DPoP sender-constraint & Step-Up WYSIWYS security", () => {
  const rpId = "api.example";
  const baseUrl = "https://api.example";

  it("rejects DPoP jti replay, method mismatch, url mismatch, body mismatch, and wrong key", async () => {
    const store = new MemoryStore();
    const keyA = await generateAgentKeyPair("Ed25519");
    const keyB = await generateAgentKeyPair("Ed25519");
    const body = '{"x":1}';
    const bodyHash = await computeBodyHash(body);
    const { proof } = await createDpopProof({
      keyPair: keyA,
      method: "POST",
      url: "https://api.example/v1/pay",
      body,
    });

    // First use succeeds
    await verifyDpopProof({
      proof,
      expectedMethod: "POST",
      expectedUrl: "https://api.example/v1/pay",
      expectedBodyHash: bodyHash,
      publicJwk: keyA.publicJwk,
      agentJkt: keyA.jkt,
      jtiStore: store,
    });

    // Replay same jti rejected
    await expect(
      verifyDpopProof({
        proof,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: bodyHash,
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_replay" });

    // Fresh proof with mismatches
    const { proof: p2 } = await createDpopProof({
      keyPair: keyA,
      method: "POST",
      url: "https://api.example/v1/pay",
      body,
    });

    await expect(
      verifyDpopProof({
        proof: p2,
        expectedMethod: "DELETE",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: bodyHash,
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_method_mismatch" });

    await expect(
      verifyDpopProof({
        proof: p2,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/other",
        expectedBodyHash: bodyHash,
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_htu_mismatch" });

    await expect(
      verifyDpopProof({
        proof: p2,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: await computeBodyHash('{"x":999}'),
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_body_hash_mismatch" });

    await expect(
      verifyDpopProof({
        proof: p2,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: bodyHash,
        publicJwk: keyB.publicJwk,
        agentJkt: keyB.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_invalid_signature" });

    // Malformed htu URL must yield structured 401 PassgrantError (not uncaught TypeError)
    const badHtuPayload = Buffer.from(
      JSON.stringify({
        htm: "POST",
        htu: "not-a-valid-url",
        iat: Math.floor(Date.now() / 1000),
        jti: "jti_malformed_htu_01",
        bodyHash,
      }),
      "utf8",
    ).toString("base64url");
    await expect(
      verifyDpopProof({
        proof: `${badHtuPayload}.AAAA`,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: bodyHash,
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_htu_mismatch", status: 401 });

    // Malformed base64url signature segment must yield structured 401 PassgrantError
    const validHeaderPart = p2.split(".")[0]!;
    await expect(
      verifyDpopProof({
        proof: `${validHeaderPart}.not!valid=base64url`,
        expectedMethod: "POST",
        expectedUrl: "https://api.example/v1/pay",
        expectedBodyHash: bodyHash,
        publicJwk: keyA.publicJwk,
        agentJkt: keyA.jkt,
        jtiStore: store,
      }),
    ).rejects.toMatchObject({ code: "dpop_invalid_signature", status: 401 });
  });

  it("enforces Step-Up WYSIWYS, single-use Approval-Proof, Idempotency-Key binding, key binding, expiry, and rejection", async () => {
    let clock = Math.floor(Date.now() / 1000);
    const store = new MemoryStore();
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9zdGVwdXBfMDE");
    await store.saveCredential(toStoredCredential(passkey, "sub_bob", rpId));

    const agentA = await generateAgentKeyPair("Ed25519");
    const agentB = await generateAgentKeyPair("Ed25519");

    const rootA = createRootMandatePayload({
      subject: "sub_bob",
      rpId,
      agentJkt: agentA.jkt,
      scopes: [],
      stepUpScopes: ["transfers:execute"],
      issuedAt: clock - 5,
      expiresAt: clock + 3600,
    });
    const envA = buildRootMandateEnvelope({
      payload: rootA,
      agentPublicKey: agentA.publicJwk,
      assertion: await signWebAuthnAssertion({
        passkey,
        rpId,
        origin: baseUrl,
        challenge: await computeMandateDigest(rootA),
        signCount: 1,
      }),
    });

    const rootB = createRootMandatePayload({
      subject: "sub_bob",
      rpId,
      agentJkt: agentB.jkt,
      scopes: [],
      stepUpScopes: ["transfers:execute"],
      issuedAt: clock - 5,
      expiresAt: clock + 3600,
    });
    const envB = buildRootMandateEnvelope({
      payload: rootB,
      agentPublicKey: agentB.publicJwk,
      assertion: await signWebAuthnAssertion({
        passkey,
        rpId,
        origin: baseUrl,
        challenge: await computeMandateDigest(rootB),
        signCount: 2,
      }),
    });

    const hooks: string[] = [];
    const server = new PassgrantServer({
      rpId,
      expectedOrigins: [baseUrl],
      baseUrl,
      store,
      approvalTtlSeconds: 60,
      approvalProofTtlSeconds: 30,
      retryAfterMs: 20,
      now: () => clock,
      onApprovalRequested: (rec) => {
        hooks.push(`requested:${rec.approvalId}`);
      },
      onApprovalDecided: (rec) => {
        hooks.push(`decided:${rec.status}`);
      },
    });

    const protectedTransfer = server.protect(
      {
        scope: "transfers:execute",
        buildSummary: (ctx) => {
          const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as { to: string; amount: number };
          return {
            title: `Transfer ${parsed.amount} JPY to ${parsed.to}`,
            resource: parsed.to,
            amount: `${parsed.amount} JPY`,
            risk: "high",
          };
        },
      },
      async (_req, ctx) => jsonResponse({ transferred: true, approvalId: ctx.approvalId }),
    );

    const dispatch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      if (url.pathname === "/api/v1/transfer") return protectedTransfer(req);
      const proto = await server.handleProtocolRequest(req);
      if (proto) return proto;
      return new Response("Not Found", { status: 404 });
    };

    const clientA = new PassgrantAgentClient({ keyPair: agentA, chain: [envA], fetch: dispatch });
    const clientB = new PassgrantAgentClient({ keyPair: agentB, chain: [envB], fetch: dispatch });
    const reqBody = JSON.stringify({ to: "acct_vendor_1", amount: 2500 });

    // 1. First request returns 428
    const r428 = await clientA.fetch(`${baseUrl}/api/v1/transfer`, {
      method: "POST",
      body: reqBody,
      idempotencyKey: "idk_tx_1",
      autoWaitForApproval: false,
    });
    expect(r428.status).toBe(428);
    const info1 = (await r428.json()) as { approvalId: string; actionDigest: string; verificationCode: string };
    expect(hooks[0]).toBe(`requested:${info1.approvalId}`);

    // Approve with passkey
    const decide1 = await dispatch(`${baseUrl}/approvals/${info1.approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision: "approve",
        assertion: await signWebAuthnAssertion({
          passkey,
          rpId,
          origin: baseUrl,
          challenge: info1.actionDigest,
          signCount: 3,
        }),
      }),
    });
    expect(decide1.status).toBe(200);
    const rec1 = await store.getApproval(info1.approvalId);
    const proof1 = rec1!.approvalProof!;
    expect(proof1).toBeTruthy();

    // Attack A: Tampered body rejected (proof remains unconsumed or fails digest check)
    const tampered = await clientA.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(JSON.stringify({ to: "acct_attacker", amount: 2500 })),
      { "Idempotency-Key": "idk_tx_1", "Approval-Proof": proof1 },
    );
    expect(tampered.status).toBe(403);

    // Attack B: Wrong Idempotency-Key rejected
    const wrongIdk = await clientA.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(reqBody),
      { "Idempotency-Key": "idk_WRONG", "Approval-Proof": proof1 },
    );
    expect(wrongIdk.status).toBe(403);

    // Attack C: Different agent key (clientB) rejected
    const wrongKey = await clientB.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(reqBody),
      { "Idempotency-Key": "idk_tx_1", "Approval-Proof": proof1 },
    );
    expect(wrongKey.status).toBe(403);

    // Legitimate replay by agentA with exact body + idk succeeds once
    const okResp = await clientA.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(reqBody),
      { "Idempotency-Key": "idk_tx_1", "Approval-Proof": proof1 },
    );
    expect(okResp.status).toBe(200);

    // Attack D: Second use (replay) of Approval-Proof rejected
    const secondUse = await clientA.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(reqBody),
      { "Idempotency-Key": "idk_tx_1", "Approval-Proof": proof1 },
    );
    expect(secondUse.status).toBe(403);

    // 2. Rejected approval issues NO Approval-Proof
    const r428Reject = await clientA.fetch(`${baseUrl}/api/v1/transfer`, {
      method: "POST",
      body: reqBody,
      idempotencyKey: "idk_tx_reject",
      autoWaitForApproval: false,
    });
    const infoRej = (await r428Reject.json()) as { approvalId: string; actionDigest: string };
    const decRej = await dispatch(`${baseUrl}/approvals/${infoRej.approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision: "reject",
        assertion: await signWebAuthnAssertion({
          passkey,
          rpId,
          origin: baseUrl,
          challenge: infoRej.actionDigest,
          signCount: 4,
        }),
      }),
    });
    expect(decRej.status).toBe(200);
    const recRej = await store.getApproval(infoRej.approvalId);
    expect(recRej?.status).toBe("rejected");
    expect(recRej?.approvalProof).toBeUndefined();

    // 3. Expired Approval-Proof rejected
    const r428Exp = await clientA.fetch(`${baseUrl}/api/v1/transfer`, {
      method: "POST",
      body: reqBody,
      idempotencyKey: "idk_tx_exp",
      autoWaitForApproval: false,
    });
    const infoExp = (await r428Exp.json()) as { approvalId: string; actionDigest: string };
    await dispatch(`${baseUrl}/approvals/${infoExp.approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        decision: "approve",
        assertion: await signWebAuthnAssertion({
          passkey,
          rpId,
          origin: baseUrl,
          challenge: infoExp.actionDigest,
          signCount: 5,
        }),
      }),
    });
    const recExp = await store.getApproval(infoExp.approvalId);
    clock += 40; // past proofTtlSeconds (30)
    const expResp = await clientA.sendSignedRequest(
      `${baseUrl}/api/v1/transfer`,
      "POST",
      utf8ToBytes(reqBody),
      { "Idempotency-Key": "idk_tx_exp", "Approval-Proof": recExp!.approvalProof! },
    );
    expect(expResp.status).toBe(403);

    // 4. Stolen Mandate header WITHOUT valid DPoP key cannot be used
    const stolenReq = new Request(`${baseUrl}/api/v1/transfer`, {
      method: "POST",
      headers: {
        "X-Passgrant-Mandate": encodeMandateChainHeader([envA]),
      },
      body: reqBody,
    });
    const stolenResp = await dispatch(stolenReq);
    expect(stolenResp.status).toBe(401);
  });
});
