import {
  MemoryStore,
  type SubMandateEnvelope,
  type SubMandatePayload,
  assertConstraintsAttenuated,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeMandateDigest,
  createRootMandatePayload,
  generateAgentKeyPair,
  issueSubMandate,
  mandateSigningInput,
  signWithAgentKey,
  verifyMandateChain,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { createSimulatedPasskey, signWebAuthnAssertion, toStoredCredential } from "./helpers.js";

describe("Mandate chains, Monotonic Attenuation attacks, and O(1) Root Kill Switch", () => {
  const rpId = "passgrant.example";
  const origin = "https://passgrant.example";

  async function setupRoot(now = Math.floor(Date.now() / 1000)) {
    const store = new MemoryStore();
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9tbmRfMDE");
    await store.saveCredential(toStoredCredential(passkey, "sub_alice", rpId));

    const rootKey = await generateAgentKeyPair("Ed25519");
    const rootPayload = createRootMandatePayload({
      subject: "sub_alice",
      rpId,
      agentJkt: rootKey.jkt,
      scopes: ["repo:read", "logs:read"],
      stepUpScopes: ["deployments:prod", "transfers:execute"],
      constraints: {
        maxAmount: 10000,
        currency: "JPY",
        allowedPaths: ["/api/v1/"],
        allowedMethods: ["GET", "POST"],
        allowedHosts: ["passgrant.example"],
        region: "ap-northeast-1",
      },
      maxDepth: 2,
      issuedAt: now - 10,
      expiresAt: now + 3600,
    });
    const rootDigest = await computeMandateDigest(rootPayload);
    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge: rootDigest,
      signCount: 1,
    });
    const rootEnvelope = buildRootMandateEnvelope({
      payload: rootPayload,
      agentPublicKey: rootKey.publicJwk,
      assertion,
    });
    return { store, passkey, rootKey, rootEnvelope, now };
  }

  async function forgeSubMandate(
    parentKey: Awaited<ReturnType<typeof generateAgentKeyPair>>,
    childPublicKey: Awaited<ReturnType<typeof generateAgentKeyPair>>["publicJwk"],
    payload: SubMandatePayload,
  ): Promise<SubMandateEnvelope> {
    const sig = await signWithAgentKey(
      parentKey.privateKey,
      parentKey.algorithm,
      mandateSigningInput(payload),
    );
    return {
      payload,
      agentPublicKey: childPublicKey,
      proof: {
        type: "agent",
        alg: parentKey.algorithm,
        signature: base64UrlEncode(sig),
      },
    };
  }

  it("verifies depth-1 and depth-2 offline Sub-Mandates and revokes all in O(1) via Root Kill Switch", async () => {
    const { store, rootKey, rootEnvelope, now } = await setupRoot();
    const sub1Key = await generateAgentKeyPair("Ed25519");
    const sub2Key = await generateAgentKeyPair("ES256");

    const sub1 = await issueSubMandate({
      parent: rootEnvelope,
      parentKeyPair: rootKey,
      childAgentPublicKey: sub1Key.publicJwk,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: {
        maxAmount: 5000,
        currency: "JPY",
        allowedPaths: ["/api/v1/deployments"],
        allowedMethods: ["POST"],
        allowedHosts: ["passgrant.example"],
        region: "ap-northeast-1",
      },
      expiresAt: now + 1800,
    });

    const sub2 = await issueSubMandate({
      parent: sub1,
      parentKeyPair: sub1Key,
      childAgentPublicKey: sub2Key.publicJwk,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: {
        maxAmount: 1000,
        currency: "JPY",
        allowedPaths: ["/api/v1/deployments"],
        allowedMethods: ["POST"],
        allowedHosts: ["passgrant.example"],
        region: "ap-northeast-1",
      },
      expiresAt: now + 600,
    });

    // Both depth 1 and depth 2 verify cleanly (server never saw sub1 or sub2 before!)
    const v1 = await verifyMandateChain({
      chain: [rootEnvelope, sub1],
      expectedRpId: rpId,
      expectedOrigins: [origin],
      credentialStore: store,
      revocationStore: store,
      now,
    });
    expect(v1.depth).toBe(1);
    expect(v1.leafAgentJkt).toBe(sub1Key.jkt);

    const v2 = await verifyMandateChain({
      chain: [rootEnvelope, sub1, sub2],
      expectedRpId: rpId,
      expectedOrigins: [origin],
      credentialStore: store,
      revocationStore: store,
      now,
    });
    expect(v2.depth).toBe(2);
    expect(v2.leafAgentJkt).toBe(sub2Key.jkt);

    // O(1) Root Kill Switch: revoke ONLY rootMandateId -> depth 0, 1, and 2 immediately fail!
    await store.revoke(rootEnvelope.payload.rootMandateId, now, "emergency_stop");

    for (const chain of [[rootEnvelope], [rootEnvelope, sub1], [rootEnvelope, sub1, sub2]] as const) {
      await expect(
        verifyMandateChain({
          chain: [...chain] as [typeof rootEnvelope, ...SubMandateEnvelope[]],
          expectedRpId: rpId,
          expectedOrigins: [origin],
          credentialStore: store,
          revocationStore: store,
          now,
        }),
      ).rejects.toMatchObject({ code: "mandate_revoked" });
    }
  });

  it("rejects every Monotonic Attenuation escalation attack on server verification", async () => {
    const { store, rootKey, rootEnvelope, now } = await setupRoot();
    const childKey = await generateAgentKeyPair("Ed25519");
    const baseSub: SubMandatePayload = {
      v: 1,
      mandateId: "sub_attack_1",
      rootMandateId: rootEnvelope.payload.rootMandateId,
      parentMandateId: rootEnvelope.payload.mandateId,
      depth: 1,
      subject: "sub_alice",
      rpId,
      agentJkt: childKey.jkt,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: { ...rootEnvelope.payload.constraints },
      maxDepth: 2,
      issuedAt: now,
      expiresAt: now + 1000,
    };

    const cases: Array<{ name: string; patch: Partial<SubMandatePayload>; expectedCode: string }> = [
      { name: "scope escalation", patch: { scopes: ["repo:read", "admin:root"] }, expectedCode: "scope_escalation" },
      {
        name: "moving stepUpScope into direct scopes",
        patch: { scopes: ["deployments:prod"] },
        expectedCode: "scope_escalation",
      },
      {
        name: "stepUpScope escalation",
        patch: { stepUpScopes: ["nuclear:launch"] },
        expectedCode: "step_up_scope_escalation",
      },
      { name: "expiry extension", patch: { expiresAt: rootEnvelope.payload.expiresAt + 1 }, expectedCode: "expiry_escalation" },
      { name: "maxDepth escalation", patch: { maxDepth: 3 }, expectedCode: "max_depth_escalation" },
      { name: "rpId tamper", patch: { rpId: "evil.example" }, expectedCode: "rpid_mismatch" },
      { name: "parent chain broken", patch: { parentMandateId: "mnd_wrong_parent" }, expectedCode: "parent_mandate_mismatch" },
      {
        name: "maxAmount relaxation",
        patch: { constraints: { ...rootEnvelope.payload.constraints, maxAmount: 20000 } },
        expectedCode: "constraint_escalation",
      },
      {
        name: "allowedPaths escape",
        patch: { constraints: { ...rootEnvelope.payload.constraints, allowedPaths: ["/admin"] } },
        expectedCode: "constraint_escalation",
      },
      {
        name: "custom constraint dropped",
        patch: {
          constraints: {
            maxAmount: 1000,
            currency: "JPY",
            allowedPaths: ["/api/v1/"],
            allowedMethods: ["GET"],
            allowedHosts: ["passgrant.example"],
          },
        },
        expectedCode: "constraint_escalation",
      },
    ];

    for (const c of cases) {
      const forged = await forgeSubMandate(rootKey, childKey.publicJwk, { ...baseSub, ...c.patch });
      await expect(
        verifyMandateChain({
          chain: [rootEnvelope, forged],
          expectedRpId: rpId,
          expectedOrigins: [origin],
          credentialStore: store,
          revocationStore: store,
          now,
        }),
        c.name,
      ).rejects.toMatchObject({ code: c.expectedCode });
    }

    // Depth exceeding maxDepth (depth 3 when maxDepth=2)
    const s1Key = await generateAgentKeyPair("Ed25519");
    const s2Key = await generateAgentKeyPair("Ed25519");
    const s3Key = await generateAgentKeyPair("Ed25519");
    const s1 = await issueSubMandate({
      parent: rootEnvelope,
      parentKeyPair: rootKey,
      childAgentPublicKey: s1Key.publicJwk,
      scopes: ["repo:read"],
      expiresAt: now + 900,
    });
    const s2 = await issueSubMandate({
      parent: s1,
      parentKeyPair: s1Key,
      childAgentPublicKey: s2Key.publicJwk,
      scopes: ["repo:read"],
      expiresAt: now + 800,
    });
    const s3Forged = await forgeSubMandate(s2Key, s3Key.publicJwk, {
      ...baseSub,
      mandateId: "sub_depth_3",
      parentMandateId: s2.payload.mandateId,
      depth: 3,
      agentJkt: s3Key.jkt,
      expiresAt: now + 700,
    });
    await expect(
      verifyMandateChain({
        chain: [rootEnvelope, s1, s2, s3Forged],
        expectedRpId: rpId,
        expectedOrigins: [origin],
        credentialStore: store,
        revocationStore: store,
        now,
      }),
    ).rejects.toMatchObject({ code: "max_depth_exceeded" });

    // Expired Root Mandate rejected (no auto-renewal)
    await expect(
      verifyMandateChain({
        chain: [rootEnvelope],
        expectedRpId: rpId,
        expectedOrigins: [origin],
        credentialStore: store,
        revocationStore: store,
        now: rootEnvelope.payload.expiresAt + 1,
      }),
    ).rejects.toMatchObject({ code: "mandate_expired" });

    // Invalid child maxAmount / maxRequests rejected even when parent omits those constraints
    for (const badConstraints of [
      { maxAmount: -1 },
      { maxAmount: Number.NaN },
      { maxAmount: Number.POSITIVE_INFINITY },
      { maxRequests: -1 },
      { maxRequests: 1.5 },
      { maxRequests: Number.MAX_SAFE_INTEGER + 1 },
    ]) {
      expect(() => assertConstraintsAttenuated({}, badConstraints)).toThrowError(
        expect.objectContaining({ code: "constraint_escalation", status: 403 }),
      );
    }

    // Malformed parent maxAmount / maxRequests rejected fail-closed
    for (const badParent of [
      { maxAmount: Number.NaN },
      { maxAmount: Number.POSITIVE_INFINITY },
      { maxAmount: -1 },
      { maxRequests: -1 },
      { maxRequests: 1.5 },
    ]) {
      expect(() => assertConstraintsAttenuated(badParent, { maxAmount: 10, maxRequests: 1 })).toThrowError(
        expect.objectContaining({ code: "constraint_escalation", status: 403 }),
      );
    }

    // JSON null from Python/Rust interop is treated as unset when parent omits limit,
    // and rejected when parent defines a limit
    expect(() =>
      assertConstraintsAttenuated(
        {},
        {
          maxAmount: null as unknown as number,
          maxRequests: null as unknown as number,
        },
      ),
    ).not.toThrow();
    expect(() =>
      assertConstraintsAttenuated({ maxAmount: 100 }, { maxAmount: null as unknown as number }),
    ).toThrowError(expect.objectContaining({ code: "constraint_escalation", status: 403 }));
    expect(() =>
      assertConstraintsAttenuated({ maxRequests: 10 }, { maxRequests: null as unknown as number }),
    ).toThrowError(expect.objectContaining({ code: "constraint_escalation", status: 403 }));

    // Malformed base64url signature on Sub-Mandate returns structured 403 PassgrantError
    const badSigSub: SubMandateEnvelope = {
      ...s1,
      proof: { ...s1.proof, signature: "not!valid=base64url" },
    };
    await expect(
      verifyMandateChain({
        chain: [rootEnvelope, badSigSub],
        expectedRpId: rpId,
        expectedOrigins: [origin],
        credentialStore: store,
        revocationStore: store,
        now,
      }),
    ).rejects.toMatchObject({ code: "invalid_sub_mandate_signature", status: 403 });
  });
});
