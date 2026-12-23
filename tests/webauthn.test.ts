import {
  MAX_CBOR_DEPTH,
  MemoryStore,
  PassgrantError,
  PassgrantServer,
  base64UrlDecode,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeMandateDigest,
  createRootMandatePayload,
  decodeCborExact,
  derToP1363,
  generateAgentKeyPair,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import {
  createSimulatedPasskey,
  createWebAuthnRegistrationFixture,
  signWebAuthnAssertion,
  toStoredCredential,
} from "./helpers.js";

describe("WebAuthn ES256 & EdDSA real cryptographic verification", () => {
  const rpId = "passgrant.example";
  const origin = "https://passgrant.example";

  it("verifies ES256 (-7) registration attestation & assertion", async () => {
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9lczI1Nl8wMQ");
    const regChallenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const reg = await createWebAuthnRegistrationFixture({
      passkey,
      rpId,
      origin,
      challenge: regChallenge,
    });

    const verifiedReg = await verifyWebAuthnRegistration({
      registration: reg,
      expectedChallenge: regChallenge,
      expectedRpId: rpId,
      expectedOrigins: [origin],
    });
    expect(verifiedReg.alg).toBe(-7);
    expect(verifiedReg.publicKeyJwk).toEqual(passkey.publicKeyJwk);

    const cred = toStoredCredential(passkey, "sub_1", rpId);
    const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      signCount: 1,
    });

    const verified = await verifyWebAuthnAssertion({
      assertion,
      credential: cred,
      expectedChallenge: challenge,
      expectedRpId: rpId,
      expectedOrigins: [origin],
    });
    expect(verified.userPresent).toBe(true);
    expect(verified.userVerified).toBe(true);
    expect(verified.signCount).toBe(1);
  });

  it("verifies EdDSA (-8) registration attestation & assertion", async () => {
    const passkey = await createSimulatedPasskey(-8, "Y3JlZF9lZGRzYV8wMQ");
    const regChallenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const reg = await createWebAuthnRegistrationFixture({
      passkey,
      rpId,
      origin,
      challenge: regChallenge,
    });

    const verifiedReg = await verifyWebAuthnRegistration({
      registration: reg,
      expectedChallenge: regChallenge,
      expectedRpId: rpId,
      expectedOrigins: [origin],
    });
    expect(verifiedReg.alg).toBe(-8);
    expect(verifiedReg.publicKeyJwk).toEqual(passkey.publicKeyJwk);

    const cred = toStoredCredential(passkey, "sub_1", rpId);
    const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      signCount: 1,
    });

    const verified = await verifyWebAuthnAssertion({
      assertion,
      credential: cred,
      expectedChallenge: challenge,
      expectedRpId: rpId,
      expectedOrigins: [origin],
    });
    expect(verified.userVerified).toBe(true);
  });

  it("rejects tampered challenge/actionDigest, UV=0, rpIdHash mismatch, origin mismatch, signCount regression, and tampered signature", async () => {
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9zZWNfMDE");
    const cred = toStoredCredential(passkey, "sub_1", rpId);
    cred.signCount = 5;
    const challenge = "action_digest_expected_12345";

    // Challenge mismatch
    const badChallenge = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge: "action_digest_TAMPERED",
      signCount: 6,
    });
    await expect(
      verifyWebAuthnAssertion({
        assertion: badChallenge,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "challenge_mismatch" });

    // UV=0 (flags = 0x01: UP=1, UV=0)
    const noUv = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      flags: 0x01,
      signCount: 7,
    });
    await expect(
      verifyWebAuthnAssertion({
        assertion: noUv,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "uv_required" });

    // rpIdHash mismatch
    const wrongRp = await signWebAuthnAssertion({
      passkey,
      rpId: "evil.example",
      origin,
      challenge,
      signCount: 8,
    });
    await expect(
      verifyWebAuthnAssertion({
        assertion: wrongRp,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "rpid_mismatch" });

    // origin mismatch
    const wrongOrigin = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin: "https://phishing.example",
      challenge,
      signCount: 9,
    });
    await expect(
      verifyWebAuthnAssertion({
        assertion: wrongOrigin,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "origin_mismatch" });

    // signCount regression (5 -> 5)
    const regressedCount = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      signCount: 5,
    });
    await expect(
      verifyWebAuthnAssertion({
        assertion: regressedCount,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "sign_count_regression" });

    // Tampered signature byte
    const valid = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      signCount: 10,
    });
    const sigBytes = base64UrlDecode(valid.signature);
    sigBytes[sigBytes.length - 1] = (sigBytes[sigBytes.length - 1]! ^ 0xff) & 0xff;
    valid.signature = base64UrlEncode(sigBytes);
    await expect(
      verifyWebAuthnAssertion({
        assertion: valid,
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "invalid_signature" });
  });

  it("rejects negative DER integers, non-canonical DER lengths, and multi-byte integer lengths", async () => {
    // Negative DER INTEGER (high bit set without leading 0x00 positive-sign byte)
    const negIntDer = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]);
    expect(() => derToP1363(negIntDer)).toThrowError(
      expect.objectContaining({ code: "invalid_signature", status: 403 }),
    );

    // Non-canonical long-form DER sequence length (< 128 bytes encoded with 0x81)
    const nonCanonLongForm = new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    expect(() => derToP1363(nonCanonLongForm)).toThrowError(
      expect.objectContaining({ code: "invalid_signature", status: 403 }),
    );

    // Non-canonical multi-byte DER sequence length with leading zero byte
    const leadingZeroSeqLen = new Uint8Array([0x30, 0x82, 0x00, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]);
    expect(() => derToP1363(leadingZeroSeqLen)).toThrowError(
      expect.objectContaining({ code: "invalid_signature", status: 403 }),
    );

    // Multi-byte DER INTEGER length octet (0x81)
    const multiByteIntLen = new Uint8Array([0x30, 0x07, 0x02, 0x81, 0x01, 0x01, 0x02, 0x01, 0x01]);
    expect(() => derToP1363(multiByteIntLen)).toThrowError(
      expect.objectContaining({ code: "invalid_signature", status: 403 }),
    );

    // Rewriting a real valid ES256 signature with a high-bit r/s by dropping its canonical 0x00 sign byte must fail
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9kZXJfc3RyaWN0");
    const cred = toStoredCredential(passkey, "sub_der", rpId);
    let malleatedAssertion: Awaited<ReturnType<typeof signWebAuthnAssertion>> | null = null;
    let challengeForMalleation = "";
    for (let attempt = 0; attempt < 32; attempt++) {
      const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
      const assertion = await signWebAuthnAssertion({
        passkey,
        rpId,
        origin,
        challenge,
        signCount: attempt + 1,
      });
      const der = base64UrlDecode(assertion.signature);
      // Look for leading 0x00 padding byte on r (offset 4) to strip it into an ASN.1 negative integer
      const rLen = der[3]!;
      if (rLen > 1 && der[4] === 0x00 && (der[5]! & 0x80) !== 0) {
        const mutated = new Uint8Array(der.length - 1);
        mutated[0] = 0x30;
        mutated[1] = der[1]! - 1;
        mutated[2] = 0x02;
        mutated[3] = rLen - 1;
        mutated.set(der.subarray(5), 4);
        malleatedAssertion = { ...assertion, signature: base64UrlEncode(mutated) };
        challengeForMalleation = challenge;
        break;
      }
    }
    expect(malleatedAssertion).not.toBeNull();
    await expect(
      verifyWebAuthnAssertion({
        assertion: malleatedAssertion!,
        credential: cred,
        expectedChallenge: challengeForMalleation,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ code: "invalid_signature", status: 403 });
  });

  it("bounds CBOR nesting depth and maps malformed WebAuthn base64url/CBOR to structured PassgrantErrors", async () => {
    // Deeply nested CBOR array exceeding MAX_CBOR_DEPTH must fail cleanly without stack overflow
    const nestedArray = new Uint8Array(MAX_CBOR_DEPTH + 5).fill(0x81);
    nestedArray[nestedArray.length - 1] = 0x00;
    expect(() => decodeCborExact(nestedArray)).toThrow(/depth/i);

    // Deeply nested CBOR semantic tags exceeding MAX_CBOR_DEPTH must also fail cleanly
    const nestedTags = new Uint8Array(MAX_CBOR_DEPTH + 5).fill(0xc0);
    nestedTags[nestedTags.length - 1] = 0x00;
    expect(() => decodeCborExact(nestedTags)).toThrow(/depth/i);

    // Truncated huge CBOR map/array headers fail immediately
    expect(() => decodeCborExact(new Uint8Array([0x9a, 0xff, 0xff, 0xff, 0xff]))).toThrow(/Truncated CBOR array/i);
    expect(() => decodeCborExact(new Uint8Array([0xba, 0xff, 0xff, 0xff, 0xff]))).toThrow(/Truncated CBOR map/i);

    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9tYWxmb3JtZWQ");
    const cred = toStoredCredential(passkey, "sub_mal", rpId);
    const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const validAssertion = await signWebAuthnAssertion({
      passkey,
      rpId,
      origin,
      challenge,
      signCount: 1,
    });

    // Malformed base64url in assertion fields must throw structured PassgrantError (400/403), never raw Error
    await expect(
      verifyWebAuthnAssertion({
        assertion: { ...validAssertion, clientDataJSON: "not!valid=base64url" },
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_client_data", status: 400 });

    await expect(
      verifyWebAuthnAssertion({
        assertion: { ...validAssertion, authenticatorData: "not!valid=base64url" },
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_auth_data", status: 400 });

    await expect(
      verifyWebAuthnAssertion({
        assertion: { ...validAssertion, signature: "not!valid=base64url" },
        credential: cred,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_signature", status: 403 });

    // Malformed base64url / deeply nested CBOR in registration attestationObject must throw PassgrantError 400
    const regClientData = base64UrlEncode(
      new TextEncoder().encode(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin,
          crossOrigin: false,
        }),
      ),
    );
    await expect(
      verifyWebAuthnRegistration({
        registration: {
          credentialId: "cred_bad_cbor",
          clientDataJSON: regClientData,
          attestationObject: base64UrlEncode(nestedArray),
        },
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_attestation", status: 400 });

    await expect(
      verifyWebAuthnRegistration({
        registration: {
          credentialId: "cred_bad_b64",
          clientDataJSON: "!!!bad!!!",
          attestationObject: "AA",
        },
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_client_data", status: 400 });

    // Null/undefined/non-object registration or assertion must throw structured PassgrantError (never raw TypeError)
    for (const badPayload of [null, undefined, [], "bad"]) {
      await expect(
        verifyWebAuthnRegistration({
          registration: badPayload as unknown as Parameters<typeof verifyWebAuthnRegistration>[0]["registration"],
          expectedChallenge: challenge,
          expectedRpId: rpId,
          expectedOrigins: [origin],
        }),
      ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_client_data", status: 400 });

      await expect(
        verifyWebAuthnAssertion({
          assertion: badPayload as unknown as Parameters<typeof verifyWebAuthnAssertion>[0]["assertion"],
          credential: cred,
          expectedChallenge: challenge,
          expectedRpId: rpId,
          expectedOrigins: [origin],
        }),
      ).rejects.toMatchObject({ name: "PassgrantError", code: "invalid_client_data", status: 400 });
    }

    // End-to-end PassgrantServer check: malformed base64url on /mandates/:id/revoke returns HTTP 400, not HTTP 500
    const store = new MemoryStore();
    await store.saveCredential(cred);
    const agent = await generateAgentKeyPair("Ed25519");
    const now = Math.floor(Date.now() / 1000);
    const rootPayload = createRootMandatePayload({
      subject: "sub_mal",
      rpId,
      agentJkt: agent.jkt,
      scopes: ["repo:read"],
      issuedAt: now - 5,
      expiresAt: now + 3600,
    });
    const rootEnv = buildRootMandateEnvelope({
      payload: rootPayload,
      agentPublicKey: agent.publicJwk,
      assertion: await signWebAuthnAssertion({
        passkey,
        rpId,
        origin,
        challenge: await computeMandateDigest(rootPayload),
        signCount: 2,
      }),
    });
    await store.saveMandate(rootEnv);
    const server = new PassgrantServer({
      rpId,
      expectedOrigins: [origin],
      baseUrl: origin,
      store,
      now: () => now,
    });
    const resp = await server.handleProtocolRequest(
      new Request(`${origin}/mandates/${rootPayload.mandateId}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          assertion: {
            credentialId: cred.credentialId,
            clientDataJSON: "not!base64url",
            authenticatorData: "AA",
            signature: "AA",
          },
        }),
      }),
    );
    expect(resp).not.toBeNull();
    expect(resp!.status).toBe(400);
    const errBody = (await resp!.json()) as { error: string };
    expect(errBody.error).toBe("invalid_client_data");
    expect(new PassgrantError("invalid_client_data", "x", 400).status).toBe(400);
  });
});
