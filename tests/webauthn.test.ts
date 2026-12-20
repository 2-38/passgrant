import {
  base64UrlDecode,
  base64UrlEncode,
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
});
