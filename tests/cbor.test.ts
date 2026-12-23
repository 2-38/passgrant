import {
  PassgrantError,
  base64UrlDecode,
  base64UrlEncode,
  decodeCbor,
  decodeCborExact,
  verifyWebAuthnRegistration,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { createSimulatedPasskey, createWebAuthnRegistrationFixture } from "./helpers.js";

describe("CBOR map key uniqueness (RFC 8949 section 5.6)", () => {
  it("rejects duplicate integer, text and byte string keys", () => {
    // {1: 1, 1: 2}
    expect(() => decodeCborExact(new Uint8Array([0xa2, 0x01, 0x01, 0x01, 0x02]))).toThrow(/Duplicate CBOR map key/);
    // {"a": 1, "a": 2}
    expect(() =>
      decodeCborExact(new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])),
    ).toThrow(/Duplicate CBOR map key/);
    // {h'01': 1, h'01': 2}
    expect(() =>
      decodeCborExact(new Uint8Array([0xa2, 0x41, 0x01, 0x01, 0x41, 0x01, 0x02])),
    ).toThrow(/Duplicate CBOR map key/);
    // {-2: 1, -2: 2}
    expect(() => decodeCbor(new Uint8Array([0xa2, 0x21, 0x01, 0x21, 0x02]))).toThrow(/Duplicate CBOR map key/);
  });

  it("still accepts distinct keys, including keys of different types that look alike", () => {
    // {1: "x", "1": "y", h'31': "z", -1: 0}
    const bytes = new Uint8Array([
      0xa4, 0x01, 0x61, 0x78, 0x61, 0x31, 0x61, 0x79, 0x41, 0x31, 0x61, 0x7a, 0x20, 0x00,
    ]);
    const map = decodeCborExact(bytes);
    expect(map).toBeInstanceOf(Map);
    expect((map as Map<unknown, unknown>).size).toBe(4);
  });

  it("does not reject distinct keys that the decoder maps to the same JS value", () => {
    // {null: 1, undefined: 2}  (simple values 22 and 23 both decode to null)
    expect((decodeCborExact(new Uint8Array([0xa2, 0xf6, 0x01, 0xf7, 0x02])) as Map<unknown, unknown>).size).toBe(1);
    // {"a": 1, "\uFEFFa": 2}  (TextDecoder strips a leading BOM)
    expect(
      (decodeCborExact(new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x64, 0xef, 0xbb, 0xbf, 0x61, 0x02])) as Map<unknown, unknown>)
        .size,
    ).toBe(1);
    // {1(h'01'): 1, 2(h'01'): 2}  (semantic tag numbers are discarded)
    expect(
      (decodeCborExact(new Uint8Array([0xa2, 0xc1, 0x41, 0x01, 0x01, 0xc2, 0x41, 0x01, 0x02])) as Map<unknown, unknown>)
        .size,
    ).toBe(2);
  });

  it("still rejects byte-identical duplicates of null, tagged and array keys", () => {
    expect(() => decodeCborExact(new Uint8Array([0xa2, 0xf6, 0x01, 0xf6, 0x02]))).toThrow(/Duplicate CBOR map key/);
    expect(() =>
      decodeCborExact(new Uint8Array([0xa2, 0xc1, 0x41, 0x01, 0x01, 0xc1, 0x41, 0x01, 0x02])),
    ).toThrow(/Duplicate CBOR map key/);
    expect(() => decodeCborExact(new Uint8Array([0xa2, 0x81, 0x01, 0x01, 0x81, 0x01, 0x02]))).toThrow(
      /Duplicate CBOR map key/,
    );
  });

  it("rejects a WebAuthn attestationObject carrying a duplicated map key with a structured error", async () => {
    const rpId = "passgrant.example";
    const origin = "https://passgrant.example";
    const passkey = await createSimulatedPasskey(-7, "Y3JlZF9kdXBfa2V5");
    const challenge = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)));
    const fixture = await createWebAuthnRegistrationFixture({ passkey, rpId, origin, challenge });

    // Sanity: the untouched fixture verifies.
    await expect(
      verifyWebAuthnRegistration({
        registration: fixture,
        expectedChallenge: challenge,
        expectedRpId: rpId,
        expectedOrigins: [origin],
      }),
    ).resolves.toMatchObject({ credentialId: fixture.credentialId });

    // Bump the top-level map from 3 to 4 entries and append a second "fmt": "none" pair.
    const original = base64UrlDecode(fixture.attestationObject);
    expect(original[0]).toBe(0xa3);
    const dupPair = new Uint8Array([0x63, 0x66, 0x6d, 0x74, 0x64, 0x6e, 0x6f, 0x6e, 0x65]);
    const tampered = new Uint8Array(original.length + dupPair.length);
    tampered.set(original);
    tampered[0] = 0xa4;
    tampered.set(dupPair, original.length);

    const error = await verifyWebAuthnRegistration({
      registration: { ...fixture, attestationObject: base64UrlEncode(tampered) },
      expectedChallenge: challenge,
      expectedRpId: rpId,
      expectedOrigins: [origin],
    }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(PassgrantError);
    expect((error as PassgrantError).code).toBe("invalid_attestation");
    expect((error as PassgrantError).status).toBe(400);
  });
});
