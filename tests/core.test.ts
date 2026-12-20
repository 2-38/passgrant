import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  MemoryStore,
  base64UrlDecode,
  base64UrlEncode,
  canonicalizeJson,
  computeActionDigest,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  createDpopProof,
  deriveVerificationCode,
  generateAgentKeyPair,
  importPrivateJwk,
  issueSubMandate,
  mandateSigningInput,
  signWithAgentKey,
  utf8ToBytes,
  verifyDpopProof,
  verifyWithPublicJwk,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";

const vectors = JSON.parse(
  readFileSync(resolve("conformance/vectors.json"), "utf-8"),
);

describe("conformance/vectors.json & cross-language interop", () => {
  it("matches all JCS canonicalization vectors", () => {
    for (const c of vectors.jcs) {
      expect(canonicalizeJson(c.input), c.name).toBe(c.canonical);
    }
  });

  it("matches all RFC 7638 JWK Thumbprint vectors", async () => {
    for (const c of vectors.jwkThumbprints) {
      expect(await computeJwkThumbprint(c.jwk), c.name).toBe(c.jkt);
    }
  });

  it("matches Ed25519 deterministic signature vector", async () => {
    const pair = await importPrivateJwk(vectors.ed25519.privateJwk);
    const sig = await signWithAgentKey(pair.privateKey, "Ed25519", utf8ToBytes(vectors.ed25519.message));
    expect(base64UrlEncode(sig)).toBe(vectors.ed25519.signatureBase64Url);
    expect(
      await verifyWithPublicJwk(vectors.ed25519.publicJwk, sig, utf8ToBytes(vectors.ed25519.message)),
    ).toBe(true);
  });

  it("matches Root Mandate domain-separated digest vector", async () => {
    const v = vectors.rootMandate;
    expect(canonicalizeJson(v.payload)).toBe(v.canonicalJson);
    expect(new TextDecoder().decode(mandateSigningInput(v.payload))).toBe(v.signingInputUtf8);
    expect(await computeMandateDigest(v.payload)).toBe(v.digest);
  });

  it("matches Sub-Mandate attenuation and signature vector", async () => {
    const v = vectors.subMandate;
    const parentPair = await importPrivateJwk(v.parentPrivateJwk);
    const parentEnv = {
      payload: vectors.rootMandate.payload,
      agentPublicKey: v.parentPublicJwk,
      proof: {
        type: "webauthn" as const,
        assertion: { credentialId: "c", clientDataJSON: "", authenticatorData: "", signature: "" },
      },
    };
    const sub = await issueSubMandate({
      parent: parentEnv,
      parentKeyPair: parentPair,
      childAgentPublicKey: v.childPublicJwk,
      mandateId: v.payload.mandateId,
      scopes: v.payload.scopes,
      stepUpScopes: v.payload.stepUpScopes,
      constraints: v.payload.constraints,
      maxDepth: v.payload.maxDepth,
      issuedAt: v.payload.issuedAt,
      expiresAt: v.payload.expiresAt,
    });
    expect(sub.payload).toEqual(v.payload);
    expect(await computeMandateDigest(sub.payload)).toBe(v.digest);
    expect(sub.proof.signature).toBe(v.signatureBase64Url);
    expect(
      await verifyWithPublicJwk(
        v.parentPublicJwk,
        base64UrlDecode(v.signatureBase64Url),
        mandateSigningInput(v.payload),
      ),
    ).toBe(true);
  });

  it("matches DPoP proof vector", async () => {
    const v = vectors.dpop;
    const signer = await importPrivateJwk(v.signerPrivateJwk);
    expect(await computeBodyHash(v.body)).toBe(v.bodyHash);
    const { proof, payload } = await createDpopProof({
      keyPair: signer,
      method: v.method,
      url: v.url,
      body: v.body,
      iat: v.payload.iat,
      jti: v.payload.jti,
    });
    expect(payload).toEqual(v.payload);
    expect(proof).toBe(v.proof);
  });

  it("matches actionDigest and verificationCode vector", async () => {
    const v = vectors.action;
    const digest = await computeActionDigest(v.input);
    expect(digest).toBe(v.actionDigest);
    expect(await deriveVerificationCode(digest)).toBe(v.verificationCode);
  });

  it("verifies mutual TS <-> Python Ed25519 DPoP signatures live", async () => {
    const tsPair = await generateAgentKeyPair("Ed25519");
    const tsProof = await createDpopProof({
      keyPair: tsPair,
      method: "POST",
      url: "https://cross.example/api/v1/deploy",
      body: '{"release":"1.0"}',
    });

    const pyCode = `
import json, sys
sys.path.insert(0, 'python')
from passgrant import AgentKeyPair, create_dpop_proof, verify_dpop_proof_signature, compute_jwk_thumbprint

inp = json.loads(sys.argv[1])
ok, decoded = verify_dpop_proof_signature(inp["tsProof"], inp["tsPublicJwk"])
assert ok, "Python failed to verify TS DPoP proof"
assert compute_jwk_thumbprint(inp["tsPublicJwk"]) == inp["tsJkt"]

py_pair = AgentKeyPair.generate()
py_proof, py_payload = create_dpop_proof(py_pair, "PUT", "https://cross.example/api/v1/item/7", '{"x":1}')
print(json.dumps({
  "pyPublicJwk": py_pair.public_jwk,
  "pyJkt": py_pair.jkt,
  "pyProof": py_proof,
  "pyJti": py_payload["jti"],
}))
`;
    const stdout = execFileSync(
      "python3",
      [
        "-c",
        pyCode,
        JSON.stringify({
          tsProof: tsProof.proof,
          tsPublicJwk: tsPair.publicJwk,
          tsJkt: tsPair.jkt,
        }),
      ],
      { encoding: "utf-8" },
    );

    const out = JSON.parse(stdout) as {
      pyPublicJwk: { kty: "OKP"; crv: "Ed25519"; x: string };
      pyJkt: string;
      pyProof: string;
      pyJti: string;
    };

    expect(await computeJwkThumbprint(out.pyPublicJwk)).toBe(out.pyJkt);
    const store = new MemoryStore();
    const verified = await verifyDpopProof({
      proof: out.pyProof,
      expectedMethod: "PUT",
      expectedUrl: "https://cross.example/api/v1/item/7",
      expectedBodyHash: await computeBodyHash('{"x":1}'),
      publicJwk: out.pyPublicJwk,
      agentJkt: out.pyJkt,
      jtiStore: store,
    });
    expect(verified.jti).toBe(out.pyJti);
  });
});
