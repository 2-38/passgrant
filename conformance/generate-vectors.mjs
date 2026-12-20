#!/usr/bin/env node
/**
 * Generates deterministic cross-language conformance test vectors for passgrant v0.1.
 * Both TypeScript (`tests/core.test.ts`) and Python (`python/tests/test_conformance.py`)
 * assert 100% byte-for-byte conformance against `conformance/vectors.json`.
 */

import { writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import {
  base64UrlEncode,
  canonicalizeJson,
  computeActionDigest,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  createDpopProof,
  deriveVerificationCode,
  importPrivateJwk,
  issueSubMandate,
  mandateSigningInput,
  signWithAgentKey,
  utf8ToBytes,
} from "../packages/core/dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

// RFC 8032 Test Vector 1 & 2 deterministic seeds (32 bytes each)
const ROOT_AGENT_SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ROOT_AGENT_PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const SUB_AGENT_SEED_HEX = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb";
const SUB_AGENT_PUB_HEX = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function main() {
  const rootPrivateJwk = {
    kty: "OKP",
    crv: "Ed25519",
    d: base64UrlEncode(hexToBytes(ROOT_AGENT_SEED_HEX)),
    x: base64UrlEncode(hexToBytes(ROOT_AGENT_PUB_HEX)),
  };
  const subPrivateJwk = {
    kty: "OKP",
    crv: "Ed25519",
    d: base64UrlEncode(hexToBytes(SUB_AGENT_SEED_HEX)),
    x: base64UrlEncode(hexToBytes(SUB_AGENT_PUB_HEX)),
  };

  const rootPair = await importPrivateJwk(rootPrivateJwk);
  const subPair = await importPrivateJwk(subPrivateJwk);

  // 1. JCS vectors (RFC 8785 key order, nested objects, unicode, numbers)
  const jcsCases = [
    {
      name: "basic_key_ordering",
      input: { z: 1, a: true, m: null, b: [3, 2, 1] },
    },
    {
      name: "nested_and_unicode",
      input: {
        summary: "本番デプロイ承認",
        nested: { "\u00e9": 1, e: 2, "\u20ac": 3, "\ud83d\ude80": 4 },
        numbers: [0, -0, 1.0, 1.5, 1000000],
      },
    },
    {
      name: "mandate_constraints",
      input: {
        allowedPaths: ["/api/v1/deploys"],
        maxAmount: 5000,
        currency: "JPY",
        allowedMethods: ["POST"],
      },
    },
  ].map((c) => ({
    ...c,
    canonical: canonicalizeJson(c.input),
  }));

  // 2. JWK Thumbprints (OKP Ed25519 + EC P-256)
  const ecExampleJwk = {
    kty: "EC",
    crv: "P-256",
    x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
    y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
  };
  const jwkThumbprints = [
    {
      name: "root_agent_ed25519",
      jwk: rootPair.publicJwk,
      jkt: await computeJwkThumbprint(rootPair.publicJwk),
    },
    {
      name: "sub_agent_ed25519",
      jwk: subPair.publicJwk,
      jkt: await computeJwkThumbprint(subPair.publicJwk),
    },
    {
      name: "ec_p256_rfc7517_example",
      jwk: ecExampleJwk,
      jkt: await computeJwkThumbprint(ecExampleJwk),
    },
  ];

  // 3. Ed25519 deterministic signature over domain-separated message
  const sampleMessage = "passgrant:conformance:v1:hello-world";
  const sampleSig = await signWithAgentKey(rootPair.privateKey, "Ed25519", utf8ToBytes(sampleMessage));

  // 4. Root Mandate payload & domain-separated digest
  const rootPayload = {
    v: 1,
    mandateId: "mnd_root_001",
    rootMandateId: "mnd_root_001",
    depth: 0,
    subject: "sub_opaque_alice_01",
    rpId: "passgrant.example",
    agentJkt: rootPair.jkt,
    scopes: ["deployments:read", "repo:read"],
    stepUpScopes: ["deployments:prod", "transfers:execute"],
    constraints: {
      allowedMethods: ["GET", "POST"],
      allowedPaths: ["/api/v1/"],
      currency: "JPY",
      maxAmount: 50000,
    },
    maxDepth: 2,
    issuedAt: 1766200000,
    expiresAt: 1766286400,
  };
  const rootDigest = await computeMandateDigest(rootPayload);

  // 5. Sub-Mandate offline attenuation (signed by root agent Ed25519 key)
  const fakeRootEnvelope = {
    payload: rootPayload,
    agentPublicKey: rootPair.publicJwk,
    proof: {
      type: "webauthn",
      assertion: {
        credentialId: "cred_fixture",
        clientDataJSON: "",
        authenticatorData: "",
        signature: "",
      },
    },
  };
  const subEnvelope = await issueSubMandate({
    parent: fakeRootEnvelope,
    parentKeyPair: rootPair,
    childAgentPublicKey: subPair.publicJwk,
    mandateId: "sub_child_001",
    scopes: ["deployments:read"],
    stepUpScopes: ["deployments:prod"],
    constraints: {
      allowedMethods: ["POST"],
      allowedPaths: ["/api/v1/deployments"],
      currency: "JPY",
      maxAmount: 10000,
    },
    maxDepth: 1,
    issuedAt: 1766200100,
    expiresAt: 1766240000,
  });
  const subDigest = await computeMandateDigest(subEnvelope.payload);

  // 6. DPoP proof (signed by sub-agent Ed25519 key)
  const dpopBody = JSON.stringify({ environment: "production", release: "v2.4.0" });
  const dpopResult = await createDpopProof({
    keyPair: subPair,
    method: "POST",
    url: "https://passgrant.example/api/v1/deployments?dryRun=0#ignored",
    body: dpopBody,
    iat: 1766200200,
    jti: "jti_conformance_001",
  });

  // 7. ActionDigest & VerificationCode
  const actionInput = {
    rpId: "passgrant.example",
    method: "POST",
    path: "/api/v1/deployments?dryRun=0",
    bodyHash: await computeBodyHash(dpopBody),
    summary: {
      title: "Deploy release v2.4.0 to production",
      agentName: "nightly-release-bot",
      resource: "prod-cluster-tokyo",
      risk: "high",
    },
    agentJkt: subPair.jkt,
    rootMandateId: "mnd_root_001",
    idempotencyKey: "idk_deploy_v240_001",
  };
  const actionDigest = await computeActionDigest(actionInput);
  const verificationCode = await deriveVerificationCode(actionDigest);

  const vectors = {
    version: "0.1.0",
    description: "Deterministic cross-language conformance vectors for passgrant v0.1",
    jcs: jcsCases,
    jwkThumbprints,
    ed25519: {
      seedHex: ROOT_AGENT_SEED_HEX,
      publicKeyHex: ROOT_AGENT_PUB_HEX,
      privateJwk: rootPrivateJwk,
      publicJwk: rootPair.publicJwk,
      message: sampleMessage,
      signatureBase64Url: base64UrlEncode(sampleSig),
    },
    rootMandate: {
      payload: rootPayload,
      canonicalJson: canonicalizeJson(rootPayload),
      signingInputUtf8: new TextDecoder().decode(mandateSigningInput(rootPayload)),
      digest: rootDigest,
    },
    subMandate: {
      parentPrivateJwk: rootPrivateJwk,
      parentPublicJwk: rootPair.publicJwk,
      childPrivateJwk: subPrivateJwk,
      childPublicJwk: subPair.publicJwk,
      payload: subEnvelope.payload,
      digest: subDigest,
      signatureBase64Url: subEnvelope.proof.signature,
    },
    dpop: {
      signerPrivateJwk: subPrivateJwk,
      signerPublicJwk: subPair.publicJwk,
      method: "POST",
      url: "https://passgrant.example/api/v1/deployments?dryRun=0#ignored",
      body: dpopBody,
      bodyHash: dpopResult.payload.bodyHash,
      payload: dpopResult.payload,
      proof: dpopResult.proof,
    },
    action: {
      input: actionInput,
      actionDigest,
      verificationCode,
    },
  };

  const outPath = resolve(__dirname, "vectors.json");
  writeFileSync(outPath, `${JSON.stringify(vectors, null, 2)}\n`, "utf-8");
  console.log(`Wrote ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
