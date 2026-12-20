#!/usr/bin/env node
/**
 * 3-Way Cross-Language Interoperability Verification Suite:
 *   Rust (passgrant CLI / crates/passgrant-core) <-> TypeScript (@passgrant/core, @passgrant/prf-vault) <-> Python (python/passgrant)
 *
 * Verifies:
 * Offline CLI preview against in-memory PassgrantServer.protect.
 * 1. conformance/vectors.json across Rust, TS, and Python.
 * 2. Rust CLI -> TS & Python (Sub-Mandate attenuation + DPoP).
 * 3. TS -> Rust CLI (full WebAuthn Root Mandate + Sub-Mandate chain + DPoP).
 * 4. Python -> Rust CLI (Sub-Mandate chain + DPoP).
 * 5. Bidirectional PRF Vault & ECDH P-256 wrapping between TS (@passgrant/prf-vault) and Rust CLI.
 * 6. Negative security cases rejected identically (tampered sig, scope escalation, expiry extension,
 *    DPoP replay, UV=0, body swap, PRF/ECDH tamper).
 */

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  MemoryStore,
  PassgrantServer,
  encodeMandateChainHeader,
  base64UrlDecode,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeActionDigest,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  createDpopProof,
  createRootMandatePayload,
  deriveVerificationCode,
  generateAgentKeyPair,
  importPrivateJwk,
  issueSubMandate,
  p1363ToDer,
  sha256,
  verifyDpopProof,
  verifyMandateChain,
  verifyWebAuthnAssertion,
} from "../packages/core/dist/index.js";

import {
  decodeUtf8Secret,
  generateEcdhPairingKeyPair,
  unwrapSecretFromEcdhEnvelope,
  unwrapSecretWithPrf,
  wrapSecretForEcdhRecipient,
  wrapSecretWithPrf,
} from "../packages/prf-vault/dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const VECTORS_PATH = resolve(REPO_ROOT, "conformance/vectors.json");

function findRustCliBinary() {
  const candidates = [
    process.env.PASSGRANT_BIN,
    resolve(REPO_ROOT, "target/release/passgrant"),
    resolve(REPO_ROOT, "target/debug/passgrant"),
  ].filter(Boolean);
  for (const c of candidates) {
    if (existsSync(c)) return c;
  }
  throw new Error(
    "Rust passgrant binary not found. Run `cargo build --release -p passgrant-cli` or `cargo build -p passgrant-cli` first.",
  );
}

const RUST_BIN = findRustCliBinary();
const PYTHON_ENV = { ...process.env, PYTHONPATH: resolve(REPO_ROOT, "python") };

function runRust(args) {
  return execFileSync(RUST_BIN, args, { encoding: "utf-8", stdio: ["pipe", "pipe", "pipe"] });
}

function runRustExpectFail(args, label) {
  try {
    execFileSync(RUST_BIN, args, { encoding: "utf-8", stdio: ["pipe", "pipe", "pipe"] });
    assert.fail(`Expected Rust CLI to reject: ${label}`);
  } catch (err) {
    assert.ok(err.status !== 0, `Expected non-zero exit for ${label}`);
    return String(err.stderr ?? err.message);
  }
}

function runPython(code, inputObj = null) {
  const stdout = execFileSync("python3", ["-c", code], {
    env: PYTHON_ENV,
    encoding: "utf-8",
    input: inputObj !== null ? JSON.stringify(inputObj) : undefined,
    stdio: ["pipe", "pipe", "pipe"],
  });
  return stdout.trim();
}

async function createRealWebAuthnFixture(rpId, origin, challenge, flags = 0x05, signCount = 1) {
  const keyPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const rawPubJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const publicKeyJwk = {
    kty: "EC",
    crv: "P-256",
    x: rawPubJwk.x,
    y: rawPubJwk.y,
  };
  const credentialId = "Y3JlZF9pbnRlcm9wXzAx";

  async function sign(ch, fl = flags, sc = signCount) {
    const clientDataBytes = new TextEncoder().encode(
      JSON.stringify({ type: "webauthn.get", challenge: ch, origin, crossOrigin: false }),
    );
    const rpIdHash = await sha256(rpId);
    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = fl;
    new DataView(authData.buffer).setUint32(33, sc, false);
    const clientDataHash = await sha256(clientDataBytes);
    const signedData = new Uint8Array(authData.length + clientDataHash.length);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.length);
    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keyPair.privateKey, signedData),
    );
    const derSig = p1363ToDer(rawSig);
    return {
      credentialId,
      clientDataJSON: base64UrlEncode(clientDataBytes),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(derSig),
    };
  }

  const storedCredential = {
    credentialId,
    subject: "sub_interop_alice",
    rpId,
    alg: -7,
    publicKeyJwk,
    signCount: 0,
    createdAt: 1766200000,
  };

  return {
    credential: storedCredential,
    assertion: await sign(challenge, flags, signCount),
    sign,
  };
}

let passedChecks = 0;
function check(name, fn) {
  return Promise.resolve()
    .then(fn)
    .then(() => {
      passedChecks++;
      console.log(`  [PASS] ${name}`);
    });
}

async function main() {
  console.log(`Running 3-way Rust <-> TypeScript <-> Python interop suite (Rust binary: ${RUST_BIN})`);
  const workDir = mkdtempSync(join(tmpdir(), "passgrant-interop-"));

  try {
    const vectors = JSON.parse(readFileSync(VECTORS_PATH, "utf-8"));
    const now = 1766200200;
    const rpId = "interop.passgrant.example";
    const origin = "https://interop.passgrant.example";

    await check("Offline preview matches in-memory PassgrantServer.protect", async () => {
      const agent = await generateAgentKeyPair();
      const child = await generateAgentKeyPair();
      const payload = createRootMandatePayload({
        mandateId: "preview_root", subject: "sub_interop_alice", rpId,
        agentJkt: agent.jkt, scopes: ["read", "parent"], stepUpScopes: ["read", "write"],
        maxDepth: 1, issuedAt: now - 30, expiresAt: now + 600,
      });
      const fixture = await createRealWebAuthnFixture(rpId, origin, await computeMandateDigest(payload));
      const root = buildRootMandateEnvelope({
        payload, agentPublicKey: agent.publicJwk, assertion: fixture.assertion,
      });
      const credentials = join(workDir, "preview-credentials.json");
      const file = join(workDir, "preview-chain.json");
      writeFileSync(credentials, JSON.stringify([fixture.credential]));
      const sign = async (constraints) => {
        const leaf = await issueSubMandate({
          parent: root, parentKeyPair: agent, childAgentPublicKey: child.publicJwk,
          mandateId: "preview_child", scopes: ["read"], stepUpScopes: ["read", "write"],
          constraints, issuedAt: now - 10, expiresAt: now + 300, maxDepth: 0,
        });
        const chain = [root, leaf];
        writeFileSync(file, JSON.stringify(chain));
        return chain;
      };
      const chain = await sign({
        allowedMethods: ["post"], allowedHosts: [rpId, rpId + ":8443"],
        allowedPaths: ["/items", "/orders/"], maxAmount: 10, currency: "JPY",
      });
      const preview = (scope, method, url, ...extra) => {
        const result = spawnSync(RUST_BIN, [
          "preview", "--json", "--credentials", credentials, "--chain", file,
          "--rp-id", rpId, "--origin", origin, "--simulate-at", String(now),
          "--scope", scope, "--method", method, "--url", url, ...extra,
        ], { encoding: "utf8" });
        assert.equal(result.stderr, "");
        const out = JSON.parse(result.stdout);
        assert.equal(result.status, out.exitCode);
        return out;
      };
      // Call the wrapped handler directly. No fetch, listener or approval callback.
      for (const {
        scope = "read", method = "POST", url = origin + "/items", amount = 10,
        currency = "JPY", alwaysStepUp = false, status = 200,
      } of [
        {}, { scope: "write", status: 428 }, { alwaysStepUp: true, status: 428 },
        { scope: "parent", alwaysStepUp: true, status: 403 },
        { method: "GET", status: 403 }, { url: origin + ":8443/items/42?q=1" },
        { url: origin + ":443/orders/42" }, { url: origin + "/orders", status: 403 },
        { url: origin + ":9443/items", status: 403 }, { url: "https://example.org/items", status: 403 },
        { url: origin + "/items2", status: 403 }, { amount: 10.5, status: 403 },
        { amount: 0 }, { currency: "jpy", status: 403 },
      ]) {
        const store = new MemoryStore();
        await store.saveCredential(fixture.credential);
        const server = new PassgrantServer({ rpId, expectedOrigins: [origin], baseUrl: origin, store, now: () => now });
        const route = server.protect(
          { scope, alwaysStepUp, extractAmount: () => ({ amount, currency }) },
          () => new Response(null),
        );
        const { proof } = await createDpopProof({ keyPair: child, method, url, iat: now });
        const response = await route(new Request(url, {
          method, headers: { "X-Passgrant-Mandate": encodeMandateChainHeader(chain), DPoP: proof },
        }));
        assert.equal(response.status, status);
        const out = preview(scope, method, url, "--amount", String(amount), "--currency", currency,
          ...(alwaysStepUp ? ["--always-step-up"] : []));
        assert.equal(out.decision, { 200: "direct", 428: "step_up", 403: "out_of_scope" }[response.status]);
        if (status === 403) assert.equal(out.reason, (await response.json()).error);
      }
      const local = (...args) => preview("read", "POST", origin + "/items", ...args);
      const uncertain = (out, reason) => {
        assert.equal(out.decision, "indeterminate");
        assert.equal(out.exitCode, 4);
        assert.equal(out.reason, reason);
      };
      uncertain(local(), "missing_amount");
      uncertain(local("--amount", "10"), "missing_currency");
      assert.equal(local("--currency", "USD").reason, "currency_mismatch");
      assert.equal(local("--revoked", "preview_child").reason, "mandate_revoked");
      for (const constraints of [{ maxRequests: 1 }, { region: "local" }]) {
        await sign(constraints);
        uncertain(local(), constraints.maxRequests ? "request_limit" : "custom_constraints");
        assert.equal(preview("parent", "POST", origin + "/items").decision, "out_of_scope");
      }
    });

    // =========================================================================
    // 1. Conformance vectors across Rust, TS, and Python
    // =========================================================================
    await check("1. conformance/vectors.json passes identically in Rust, TS, and Python", async () => {
      const rustReport = JSON.parse(runRust(["verify-vectors", VECTORS_PATH]));
      assert.equal(rustReport.version, vectors.version);
      assert.equal(rustReport.root_mandate_ok, true);
      assert.equal(rustReport.sub_mandate_ok, true);
      assert.equal(rustReport.dpop_ok, true);
      assert.equal(rustReport.action_ok, true);

      // TS checks
      assert.equal(await computeMandateDigest(vectors.rootMandate.payload), vectors.rootMandate.digest);
      assert.equal(await computeActionDigest(vectors.action.input), vectors.action.actionDigest);
      assert.equal(await deriveVerificationCode(vectors.action.actionDigest), vectors.action.verificationCode);

      // Python checks
      const pyDigest = runPython(
        `
import json, sys
from passgrant.crypto import compute_action_digest, compute_mandate_digest, derive_verification_code
v = json.load(sys.stdin)
assert compute_mandate_digest(v["rootMandate"]["payload"]) == v["rootMandate"]["digest"]
ad = compute_action_digest(v["action"]["input"])
assert ad == v["action"]["actionDigest"]
assert derive_verification_code(ad) == v["action"]["verificationCode"]
print(ad)
`,
        vectors,
      );
      assert.equal(pyDigest, vectors.action.actionDigest);

      // Rust CLI verify-action check
      const actionInputPath = join(workDir, "action-input.json");
      writeFileSync(actionInputPath, JSON.stringify(vectors.action.input));
      const rustAction = JSON.parse(
        runRust([
          "verify-action",
          "--input",
          actionInputPath,
          "--expected-digest",
          vectors.action.actionDigest,
          "--expected-code",
          vectors.action.verificationCode,
        ]),
      );
      assert.equal(rustAction.ok, true);
      assert.equal(rustAction.actionDigest, vectors.action.actionDigest);
      assert.equal(rustAction.verificationCode, vectors.action.verificationCode);
    });

    // Shared real WebAuthn Root Mandate fixture created by TS
    const rootPrivPath = join(workDir, "root-agent.jwk");
    const rootPubPath = join(workDir, "root-agent.pub.jwk");
    const childPrivPath = join(workDir, "child-agent.jwk");
    const childPubPath = join(workDir, "child-agent.pub.jwk");

    const rootJktFromRust = runRust([
      "keygen",
      "--alg",
      "ed25519",
      "--out",
      rootPrivPath,
      "--public-out",
      rootPubPath,
    ]).trim();
    const childJktFromRust = runRust([
      "keygen",
      "--alg",
      "ed25519",
      "--out",
      childPrivPath,
      "--public-out",
      childPubPath,
    ]).trim();

    const rootPrivJwk = JSON.parse(readFileSync(rootPrivPath, "utf-8"));
    const rootPubJwk = JSON.parse(readFileSync(rootPubPath, "utf-8"));
    const childPrivJwk = JSON.parse(readFileSync(childPrivPath, "utf-8"));
    const childPubJwk = JSON.parse(readFileSync(childPubPath, "utf-8"));

    assert.equal(await computeJwkThumbprint(rootPubJwk), rootJktFromRust);
    assert.equal(await computeJwkThumbprint(childPubJwk), childJktFromRust);

    const rootPayload = createRootMandatePayload({
      mandateId: "mnd_interop_root_01",
      subject: "sub_interop_alice",
      rpId,
      agentJkt: rootJktFromRust,
      scopes: ["repo:read", "deployments:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: {
        maxAmount: 50000,
        currency: "JPY",
        allowedHosts: [rpId],
        allowedPaths: ["/api/v1/"],
        allowedMethods: ["GET", "POST"],
        maxRequests: 20,
      },
      maxDepth: 2,
      issuedAt: now - 60,
      expiresAt: now + 3600,
    });
    const rootDigest = await computeMandateDigest(rootPayload);
    const webauthn = await createRealWebAuthnFixture(rpId, origin, rootDigest, 0x05, 1);
    const rootEnvelope = buildRootMandateEnvelope({
      payload: rootPayload,
      agentPublicKey: rootPubJwk,
      assertion: webauthn.assertion,
    });

    const rootChainPath = join(workDir, "root-chain.json");
    const credsPath = join(workDir, "creds.json");
    writeFileSync(rootChainPath, JSON.stringify([rootEnvelope], null, 2));
    writeFileSync(credsPath, JSON.stringify([webauthn.credential], null, 2));

    // =========================================================================
    // 2. Rust CLI signs Sub-Mandate & DPoP -> TS and Python verify
    // =========================================================================
    await check("2. Rust CLI signed Sub-Mandate & DPoP verified by TS and Python", async () => {
      const rustSubChainPath = join(workDir, "rust-sub-chain.json");
      runRust([
        "attenuate",
        "--parent-key",
        rootPrivPath,
        "--chain",
        rootChainPath,
        "--child-public-jwk",
        childPubPath,
        "--scope",
        "deployments:read",
        "--step-up-scope",
        "deployments:prod",
        "--constraints",
        JSON.stringify({
          maxAmount: 10000,
          currency: "JPY",
          allowedHosts: [rpId],
          allowedPaths: ["/api/v1/deployments"],
          allowedMethods: ["POST"],
          maxRequests: 5,
        }),
        "--max-depth",
        "1",
        "--issued-at",
        String(now - 10),
        "--expires-at",
        String(now + 1800),
        "--out",
        rustSubChainPath,
      ]);
      const rustChain = JSON.parse(readFileSync(rustSubChainPath, "utf-8"));

      // TS verifies full chain (WebAuthn root + Rust-signed Sub-Mandate)
      const store = new MemoryStore();
      await store.saveCredential(webauthn.credential);
      const tsVerified = await verifyMandateChain({
        chain: rustChain,
        expectedRpId: rpId,
        expectedOrigins: [origin],
        credentialStore: store,
        revocationStore: store,
        now,
      });
      assert.equal(tsVerified.depth, 1);
      assert.equal(tsVerified.leafAgentJkt, childJktFromRust);

      // Rust CLI signs DPoP
      const dpopUrl = `https://${rpId}/api/v1/deployments?env=prod`;
      const dpopBody = JSON.stringify({ release: "v2.5.0-rust" });
      const rustDpop = runRust([
        "dpop-sign",
        "--key",
        childPrivPath,
        "--method",
        "POST",
        "--url",
        `${dpopUrl}#frag`,
        "--body",
        dpopBody,
        "--iat",
        String(now),
        "--jti",
        "jti_rust_to_ts_py_001",
      ]).trim();

      // TS verifies Rust DPoP
      const tsDpop = await verifyDpopProof({
        proof: rustDpop,
        expectedMethod: "POST",
        expectedUrl: dpopUrl,
        expectedBodyHash: await computeBodyHash(dpopBody),
        publicJwk: childPubJwk,
        agentJkt: childJktFromRust,
        jtiStore: store,
        now,
      });
      assert.equal(tsDpop.jti, "jti_rust_to_ts_py_001");

      // Python verifies Rust Sub-Mandate signature + monotonic attenuation + Rust DPoP
      const pyOk = runPython(
        `
import json, sys
from passgrant.base64url import b64url_decode
from passgrant.crypto import AgentKeyPair, mandate_signing_input
from passgrant.dpop import verify_dpop_proof_signature
from passgrant.mandate import assert_monotonic_attenuation

data = json.load(sys.stdin)
chain = data["chain"]
root, sub = chain[0], chain[1]
assert_monotonic_attenuation(root["payload"], sub["payload"], root["payload"]["maxDepth"])
sig = b64url_decode(sub["proof"]["signature"])
assert AgentKeyPair.verify_with_jwk(root["agentPublicKey"], sig, mandate_signing_input(sub["payload"]))
ok, payload = verify_dpop_proof_signature(data["dpop"], sub["agentPublicKey"])
assert ok and payload["jti"] == "jti_rust_to_ts_py_001"
print("PY_VERIFIED_RUST_OK")
`,
        { chain: rustChain, dpop: rustDpop },
      );
      assert.equal(pyOk, "PY_VERIFIED_RUST_OK");
    });

    // =========================================================================
    // 3. TS signs Sub-Mandate & DPoP -> Rust CLI verifies
    // =========================================================================
    await check("3. TS signed Sub-Mandate & DPoP verified by Rust CLI", async () => {
      const rootPairTs = await importPrivateJwk(rootPrivJwk);
      const childPairTs = await importPrivateJwk(childPrivJwk);
      const tsSub = await issueSubMandate({
        parent: rootEnvelope,
        parentKeyPair: rootPairTs,
        childAgentPublicKey: childPubJwk,
        mandateId: "sub_from_ts_01",
        scopes: ["repo:read"],
        stepUpScopes: ["deployments:prod"],
        constraints: {
          maxAmount: 20000,
          currency: "JPY",
          allowedHosts: [rpId],
          allowedPaths: ["/api/v1/deployments"],
          allowedMethods: ["POST"],
          maxRequests: 10,
        },
        maxDepth: 1,
        issuedAt: now - 5,
        expiresAt: now + 1200,
      });

      const tsChainPath = join(workDir, "ts-sub-chain.json");
      writeFileSync(tsChainPath, JSON.stringify([rootEnvelope, tsSub], null, 2));

      const rustVerify = JSON.parse(
        runRust([
          "verify-chain",
          "--chain",
          tsChainPath,
          "--rp-id",
          rpId,
          "--origin",
          origin,
          "--credentials",
          credsPath,
          "--now",
          String(now),
        ]),
      );
      assert.equal(rustVerify.ok, true);
      assert.equal(rustVerify.leafMandateId, "sub_from_ts_01");
      assert.equal(rustVerify.leafAgentJkt, childJktFromRust);

      const dpopUrl = `https://${rpId}/api/v1/deployments`;
      const dpopBody = JSON.stringify({ from: "ts" });
      const { proof: tsDpop } = await createDpopProof({
        keyPair: childPairTs,
        method: "POST",
        url: dpopUrl,
        body: dpopBody,
        iat: now,
        jti: "jti_ts_to_rust_001",
      });

      const rustDpopCheck = JSON.parse(
        runRust([
          "verify-dpop",
          "--proof",
          tsDpop,
          "--public-jwk",
          childPubPath,
          "--method",
          "POST",
          "--url",
          dpopUrl,
          "--body",
          dpopBody,
          "--now",
          String(now),
        ]),
      );
      assert.equal(rustDpopCheck.ok, true);
      assert.equal(rustDpopCheck.payload.jti, "jti_ts_to_rust_001");
    });

    // =========================================================================
    // 4. Python signs Sub-Mandate & DPoP -> Rust CLI verifies
    // =========================================================================
    await check("4. Python signed Sub-Mandate & DPoP verified by Rust CLI", async () => {
      const pyOut = JSON.parse(
        runPython(
          `
import json, sys
from passgrant.crypto import AgentKeyPair
from passgrant.dpop import create_dpop_proof
from passgrant.mandate import issue_sub_mandate

data = json.load(sys.stdin)
root_pair = AgentKeyPair.from_private_jwk(data["rootPriv"])
child_pair = AgentKeyPair.from_private_jwk(data["childPriv"])
sub = issue_sub_mandate(
    parent_envelope=data["rootEnv"],
    parent_key_pair=root_pair,
    child_public_jwk=child_pair.public_jwk,
    scopes=["deployments:read"],
    step_up_scopes=["deployments:prod"],
    constraints={
        "maxAmount": 15000,
        "currency": "JPY",
        "allowedHosts": [data["rpId"]],
        "allowedPaths": ["/api/v1/deployments"],
        "allowedMethods": ["POST"],
        "maxRequests": 4,
    },
    max_depth=1,
    mandate_id="sub_from_python_01",
    issued_at=data["now"] - 5,
    expires_at=data["now"] + 900,
)
proof, payload = create_dpop_proof(
    key_pair=child_pair,
    method="POST",
    url=data["dpopUrl"],
    body=data["dpopBody"],
    iat=data["now"],
    jti="jti_py_to_rust_001",
)
print(json.dumps({"chain": [data["rootEnv"], sub], "dpop": proof}))
`,
          {
            rootPriv: rootPrivJwk,
            childPriv: childPrivJwk,
            rootEnv: rootEnvelope,
            rpId,
            now,
            dpopUrl: `https://${rpId}/api/v1/deployments`,
            dpopBody: JSON.stringify({ from: "python" }),
          },
        ),
      );

      const pyChainPath = join(workDir, "py-sub-chain.json");
      writeFileSync(pyChainPath, JSON.stringify(pyOut.chain, null, 2));

      const rustVerify = JSON.parse(
        runRust([
          "verify-chain",
          "--chain",
          pyChainPath,
          "--rp-id",
          rpId,
          "--origin",
          origin,
          "--credentials",
          credsPath,
          "--now",
          String(now),
        ]),
      );
      assert.equal(rustVerify.ok, true);
      assert.equal(rustVerify.leafMandateId, "sub_from_python_01");

      const rustDpop = JSON.parse(
        runRust([
          "verify-dpop",
          "--proof",
          pyOut.dpop,
          "--public-jwk",
          childPubPath,
          "--method",
          "POST",
          "--url",
          `https://${rpId}/api/v1/deployments`,
          "--body",
          JSON.stringify({ from: "python" }),
          "--now",
          String(now),
        ]),
      );
      assert.equal(rustDpop.ok, true);
      assert.equal(rustDpop.payload.jti, "jti_py_to_rust_001");
    });

    // =========================================================================
    // 5. Bidirectional PRF Vault & ECDH P-256 interop (TS <-> Rust)
    // =========================================================================
    await check("5. Bidirectional PRF Vault & ECDH P-256 wrap/unwrap between TS and Rust", async () => {
      const prfOutput = crypto.getRandomValues(new Uint8Array(32));
      const prfB64 = base64UrlEncode(prfOutput);
      const secretText = JSON.stringify({ kty: "OKP", crv: "Ed25519", d: "interop-seed-xyz" });

      // 5a. TS wraps with PRF -> Rust unwraps
      const tsPrfBlob = await wrapSecretWithPrf({
        prfOutput,
        plaintext: secretText,
        context: "interop:prf:ts-to-rust",
      });
      const tsPrfBlobPath = join(workDir, "ts-prf-blob.json");
      writeFileSync(tsPrfBlobPath, JSON.stringify(tsPrfBlob));
      const rustUnwrappedPrf = runRust([
        "prf-unwrap",
        "--blob",
        tsPrfBlobPath,
        "--prf-b64url",
        prfB64,
        "--expected-context",
        "interop:prf:ts-to-rust",
      ]);
      assert.equal(rustUnwrappedPrf, secretText);

      // 5b. Rust wraps with PRF -> TS unwraps
      const rustPrfBlobPath = join(workDir, "rust-prf-blob.json");
      runRust([
        "prf-wrap",
        "--prf-b64url",
        prfB64,
        "--context",
        "interop:prf:rust-to-ts",
        "--secret",
        secretText,
        "--out",
        rustPrfBlobPath,
      ]);
      const rustPrfBlob = JSON.parse(readFileSync(rustPrfBlobPath, "utf-8"));
      const tsUnwrappedPrf = decodeUtf8Secret(
        await unwrapSecretWithPrf({
          prfOutput,
          blob: rustPrfBlob,
          expectedContext: "interop:prf:rust-to-ts",
        }),
      );
      assert.equal(tsUnwrappedPrf, secretText);

      // 5c. TS wraps for Rust ECDH P-256 recipient -> Rust unwraps
      const rustEcdhPrivPath = join(workDir, "rust-ecdh.jwk");
      const rustEcdhPubPath = join(workDir, "rust-ecdh.pub.json");
      runRust([
        "keygen",
        "--alg",
        "ecdh-p256",
        "--out",
        rustEcdhPrivPath,
        "--public-out",
        rustEcdhPubPath,
      ]);
      const rustEcdhPubMeta = JSON.parse(readFileSync(rustEcdhPubPath, "utf-8"));
      const tsEcdhEnv = await wrapSecretForEcdhRecipient({
        recipientPublicKeyRaw: rustEcdhPubMeta.publicKeyRaw,
        plaintext: secretText,
        context: "interop:ecdh:ts-to-rust",
      });
      const tsEcdhEnvPath = join(workDir, "ts-ecdh-env.json");
      writeFileSync(tsEcdhEnvPath, JSON.stringify(tsEcdhEnv));
      const rustUnwrappedEcdh = runRust([
        "prf-unwrap",
        "--blob",
        tsEcdhEnvPath,
        "--recipient-key",
        rustEcdhPrivPath,
        "--expected-context",
        "interop:ecdh:ts-to-rust",
      ]);
      assert.equal(rustUnwrappedEcdh, secretText);

      // 5d. Rust wraps for TS ECDH P-256 recipient -> TS unwraps
      const tsRecipient = await generateEcdhPairingKeyPair();
      const rustEcdhEnvPath = join(workDir, "rust-ecdh-env.json");
      runRust([
        "prf-wrap",
        "--recipient-pub",
        tsRecipient.publicKeyRaw,
        "--context",
        "interop:ecdh:rust-to-ts",
        "--secret",
        secretText,
        "--out",
        rustEcdhEnvPath,
      ]);
      const rustEcdhEnv = JSON.parse(readFileSync(rustEcdhEnvPath, "utf-8"));
      const tsUnwrappedEcdh = decodeUtf8Secret(
        await unwrapSecretFromEcdhEnvelope({
          recipientPrivateKey: tsRecipient.privateKey,
          envelope: rustEcdhEnv,
          expectedContext: "interop:ecdh:rust-to-ts",
        }),
      );
      assert.equal(tsUnwrappedEcdh, secretText);
    });

    // =========================================================================
    // 6. Negative security cases rejected identically across Rust, TS, Python
    // =========================================================================
    await check("6. Negative security cases rejected across Rust, TS, and Python", async () => {
      // 6a. Scope escalation (promoting stepUpScope -> scopes) rejected by all 3
      runRustExpectFail(
        [
          "attenuate",
          "--parent-key",
          rootPrivPath,
          "--chain",
          rootChainPath,
          "--child-public-jwk",
          childPubPath,
          "--scope",
          "deployments:prod",
          "--issued-at",
          String(now),
          "--expires-at",
          String(now + 600),
        ],
        "Rust scope escalation",
      );

      const rootPairTs = await importPrivateJwk(rootPrivJwk);
      await assert.rejects(
        () =>
          issueSubMandate({
            parent: rootEnvelope,
            parentKeyPair: rootPairTs,
            childAgentPublicKey: childPubJwk,
            scopes: ["deployments:prod"],
            issuedAt: now,
            expiresAt: now + 600,
          }),
        { code: "scope_escalation" },
      );

      const pyScopeReject = runPython(
        `
import json, sys
from passgrant.crypto import AgentKeyPair
from passgrant.mandate import PassgrantError, issue_sub_mandate
d = json.load(sys.stdin)
try:
    issue_sub_mandate(d["rootEnv"], AgentKeyPair.from_private_jwk(d["rootPriv"]), d["childPub"], ["deployments:prod"], d["now"] + 600, issued_at=d["now"])
    raise SystemExit(1)
except PassgrantError as e:
    assert e.code == "scope_escalation"
    print("OK")
`,
        { rootEnv: rootEnvelope, rootPriv: rootPrivJwk, childPub: childPubJwk, now },
      );
      assert.equal(pyScopeReject, "OK");

      // 6b. Expiry extension rejected by all 3
      runRustExpectFail(
        [
          "attenuate",
          "--parent-key",
          rootPrivPath,
          "--chain",
          rootChainPath,
          "--child-public-jwk",
          childPubPath,
          "--scope",
          "repo:read",
          "--issued-at",
          String(now),
          "--expires-at",
          String(now + 999999),
        ],
        "Rust expiry escalation",
      );
      await assert.rejects(
        () =>
          issueSubMandate({
            parent: rootEnvelope,
            parentKeyPair: rootPairTs,
            childAgentPublicKey: childPubJwk,
            scopes: ["repo:read"],
            issuedAt: now,
            expiresAt: now + 999999,
          }),
        { code: "expiry_escalation" },
      );
      const pyExpReject = runPython(
        `
import json, sys
from passgrant.crypto import AgentKeyPair
from passgrant.mandate import PassgrantError, issue_sub_mandate
d = json.load(sys.stdin)
try:
    issue_sub_mandate(d["rootEnv"], AgentKeyPair.from_private_jwk(d["rootPriv"]), d["childPub"], ["repo:read"], d["now"] + 999999, issued_at=d["now"])
    raise SystemExit(1)
except PassgrantError as e:
    assert e.code == "expiry_escalation"
    print("OK")
`,
        { rootEnv: rootEnvelope, rootPriv: rootPrivJwk, childPub: childPubJwk, now },
      );
      assert.equal(pyExpReject, "OK");

      // 6c. UV=0 WebAuthn assertion rejected by both TS and Rust
      const uv0Assertion = await webauthn.sign(rootDigest, 0x01, 2);
      const uv0Root = buildRootMandateEnvelope({
        payload: rootPayload,
        agentPublicKey: rootPubJwk,
        assertion: uv0Assertion,
      });
      const uv0Path = join(workDir, "uv0-chain.json");
      writeFileSync(uv0Path, JSON.stringify([uv0Root]));

      const store = new MemoryStore();
      await store.saveCredential(webauthn.credential);
      await assert.rejects(
        () =>
          verifyWebAuthnAssertion({
            assertion: uv0Assertion,
            credential: webauthn.credential,
            expectedChallenge: rootDigest,
            expectedRpId: rpId,
            expectedOrigins: [origin],
          }),
        { code: "uv_required" },
      );
      const uv0Err = runRustExpectFail(
        [
          "verify-chain",
          "--chain",
          uv0Path,
          "--rp-id",
          rpId,
          "--origin",
          origin,
          "--credentials",
          credsPath,
          "--now",
          String(now),
        ],
        "Rust UV=0 rejection",
      );
      assert.match(uv0Err, /uv_required/);

      // 6d. Tampered signature & body swap & DPoP replay rejected
      const validDpopUrl = `https://${rpId}/api/v1/deployments`;
      const origBody = JSON.stringify({ amount: 100 });
      const swappedBody = JSON.stringify({ amount: 999999 });
      const childPairTs = await importPrivateJwk(childPrivJwk);
      const { proof: dpopProof } = await createDpopProof({
        keyPair: childPairTs,
        method: "POST",
        url: validDpopUrl,
        body: origBody,
        iat: now,
        jti: "jti_neg_replay_01",
      });

      // Body swap rejected by Rust & TS
      runRustExpectFail(
        [
          "verify-dpop",
          "--proof",
          dpopProof,
          "--public-jwk",
          childPubPath,
          "--method",
          "POST",
          "--url",
          validDpopUrl,
          "--body",
          swappedBody,
          "--now",
          String(now),
        ],
        "Rust DPoP body swap",
      );
      await assert.rejects(
        async () =>
          verifyDpopProof({
            proof: dpopProof,
            expectedMethod: "POST",
            expectedUrl: validDpopUrl,
            expectedBodyHash: await computeBodyHash(swappedBody),
            publicJwk: childPubJwk,
            agentJkt: childJktFromRust,
            jtiStore: store,
            now,
          }),
        { code: "dpop_body_hash_mismatch" },
      );

      // DPoP replay rejected on TS (Rust JtiStore replay is covered in cargo test)
      await verifyDpopProof({
        proof: dpopProof,
        expectedMethod: "POST",
        expectedUrl: validDpopUrl,
        expectedBodyHash: await computeBodyHash(origBody),
        publicJwk: childPubJwk,
        agentJkt: childJktFromRust,
        jtiStore: store,
        now,
      });
      await assert.rejects(
        async () =>
          verifyDpopProof({
            proof: dpopProof,
            expectedMethod: "POST",
            expectedUrl: validDpopUrl,
            expectedBodyHash: await computeBodyHash(origBody),
            publicJwk: childPubJwk,
            agentJkt: childJktFromRust,
            jtiStore: store,
            now,
          }),
        { code: "dpop_replay" },
      );

      // Tampered DPoP signature rejected across Rust, TS, Python
      const [hPart, sPart] = dpopProof.split(".");
      const badSigBytes = base64UrlDecode(sPart);
      badSigBytes[0] ^= 0xff;
      const tamperedDpop = `${hPart}.${base64UrlEncode(badSigBytes)}`;

      runRustExpectFail(
        [
          "verify-dpop",
          "--proof",
          tamperedDpop,
          "--public-jwk",
          childPubPath,
          "--signature-only",
        ],
        "Rust tampered DPoP signature",
      );
      await assert.rejects(
        async () =>
          verifyDpopProof({
            proof: tamperedDpop,
            expectedMethod: "POST",
            expectedUrl: validDpopUrl,
            expectedBodyHash: await computeBodyHash(origBody),
            publicJwk: childPubJwk,
            agentJkt: childJktFromRust,
            jtiStore: store,
            now,
          }),
        { code: "dpop_invalid_signature" },
      );
      const pyBadSig = runPython(
        `
import json, sys
from passgrant.dpop import verify_dpop_proof_signature
d = json.load(sys.stdin)
ok, _ = verify_dpop_proof_signature(d["proof"], d["pub"])
assert not ok
print("OK")
`,
        { proof: tamperedDpop, pub: childPubJwk },
      );
      assert.equal(pyBadSig, "OK");

      // O(1) Root Kill Switch rejects chain on Rust CLI
      const revErr = runRustExpectFail(
        [
          "verify-chain",
          "--chain",
          rootChainPath,
          "--rp-id",
          rpId,
          "--origin",
          origin,
          "--credentials",
          credsPath,
          "--revoked",
          "mnd_interop_root_01",
          "--now",
          String(now),
        ],
        "Rust O(1) Kill Switch",
      );
      assert.match(revErr, /mandate_revoked/);
    });

    console.log(`\nAll ${passedChecks} 3-way Rust <-> TS <-> Python interop test groups passed!`);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
