import { describe, expect, it } from "vitest";
import {
  base64UrlDecode,
  base64UrlEncode,
  concatBytes,
  generateAgentKeyPair,
  p1363ToDer,
  randomBytes,
  sha256,
  sha256Hex,
  toArrayBuffer,
  utf8ToBytes,
} from "../src/protocol/crypto.js";
import {
  computeRevokeChallenge,
  computeVerificationCode,
  createDpopProof,
  createSubMandate,
  encodeMandateChainHeader,
} from "../src/protocol/mandate.js";
import type { MandateChain, RootMandateEnvelope, WebAuthnAssertionPayload } from "../src/protocol/types.js";
import { MemorySiteStore } from "../src/store/memory.js";
import { createSiteHandler } from "../src/worker.js";

const ORIGIN = "https://passgrant.2-38.com";
const RP_ID = "passgrant.2-38.com";

/* ---- Minimal CBOR encoder for synthetic WebAuthn registration in unit tests ---- */
function cborHeader(major: number, n: number): Uint8Array {
  if (n < 24) return new Uint8Array([(major << 5) | n]);
  if (n < 256) return new Uint8Array([(major << 5) | 24, n]);
  return new Uint8Array([(major << 5) | 25, (n >> 8) & 0xff, n & 0xff]);
}
function cborInt(v: number): Uint8Array {
  return v >= 0 ? cborHeader(0, v) : cborHeader(1, -1 - v);
}
function cborBytes(b: Uint8Array): Uint8Array {
  return concatBytes(cborHeader(2, b.length), b);
}
function cborText(s: string): Uint8Array {
  const b = utf8ToBytes(s);
  return concatBytes(cborHeader(3, b.length), b);
}
function cborMap(entries: Array<[Uint8Array, Uint8Array]>): Uint8Array {
  return concatBytes(cborHeader(5, entries.length), ...entries.flat());
}

async function createMockPasskey() {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const x = base64UrlDecode(jwk.x!);
  const y = base64UrlDecode(jwk.y!);
  const credentialIdBytes = randomBytes(16);
  const credentialId = base64UrlEncode(credentialIdBytes);
  let signCount = 0;

  async function buildRegistration(challenge: string, uv = true) {
    const rpIdHash = await sha256(RP_ID);
    const flags = 0x01 | (uv ? 0x04 : 0) | 0x40; // UP | UV? | AT
    const aaguid = new Uint8Array(16);
    const credIdLen = new Uint8Array([(credentialIdBytes.length >> 8) & 0xff, credentialIdBytes.length & 0xff]);
    const coseKey = cborMap([
      [cborInt(1), cborInt(2)], // kty: EC2
      [cborInt(3), cborInt(-7)], // alg: ES256
      [cborInt(-1), cborInt(1)], // crv: P-256
      [cborInt(-2), cborBytes(x)],
      [cborInt(-3), cborBytes(y)],
    ]);
    const authData = concatBytes(rpIdHash, new Uint8Array([flags, 0, 0, 0, 0]), aaguid, credIdLen, credentialIdBytes, coseKey);
    const attObj = cborMap([
      [cborText("fmt"), cborText("none")],
      [cborText("attStmt"), cborMap([])],
      [cborText("authData"), cborBytes(authData)],
    ]);
    const clientData = utf8ToBytes(JSON.stringify({ type: "webauthn.create", challenge, origin: ORIGIN }));
    return {
      credentialId,
      clientDataJSON: base64UrlEncode(clientData),
      attestationObject: base64UrlEncode(attObj),
    };
  }

  async function signAssertion(challenge: string, uv = true): Promise<WebAuthnAssertionPayload> {
    signCount += 1;
    const rpIdHash = await sha256(RP_ID);
    const flags = 0x01 | (uv ? 0x04 : 0);
    const cnt = new Uint8Array([
      (signCount >>> 24) & 0xff,
      (signCount >>> 16) & 0xff,
      (signCount >>> 8) & 0xff,
      signCount & 0xff,
    ]);
    const authData = concatBytes(rpIdHash, new Uint8Array([flags]), cnt);
    const clientData = utf8ToBytes(JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN }));
    const signedData = concatBytes(authData, await sha256(clientData));
    const p1363 = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, toArrayBuffer(signedData)),
    );
    return {
      credentialId,
      clientDataJSON: base64UrlEncode(clientData),
      authenticatorData: base64UrlEncode(authData),
      signature: base64UrlEncode(p1363ToDer(p1363)),
    };
  }

  return { credentialId, buildRegistration, signAssertion };
}

async function signedAgentRequest(
  handler: (req: Request) => Promise<Response>,
  keyPair: Awaited<ReturnType<typeof generateAgentKeyPair>>,
  chain: MandateChain,
  path: string,
  init: { method?: string; body?: string; headers?: Record<string, string> } = {},
) {
  const method = (init.method ?? "GET").toUpperCase();
  const url = `${ORIGIN}${path}`;
  const bodyBytes = init.body ? utf8ToBytes(init.body) : new Uint8Array(0);
  const dpop = await createDpopProof({
    privateKey: keyPair.privateKey,
    algorithm: keyPair.algorithm,
    method,
    url,
    bodyBytes,
  });
  const headers: Record<string, string> = {
    "X-Passgrant-Mandate": encodeMandateChainHeader(chain),
    DPoP: dpop,
    ...(init.headers ?? {}),
  };
  if (init.body && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }
  return handler(new Request(url, { method, headers, body: init.body }));
}

describe("passgrant.2-38.com Worker — CSP, Provenance, MCP & Protocol Lifecycle", () => {
  it("serves strict security headers and byte-exact build-manifest.json", async () => {
    const store = new MemorySiteStore();
    const handler = createSiteHandler({
      store,
      env: { APP_ORIGIN: ORIGIN, WEBAUTHN_RP_ID: RP_ID, WEBAUTHN_RP_NAME: "passgrant" },
    });

    const homeResp = await handler(new Request(`${ORIGIN}/`));
    expect(homeResp.status).toBe(200);
    expect(homeResp.headers.get("content-security-policy")).toContain("script-src 'self'");
    expect(homeResp.headers.get("content-security-policy")).toContain("require-trusted-types-for 'script'");
    expect(homeResp.headers.get("strict-transport-security")).toContain("max-age=63072000");
    expect(homeResp.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(homeResp.headers.get("cross-origin-resource-policy")).toBe("same-origin");
    expect(homeResp.headers.get("cache-control")).toBe("no-store, no-transform");

    const html = await homeResp.text();
    expect(html).not.toMatch(/<script[^>]*>[\s\S]+?<\/script>/i);
    expect(html).not.toMatch(/<style[\s>]/i);
    expect(html).not.toMatch(/\sstyle=/i);
    expect(html).not.toMatch(/\son[a-z]+=/i);

    const manifestResp = await handler(new Request(`${ORIGIN}/.well-known/build-manifest.json`));
    expect(manifestResp.status).toBe(200);
    const manifest = (await manifestResp.json()) as {
      v: number;
      repository: string;
      assets: Array<{ path: string; sha256: string; bytes: number; contentType: string }>;
    };
    expect(manifest.v).toBe(1);
    expect(manifest.repository).toBe("kandotrun/passgrant");
    expect(manifest.assets.length).toBeGreaterThanOrEqual(8);

    // Byte-exact Fail-Closed verification of every asset listed in build-manifest.json
    for (const entry of manifest.assets) {
      const resp = await handler(new Request(`${ORIGIN}${entry.path}`));
      expect(resp.status).toBe(200);
      const raw = new Uint8Array(await resp.arrayBuffer());
      expect(raw.byteLength).toBe(entry.bytes);
      expect(await sha256Hex(raw)).toBe(entry.sha256);
      expect((resp.headers.get("content-type") ?? "").toLowerCase()).toContain(entry.contentType);
    }
  });

  it("exposes Read-Only SEP-2640 MCP and /.well-known/mcp.json", async () => {
    const store = new MemorySiteStore();
    const handler = createSiteHandler({
      store,
      env: { APP_ORIGIN: ORIGIN, WEBAUTHN_RP_ID: RP_ID },
    });

    const wellKnown = await handler(new Request(`${ORIGIN}/.well-known/mcp.json`));
    expect(wellKnown.status).toBe(200);
    const meta = (await wellKnown.json()) as { endpoint: string; skillUrl: string; buildManifestUrl: string };
    expect(meta.endpoint).toBe(`${ORIGIN}/mcp`);
    expect(meta.skillUrl).toBe(`${ORIGIN}/SKILL.md`);
    expect(meta.buildManifestUrl).toBe(`${ORIGIN}/.well-known/build-manifest.json`);

    // GET /mcp rejected 405
    const getMcp = await handler(new Request(`${ORIGIN}/mcp`));
    expect(getMcp.status).toBe(405);

    // POST /mcp initialize, tools/call, skills/get
    const callMcp = (payload: unknown) =>
      handler(
        new Request(`${ORIGIN}/mcp`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        }),
      );

    const initResp = await callMcp({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
    expect(initResp.status).toBe(200);
    const initJson = (await initResp.json()) as { result: { capabilities: { experimental: { skills: unknown } } } };
    expect(initJson.result.capabilities.experimental.skills).toBeDefined();

    const specResp = await callMcp({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "get_protocol_spec", arguments: {} },
    });
    const specJson = (await specResp.json()) as { result: { content: Array<{ text: string }> } };
    expect(specJson.result.content[0]!.text).toContain("passgrant:mandate:v1:");

    const skillResp = await callMcp({
      jsonrpc: "2.0",
      id: 3,
      method: "skills/get",
      params: { name: "passgrant" },
    });
    const skillJson = (await skillResp.json()) as { result: { skill: { content: string } } };
    expect(skillJson.result.skill.content).toContain("passgrant.2-38.com");
  });

  it("enforces full Step 1-4 lifecycle: WebAuthn UV=1, Attenuation, DPoP, HTTP 428, Replay/Tamper 403, Kill Switch 401 & Cleanup", async () => {
    const store = new MemorySiteStore();
    const pushedRequests: Array<{ url: string; auth: string; encoding: string }> = [];

    // Generate ephemeral VAPID keys for Web Push delivery verification
    const vapidPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const vapidPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", vapidPair.publicKey));
    const vapidPrivJwk = await crypto.subtle.exportKey("jwk", vapidPair.privateKey);

    const handler = createSiteHandler({
      store,
      env: {
        APP_ORIGIN: ORIGIN,
        WEBAUTHN_RP_ID: RP_ID,
        WEBAUTHN_RP_NAME: "passgrant",
        VAPID_PUBLIC_KEY: base64UrlEncode(vapidPubRaw),
        VAPID_PRIVATE_KEY_JWK: JSON.stringify(vapidPrivJwk),
        VAPID_SUBJECT: ORIGIN,
      },
      pushFetch: async (input, init) => {
        const headers = new Headers(init?.headers);
        pushedRequests.push({
          url: String(input),
          auth: headers.get("authorization") ?? "",
          encoding: headers.get("content-encoding") ?? "",
        });
        return new Response(null, { status: 201 });
      },
    });

    const passkey = await createMockPasskey();

    // 1. Register options + reject UV=0
    const optResp = await handler(new Request(`${ORIGIN}/api/demo/register/options`, { method: "POST" }));
    const opts = (await optResp.json()) as { challenge: string };
    const uv0Resp = await handler(
      new Request(`${ORIGIN}/api/demo/register/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts.challenge,
          registration: await passkey.buildRegistration(opts.challenge, false),
        }),
      }),
    );
    expect(uv0Resp.status).toBe(403);

    // Register with UV=1
    const opt2Resp = await handler(new Request(`${ORIGIN}/api/demo/register/options`, { method: "POST" }));
    const opts2 = (await opt2Resp.json()) as { challenge: string };
    const regResp = await handler(
      new Request(`${ORIGIN}/api/demo/register/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: opts2.challenge,
          registration: await passkey.buildRegistration(opts2.challenge, true),
        }),
      }),
    );
    expect(regResp.status).toBe(200);
    const regJson = (await regResp.json()) as { subject: string; credentialId: string };
    expect(regJson.subject).toMatch(/^demo_sub_/);

    // Subscribe to Web Push + verify SSRF protection
    const badPush = await handler(
      new Request(`${ORIGIN}/api/demo/push/subscribe`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: regJson.subject,
          subscription: { endpoint: "http://127.0.0.1/evil", keys: { p256dh: "abc", auth: "def" } },
        }),
      }),
    );
    expect(badPush.status).toBe(400);

    const uaPair = (await crypto.subtle.generateKey(
      { name: "ECDH", namedCurve: "P-256" },
      true,
      ["deriveBits"],
    )) as CryptoKeyPair;
    const uaPub = new Uint8Array(await crypto.subtle.exportKey("raw", uaPair.publicKey));
    const goodPush = await handler(
      new Request(`${ORIGIN}/api/demo/push/subscribe`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: regJson.subject,
          subscription: {
            endpoint: "https://fcm.googleapis.com/fcm/send/demo-test-endpoint",
            keys: { p256dh: base64UrlEncode(uaPub), auth: base64UrlEncode(randomBytes(16)) },
          },
        }),
      }),
    );
    expect(goodPush.status).toBe(200);

    // 2. Prepare & issue Root Mandate
    const rootKey = await generateAgentKeyPair("Ed25519");
    const prepResp = await handler(
      new Request(`${ORIGIN}/api/demo/mandates/prepare`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          subject: regJson.subject,
          agentPublicKey: rootKey.publicJwk,
          scopes: ["demo:read", "demo:write"],
          stepUpScopes: ["demo:deploy"],
          maxDepth: 1,
          ttlSeconds: 3600,
        }),
      }),
    );
    expect(prepResp.status).toBe(200);
    const prep = (await prepResp.json()) as { payload: RootMandateEnvelope["payload"]; webauthn: { challenge: string } };

    const issueResp = await handler(
      new Request(`${ORIGIN}/api/demo/mandates/issue`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          payload: prep.payload,
          agentPublicKey: rootKey.publicJwk,
          assertion: await passkey.signAssertion(prep.webauthn.challenge, true),
        }),
      }),
    );
    expect(issueResp.status).toBe(200);
    const { envelope: rootEnv } = (await issueResp.json()) as { envelope: RootMandateEnvelope };

    // Root Agent can read and write
    expect((await signedAgentRequest(handler, rootKey, [rootEnv], "/api/demo/status")).status).toBe(200);
    expect(
      (await signedAgentRequest(handler, rootKey, [rootEnv], "/api/demo/write", { method: "POST", body: "{}" })).status,
    ).toBe(200);

    // Offline Sub-Mandate attenuation (demo:read only, stepUp: demo:deploy)
    const subKey = await generateAgentKeyPair("Ed25519");
    const subEnv = await createSubMandate({
      parent: rootEnv,
      parentPrivateKey: rootKey.privateKey,
      parentAlgorithm: rootKey.algorithm,
      childPublicKey: subKey.publicJwk,
      scopes: ["demo:read"],
      stepUpScopes: ["demo:deploy"],
      expiresAt: rootEnv.payload.expiresAt - 60,
    });
    const subChain: MandateChain = [rootEnv, subEnv];

    expect((await signedAgentRequest(handler, subKey, subChain, "/api/demo/status")).status).toBe(200);
    expect(
      (await signedAgentRequest(handler, subKey, subChain, "/api/demo/write", { method: "POST", body: "{}" })).status,
    ).toBe(403);

    // Attenuation widening attack MUST be rejected 403
    const widenedEnv = await createSubMandate({
      parent: rootEnv,
      parentPrivateKey: rootKey.privateKey,
      parentAlgorithm: rootKey.algorithm,
      childPublicKey: subKey.publicJwk,
      scopes: ["demo:read", "demo:deploy"], // tried promoting stepUpScope into direct scopes!
      stepUpScopes: ["demo:deploy"],
      expiresAt: rootEnv.payload.expiresAt - 60,
    });
    expect((await signedAgentRequest(handler, subKey, [rootEnv, widenedEnv], "/api/demo/status")).status).toBe(403);

    // DPoP replay attack MUST fail 401
    const fixedDpop = await createDpopProof({
      privateKey: subKey.privateKey,
      algorithm: subKey.algorithm,
      method: "GET",
      url: `${ORIGIN}/api/demo/status`,
      jti: "jti_fixed_replay_test",
    });
    const req1 = new Request(`${ORIGIN}/api/demo/status`, {
      headers: { "X-Passgrant-Mandate": encodeMandateChainHeader(subChain), DPoP: fixedDpop },
    });
    const req2 = new Request(`${ORIGIN}/api/demo/status`, {
      headers: { "X-Passgrant-Mandate": encodeMandateChainHeader(subChain), DPoP: fixedDpop },
    });
    expect((await handler(req1)).status).toBe(200);
    expect((await handler(req2)).status).toBe(401);

    // 3. Asynchronous Step-Up HTTP 428
    const deployBody = JSON.stringify({ release: "v0.1.0-demo", target: "edge-tokyo" });
    const idk = "idk_unit_deploy_1";
    const stepUpResp = await signedAgentRequest(handler, subKey, subChain, "/api/demo/deploy", {
      method: "POST",
      body: deployBody,
      headers: { "Idempotency-Key": idk },
    });
    expect(stepUpResp.status).toBe(428);
    const stepUpJson = (await stepUpResp.json()) as {
      approvalId: string;
      verificationCode: string;
      actionDigest: string;
      pushDelivered: boolean;
    };
    expect(stepUpJson.verificationCode).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);
    expect(stepUpJson.pushDelivered).toBe(true);
    expect(pushedRequests.length).toBe(1);
    expect(pushedRequests[0]!.encoding).toBe("aes128gcm");
    expect(pushedRequests[0]!.auth).toMatch(/^vapid t=/);

    // Approve with Passkey (UV=1) over actionDigest
    const decResp = await handler(
      new Request(`${ORIGIN}/approvals/${stepUpJson.approvalId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision: "approve",
          assertion: await passkey.signAssertion(stepUpJson.actionDigest, true),
        }),
      }),
    );
    expect(decResp.status).toBe(200);

    // Wrong agent polling approval status MUST fail 403
    const wrongPoll = await signedAgentRequest(handler, rootKey, [rootEnv], `/approvals/${stepUpJson.approvalId}/status`);
    expect(wrongPoll.status).toBe(403);

    // Sub-Agent polls approval status and receives one-time Approval-Proof
    const pollResp = await signedAgentRequest(handler, subKey, subChain, `/approvals/${stepUpJson.approvalId}/status`);
    expect(pollResp.status).toBe(200);
    const pollJson = (await pollResp.json()) as { status: string; approvalProof: string };
    expect(pollJson.status).toBe("approved");
    expect(pollJson.approvalProof).toBeTruthy();

    // Tampered body BEFORE consumption MUST fail 403 (and NOT consume valid proof? Wait - actionDigest mismatch leaves proof untouched!)
    const tamperResp = await signedAgentRequest(handler, subKey, subChain, "/api/demo/deploy", {
      method: "POST",
      body: JSON.stringify({ release: "v9.9.9-EVIL", target: "edge-tokyo" }),
      headers: { "Idempotency-Key": idk, "Approval-Proof": pollJson.approvalProof },
    });
    expect(tamperResp.status).toBe(403);

    // Exact original request resumes 200 OK
    const resumeResp = await signedAgentRequest(handler, subKey, subChain, "/api/demo/deploy", {
      method: "POST",
      body: deployBody,
      headers: { "Idempotency-Key": idk, "Approval-Proof": pollJson.approvalProof },
    });
    expect(resumeResp.status).toBe(200);

    // 2nd replay of consumed Approval-Proof MUST fail 403
    const replayResp = await signedAgentRequest(handler, subKey, subChain, "/api/demo/deploy", {
      method: "POST",
      body: deployBody,
      headers: { "Idempotency-Key": idk, "Approval-Proof": pollJson.approvalProof },
    });
    expect(replayResp.status).toBe(403);

    // 4. O(1) Root Kill Switch revokes BOTH Root Agent and offline Sub-Agent immediately
    const revokeChallenge = await computeRevokeChallenge(rootEnv.payload.rootMandateId);
    const killResp = await handler(
      new Request(`${ORIGIN}/mandates/${rootEnv.payload.rootMandateId}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          reason: "unit_test_kill",
          assertion: await passkey.signAssertion(revokeChallenge, true),
        }),
      }),
    );
    expect(killResp.status).toBe(200);

    expect((await signedAgentRequest(handler, rootKey, [rootEnv], "/api/demo/status")).status).toBe(401);
    expect((await signedAgentRequest(handler, subKey, subChain, "/api/demo/status")).status).toBe(401);

    // Cleanup prunes expired ephemeral records
    const futureNow = Math.floor(Date.now() / 1000) + 10_000;
    const removed = await store.pruneExpired(futureNow);
    expect(removed).toBeGreaterThan(0);
    expect(await store.getCredential(regJson.credentialId)).toBeNull();
  });

  it("handles WebAuthn login, Step-Up rejection (no Approval-Proof), and deterministic verificationCode", async () => {
    const store = new MemorySiteStore();
    const handler = createSiteHandler({
      store,
      env: { APP_ORIGIN: ORIGIN, WEBAUTHN_RP_ID: RP_ID, WEBAUTHN_RP_NAME: "passgrant" },
    });

    // Deterministic verificationCode format (8 Crockford-like chars XXXX-XXXX)
    const vc1 = await computeVerificationCode("test-action-digest-deterministic");
    const vc2 = await computeVerificationCode("test-action-digest-deterministic");
    expect(vc1).toBe(vc2);
    expect(vc1).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);

    // Register & then sign in with existing passkey
    const passkey = await createMockPasskey();
    const regOpt = (await (await handler(new Request(`${ORIGIN}/api/demo/register/options`, { method: "POST" }))).json()) as {
      challenge: string;
    };
    const regRes = (await (
      await handler(
        new Request(`${ORIGIN}/api/demo/register/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            challenge: regOpt.challenge,
            registration: await passkey.buildRegistration(regOpt.challenge, true),
          }),
        }),
      )
    ).json()) as { subject: string };

    const loginOpt = (await (await handler(new Request(`${ORIGIN}/api/demo/login/options`, { method: "POST" }))).json()) as {
      challenge: string;
    };
    const loginResp = await handler(
      new Request(`${ORIGIN}/api/demo/login/verify`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          challenge: loginOpt.challenge,
          assertion: await passkey.signAssertion(loginOpt.challenge, true),
        }),
      }),
    );
    expect(loginResp.status).toBe(200);
    expect(((await loginResp.json()) as { subject: string }).subject).toBe(regRes.subject);

    // Issue Root Mandate & trigger Step-Up -> reject with Passkey -> verify no approvalProof issued
    const rootKey = await generateAgentKeyPair("ES256");
    const prep = (await (
      await handler(
        new Request(`${ORIGIN}/api/demo/mandates/prepare`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            subject: regRes.subject,
            agentPublicKey: rootKey.publicJwk,
            scopes: ["demo:read"],
            stepUpScopes: ["demo:deploy"],
            maxDepth: 1,
          }),
        }),
      )
    ).json()) as { payload: RootMandateEnvelope["payload"]; webauthn: { challenge: string } };

    const { envelope: rootEnv } = (await (
      await handler(
        new Request(`${ORIGIN}/api/demo/mandates/issue`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            payload: prep.payload,
            agentPublicKey: rootKey.publicJwk,
            assertion: await passkey.signAssertion(prep.webauthn.challenge, true),
          }),
        }),
      )
    ).json()) as { envelope: RootMandateEnvelope };

    const stepUp = (await (
      await signedAgentRequest(handler, rootKey, [rootEnv], "/api/demo/deploy", {
        method: "POST",
        body: JSON.stringify({ release: "v0.1.0-reject", target: "edge-tokyo" }),
      })
    ).json()) as { approvalId: string; actionDigest: string };

    const rejectResp = await handler(
      new Request(`${ORIGIN}/approvals/${stepUp.approvalId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          decision: "reject",
          assertion: await passkey.signAssertion(stepUp.actionDigest, true),
        }),
      }),
    );
    expect(rejectResp.status).toBe(200);

    const statusResp = await signedAgentRequest(handler, rootKey, [rootEnv], `/approvals/${stepUp.approvalId}/status`);
    const statusJson = (await statusResp.json()) as { status: string; approvalProof?: string };
    expect(statusJson.status).toBe("rejected");
    expect(statusJson.approvalProof).toBeUndefined();
  });
});
