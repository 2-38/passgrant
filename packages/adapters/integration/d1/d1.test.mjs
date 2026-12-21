import assert from "node:assert/strict";
import { test } from "node:test";
import { D1PassgrantStore } from "@passgrant/adapters/d1";
import {
  PassgrantAgentClient,
  computeRevokeChallenge,
  createStepUpApproval,
  randomId,
  sha256Base64Url,
} from "@passgrant/core";
import { build } from "esbuild";
import { Miniflare } from "miniflare";
import { issueTestRootMandate, signWebAuthnAssertion } from "./helpers.js";
import { origin, rpId } from "./worker.mjs";

test("packed adapters against a local Workers D1 binding", { timeout: 60_000 }, async (t) => {
  const bundle = await build({
    // workerd treats named exports as entrypoints. Export only the handler.
    stdin: { contents: 'export { default } from "./worker.mjs";', resolveDir: process.cwd() },
    bundle: true,
    format: "esm",
    write: false,
  });
  const runtime = new Miniflare({
    host: "127.0.0.1",
    port: 0,
    cf: false,
    telemetry: { enabled: false },
    enableDevRegistry: false,
    resourceTmpPath: "./runtime",
    workers: [{
      config: {
        name: "passgrant-d1",
        compatibilityDate: "2025-01-01",
        manifest: {
          mainModule: "worker.mjs",
          modules: { "worker.mjs": { type: "esm", contents: bundle.outputFiles[0].text } },
        },
        env: { DB: { type: "d1", dev: { remote: false } } },
      },
      dev: {
        outboundService: {
          type: "fetcher",
          handler: () => new Response("Fixture blocks outbound requests", { status: 403 }),
        },
      },
    }],
  });
  t.after(() => runtime.dispose());

  const now = Math.floor(Date.now() / 1000);
  const store = new D1PassgrantStore(await runtime.getD1Database("DB"));
  await store.initSchema();
  const { passkey, agentKeyPair, rootMandate, chain, subject } = await issueTestRootMandate({
    store, rpId, origin, now, scopes: [], stepUpScopes: ["fixture:apply"],
  });
  const mandateId = rootMandate.payload.mandateId;
  const action = { change: "fixture" };
  const body = JSON.stringify(action);

  await t.test("schema, approval round-trip, races, expiry and pruning", async () => {
    const { record: approval } = await createStepUpApproval({
      approvalStore: store,
      baseUrl: origin,
      rootMandateId: mandateId,
      mandateId,
      subject,
      rpId,
      agentJkt: agentKeyPair.jkt,
      agentName: "Local fixture",
      idempotencyKey: randomId("idk", 16),
      method: "POST",
      path: "/apply",
      bodyHash: await sha256Base64Url(body),
      scope: "fixture:apply",
      summary: { title: "Apply fixture change" },
      now,
      ttlSeconds: 120,
    });
    await store.initSchema();
    assert.deepEqual(await store.getApproval(approval.approvalId), approval);
    assert.deepEqual(await store.listApprovalsBySubject(subject, rpId), [approval]);

    const approved = {
      ...approval,
      status: "approved",
      decidedAt: now,
      decidedCredentialId: passkey.credentialId,
    };
    await store.updateApproval(approved);
    assert.deepEqual(await store.getApproval(approval.approvalId), approved);

    const proof = {
      proofHash: await sha256Base64Url(randomId("apf", 32)),
      approvalId: approval.approvalId,
      actionDigest: approval.actionDigest,
      agentJkt: approval.agentJkt,
      idempotencyKey: approval.idempotencyKey,
      expiresAt: now + 30,
    };
    await store.saveApprovalProof(proof);
    const proofResults = await Promise.all(
      Array.from({ length: 16 }, () => store.consumeApprovalProof({ ...proof, now })),
    );
    assert.deepEqual(proofResults.filter((result) => result !== null), [{ ...proof, consumedAt: now }]);

    const replayKey = () => `${agentKeyPair.jkt}:${randomId("jti", 16)}`;
    const jti = replayKey();
    const jtiResults = await Promise.all(
      Array.from({ length: 16 }, () => store.consumeJti(jti, now + 30, now)),
    );
    assert.equal(jtiResults.filter(Boolean).length, 1);
    assert.equal(await store.consumeJti(jti, now + 120, now + 29), false);
    assert.equal(await store.consumeJti(jti, now + 120, now + 30), true);
    assert.equal(await store.consumeJti(jti, now + 180, now + 31), false);

    const cutoff = now + 60;
    const expired = {
      ...approval, approvalId: randomId("apr", 16), idempotencyKey: randomId("idk", 16), expiresAt: cutoff,
    };
    const live = {
      ...approval, approvalId: randomId("apr", 16), idempotencyKey: randomId("idk", 16),
    };
    const liveProof = {
      ...proof, proofHash: await sha256Base64Url(randomId("apf", 32)), expiresAt: cutoff + 1,
    };
    await store.createApproval(expired);
    await store.createApproval(live);
    await store.saveApprovalProof(liveProof);
    const expiredJti = replayKey();
    assert.equal(await store.consumeJti(expiredJti, cutoff, now), true);

    assert.deepEqual(await store.pruneExpired(cutoff), {
      expiredApprovalsMarked: 1,
      prunedProofs: 1,
      prunedJtis: 1,
    });
    assert.deepEqual(await store.getApproval(expired.approvalId), { ...expired, status: "expired" });
    assert.deepEqual(await store.getApproval(live.approvalId), live);
    assert.deepEqual(await store.consumeApprovalProof({ ...liveProof, now: cutoff }), {
      ...liveProof, consumedAt: cutoff,
    });
    assert.equal(await store.consumeJti(jti, cutoff + 120, cutoff), false);
    assert.deepEqual(await store.pruneExpired(cutoff), {
      expiredApprovalsMarked: 0,
      prunedProofs: 0,
      prunedJtis: 0,
    });
  });

  await t.test("Workers handler completes Step-Up and enforces Root revocation", async () => {
    const dispatch = (url, init = {}) => {
      assert.equal(new URL(url).origin, origin);
      return runtime.dispatchFetch(url, {
        ...init,
        signal: AbortSignal.any([AbortSignal.timeout(10_000), ...(init.signal ? [init.signal] : [])]),
      });
    };
    const post = (path, payload) => dispatch(`${origin}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const client = new PassgrantAgentClient({ keyPair: agentKeyPair, chain, fetch: dispatch });
    const options = { method: "POST", body, headers: { "Content-Type": "application/json" } };
    let approvalId;
    const response = await client.fetch(`${origin}/apply`, {
      ...options,
      timeoutMs: 25_000,
      onApprovalRequired: async (info) => {
        approvalId = info.approvalId;
        assert.equal((await store.getApproval(approvalId))?.status, "pending");
        const assertion = await signWebAuthnAssertion({
          passkey, rpId, origin, challenge: info.actionDigest,
        });
        const decided = await post(`/approvals/${approvalId}/decide`, { decision: "approve", assertion });
        assert.equal(decided.status, 200, await decided.text());
      },
    });
    const responseBody = await response.text();
    assert.equal(response.status, 200, responseBody);
    assert.match(approvalId, /^apr_/);
    assert.deepEqual(JSON.parse(responseBody), { approvalId, action });
    assert.equal((await store.getApproval(approvalId))?.status, "approved");

    assert.equal(await store.isRevoked(mandateId), false);
    const assertion = await signWebAuthnAssertion({
      passkey, rpId, origin, challenge: await computeRevokeChallenge(mandateId),
    });
    const revoked = await post(`/mandates/${mandateId}/revoke`, { assertion, reason: "fixture cleanup" });
    assert.equal(revoked.status, 200, await revoked.text());
    assert.equal(await store.isRevoked(mandateId), true);
    assert.equal((await store.getRevocation(mandateId))?.reason, "fixture cleanup");
    const denied = await client.fetch(`${origin}/apply`, { ...options, timeoutMs: 10_000 });
    assert.equal(denied.status, 401);
    assert.equal((await denied.json()).error, "mandate_revoked");
  });
});
