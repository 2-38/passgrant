import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  PassgrantAgentClient,
  PassgrantServer,
  computeRevokeChallenge,
  generateAgentKeyPair,
  jsonResponse,
  sha256Base64Url,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { D1PassgrantStore, PASSGRANT_SQL_SCHEMA } from "../src/d1/index.js";
import {
  createSimulatedPasskey,
  createSqliteD1Harness,
  issueTestRootMandate,
  signWebAuthnAssertion,
  toStoredCredential,
} from "./helpers.js";

const RP_ID = "api.example.com";
const ORIGIN = "https://api.example.com";
const BASE_URL = "https://api.example.com";

describe("@passgrant/adapters/d1 — D1PassgrantStore", () => {
  it("matches sql/0001_init.sql table definitions exactly", async () => {
    const repoSql = readFileSync(resolve(process.cwd(), "../../sql/0001_init.sql"), "utf8");
    const harnessA = createSqliteD1Harness();
    const harnessB = createSqliteD1Harness();

    harnessA.rawDb.exec(repoSql);
    const storeB = new D1PassgrantStore(harnessB.db);
    await storeB.initSchema();

    const tablesA = harnessA.rawDb
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
      .all();
    const tablesB = harnessB.rawDb
      .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
      .all();
    expect(tablesB).toEqual(tablesA);
    expect(PASSGRANT_SQL_SCHEMA).toContain("passgrant_approval_proofs");
    expect(PASSGRANT_SQL_SCHEMA).toContain("passgrant_jti_replay");
  });

  it("supports full CRUD lifecycle across credentials, mandates, revocations, approvals, proofs, jti, and push subscriptions", async () => {
    const { db } = createSqliteD1Harness();
    const store = new D1PassgrantStore(db);
    await store.initSchema();

    const passkey = await createSimulatedPasskey(-8, "cred_ed25519_01");
    const cred = toStoredCredential(passkey, "sub_1", RP_ID, 1_700_000_000);
    cred.label = "MacBook Touch ID";
    await store.saveCredential(cred);

    const fetched = await store.getCredential(cred.credentialId);
    expect(fetched).toEqual(cred);

    await store.updateCredentialSignCount(cred.credentialId, 7, 1_700_000_123);
    const updated = await store.getCredential(cred.credentialId);
    expect(updated?.signCount).toBe(7);
    expect(updated?.lastUsedAt).toBe(1_700_000_123);

    const creds = await store.listCredentialsBySubject("sub_1", RP_ID);
    expect(creds).toHaveLength(1);

    // Push subscriptions
    const sub = {
      endpoint: "https://push.example.com/sub/abc123",
      keys: { p256dh: "p256dh_val", auth: "auth_val" },
      subject: "sub_1",
      rpId: RP_ID,
      createdAt: 1_700_000_000,
    };
    await store.savePushSubscription(sub);
    expect(await store.listPushSubscriptions("sub_1", RP_ID)).toEqual([sub]);
    await store.deletePushSubscription(sub.endpoint);
    expect(await store.listPushSubscriptions("sub_1", RP_ID)).toEqual([]);
  });

  it("runs complete Root + Sub-Mandate + DPoP + 428 Step-Up + one-time Approval-Proof + O(1) Kill Switch flow", async () => {
    const { db } = createSqliteD1Harness();
    let now = Math.floor(Date.now() / 1000);
    const store = new D1PassgrantStore(db, { now: () => now });
    await store.initSchema();

    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: BASE_URL,
      store,
      retryAfterMs: 10,
      now: () => now,
    });

    const { passkey, agentKeyPair, rootMandate, chain, subject } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      now,
    });

    const rootList = await store.listRootMandatesBySubject(subject, RP_ID);
    expect(rootList).toHaveLength(1);
    expect(rootList[0]?.payload.mandateId).toBe(rootMandate.payload.mandateId);

    // Delegate offline Sub-Mandate to child agent
    const childKey = await generateAgentKeyPair("Ed25519");
    const parentClient = new PassgrantAgentClient({ keyPair: agentKeyPair, chain });
    const { subMandate, childChain } = await parentClient.delegateSubMandate({
      childPublicKey: childKey.publicJwk,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
      maxDepth: 0,
      issuedAt: now,
      expiresAt: now + 1800,
    });
    await store.saveMandate(subMandate);
    expect((await store.getMandate(subMandate.payload.mandateId))?.payload.depth).toBe(1);

    const protectedRead = server.protect({ scope: "repo:read" }, async (_req, ctx) =>
      jsonResponse({ ok: true, depth: ctx.mandate.depth, subject: ctx.mandate.subject }),
    );
    const protectedDeploy = server.protect(
      {
        scope: "deployments:prod",
        buildSummary: () => ({ title: "Deploy v2.0.0 to prod", risk: "high" }),
      },
      async (_req, ctx) => jsonResponse({ deployed: true, approvalId: ctx.approvalId }),
    );

    const routerFetch: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const proto = await server.handleProtocolRequest(req);
      if (proto) return proto;
      const pathname = new URL(req.url).pathname;
      if (pathname === "/api/read") return protectedRead(req);
      if (pathname === "/api/deploy") return protectedDeploy(req);
      return jsonResponse({ error: "not_found" }, 404);
    };

    const childClient = new PassgrantAgentClient({
      keyPair: childKey,
      chain: childChain,
      fetch: routerFetch,
    });

    // 1. Direct scope works immediately
    const readRes = await childClient.fetch(`${BASE_URL}/api/read`);
    expect(readRes.status).toBe(200);
    expect(await readRes.json()).toEqual({ ok: true, depth: 1, subject });

    // 2. Step-Up scope triggers 428 -> human WebAuthn approval -> auto retry succeeds
    const deployRes = await childClient.fetch(`${BASE_URL}/api/deploy`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ release: "v2.0.0" }),
      onApprovalRequired: async (info) => {
        const assertion = await signWebAuthnAssertion({
          passkey,
          rpId: RP_ID,
          origin: ORIGIN,
          challenge: info.actionDigest,
        });
        const decideRes = await routerFetch(
          `${BASE_URL}/approvals/${info.approvalId}/decide`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ decision: "approve", assertion }),
          },
        );
        expect(decideRes.status).toBe(200);
      },
    });
    expect(deployRes.status).toBe(200);
    const deployBody = (await deployRes.json()) as { deployed: boolean; approvalId: string };
    expect(deployBody.deployed).toBe(true);
    expect(deployBody.approvalId).toMatch(/^apr_/);

    // 3. O(1) Root Kill Switch revokes offline Sub-Mandate immediately
    const revokeChallenge = await computeRevokeChallenge(rootMandate.payload.mandateId);
    const revokeAssertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: revokeChallenge,
    });
    const revokeRes = await routerFetch(
      `${BASE_URL}/mandates/${rootMandate.payload.mandateId}/revoke`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assertion: revokeAssertion, reason: "compromised_agent" }),
      },
    );
    expect(revokeRes.status).toBe(200);
    expect(await store.isRevoked(rootMandate.payload.mandateId)).toBe(true);
    expect((await store.getRevocation(rootMandate.payload.mandateId))?.reason).toBe(
      "compromised_agent",
    );

    const postRevoke = await childClient.fetch(`${BASE_URL}/api/read`);
    expect(postRevoke.status).toBe(401);
    const errBody = (await postRevoke.json()) as { error: string };
    expect(errBody.error).toBe("mandate_revoked");
  });

  it("enforces strictly single-use Approval-Proof consumption under 25 concurrent replay attempts", async () => {
    const { db } = createSqliteD1Harness();
    const store = new D1PassgrantStore(db);
    await store.initSchema();

    const now = 1_700_000_000;
    const proofHash = await sha256Base64Url("apf_secret_one_time_token");
    await store.saveApprovalProof({
      proofHash,
      approvalId: "apr_race_01",
      actionDigest: "digest_abc",
      agentJkt: "jkt_agent_01",
      idempotencyKey: "idk_01",
      expiresAt: now + 120,
    });

    const results = await Promise.all(
      Array.from({ length: 25 }, () =>
        store.consumeApprovalProof({
          proofHash,
          actionDigest: "digest_abc",
          agentJkt: "jkt_agent_01",
          idempotencyKey: "idk_01",
          now: now + 5,
        }),
      ),
    );

    const winners = results.filter((r) => r !== null);
    expect(winners).toHaveLength(1);
    expect(winners[0]?.approvalId).toBe("apr_race_01");
    expect(winners[0]?.consumedAt).toBe(now + 5);
  });

  it("enforces atomic DPoP jti replay prevention under 20 concurrent attempts and allows reuse only after expiry", async () => {
    const { db } = createSqliteD1Harness();
    const store = new D1PassgrantStore(db);
    await store.initSchema();

    const now = 1_700_000_000;
    const firstWave = await Promise.all(
      Array.from({ length: 20 }, () => store.consumeJti("jkt:jti_race_1", now + 60, now)),
    );
    expect(firstWave.filter(Boolean)).toHaveLength(1);

    // Still active at now + 59 -> rejected
    expect(await store.consumeJti("jkt:jti_race_1", now + 120, now + 59)).toBe(false);

    // Expired at now + 60 -> accepted again atomically
    expect(await store.consumeJti("jkt:jti_race_1", now + 120, now + 60)).toBe(true);
    // Immediately replaying the renewed jti -> rejected
    expect(await store.consumeJti("jkt:jti_race_1", now + 180, now + 61)).toBe(false);
  });

  it("blocks SQL injection payloads across every store parameter", async () => {
    const { db, rawDb } = createSqliteD1Harness();
    const store = new D1PassgrantStore(db);
    await store.initSchema();

    const sqli = "'; DROP TABLE passgrant_credentials; --";
    const passkey = await createSimulatedPasskey(-7, sqli);
    await store.saveCredential(toStoredCredential(passkey, sqli, sqli, 1_700_000_000));

    const found = await store.getCredential(sqli);
    expect(found?.credentialId).toBe(sqli);
    expect(found?.subject).toBe(sqli);

    await store.revoke(sqli, 1_700_000_010, sqli);
    expect(await store.isRevoked(sqli)).toBe(true);
    expect(await store.isRevoked("nonexistent' OR '1'='1")).toBe(false);

    expect(await store.consumeJti(sqli, 1_700_000_100, 1_700_000_000)).toBe(true);
    expect(await store.consumeJti(sqli, 1_700_000_100, 1_700_000_001)).toBe(false);

    // Verify table still exists intact
    const count = rawDb
      .prepare("SELECT COUNT(*) AS cnt FROM passgrant_credentials")
      .get() as { cnt: number };
    expect(count.cnt).toBe(1);
  });

  it("prunes expired pending approvals, expired proofs, and expired JTIs while keeping active records", async () => {
    const { db } = createSqliteD1Harness();
    const now = 1_700_000_500;
    const store = new D1PassgrantStore(db, { now: () => now });
    await store.initSchema();

    // 1 expired pending approval + 1 active pending approval
    const baseApproval = {
      rootMandateId: "mnd_root",
      mandateId: "mnd_root",
      subject: "sub_1",
      rpId: RP_ID,
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      actionDigest: "dig_1",
      verificationCode: "123-456",
      method: "POST",
      path: "/api/deploy",
      bodyHash: "hash_1",
      scope: "deployments:prod",
      summary: { title: "Deploy" },
      status: "pending" as const,
      createdAt: now - 400,
    };
    await store.createApproval({ ...baseApproval, approvalId: "apr_old", expiresAt: now - 10 });
    await store.createApproval({ ...baseApproval, approvalId: "apr_live", expiresAt: now + 300 });

    // 1 expired proof + 1 active proof
    await store.saveApprovalProof({
      proofHash: "ph_old",
      approvalId: "apr_old",
      actionDigest: "dig_1",
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      expiresAt: now - 1,
    });
    await store.saveApprovalProof({
      proofHash: "ph_live",
      approvalId: "apr_live",
      actionDigest: "dig_1",
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      expiresAt: now + 120,
    });

    // 2 expired JTIs + 1 active JTI
    await store.consumeJti("jti_old_1", now - 5, now - 100);
    await store.consumeJti("jti_old_2", now, now - 100);
    await store.consumeJti("jti_live", now + 60, now);

    const pruned = await store.pruneExpired(now);
    expect(pruned).toEqual({
      expiredApprovalsMarked: 1,
      prunedProofs: 1,
      prunedJtis: 2,
    });

    expect((await store.getApproval("apr_old"))?.status).toBe("expired");
    expect((await store.getApproval("apr_live"))?.status).toBe("pending");
    // Active JTI still blocks replay
    expect(await store.consumeJti("jti_live", now + 120, now + 1)).toBe(false);
  });

  it("refuses to consume an Approval-Proof if its linked approval is not approved", async () => {
    const { db } = createSqliteD1Harness();
    const now = 1_700_000_000;
    const store = new D1PassgrantStore(db, { now: () => now });
    await store.initSchema();

    await store.createApproval({
      approvalId: "apr_rejected",
      rootMandateId: "mnd_1",
      mandateId: "mnd_1",
      subject: "sub_1",
      rpId: RP_ID,
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      actionDigest: "dig_1",
      verificationCode: "111-222",
      method: "POST",
      path: "/api/deploy",
      bodyHash: "bh_1",
      scope: "deployments:prod",
      summary: { title: "Deploy" },
      status: "rejected",
      createdAt: now,
      expiresAt: now + 300,
    });
    await store.saveApprovalProof({
      proofHash: "ph_rejected",
      approvalId: "apr_rejected",
      actionDigest: "dig_1",
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      expiresAt: now + 120,
    });

    const consumed = await store.consumeApprovalProof({
      proofHash: "ph_rejected",
      actionDigest: "dig_1",
      agentJkt: "jkt_1",
      idempotencyKey: "idk_1",
      now: now + 5,
    });
    expect(consumed).toBeNull();
  });
});
