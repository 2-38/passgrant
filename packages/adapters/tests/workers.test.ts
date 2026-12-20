import {
  PassgrantAgentClient,
  computeRevokeChallenge,
  createDpopProof,
  encodeMandateChainHeader,
  generateAgentKeyPair,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { type D1Database, D1PassgrantStore } from "../src/d1/index.js";
import { createWorkersPassgrantHandler } from "../src/workers/index.js";
import {
  createSqliteD1Harness,
  issueTestRootMandate,
  signWebAuthnAssertion,
} from "./helpers.js";

const RP_ID = "worker.example.com";
const ORIGIN = "https://worker.example.com";
const BASE_URL = "https://worker.example.com";

interface WorkerEnv {
  DB: D1Database;
  ENV_NAME: string;
}

describe("@passgrant/adapters/workers — createWorkersPassgrantHandler (Cloudflare Workers + D1)", () => {
  it("auto-wires D1 from env, routes params, runs Sub-Mandate Step-Up + concurrent replay + attack defenses", async () => {
    const { db, rawDb } = createSqliteD1Harness();
    const d1Store = new D1PassgrantStore(db);
    await d1Store.initSchema();

    const env: WorkerEnv = { DB: db, ENV_NAME: "production" };
    const sentMessages: Array<{ channel: string; text: string; approvalId?: string }> = [];

    const worker = createWorkersPassgrantHandler<WorkerEnv>({
      d1: (e) => e.DB,
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: BASE_URL,
      retryAfterMs: 10,
      routes: [
        {
          method: "GET",
          path: "/api/channels/:channel",
          requiredScope: "messages:read",
          handler: async (_req, ctx, workerEnv) =>
            Response.json({
              channel: ctx.params.channel,
              subject: ctx.subject,
              env: workerEnv.ENV_NAME,
              depth: ctx.mandate.depth,
            }),
        },
        {
          method: "POST",
          path: "/api/channels/:channel/send",
          requiredScope: "messages:send",
          extractAmount: (ctx) => {
            const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as {
              amount?: number;
              currency?: string;
            };
            return typeof parsed.amount === "number"
              ? { amount: parsed.amount, currency: parsed.currency }
              : null;
          },
          summarize: (ctx) => {
            const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as { text: string };
            return { title: `Send message: ${parsed.text}`, risk: "high" };
          },
          handler: async (req, ctx) => {
            const parsed = (await req.json()) as { text: string };
            sentMessages.push({
              channel: ctx.params.channel!,
              text: parsed.text,
              approvalId: ctx.approvalId,
            });
            return Response.json({
              sent: true,
              channel: ctx.params.channel,
              approvalId: ctx.approvalId,
            });
          },
        },
      ],
      fallback: () => Response.json({ error: "custom_not_found" }, { status: 404 }),
    });

    const { passkey, agentKeyPair, chain, rootMandate, subject } = await issueTestRootMandate({
      store: d1Store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["messages:read"],
      stepUpScopes: ["messages:send"],
      constraints: { maxAmount: 5000, currency: "JPY" },
      maxDepth: 2,
    });

    // Offline Sub-Mandate with tighter maxAmount (1000 JPY)
    const subKey = await generateAgentKeyPair("Ed25519");
    const rootClient = new PassgrantAgentClient({ keyPair: agentKeyPair, chain });
    const { childChain } = await rootClient.delegateSubMandate({
      childPublicKey: subKey.publicJwk,
      scopes: ["messages:read"],
      stepUpScopes: ["messages:send"],
      constraints: { maxAmount: 1000, currency: "JPY" },
      maxDepth: 0,
      expiresAt: rootMandate.payload.expiresAt - 60,
    });

    const workerFetch: typeof fetch = (input, init) =>
      worker.fetch(input instanceof Request ? input : new Request(String(input), init), env);

    const subClient = new PassgrantAgentClient({
      keyPair: subKey,
      chain: childChain,
      fetch: workerFetch,
    });

    // 1. Direct scope GET with path param + env binding
    const getRes = await subClient.fetch(`${BASE_URL}/api/channels/general`);
    expect(getRes.status).toBe(200);
    expect(await getRes.json()).toEqual({
      channel: "general",
      subject,
      env: "production",
      depth: 1,
    });

    // 2. Fallback route works
    const fallbackRes = await worker.fetch(new Request(`${BASE_URL}/unknown`), env);
    expect(fallbackRes.status).toBe(404);
    expect(await fallbackRes.json()).toEqual({ error: "custom_not_found" });

    // 3. Constraint escalation attack: Sub-Mandate attempts amount > 1000 JPY -> 403
    const overLimit = await subClient.fetch(`${BASE_URL}/api/channels/general/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "Over limit", amount: 2500, currency: "JPY" }),
      autoWaitForApproval: false,
    });
    expect(overLimit.status).toBe(403);
    expect(await overLimit.json()).toMatchObject({ error: "amount_exceeds_mandate" });

    // 4. Step-Up 428 + WebAuthn Approval + Concurrent 15x replay race -> strictly 1 succeeds!
    const validBody = JSON.stringify({
      text: "Hello'; DROP TABLE passgrant_approvals; --",
      amount: 500,
      currency: "JPY",
    });
    const idk = "idk_worker_race_01";
    const r428 = await subClient.fetch(`${BASE_URL}/api/channels/general/send`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: validBody,
      idempotencyKey: idk,
      autoWaitForApproval: false,
    });
    expect(r428.status).toBe(428);
    const info = (await r428.json()) as {
      approvalId: string;
      actionDigest: string;
      pollUrl: string;
    };

    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: info.actionDigest,
    });
    const decideRes = await workerFetch(`${BASE_URL}/approvals/${info.approvalId}/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "approve", assertion }),
    });
    expect(decideRes.status).toBe(200);

    const statusRes = await subClient.sendSignedRequest(info.pollUrl, "GET");
    const { approvalProof } = (await statusRes.json()) as { approvalProof: string };

    // Tampered body attack rejected before consuming proof
    const tampered = await subClient.sendSignedRequest(
      `${BASE_URL}/api/channels/general/send`,
      "POST",
      new TextEncoder().encode(JSON.stringify({ text: "TAMPERED", amount: 500, currency: "JPY" })),
      {
        "Content-Type": "application/json",
        "Idempotency-Key": idk,
        "Approval-Proof": approvalProof,
      },
    );
    expect(tampered.status).toBe(403);

    // 15 parallel replay requests -> strictly 1 succeeds!
    const race = await Promise.all(
      Array.from({ length: 15 }, () =>
        subClient.sendSignedRequest(
          `${BASE_URL}/api/channels/general/send`,
          "POST",
          new TextEncoder().encode(validBody),
          {
            "Content-Type": "application/json",
            "Idempotency-Key": idk,
            "Approval-Proof": approvalProof,
          },
        ),
      ),
    );
    expect(race.filter((r) => r.status === 200)).toHaveLength(1);
    expect(race.filter((r) => r.status === 403)).toHaveLength(14);
    expect(sentMessages).toHaveLength(1);
    expect(sentMessages[0]?.text).toBe("Hello'; DROP TABLE passgrant_approvals; --");

    // Verify SQLite/D1 approvals table survived SQL injection payload intact
    const rowCount = rawDb
      .prepare("SELECT COUNT(*) AS cnt FROM passgrant_approvals")
      .get() as { cnt: number };
    expect(rowCount.cnt).toBe(1);

    // 5. DPoP JTI replay attack -> 401 dpop_replay
    const dpopUrl = `${BASE_URL}/api/channels/general`;
    const { proof } = await createDpopProof({
      keyPair: subKey,
      method: "GET",
      url: dpopUrl,
      jti: "jti_worker_replay_1",
    });
    const req1 = await worker.fetch(
      new Request(dpopUrl, {
        method: "GET",
        headers: {
          "X-Passgrant-Mandate": encodeMandateChainHeader(childChain),
          DPoP: proof,
        },
      }),
      env,
    );
    expect(req1.status).toBe(200);
    const req2 = await worker.fetch(
      new Request(dpopUrl, {
        method: "GET",
        headers: {
          "X-Passgrant-Mandate": encodeMandateChainHeader(childChain),
          DPoP: proof,
        },
      }),
      env,
    );
    expect(req2.status).toBe(401);
    expect(await req2.json()).toMatchObject({ error: "dpop_replay" });

    // 6. O(1) Root Kill Switch revokes offline Sub-Mandate immediately
    const revokeChallenge = await computeRevokeChallenge(rootMandate.payload.mandateId);
    const revokeAssertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: revokeChallenge,
    });
    const revokeRes = await workerFetch(
      `${BASE_URL}/mandates/${rootMandate.payload.mandateId}/revoke`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assertion: revokeAssertion }),
      },
    );
    expect(revokeRes.status).toBe(200);

    const postRevoke = await subClient.fetch(`${BASE_URL}/api/channels/general`);
    expect(postRevoke.status).toBe(401);
    expect(await postRevoke.json()).toMatchObject({ error: "mandate_revoked" });
  });

  it("supports pre-configured server, prefixed basePath, SSE Step-Up, wildcard & RegExp routes", async () => {
    const { db } = createSqliteD1Harness();
    const store = new D1PassgrantStore(db);
    await store.initSchema();

    const { PassgrantServer } = await import("@passgrant/core");
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: `${BASE_URL}/pg`,
      store,
      retryAfterMs: 10,
    });

    const { passkey, agentKeyPair, chain } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["files:read"],
      stepUpScopes: ["files:write"],
    });

    const worker = createWorkersPassgrantHandler({
      server,
      basePath: "/pg",
      routes: [
        {
          method: ["GET", "HEAD"],
          path: "/files/*",
          requiredScope: "files:read",
          handler: async (_req, ctx) => Response.json({ wildcard: ctx.params["*"] }),
        },
        {
          method: "POST",
          path: /^\/regex\/(?<slug>[a-z0-9-]+)$/,
          requiredScope: "files:write",
          handler: async (_req, ctx) =>
            Response.json({ slug: ctx.params.slug, approvalId: ctx.approvalId }),
        },
      ],
    });

    const workerFetch: typeof fetch = (input, init) =>
      worker.fetch(input instanceof Request ? input : new Request(String(input), init));

    const client = new PassgrantAgentClient({
      keyPair: agentKeyPair,
      chain,
      fetch: workerFetch,
    });

    const wcRes = await client.fetch(`${BASE_URL}/files/docs/readme.md`);
    expect(wcRes.status).toBe(200);
    expect(await wcRes.json()).toEqual({ wildcard: "docs/readme.md" });

    const rxRes = await client.fetch(`${BASE_URL}/regex/release-42`, {
      method: "POST",
      waitMode: "sse",
      onApprovalRequired: async (info) => {
        setTimeout(async () => {
          const assertion = await signWebAuthnAssertion({
            passkey,
            rpId: RP_ID,
            origin: ORIGIN,
            challenge: info.actionDigest,
          });
          await workerFetch(`${BASE_URL}/pg/approvals/${info.approvalId}/decide`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ decision: "approve", assertion }),
          });
        }, 20);
      },
    });
    expect(rxRes.status).toBe(200);
    expect(await rxRes.json()).toMatchObject({ slug: "release-42" });
  });
});
