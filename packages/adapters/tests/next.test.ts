import {
  MemoryStore,
  PassgrantAgentClient,
  PassgrantServer,
  computeRevokeChallenge,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import { createPassgrantNextHandlers, withPassgrant } from "../src/next/index.js";
import { issueTestRootMandate, signWebAuthnAssertion } from "./helpers.js";

const RP_ID = "next.example.com";
const ORIGIN = "https://next.example.com";
const PASSGRANT_BASE_URL = "https://next.example.com/api/passgrant";

describe("@passgrant/adapters/next — withPassgrant & createPassgrantNextHandlers", () => {
  it("wraps Next.js App Router GET/POST/DELETE route handlers and mounts catch-all protocol routes in 1 line", async () => {
    const store = new MemoryStore();
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: PASSGRANT_BASE_URL,
      store,
      retryAfterMs: 10,
    });

    const { passkey, agentKeyPair, chain, rootMandate, subject } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["items:read"],
      stepUpScopes: ["items:delete"],
    });

    // Catch-all route `app/api/passgrant/[...route]/route.ts` with auto-detected basePath!
    const passgrantHandlers = createPassgrantNextHandlers({ server });

    // Protected GET route `app/api/items/[id]/route.ts` (Next 15 Promise params)
    const GET = withPassgrant(
      async (_req, ctx) => {
        const params = await ctx.params;
        return Response.json({
          id: params?.id,
          subject: ctx.subject,
          agentJkt: ctx.agentJkt,
          mandateId: ctx.mandate.leafMandateId,
        });
      },
      { server, requiredScope: "items:read" },
    );

    // Protected DELETE route with Step-Up
    let deletedIds: string[] = [];
    const DELETE = withPassgrant(
      async (_req, ctx) => {
        const params = await ctx.params;
        const id = String(params?.id ?? "");
        deletedIds.push(id);
        return Response.json({ deleted: id, approvalId: ctx.approvalId });
      },
      {
        server,
        requiredScope: "items:delete",
        summarize: (ctx) => ({ title: `Delete resource ${ctx.path}`, risk: "high" }),
      },
    );

    // Protected POST route forcing Step-Up even for direct scope (`stepUp: true`)
    const POST = withPassgrant(
      async (_req, ctx) => Response.json({ created: true, approvalId: ctx.approvalId }),
      { server, requiredScope: "items:read", stepUp: true },
    );

    const nextFetch: typeof fetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const pathname = new URL(req.url).pathname;

      if (pathname.startsWith("/api/passgrant/")) {
        return req.method === "POST"
          ? passgrantHandlers.POST(req, { params: Promise.resolve({ route: pathname.split("/").slice(3) }) })
          : passgrantHandlers.GET(req, { params: Promise.resolve({ route: pathname.split("/").slice(3) }) });
      }

      const itemMatch = /^\/api\/items\/([^/]+)$/.exec(pathname);
      if (itemMatch) {
        const routeCtx = { params: Promise.resolve({ id: itemMatch[1]! }) };
        if (req.method === "GET") return GET(req, routeCtx);
        if (req.method === "DELETE") return DELETE(req, routeCtx);
      }

      if (pathname === "/api/items" && req.method === "POST") {
        return POST(req);
      }

      return Response.json({ error: "not_found" }, { status: 404 });
    };

    const client = new PassgrantAgentClient({ keyPair: agentKeyPair, chain, fetch: nextFetch });

    // 1. GET with Next 15 Promise params
    const getRes = await client.fetch("https://next.example.com/api/items/item_77");
    expect(getRes.status).toBe(200);
    expect(await getRes.json()).toEqual({
      id: "item_77",
      subject,
      agentJkt: agentKeyPair.jkt,
      mandateId: rootMandate.payload.mandateId,
    });

    // 2. POST with `stepUp: true` forces 428 even though `items:read` is a direct scope
    const forced428 = await client.fetch("https://next.example.com/api/items", {
      method: "POST",
      autoWaitForApproval: false,
    });
    expect(forced428.status).toBe(428);

    // 3. DELETE triggers 428 -> Passkey approve -> agent polls catch-all handler -> succeeds
    const delRes = await client.fetch("https://next.example.com/api/items/item_77", {
      method: "DELETE",
      onApprovalRequired: async (info) => {
        const assertion = await signWebAuthnAssertion({
          passkey,
          rpId: RP_ID,
          origin: ORIGIN,
          challenge: info.actionDigest,
        });
        const decideRes = await nextFetch(`${PASSGRANT_BASE_URL}/approvals/${info.approvalId}/decide`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ decision: "approve", assertion }),
        });
        expect(decideRes.status).toBe(200);
      },
    });
    expect(delRes.status).toBe(200);
    expect(deletedIds).toEqual(["item_77"]);

    // 4. Kill Switch through catch-all handler invalidates subsequent requests
    const revokeChallenge = await computeRevokeChallenge(rootMandate.payload.mandateId);
    const revokeAssertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: revokeChallenge,
    });
    const revokeRes = await nextFetch(
      `${PASSGRANT_BASE_URL}/mandates/${rootMandate.payload.mandateId}/revoke`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assertion: revokeAssertion }),
      },
    );
    expect(revokeRes.status).toBe(200);

    const postKill = await client.fetch("https://next.example.com/api/items/item_77");
    expect(postKill.status).toBe(401);
  });

  it("enforces explicit basePath isolation and blocks concurrent proof replay in Next.js routes", async () => {
    const store = new MemoryStore();
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: "https://next.example.com/v1/auth",
      store,
      retryAfterMs: 10,
    });

    const { passkey, agentKeyPair, chain } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: [],
      stepUpScopes: ["payments:send"],
    });

    const authHandlers = createPassgrantNextHandlers({ server, basePath: "/v1/auth" });

    // Wrong prefix must 404 when explicit basePath is configured
    const wrongPrefix = await authHandlers.GET(
      new Request("https://next.example.com/other/approvals/apr_1"),
    );
    expect(wrongPrefix.status).toBe(404);

    let payCount = 0;
    const payRoute = withPassgrant(
      async () => {
        payCount++;
        return Response.json({ paid: true });
      },
      { server, requiredScope: "payments:send" },
    );

    const client = new PassgrantAgentClient({
      keyPair: agentKeyPair,
      chain,
      fetch: async (input, init) => {
        const req = input instanceof Request ? input : new Request(String(input), init);
        if (new URL(req.url).pathname.startsWith("/v1/auth/")) {
          return req.method === "POST" ? authHandlers.POST(req) : authHandlers.GET(req);
        }
        return payRoute(req);
      },
    });

    const body = JSON.stringify({ to: "acct_1", amount: 100 });
    const idk = "idk_next_concurrent";
    const r428 = await client.fetch("https://next.example.com/api/pay", {
      method: "POST",
      body,
      idempotencyKey: idk,
      autoWaitForApproval: false,
    });
    expect(r428.status).toBe(428);
    const info = (await r428.json()) as { approvalId: string; actionDigest: string; pollUrl: string };

    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: info.actionDigest,
    });
    await authHandlers.POST(
      new Request(`https://next.example.com/v1/auth/approvals/${info.approvalId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", assertion }),
      }),
    );

    const poll = await client.sendSignedRequest(info.pollUrl, "GET");
    const { approvalProof } = (await poll.json()) as { approvalProof: string };

    // 12 concurrent replay requests -> strictly 1 succeeds!
    const retries = await Promise.all(
      Array.from({ length: 12 }, () =>
        client.sendSignedRequest(
          "https://next.example.com/api/pay",
          "POST",
          new TextEncoder().encode(body),
          {
            "Idempotency-Key": idk,
            "Approval-Proof": approvalProof,
          },
        ),
      ),
    );
    expect(retries.filter((r) => r.status === 200)).toHaveLength(1);
    expect(retries.filter((r) => r.status === 403)).toHaveLength(11);
    expect(payCount).toBe(1);
  });
});
