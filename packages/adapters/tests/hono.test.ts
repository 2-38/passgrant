import {
  MemoryStore,
  PassgrantAgentClient,
  PassgrantServer,
  computeRevokeChallenge,
  createDpopProof,
  encodeMandateChainHeader,
  generateAgentKeyPair,
  jsonResponse,
} from "@passgrant/core";
import { describe, expect, it } from "vitest";
import {
  type HonoAppLike,
  type HonoContextLike,
  type HonoMiddlewareHandler,
  getPassgrantContext,
  mountPassgrantHonoRoutes,
  passgrantHono,
} from "../src/hono/index.js";
import { issueTestRootMandate, signWebAuthnAssertion } from "./helpers.js";

const RP_ID = "hono.example.com";
const ORIGIN = "https://hono.example.com";
const BASE_URL = "https://hono.example.com/api/passgrant";

/**
 * Lightweight Hono-compatible test router implementing Hono's middleware & route dispatch contract
 * (`c.req.raw`, `c.set`, `c.get`, `c.json`, `next()`, `app.get`, `app.post`, `app.fetch`).
 */
interface TestHonoContext extends HonoContextLike {
  res: Response;
  json(data: unknown, status?: number): Response;
}

function createHonoTestApp() {
  type Handler = (c: TestHonoContext) => Response | Promise<Response>;
  interface RouteEntry {
    method: string;
    pattern: string;
    middlewares: HonoMiddlewareHandler<TestHonoContext>[];
    handler: Handler;
  }

  const routes: RouteEntry[] = [];

  function matchRoute(pattern: string, pathname: string): boolean {
    const pParts = pattern.split("/");
    const pathParts = pathname.split("/");
    if (pParts.length !== pathParts.length) return false;
    return pParts.every((seg, i) => seg.startsWith(":") || seg === pathParts[i]);
  }

  const app: HonoAppLike<TestHonoContext> & {
    get(
      path: string,
      ...handlers: [...HonoMiddlewareHandler<TestHonoContext>[], Handler]
    ): unknown;
    post(
      path: string,
      ...handlers: [...HonoMiddlewareHandler<TestHonoContext>[], Handler]
    ): unknown;
    fetch(request: Request): Promise<Response>;
  } = {
    get(path: string, ...handlers: Array<HonoMiddlewareHandler<TestHonoContext> | Handler>) {
      const handler = handlers[handlers.length - 1] as Handler;
      const middlewares = handlers.slice(0, -1) as HonoMiddlewareHandler<TestHonoContext>[];
      routes.push({ method: "GET", pattern: path, middlewares, handler });
      return app;
    },
    post(path: string, ...handlers: Array<HonoMiddlewareHandler<TestHonoContext> | Handler>) {
      const handler = handlers[handlers.length - 1] as Handler;
      const middlewares = handlers.slice(0, -1) as HonoMiddlewareHandler<TestHonoContext>[];
      routes.push({ method: "POST", pattern: path, middlewares, handler });
      return app;
    },
    async fetch(request: Request): Promise<Response> {
      const pathname = new URL(request.url).pathname;
      const matched = routes.find(
        (r) => r.method === request.method.toUpperCase() && matchRoute(r.pattern, pathname),
      );
      if (!matched) {
        return jsonResponse({ error: "not_found" }, 404);
      }

      const vars = new Map<string, unknown>();
      const ctx: TestHonoContext = {
        req: { raw: request },
        res: new Response(null, { status: 404 }),
        set(key: string, value: unknown) {
          vars.set(key, value);
        },
        get(key: string) {
          return vars.get(key);
        },
        json(data: unknown, status = 200) {
          return jsonResponse(data, status);
        },
      };

      let idx = 0;
      const runChain = async (): Promise<Response> => {
        if (idx < matched.middlewares.length) {
          const mw = matched.middlewares[idx++]!;
          let nextCalled = false;
          const maybeResp = await mw(ctx, async () => {
            nextCalled = true;
            ctx.res = await runChain();
          });
          if (maybeResp instanceof Response) return maybeResp;
          if (nextCalled) return ctx.res;
          return ctx.res;
        }
        return await matched.handler(ctx);
      };

      return await runChain();
    },
  };

  return app;
}

describe("@passgrant/adapters/hono — passgrantHono & mountPassgrantHonoRoutes", () => {
  it("injects mandate/subject/agentJkt, handles Step-Up 428 + SSE + Kill Switch under prefixed basePath", async () => {
    const store = new MemoryStore();
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: BASE_URL,
      store,
      retryAfterMs: 10,
    });

    const { passkey, agentKeyPair, chain, rootMandate, subject } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
    });

    const app = createHonoTestApp();
    mountPassgrantHonoRoutes(app, { server, basePath: "/api/passgrant" });

    app.get(
      "/api/profile",
      passgrantHono({ server, requiredScope: "repo:read" }),
      (c) => {
        const pg = getPassgrantContext(c);
        return c.json({
          subject: c.get("subject"),
          agentJkt: c.get("agentJkt"),
          mandateId: pg.mandate.leafMandateId,
          sameMandate: c.get("mandate") === pg.mandate,
        });
      },
    );

    let deployExecutions = 0;
    app.post(
      "/api/deploy",
      passgrantHono({
        server,
        requiredScope: "deployments:prod",
        summarize: (ctx) => {
          const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as { release: string };
          return { title: `Deploy ${parsed.release}`, risk: "high" };
        },
      }),
      async (c) => {
        deployExecutions++;
        const body = (await c.req.raw.json()) as { release: string };
        return c.json({
          ok: true,
          release: body.release,
          subject: c.get("subject"),
          approvalId: c.get("approvalId"),
        });
      },
    );

    const client = new PassgrantAgentClient({
      keyPair: agentKeyPair,
      chain,
      fetch: (input, init) => app.fetch(input instanceof Request ? input : new Request(String(input), init)),
    });

    // 1. Direct scope injects mandate, subject, agentJkt into Hono context
    const profileRes = await client.fetch("https://hono.example.com/api/profile");
    expect(profileRes.status).toBe(200);
    expect(await profileRes.json()).toEqual({
      subject,
      agentJkt: agentKeyPair.jkt,
      mandateId: rootMandate.payload.mandateId,
      sameMandate: true,
    });

    // 2. Step-Up flow via SSE (`waitMode: "sse"`) on prefixed `/api/passgrant/approvals/:id/events`
    const deployRes = await client.fetch("https://hono.example.com/api/deploy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ release: "v3.1.0" }),
      waitMode: "sse",
      onApprovalRequired: async (info) => {
        // Verify GET /api/passgrant/approvals/:id works
        const getApprovalRes = await app.fetch(
          new Request(`${BASE_URL}/approvals/${info.approvalId}`),
        );
        expect(getApprovalRes.status).toBe(200);

        // Schedule decision asynchronously so SSE stream receives it live
        setTimeout(async () => {
          const assertion = await signWebAuthnAssertion({
            passkey,
            rpId: RP_ID,
            origin: ORIGIN,
            challenge: info.actionDigest,
          });
          await app.fetch(
            new Request(`${BASE_URL}/approvals/${info.approvalId}/decide`, {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ decision: "approve", assertion }),
            }),
          );
        }, 25);
      },
    });
    expect(deployRes.status).toBe(200);
    expect(deployExecutions).toBe(1);
    expect(await deployRes.json()).toMatchObject({
      ok: true,
      release: "v3.1.0",
      subject,
    });

    // 3. O(1) Kill Switch via mounted POST /api/passgrant/mandates/:id/revoke
    const revokeChallenge = await computeRevokeChallenge(rootMandate.payload.mandateId);
    const revokeAssertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: revokeChallenge,
    });
    const revokeRes = await app.fetch(
      new Request(`${BASE_URL}/mandates/${rootMandate.payload.mandateId}/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ assertion: revokeAssertion, reason: "stop_now" }),
      }),
    );
    expect(revokeRes.status).toBe(200);

    const statusAfterRevoke = await app.fetch(
      new Request(`${BASE_URL}/mandates/${rootMandate.payload.mandateId}`),
    );
    expect(statusAfterRevoke.status).toBe(200);
    expect(await statusAfterRevoke.json()).toMatchObject({ revoked: true });

    const blocked = await client.fetch("https://hono.example.com/api/profile");
    expect(blocked.status).toBe(401);
  });

  it("blocks concurrent Approval-Proof replay, body tampering, JTI reuse, and privilege escalation", async () => {
    const store = new MemoryStore();
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: BASE_URL,
      store,
      retryAfterMs: 10,
    });

    const { passkey, agentKeyPair, chain } = await issueTestRootMandate({
      store,
      rpId: RP_ID,
      origin: ORIGIN,
      scopes: ["repo:read"],
      stepUpScopes: ["deployments:prod"],
    });

    const app = createHonoTestApp();
    mountPassgrantHonoRoutes(app, { server, basePath: "/api/passgrant" });

    let handlerHits = 0;
    app.post(
      "/api/deploy",
      passgrantHono({
        server,
        requiredScope: "deployments:prod",
        summarize: (ctx) => ({ title: `Deploy ${new TextDecoder().decode(ctx.bodyBytes)}` }),
      }),
      (c) => {
        handlerHits++;
        return c.json({ ok: true, approvalId: c.get("approvalId") });
      },
    );
    app.post(
      "/api/admin-purge",
      passgrantHono({ server, requiredScope: "admin:purge" }),
      (c) => c.json({ purged: true }),
    );
    app.get(
      "/api/boom",
      passgrantHono({ server, requiredScope: "repo:read" }),
      () => {
        throw new Error("downstream_hono_error");
      },
    );

    const client = new PassgrantAgentClient({
      keyPair: agentKeyPair,
      chain,
      fetch: (input, init) => app.fetch(input instanceof Request ? input : new Request(String(input), init)),
    });

    // 1. Privilege escalation blocked (403 insufficient_scope)
    const esc = await client.fetch("https://hono.example.com/api/admin-purge", { method: "POST" });
    expect(esc.status).toBe(403);
    expect((await esc.json()) as { error: string }).toMatchObject({ error: "insufficient_scope" });

    // 2. Downstream handler error is NOT swallowed by passgrantHono
    await expect(client.fetch("https://hono.example.com/api/boom")).rejects.toThrow(
      "downstream_hono_error",
    );

    // 3. Request Step-Up (autoWaitForApproval: false)
    const payloadStr = JSON.stringify({ release: "v4.0.0" });
    const idk = "idk_hono_race_1";
    const first = await client.fetch("https://hono.example.com/api/deploy", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payloadStr,
      idempotencyKey: idk,
      autoWaitForApproval: false,
    });
    expect(first.status).toBe(428);
    const info = (await first.json()) as { approvalId: string; actionDigest: string; pollUrl: string };

    // Approve via Passkey
    const assertion = await signWebAuthnAssertion({
      passkey,
      rpId: RP_ID,
      origin: ORIGIN,
      challenge: info.actionDigest,
    });
    const decideRes = await app.fetch(
      new Request(`${BASE_URL}/approvals/${info.approvalId}/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ decision: "approve", assertion }),
      }),
    );
    expect(decideRes.status).toBe(200);

    // Poll status to retrieve Approval-Proof
    const statusRes = await client.sendSignedRequest(info.pollUrl, "GET");
    expect(statusRes.status).toBe(200);
    const { approvalProof } = (await statusRes.json()) as { approvalProof: string };
    expect(approvalProof).toBeTruthy();

    // 4. Body tampering attempt with valid Approval-Proof MUST fail (403) and NOT consume proof
    const tampered = await client.sendSignedRequest(
      "https://hono.example.com/api/deploy",
      "POST",
      new TextEncoder().encode(JSON.stringify({ release: "v4.0.0-EVIL" })),
      {
        "Content-Type": "application/json",
        "Idempotency-Key": idk,
        "Approval-Proof": approvalProof,
      },
    );
    expect(tampered.status).toBe(403);
    expect(handlerHits).toBe(0);

    // 5. Concurrent parallel replay of the valid Approval-Proof (10 simultaneous retries) -> strictly 1 succeeds!
    const race = await Promise.all(
      Array.from({ length: 10 }, () =>
        client.sendSignedRequest(
          "https://hono.example.com/api/deploy",
          "POST",
          new TextEncoder().encode(payloadStr),
          {
            "Content-Type": "application/json",
            "Idempotency-Key": idk,
            "Approval-Proof": approvalProof,
          },
        ),
      ),
    );
    expect(race.filter((r) => r.status === 200)).toHaveLength(1);
    expect(race.filter((r) => r.status === 403)).toHaveLength(9);
    expect(handlerHits).toBe(1);

    // 6. DPoP JTI reuse attack -> 401 dpop_replay
    const url = "https://hono.example.com/api/admin-purge";
    const { proof } = await createDpopProof({
      keyPair: agentKeyPair,
      method: "POST",
      url,
      jti: "jti_replayed_12345",
    });
    const reqInit = {
      method: "POST",
      headers: {
        "X-Passgrant-Mandate": encodeMandateChainHeader(chain),
        DPoP: proof,
      },
    };
    const r1 = await app.fetch(new Request(url, reqInit));
    expect(r1.status).toBe(403); // passes DPoP, hits insufficient_scope
    const r2 = await app.fetch(new Request(url, reqInit));
    expect(r2.status).toBe(401);
    expect((await r2.json()) as { error: string }).toMatchObject({ error: "dpop_replay" });

    // Unused variable guard for helper check
    expect(await generateAgentKeyPair("ES256")).toBeTruthy();
  });

  it("supports root basePath ('') and throws a clear error if getPassgrantContext is called without middleware", async () => {
    const store = new MemoryStore();
    const server = new PassgrantServer({
      rpId: RP_ID,
      expectedOrigins: [ORIGIN],
      baseUrl: "https://hono.example.com",
      store,
      retryAfterMs: 10,
    });

    const app = createHonoTestApp();
    mountPassgrantHonoRoutes(app, { server });
    app.get("/api/unprotected", (c) => {
      getPassgrantContext(c);
      return c.json({ ok: true });
    });

    const notFoundApproval = await app.fetch(
      new Request("https://hono.example.com/approvals/apr_missing"),
    );
    expect(notFoundApproval.status).toBe(404);

    await expect(
      app.fetch(new Request("https://hono.example.com/api/unprotected")),
    ).rejects.toThrow("Passgrant context");
  });
});
