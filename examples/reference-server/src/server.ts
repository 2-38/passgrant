import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { handleApproverWebRequest } from "@passgrant/approver-web";
import {
  type ActionSummary,
  MemoryStore,
  PassgrantError,
  PassgrantServer,
  type PublicJwk,
  type RootMandateEnvelope,
  type WebAuthnRegistrationPayload,
  base64UrlEncode,
  buildRootMandateEnvelope,
  computeJwkThumbprint,
  computeMandateDigest,
  createRootMandatePayload,
  errorToResponse,
  jsonResponse,
  randomBytes,
  verifyMandateChain,
  verifyWebAuthnRegistration,
} from "@passgrant/core";

export interface ReferenceAppOptions {
  rpId: string;
  expectedOrigins: string[];
  baseUrl: string;
  store?: MemoryStore;
}

export interface ReferenceApp {
  store: MemoryStore;
  passgrant: PassgrantServer;
  fetch: (request: Request) => Promise<Response>;
  deploymentsLog: Array<{ approvalId?: string; release: string; environment: string; amount?: number }>;
}

/**
 * Pure Web Standard fetch handler — runs identically on Node 20+, Cloudflare Workers, Deno, and Bun.
 */
export function createReferenceApp(options: ReferenceAppOptions): ReferenceApp {
  const store = options.store ?? new MemoryStore();
  const pendingRegChallenges = new Map<string, { subject: string; expiresAt: number }>();
  const deploymentsLog: Array<{ approvalId?: string; release: string; environment: string; amount?: number }> = [];

  const passgrant = new PassgrantServer({
    rpId: options.rpId,
    expectedOrigins: options.expectedOrigins,
    baseUrl: options.baseUrl,
    store,
    retryAfterMs: 100,
  });

  const handleStatus = passgrant.protect({ scope: "repo:read" }, async (_req, ctx) => {
    return jsonResponse({
      ok: true,
      subject: ctx.mandate.subject,
      rootMandateId: ctx.mandate.rootMandateId,
      leafMandateId: ctx.mandate.leafMandateId,
      depth: ctx.mandate.depth,
      scopes: ctx.mandate.scopes,
      stepUpScopes: ctx.mandate.stepUpScopes,
    });
  });

  const handleAdminPurge = passgrant.protect({ scope: "admin:purge" }, async () => {
    return jsonResponse({ purged: true });
  });

  const handleDeploy = passgrant.protect(
    {
      scope: "deployments:prod",
      extractAmount: (ctx) => {
        try {
          const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as {
            amount?: number;
            currency?: string;
          };
          if (typeof parsed.amount === "number") {
            return { amount: parsed.amount, currency: parsed.currency };
          }
        } catch {
          // ignore
        }
        return null;
      },
      buildSummary: (ctx): ActionSummary => {
        let parsed: Record<string, unknown> = {};
        try {
          parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as Record<string, unknown>;
        } catch {
          // ignore
        }
        const release = String(parsed.release ?? "unknown");
        const environment = String(parsed.environment ?? "production");
        const agentName = String(parsed.agentName ?? "Release Sub-Agent");
        const amount =
          typeof parsed.amount === "number"
            ? `${parsed.amount.toLocaleString("en-US")} ${String(parsed.currency ?? "JPY")}`
            : undefined;
        return {
          title: `Deploy ${release} to ${environment}`,
          description: `Production rollout requested via delegated mandate (${ctx.mandate.leafMandateId}).`,
          agentName,
          resource: `cluster/${environment}`,
          amount,
          risk: "high",
          fields: [
            { label: "Release", value: release },
            { label: "Environment", value: environment },
            { label: "Delegation Depth", value: String(ctx.mandate.depth) },
          ],
        };
      },
    },
    async (_req, ctx) => {
      const parsed = JSON.parse(new TextDecoder().decode(ctx.bodyBytes)) as {
        release?: string;
        environment?: string;
        amount?: number;
      };
      const entry = {
        approvalId: ctx.approvalId,
        release: String(parsed.release ?? "unknown"),
        environment: String(parsed.environment ?? "production"),
        amount: typeof parsed.amount === "number" ? parsed.amount : undefined,
      };
      deploymentsLog.push(entry);
      return jsonResponse({
        ok: true,
        deployed: true,
        ...entry,
      });
    },
  );

  async function fetchHandler(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    try {
      // Health check
      if (pathname === "/health" && request.method === "GET") {
        return jsonResponse({ ok: true, rpId: options.rpId });
      }

      // Demo WebAuthn registration options
      if (pathname === "/demo/register/options" && request.method === "POST") {
        const body = (await request.json()) as { subject?: string; displayName?: string };
        const subject = body.subject || "sub_demo_user";
        const challenge = base64UrlEncode(randomBytes(32));
        pendingRegChallenges.set(challenge, {
          subject,
          expiresAt: Math.floor(Date.now() / 1000) + 300,
        });
        return jsonResponse({
          challenge,
          rp: { id: options.rpId, name: "Passgrant Reference" },
          user: {
            id: base64UrlEncode(new TextEncoder().encode(subject)),
            name: subject,
            displayName: body.displayName || "Passgrant User",
          },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
          ],
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required",
          },
          timeout: 60000,
          attestation: "none",
        });
      }

      // Demo WebAuthn registration verify
      if (pathname === "/demo/register/verify" && request.method === "POST") {
        const body = (await request.json()) as {
          challenge: string;
          registration: WebAuthnRegistrationPayload;
          label?: string;
        };
        const pending = pendingRegChallenges.get(body.challenge);
        if (!pending) {
          throw new PassgrantError("unknown_challenge", "Registration challenge not found or expired", 400);
        }
        pendingRegChallenges.delete(body.challenge);

        const verified = await verifyWebAuthnRegistration({
          registration: body.registration,
          expectedChallenge: body.challenge,
          expectedRpId: options.rpId,
          expectedOrigins: options.expectedOrigins,
        });

        await store.saveCredential({
          credentialId: verified.credentialId,
          subject: pending.subject,
          rpId: options.rpId,
          alg: verified.alg,
          publicKeyJwk: verified.publicKeyJwk,
          signCount: verified.signCount,
          label: body.label ?? "Browser Passkey",
          createdAt: Math.floor(Date.now() / 1000),
        });

        return jsonResponse({
          ok: true,
          credentialId: verified.credentialId,
          subject: pending.subject,
          alg: verified.alg,
        });
      }

      // Demo Root Mandate prepare
      if (pathname === "/demo/mandates/prepare" && request.method === "POST") {
        const body = (await request.json()) as {
          subject: string;
          agentPublicKey: PublicJwk;
          scopes: string[];
          stepUpScopes?: string[];
          constraints?: Record<string, unknown>;
          maxDepth?: number;
          ttlSeconds?: number;
        };
        const agentJkt = await computeJwkThumbprint(body.agentPublicKey);
        const now = Math.floor(Date.now() / 1000);
        const payload = createRootMandatePayload({
          subject: body.subject,
          rpId: options.rpId,
          agentJkt,
          scopes: body.scopes,
          stepUpScopes: body.stepUpScopes ?? [],
          constraints: body.constraints ?? {},
          maxDepth: body.maxDepth ?? 2,
          issuedAt: now,
          expiresAt: now + (body.ttlSeconds ?? 3600),
        });
        const challenge = await computeMandateDigest(payload);
        const creds = await store.listCredentialsBySubject(body.subject, options.rpId);
        return jsonResponse({
          payload,
          webauthn: {
            rpId: options.rpId,
            challenge,
            userVerification: "required",
            allowCredentials: creds.map((c) => ({ type: "public-key", id: c.credentialId })),
          },
        });
      }

      // Demo Root Mandate issue & verify
      if (pathname === "/demo/mandates/issue" && request.method === "POST") {
        const body = (await request.json()) as {
          payload: RootMandateEnvelope["payload"];
          agentPublicKey: PublicJwk;
          assertion: RootMandateEnvelope["proof"]["assertion"];
        };
        const envelope = buildRootMandateEnvelope({
          payload: body.payload,
          agentPublicKey: body.agentPublicKey,
          assertion: body.assertion,
        });
        await verifyMandateChain({
          chain: [envelope],
          expectedRpId: options.rpId,
          expectedOrigins: options.expectedOrigins,
          credentialStore: store,
          revocationStore: store,
          updateSignCount: true,
        });
        await store.saveMandate(envelope);
        return jsonResponse({ ok: true, envelope });
      }

      // Protected resource routes
      if (pathname === "/api/v1/status" && request.method === "GET") {
        return await handleStatus(request);
      }
      if (pathname === "/api/v1/admin/purge" && request.method === "POST") {
        return await handleAdminPurge(request);
      }
      if (pathname === "/api/v1/deployments" && request.method === "POST") {
        return await handleDeploy(request);
      }

      // Standard Passgrant protocol routes
      const protocolResp = await passgrant.handleProtocolRequest(request);
      if (protocolResp) return protocolResp;

      // Drop-in Approver PWA routes
      const webResp = handleApproverWebRequest(request);
      if (webResp) return webResp;

      return jsonResponse({ error: "not_found", message: `No route for ${request.method} ${pathname}` }, 404);
    } catch (err) {
      return errorToResponse(err);
    }
  }

  return {
    store,
    passgrant,
    fetch: fetchHandler,
    deploymentsLog,
  };
}

/**
 * Node HTTP adapter wrapping the Web Standard fetch handler (including SSE streaming).
 */
export async function startNodeReferenceServer(port = 0, host = "localhost"): Promise<{
  url: string;
  port: number;
  app: ReferenceApp;
  close: () => Promise<void>;
}> {
  let app!: ReferenceApp;

  const httpServer = createServer(async (req: IncomingMessage, res: ServerResponse) => {
    try {
      const addr = httpServer.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      const reqUrl = `http://${host}:${actualPort}${req.url ?? "/"}`;

      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const rawBody = Buffer.concat(chunks);
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else if (v !== undefined) {
          headers.set(k, v);
        }
      }

      const abortController = new AbortController();
      req.on("close", () => abortController.abort());

      const method = (req.method ?? "GET").toUpperCase();
      const webReq = new Request(reqUrl, {
        method,
        headers,
        body: method !== "GET" && method !== "HEAD" && rawBody.length > 0 ? rawBody : undefined,
        signal: abortController.signal,
      });

      const webResp = await app.fetch(webReq);
      res.statusCode = webResp.status;
      webResp.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });

      if (!webResp.body) {
        res.end();
        return;
      }

      const reader = webResp.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          res.write(value);
        }
      } finally {
        reader.releaseLock();
        res.end();
      }
    } catch (err) {
      if (!res.headersSent) {
        res.statusCode = 500;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ error: "server_error", message: String(err) }));
      } else {
        res.end();
      }
    }
  });

  await new Promise<void>((resolve) => {
    httpServer.listen(port, host, () => resolve());
  });

  const addr = httpServer.address();
  const boundPort = typeof addr === "object" && addr ? addr.port : port;
  const baseUrl = `http://${host}:${boundPort}`;

  app = createReferenceApp({
    rpId: host,
    expectedOrigins: [baseUrl],
    baseUrl,
  });

  return {
    url: baseUrl,
    port: boundPort,
    app,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.closeAllConnections?.();
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
