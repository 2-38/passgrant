import {
  APP_JS,
  BUILD_MANIFEST_JSON,
  ICON_SVG,
  INDEX_HTML,
  KAN_UI_CSS,
  MANIFEST_WEBMANIFEST,
  SITE_CSS,
  SKILL_MD,
  SW_JS,
} from "./generated/assets.js";
import { handleMcpRequest, handleWellKnownMcp } from "./mcp.js";
import {
  base64UrlEncode,
  computeJwkThumbprint,
  randomBytes,
  randomId,
  sha256Base64Url,
  utf8ToBytes,
  verifyWebAuthnAssertion,
  verifyWebAuthnRegistration,
} from "./protocol/crypto.js";
import {
  computeActionDigest,
  computeMandateDigest,
  computeRevokeChallenge,
  computeVerificationCode,
  decodeMandateChainHeader,
  verifyDpopProof,
  verifyMandateChain,
  verifyRootMandateEnvelope,
} from "./protocol/mandate.js";
import {
  type ActionSummary,
  type ApprovalRecord,
  PassgrantError,
  type PublicJwk,
  type RootMandateEnvelope,
  type RootMandatePayload,
  type SiteStore,
  type WebAuthnAssertionPayload,
  type WebAuthnRegistrationPayload,
  type WorkerEnv,
} from "./protocol/types.js";
import { sendWebPushNotification } from "./protocol/web-push.js";
import { applySecurityHeaders, isAllowedPushEndpoint, jsonResponse } from "./security.js";
import { D1SiteStore } from "./store/d1.js";
import { MemorySiteStore } from "./store/memory.js";

const DEMO_RETENTION_SECONDS = 7200; // 2 hours ephemeral sandbox retention
const CHALLENGE_TTL_SECONDS = 300;
const APPROVAL_TTL_SECONDS = 300;
const APPROVAL_PROOF_TTL_SECONDS = 120;

const ALLOWED_DEMO_SCOPES = new Set(["demo:read", "demo:write"]);
const ALLOWED_DEMO_STEP_UP_SCOPES = new Set(["demo:deploy"]);

export interface SiteHandlerOptions {
  store: SiteStore;
  env: WorkerEnv;
  now?: () => number;
  pushFetch?: typeof fetch;
}

function getEffectiveOrigin(request: Request, env: WorkerEnv): string {
  const reqOrigin = new URL(request.url).origin;
  if (env.APP_ORIGIN && !reqOrigin.startsWith("http://localhost") && !reqOrigin.startsWith("http://127.0.0.1")) {
    return env.APP_ORIGIN.replace(/\/+$/, "");
  }
  return reqOrigin;
}

function getExpectedRpId(request: Request, env: WorkerEnv): string {
  const reqUrl = new URL(request.url);
  if (reqUrl.hostname === "localhost" || reqUrl.hostname === "127.0.0.1") {
    return reqUrl.hostname;
  }
  return env.WEBAUTHN_RP_ID ?? reqUrl.hostname;
}

function getExpectedOrigins(request: Request, env: WorkerEnv): string[] {
  const reqOrigin = new URL(request.url).origin;
  const set = new Set<string>([reqOrigin]);
  if (env.APP_ORIGIN) set.add(env.APP_ORIGIN.replace(/\/+$/, ""));
  return [...set];
}

function errorResponse(err: unknown): Response {
  if (err instanceof PassgrantError) {
    return jsonResponse({ error: err.code, message: err.message }, err.status);
  }
  const message = err instanceof Error ? err.message : "Internal server error";
  return jsonResponse({ error: "internal_error", message }, 500);
}

async function readJsonBody(request: Request, maxBytes = 65_536): Promise<Record<string, unknown>> {
  const text = await request.text();
  if (text.length > maxBytes) {
    throw new PassgrantError("payload_too_large", "Request payload exceeds limit", 413);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new PassgrantError("invalid_json", "Invalid JSON body", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PassgrantError("invalid_json", "JSON body must be an object", 400);
  }
  return parsed as Record<string, unknown>;
}

function staticResponse(request: Request, body: string, contentType: string, extra: Record<string, string> = {}): Response {
  return new Response(request.method === "HEAD" ? null : body, {
    status: 200,
    headers: applySecurityHeaders({
      "Content-Type": contentType,
      ...extra,
    }),
  });
}

export function createSiteHandler(options: SiteHandlerOptions): (request: Request) => Promise<Response> {
  const { store, env } = options;
  const nowSec = () => (options.now ? options.now() : Math.floor(Date.now() / 1000));

  async function authenticateAgentRequest(
    request: Request,
    preReadBody?: Uint8Array,
    enforceResourceConstraints = true,
  ) {
    const mandateHeader = request.headers.get("X-Passgrant-Mandate");
    if (!mandateHeader) {
      throw new PassgrantError("missing_mandate", "Missing X-Passgrant-Mandate header", 401);
    }
    const dpopHeader = request.headers.get("DPoP");
    if (!dpopHeader) {
      throw new PassgrantError("missing_dpop", "Missing DPoP header", 401);
    }

    const now = nowSec();
    const rpId = getExpectedRpId(request, env);
    const expectedOrigins = getExpectedOrigins(request, env);
    const chain = decodeMandateChainHeader(mandateHeader);
    const verifiedMandate = await verifyMandateChain({
      chain,
      expectedRpId: rpId,
      expectedOrigins,
      store,
      now,
    });

    const bodyBytes = preReadBody ?? new Uint8Array(await request.clone().arrayBuffer());
    const bodyHash = await sha256Base64Url(bodyBytes);
    const dpop = await verifyDpopProof({
      proof: dpopHeader,
      expectedMethod: request.method,
      expectedUrl: request.url,
      expectedBodyHash: bodyHash,
      publicJwk: verifiedMandate.leafAgentPublicKey,
      agentJkt: verifiedMandate.leafAgentJkt,
      store,
      now,
    });

    const parsedUrl = new URL(request.url);
    if (enforceResourceConstraints) {
      const c = verifiedMandate.constraints;
      if (c.allowedMethods && !c.allowedMethods.map((m) => m.toUpperCase()).includes(request.method.toUpperCase())) {
        throw new PassgrantError("method_not_allowed_by_mandate", `Method ${request.method} not allowed`, 403);
      }
      if (c.allowedHosts && !c.allowedHosts.includes(parsedUrl.host)) {
        throw new PassgrantError("host_not_allowed_by_mandate", `Host ${parsedUrl.host} not allowed`, 403);
      }
      if (c.allowedPaths) {
        const ok = c.allowedPaths.some(
          (p) =>
            parsedUrl.pathname === p ||
            (p.endsWith("/") && parsedUrl.pathname.startsWith(p)) ||
            parsedUrl.pathname.startsWith(`${p}/`),
        );
        if (!ok) {
          throw new PassgrantError("path_not_allowed_by_mandate", `Path ${parsedUrl.pathname} not allowed`, 403);
        }
      }
    }

    return {
      mandate: verifiedMandate,
      method: request.method.toUpperCase(),
      url: request.url,
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      bodyBytes,
      bodyHash,
      dpopJti: dpop.jti,
      rpId,
    };
  }

  async function notifyWebPush(record: ApprovalRecord, origin: string): Promise<boolean> {
    if (!env.VAPID_PUBLIC_KEY || !env.VAPID_PRIVATE_KEY_JWK) return false;
    let privateKeyJwk: JsonWebKey;
    try {
      privateKeyJwk = JSON.parse(env.VAPID_PRIVATE_KEY_JWK) as JsonWebKey;
    } catch {
      return false;
    }
    const subs = await store.listPushSubscriptions(record.subject, record.rpId);
    if (subs.length === 0) return false;
    const vapidSubject = env.VAPID_SUBJECT ?? origin;
    let sentAny = false;
    for (const sub of subs) {
      try {
        const resp = await sendWebPushNotification({
          subscription: sub,
          payload: {
            title: "Passgrant Step-Up Approval",
            body: `${record.summary.title} (${record.verificationCode})`,
            verificationCode: record.verificationCode,
            approvalUrl: `${origin}/approve/${encodeURIComponent(record.approvalId)}`,
            approvalId: record.approvalId,
          },
          vapidSubject,
          vapidPublicKey: env.VAPID_PUBLIC_KEY,
          vapidPrivateKeyJwk: privateKeyJwk,
          fetch: options.pushFetch,
        });
        if (resp.status === 404 || resp.status === 410) {
          await store.deletePushSubscription(sub.endpoint);
        } else if (resp.ok) {
          sentAny = true;
        }
      } catch {
        // Non-fatal: sandbox still displays approvalUrl & verificationCode inline
      }
    }
    return sentAny;
  }

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const { pathname } = url;
    const origin = getEffectiveOrigin(request, env);
    const rpId = getExpectedRpId(request, env);
    const expectedOrigins = getExpectedOrigins(request, env);

    try {
      // ---- Static HTML, CSS, JS, PWA, Docs, Provenance, Discovery ----
      if (request.method === "GET" || request.method === "HEAD") {
        if (pathname === "/" || /^\/approve\/[^/]+\/?$/.test(pathname)) {
          return staticResponse(request, INDEX_HTML, "text/html; charset=utf-8");
        }
        if (pathname === "/assets/kan-ui.css") {
          return staticResponse(request, KAN_UI_CSS, "text/css; charset=utf-8");
        }
        if (pathname === "/assets/site.css") {
          return staticResponse(request, SITE_CSS, "text/css; charset=utf-8");
        }
        if (pathname === "/assets/app.js") {
          return staticResponse(request, APP_JS, "application/javascript; charset=utf-8");
        }
        if (pathname === "/sw.js") {
          return staticResponse(request, SW_JS, "application/javascript; charset=utf-8", {
            "Service-Worker-Allowed": "/",
          });
        }
        if (pathname === "/manifest.webmanifest") {
          return staticResponse(request, MANIFEST_WEBMANIFEST, "application/manifest+json; charset=utf-8");
        }
        if (pathname === "/icon.svg") {
          return staticResponse(request, ICON_SVG, "image/svg+xml; charset=utf-8");
        }
        if (pathname === "/SKILL.md") {
          return staticResponse(request, SKILL_MD, "text/markdown; charset=utf-8");
        }
        if (pathname === "/.well-known/mcp.json") {
          return handleWellKnownMcp(origin, env);
        }
        if (pathname === "/.well-known/build-manifest.json") {
          return staticResponse(request, BUILD_MANIFEST_JSON, "application/json; charset=utf-8");
        }
        if (pathname === "/api/health") {
          return jsonResponse({
            ok: true,
            service: "passgrant-site",
            protocolVersion: "0.1",
            rpId,
            origin,
            webPushConfigured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY_JWK),
            vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
          });
        }
      }

      // ---- Read-Only SEP-2640 Remote MCP ----
      if (pathname === "/mcp") {
        return await handleMcpRequest(request, origin, env);
      }

      // ---- Step 1: Passkey Registration (Zero PII, Opaque Subject) ----
      if (pathname === "/api/demo/register/options" && request.method === "POST") {
        const now = nowSec();
        const subject = randomId("demo_sub_", 12);
        const challenge = base64UrlEncode(randomBytes(32));
        await store.saveChallenge({
          challenge,
          kind: "register",
          subject,
          rpId,
          createdAt: now,
          expiresAt: now + CHALLENGE_TTL_SECONDS,
        });
        const shortTag = subject.slice(-6);
        return jsonResponse({
          challenge,
          rp: { id: rpId, name: env.WEBAUTHN_RP_NAME ?? "passgrant Live Sandbox" },
          user: {
            id: base64UrlEncode(utf8ToBytes(subject)),
            name: `sandbox-${shortTag}`,
            displayName: `Passgrant Demo (${shortTag})`,
          },
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -8 },
          ],
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required",
          },
          timeout: 60_000,
          attestation: "none",
        });
      }

      if (pathname === "/api/demo/register/verify" && request.method === "POST") {
        const now = nowSec();
        const body = await readJsonBody(request);
        const challenge = typeof body.challenge === "string" ? body.challenge : "";
        const registration = body.registration as WebAuthnRegistrationPayload | undefined;
        if (!challenge || !registration || typeof registration.credentialId !== "string") {
          throw new PassgrantError("invalid_request", "Missing challenge or registration payload", 400);
        }
        const pending = await store.consumeChallenge(challenge, "register", now);
        if (!pending || pending.rpId !== rpId) {
          throw new PassgrantError("invalid_challenge", "Registration challenge is missing or expired", 403);
        }
        const verified = await verifyWebAuthnRegistration({
          registration,
          expectedChallenge: challenge,
          expectedRpId: rpId,
          expectedOrigins,
        });
        const expiresAt = now + DEMO_RETENTION_SECONDS;
        await store.saveCredential({
          credentialId: verified.credentialId,
          subject: pending.subject,
          rpId,
          alg: verified.alg,
          publicKeyJwk: verified.publicKeyJwk,
          signCount: verified.signCount,
          label: "Demo Passkey",
          createdAt: now,
          expiresAt,
        });
        return jsonResponse({
          ok: true,
          subject: pending.subject,
          credentialId: verified.credentialId,
          alg: verified.alg,
          expiresAt,
          vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
        });
      }

      if (pathname === "/api/demo/login/options" && request.method === "POST") {
        const now = nowSec();
        const challenge = base64UrlEncode(randomBytes(32));
        await store.saveChallenge({
          challenge,
          kind: "login",
          subject: "",
          rpId,
          createdAt: now,
          expiresAt: now + CHALLENGE_TTL_SECONDS,
        });
        return jsonResponse({
          challenge,
          rpId,
          userVerification: "required",
          timeout: 60_000,
        });
      }

      if (pathname === "/api/demo/login/verify" && request.method === "POST") {
        const now = nowSec();
        const body = await readJsonBody(request);
        const challenge = typeof body.challenge === "string" ? body.challenge : "";
        const assertion = body.assertion as WebAuthnAssertionPayload | undefined;
        if (!challenge || !assertion || typeof assertion.credentialId !== "string") {
          throw new PassgrantError("invalid_request", "Missing challenge or assertion", 400);
        }
        const pending = await store.consumeChallenge(challenge, "login", now);
        if (!pending || pending.rpId !== rpId) {
          throw new PassgrantError("invalid_challenge", "Login challenge is missing or expired", 403);
        }
        const credential = await store.getCredential(assertion.credentialId);
        if (!credential || credential.expiresAt <= now) {
          throw new PassgrantError("unknown_credential", "Demo passkey not found or expired", 401);
        }
        const verified = await verifyWebAuthnAssertion({
          assertion,
          credential,
          expectedChallenge: challenge,
          expectedRpId: rpId,
          expectedOrigins,
        });
        await store.updateCredentialSignCount(credential.credentialId, verified.signCount, now);
        return jsonResponse({
          ok: true,
          subject: credential.subject,
          credentialId: credential.credentialId,
          alg: credential.alg,
          expiresAt: credential.expiresAt,
          vapidPublicKey: env.VAPID_PUBLIC_KEY ?? null,
        });
      }

      // ---- Step 2: Prepare & Issue Root Mandate (WebAuthn UV=1) ----
      if (pathname === "/api/demo/mandates/prepare" && request.method === "POST") {
        const now = nowSec();
        const body = await readJsonBody(request);
        const subject = typeof body.subject === "string" ? body.subject : "";
        const agentPublicKey = body.agentPublicKey as PublicJwk | undefined;
        if (!subject || !agentPublicKey) {
          throw new PassgrantError("invalid_request", "subject and agentPublicKey are required", 400);
        }
        const creds = await store.listCredentialsBySubject(subject, rpId);
        if (creds.length === 0) {
          throw new PassgrantError("unknown_credential", "No active demo passkey found for subject", 401);
        }

        const rawScopes = Array.isArray(body.scopes) ? (body.scopes as string[]) : ["demo:read", "demo:write"];
        const scopes = [...new Set(rawScopes.filter((s) => ALLOWED_DEMO_SCOPES.has(s)))];
        if (scopes.length === 0) scopes.push("demo:read");

        const rawStepUp = Array.isArray(body.stepUpScopes) ? (body.stepUpScopes as string[]) : ["demo:deploy"];
        const stepUpScopes = [...new Set(rawStepUp.filter((s) => ALLOWED_DEMO_STEP_UP_SCOPES.has(s)))];
        if (stepUpScopes.length === 0) stepUpScopes.push("demo:deploy");

        const requestedMaxDepth = typeof body.maxDepth === "number" ? body.maxDepth : 1;
        const maxDepth = Math.max(0, Math.min(2, Math.floor(requestedMaxDepth)));
        const requestedTtl = typeof body.ttlSeconds === "number" ? body.ttlSeconds : 3600;
        const ttlSeconds = Math.max(60, Math.min(DEMO_RETENTION_SECONDS, Math.floor(requestedTtl)));

        const mandateId = randomId("mnd_");
        const agentJkt = await computeJwkThumbprint(agentPublicKey);
        const payload: RootMandatePayload = {
          v: 1,
          mandateId,
          rootMandateId: mandateId,
          depth: 0,
          subject,
          rpId,
          agentJkt,
          scopes,
          stepUpScopes,
          constraints: {
            allowedPaths: ["/api/demo/"],
            allowedMethods: ["GET", "POST"],
          },
          maxDepth,
          issuedAt: now,
          expiresAt: now + ttlSeconds,
        };
        const mandateDigest = await computeMandateDigest(payload);
        return jsonResponse({
          payload,
          mandateDigest,
          webauthn: {
            rpId,
            challenge: mandateDigest,
            userVerification: "required",
            timeout: 60_000,
            allowCredentials: creds.map((c) => ({ type: "public-key", id: c.credentialId })),
          },
        });
      }

      if (pathname === "/api/demo/mandates/issue" && request.method === "POST") {
        const now = nowSec();
        const body = await readJsonBody(request);
        const payload = body.payload as RootMandatePayload | undefined;
        const agentPublicKey = body.agentPublicKey as PublicJwk | undefined;
        const assertion = body.assertion as WebAuthnAssertionPayload | undefined;
        if (!payload || !agentPublicKey || !assertion) {
          throw new PassgrantError("invalid_request", "payload, agentPublicKey, and assertion are required", 400);
        }
        const envelope: RootMandateEnvelope = {
          payload,
          agentPublicKey,
          proof: { type: "webauthn", assertion },
        };
        await verifyRootMandateEnvelope({
          envelope,
          expectedRpId: rpId,
          expectedOrigins,
          store,
          now,
        });
        await store.saveMandate(envelope);
        return jsonResponse({ ok: true, envelope });
      }

      // ---- Protected Sandbox Agent Resource Routes ----
      if (pathname === "/api/demo/status" && request.method === "GET") {
        const ctx = await authenticateAgentRequest(request);
        if (!ctx.mandate.scopes.includes("demo:read")) {
          throw new PassgrantError("insufficient_scope", "Mandate does not grant scope 'demo:read'", 403);
        }
        return jsonResponse({
          ok: true,
          action: "demo:read",
          depth: ctx.mandate.depth,
          rootMandateId: ctx.mandate.rootMandateId,
          leafMandateId: ctx.mandate.leafMandateId,
          leafAgentJkt: ctx.mandate.leafAgentJkt,
          scopes: ctx.mandate.scopes,
          stepUpScopes: ctx.mandate.stepUpScopes,
          dpopJti: ctx.dpopJti,
          verifiedAt: nowSec(),
        });
      }

      if (pathname === "/api/demo/write" && request.method === "POST") {
        const bodyBytes = new Uint8Array(await request.arrayBuffer());
        const ctx = await authenticateAgentRequest(request, bodyBytes);
        if (!ctx.mandate.scopes.includes("demo:write")) {
          throw new PassgrantError(
            "insufficient_scope",
            "Mandate does not grant scope 'demo:write' (attenuated Sub-Mandate blocked)",
            403,
          );
        }
        return jsonResponse({
          ok: true,
          action: "demo:write",
          depth: ctx.mandate.depth,
          rootMandateId: ctx.mandate.rootMandateId,
          leafMandateId: ctx.mandate.leafMandateId,
          dpopJti: ctx.dpopJti,
        });
      }

      // ---- Step 3: Asynchronous Step-Up (HTTP 428 -> WYSIWYS Approval -> One-Time Resume) ----
      if (pathname === "/api/demo/deploy" && request.method === "POST") {
        const bodyBytes = new Uint8Array(await request.arrayBuffer());
        const ctx = await authenticateAgentRequest(request, bodyBytes);

        const hasDirect = ctx.mandate.scopes.includes("demo:deploy");
        const hasStepUp = ctx.mandate.stepUpScopes.includes("demo:deploy");
        if (!hasDirect && !hasStepUp) {
          throw new PassgrantError("insufficient_scope", "Mandate does not grant scope 'demo:deploy'", 403);
        }

        let parsedBody: Record<string, unknown> = {};
        try {
          parsedBody = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>;
        } catch {
          throw new PassgrantError("invalid_json", "Deploy payload must be valid JSON", 400);
        }
        const release = typeof parsedBody.release === "string" ? parsedBody.release.slice(0, 64) : "v0.1.0-demo";
        const target = typeof parsedBody.target === "string" ? parsedBody.target.slice(0, 64) : "edge-tokyo";
        const agentName = typeof parsedBody.agentName === "string" ? parsedBody.agentName.slice(0, 64) : "Sandbox Sub-Agent";

        const summary: ActionSummary = {
          title: `Deploy ${release} to ${target}`,
          description: "High-impact sandbox action protected by Passgrant Step-Up (HTTP 428).",
          agentName,
          resource: "/api/demo/deploy",
          risk: "high",
          fields: [
            { label: "Release", value: release },
            { label: "Target", value: target },
            { label: "Scope", value: "demo:deploy" },
          ],
        };

        const approvalProof = request.headers.get("Approval-Proof");
        const idempotencyKey = request.headers.get("Idempotency-Key");
        const now = nowSec();

        if (approvalProof) {
          if (!idempotencyKey) {
            throw new PassgrantError(
              "missing_idempotency_key",
              "Idempotency-Key header is required with Approval-Proof",
              400,
            );
          }
          const actionDigest = await computeActionDigest({
            rpId: ctx.rpId,
            method: ctx.method,
            path: ctx.path,
            bodyHash: ctx.bodyHash,
            summary,
            agentJkt: ctx.mandate.leafAgentJkt,
            rootMandateId: ctx.mandate.rootMandateId,
            idempotencyKey,
          });
          const proofHash = await sha256Base64Url(approvalProof);
          const consumed = await store.consumeApprovalProof({
            proofHash,
            actionDigest,
            agentJkt: ctx.mandate.leafAgentJkt,
            idempotencyKey,
            now,
          });
          if (!consumed) {
            throw new PassgrantError(
              "invalid_approval_proof",
              "Approval-Proof is invalid, already consumed (replay), expired, or request body/context was tampered",
              403,
            );
          }
          return jsonResponse({
            ok: true,
            deployed: true,
            approvalId: consumed.approvalId,
            actionDigest,
            release,
            target,
            depth: ctx.mandate.depth,
            leafMandateId: ctx.mandate.leafMandateId,
            dpopJti: ctx.dpopJti,
          });
        }

        // First call without Approval-Proof -> return HTTP 428 Precondition Required
        const effectiveIdempotencyKey = idempotencyKey || `idk_${ctx.dpopJti}`;
        const actionDigest = await computeActionDigest({
          rpId: ctx.rpId,
          method: ctx.method,
          path: ctx.path,
          bodyHash: ctx.bodyHash,
          summary,
          agentJkt: ctx.mandate.leafAgentJkt,
          rootMandateId: ctx.mandate.rootMandateId,
          idempotencyKey: effectiveIdempotencyKey,
        });
        const verificationCode = await computeVerificationCode(actionDigest);
        const approvalId = randomId("apr_");
        const record: ApprovalRecord = {
          approvalId,
          rootMandateId: ctx.mandate.rootMandateId,
          mandateId: ctx.mandate.leafMandateId,
          subject: ctx.mandate.subject,
          rpId: ctx.rpId,
          agentJkt: ctx.mandate.leafAgentJkt,
          agentName,
          idempotencyKey: effectiveIdempotencyKey,
          actionDigest,
          verificationCode,
          method: ctx.method,
          path: ctx.path,
          bodyHash: ctx.bodyHash,
          scope: "demo:deploy",
          summary,
          status: "pending",
          createdAt: now,
          expiresAt: now + APPROVAL_TTL_SECONDS,
        };
        await store.createApproval(record);
        const pushDelivered = await notifyWebPush(record, origin);

        return jsonResponse(
          {
            error: "approval_required",
            approvalId,
            approvalUrl: `${origin}/approve/${encodeURIComponent(approvalId)}`,
            verificationCode,
            actionDigest,
            summary,
            expiresAt: record.expiresAt,
            pollUrl: `${origin}/approvals/${encodeURIComponent(approvalId)}/status`,
            retryAfterMs: 1500,
            pushDelivered,
          },
          428,
          { "Idempotency-Key": effectiveIdempotencyKey },
        );
      }

      // ---- Optional Web Push Subscription for Sandbox Notifications ----
      if (pathname === "/api/demo/push/subscribe" && request.method === "POST") {
        const now = nowSec();
        const body = await readJsonBody(request);
        const subject = typeof body.subject === "string" ? body.subject : "";
        const sub = body.subscription as { endpoint?: string; keys?: { p256dh?: string; auth?: string } } | undefined;
        if (!subject || !sub?.endpoint || !sub.keys?.p256dh || !sub.keys?.auth) {
          throw new PassgrantError("invalid_request", "subject and subscription keys are required", 400);
        }
        if (!isAllowedPushEndpoint(sub.endpoint)) {
          throw new PassgrantError("invalid_push_endpoint", "Push endpoint must be a public HTTPS URL", 400);
        }
        const creds = await store.listCredentialsBySubject(subject, rpId);
        if (creds.length === 0) {
          throw new PassgrantError("unknown_credential", "No active demo passkey found for subject", 401);
        }
        await store.savePushSubscription({
          endpoint: sub.endpoint,
          keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth },
          subject,
          rpId,
          createdAt: now,
          expiresAt: now + DEMO_RETENTION_SECONDS,
        });
        return jsonResponse({
          ok: true,
          webPushConfigured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY_JWK),
        });
      }

      // ---- Standard Passgrant Protocol Endpoints (/approvals/:id*, /mandates/:id*) ----
      const statusMatch = /^\/approvals\/([^/]+)\/status$/.exec(pathname);
      if (statusMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(statusMatch[1]!);
        const ctx = await authenticateAgentRequest(request, undefined, false);
        const record = await store.getApproval(approvalId);
        if (!record) throw new PassgrantError("approval_not_found", "Approval request not found", 404);
        if (record.agentJkt !== ctx.mandate.leafAgentJkt || record.rootMandateId !== ctx.mandate.rootMandateId) {
          throw new PassgrantError("forbidden_approval_poll", "Agent is not the requester of this approval", 403);
        }
        const now = nowSec();
        if (record.status === "pending" && record.expiresAt <= now) {
          record.status = "expired";
          await store.updateApproval(record);
        }
        return jsonResponse({
          approvalId: record.approvalId,
          status: record.status,
          expiresAt: record.expiresAt,
          decidedAt: record.decidedAt,
          approvalProof: record.status === "approved" ? record.approvalProof : undefined,
          idempotencyKey: record.idempotencyKey,
        });
      }

      const decideMatch = /^\/approvals\/([^/]+)\/decide$/.exec(pathname);
      if (decideMatch && request.method === "POST") {
        const approvalId = decodeURIComponent(decideMatch[1]!);
        const body = await readJsonBody(request);
        const decision = body.decision;
        const assertion = body.assertion as WebAuthnAssertionPayload | undefined;
        if (decision !== "approve" && decision !== "reject") {
          throw new PassgrantError("invalid_decision", "decision must be 'approve' or 'reject'", 400);
        }
        if (!assertion || typeof assertion.credentialId !== "string") {
          throw new PassgrantError("missing_assertion", "WebAuthn assertion is required", 400);
        }

        const record = await store.getApproval(approvalId);
        if (!record) throw new PassgrantError("approval_not_found", "Approval request not found", 404);
        const now = nowSec();
        if (record.status !== "pending") {
          throw new PassgrantError("approval_already_decided", `Approval already ${record.status}`, 409);
        }
        if (record.expiresAt <= now) {
          record.status = "expired";
          await store.updateApproval(record);
          throw new PassgrantError("approval_expired", "Approval request has expired", 410);
        }

        const credential = await store.getCredential(assertion.credentialId);
        if (!credential) throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
        if (credential.subject !== record.subject) {
          throw new PassgrantError("credential_subject_mismatch", "Credential does not own this approval", 403);
        }

        const verified = await verifyWebAuthnAssertion({
          assertion,
          credential,
          expectedChallenge: record.actionDigest,
          expectedRpId: rpId,
          expectedOrigins,
        });
        await store.updateCredentialSignCount(credential.credentialId, verified.signCount, now);

        record.decidedAt = now;
        record.decidedCredentialId = credential.credentialId;
        if (decision === "reject") {
          record.status = "rejected";
          await store.updateApproval(record);
        } else {
          const proof = randomId("apf_", 32);
          const proofHash = await sha256Base64Url(proof);
          record.status = "approved";
          record.approvalProof = proof;
          await store.saveApprovalProof({
            proofHash,
            approvalId: record.approvalId,
            actionDigest: record.actionDigest,
            agentJkt: record.agentJkt,
            idempotencyKey: record.idempotencyKey,
            expiresAt: now + APPROVAL_PROOF_TTL_SECONDS,
          });
          await store.updateApproval(record);
        }
        return jsonResponse({
          approvalId: record.approvalId,
          status: record.status,
          decidedAt: record.decidedAt,
        });
      }

      const getApprovalMatch = /^\/approvals\/([^/]+)$/.exec(pathname);
      if (getApprovalMatch && request.method === "GET") {
        const approvalId = decodeURIComponent(getApprovalMatch[1]!);
        const record = await store.getApproval(approvalId);
        if (!record) throw new PassgrantError("approval_not_found", "Approval request not found", 404);
        const now = nowSec();
        if (record.status === "pending" && record.expiresAt <= now) {
          record.status = "expired";
          await store.updateApproval(record);
        }
        const creds = await store.listCredentialsBySubject(record.subject, record.rpId);
        const revoked = await store.isRevoked(record.rootMandateId);
        const revokeChallenge = await computeRevokeChallenge(record.rootMandateId);
        return jsonResponse({
          approvalId: record.approvalId,
          rootMandateId: record.rootMandateId,
          mandateId: record.mandateId,
          rootMandateRevoked: revoked,
          revokeChallenge,
          agentName: record.agentName ?? "Sandbox Sub-Agent",
          agentJkt: record.agentJkt,
          verificationCode: record.verificationCode,
          actionDigest: record.actionDigest,
          method: record.method,
          path: record.path,
          scope: record.scope,
          summary: record.summary,
          status: record.status,
          createdAt: record.createdAt,
          expiresAt: record.expiresAt,
          decidedAt: record.decidedAt,
          webauthn: {
            rpId: record.rpId,
            challenge: record.actionDigest,
            userVerification: "required",
            timeout: Math.max(10_000, (record.expiresAt - now) * 1000),
            allowCredentials: creds.map((c) => ({ type: "public-key", id: c.credentialId })),
          },
        });
      }

      // ---- Step 4: O(1) Root Kill Switch ----
      const revokeMatch = /^\/mandates\/([^/]+)\/revoke$/.exec(pathname);
      if (revokeMatch && request.method === "POST") {
        const mandateId = decodeURIComponent(revokeMatch[1]!);
        const body = await readJsonBody(request);
        const assertion = body.assertion as WebAuthnAssertionPayload | undefined;
        const reason = typeof body.reason === "string" ? body.reason.slice(0, 128) : "kill_switch_triggered";
        if (!assertion || typeof assertion.credentialId !== "string") {
          throw new PassgrantError("revoke_unauthorized", "Passkey assertion (UV=1) is required to revoke", 401);
        }
        const credential = await store.getCredential(assertion.credentialId);
        if (!credential) {
          throw new PassgrantError("unknown_credential", "Passkey credential not found", 401);
        }
        const mandate = await store.getMandate(mandateId);
        if (mandate && mandate.payload.subject !== credential.subject) {
          throw new PassgrantError("credential_subject_mismatch", "Credential does not own this mandate", 403);
        }
        const expectedChallenge = await computeRevokeChallenge(mandateId);
        const verified = await verifyWebAuthnAssertion({
          assertion,
          credential,
          expectedChallenge,
          expectedRpId: rpId,
          expectedOrigins,
        });
        const now = nowSec();
        await store.updateCredentialSignCount(credential.credentialId, verified.signCount, now);
        await store.revoke(mandateId, now, reason, now + DEMO_RETENTION_SECONDS);
        return jsonResponse({
          mandateId,
          revoked: true,
          revokedAt: now,
          reason,
        });
      }

      const getMandateMatch = /^\/mandates\/([^/]+)$/.exec(pathname);
      if (getMandateMatch && request.method === "GET") {
        const mandateId = decodeURIComponent(getMandateMatch[1]!);
        const mandate = await store.getMandate(mandateId);
        const revocation = await store.getRevocation(mandateId);
        if (!mandate && !revocation) {
          throw new PassgrantError("mandate_not_found", "Mandate not found", 404);
        }
        return jsonResponse({
          mandateId,
          revoked: Boolean(revocation),
          revocation,
          payload: mandate?.payload,
          revokeChallenge: await computeRevokeChallenge(mandateId),
        });
      }

      return jsonResponse({ error: "not_found", message: "Route not found" }, 404);
    } catch (err) {
      return errorResponse(err);
    }
  };
}

let fallbackStore: MemorySiteStore | null = null;

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const store: SiteStore = env.DB ? new D1SiteStore(env.DB) : (fallbackStore ??= new MemorySiteStore());
    const handler = createSiteHandler({ store, env });
    return handler(request);
  },

  async scheduled(_controller: ScheduledController, env: WorkerEnv): Promise<void> {
    if (!env.DB) return;
    const store = new D1SiteStore(env.DB);
    await store.pruneExpired(Math.floor(Date.now() / 1000));
  },
};
