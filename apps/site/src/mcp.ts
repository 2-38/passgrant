import { SKILL_MD } from "./generated/assets.js";
import type { WorkerEnv } from "./protocol/types.js";
import { applySecurityHeaders, jsonResponse } from "./security.js";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const SERVER_INFO = { name: "passgrant-site-mcp", version: "0.1.0" };
const SKILL_URI = "skill://passgrant/SKILL.md";
const SKILL_DESCRIPTION =
  "Passkey-anchored AI agent delegation protocol (Passgrant v0.1): WebAuthn UV=1 Root Mandate, offline monotonic Sub-Mandate attenuation, DPoP sender-constrained proofs, HTTP 428 WYSIWYS Step-Up approval, and O(1) Root Kill Switch.";

const REMOTE_TOOLS = [
  {
    name: "get_service_info",
    description:
      "Return public status, live sandbox URLs, protocol version, Fail-Closed build manifest URL, and ecosystem references for passgrant.2-38.com. Strictly read-only.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "get_protocol_spec",
    description:
      "Return the concise Passgrant v0.1 cryptographic specification (domain separation prefixes, JCS, JKT, Mandate Chains, Monotonic Attenuation, DPoP, HTTP 428 Step-Up, and O(1) Kill Switch).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "get_demo_endpoints",
    description:
      "Return the interactive passgrant.2-38.com sandbox endpoints and scopes (demo:read, demo:write, stepUp demo:deploy) for testing WebAuthn delegation and Step-Up 428 flows.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  },
] as const;

export function handleWellKnownMcp(origin: string, env: WorkerEnv): Response {
  const cleanOrigin = origin.replace(/\/+$/, "");
  const endpoint = `${cleanOrigin}/mcp`;
  return jsonResponse({
    name: SERVER_INFO.name,
    version: SERVER_INFO.version,
    description:
      "Read-only SEP-2640 MCP server and discovery manifest for passgrant (https://passgrant.2-38.com). Never accepts private keys, passkey assertions, or secrets.",
    transport: "streamable-http",
    endpoint,
    skillUrl: `${cleanOrigin}/SKILL.md`,
    buildManifestUrl: `${cleanOrigin}/.well-known/build-manifest.json`,
    repository: "https://github.com/kandotrun/passgrant",
    mcpServers: {
      passgrant: { url: endpoint },
    },
    passgrant: {
      version: "0.1",
      rpId: env.WEBAUTHN_RP_ID ?? new URL(cleanOrigin).hostname,
      demoScopes: ["demo:read", "demo:write"],
      demoStepUpScopes: ["demo:deploy"],
      sandboxUrl: cleanOrigin,
    },
    tools: REMOTE_TOOLS.map((t) => t.name),
    skills: [
      {
        name: "passgrant",
        version: SERVER_INFO.version,
        uri: SKILL_URI,
        url: `${cleanOrigin}/SKILL.md`,
        description: SKILL_DESCRIPTION,
      },
    ],
  });
}

function rpcOk(id: unknown, result: unknown): Response {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, result });
}

function rpcError(id: unknown, code: number, message: string, status = 200): Response {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }, status);
}

export async function handleMcpRequest(request: Request, origin: string, env: WorkerEnv): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32000, message: "Method not allowed: read-only MCP endpoint accepts POST only." },
      },
      405,
      { Allow: "POST" },
    );
  }

  const ct = (request.headers.get("content-type") ?? "").toLowerCase();
  if (!ct.startsWith("application/json")) {
    return rpcError(null, -32700, "Unsupported Content-Type: expected application/json.", 415);
  }

  const rawText = await request.text();
  if (rawText.length > 32_768) {
    return rpcError(null, -32600, "Request body too large.", 413);
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(rawText) as Record<string, unknown>;
  } catch {
    return rpcError(null, -32700, "Parse error.", 400);
  }

  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcError(body?.id ?? null, -32600, "Invalid JSON-RPC 2.0 request.", 400);
  }

  const id = body.id;
  const method = body.method;
  const params =
    body.params && typeof body.params === "object" && !Array.isArray(body.params)
      ? (body.params as Record<string, unknown>)
      : {};
  const cleanOrigin = origin.replace(/\/+$/, "");

  if (method === "notifications/initialized") {
    return new Response(null, { status: 202, headers: applySecurityHeaders() });
  }
  if (method === "ping") {
    return rpcOk(id, {});
  }
  if (method === "initialize") {
    return rpcOk(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      serverInfo: SERVER_INFO,
      capabilities: {
        tools: { listChanged: false },
        resources: { listChanged: false, subscribe: false },
        experimental: { skills: { listChanged: false } },
      },
      instructions:
        "This remote MCP endpoint is strictly read-only. Never submit private keys, credentials, or personal data. Load skill://passgrant/SKILL.md or call get_protocol_spec to integrate passgrant.",
    });
  }
  if (method === "tools/list") {
    return rpcOk(id, { tools: REMOTE_TOOLS });
  }
  if (method === "resources/list") {
    return rpcOk(id, {
      resources: [
        {
          uri: SKILL_URI,
          name: "passgrant",
          description: SKILL_DESCRIPTION,
          mimeType: "text/markdown",
        },
      ],
    });
  }
  if (method === "resources/read") {
    if (params.uri !== SKILL_URI) {
      return rpcError(id, -32602, "Unknown resource URI.");
    }
    return rpcOk(id, {
      contents: [{ uri: SKILL_URI, mimeType: "text/markdown", text: SKILL_MD }],
    });
  }
  if (method === "skills/list") {
    return rpcOk(id, {
      skills: [
        {
          name: "passgrant",
          version: SERVER_INFO.version,
          description: SKILL_DESCRIPTION,
          uri: SKILL_URI,
          url: `${cleanOrigin}/SKILL.md`,
        },
      ],
    });
  }
  if (method === "skills/get") {
    if (params.name !== "passgrant" && params.uri !== SKILL_URI) {
      return rpcError(id, -32602, "Unknown skill.");
    }
    return rpcOk(id, {
      skill: {
        name: "passgrant",
        version: SERVER_INFO.version,
        description: SKILL_DESCRIPTION,
        uri: SKILL_URI,
        url: `${cleanOrigin}/SKILL.md`,
        content: SKILL_MD,
      },
    });
  }

  if (method === "tools/call") {
    const toolName = params.name;
    if (toolName === "get_service_info") {
      return rpcOk(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              service: "passgrant-site",
              origin: cleanOrigin,
              protocolVersion: "0.1",
              rpId: env.WEBAUTHN_RP_ID ?? new URL(cleanOrigin).hostname,
              webPushConfigured: Boolean(env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY_JWK),
              repository: "https://github.com/kandotrun/passgrant",
              skillUrl: `${cleanOrigin}/SKILL.md`,
              discoveryUrl: `${cleanOrigin}/.well-known/mcp.json`,
              buildManifestUrl: `${cleanOrigin}/.well-known/build-manifest.json`,
              ecosystem: [
                { name: "times", url: "https://times.2-38.com", role: "Passkey PRF E2EE + Passgrant v0.1 agent delegation" },
                { name: "send", url: "https://send.2-38.com", role: "Zero-knowledge encrypted file transfer with Passkey approval" },
                { name: "weareagents", url: "https://weareagents.2-38.com", role: "AI agent identity and authorization ecosystem" },
              ],
            }),
          },
        ],
      });
    }

    if (toolName === "get_protocol_spec") {
      return rpcOk(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              protocol: "passgrant",
              version: "0.1",
              canonicalization: "RFC 8785 JCS",
              thumbprint: "RFC 7638 SHA-256 JWK Thumbprint (Ed25519 / P-256)",
              domainPrefixes: {
                mandate: "passgrant:mandate:v1:",
                action: "passgrant:action:v1:",
                dpop: "passgrant:dpop:v1:",
                vcode: "passgrant:vcode:v1:",
                revoke: "passgrant:revoke:v1:",
              },
              primitives: {
                rootMandate: "WebAuthn assertion (ES256 -7 or EdDSA -8) with UP=1 and UV=1 over SHA-256(mandatePrefix || JCS(payload))",
                subMandate: "Offline parent agent signature with strict monotonic attenuation on scopes, stepUpScopes, constraints, depth, and expiresAt",
                dpop: "Sender-constrained per-request proof over { htm, htu, iat, jti, bodyHash } with replay protection",
                stepUp: "HTTP 428 Precondition Required with WYSIWYS actionDigest + 8-char verificationCode -> Passkey approval -> single-use Approval-Proof + Idempotency-Key",
                killSwitch: "O(1) Root Mandate revocation immediately blocks root and all offline-issued descendant Sub-Mandates",
              },
            }),
          },
        ],
      });
    }

    if (toolName === "get_demo_endpoints") {
      return rpcOk(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              origin: cleanOrigin,
              ephemeralRetentionSeconds: 7200,
              piiRequired: false,
              endpoints: {
                registerOptions: "POST /api/demo/register/options",
                registerVerify: "POST /api/demo/register/verify",
                mandatePrepare: "POST /api/demo/mandates/prepare",
                mandateIssue: "POST /api/demo/mandates/issue",
                readResource: "GET /api/demo/status (scope: demo:read)",
                writeResource: "POST /api/demo/write (scope: demo:write)",
                stepUpResource: "POST /api/demo/deploy (stepUpScope: demo:deploy -> HTTP 428)",
                approverUi: "GET /approve/:approvalId",
                approvalGet: "GET /approvals/:approvalId",
                approvalDecide: "POST /approvals/:approvalId/decide",
                approvalStatus: "GET /approvals/:approvalId/status",
                killSwitch: "POST /mandates/:rootMandateId/revoke",
              },
            }),
          },
        ],
      });
    }

    return rpcError(id, -32601, `Unknown tool: ${String(toolName)}`);
  }

  return rpcError(id, -32601, `Method not found: ${method}`);
}
