import { base64UrlDecode, base64UrlEncode, bytesToUtf8, utf8ToBytes } from "./base64url.js";
import {
  DOMAIN_DPOP_V1,
  randomId,
  sha256Base64Url,
  signWithAgentKey,
  verifyWithPublicJwk,
} from "./crypto.js";
import { canonicalizeJson } from "./jcs.js";
import {
  type AgentKeyPair,
  type DpopPayload,
  type JtiStore,
  PassgrantError,
  type PublicJwk,
} from "./types.js";

export const DEFAULT_DPOP_MAX_AGE_SECONDS = 60;
export const DEFAULT_DPOP_CLOCK_SKEW_SECONDS = 15;

export function normalizeHtu(rawUrl: string): string {
  const url = new URL(rawUrl);
  // Strip fragment per RFC 9449; preserve origin + pathname + search
  url.hash = "";
  return `${url.origin}${url.pathname}${url.search}`;
}

export async function computeBodyHash(body?: Uint8Array | string | null): Promise<string> {
  if (!body) return sha256Base64Url(new Uint8Array(0));
  return sha256Base64Url(body);
}

export function dpopSigningInput(payload: DpopPayload): Uint8Array {
  return utf8ToBytes(`${DOMAIN_DPOP_V1}${canonicalizeJson(payload)}`);
}

/**
 * Creates a compact DPoP proof: `<base64url(JCS(payload))>.<base64url(signature)>`.
 */
export async function createDpopProof(params: {
  keyPair: AgentKeyPair;
  method: string;
  url: string;
  body?: Uint8Array | string | null;
  iat?: number;
  jti?: string;
}): Promise<{ proof: string; payload: DpopPayload }> {
  const payload: DpopPayload = {
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    iat: params.iat ?? Math.floor(Date.now() / 1000),
    jti: params.jti ?? randomId("jti", 16),
    bodyHash: await computeBodyHash(params.body),
  };

  const canonical = canonicalizeJson(payload);
  const signingBytes = utf8ToBytes(`${DOMAIN_DPOP_V1}${canonical}`);
  const signature = await signWithAgentKey(
    params.keyPair.privateKey,
    params.keyPair.algorithm,
    signingBytes,
  );
  const proof = `${base64UrlEncode(utf8ToBytes(canonical))}.${base64UrlEncode(signature)}`;
  return { proof, payload };
}

export async function verifyDpopProof(params: {
  proof: string;
  expectedMethod: string;
  expectedUrl: string;
  expectedBodyHash: string;
  publicJwk: PublicJwk;
  agentJkt: string;
  jtiStore: JtiStore;
  now?: number;
  maxAgeSeconds?: number;
  clockSkewSeconds?: number;
}): Promise<DpopPayload> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const maxAge = params.maxAgeSeconds ?? DEFAULT_DPOP_MAX_AGE_SECONDS;
  const clockSkew = params.clockSkewSeconds ?? DEFAULT_DPOP_CLOCK_SKEW_SECONDS;

  const parts = params.proof.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP proof format", 401);
  }

  let payload: DpopPayload;
  try {
    const jsonStr = bytesToUtf8(base64UrlDecode(parts[0]));
    const parsed = JSON.parse(jsonStr) as Record<string, unknown>;
    if (
      typeof parsed.htm !== "string" ||
      typeof parsed.htu !== "string" ||
      typeof parsed.iat !== "number" ||
      !Number.isInteger(parsed.iat) ||
      typeof parsed.jti !== "string" ||
      parsed.jti.length < 8 ||
      typeof parsed.bodyHash !== "string"
    ) {
      throw new Error("Missing DPoP fields");
    }
    payload = {
      htm: parsed.htm,
      htu: parsed.htu,
      iat: parsed.iat,
      jti: parsed.jti,
      bodyHash: parsed.bodyHash,
    };
  } catch {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP payload", 401);
  }

  if (payload.htm.toUpperCase() !== params.expectedMethod.toUpperCase()) {
    throw new PassgrantError("dpop_method_mismatch", "DPoP htm does not match HTTP method", 401);
  }
  const normalizedExpectedUrl = normalizeHtu(params.expectedUrl);
  let normalizedActualUrl: string;
  try {
    normalizedActualUrl = normalizeHtu(payload.htu);
  } catch {
    throw new PassgrantError("dpop_htu_mismatch", "Invalid DPoP htu URL", 401);
  }
  if (normalizedActualUrl !== normalizedExpectedUrl) {
    throw new PassgrantError("dpop_htu_mismatch", "DPoP htu does not match request URL", 401);
  }
  if (payload.bodyHash !== params.expectedBodyHash) {
    throw new PassgrantError("dpop_body_hash_mismatch", "DPoP bodyHash does not match request body", 401);
  }
  if (payload.iat > now + clockSkew) {
    throw new PassgrantError("dpop_future_iat", "DPoP iat is too far in the future", 401);
  }
  if (now - payload.iat > maxAge) {
    throw new PassgrantError("dpop_expired", "DPoP proof has expired", 401);
  }

  let sigBytes: Uint8Array;
  try {
    sigBytes = base64UrlDecode(parts[1]);
  } catch {
    throw new PassgrantError("dpop_invalid_signature", "Invalid DPoP signature encoding", 401);
  }
  const signingBytes = dpopSigningInput(payload);
  const valid = await verifyWithPublicJwk(params.publicJwk, sigBytes, signingBytes);
  if (!valid) {
    throw new PassgrantError("dpop_invalid_signature", "DPoP signature verification failed", 401);
  }

  const jtiKey = `${params.agentJkt}:${payload.jti}`;
  const fresh = await params.jtiStore.consumeJti(jtiKey, payload.iat + maxAge + clockSkew, now);
  if (!fresh) {
    throw new PassgrantError("dpop_replay", "DPoP jti replay detected", 401);
  }

  return payload;
}
