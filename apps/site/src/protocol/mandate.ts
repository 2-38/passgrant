import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  canonicalizeJson,
  computeJwkThumbprint,
  constantTimeEqual,
  randomId,
  sha256,
  sha256Base64Url,
  signWithAgentKey,
  utf8ToBytes,
  verifyWebAuthnAssertion,
  verifyWithAgentKey,
} from "./crypto.js";
import {
  type ActionDigestInput,
  type AgentKeyAlgorithm,
  type DpopPayload,
  type MandateChain,
  type MandateConstraints,
  type MandatePayload,
  PassgrantError,
  type PublicJwk,
  type RootMandateEnvelope,
  type RootMandatePayload,
  type SiteStore,
  type SubMandateEnvelope,
  type SubMandatePayload,
} from "./types.js";

export const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
export const DOMAIN_ACTION_V1 = "passgrant:action:v1:";
export const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
export const DOMAIN_VCODE_V1 = "passgrant:vcode:v1:";
export const DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";

const VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function mandateSigningBytes(payload: MandatePayload): Uint8Array {
  return utf8ToBytes(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
}

export async function computeMandateDigest(payload: MandatePayload): Promise<string> {
  return sha256Base64Url(mandateSigningBytes(payload));
}

export async function computeActionDigest(input: ActionDigestInput): Promise<string> {
  return sha256Base64Url(`${DOMAIN_ACTION_V1}${canonicalizeJson(input)}`);
}

export async function computeVerificationCode(actionDigest: string): Promise<string> {
  const hash = await sha256(`${DOMAIN_VCODE_V1}${actionDigest}`);
  // First 5 bytes (40 bits) -> eight 5-bit indices
  let bits = 0n;
  for (let i = 0; i < 5; i++) {
    bits = (bits << 8n) | BigInt(hash[i]!);
  }
  let chars = "";
  for (let shift = 35n; shift >= 0n; shift -= 5n) {
    const idx = Number((bits >> shift) & 0x1fn);
    chars += VCODE_ALPHABET[idx]!;
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

export async function computeRevokeChallenge(mandateId: string): Promise<string> {
  return sha256Base64Url(`${DOMAIN_REVOKE_V1}${mandateId}`);
}

export function encodeMandateChainHeader(chain: MandateChain): string {
  return base64UrlEncode(utf8ToBytes(JSON.stringify(chain)));
}

export function decodeMandateChainHeader(header: string): MandateChain {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToUtf8(base64UrlDecode(header.trim())));
  } catch {
    throw new PassgrantError("invalid_mandate_header", "Malformed X-Passgrant-Mandate header", 401);
  }
  if (!Array.isArray(parsed) || parsed.length === 0) {
    throw new PassgrantError("invalid_mandate_chain", "Mandate chain must be a non-empty array", 401);
  }
  return parsed as MandateChain;
}

export async function createSubMandate(params: {
  parent: RootMandateEnvelope | SubMandateEnvelope;
  parentPrivateKey: CryptoKey;
  parentAlgorithm: AgentKeyAlgorithm;
  childPublicKey: PublicJwk;
  scopes: string[];
  stepUpScopes?: string[];
  constraints?: MandateConstraints;
  maxDepth?: number;
  issuedAt?: number;
  expiresAt: number;
}): Promise<SubMandateEnvelope> {
  const now = params.issuedAt ?? Math.floor(Date.now() / 1000);
  const childJkt = await computeJwkThumbprint(params.childPublicKey);
  const payload: SubMandatePayload = {
    v: 1,
    mandateId: randomId("mnd_"),
    rootMandateId: params.parent.payload.rootMandateId,
    parentMandateId: params.parent.payload.mandateId,
    depth: params.parent.payload.depth + 1,
    subject: params.parent.payload.subject,
    rpId: params.parent.payload.rpId,
    agentJkt: childJkt,
    scopes: [...new Set(params.scopes)],
    stepUpScopes: [...new Set(params.stepUpScopes ?? [])],
    constraints: params.constraints ?? structuredClone(params.parent.payload.constraints),
    maxDepth: params.maxDepth ?? params.parent.payload.maxDepth,
    issuedAt: now,
    expiresAt: params.expiresAt,
  };
  const sig = await signWithAgentKey(params.parentPrivateKey, params.parentAlgorithm, mandateSigningBytes(payload));
  return {
    payload,
    agentPublicKey: params.childPublicKey,
    proof: {
      type: "agent",
      alg: params.parentAlgorithm,
      signature: base64UrlEncode(sig),
    },
  };
}

function isSubset(child: string[], parent: string[], caseInsensitive = false): boolean {
  const pSet = new Set(caseInsensitive ? parent.map((s) => s.toUpperCase()) : parent);
  return child.every((c) => pSet.has(caseInsensitive ? c.toUpperCase() : c));
}

function isPathSubsumed(childPath: string, parentPaths: string[]): boolean {
  return parentPaths.some(
    (p) => childPath === p || (p.endsWith("/") && childPath.startsWith(p)) || childPath.startsWith(`${p}/`),
  );
}

function assertMonotonicConstraints(parent: MandateConstraints, child: MandateConstraints): void {
  if (parent.maxAmount !== undefined) {
    if (typeof child.maxAmount !== "number" || child.maxAmount < 0 || child.maxAmount > parent.maxAmount) {
      throw new PassgrantError("attenuation_violation", "Child maxAmount exceeds parent maxAmount", 403);
    }
  }
  if (parent.currency !== undefined && child.currency !== parent.currency) {
    throw new PassgrantError("attenuation_violation", "Child currency must match parent currency", 403);
  }
  if (parent.maxRequests !== undefined) {
    if (typeof child.maxRequests !== "number" || child.maxRequests < 0 || child.maxRequests > parent.maxRequests) {
      throw new PassgrantError("attenuation_violation", "Child maxRequests exceeds parent maxRequests", 403);
    }
  }
  if (parent.allowedHosts !== undefined) {
    if (!Array.isArray(child.allowedHosts) || !isSubset(child.allowedHosts, parent.allowedHosts)) {
      throw new PassgrantError("attenuation_violation", "Child allowedHosts widens parent", 403);
    }
  }
  if (parent.allowedMethods !== undefined) {
    if (!Array.isArray(child.allowedMethods) || !isSubset(child.allowedMethods, parent.allowedMethods, true)) {
      throw new PassgrantError("attenuation_violation", "Child allowedMethods widens parent", 403);
    }
  }
  if (parent.allowedPaths !== undefined) {
    if (
      !Array.isArray(child.allowedPaths) ||
      !child.allowedPaths.every((cp) => isPathSubsumed(cp, parent.allowedPaths!))
    ) {
      throw new PassgrantError("attenuation_violation", "Child allowedPaths widens parent", 403);
    }
  }
  const known = new Set(["maxAmount", "currency", "maxRequests", "allowedHosts", "allowedMethods", "allowedPaths"]);
  for (const key of Object.keys(parent)) {
    if (!known.has(key)) {
      if (canonicalizeJson(child[key]) !== canonicalizeJson(parent[key])) {
        throw new PassgrantError("attenuation_violation", `Unknown parent constraint '${key}' must be preserved`, 403);
      }
    }
  }
}

export interface VerifiedMandateChain {
  rootMandateId: string;
  leafMandateId: string;
  depth: number;
  subject: string;
  rpId: string;
  leafAgentJkt: string;
  leafAgentPublicKey: PublicJwk;
  scopes: string[];
  stepUpScopes: string[];
  constraints: MandateConstraints;
  expiresAt: number;
}

export async function verifyRootMandateEnvelope(params: {
  envelope: RootMandateEnvelope;
  expectedRpId: string;
  expectedOrigins: string[];
  store: SiteStore;
  now: number;
  skipSignCountUpdate?: boolean;
}): Promise<{ subject: string; credentialId: string; signCount: number }> {
  const { payload, agentPublicKey, proof } = params.envelope;
  if (!payload || payload.v !== 1 || payload.depth !== 0 || payload.mandateId !== payload.rootMandateId) {
    throw new PassgrantError("invalid_root_mandate", "Malformed root mandate payload", 401);
  }
  if (payload.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Root mandate rpId mismatch", 401);
  }
  if (payload.expiresAt <= payload.issuedAt) {
    throw new PassgrantError("invalid_mandate_ttl", "Mandate expiresAt must exceed issuedAt", 401);
  }
  if (payload.expiresAt <= params.now) {
    throw new PassgrantError("mandate_expired", "Mandate has expired (no auto-renewal)", 401);
  }
  const computedJkt = await computeJwkThumbprint(agentPublicKey);
  if (computedJkt !== payload.agentJkt) {
    throw new PassgrantError("jkt_mismatch", "Root agentPublicKey does not match agentJkt", 401);
  }
  if (!proof || proof.type !== "webauthn" || !proof.assertion) {
    throw new PassgrantError("invalid_root_proof", "Root mandate requires a WebAuthn proof", 401);
  }

  const credential = await params.store.getCredential(proof.assertion.credentialId);
  if (!credential) {
    throw new PassgrantError("unknown_credential", "Passkey credential not found or expired", 401);
  }
  if (credential.subject !== payload.subject) {
    throw new PassgrantError("credential_subject_mismatch", "Credential does not belong to mandate subject", 403);
  }

  const expectedChallenge = await computeMandateDigest(payload);
  // For cached root mandate replay inside MandateChain, allow equal signCount if credential signCount was already bumped on issuance
  const verifyCred = params.skipSignCountUpdate ? { ...credential, signCount: 0 } : credential;
  const verified = await verifyWebAuthnAssertion({
    assertion: proof.assertion,
    credential: verifyCred,
    expectedChallenge,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins,
  });

  if (!params.skipSignCountUpdate) {
    await params.store.updateCredentialSignCount(credential.credentialId, verified.signCount, params.now);
  }
  return { subject: credential.subject, credentialId: credential.credentialId, signCount: verified.signCount };
}

export async function verifyMandateChain(params: {
  chain: MandateChain;
  expectedRpId: string;
  expectedOrigins: string[];
  store: SiteStore;
  now: number;
}): Promise<VerifiedMandateChain> {
  if (!Array.isArray(params.chain) || params.chain.length === 0) {
    throw new PassgrantError("invalid_mandate_chain", "Empty mandate chain", 401);
  }
  const root = params.chain[0];
  if (await params.store.isRevoked(root.payload.rootMandateId)) {
    throw new PassgrantError("mandate_revoked", "Root mandate has been revoked via Kill Switch", 401);
  }

  await verifyRootMandateEnvelope({
    envelope: root,
    expectedRpId: params.expectedRpId,
    expectedOrigins: params.expectedOrigins,
    store: params.store,
    now: params.now,
    skipSignCountUpdate: true,
  });

  let parent: RootMandateEnvelope | SubMandateEnvelope = root;
  for (let i = 1; i < params.chain.length; i++) {
    const child = params.chain[i] as SubMandateEnvelope;
    const cp = child.payload;
    const pp = parent.payload;

    if (await params.store.isRevoked(cp.mandateId)) {
      throw new PassgrantError("mandate_revoked", "Sub-mandate has been revoked", 401);
    }
    if (
      cp.v !== 1 ||
      cp.rootMandateId !== pp.rootMandateId ||
      cp.parentMandateId !== pp.mandateId ||
      cp.subject !== pp.subject ||
      cp.rpId !== pp.rpId
    ) {
      throw new PassgrantError("invalid_sub_mandate", "Sub-mandate chain linkage mismatch", 403);
    }
    if (
      cp.depth !== pp.depth + 1 ||
      cp.depth > root.payload.maxDepth ||
      cp.depth > pp.maxDepth ||
      cp.maxDepth < 0 ||
      cp.maxDepth > pp.maxDepth
    ) {
      throw new PassgrantError("attenuation_violation", "Sub-mandate depth or maxDepth exceeds parent", 403);
    }
    if (cp.issuedAt < pp.issuedAt || cp.issuedAt >= cp.expiresAt || cp.expiresAt > pp.expiresAt) {
      throw new PassgrantError("attenuation_violation", "Sub-mandate lifetime exceeds parent", 403);
    }
    if (cp.expiresAt <= params.now) {
      throw new PassgrantError("mandate_expired", "Sub-mandate has expired", 401);
    }
    if (!isSubset(cp.scopes, pp.scopes)) {
      throw new PassgrantError("attenuation_violation", "Sub-mandate widens scopes", 403);
    }
    if (!isSubset(cp.stepUpScopes, pp.stepUpScopes)) {
      throw new PassgrantError("attenuation_violation", "Sub-mandate widens stepUpScopes", 403);
    }
    assertMonotonicConstraints(pp.constraints, cp.constraints);

    const childJkt = await computeJwkThumbprint(child.agentPublicKey);
    if (childJkt !== cp.agentJkt) {
      throw new PassgrantError("jkt_mismatch", "Sub-mandate agentPublicKey does not match agentJkt", 401);
    }
    if (!child.proof || child.proof.type !== "agent" || typeof child.proof.signature !== "string") {
      throw new PassgrantError("invalid_sub_proof", "Sub-mandate missing agent signature", 401);
    }
    const ok = await verifyWithAgentKey(
      parent.agentPublicKey,
      mandateSigningBytes(cp),
      base64UrlDecode(child.proof.signature),
    );
    if (!ok) {
      throw new PassgrantError("invalid_signature", "Sub-mandate signature verification failed", 401);
    }
    parent = child;
  }

  return {
    rootMandateId: root.payload.rootMandateId,
    leafMandateId: parent.payload.mandateId,
    depth: parent.payload.depth,
    subject: parent.payload.subject,
    rpId: parent.payload.rpId,
    leafAgentJkt: parent.payload.agentJkt,
    leafAgentPublicKey: parent.agentPublicKey,
    scopes: parent.payload.scopes,
    stepUpScopes: parent.payload.stepUpScopes,
    constraints: parent.payload.constraints,
    expiresAt: parent.payload.expiresAt,
  };
}

/* ---- DPoP Proof Creation & Verification ---- */

export function normalizeHtu(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  parsed.hash = "";
  return parsed.toString();
}

export async function createDpopProof(params: {
  privateKey: CryptoKey;
  algorithm: AgentKeyAlgorithm;
  method: string;
  url: string;
  bodyBytes?: Uint8Array;
  iat?: number;
  jti?: string;
}): Promise<string> {
  const payload: DpopPayload = {
    htm: params.method.toUpperCase(),
    htu: normalizeHtu(params.url),
    iat: params.iat ?? Math.floor(Date.now() / 1000),
    jti: params.jti ?? randomId("jti_"),
    bodyHash: await sha256Base64Url(params.bodyBytes ?? new Uint8Array(0)),
  };
  const canonical = canonicalizeJson(payload);
  const sig = await signWithAgentKey(
    params.privateKey,
    params.algorithm,
    utf8ToBytes(`${DOMAIN_DPOP_V1}${canonical}`),
  );
  return `${base64UrlEncode(utf8ToBytes(canonical))}.${base64UrlEncode(sig)}`;
}

export async function verifyDpopProof(params: {
  proof: string;
  expectedMethod: string;
  expectedUrl: string;
  expectedBodyHash: string;
  publicJwk: PublicJwk;
  agentJkt: string;
  store: SiteStore;
  now: number;
  maxAgeSeconds?: number;
}): Promise<DpopPayload> {
  const parts = params.proof.trim().split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    throw new PassgrantError("invalid_dpop", "Malformed DPoP header", 401);
  }
  const payloadStr = bytesToUtf8(base64UrlDecode(parts[0]));
  let payload: DpopPayload;
  try {
    payload = JSON.parse(payloadStr) as DpopPayload;
  } catch {
    throw new PassgrantError("invalid_dpop", "Invalid JSON in DPoP payload", 401);
  }

  if (
    typeof payload.htm !== "string" ||
    typeof payload.htu !== "string" ||
    typeof payload.iat !== "number" ||
    typeof payload.jti !== "string" ||
    typeof payload.bodyHash !== "string"
  ) {
    throw new PassgrantError("invalid_dpop", "Missing required DPoP claims", 401);
  }
  if (payload.htm.toUpperCase() !== params.expectedMethod.toUpperCase()) {
    throw new PassgrantError("dpop_method_mismatch", "DPoP htm mismatch", 401);
  }
  if (normalizeHtu(payload.htu) !== normalizeHtu(params.expectedUrl)) {
    throw new PassgrantError("dpop_url_mismatch", "DPoP htu mismatch", 401);
  }
  if (!constantTimeEqual(utf8ToBytes(payload.bodyHash), utf8ToBytes(params.expectedBodyHash))) {
    throw new PassgrantError("dpop_body_hash_mismatch", "DPoP bodyHash mismatch", 401);
  }

  const maxAge = params.maxAgeSeconds ?? 60;
  if (payload.iat > params.now + 15 || params.now - payload.iat > maxAge) {
    throw new PassgrantError("dpop_expired", "DPoP proof timestamp out of window", 401);
  }

  const signingBytes = utf8ToBytes(`${DOMAIN_DPOP_V1}${canonicalizeJson(payload)}`);
  const ok = await verifyWithAgentKey(params.publicJwk, signingBytes, base64UrlDecode(parts[1]));
  if (!ok) {
    throw new PassgrantError("invalid_dpop_signature", "DPoP signature verification failed", 401);
  }

  const consumed = await params.store.consumeJti(`${params.agentJkt}:${payload.jti}`, params.now + maxAge + 30, params.now);
  if (!consumed) {
    throw new PassgrantError("dpop_replay", "DPoP jti replay detected", 401);
  }
  return payload;
}
