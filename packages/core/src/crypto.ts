import { base64UrlDecode, base64UrlEncode, toArrayBuffer, utf8ToBytes } from "./base64url.js";
import { canonicalizeJson } from "./jcs.js";
import type { ActionDigestInput, AgentKeyAlgorithm, AgentKeyPair, MandatePayload, PublicJwk } from "./types.js";

export const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
export const DOMAIN_ACTION_V1 = "passgrant:action:v1:";
export const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
export const DOMAIN_VCODE_V1 = "passgrant:vcode:v1:";

const VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? utf8ToBytes(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(data: Uint8Array | string): Promise<string> {
  return base64UrlEncode(await sha256(data));
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function randomId(prefix: string, byteLength = 16): string {
  return `${prefix}_${base64UrlEncode(randomBytes(byteLength))}`;
}

/**
 * RFC 7638 JWK Thumbprint (SHA-256) for OKP (Ed25519) and EC (P-256) public keys.
 */
export async function computeJwkThumbprint(jwk: PublicJwk): Promise<string> {
  let canonicalInput: Record<string, string>;
  if (jwk.kty === "OKP") {
    if (!jwk.crv || !jwk.x) throw new Error("Invalid OKP JWK: missing crv or x");
    canonicalInput = { crv: jwk.crv, kty: "OKP", x: jwk.x };
  } else if (jwk.kty === "EC") {
    if (!jwk.crv || !jwk.x || !jwk.y) throw new Error("Invalid EC JWK: missing crv, x, or y");
    canonicalInput = { crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`Unsupported JWK kty for thumbprint: ${String((jwk as { kty?: unknown }).kty)}`);
  }
  const canonical = canonicalizeJson(canonicalInput);
  return sha256Base64Url(canonical);
}

export function normalizePublicJwk(jwk: JsonWebKey): PublicJwk {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
    return { kty: "OKP", crv: "Ed25519", x: jwk.x };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string") {
    return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  }
  throw new Error(`Unsupported public JWK: kty=${jwk.kty} crv=${jwk.crv}`);
}

export async function generateAgentKeyPair(algorithm: AgentKeyAlgorithm = "Ed25519"): Promise<AgentKeyPair> {
  let pair: CryptoKeyPair;
  if (algorithm === "Ed25519") {
    pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  } else if (algorithm === "ES256") {
    pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
  } else {
    throw new Error(`Unsupported agent key algorithm: ${String(algorithm)}`);
  }

  const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk = normalizePublicJwk(rawJwk);
  const jkt = await computeJwkThumbprint(publicJwk);
  return {
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    jkt,
  };
}

export async function importPublicJwk(jwk: PublicJwk): Promise<{ key: CryptoKey; algorithm: AgentKeyAlgorithm }> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
      "Ed25519",
      true,
      ["verify"],
    );
    return { key, algorithm: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.y) {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    return { key, algorithm: "ES256" };
  }
  throw new Error(`Unsupported public JWK: ${jwk.kty}/${jwk.crv}`);
}

export async function importPrivateJwk(jwk: JsonWebKey): Promise<AgentKeyPair> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && jwk.x && jwk.d) {
    const privateKey = await crypto.subtle.importKey("jwk", jwk, "Ed25519", true, ["sign"]);
    const publicJwk: PublicJwk = { kty: "OKP", crv: "Ed25519", x: jwk.x };
    const { key: publicKey } = await importPublicJwk(publicJwk);
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "Ed25519", publicKey, privateKey, publicJwk, jkt };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.x && jwk.y && jwk.d) {
    const privateKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign"],
    );
    const publicJwk: PublicJwk = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
    const { key: publicKey } = await importPublicJwk(publicJwk);
    const jkt = await computeJwkThumbprint(publicJwk);
    return { algorithm: "ES256", publicKey, privateKey, publicJwk, jkt };
  }
  throw new Error("Unsupported private JWK");
}

export async function signWithAgentKey(
  privateKey: CryptoKey,
  algorithm: AgentKeyAlgorithm,
  message: Uint8Array,
): Promise<Uint8Array> {
  if (algorithm === "Ed25519") {
    const sig = await crypto.subtle.sign("Ed25519", privateKey, toArrayBuffer(message));
    return new Uint8Array(sig);
  }
  if (algorithm === "ES256") {
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      toArrayBuffer(message),
    );
    return new Uint8Array(sig);
  }
  throw new Error(`Unsupported signing algorithm: ${String(algorithm)}`);
}

export async function verifyWithPublicJwk(
  publicJwk: PublicJwk,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  const { key, algorithm } = await importPublicJwk(publicJwk);
  if (algorithm === "Ed25519") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify("Ed25519", key, toArrayBuffer(signature), toArrayBuffer(message));
  }
  if (algorithm === "ES256") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBuffer(signature),
      toArrayBuffer(message),
    );
  }
  return false;
}

export function mandateSigningInput(payload: MandatePayload): Uint8Array {
  return utf8ToBytes(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
}

export async function computeMandateDigest(payload: MandatePayload): Promise<string> {
  return sha256Base64Url(mandateSigningInput(payload));
}

export function actionDigestSigningInput(input: ActionDigestInput): Uint8Array {
  return utf8ToBytes(`${DOMAIN_ACTION_V1}${canonicalizeJson(input)}`);
}

export async function computeActionDigest(input: ActionDigestInput): Promise<string> {
  return sha256Base64Url(actionDigestSigningInput(input));
}

/**
 * Derives a deterministic 8-character human verification code (XXXX-XXXX)
 * from actionDigest so the terminal/agent and the human approver UI can match it.
 */
export async function deriveVerificationCode(actionDigest: string): Promise<string> {
  const hash = await sha256(`${DOMAIN_VCODE_V1}${actionDigest}`);
  // Use 40 bits (5 bytes) -> 8 x 5-bit indices into unambiguous 32-char alphabet
  let bits = 0n;
  for (let i = 0; i < 5; i++) {
    bits = (bits << 8n) | BigInt(hash[i]!);
  }
  let chars = "";
  for (let i = 7; i >= 0; i--) {
    const idx = Number((bits >> BigInt(i * 5)) & 31n);
    chars += VCODE_ALPHABET[idx]!;
  }
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

export function decodeSignatureBase64Url(sig: string): Uint8Array {
  return base64UrlDecode(sig);
}
