import { base64UrlEncode, utf8ToBytes } from "./base64url.js";
import { PassgrantError } from "./errors.js";
import { canonicalizeJson } from "./jcs.js";
import { sha256Bytes } from "./sha256.js";
import type { ActionDigestInput } from "./types.js";

export const DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:";
export const DOMAIN_ACTION_V1 = "passgrant:action:v1:";
export const DOMAIN_DPOP_V1 = "passgrant:dpop:v1:";
export const DOMAIN_VCODE_V1 = "passgrant:vcode:v1:";
export const DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:";

const VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

export function sha256(data: Uint8Array | string): Uint8Array {
  return sha256Bytes(typeof data === "string" ? utf8ToBytes(data) : data);
}

export function sha256Base64Url(data: Uint8Array | string): string {
  return base64UrlEncode(sha256(data));
}

export function computeBodyHash(body: Uint8Array | string): string {
  return sha256Base64Url(body);
}

export function computeMandateDigest(payload: unknown): string {
  return sha256Base64Url(`${DOMAIN_MANDATE_V1}${canonicalizeJson(payload)}`);
}

export function computeActionDigest(input: ActionDigestInput): string {
  return sha256Base64Url(`${DOMAIN_ACTION_V1}${canonicalizeJson(input)}`);
}

export function computeRevokeChallenge(mandateId: string): string {
  return sha256Base64Url(`${DOMAIN_REVOKE_V1}${mandateId}`);
}

export function deriveVerificationCode(actionDigest: string): string {
  const hash = sha256(`${DOMAIN_VCODE_V1}${actionDigest}`);
  // Avoid BigInt reliance on older Hermes engines: split 40 bits into top 16 bits + low 24 bits.
  const hi16 = (hash[0]! << 8) | hash[1]!;
  const lo24 = (hash[2]! << 16) | (hash[3]! << 8) | hash[4]!;
  const indices = [
    (hi16 >>> 11) & 31,
    (hi16 >>> 6) & 31,
    (hi16 >>> 1) & 31,
    ((hi16 & 1) << 4) | ((lo24 >>> 20) & 15),
    (lo24 >>> 15) & 31,
    (lo24 >>> 10) & 31,
    (lo24 >>> 5) & 31,
    lo24 & 31,
  ];
  const chars = indices.map((idx) => VCODE_ALPHABET[idx]!).join("");
  return `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  return constantTimeEqual(utf8ToBytes(a), utf8ToBytes(b));
}

export function verifyActionDigest(input: ActionDigestInput, expectedDigest: string): void {
  const actual = computeActionDigest(input);
  if (!constantTimeEqualStrings(actual, expectedDigest)) {
    throw new PassgrantError(
      "action_digest_mismatch",
      `actionDigest mismatch (expected ${expectedDigest}, got ${actual})`,
    );
  }
}
