import { PassgrantError } from "./errors.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const DECODE_TABLE = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) {
  DECODE_TABLE[ALPHABET.charCodeAt(i)] = i;
}

/**
 * Pure UTF-8 encoder compatible with Hermes, JSC, Node.js, and browsers.
 */
export function utf8ToBytes(input: string): Uint8Array {
  if (typeof TextEncoder !== "undefined") {
    return new TextEncoder().encode(input);
  }
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    let cp = input.charCodeAt(i);
    if (cp >= 0xd800 && cp <= 0xdbff && i + 1 < input.length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        cp = ((cp - 0xd800) << 10) + (next - 0xdc00) + 0x10000;
        i++;
      }
    }
    if (cp <= 0x7f) {
      bytes.push(cp);
    } else if (cp <= 0x7ff) {
      bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    } else if (cp <= 0xffff) {
      bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else {
      bytes.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f),
      );
    }
  }
  return new Uint8Array(bytes);
}

/**
 * Strict RFC 4648 Section 5 unpadded Base64URL encoder.
 */
export function base64UrlEncode(input: Uint8Array | ArrayBuffer): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.length === 0) return "";
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i]!;
    const hasB1 = i + 1 < bytes.length;
    const hasB2 = i + 2 < bytes.length;
    const b1 = hasB1 ? bytes[i + 1]! : 0;
    const b2 = hasB2 ? bytes[i + 2]! : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += ALPHABET[(triple >>> 18) & 0x3f]!;
    out += ALPHABET[(triple >>> 12) & 0x3f]!;
    if (hasB1) out += ALPHABET[(triple >>> 6) & 0x3f]!;
    if (hasB2) out += ALPHABET[triple & 0x3f]!;
  }
  return out;
}

/**
 * Strict RFC 4648 Section 5 unpadded Base64URL decoder.
 */
export function base64UrlDecode(input: string): Uint8Array {
  if (typeof input !== "string") {
    throw new PassgrantError("invalid_base64url", "Base64URL input must be a string");
  }
  if (input.length === 0) return new Uint8Array(0);
  const rem = input.length % 4;
  if (rem === 1) {
    throw new PassgrantError("invalid_base64url", `Invalid base64url length ${input.length}`);
  }

  const sextets = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    const val = code < 128 ? DECODE_TABLE[code]! : -1;
    if (val < 0) {
      throw new PassgrantError("invalid_base64url", `Unexpected base64url character '${input[i]}'`);
    }
    sextets[i] = val;
  }

  const fullGroups = Math.floor(input.length / 4);
  const extraBytes = rem === 2 ? 1 : rem === 3 ? 2 : 0;
  const out = new Uint8Array(fullGroups * 3 + extraBytes);
  let inIdx = 0;
  let outIdx = 0;

  for (let g = 0; g < fullGroups; g++) {
    const triple =
      (sextets[inIdx]! << 18) |
      (sextets[inIdx + 1]! << 12) |
      (sextets[inIdx + 2]! << 6) |
      sextets[inIdx + 3]!;
    out[outIdx++] = (triple >>> 16) & 0xff;
    out[outIdx++] = (triple >>> 8) & 0xff;
    out[outIdx++] = triple & 0xff;
    inIdx += 4;
  }

  if (rem === 2) {
    const v = (sextets[inIdx]! << 6) | sextets[inIdx + 1]!;
    out[outIdx] = (v >>> 4) & 0xff;
  } else if (rem === 3) {
    const v = (sextets[inIdx]! << 12) | (sextets[inIdx + 1]! << 6) | sextets[inIdx + 2]!;
    out[outIdx++] = (v >>> 10) & 0xff;
    out[outIdx] = (v >>> 2) & 0xff;
  }

  return out;
}

/**
 * Normalizes standard base64 (with `+`, `/`, `=`) or base64url into strict unpadded base64url.
 */
export function normalizeToBase64Url(input: string): string {
  const converted = input.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  base64UrlDecode(converted);
  return converted;
}
