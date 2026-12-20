import {
  type AgentKeyAlgorithm,
  type AgentKeyPair,
  type CoseAlgorithm,
  PassgrantError,
  type PublicJwk,
  type StoredCredential,
  type WebAuthnAssertionPayload,
  type WebAuthnRegistrationPayload,
} from "./types.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function utf8ToBytes(str: string): Uint8Array {
  return textEncoder.encode(str);
}

export function bytesToUtf8(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function base64UrlEncode(data: Uint8Array | ArrayBuffer): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlDecode(str: string): Uint8Array {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]*$/.test(str)) {
    throw new PassgrantError("invalid_base64url", "Invalid base64url string", 400);
  }
  const padLen = str.length % 4 === 2 ? 2 : str.length % 4 === 3 ? 1 : str.length % 4 === 0 ? 0 : -1;
  if (padLen < 0) {
    throw new PassgrantError("invalid_base64url", "Invalid base64url length", 400);
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function randomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  crypto.getRandomValues(out);
  return out;
}

export function randomId(prefix: string, byteLength = 16): string {
  return `${prefix}${base64UrlEncode(randomBytes(byteLength))}`;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? utf8ToBytes(data) : data;
  const digest = await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes));
  return new Uint8Array(digest);
}

export async function sha256Base64Url(data: Uint8Array | string): Promise<string> {
  return base64UrlEncode(await sha256(data));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = await sha256(data);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new PassgrantError("invalid_json_number", "Non-finite number cannot be canonicalized", 400);
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJson(item))).join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
    return `{${entries.join(",")}}`;
  }
  throw new PassgrantError("invalid_json_value", `Unsupported value type: ${t}`, 400);
}

/**
 * RFC 7638 SHA-256 JWK Thumbprint (unpadded base64url).
 */
export async function computeJwkThumbprint(jwk: PublicJwk): Promise<string> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
    return sha256Base64Url(canonicalizeJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x }));
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string") {
    return sha256Base64Url(canonicalizeJson({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }));
  }
  throw new PassgrantError("unsupported_jwk", "Unsupported JWK for thumbprint", 400);
}

export async function generateAgentKeyPair(algorithm: AgentKeyAlgorithm = "Ed25519"): Promise<AgentKeyPair> {
  if (algorithm === "Ed25519") {
    const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const raw = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const publicJwk: PublicJwk = { kty: "OKP", crv: "Ed25519", x: raw.x! };
    return {
      algorithm: "Ed25519",
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      publicJwk,
      jkt: await computeJwkThumbprint(publicJwk),
    };
  }
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const raw = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicJwk: PublicJwk = { kty: "EC", crv: "P-256", x: raw.x!, y: raw.y! };
  return {
    algorithm: "ES256",
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicJwk,
    jkt: await computeJwkThumbprint(publicJwk),
  };
}

export async function importPublicJwk(jwk: PublicJwk): Promise<{ key: CryptoKey; algorithm: AgentKeyAlgorithm }> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519" && typeof jwk.x === "string") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
      "Ed25519",
      false,
      ["verify"],
    );
    return { key, algorithm: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && typeof jwk.x === "string" && typeof jwk.y === "string") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return { key, algorithm: "ES256" };
  }
  throw new PassgrantError("unsupported_jwk", "Unsupported public key JWK", 400);
}

export async function signWithAgentKey(
  privateKey: CryptoKey,
  algorithm: AgentKeyAlgorithm,
  message: Uint8Array,
): Promise<Uint8Array> {
  if (algorithm === "Ed25519") {
    return new Uint8Array(await crypto.subtle.sign("Ed25519", privateKey, toArrayBuffer(message)));
  }
  return new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, toArrayBuffer(message)),
  );
}

export async function verifyWithAgentKey(
  publicJwk: PublicJwk,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const { key, algorithm } = await importPublicJwk(publicJwk);
  if (algorithm === "Ed25519") {
    if (signature.length !== 64) return false;
    return crypto.subtle.verify("Ed25519", key, toArrayBuffer(signature), toArrayBuffer(message));
  }
  if (signature.length !== 64) return false;
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    toArrayBuffer(signature),
    toArrayBuffer(message),
  );
}

/* ---- Minimal RFC 8949 CBOR decoder for WebAuthn attestationObject & COSE keys ---- */

function readUint(bytes: Uint8Array, offset: number, ai: number): { value: number; next: number } {
  if (ai < 24) return { value: ai, next: offset };
  if (ai === 24) {
    if (offset + 1 > bytes.length) throw new PassgrantError("invalid_cbor", "Truncated CBOR uint8", 400);
    return { value: bytes[offset]!, next: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > bytes.length) throw new PassgrantError("invalid_cbor", "Truncated CBOR uint16", 400);
    return { value: (bytes[offset]! << 8) | bytes[offset + 1]!, next: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > bytes.length) throw new PassgrantError("invalid_cbor", "Truncated CBOR uint32", 400);
    const val =
      ((bytes[offset]! << 24) |
        (bytes[offset + 1]! << 16) |
        (bytes[offset + 2]! << 8) |
        bytes[offset + 3]!) >>>
      0;
    return { value: val, next: offset + 4 };
  }
  throw new PassgrantError("invalid_cbor", `Unsupported CBOR additional info ${ai}`, 400);
}

export function decodeCbor(bytes: Uint8Array, startOffset = 0, depth = 0): { value: unknown; offset: number } {
  if (depth > 32) throw new PassgrantError("invalid_cbor", "CBOR nesting too deep", 400);
  if (startOffset >= bytes.length) throw new PassgrantError("invalid_cbor", "Unexpected end of CBOR", 400);
  const head = bytes[startOffset]!;
  const major = head >> 5;
  const ai = head & 0x1f;
  const offset = startOffset + 1;

  if (major === 0) {
    const { value, next } = readUint(bytes, offset, ai);
    return { value, offset: next };
  }
  if (major === 1) {
    const { value, next } = readUint(bytes, offset, ai);
    return { value: -1 - value, offset: next };
  }
  if (major === 2) {
    const { value: len, next } = readUint(bytes, offset, ai);
    if (next + len > bytes.length) throw new PassgrantError("invalid_cbor", "Truncated CBOR byte string", 400);
    return { value: bytes.subarray(next, next + len), offset: next + len };
  }
  if (major === 3) {
    const { value: len, next } = readUint(bytes, offset, ai);
    if (next + len > bytes.length) throw new PassgrantError("invalid_cbor", "Truncated CBOR text string", 400);
    return { value: bytesToUtf8(bytes.subarray(next, next + len)), offset: next + len };
  }
  if (major === 4) {
    const { value: len, next } = readUint(bytes, offset, ai);
    const arr: unknown[] = [];
    let cur = next;
    for (let i = 0; i < len; i++) {
      const item = decodeCbor(bytes, cur, depth + 1);
      arr.push(item.value);
      cur = item.offset;
    }
    return { value: arr, offset: cur };
  }
  if (major === 5) {
    const { value: len, next } = readUint(bytes, offset, ai);
    const map = new Map<unknown, unknown>();
    let cur = next;
    for (let i = 0; i < len; i++) {
      const k = decodeCbor(bytes, cur, depth + 1);
      const v = decodeCbor(bytes, k.offset, depth + 1);
      map.set(k.value, v.value);
      cur = v.offset;
    }
    return { value: map, offset: cur };
  }
  if (major === 7) {
    if (ai === 20) return { value: false, offset };
    if (ai === 21) return { value: true, offset };
    if (ai === 22) return { value: null, offset };
    if (ai === 23) return { value: undefined, offset };
  }
  throw new PassgrantError("invalid_cbor", `Unsupported CBOR major=${major} ai=${ai}`, 400);
}

/* ---- WebAuthn Verification (ES256 -7 & EdDSA -8, UV=1 required) ---- */

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

export function derToP1363(der: Uint8Array, componentLength = 32): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new PassgrantError("invalid_signature", "Invalid DER ECDSA signature header", 403);
  }
  let offset = 1;
  let seqLen = der[offset++]!;
  if (seqLen & 0x80) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER sequence length", 403);
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | der[offset++]!;
    }
  }
  if (offset + seqLen !== der.length) {
    throw new PassgrantError("invalid_signature", "DER signature length mismatch", 403);
  }
  const readInt = (): Uint8Array => {
    if (offset >= der.length || der[offset++] !== 0x02) {
      throw new PassgrantError("invalid_signature", "Expected DER INTEGER tag", 403);
    }
    if (offset >= der.length) {
      throw new PassgrantError("invalid_signature", "Truncated DER INTEGER length", 403);
    }
    const len = der[offset++]!;
    if (len === 0 || offset + len > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER INTEGER length", 403);
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;
    if (slice.length > 1 && slice[0] === 0x00) {
      if ((slice[1]! & 0x80) === 0) {
        throw new PassgrantError("invalid_signature", "Non-canonical DER integer padding", 403);
      }
      slice = slice.subarray(1);
    }
    if (slice.length > componentLength) {
      throw new PassgrantError("invalid_signature", "DER integer exceeds field size", 403);
    }
    const padded = new Uint8Array(componentLength);
    padded.set(slice, componentLength - slice.length);
    return padded;
  };
  const r = readInt();
  const s = readInt();
  if (offset !== der.length) {
    throw new PassgrantError("invalid_signature", "Trailing bytes in DER ECDSA signature", 403);
  }
  return concatBytes(r, s);
}

export function p1363ToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new Error("Expected 64-byte P-256 P1363 signature");
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let trimmed = bytes.subarray(start);
    if ((trimmed[0]! & 0x80) !== 0) trimmed = concatBytes(new Uint8Array([0x00]), trimmed);
    return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
  };
  const body = concatBytes(encodeInt(raw.subarray(0, 32)), encodeInt(raw.subarray(32, 64)));
  return concatBytes(new Uint8Array([0x30, body.length]), body);
}

function parseClientDataJson(clientDataBytes: Uint8Array): {
  type: string;
  challenge: string;
  origin: string;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToUtf8(clientDataBytes));
  } catch {
    throw new PassgrantError("invalid_client_data", "Malformed WebAuthn clientDataJSON", 400);
  }
  if (!parsed || typeof parsed !== "object") {
    throw new PassgrantError("invalid_client_data", "clientDataJSON must be an object", 400);
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.type !== "string" || typeof obj.challenge !== "string" || typeof obj.origin !== "string") {
    throw new PassgrantError("invalid_client_data", "Missing required clientDataJSON fields", 400);
  }
  if (obj.crossOrigin === true) {
    throw new PassgrantError("cross_origin_not_allowed", "Cross-origin WebAuthn is not allowed", 403);
  }
  return { type: obj.type, challenge: obj.challenge, origin: obj.origin };
}

function parseAuthDataHeader(authData: Uint8Array): { rpIdHash: Uint8Array; flags: number; signCount: number } {
  if (authData.length < 37) {
    throw new PassgrantError("invalid_auth_data", "authenticatorData is shorter than 37 bytes", 400);
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32]!;
  const signCount =
    ((authData[33]! << 24) | (authData[34]! << 16) | (authData[35]! << 8) | authData[36]!) >>> 0;
  return { rpIdHash, flags, signCount };
}

function coseMapToPublicJwk(coseMap: Map<unknown, unknown>): { alg: CoseAlgorithm; publicKeyJwk: PublicJwk } {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  const crv = coseMap.get(-1);
  const x = coseMap.get(-2);

  if (kty === 2 && alg === -7 && crv === 1) {
    const y = coseMap.get(-3);
    if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid ES256 COSE key coordinates", 400);
    }
    return {
      alg: -7,
      publicKeyJwk: { kty: "EC", crv: "P-256", x: base64UrlEncode(x), y: base64UrlEncode(y) },
    };
  }
  if (kty === 1 && alg === -8 && crv === 6) {
    if (!(x instanceof Uint8Array) || x.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid EdDSA COSE key coordinate", 400);
    }
    return {
      alg: -8,
      publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: base64UrlEncode(x) },
    };
  }
  throw new PassgrantError("unsupported_cose_alg", `Unsupported COSE alg=${String(alg)}`, 400);
}

export async function verifyWebAuthnRegistration(params: {
  registration: WebAuthnRegistrationPayload;
  expectedChallenge: string;
  expectedRpId: string;
  expectedOrigins: string[];
}): Promise<{ credentialId: string; alg: CoseAlgorithm; publicKeyJwk: PublicJwk; signCount: number }> {
  const clientDataBytes = base64UrlDecode(params.registration.clientDataJSON);
  const clientData = parseClientDataJson(clientDataBytes);
  if (clientData.type !== "webauthn.create") {
    throw new PassgrantError("invalid_client_data_type", "Expected webauthn.create", 400);
  }
  if (!constantTimeEqual(utf8ToBytes(clientData.challenge), utf8ToBytes(params.expectedChallenge))) {
    throw new PassgrantError("challenge_mismatch", "WebAuthn registration challenge mismatch", 403);
  }
  if (!params.expectedOrigins.includes(clientData.origin)) {
    throw new PassgrantError("origin_mismatch", `Origin ${clientData.origin} not allowed`, 403);
  }

  const attestationBytes = base64UrlDecode(params.registration.attestationObject);
  const { value: attObj, offset } = decodeCbor(attestationBytes);
  if (offset !== attestationBytes.length || !(attObj instanceof Map)) {
    throw new PassgrantError("invalid_attestation", "attestationObject must be a canonical CBOR map", 400);
  }
  const authData = attObj.get("authData");
  if (!(authData instanceof Uint8Array)) {
    throw new PassgrantError("invalid_attestation", "Missing authData in attestationObject", 400);
  }

  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);
  const expectedRpIdHash = await sha256(params.expectedRpId);
  if (!constantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }
  if ((flags & FLAG_UP) === 0) throw new PassgrantError("up_required", "User Presence (UP=1) required", 403);
  if ((flags & FLAG_UV) === 0) throw new PassgrantError("uv_required", "User Verification (UV=1) required", 403);
  if ((flags & FLAG_AT) === 0 || authData.length < 55) {
    throw new PassgrantError("missing_attested_data", "Attested credential data missing", 400);
  }

  const credIdLen = (authData[53]! << 8) | authData[54]!;
  const credIdEnd = 55 + credIdLen;
  if (credIdEnd > authData.length) {
    throw new PassgrantError("invalid_auth_data", "Truncated credentialId in authData", 400);
  }
  const parsedCredId = base64UrlEncode(authData.subarray(55, credIdEnd));
  if (parsedCredId !== params.registration.credentialId) {
    throw new PassgrantError("credential_id_mismatch", "credentialId does not match authData", 400);
  }

  const { value: coseVal } = decodeCbor(authData.subarray(credIdEnd));
  if (!(coseVal instanceof Map)) {
    throw new PassgrantError("invalid_cose_key", "COSE public key must be a CBOR map", 400);
  }
  const { alg, publicKeyJwk } = coseMapToPublicJwk(coseVal);
  await importPublicJwk(publicKeyJwk);

  return { credentialId: parsedCredId, alg, publicKeyJwk, signCount };
}

export async function verifyWebAuthnAssertion(params: {
  assertion: WebAuthnAssertionPayload;
  credential: StoredCredential;
  expectedChallenge: string;
  expectedRpId: string;
  expectedOrigins: string[];
}): Promise<{ credentialId: string; signCount: number }> {
  if (params.assertion.credentialId !== params.credential.credentialId) {
    throw new PassgrantError("credential_mismatch", "Credential ID mismatch", 403);
  }
  if (params.credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Credential rpId mismatch", 403);
  }

  const clientDataBytes = base64UrlDecode(params.assertion.clientDataJSON);
  const clientData = parseClientDataJson(clientDataBytes);
  if (clientData.type !== "webauthn.get") {
    throw new PassgrantError("invalid_client_data_type", "Expected webauthn.get", 400);
  }
  if (!constantTimeEqual(utf8ToBytes(clientData.challenge), utf8ToBytes(params.expectedChallenge))) {
    throw new PassgrantError("challenge_mismatch", "WebAuthn challenge mismatch", 403);
  }
  if (!params.expectedOrigins.includes(clientData.origin)) {
    throw new PassgrantError("origin_mismatch", `Origin ${clientData.origin} not allowed`, 403);
  }

  const authData = base64UrlDecode(params.assertion.authenticatorData);
  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);
  const expectedRpIdHash = await sha256(params.expectedRpId);
  if (!constantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }
  if ((flags & FLAG_UP) === 0) throw new PassgrantError("up_required", "User Presence (UP=1) required", 403);
  if ((flags & FLAG_UV) === 0) throw new PassgrantError("uv_required", "User Verification (UV=1) required", 403);
  if ((params.credential.signCount > 0 || signCount > 0) && signCount <= params.credential.signCount) {
    throw new PassgrantError("sign_count_regression", "Authenticator signCount regression", 403);
  }

  const signedData = concatBytes(authData, await sha256(clientDataBytes));
  const rawSig = base64UrlDecode(params.assertion.signature);
  const { key, algorithm } = await importPublicJwk(params.credential.publicKeyJwk);

  let valid = false;
  if (params.credential.alg === -7 && algorithm === "ES256") {
    const p1363 = derToP1363(rawSig, 32);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBuffer(p1363),
      toArrayBuffer(signedData),
    );
  } else if (params.credential.alg === -8 && algorithm === "Ed25519") {
    if (rawSig.length !== 64) {
      throw new PassgrantError("invalid_signature", "EdDSA signature must be 64 bytes", 403);
    }
    valid = await crypto.subtle.verify("Ed25519", key, toArrayBuffer(rawSig), toArrayBuffer(signedData));
  } else {
    throw new PassgrantError("unsupported_cose_alg", "Credential algorithm mismatch", 403);
  }

  if (!valid) {
    throw new PassgrantError("invalid_signature", "WebAuthn signature verification failed", 403);
  }
  return { credentialId: params.credential.credentialId, signCount };
}
