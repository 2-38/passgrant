import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  concatBytes,
  constantTimeEqual,
  toArrayBuffer,
  utf8ToBytes,
} from "./base64url.js";
import { decodeCbor, decodeCborExact } from "./cbor.js";
import { importPublicJwk, sha256 } from "./crypto.js";
import {
  type CoseAlgorithm,
  PassgrantError,
  type PublicJwk,
  type StoredCredential,
  type WebAuthnAssertionPayload,
} from "./types.js";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

export interface WebAuthnRegistrationPayload {
  credentialId: string;
  clientDataJSON: string; // base64url
  attestationObject: string; // base64url
}

export interface VerifiedRegistration {
  credentialId: string;
  alg: CoseAlgorithm;
  publicKeyJwk: PublicJwk;
  signCount: number;
  rpIdHash: Uint8Array;
}

export interface VerifiedAssertion {
  credentialId: string;
  signCount: number;
  userPresent: boolean;
  userVerified: boolean;
  rpIdHash: Uint8Array;
}

interface ParsedClientData {
  type: string;
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}

function decodeWebAuthnBase64Url(
  input: unknown,
  code: string,
  message: string,
  status: number,
): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw new PassgrantError(code, message, status);
  }
  try {
    return base64UrlDecode(input);
  } catch {
    throw new PassgrantError(code, message, status);
  }
}

function parseClientDataJson(clientDataBytes: Uint8Array): ParsedClientData {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToUtf8(clientDataBytes));
  } catch {
    throw new PassgrantError("invalid_client_data", "Malformed WebAuthn clientDataJSON", 400);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PassgrantError("invalid_client_data", "clientDataJSON must be an object", 400);
  }
  const obj = parsed as Record<string, unknown>;
  if (
    typeof obj.type !== "string" ||
    typeof obj.challenge !== "string" ||
    typeof obj.origin !== "string"
  ) {
    throw new PassgrantError("invalid_client_data", "Missing required clientDataJSON fields", 400);
  }
  if (obj.crossOrigin === true) {
    throw new PassgrantError("cross_origin_not_allowed", "Cross-origin WebAuthn is not allowed", 403);
  }
  return {
    type: obj.type,
    challenge: obj.challenge,
    origin: obj.origin,
    crossOrigin: obj.crossOrigin as boolean | undefined,
  };
}

function parseAuthDataHeader(authData: Uint8Array): {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
} {
  if (authData.length < 37) {
    throw new PassgrantError("invalid_auth_data", "authenticatorData is shorter than 37 bytes", 400);
  }
  const rpIdHash = authData.subarray(0, 32);
  const flags = authData[32]!;
  const signCount =
    ((authData[33]! << 24) | (authData[34]! << 16) | (authData[35]! << 8) | authData[36]!) >>> 0;
  return { rpIdHash, flags, signCount };
}

function coseMapToPublicJwk(coseMap: Map<unknown, unknown>): {
  alg: CoseAlgorithm;
  publicKeyJwk: PublicJwk;
} {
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
      publicKeyJwk: {
        kty: "EC",
        crv: "P-256",
        x: base64UrlEncode(x),
        y: base64UrlEncode(y),
      },
    };
  }

  if (kty === 1 && alg === -8 && crv === 6) {
    if (!(x instanceof Uint8Array) || x.length !== 32) {
      throw new PassgrantError("invalid_cose_key", "Invalid EdDSA COSE key coordinate", 400);
    }
    return {
      alg: -8,
      publicKeyJwk: {
        kty: "OKP",
        crv: "Ed25519",
        x: base64UrlEncode(x),
      },
    };
  }

  throw new PassgrantError(
    "unsupported_cose_alg",
    `Unsupported COSE key parameters: kty=${String(kty)} alg=${String(alg)} crv=${String(crv)}`,
    400,
  );
}

/**
 * Strict ASN.1 DER ECDSA signature -> 64-byte IEEE P1363 (r || s) converter for P-256.
 */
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
    if (der[offset] === 0x00) {
      throw new PassgrantError("invalid_signature", "Non-canonical DER sequence length", 403);
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | der[offset++]!;
    }
    if (seqLen < 128) {
      throw new PassgrantError("invalid_signature", "Non-canonical DER long-form length", 403);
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
    const rawLen = der[offset++]!;
    if ((rawLen & 0x80) !== 0) {
      throw new PassgrantError("invalid_signature", "Unsupported multi-byte DER INTEGER length", 403);
    }
    const len = rawLen;
    if (len === 0 || offset + len > der.length) {
      throw new PassgrantError("invalid_signature", "Invalid DER INTEGER length", 403);
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;

    // Strict DER: ECDSA r and s are non-negative unsigned integers;
    // a high bit without leading 0x00 denotes a negative ASN.1 INTEGER.
    if ((slice[0]! & 0x80) !== 0) {
      throw new PassgrantError(
        "invalid_signature",
        "Negative DER INTEGER not permitted in ECDSA signature",
        403,
      );
    }
    // Strip single leading zero padding byte used for positive sign bit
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

/**
 * Converts a 64-byte IEEE P1363 ECDSA signature (r || s) to ASN.1 DER format.
 * Useful for test fixtures and WebAuthn authenticator simulators.
 */
export function p1363ToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) {
    throw new Error("Expected 64-byte P-256 P1363 signature");
  }
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    let trimmed = bytes.subarray(start);
    if ((trimmed[0]! & 0x80) !== 0) {
      trimmed = concatBytes(new Uint8Array([0x00]), trimmed);
    }
    return concatBytes(new Uint8Array([0x02, trimmed.length]), trimmed);
  };
  const rDer = encodeInt(raw.subarray(0, 32));
  const sDer = encodeInt(raw.subarray(32, 64));
  const seqBody = concatBytes(rDer, sDer);
  return concatBytes(new Uint8Array([0x30, seqBody.length]), seqBody);
}

export async function verifyWebAuthnRegistration(params: {
  registration: WebAuthnRegistrationPayload;
  expectedChallenge: string;
  expectedRpId: string;
  expectedOrigins: string[];
  requireUserVerification?: boolean;
}): Promise<VerifiedRegistration> {
  if (
    !params.registration ||
    typeof params.registration !== "object" ||
    Array.isArray(params.registration)
  ) {
    throw new PassgrantError("invalid_client_data", "Invalid WebAuthn registration payload", 400);
  }
  const requireUv = params.requireUserVerification ?? true;
  const clientDataBytes = decodeWebAuthnBase64Url(
    params.registration.clientDataJSON,
    "invalid_client_data",
    "Invalid base64url in WebAuthn clientDataJSON",
    400,
  );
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

  const attestationBytes = decodeWebAuthnBase64Url(
    params.registration.attestationObject,
    "invalid_attestation",
    "Invalid base64url in WebAuthn attestationObject",
    400,
  );
  let attObj: unknown;
  try {
    attObj = decodeCborExact(attestationBytes);
  } catch {
    throw new PassgrantError("invalid_attestation", "Malformed CBOR in attestationObject", 400);
  }
  if (!(attObj instanceof Map)) {
    throw new PassgrantError("invalid_attestation", "attestationObject must be a CBOR map", 400);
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
  if ((flags & FLAG_UP) === 0) {
    throw new PassgrantError("up_required", "User Presence (UP=1) is required", 403);
  }
  if (requireUv && (flags & FLAG_UV) === 0) {
    throw new PassgrantError("uv_required", "User Verification (UV=1) is required", 403);
  }
  if ((flags & FLAG_AT) === 0) {
    throw new PassgrantError("missing_attested_data", "Attested credential data flag missing", 400);
  }
  if (authData.length < 55) {
    throw new PassgrantError("invalid_auth_data", "Truncated attested credential data", 400);
  }

  const credIdLen = (authData[53]! << 8) | authData[54]!;
  const credIdStart = 55;
  const credIdEnd = credIdStart + credIdLen;
  if (credIdEnd > authData.length) {
    throw new PassgrantError("invalid_auth_data", "Truncated credential ID in authData", 400);
  }
  const credIdBytes = authData.subarray(credIdStart, credIdEnd);
  const parsedCredId = base64UrlEncode(credIdBytes);
  if (parsedCredId !== params.registration.credentialId) {
    throw new PassgrantError("credential_id_mismatch", "credentialId does not match authData", 400);
  }

  const coseSlice = authData.subarray(credIdEnd);
  let coseVal: unknown;
  try {
    ({ value: coseVal } = decodeCbor(coseSlice));
  } catch {
    throw new PassgrantError("invalid_cose_key", "Malformed CBOR in COSE public key", 400);
  }
  if (!(coseVal instanceof Map)) {
    throw new PassgrantError("invalid_cose_key", "COSE public key must be a CBOR map", 400);
  }
  const { alg, publicKeyJwk } = coseMapToPublicJwk(coseVal);

  // Verify the key imports cleanly in Web Crypto
  try {
    await importPublicJwk(publicKeyJwk);
  } catch {
    throw new PassgrantError("invalid_cose_key", "Invalid COSE public key", 400);
  }

  return {
    credentialId: parsedCredId,
    alg,
    publicKeyJwk,
    signCount,
    rpIdHash,
  };
}

export async function verifyWebAuthnAssertion(params: {
  assertion: WebAuthnAssertionPayload;
  credential: StoredCredential;
  expectedChallenge: string;
  expectedRpId: string;
  expectedOrigins: string[];
}): Promise<VerifiedAssertion> {
  if (
    !params.assertion ||
    typeof params.assertion !== "object" ||
    Array.isArray(params.assertion)
  ) {
    throw new PassgrantError("invalid_client_data", "Invalid WebAuthn assertion payload", 400);
  }
  if (params.assertion.credentialId !== params.credential.credentialId) {
    throw new PassgrantError("credential_mismatch", "Credential ID mismatch", 403);
  }
  if (params.credential.rpId !== params.expectedRpId) {
    throw new PassgrantError("rpid_mismatch", "Credential rpId mismatch", 403);
  }

  const clientDataBytes = decodeWebAuthnBase64Url(
    params.assertion.clientDataJSON,
    "invalid_client_data",
    "Invalid base64url in WebAuthn clientDataJSON",
    400,
  );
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

  const authData = decodeWebAuthnBase64Url(
    params.assertion.authenticatorData,
    "invalid_auth_data",
    "Invalid base64url in WebAuthn authenticatorData",
    400,
  );
  const { rpIdHash, flags, signCount } = parseAuthDataHeader(authData);

  const expectedRpIdHash = await sha256(params.expectedRpId);
  if (!constantTimeEqual(rpIdHash, expectedRpIdHash)) {
    throw new PassgrantError("rpid_mismatch", "WebAuthn rpIdHash mismatch", 403);
  }

  const userPresent = (flags & FLAG_UP) !== 0;
  const userVerified = (flags & FLAG_UV) !== 0;
  if (!userPresent) {
    throw new PassgrantError("up_required", "User Presence (UP=1) is required", 403);
  }
  if (!userVerified) {
    throw new PassgrantError("uv_required", "User Verification (UV=1) is required", 403);
  }

  if (
    (params.credential.signCount > 0 || signCount > 0) &&
    signCount <= params.credential.signCount
  ) {
    throw new PassgrantError(
      "sign_count_regression",
      `Authenticator signCount regression: ${signCount} <= ${params.credential.signCount}`,
      403,
    );
  }

  const clientDataHash = await sha256(clientDataBytes);
  const signedData = concatBytes(authData, clientDataHash);
  const rawSig = decodeWebAuthnBase64Url(
    params.assertion.signature,
    "invalid_signature",
    "Invalid base64url in WebAuthn signature",
    403,
  );

  let key: CryptoKey;
  let algorithm: "Ed25519" | "ES256";
  try {
    ({ key, algorithm } = await importPublicJwk(params.credential.publicKeyJwk));
  } catch {
    throw new PassgrantError("invalid_public_jwk", "Invalid stored credential public key", 400);
  }
  let valid = false;

  if (params.credential.alg === -7 && algorithm === "ES256") {
    const p1363Sig = derToP1363(rawSig, 32);
    valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      toArrayBuffer(p1363Sig),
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

  return {
    credentialId: params.credential.credentialId,
    signCount,
    userPresent,
    userVerified,
    rpIdHash,
  };
}
