import {
  base64UrlDecode,
  base64UrlEncode,
  bytesToUtf8,
  concatBytes,
  toArrayBuffer,
  utf8ToBytes,
} from "../base64url.js";
import { randomBytes } from "../crypto.js";

export interface VapidKeyPair {
  publicKey: string; // base64url 65-byte uncompressed P-256 point
  privateKeyJwk: JsonWebKey;
  publicKeyJwk: JsonWebKey;
}

export interface WebPushSubscription {
  endpoint: string;
  keys: {
    p256dh: string; // base64url 65-byte uncompressed P-256 public key
    auth: string; // base64url 16-byte auth secret
  };
}

export interface EncryptedWebPushMessage {
  body: Uint8Array;
  headers: Record<string, string>;
  salt: Uint8Array;
  asPublicKey: Uint8Array;
}

/**
 * Generates an EC P-256 VAPID key pair (RFC 8292).
 */
export async function generateVapidKeyPair(): Promise<VapidKeyPair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const privateKeyJwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicKeyJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    publicKey: base64UrlEncode(rawPub),
    privateKeyJwk,
    publicKeyJwk,
  };
}

/**
 * Creates a RFC 8292 VAPID Authorization header (`vapid t=<jwt>, k=<pub>`).
 */
export async function createVapidAuthorizationHeader(params: {
  endpoint: string;
  subject: string; // e.g. "mailto:security@example.com" or "https://example.com"
  vapidPrivateKeyJwk: JsonWebKey;
  vapidPublicKey: string;
  ttlSeconds?: number;
  now?: number;
}): Promise<{ authorization: string; jwt: string }> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const ttl = Math.min(params.ttlSeconds ?? 12 * 3600, 24 * 3600);
  const aud = new URL(params.endpoint).origin;

  const headerB64 = base64UrlEncode(utf8ToBytes(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payloadB64 = base64UrlEncode(
    utf8ToBytes(
      JSON.stringify({
        aud,
        exp: now + ttl,
        sub: params.subject,
      }),
    ),
  );

  const signingInput = `${headerB64}.${payloadB64}`;
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    params.vapidPrivateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      toArrayBuffer(utf8ToBytes(signingInput)),
    ),
  );
  const jwt = `${signingInput}.${base64UrlEncode(sig)}`;
  return {
    jwt,
    authorization: `vapid t=${jwt}, k=${params.vapidPublicKey}`,
  };
}

/**
 * Verifies a RFC 8292 VAPID JWT against the VAPID public key.
 */
export async function verifyVapidJwt(params: {
  jwt: string;
  vapidPublicKey: string;
  expectedAudience?: string;
  now?: number;
}): Promise<{ valid: boolean; payload?: { aud: string; exp: number; sub: string } }> {
  const parts = params.jwt.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return { valid: false };
  const pubBytes = base64UrlDecode(params.vapidPublicKey);
  const pubKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(pubBytes),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const signingInput = utf8ToBytes(`${parts[0]}.${parts[1]}`);
  const sig = base64UrlDecode(parts[2]);
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    toArrayBuffer(sig),
    toArrayBuffer(signingInput),
  );
  if (!ok) return { valid: false };

  const payload = JSON.parse(bytesToUtf8(base64UrlDecode(parts[1]))) as {
    aud: string;
    exp: number;
    sub: string;
  };
  const now = params.now ?? Math.floor(Date.now() / 1000);
  if (typeof payload.exp !== "number" || payload.exp <= now) return { valid: false };
  if (params.expectedAudience && payload.aud !== params.expectedAudience) return { valid: false };
  return { valid: true, payload };
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const out = await crypto.subtle.sign("HMAC", cryptoKey, toArrayBuffer(data));
  return new Uint8Array(out);
}

async function hkdfExtract(salt: Uint8Array, ikm: Uint8Array): Promise<Uint8Array> {
  return hmacSha256(salt, ikm);
}

async function hkdfExpandSingle(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  if (length > 32) throw new Error("hkdfExpandSingle supports up to 32 bytes");
  const t1 = await hmacSha256(prk, concatBytes(info, new Uint8Array([0x01])));
  return t1.subarray(0, length);
}

async function deriveAes128GcmKeyAndNonce(params: {
  ecdhSecret: Uint8Array;
  authSecret: Uint8Array;
  uaPublic: Uint8Array;
  asPublic: Uint8Array;
  salt: Uint8Array;
}): Promise<{ cek: Uint8Array; nonce: Uint8Array }> {
  const prkKey = await hkdfExtract(params.authSecret, params.ecdhSecret);
  const keyInfo = concatBytes(utf8ToBytes("WebPush: info\0"), params.uaPublic, params.asPublic);
  const ikm = await hkdfExpandSingle(prkKey, keyInfo, 32);

  const prk = await hkdfExtract(params.salt, ikm);
  const cek = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: nonce\0"), 12);
  return { cek, nonce };
}

/**
 * Encrypts a push payload per RFC 8291 (`aes128gcm`) using Web Crypto only.
 */
export async function encryptWebPushPayload(params: {
  payload: string | Uint8Array;
  subscription: WebPushSubscription;
  recordSize?: number;
  salt?: Uint8Array;
}): Promise<EncryptedWebPushMessage> {
  const plaintext = typeof params.payload === "string" ? utf8ToBytes(params.payload) : params.payload;
  const uaPublic = base64UrlDecode(params.subscription.keys.p256dh);
  const authSecret = base64UrlDecode(params.subscription.keys.auth);
  if (uaPublic.length !== 65 || uaPublic[0] !== 0x04) {
    throw new Error("Invalid p256dh public key (expected 65-byte uncompressed P-256 point)");
  }
  if (authSecret.length !== 16) {
    throw new Error("Invalid auth secret (expected 16 bytes)");
  }

  const uaCryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(uaPublic),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const asKeyPair = (await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  )) as CryptoKeyPair;

  const asPublic = new Uint8Array(await crypto.subtle.exportKey("raw", asKeyPair.publicKey));
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: uaCryptoKey }, asKeyPair.privateKey, 256),
  );

  const salt = params.salt ?? randomBytes(16);
  if (salt.length !== 16) throw new Error("Salt must be 16 bytes");

  const { cek, nonce } = await deriveAes128GcmKeyAndNonce({
    ecdhSecret,
    authSecret,
    uaPublic,
    asPublic,
    salt,
  });

  // RFC 8188 final record delimiter 0x02
  const padded = concatBytes(plaintext, new Uint8Array([0x02]));
  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(cek), "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: toArrayBuffer(nonce) }, aesKey, toArrayBuffer(padded)),
  );

  const rs = params.recordSize ?? 4096;
  const header = new Uint8Array(16 + 4 + 1 + asPublic.length);
  header.set(salt, 0);
  header[16] = (rs >>> 24) & 0xff;
  header[17] = (rs >>> 16) & 0xff;
  header[18] = (rs >>> 8) & 0xff;
  header[19] = rs & 0xff;
  header[20] = asPublic.length;
  header.set(asPublic, 21);

  const body = concatBytes(header, ciphertext);
  return {
    body,
    salt,
    asPublicKey: asPublic,
    headers: {
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "Content-Length": String(body.length),
    },
  };
}

/**
 * Decrypts a RFC 8291 (`aes128gcm`) encrypted push message (used for verification & round-trip tests).
 */
export async function decryptWebPushPayload(params: {
  body: Uint8Array;
  uaPrivateKey: CryptoKey;
  uaPublicKey: Uint8Array;
  authSecret: Uint8Array;
}): Promise<Uint8Array> {
  if (params.body.length < 21) {
    throw new Error("Encrypted Web Push body too short");
  }
  const salt = params.body.subarray(0, 16);
  const idlen = params.body[20]!;
  const headerEnd = 21 + idlen;
  if (idlen !== 65 || headerEnd >= params.body.length) {
    throw new Error("Invalid RFC 8188 keyid length in aes128gcm header");
  }
  const asPublic = params.body.subarray(21, headerEnd);
  const ciphertext = params.body.subarray(headerEnd);

  const asCryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(asPublic),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: asCryptoKey }, params.uaPrivateKey, 256),
  );

  const { cek, nonce } = await deriveAes128GcmKeyAndNonce({
    ecdhSecret,
    authSecret: params.authSecret,
    uaPublic: params.uaPublicKey,
    asPublic,
    salt,
  });

  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(cek), "AES-GCM", false, ["decrypt"]);
  const decrypted = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: toArrayBuffer(nonce) },
      aesKey,
      toArrayBuffer(ciphertext),
    ),
  );

  // Strip trailing 0x00 padding and final 0x02 delimiter per RFC 8188
  let end = decrypted.length;
  while (end > 0 && decrypted[end - 1] === 0x00) end--;
  if (end === 0 || decrypted[end - 1] !== 0x02) {
    throw new Error("Invalid RFC 8188 record delimiter");
  }
  return decrypted.subarray(0, end - 1);
}

/**
 * Sends a signed + encrypted Web Push notification using Web Standard fetch().
 */
export async function sendWebPushNotification(params: {
  subscription: WebPushSubscription;
  payload: unknown;
  vapidSubject: string;
  vapidPublicKey: string;
  vapidPrivateKeyJwk: JsonWebKey;
  ttlSeconds?: number;
  urgency?: "very-low" | "low" | "normal" | "high";
  fetch?: typeof fetch;
}): Promise<Response> {
  const payloadStr = typeof params.payload === "string" ? params.payload : JSON.stringify(params.payload);
  const encrypted = await encryptWebPushPayload({
    payload: payloadStr,
    subscription: params.subscription,
  });
  const { authorization } = await createVapidAuthorizationHeader({
    endpoint: params.subscription.endpoint,
    subject: params.vapidSubject,
    vapidPrivateKeyJwk: params.vapidPrivateKeyJwk,
    vapidPublicKey: params.vapidPublicKey,
  });
  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  return fetchImpl(params.subscription.endpoint, {
    method: "POST",
    headers: {
      ...encrypted.headers,
      Authorization: authorization,
      TTL: String(params.ttlSeconds ?? 300),
      Urgency: params.urgency ?? "high",
    },
    body: new Uint8Array(encrypted.body),
  });
}
