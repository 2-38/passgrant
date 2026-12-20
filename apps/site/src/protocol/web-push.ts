import { base64UrlDecode, base64UrlEncode, concatBytes, randomBytes, toArrayBuffer, utf8ToBytes } from "./crypto.js";
import type { PushSubscriptionRecord } from "./types.js";

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, toArrayBuffer(data)));
}

async function hkdfExpandSingle(prk: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array> {
  const out = await hmacSha256(prk, concatBytes(info, new Uint8Array([0x01])));
  return out.subarray(0, length);
}

export async function createVapidAuthorizationHeader(params: {
  endpoint: string;
  subject: string;
  vapidPrivateKeyJwk: JsonWebKey;
  vapidPublicKey: string;
  ttlSeconds?: number;
  now?: number;
}): Promise<string> {
  const now = params.now ?? Math.floor(Date.now() / 1000);
  const ttl = Math.min(params.ttlSeconds ?? 12 * 3600, 24 * 3600);
  const aud = new URL(params.endpoint).origin;
  const headerB64 = base64UrlEncode(utf8ToBytes(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const payloadB64 = base64UrlEncode(utf8ToBytes(JSON.stringify({ aud, exp: now + ttl, sub: params.subject })));
  const signingInput = `${headerB64}.${payloadB64}`;
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    params.vapidPrivateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, toArrayBuffer(utf8ToBytes(signingInput))),
  );
  const jwt = `${signingInput}.${base64UrlEncode(sig)}`;
  return `vapid t=${jwt}, k=${params.vapidPublicKey}`;
}

export async function encryptWebPushPayload(params: {
  payload: string;
  subscription: Pick<PushSubscriptionRecord, "keys">;
}): Promise<{ body: Uint8Array; headers: Record<string, string> }> {
  const plaintext = utf8ToBytes(params.payload);
  const uaPublic = base64UrlDecode(params.subscription.keys.p256dh);
  const authSecret = base64UrlDecode(params.subscription.keys.auth);
  if (uaPublic.length !== 65 || authSecret.length !== 16) {
    throw new Error("Invalid Web Push subscription key lengths");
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
  const salt = randomBytes(16);

  const prkKey = await hmacSha256(authSecret, ecdhSecret);
  const keyInfo = concatBytes(utf8ToBytes("WebPush: info\x00"), uaPublic, asPublic);
  const ikm = await hkdfExpandSingle(prkKey, keyInfo, 32);
  const prk = await hmacSha256(salt, ikm);
  const cek = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: aes128gcm\x00"), 16);
  const nonce = await hkdfExpandSingle(prk, utf8ToBytes("Content-Encoding: nonce\x00"), 12);

  const padded = concatBytes(plaintext, new Uint8Array([0x02]));
  const aesKey = await crypto.subtle.importKey("raw", toArrayBuffer(cek), "AES-GCM", false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: toArrayBuffer(nonce) }, aesKey, toArrayBuffer(padded)),
  );

  const rs = 4096;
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
    headers: {
      "Content-Encoding": "aes128gcm",
      "Content-Type": "application/octet-stream",
      "Content-Length": String(body.length),
    },
  };
}

export async function sendWebPushNotification(params: {
  subscription: PushSubscriptionRecord;
  payload: unknown;
  vapidSubject: string;
  vapidPublicKey: string;
  vapidPrivateKeyJwk: JsonWebKey;
  fetch?: typeof fetch;
}): Promise<Response> {
  const encrypted = await encryptWebPushPayload({
    payload: JSON.stringify(params.payload),
    subscription: params.subscription,
  });
  const authorization = await createVapidAuthorizationHeader({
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
      TTL: "300",
      Urgency: "high",
    },
    body: new Uint8Array(encrypted.body),
  });
}
