/**
 * @passgrant/prf-vault — Zero-dependency WebAuthn PRF + HKDF-SHA256 + ECDH P-256 + AES-256-GCM
 * key wrapping and cross-device zero-knowledge secret delivery.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true });

export const PRF_VAULT_INFO_PREFIX = "passgrant:prf-vault:v1:";
export const ECDH_PAIRING_INFO_PREFIX = "passgrant:ecdh-pair:v1:";

export interface PrfWrappedBlob {
  v: 1;
  alg: "HKDF-SHA256+AES-256-GCM";
  salt: string; // base64url (32 bytes)
  iv: string; // base64url (12 bytes)
  aad: string; // UTF-8 context label
  ciphertext: string; // base64url (ciphertext + 16-byte GCM tag)
}

export interface EcdhKeyPairExport {
  publicKeyRaw: string; // base64url 65-byte uncompressed P-256 point
  privateKey: CryptoKey;
  publicKey: CryptoKey;
}

export interface EcdhWrappedEnvelope {
  v: 1;
  alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM";
  ephemeralPublicKey: string; // base64url 65-byte uncompressed P-256 point
  salt: string; // base64url (32 bytes)
  iv: string; // base64url (12 bytes)
  aad: string;
  ciphertext: string; // base64url
}

function b64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64UrlDecode(str: string): Uint8Array {
  const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
  const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function randomBytes(len: number): Uint8Array {
  const out = new Uint8Array(len);
  crypto.getRandomValues(out);
  return out;
}

/**
 * Derives a non-extractable AES-256-GCM key from a WebAuthn PRF output using HKDF-SHA256.
 */
export async function deriveVaultKeyFromPrf(params: {
  prfOutput: Uint8Array;
  salt: Uint8Array;
  context: string;
}): Promise<CryptoKey> {
  if (params.prfOutput.length < 32) {
    throw new Error("WebAuthn PRF output must be at least 32 bytes");
  }
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(params.prfOutput),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(params.salt),
      info: toArrayBuffer(textEncoder.encode(`${PRF_VAULT_INFO_PREFIX}${params.context}`)),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/**
 * Wraps arbitrary secret bytes (e.g., an agent Ed25519 private key JWK) using WebAuthn PRF output.
 */
export async function wrapSecretWithPrf(params: {
  prfOutput: Uint8Array;
  plaintext: Uint8Array | string;
  context: string;
  salt?: Uint8Array;
  iv?: Uint8Array;
}): Promise<PrfWrappedBlob> {
  const salt = params.salt ?? randomBytes(32);
  const iv = params.iv ?? randomBytes(12);
  const ptBytes =
    typeof params.plaintext === "string" ? textEncoder.encode(params.plaintext) : params.plaintext;

  const aesKey = await deriveVaultKeyFromPrf({
    prfOutput: params.prfOutput,
    salt,
    context: params.context,
  });

  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(textEncoder.encode(params.context)),
      },
      aesKey,
      toArrayBuffer(ptBytes),
    ),
  );

  return {
    v: 1,
    alg: "HKDF-SHA256+AES-256-GCM",
    salt: b64UrlEncode(salt),
    iv: b64UrlEncode(iv),
    aad: params.context,
    ciphertext: b64UrlEncode(ct),
  };
}

/**
 * Unwraps a PRF-protected blob. Fails closed if PRF output, AAD context, or ciphertext is altered.
 */
export async function unwrapSecretWithPrf(params: {
  prfOutput: Uint8Array;
  blob: PrfWrappedBlob;
  expectedContext?: string;
}): Promise<Uint8Array> {
  if (params.blob.v !== 1 || params.blob.alg !== "HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported PRF vault blob version/algorithm");
  }
  if (params.expectedContext !== undefined && params.blob.aad !== params.expectedContext) {
    throw new Error("PRF vault context (AAD) mismatch");
  }
  const salt = b64UrlDecode(params.blob.salt);
  const iv = b64UrlDecode(params.blob.iv);
  const ct = b64UrlDecode(params.blob.ciphertext);

  const aesKey = await deriveVaultKeyFromPrf({
    prfOutput: params.prfOutput,
    salt,
    context: params.blob.aad,
  });

  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(textEncoder.encode(params.blob.aad)),
    },
    aesKey,
    toArrayBuffer(ct),
  );
  return new Uint8Array(pt);
}

/**
 * Generates an ECDH P-256 pairing key pair for zero-knowledge cross-device delivery.
 */
export async function generateEcdhPairingKeyPair(): Promise<EcdhKeyPairExport> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  )) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    publicKeyRaw: b64UrlEncode(rawPub),
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
  };
}

/**
 * Wraps a secret for a recipient's P-256 ECDH public key (ephemeral ECDH + HKDF-SHA256 + AES-256-GCM).
 */
export async function wrapSecretForEcdhRecipient(params: {
  recipientPublicKeyRaw: string;
  plaintext: Uint8Array | string;
  context: string;
}): Promise<EcdhWrappedEnvelope> {
  const recipientPubBytes = b64UrlDecode(params.recipientPublicKeyRaw);
  const recipientPub = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(recipientPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const eph = await generateEcdhPairingKeyPair();
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: recipientPub }, eph.privateKey, 256),
  );

  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const hkdfBase = await crypto.subtle.importKey("raw", toArrayBuffer(sharedBits), "HKDF", false, [
    "deriveKey",
  ]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(textEncoder.encode(`${ECDH_PAIRING_INFO_PREFIX}${params.context}`)),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );

  const ptBytes =
    typeof params.plaintext === "string" ? textEncoder.encode(params.plaintext) : params.plaintext;
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(textEncoder.encode(params.context)),
      },
      aesKey,
      toArrayBuffer(ptBytes),
    ),
  );

  return {
    v: 1,
    alg: "ECDH-P256+HKDF-SHA256+AES-256-GCM",
    ephemeralPublicKey: eph.publicKeyRaw,
    salt: b64UrlEncode(salt),
    iv: b64UrlEncode(iv),
    aad: params.context,
    ciphertext: b64UrlEncode(ct),
  };
}

/**
 * Unwraps an ECDH-wrapped secret using the recipient's private key.
 */
export async function unwrapSecretFromEcdhEnvelope(params: {
  recipientPrivateKey: CryptoKey;
  envelope: EcdhWrappedEnvelope;
  expectedContext?: string;
}): Promise<Uint8Array> {
  if (params.envelope.v !== 1 || params.envelope.alg !== "ECDH-P256+HKDF-SHA256+AES-256-GCM") {
    throw new Error("Unsupported ECDH envelope version/algorithm");
  }
  if (params.expectedContext !== undefined && params.envelope.aad !== params.expectedContext) {
    throw new Error("ECDH envelope context (AAD) mismatch");
  }

  const ephPubBytes = b64UrlDecode(params.envelope.ephemeralPublicKey);
  const ephPub = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(ephPubBytes),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, params.recipientPrivateKey, 256),
  );

  const salt = b64UrlDecode(params.envelope.salt);
  const iv = b64UrlDecode(params.envelope.iv);
  const ct = b64UrlDecode(params.envelope.ciphertext);

  const hkdfBase = await crypto.subtle.importKey("raw", toArrayBuffer(sharedBits), "HKDF", false, [
    "deriveKey",
  ]);
  const aesKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(textEncoder.encode(`${ECDH_PAIRING_INFO_PREFIX}${params.envelope.aad}`)),
    },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );

  const pt = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(textEncoder.encode(params.envelope.aad)),
    },
    aesKey,
    toArrayBuffer(ct),
  );
  return new Uint8Array(pt);
}

export function decodeUtf8Secret(bytes: Uint8Array): string {
  return textDecoder.decode(bytes);
}
