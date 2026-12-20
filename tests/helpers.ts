import {
  type CoseAlgorithm,
  type PublicJwk,
  type StoredCredential,
  type WebAuthnAssertionPayload,
  type WebAuthnRegistrationPayload,
  base64UrlEncode,
  concatBytes,
  p1363ToDer,
  sha256,
  toArrayBuffer,
  utf8ToBytes,
} from "@passgrant/core";

export interface SimulatedPasskey {
  credentialId: string;
  alg: CoseAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyJwk: PublicJwk;
  signCount: number;
}

export async function createSimulatedPasskey(
  alg: CoseAlgorithm = -7,
  credentialId = `cred_${alg === -7 ? "es256" : "eddsa"}_${Math.random().toString(36).slice(2, 8)}`,
): Promise<SimulatedPasskey> {
  if (alg === -7) {
    const pair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return {
      credentialId,
      alg: -7,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
      publicKeyJwk: { kty: "EC", crv: "P-256", x: jwk.x!, y: jwk.y! },
      signCount: 0,
    };
  }
  const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return {
    credentialId,
    alg: -8,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: jwk.x! },
    signCount: 0,
  };
}

export function toStoredCredential(
  passkey: SimulatedPasskey,
  subject: string,
  rpId: string,
): StoredCredential {
  return {
    credentialId: passkey.credentialId,
    subject,
    rpId,
    alg: passkey.alg,
    publicKeyJwk: passkey.publicKeyJwk,
    signCount: passkey.signCount,
    createdAt: Math.floor(Date.now() / 1000),
  };
}

export async function signWebAuthnAssertion(params: {
  passkey: SimulatedPasskey;
  rpId: string;
  origin: string;
  challenge: string;
  flags?: number; // default 0x05 (UP=1 | UV=1)
  signCount?: number;
  crossOrigin?: boolean;
  type?: string;
}): Promise<WebAuthnAssertionPayload> {
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({
      type: params.type ?? "webauthn.get",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: params.crossOrigin ?? false,
    }),
  );
  const rpIdHash = await sha256(params.rpId);
  const flags = new Uint8Array([params.flags ?? 0x05]);
  const nextCount = params.signCount ?? ++params.passkey.signCount;
  const counter = new Uint8Array(4);
  new DataView(counter.buffer).setUint32(0, nextCount, false);
  const authenticatorData = concatBytes(rpIdHash, flags, counter);

  const clientDataHash = await sha256(clientDataJSON);
  const signedData = concatBytes(authenticatorData, clientDataHash);

  let sigBytes: Uint8Array;
  if (params.passkey.alg === -7) {
    const raw = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        params.passkey.privateKey,
        toArrayBuffer(signedData),
      ),
    );
    sigBytes = p1363ToDer(raw);
  } else {
    sigBytes = new Uint8Array(
      await crypto.subtle.sign("Ed25519", params.passkey.privateKey, toArrayBuffer(signedData)),
    );
  }

  return {
    credentialId: params.passkey.credentialId,
    clientDataJSON: base64UrlEncode(clientDataJSON),
    authenticatorData: base64UrlEncode(authenticatorData),
    signature: base64UrlEncode(sigBytes),
  };
}

// Minimal CBOR encoder solely for constructing realistic WebAuthn attestationObject fixtures in tests
function cborUint(major: number, n: number): Uint8Array {
  const prefix = major << 5;
  if (n < 24) return new Uint8Array([prefix | n]);
  if (n < 256) return new Uint8Array([prefix | 24, n]);
  if (n < 65536) return new Uint8Array([prefix | 25, n >> 8, n & 0xff]);
  throw new Error("Large CBOR length not needed in test fixture");
}

function cborInt(n: number): Uint8Array {
  return n >= 0 ? cborUint(0, n) : cborUint(1, -1 - n);
}

function cborBytes(b: Uint8Array): Uint8Array {
  return concatBytes(cborUint(2, b.length), b);
}

function cborText(s: string): Uint8Array {
  const b = utf8ToBytes(s);
  return concatBytes(cborUint(3, b.length), b);
}

function b64UrlToBytes(str: string): Uint8Array {
  const pad = str.length % 4 === 2 ? "==" : str.length % 4 === 3 ? "=" : "";
  const bin = atob((str + pad).replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function createWebAuthnRegistrationFixture(params: {
  passkey: SimulatedPasskey;
  rpId: string;
  origin: string;
  challenge: string;
  flags?: number; // default 0x45 (UP=1 | UV=1 | AT=1)
}): Promise<WebAuthnRegistrationPayload> {
  const clientDataJSON = utf8ToBytes(
    JSON.stringify({
      type: "webauthn.create",
      challenge: params.challenge,
      origin: params.origin,
      crossOrigin: false,
    }),
  );

  const rpIdHash = await sha256(params.rpId);
  const flags = new Uint8Array([params.flags ?? 0x45]);
  const counter = new Uint8Array([0, 0, 0, 0]);
  const aaguid = new Uint8Array(16);
  const credIdBytes = b64UrlToBytes(params.passkey.credentialId);
  const credIdLen = new Uint8Array([(credIdBytes.length >> 8) & 0xff, credIdBytes.length & 0xff]);

  let coseKey: Uint8Array;
  if (params.passkey.alg === -7) {
    const x = b64UrlToBytes(params.passkey.publicKeyJwk.x);
    const y = b64UrlToBytes(params.passkey.publicKeyJwk.y!);
    coseKey = concatBytes(
      cborUint(5, 5),
      cborInt(1),
      cborInt(2),
      cborInt(3),
      cborInt(-7),
      cborInt(-1),
      cborInt(1),
      cborInt(-2),
      cborBytes(x),
      cborInt(-3),
      cborBytes(y),
    );
  } else {
    const x = b64UrlToBytes(params.passkey.publicKeyJwk.x);
    coseKey = concatBytes(
      cborUint(5, 4),
      cborInt(1),
      cborInt(1),
      cborInt(3),
      cborInt(-8),
      cborInt(-1),
      cborInt(6),
      cborInt(-2),
      cborBytes(x),
    );
  }

  const authData = concatBytes(rpIdHash, flags, counter, aaguid, credIdLen, credIdBytes, coseKey);
  const attestationObject = concatBytes(
    cborUint(5, 3),
    cborText("fmt"),
    cborText("none"),
    cborText("attStmt"),
    cborUint(5, 0),
    cborText("authData"),
    cborBytes(authData),
  );

  return {
    credentialId: base64UrlEncode(credIdBytes),
    clientDataJSON: base64UrlEncode(clientDataJSON),
    attestationObject: base64UrlEncode(attestationObject),
  };
}
