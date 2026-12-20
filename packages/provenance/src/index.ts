/**
 * @passgrant/provenance — Zero-dependency Fail-Closed GitHub Release build manifest
 * generator, offline cryptographic signature verifier (Ed25519 / ECDSA P-256),
 * GitHub Artifact Attestation / Sigstore DSSE bundle verifier, and live HTTPS byte-exact verifier.
 *
 * Any 1-byte tamper, missing file, non-200 response, unknown signing key, repository/workflow
 * mismatch, or unexpected content-type fails closed.
 */

export const DOMAIN_MANIFEST_V1 = "passgrant:manifest:v1:";
export const SIGSTORE_BUNDLE_MEDIA_TYPE_V03 = "application/vnd.dev.sigstore.bundle.v0.3+json";
export const IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json";
export const IN_TOTO_STATEMENT_V1_TYPE = "https://in-toto.io/Statement/v1";
export const SLSA_PROVENANCE_V1_PREDICATE_TYPE = "https://slsa.dev/provenance/v1";

export type ManifestSignatureAlgorithm = "Ed25519" | "ES256";

export interface ProvenancePublicJwk {
  kty: "OKP" | "EC";
  crv: "Ed25519" | "P-256";
  x: string;
  y?: string;
  alg?: string;
}

export interface PinnedPublicKey {
  keyId?: string;
  publicKeyJwk: ProvenancePublicJwk;
}

export interface ProvenanceAssetEntry {
  path: string; // e.g. "/assets/approver.js"
  sha256: string; // lowercase 64-char hex digest of exact raw bytes
  bytes: number;
  contentType?: string;
}

export interface ReleaseBuildManifest {
  v: 1;
  repository: string; // e.g. "kandotrun/passgrant"
  commitSha: string;
  tag: string;
  builtAt: string; // ISO-8601 UTC timestamp
  assets: ProvenanceAssetEntry[];
}

export interface ManifestSignature {
  alg: ManifestSignatureAlgorithm;
  keyId: string;
  signature: string; // unpadded base64url (64-byte raw Ed25519/P1363; DER also accepted for ES256 verify)
}

export interface SignedReleaseManifest {
  v: 1;
  manifest: ReleaseBuildManifest;
  signature: ManifestSignature;
}

export interface SignedManifestVerificationResult {
  ok: true;
  repository: string;
  commitSha: string;
  tag: string;
  manifestDigest: string;
  verifiedKeyId: string;
  alg: ManifestSignatureAlgorithm;
}

export interface DsseSignatureEntry {
  keyid?: string;
  sig: string; // standard base64
}

export interface DsseEnvelope {
  payloadType: string;
  payload: string; // standard base64 of in-toto Statement JSON
  signatures: DsseSignatureEntry[];
}

export interface SigstoreAttestationBundle {
  mediaType?: string;
  verificationMaterial?: Record<string, unknown>;
  dsseEnvelope: DsseEnvelope;
}

export interface InTotoSubject {
  name: string;
  digest: {
    sha256: string;
    [alg: string]: string;
  };
}

export interface InTotoStatement {
  _type: string;
  subject: InTotoSubject[];
  predicateType: string;
  predicate: Record<string, unknown>;
}

export interface VerifiedAttestationResult {
  ok: true;
  subjectName: string;
  subjectSha256: string;
  predicateType: string;
  repository: string;
  workflowPath?: string;
  workflowRef?: string;
  builderId?: string;
  verifiedKeyId: string;
}

export interface VerificationResult {
  ok: true;
  repository: string;
  commitSha: string;
  tag: string;
  checkedCount: number;
  origin: string;
}

export class ProvenanceMismatchError extends Error {
  readonly code: string;
  readonly assetPath?: string;

  constructor(code: string, message: string, assetPath?: string) {
    super(message);
    this.name = "ProvenanceMismatchError";
    this.code = code;
    this.assetPath = assetPath;
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

function constantTimeStrEq(a: string, b: string): boolean {
  const ab = encoder.encode(a);
  const bb = encoder.encode(b);
  if (ab.byteLength !== bb.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < ab.byteLength; i++) {
    diff |= ab[i]! ^ bb[i]!;
  }
  return diff === 0;
}

function base64EncodeStandard(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function base64DecodeStandard(input: string): Uint8Array {
  const trimmed = input.trim();
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(trimmed) || trimmed.length % 4 === 1) {
    throw new ProvenanceMismatchError("invalid_base64", "Invalid standard base64 encoding");
  }
  const padded = trimmed.padEnd(Math.ceil(trimmed.length / 4) * 4, "=");
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function base64UrlEncode(bytes: Uint8Array): string {
  return base64EncodeStandard(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlDecode(input: string): Uint8Array {
  const trimmed = input.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(trimmed) || trimmed.length % 4 === 1) {
    throw new ProvenanceMismatchError("invalid_base64url", "Invalid base64url encoding");
  }
  const std = trimmed.replace(/-/g, "+").replace(/_/g, "/");
  return base64DecodeStandard(std);
}

/**
 * Minimal self-contained RFC 8785 JSON Canonicalization Scheme (JCS) encoder
 * (identical to @passgrant/core and crates/passgrant-core, keeping 0 runtime deps).
 */
export function canonicalizeManifestJson(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new ProvenanceMismatchError("invalid_manifest", "RFC 8785 JCS forbids NaN/Infinity");
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (t === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((v) => (v === undefined ? "null" : canonicalizeManifestJson(v))).join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => {
        const len = Math.min(a.length, b.length);
        for (let i = 0; i < len; i++) {
          const diff = a.charCodeAt(i) - b.charCodeAt(i);
          if (diff !== 0) return diff;
        }
        return a.length - b.length;
      });
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeManifestJson(obj[k])}`).join(",")}}`;
  }
  throw new ProvenanceMismatchError("invalid_manifest", `Unsupported JCS value type: ${t}`);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes)));
  return bytesToHex(digest);
}

/**
 * Computes RFC 7638 SHA-256 JWK Thumbprint (unpadded base64url) for Ed25519 / P-256 public JWKs.
 */
export async function computePublicJwkThumbprint(jwk: ProvenancePublicJwk): Promise<string> {
  let canonical: string;
  if (jwk.kty === "OKP") {
    if (!jwk.crv || !jwk.x) {
      throw new ProvenanceMismatchError("invalid_public_jwk", "Invalid OKP JWK: missing crv or x");
    }
    canonical = canonicalizeManifestJson({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  } else if (jwk.kty === "EC") {
    if (!jwk.crv || !jwk.x || !jwk.y) {
      throw new ProvenanceMismatchError("invalid_public_jwk", "Invalid EC JWK: missing crv, x, or y");
    }
    canonical = canonicalizeManifestJson({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  } else {
    throw new ProvenanceMismatchError("unsupported_public_jwk", `Unsupported JWK kty: ${String(jwk.kty)}`);
  }
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(encoder.encode(canonical))));
  return base64UrlEncode(digest);
}

/**
 * Strict ASN.1 DER -> 64-byte IEEE P1363 converter for ECDSA P-256 signatures
 * (supports Sigstore/Cosign DER signatures as well as raw P1363 signatures).
 */
export function derToP1363(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) {
    throw new ProvenanceMismatchError("invalid_signature", "Invalid DER ECDSA signature header");
  }
  let offset = 1;
  let seqLen = der[offset++]!;
  if ((seqLen & 0x80) !== 0) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes === 0 || lenBytes > 2 || offset + lenBytes > der.length) {
      throw new ProvenanceMismatchError("invalid_signature", "Invalid DER sequence length");
    }
    if (der[offset] === 0x00) {
      throw new ProvenanceMismatchError("invalid_signature", "Non-canonical DER sequence length");
    }
    seqLen = 0;
    for (let i = 0; i < lenBytes; i++) {
      seqLen = (seqLen << 8) | der[offset++]!;
    }
    if (seqLen < 128) {
      throw new ProvenanceMismatchError("invalid_signature", "Non-canonical DER long-form length");
    }
  }
  if (offset + seqLen !== der.length) {
    throw new ProvenanceMismatchError("invalid_signature", "DER signature length mismatch");
  }

  const readInt = (): Uint8Array => {
    if (offset >= der.length || der[offset] !== 0x02) {
      throw new ProvenanceMismatchError("invalid_signature", "Expected DER INTEGER tag");
    }
    offset++;
    if (offset >= der.length) {
      throw new ProvenanceMismatchError("invalid_signature", "Truncated DER INTEGER length");
    }
    const len = der[offset++]!;
    if ((len & 0x80) !== 0 || len === 0 || offset + len > der.length) {
      throw new ProvenanceMismatchError("invalid_signature", "Invalid DER INTEGER length");
    }
    let slice = der.subarray(offset, offset + len);
    offset += len;

    if ((slice[0]! & 0x80) !== 0) {
      throw new ProvenanceMismatchError("invalid_signature", "Negative DER INTEGER forbidden");
    }
    if (slice.length > 1 && slice[0] === 0x00) {
      if ((slice[1]! & 0x80) === 0) {
        throw new ProvenanceMismatchError("invalid_signature", "Non-canonical DER INTEGER padding");
      }
      slice = slice.subarray(1);
    }
    if (slice.length > 32) {
      throw new ProvenanceMismatchError("invalid_signature", "DER INTEGER exceeds P-256 field size");
    }
    const padded = new Uint8Array(32);
    padded.set(slice, 32 - slice.length);
    return padded;
  };

  const r = readInt();
  const s = readInt();
  if (offset !== der.length) {
    throw new ProvenanceMismatchError("invalid_signature", "Trailing bytes in DER ECDSA signature");
  }
  const out = new Uint8Array(64);
  out.set(r, 0);
  out.set(s, 32);
  return out;
}

/**
 * Converts a 64-byte IEEE P1363 P-256 signature (`r || s`) to canonical ASN.1 DER.
 */
export function p1363ToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) {
    throw new ProvenanceMismatchError("invalid_signature", "P-256 P1363 signature must be 64 bytes");
  }
  const encodeInt = (bytes: Uint8Array): Uint8Array => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start++;
    const trimmed = bytes.subarray(start);
    const needsZero = (trimmed[0]! & 0x80) !== 0;
    const out = new Uint8Array(2 + trimmed.length + (needsZero ? 1 : 0));
    out[0] = 0x02;
    out[1] = trimmed.length + (needsZero ? 1 : 0);
    if (needsZero) {
      out[2] = 0x00;
      out.set(trimmed, 3);
    } else {
      out.set(trimmed, 2);
    }
    return out;
  };
  const rDer = encodeInt(raw.subarray(0, 32));
  const sDer = encodeInt(raw.subarray(32, 64));
  const der = new Uint8Array(2 + rDer.length + sDer.length);
  der[0] = 0x30;
  der[1] = rDer.length + sDer.length;
  der.set(rDer, 2);
  der.set(sDer, 2 + rDer.length);
  return der;
}

function normalizeRepositoryId(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "").replace(/\.git$/i, "");
  if (trimmed.startsWith("https://github.com/")) {
    return trimmed.slice("https://github.com/".length).toLowerCase();
  }
  if (trimmed.startsWith("http://github.com/")) {
    return trimmed.slice("http://github.com/".length).toLowerCase();
  }
  return trimmed.toLowerCase();
}

async function importVerifyKey(jwk: ProvenancePublicJwk): Promise<{ key: CryptoKey; alg: ManifestSignatureAlgorithm }> {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
      "Ed25519",
      true,
      ["verify"],
    );
    return { key, alg: "Ed25519" };
  }
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.y) {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["verify"],
    );
    return { key, alg: "ES256" };
  }
  throw new ProvenanceMismatchError("unsupported_public_jwk", `Unsupported public JWK: ${jwk.kty}/${jwk.crv}`);
}

async function verifySignatureBytesWithJwk(
  jwk: ProvenancePublicJwk,
  rawSig: Uint8Array,
  message: Uint8Array,
): Promise<boolean> {
  const { key, alg } = await importVerifyKey(jwk);
  if (alg === "Ed25519") {
    if (rawSig.length !== 64) return false;
    return crypto.subtle.verify("Ed25519", key, toArrayBuffer(rawSig), toArrayBuffer(message));
  }
  const data = toArrayBuffer(message);
  const verify = (signature: Uint8Array) =>
    crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, toArrayBuffer(signature), data);

  // P1363 can start with the DER sequence tag, and a DER sequence can be 64 bytes.
  if (rawSig.length === 64 && (await verify(rawSig))) return true;
  if (rawSig[0] !== 0x30) return false;

  let decoded: Uint8Array;
  try {
    decoded = derToP1363(rawSig);
  } catch {
    return false;
  }
  return verify(decoded);
}

/**
 * Deterministically builds a ReleaseBuildManifest from in-memory build outputs.
 */
export async function generateReleaseManifest(params: {
  repository: string;
  commitSha: string;
  tag: string;
  builtAt?: string;
  files: Array<{ path: string; content: Uint8Array | string; contentType?: string }>;
}): Promise<ReleaseBuildManifest> {
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(params.repository)) {
    throw new ProvenanceMismatchError("invalid_repository", "Repository must be in 'owner/repo' format");
  }
  if (!/^[0-9a-f]{40}$/i.test(params.commitSha)) {
    throw new ProvenanceMismatchError("invalid_commit_sha", "commitSha must be a 40-char hex SHA-1");
  }
  if (params.files.length === 0) {
    throw new ProvenanceMismatchError("empty_manifest", "Manifest must contain at least one asset");
  }

  const sorted = [...params.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const seen = new Set<string>();
  const assets: ProvenanceAssetEntry[] = [];

  for (const file of sorted) {
    if (!file.path.startsWith("/")) {
      throw new ProvenanceMismatchError("invalid_asset_path", `Asset path must start with '/': ${file.path}`, file.path);
    }
    if (seen.has(file.path)) {
      throw new ProvenanceMismatchError("duplicate_asset_path", `Duplicate asset path: ${file.path}`, file.path);
    }
    seen.add(file.path);

    const bytes = typeof file.content === "string" ? encoder.encode(file.content) : file.content;
    assets.push({
      path: file.path,
      sha256: await sha256Hex(bytes),
      bytes: bytes.byteLength,
      contentType: file.contentType,
    });
  }

  return {
    v: 1,
    repository: params.repository,
    commitSha: params.commitSha.toLowerCase(),
    tag: params.tag,
    builtAt: params.builtAt ?? new Date().toISOString(),
    assets,
  };
}

/**
 * Fetches a GitHub Release manifest JSON from the official GitHub Releases URL
 * (fail-closed on HTTP errors or malformed manifest).
 */
export async function fetchGitHubReleaseManifest(params: {
  repository: string;
  tag: string;
  assetFilename?: string;
  fetch?: typeof fetch;
}): Promise<ReleaseBuildManifest> {
  const filename = params.assetFilename ?? "passgrant-manifest.json";
  const url = `https://github.com/${params.repository}/releases/download/${encodeURIComponent(params.tag)}/${encodeURIComponent(filename)}`;
  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  const resp = await fetchImpl(url, { redirect: "follow" });
  if (!resp.ok) {
    throw new ProvenanceMismatchError(
      "manifest_fetch_failed",
      `Failed to fetch release manifest (${resp.status}) from ${url}`,
    );
  }
  const manifest = (await resp.json()) as ReleaseBuildManifest;
  validateManifestStructure(manifest);
  return manifest;
}

export function validateManifestStructure(manifest: ReleaseBuildManifest): void {
  if (!manifest || manifest.v !== 1 || !Array.isArray(manifest.assets) || manifest.assets.length === 0) {
    throw new ProvenanceMismatchError("invalid_manifest", "Malformed or empty ReleaseBuildManifest");
  }
  if (typeof manifest.repository !== "string" || !/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(manifest.repository)) {
    throw new ProvenanceMismatchError("invalid_repository", "Manifest repository must be in 'owner/repo' format");
  }
  if (typeof manifest.commitSha !== "string" || !/^[0-9a-f]{40}$/i.test(manifest.commitSha)) {
    throw new ProvenanceMismatchError("invalid_commit_sha", "Manifest commitSha must be a 40-char hex SHA-1");
  }
  for (const entry of manifest.assets) {
    if (
      typeof entry.path !== "string" ||
      !entry.path.startsWith("/") ||
      typeof entry.sha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(entry.sha256) ||
      typeof entry.bytes !== "number" ||
      entry.bytes < 0
    ) {
      throw new ProvenanceMismatchError("invalid_manifest_entry", `Invalid manifest entry for ${String(entry?.path)}`);
    }
  }
}

/**
 * Computes domain-separated RFC 8785 JCS signing input for a ReleaseBuildManifest
 * (byte-identical to Rust `passgrant_core::manifest_signing_input`).
 */
export function manifestSigningInput(manifest: ReleaseBuildManifest): Uint8Array {
  validateManifestStructure(manifest);
  const canonical = canonicalizeManifestJson(manifest);
  return encoder.encode(`${DOMAIN_MANIFEST_V1}${canonical}`);
}

/**
 * Computes deterministic lowercase SHA-256 hex digest of a canonicalized ReleaseBuildManifest.
 */
export async function computeManifestDigest(manifest: ReleaseBuildManifest): Promise<string> {
  return sha256Hex(manifestSigningInput(manifest));
}

/**
 * Generates an Ed25519 or ES256 signing keypair for signing release manifests or DSSE bundles.
 */
export async function generateProvenanceSigningKeyPair(
  algorithm: ManifestSignatureAlgorithm = "Ed25519",
): Promise<{
  algorithm: ManifestSignatureAlgorithm;
  publicKey: CryptoKey;
  privateKey: CryptoKey;
  publicKeyJwk: ProvenancePublicJwk;
  keyId: string;
}> {
  const pair = (
    algorithm === "Ed25519"
      ? await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])
      : await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])
  ) as CryptoKeyPair;
  const rawJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const publicKeyJwk: ProvenancePublicJwk =
    algorithm === "Ed25519"
      ? { kty: "OKP", crv: "Ed25519", x: rawJwk.x! }
      : { kty: "EC", crv: "P-256", x: rawJwk.x!, y: rawJwk.y! };
  const keyId = await computePublicJwkThumbprint(publicKeyJwk);
  return {
    algorithm,
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk,
    keyId,
  };
}

/**
 * Cryptographically signs a ReleaseBuildManifest using Ed25519 or ECDSA P-256 (ES256).
 */
export async function signReleaseManifest(params: {
  manifest: ReleaseBuildManifest;
  algorithm: ManifestSignatureAlgorithm;
  privateKey: CryptoKey;
  publicKeyJwk?: ProvenancePublicJwk;
  keyId?: string;
}): Promise<SignedReleaseManifest> {
  const signingBytes = manifestSigningInput(params.manifest);
  const sigBuf =
    params.algorithm === "Ed25519"
      ? await crypto.subtle.sign("Ed25519", params.privateKey, toArrayBuffer(signingBytes))
      : await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, params.privateKey, toArrayBuffer(signingBytes));
  const keyId =
    params.keyId ??
    (params.publicKeyJwk
      ? await computePublicJwkThumbprint(params.publicKeyJwk)
      : (() => {
          throw new ProvenanceMismatchError("missing_key_id", "Provide either keyId or publicKeyJwk");
        })());

  return {
    v: 1,
    manifest: params.manifest,
    signature: {
      alg: params.algorithm,
      keyId,
      signature: base64UrlEncode(new Uint8Array(sigBuf)),
    },
  };
}

/**
 * Offline Fail-Closed cryptographic verification of a SignedReleaseManifest against pinned public keys.
 */
export async function verifySignedReleaseManifest(params: {
  signed: SignedReleaseManifest;
  pinnedKeys: PinnedPublicKey[];
  expectedRepository?: string;
  expectedTag?: string;
  expectedCommitSha?: string;
}): Promise<SignedManifestVerificationResult> {
  if (!params.signed || params.signed.v !== 1 || !params.signed.signature) {
    throw new ProvenanceMismatchError("invalid_signed_manifest", "Malformed SignedReleaseManifest");
  }
  validateManifestStructure(params.signed.manifest);

  if (!params.pinnedKeys || params.pinnedKeys.length === 0) {
    throw new ProvenanceMismatchError(
      "empty_pinned_keys",
      "At least one pinned public key is required for Fail-Closed verification",
    );
  }

  if (
    params.expectedRepository &&
    normalizeRepositoryId(params.signed.manifest.repository) !== normalizeRepositoryId(params.expectedRepository)
  ) {
    throw new ProvenanceMismatchError(
      "repository_mismatch",
      `Manifest repository '${params.signed.manifest.repository}' does not match expected '${params.expectedRepository}'`,
    );
  }
  if (params.expectedTag && params.signed.manifest.tag !== params.expectedTag) {
    throw new ProvenanceMismatchError(
      "tag_mismatch",
      `Manifest tag '${params.signed.manifest.tag}' does not match expected '${params.expectedTag}'`,
    );
  }
  if (
    params.expectedCommitSha &&
    !constantTimeStrEq(params.signed.manifest.commitSha.toLowerCase(), params.expectedCommitSha.toLowerCase())
  ) {
    throw new ProvenanceMismatchError("commit_sha_mismatch", "Manifest commitSha does not match expected commit");
  }

  let matched: { pin: PinnedPublicKey; keyId: string } | undefined;
  for (const pin of params.pinnedKeys) {
    const cid = pin.keyId && pin.keyId.trim().length > 0 ? pin.keyId : await computePublicJwkThumbprint(pin.publicKeyJwk);
    if (constantTimeStrEq(cid, params.signed.signature.keyId)) {
      matched = { pin, keyId: cid };
      break;
    }
  }
  if (!matched) {
    throw new ProvenanceMismatchError(
      "unknown_signing_key",
      `Manifest signing keyId '${params.signed.signature.keyId}' is not in pinned keys`,
    );
  }

  const expectedAlg: ManifestSignatureAlgorithm =
    matched.pin.publicKeyJwk.kty === "OKP" && matched.pin.publicKeyJwk.crv === "Ed25519"
      ? "Ed25519"
      : matched.pin.publicKeyJwk.kty === "EC" && matched.pin.publicKeyJwk.crv === "P-256"
        ? "ES256"
        : (() => {
            throw new ProvenanceMismatchError("unsupported_public_jwk", "Unsupported pinned public key");
          })();

  if (params.signed.signature.alg !== expectedAlg) {
    throw new ProvenanceMismatchError(
      "algorithm_mismatch",
      `Signature algorithm '${params.signed.signature.alg}' does not match pinned key algorithm '${expectedAlg}'`,
    );
  }

  let rawSig: Uint8Array;
  try {
    rawSig = base64UrlDecode(params.signed.signature.signature);
  } catch {
    throw new ProvenanceMismatchError("invalid_manifest_signature", "Invalid base64url in manifest signature");
  }

  const signingBytes = manifestSigningInput(params.signed.manifest);
  const ok = await verifySignatureBytesWithJwk(matched.pin.publicKeyJwk, rawSig, signingBytes);
  if (!ok) {
    throw new ProvenanceMismatchError("invalid_manifest_signature", "Manifest cryptographic signature verification failed");
  }

  return {
    ok: true,
    repository: params.signed.manifest.repository,
    commitSha: params.signed.manifest.commitSha,
    tag: params.signed.manifest.tag,
    manifestDigest: await sha256Hex(signingBytes),
    verifiedKeyId: matched.keyId,
    alg: params.signed.signature.alg,
  };
}

/**
 * Computes DSSE v1 Pre-Authentication Encoding (PAE) per the Sigstore / DSSE spec:
 * `DSSEv1 <len(type)> <type> <len(payload)> <payload>`.
 */
export function dssePreAuthEncoding(payloadType: string, payload: Uint8Array): Uint8Array {
  const typeBytes = encoder.encode(payloadType);
  const prefix = encoder.encode(`DSSEv1 ${typeBytes.byteLength} ${payloadType} ${payload.byteLength} `);
  const out = new Uint8Array(prefix.byteLength + payload.byteLength);
  out.set(prefix, 0);
  out.set(payload, prefix.byteLength);
  return out;
}

/**
 * Creates a signed Sigstore / GitHub Artifact Attestation DSSE bundle for an in-toto Statement v1.
 */
export async function createSignedAttestationBundle(params: {
  statement: InTotoStatement;
  algorithm: ManifestSignatureAlgorithm;
  privateKey: CryptoKey;
  keyId: string;
  derEncodeEs256?: boolean;
}): Promise<SigstoreAttestationBundle> {
  const payloadBytes = encoder.encode(JSON.stringify(params.statement));
  const pae = dssePreAuthEncoding(IN_TOTO_PAYLOAD_TYPE, payloadBytes);
  const rawSig = new Uint8Array(
    params.algorithm === "Ed25519"
      ? await crypto.subtle.sign("Ed25519", params.privateKey, toArrayBuffer(pae))
      : await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, params.privateKey, toArrayBuffer(pae)),
  );
  const finalSig = params.algorithm === "ES256" && params.derEncodeEs256 ? p1363ToDer(rawSig) : rawSig;
  return {
    mediaType: SIGSTORE_BUNDLE_MEDIA_TYPE_V03,
    dsseEnvelope: {
      payloadType: IN_TOTO_PAYLOAD_TYPE,
      payload: base64EncodeStandard(payloadBytes),
      signatures: [
        {
          keyid: params.keyId,
          sig: base64EncodeStandard(finalSig),
        },
      ],
    },
  };
}

/**
 * Offline Fail-Closed verification of a GitHub Artifact Attestation / Sigstore DSSE bundle.
 * Verifies DSSE PAE signature against pinned public keys, in-toto Statement v1 structure,
 * subject SHA-256 digest, predicateType, and GitHub repository / workflow identity.
 */
export async function verifyGitHubAttestationBundle(params: {
  bundle: SigstoreAttestationBundle;
  pinnedKeys: PinnedPublicKey[];
  expectedSubjectSha256: string;
  expectedSubjectName?: string;
  expectedPredicateType?: string;
  expectedRepository: string;
  expectedWorkflowPath?: string;
  expectedWorkflowRef?: string;
  expectedBuilderId?: string;
}): Promise<VerifiedAttestationResult> {
  if (!params.pinnedKeys || params.pinnedKeys.length === 0) {
    throw new ProvenanceMismatchError(
      "empty_pinned_keys",
      "At least one pinned public key is required to verify DSSE attestation",
    );
  }
  const env = params.bundle?.dsseEnvelope;
  if (!env || env.payloadType !== IN_TOTO_PAYLOAD_TYPE) {
    throw new ProvenanceMismatchError(
      "invalid_payload_type",
      `Expected DSSE payloadType '${IN_TOTO_PAYLOAD_TYPE}', got '${String(env?.payloadType)}'`,
    );
  }
  if (!Array.isArray(env.signatures) || env.signatures.length === 0) {
    throw new ProvenanceMismatchError("missing_attestation_signature", "DSSE envelope contains no signatures");
  }

  let payloadBytes: Uint8Array;
  try {
    payloadBytes = base64DecodeStandard(env.payload);
  } catch {
    throw new ProvenanceMismatchError("invalid_attestation_payload", "Invalid base64 in DSSE payload");
  }
  const pae = dssePreAuthEncoding(env.payloadType, payloadBytes);

  const resolvedPins: Array<{ pin: PinnedPublicKey; keyId: string }> = [];
  for (const pin of params.pinnedKeys) {
    const keyId =
      pin.keyId && pin.keyId.trim().length > 0 ? pin.keyId : await computePublicJwkThumbprint(pin.publicKeyJwk);
    resolvedPins.push({ pin, keyId });
  }

  let verifiedKeyId: string | undefined;
  let sawKnownKey = false;

  for (const sigEntry of env.signatures) {
    let sigBytes: Uint8Array;
    try {
      sigBytes = base64DecodeStandard(sigEntry.sig);
    } catch {
      throw new ProvenanceMismatchError("invalid_attestation_signature", "Invalid base64 in DSSE signature");
    }

    if (sigEntry.keyid && sigEntry.keyid.length > 0) {
      for (const { pin, keyId } of resolvedPins) {
        if (constantTimeStrEq(keyId, sigEntry.keyid)) {
          sawKnownKey = true;
          if (await verifySignatureBytesWithJwk(pin.publicKeyJwk, sigBytes, pae)) {
            verifiedKeyId = keyId;
            break;
          }
        }
      }
    } else {
      sawKnownKey = true;
      for (const { pin, keyId } of resolvedPins) {
        if (await verifySignatureBytesWithJwk(pin.publicKeyJwk, sigBytes, pae)) {
          verifiedKeyId = keyId;
          break;
        }
      }
    }
    if (verifiedKeyId) break;
  }

  if (!verifiedKeyId) {
    if (!sawKnownKey) {
      throw new ProvenanceMismatchError(
        "unknown_signing_key",
        "No DSSE signature keyid matches any pinned public key",
      );
    }
    throw new ProvenanceMismatchError("invalid_attestation_signature", "DSSE PAE signature verification failed");
  }

  let statement: InTotoStatement;
  try {
    statement = JSON.parse(decoder.decode(payloadBytes)) as InTotoStatement;
  } catch {
    throw new ProvenanceMismatchError("invalid_attestation_payload", "Malformed in-toto Statement JSON");
  }

  if (statement._type !== IN_TOTO_STATEMENT_V1_TYPE) {
    throw new ProvenanceMismatchError(
      "invalid_statement_type",
      `Expected in-toto Statement v1, got '${String(statement._type)}'`,
    );
  }

  const expectedPred = params.expectedPredicateType ?? SLSA_PROVENANCE_V1_PREDICATE_TYPE;
  if (statement.predicateType !== expectedPred) {
    throw new ProvenanceMismatchError(
      "predicate_type_mismatch",
      `Attestation predicateType '${statement.predicateType}' does not match expected '${expectedPred}'`,
    );
  }

  const expectedSha = params.expectedSubjectSha256.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedSha)) {
    throw new ProvenanceMismatchError("invalid_subject_sha256", "Expected subject SHA-256 must be a 64-char hex digest");
  }

  const subjects = Array.isArray(statement.subject) ? statement.subject : [];
  const matchedSubject = subjects.find((s) => {
    const actualSha = typeof s?.digest?.sha256 === "string" ? s.digest.sha256.toLowerCase() : "";
    const digestOk = constantTimeStrEq(actualSha, expectedSha);
    const nameOk = params.expectedSubjectName === undefined || s.name === params.expectedSubjectName;
    return digestOk && nameOk;
  });
  if (!matchedSubject) {
    throw new ProvenanceMismatchError(
      "subject_digest_mismatch",
      "Attestation subject SHA-256 (or name) does not match expected artifact",
    );
  }

  const predicate = statement.predicate as {
    buildDefinition?: {
      externalParameters?: {
        workflow?: {
          repository?: string;
          path?: string;
          ref?: string;
        };
      };
    };
    runDetails?: {
      builder?: {
        id?: string;
      };
    };
  };

  const workflow = predicate?.buildDefinition?.externalParameters?.workflow;
  if (!workflow || typeof workflow.repository !== "string") {
    throw new ProvenanceMismatchError(
      "repository_mismatch",
      "Attestation predicate missing buildDefinition.externalParameters.workflow.repository",
    );
  }

  const normalizedActualRepo = normalizeRepositoryId(workflow.repository);
  const normalizedExpectedRepo = normalizeRepositoryId(params.expectedRepository);
  if (normalizedActualRepo !== normalizedExpectedRepo) {
    throw new ProvenanceMismatchError(
      "repository_mismatch",
      `Attestation repository '${workflow.repository}' does not match expected '${params.expectedRepository}'`,
    );
  }

  const actualWorkflowPath = typeof workflow.path === "string" ? workflow.path : undefined;
  if (params.expectedWorkflowPath !== undefined && actualWorkflowPath !== params.expectedWorkflowPath) {
    throw new ProvenanceMismatchError(
      "workflow_mismatch",
      `Attestation workflow path '${String(actualWorkflowPath)}' does not match expected '${params.expectedWorkflowPath}'`,
    );
  }

  const actualWorkflowRef = typeof workflow.ref === "string" ? workflow.ref : undefined;
  if (params.expectedWorkflowRef !== undefined && actualWorkflowRef !== params.expectedWorkflowRef) {
    throw new ProvenanceMismatchError(
      "workflow_ref_mismatch",
      `Attestation workflow ref '${String(actualWorkflowRef)}' does not match expected '${params.expectedWorkflowRef}'`,
    );
  }

  const actualBuilderId =
    typeof predicate?.runDetails?.builder?.id === "string" ? predicate.runDetails.builder.id : undefined;
  if (params.expectedBuilderId !== undefined && actualBuilderId !== params.expectedBuilderId) {
    throw new ProvenanceMismatchError(
      "builder_mismatch",
      `Attestation builder id '${String(actualBuilderId)}' does not match expected '${params.expectedBuilderId}'`,
    );
  }

  return {
    ok: true,
    subjectName: matchedSubject.name,
    subjectSha256: matchedSubject.digest.sha256.toLowerCase(),
    predicateType: statement.predicateType,
    repository: normalizedActualRepo,
    workflowPath: actualWorkflowPath,
    workflowRef: actualWorkflowRef,
    builderId: actualBuilderId,
    verifiedKeyId,
  };
}

/**
 * Fail-closed live deployment verifier:
 * Fetches every asset listed in `manifest` from `liveOrigin` over HTTPS (or localhost when
 * `allowHttpLocalhost: true` is explicitly set for local tests) and verifies exact byte length
 * and SHA-256 digest. Even a 1-byte difference throws ProvenanceMismatchError.
 */
export async function verifyLiveDeploymentProvenance(params: {
  liveOrigin: string;
  manifest: ReleaseBuildManifest;
  allowHttpLocalhost?: boolean;
  fetch?: typeof fetch;
}): Promise<VerificationResult> {
  validateManifestStructure(params.manifest);

  const originUrl = new URL(params.liveOrigin);
  const isLocalhost =
    originUrl.hostname === "localhost" || originUrl.hostname === "127.0.0.1" || originUrl.hostname === "[::1]";
  if (originUrl.protocol !== "https:" && !(params.allowHttpLocalhost && isLocalhost && originUrl.protocol === "http:")) {
    throw new ProvenanceMismatchError(
      "insecure_origin",
      `Live deployment verification requires HTTPS (got ${originUrl.protocol})`,
    );
  }

  const fetchImpl = params.fetch ?? globalThis.fetch.bind(globalThis);
  const cleanOrigin = originUrl.origin;

  for (const entry of params.manifest.assets) {
    const assetUrl = `${cleanOrigin}${entry.path}`;
    const resp = await fetchImpl(assetUrl, {
      method: "GET",
      redirect: "error",
      headers: { "Cache-Control": "no-cache" },
    });
    if (resp.status !== 200) {
      throw new ProvenanceMismatchError(
        "unexpected_http_status",
        `Expected HTTP 200 for ${entry.path}, got ${resp.status}`,
        entry.path,
      );
    }

    const rawBytes = new Uint8Array(await resp.arrayBuffer());
    if (rawBytes.byteLength !== entry.bytes) {
      throw new ProvenanceMismatchError(
        "byte_length_mismatch",
        `Byte length mismatch for ${entry.path}: expected ${entry.bytes}, got ${rawBytes.byteLength}`,
        entry.path,
      );
    }

    const actualSha = await sha256Hex(rawBytes);
    if (!constantTimeStrEq(actualSha, entry.sha256)) {
      throw new ProvenanceMismatchError(
        "sha256_mismatch",
        `SHA-256 mismatch for ${entry.path}: expected ${entry.sha256}, got ${actualSha}`,
        entry.path,
      );
    }

    if (entry.contentType) {
      const actualCt = (resp.headers.get("content-type") ?? "").toLowerCase();
      if (!actualCt.startsWith(entry.contentType.toLowerCase())) {
        throw new ProvenanceMismatchError(
          "content_type_mismatch",
          `Content-Type mismatch for ${entry.path}: expected ${entry.contentType}, got ${actualCt}`,
          entry.path,
        );
      }
    }
  }

  return {
    ok: true,
    repository: params.manifest.repository,
    commitSha: params.manifest.commitSha,
    tag: params.manifest.tag,
    checkedCount: params.manifest.assets.length,
    origin: cleanOrigin,
  };
}

/**
 * Combined Fail-Closed live deployment verifier that first verifies the cryptographic signature
 * on a SignedReleaseManifest against pinned public keys before checking every live HTTPS asset.
 */
export async function verifySignedLiveDeploymentProvenance(params: {
  liveOrigin: string;
  signedManifest: SignedReleaseManifest;
  pinnedKeys: PinnedPublicKey[];
  expectedRepository?: string;
  expectedTag?: string;
  expectedCommitSha?: string;
  allowHttpLocalhost?: boolean;
  fetch?: typeof fetch;
}): Promise<VerificationResult & { manifestDigest: string; verifiedKeyId: string }> {
  const sigResult = await verifySignedReleaseManifest({
    signed: params.signedManifest,
    pinnedKeys: params.pinnedKeys,
    expectedRepository: params.expectedRepository,
    expectedTag: params.expectedTag,
    expectedCommitSha: params.expectedCommitSha,
  });
  const liveResult = await verifyLiveDeploymentProvenance({
    liveOrigin: params.liveOrigin,
    manifest: params.signedManifest.manifest,
    allowHttpLocalhost: params.allowHttpLocalhost,
    fetch: params.fetch,
  });
  return {
    ...liveResult,
    manifestDigest: sigResult.manifestDigest,
    verifiedKeyId: sigResult.verifiedKeyId,
  };
}
