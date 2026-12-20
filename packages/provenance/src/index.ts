/**
 * @passgrant/provenance — Zero-dependency Fail-Closed GitHub Release build manifest
 * generator and live HTTPS byte-exact verifier.
 *
 * Any 1-byte tamper, missing file, non-200 response, or unexpected content-type fails closed.
 */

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

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === "string" ? encoder.encode(data) : data;
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toArrayBuffer(bytes)));
  let hex = "";
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i]!.toString(16).padStart(2, "0");
  }
  return hex;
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

  const sorted = [...params.files].sort((a, b) => a.path.localeCompare(b.path));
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
    if (actualSha !== entry.sha256) {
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
