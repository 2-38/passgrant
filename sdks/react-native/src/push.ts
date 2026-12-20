import { base64UrlDecode } from "./base64url.js";
import { deriveVerificationCode } from "./digest.js";
import { PassgrantError } from "./errors.js";
import type { PushPayload } from "./types.js";

const FORBIDDEN_SECRET_KEYS = new Set([
  "approvalProof",
  "approval_proof",
  "mandate",
  "mandateChain",
  "privateKey",
  "privateJwk",
]);

const VCODE_PATTERN = /^[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertNoForbiddenKeys(obj: Record<string, unknown>): void {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_SECRET_KEYS.has(key)) {
      throw new PassgrantError(
        "invalid_push_payload",
        `Push payload must not contain secret key '${key}'`,
      );
    }
  }
}

function readOptionalString(obj: Record<string, unknown>, ...keys: string[]): string | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string") {
      const trimmed = val.trim();
      if (trimmed.length > 0) return trimmed;
    }
  }
  return undefined;
}

function readOptionalNumber(obj: Record<string, unknown>, ...keys: string[]): number | undefined {
  for (const key of keys) {
    const val = obj[key];
    if (val === undefined) continue;
    const parsed = typeof val === "string" && /^[+-]?\d+$/.test(val.trim()) ? Number(val) : val;
    if (typeof parsed !== "number" || !Number.isSafeInteger(parsed)) {
      throw new PassgrantError("invalid_push_payload", `Invalid integer field '${key}'`);
    }
    return parsed;
  }
  return undefined;
}

function validateSafeUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new PassgrantError("invalid_push_payload", `Invalid approvalUrl '${rawUrl}'`);
  }
  const scheme = parsed.protocol.toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const isLocalDev = host === "localhost" || host === "127.0.0.1";
  if (scheme !== "https:" && !(scheme === "http:" && isLocalDev)) {
    throw new PassgrantError(
      "invalid_push_payload",
      `approvalUrl must use https (got '${parsed.protocol}')`,
    );
  }
  return parsed.toString();
}

/**
 * Unified push notification payload parser supporting:
 * - APNs (`{ aps, passgrant: { v: 1, approvalId, ... } }`)
 * - FCM (`{ data: { passgrant_v: "1", approvalId, ... } }` or direct data map)
 * - Expo Notifications (`{ request: { content: { title, body, data } } }` or `{ content: { data } }`)
 *
 * Enforces the zero-secret push invariant and cross-checks `verificationCode` against `actionDigest`.
 */
export function parsePushPayload(raw: unknown): PushPayload {
  if (!isRecord(raw)) {
    throw new PassgrantError("invalid_push_payload", "Push payload must be an object");
  }
  assertNoForbiddenKeys(raw);

  let provider: "apns" | "fcm" | "expo";
  let source: Record<string, unknown>;
  let title: string | undefined;
  let body: string | undefined;

  // 1. Expo Notifications envelope
  const expoContent =
    (isRecord(raw.request) && isRecord(raw.request.content) ? raw.request.content : undefined) ??
    (isRecord(raw.content) ? raw.content : undefined);

  if (expoContent && isRecord(expoContent.data)) {
    provider = "expo";
    assertNoForbiddenKeys(expoContent.data);
    title = readOptionalString(expoContent, "title");
    body = readOptionalString(expoContent, "body");
    source = isRecord(expoContent.data.passgrant)
      ? (assertNoForbiddenKeys(expoContent.data.passgrant), expoContent.data.passgrant)
      : expoContent.data;
  }
  // 2. APNs envelope
  else if (isRecord(raw.passgrant)) {
    provider = "apns";
    assertNoForbiddenKeys(raw.passgrant);
    source = raw.passgrant;
    if (isRecord(raw.aps)) {
      if (isRecord(raw.aps.alert)) {
        title = readOptionalString(raw.aps.alert, "title");
        body = readOptionalString(raw.aps.alert, "body");
      } else if (typeof raw.aps.alert === "string") {
        body = raw.aps.alert;
      }
    }
  }
  // 3. FCM envelope (`{ data: ... }` or direct data map)
  else if (isRecord(raw.data)) {
    provider = "fcm";
    assertNoForbiddenKeys(raw.data);
    source = isRecord(raw.data.passgrant)
      ? (assertNoForbiddenKeys(raw.data.passgrant), raw.data.passgrant)
      : raw.data;
    if (isRecord(raw.notification)) {
      title = readOptionalString(raw.notification, "title");
      body = readOptionalString(raw.notification, "body");
    }
  } else if ("passgrant_v" in raw || "approvalId" in raw || "approval_id" in raw) {
    provider = "fcm";
    source = raw;
  } else {
    throw new PassgrantError(
      "invalid_push_payload",
      "Unrecognized push payload format (expected APNs, FCM, or Expo envelope)",
    );
  }

  assertNoForbiddenKeys(source);

  const version = readOptionalNumber(source, "v", "passgrant_v");
  if (version !== 1) {
    throw new PassgrantError(
      "invalid_push_payload",
      `Unsupported or missing Passgrant push payload version (${String(version)})`,
    );
  }

  const approvalId = readOptionalString(source, "approvalId", "approval_id");
  if (!approvalId) {
    throw new PassgrantError("invalid_push_payload", "Missing or empty 'approvalId'");
  }

  const rawApprovalUrl = readOptionalString(source, "approvalUrl", "approval_url");
  const approvalUrl = rawApprovalUrl ? validateSafeUrl(rawApprovalUrl) : undefined;
  function hint(...keys: string[]): string | undefined {
    const value = readOptionalString(source, ...keys);
    if (!value && keys.some((key) => key in source)) {
      throw new PassgrantError("invalid_push_payload", `Invalid string field '${keys[0]}'`);
    }
    return value;
  }
  const rpId = hint("rpId", "rp_id");
  const verificationCode = hint("verificationCode", "verification_code");
  if (verificationCode && !VCODE_PATTERN.test(verificationCode)) {
    throw new PassgrantError(
      "invalid_push_payload",
      `Invalid verificationCode format '${verificationCode}'`,
    );
  }

  const actionDigest = hint("actionDigest", "action_digest");
  if (actionDigest) {
    base64UrlDecode(actionDigest);
    if (verificationCode) {
      const derived = deriveVerificationCode(actionDigest);
      if (derived !== verificationCode) {
        throw new PassgrantError(
          "verification_code_mismatch",
          `verificationCode mismatch (expected ${derived}, got ${verificationCode})`,
        );
      }
    }
  }

  const expiresAt = readOptionalNumber(source, "expiresAt", "expires_at");
  const finalTitle = title ?? readOptionalString(source, "title");
  const finalBody = body ?? readOptionalString(source, "body");

  return {
    provider,
    version,
    approvalId,
    approvalUrl,
    rpId,
    verificationCode,
    actionDigest,
    title: finalTitle,
    body: finalBody,
    expiresAt,
  };
}
