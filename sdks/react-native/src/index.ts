export {
  base64UrlDecode,
  base64UrlEncode,
  normalizeToBase64Url,
  utf8ToBytes,
} from "./base64url.js";
export {
  decideApproval,
  fetchApproval,
  PassgrantApproverClient,
  revokeRootMandate,
  verifyApprovalRecordIntegrity,
  type FetchLike,
  type PassgrantApproverClientOptions,
} from "./client.js";
export {
  computeActionDigest,
  computeBodyHash,
  computeMandateDigest,
  computeRevokeChallenge,
  constantTimeEqual,
  constantTimeEqualStrings,
  deriveVerificationCode,
  DOMAIN_ACTION_V1,
  DOMAIN_DPOP_V1,
  DOMAIN_MANDATE_V1,
  DOMAIN_REVOKE_V1,
  DOMAIN_VCODE_V1,
  sha256,
  sha256Base64Url,
  verifyActionDigest,
} from "./digest.js";
export {
  createNativeModuleDriver,
  createReactNativePasskeyDriver,
  type PassgrantNativePasskeyModule,
  type ReactNativePasskeyGetResult,
  type ReactNativePasskeyLibrary,
} from "./drivers.js";
export { PassgrantError, type PassgrantErrorCode } from "./errors.js";
export {
  usePassgrantApproval,
  type PassgrantApprovalHookStatus,
  type UsePassgrantApprovalOptions,
  type UsePassgrantApprovalResult,
} from "./hook.js";
export { canonicalizeJson } from "./jcs.js";
export { parsePushPayload } from "./push.js";
export { sha256Bytes } from "./sha256.js";
export type {
  ActionDigestInput,
  ActionSummary,
  ActionSummaryField,
  AllowedCredential,
  ApprovalRecord,
  ApprovalStatus,
  Decision,
  DecisionResponse,
  PasskeyDriver,
  PasskeyRequest,
  PushPayload,
  RevokeResponse,
  RiskLevel,
  WebAuthnAssertionPayload,
  WebAuthnOptions,
} from "./types.js";
