export type PassgrantErrorCode =
  | "invalid_base64url"
  | "invalid_canonical_json"
  | "action_digest_mismatch"
  | "verification_code_mismatch"
  | "challenge_mismatch"
  | "revoke_challenge_mismatch"
  | "user_verification_required"
  | "invalid_push_payload"
  | "http_error"
  | "decoding_error"
  | "passkey_unavailable"
  | "passkey_cancelled"
  | "passkey_failed";

export class PassgrantError extends Error {
  readonly code: PassgrantErrorCode | string;
  readonly status?: number;

  constructor(code: PassgrantErrorCode | string, message: string, status?: number) {
    super(message);
    this.name = "PassgrantError";
    this.code = code;
    this.status = status;
  }
}
