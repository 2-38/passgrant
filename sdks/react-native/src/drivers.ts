import { base64UrlDecode, normalizeToBase64Url } from "./base64url.js";
import { PassgrantError } from "./errors.js";
import type { PasskeyDriver, PasskeyRequest, WebAuthnAssertionPayload } from "./types.js";

export interface ReactNativePasskeyGetResult {
  id?: string;
  rawId?: string;
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null;
  };
}

/**
 * Minimal structural interface matching `react-native-passkey` (`Passkey.get(...)`)
 * and Expo Passkey libraries (`get(...)` or `authenticate(...)`).
 */
export interface ReactNativePasskeyLibrary {
  isSupported?: () => boolean;
  get?: (request: {
    rpId: string;
    challenge: string;
    userVerification: "required";
    timeout?: number;
    allowCredentials?: Array<{ type: "public-key"; id: string }>;
  }) => Promise<ReactNativePasskeyGetResult>;
  authenticate?: (request: {
    rpId: string;
    challenge: string;
    userVerification: "required";
    timeout?: number;
    allowCredentials?: Array<{ type: "public-key"; id: string }>;
  }) => Promise<ReactNativePasskeyGetResult>;
}

/**
 * 1-line adapter connecting `react-native-passkey` or Expo Passkey libraries to Passgrant.
 * Enforces `userVerification: "required"` (`UV=1`) and normalizes assertion payloads to base64url.
 */
export function createReactNativePasskeyDriver(
  library: ReactNativePasskeyLibrary,
): PasskeyDriver {
  return {
    async assert(request: PasskeyRequest): Promise<WebAuthnAssertionPayload> {
      if (request.userVerification !== "required") {
        throw new PassgrantError(
          "user_verification_required",
          `WebAuthn userVerification must be 'required' (received '${request.userVerification}')`,
        );
      }
      if (library.isSupported && !library.isSupported()) {
        throw new PassgrantError(
          "passkey_unavailable",
          "OS Passkeys are not supported on this device",
        );
      }
      base64UrlDecode(request.challenge);

      const invoke = library.get ?? library.authenticate;
      if (!invoke) {
        throw new PassgrantError(
          "passkey_unavailable",
          "Passkey library must expose either get() or authenticate()",
        );
      }

      const result = await invoke({
        rpId: request.rpId,
        challenge: request.challenge,
        userVerification: "required",
        timeout: request.timeoutMs,
        allowCredentials:
          request.allowCredentials.length > 0 ? request.allowCredentials : undefined,
      });

      const credentialId = result.id ?? result.rawId;
      if (!credentialId || !result.response) {
        throw new PassgrantError(
          "passkey_failed",
          "Passkey library returned incomplete WebAuthn assertion",
        );
      }

      const userHandle =
        result.response.userHandle && result.response.userHandle.length > 0
          ? normalizeToBase64Url(result.response.userHandle)
          : undefined;

      return {
        credentialId: normalizeToBase64Url(credentialId),
        clientDataJSON: normalizeToBase64Url(result.response.clientDataJSON),
        authenticatorData: normalizeToBase64Url(result.response.authenticatorData),
        signature: normalizeToBase64Url(result.response.signature),
        ...(userHandle ? { userHandle } : {}),
      };
    },
  };
}

/**
 * TurboModule / `NativeModules.PassgrantPasskey` contract implemented directly by
 * Swift `PassgrantKit` (`ASAuthorizationPasskeyProvider`) on iOS and
 * Kotlin `passgrant-kmp` (`CredentialManager`) on Android.
 */
export interface PassgrantNativePasskeyModule {
  assertPasskey(request: {
    rpId: string;
    challenge: string;
    userVerification: "required";
    allowCredentialIds: string[];
    timeoutMs?: number;
  }): Promise<WebAuthnAssertionPayload>;
}

/**
 * Bridge driver invoking Swift `PassgrantKit` / Kotlin `passgrant-kmp` directly via
 * React Native TurboModules or `NativeModules`.
 */
export function createNativeModuleDriver(
  nativeModule: PassgrantNativePasskeyModule | null | undefined,
): PasskeyDriver {
  return {
    async assert(request: PasskeyRequest): Promise<WebAuthnAssertionPayload> {
      if (!nativeModule || typeof nativeModule.assertPasskey !== "function") {
        throw new PassgrantError(
          "passkey_unavailable",
          "Passgrant native Passkey module is not linked",
        );
      }
      if (request.userVerification !== "required") {
        throw new PassgrantError(
          "user_verification_required",
          `WebAuthn userVerification must be 'required' (received '${request.userVerification}')`,
        );
      }
      base64UrlDecode(request.challenge);

      const assertion = await nativeModule.assertPasskey({
        rpId: request.rpId,
        challenge: request.challenge,
        userVerification: "required",
        allowCredentialIds: request.allowCredentials.map((c) => c.id),
        timeoutMs: request.timeoutMs,
      });

      return {
        credentialId: normalizeToBase64Url(assertion.credentialId),
        clientDataJSON: normalizeToBase64Url(assertion.clientDataJSON),
        authenticatorData: normalizeToBase64Url(assertion.authenticatorData),
        signature: normalizeToBase64Url(assertion.signature),
        ...(assertion.userHandle ? { userHandle: normalizeToBase64Url(assertion.userHandle) } : {}),
      };
    },
  };
}
