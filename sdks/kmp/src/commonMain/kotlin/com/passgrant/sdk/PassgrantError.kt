package com.passgrant.sdk

/**
 * Typed exception hierarchy for `passgrant-kmp` covering RFC 8785 JCS, Base64URL,
 * WYSIWYS integrity verification, HTTP transport, push payload parsing, and Passkeys.
 */
sealed class PassgrantError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class InvalidBase64Url(reason: String) : PassgrantError("Invalid base64url encoding: $reason")
    class InvalidCanonicalJson(reason: String) : PassgrantError("RFC 8785 JCS canonicalization failed: $reason")
    class ActionDigestMismatch(val expected: String, val actual: String) :
        PassgrantError("actionDigest mismatch (expected $expected, got $actual)")
    class VerificationCodeMismatch(val expected: String, val actual: String) :
        PassgrantError("verificationCode mismatch (expected $expected, got $actual)")
    class ChallengeMismatch(val expected: String, val actual: String) :
        PassgrantError("WebAuthn challenge mismatch (expected $expected, got $actual)")
    class RevokeChallengeMismatch(val expected: String, val actual: String) :
        PassgrantError("revokeChallenge mismatch (expected $expected, got $actual)")
    class UserVerificationRequired(val received: String) :
        PassgrantError("WebAuthn userVerification must be 'required' (received '$received')")
    class InvalidPushPayload(reason: String) : PassgrantError("Invalid Passgrant push payload: $reason")
    class SerializationError(reason: String, cause: Throwable? = null) :
        PassgrantError("JSON serialization error: $reason", cause)
    class HttpError(val statusCode: Int, val code: String? = null, val serverMessage: String? = null) :
        PassgrantError(
            listOfNotNull(code, serverMessage).joinToString(": ").let { detail ->
                if (detail.isEmpty()) "HTTP error $statusCode" else "HTTP error $statusCode ($detail)"
            }
        )
    class PasskeyUnavailable(reason: String = "No PasskeyAuthenticator configured") : PassgrantError(reason)
    class PasskeyCancelled : PassgrantError("Passkey authentication was cancelled by the user")
    class PasskeyFailed(reason: String, cause: Throwable? = null) :
        PassgrantError("Passkey authentication failed: $reason", cause)
}
