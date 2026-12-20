import Foundation

/// Errors thrown by `PassgrantKit` during cryptographic verification, HTTP transport,
/// push payload parsing, or native Passkey authentication.
public enum PassgrantError: Error, Sendable, Equatable, LocalizedError {
    case invalidBase64URL(String)
    case invalidCanonicalJSON(String)
    case actionDigestMismatch(expected: String, actual: String)
    case verificationCodeMismatch(expected: String, actual: String)
    case challengeMismatch(expected: String, actual: String)
    case revokeChallengeMismatch(expected: String, actual: String)
    case userVerificationRequired(received: String)
    case invalidPushPayload(String)
    case invalidURL(String)
    case invalidResponse
    case httpError(statusCode: Int, code: String?, message: String?)
    case decodingError(String)
    case passkeyProviderUnavailable
    case passkeyCancelled
    case passkeyFailed(String)

    public var errorDescription: String? {
        switch self {
        case .invalidBase64URL(let reason):
            return "Invalid base64url encoding: \(reason)"
        case .invalidCanonicalJSON(let reason):
            return "RFC 8785 JCS canonicalization failed: \(reason)"
        case .actionDigestMismatch(let expected, let actual):
            return "actionDigest mismatch (expected \(expected), got \(actual))"
        case .verificationCodeMismatch(let expected, let actual):
            return "verificationCode mismatch (expected \(expected), got \(actual))"
        case .challengeMismatch(let expected, let actual):
            return "WebAuthn challenge mismatch (expected \(expected), got \(actual))"
        case .revokeChallengeMismatch(let expected, let actual):
            return "revokeChallenge mismatch (expected \(expected), got \(actual))"
        case .userVerificationRequired(let received):
            return "WebAuthn userVerification must be 'required' (received '\(received)')"
        case .invalidPushPayload(let reason):
            return "Invalid Passgrant push payload: \(reason)"
        case .invalidURL(let raw):
            return "Invalid URL: \(raw)"
        case .invalidResponse:
            return "Invalid HTTP response from Passgrant server"
        case .httpError(let statusCode, let code, let message):
            let detail = [code, message].compactMap { $0 }.joined(separator: ": ")
            return detail.isEmpty ? "HTTP error \(statusCode)" : "HTTP error \(statusCode) (\(detail))"
        case .decodingError(let reason):
            return "Failed to decode server payload: \(reason)"
        case .passkeyProviderUnavailable:
            return "No PassgrantPasskeyProvider configured or platform unavailable"
        case .passkeyCancelled:
            return "Passkey authentication was cancelled by the user"
        case .passkeyFailed(let reason):
            return "Passkey authentication failed: \(reason)"
        }
    }
}
