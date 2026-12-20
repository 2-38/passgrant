import CryptoKit
import Foundation

/// Cryptographic digest and verification code utilities conforming to Passgrant v0.1 (`SPEC.md`).
public enum PassgrantDigest {
    public static let domainMandateV1 = "passgrant:mandate:v1:"
    public static let domainActionV1 = "passgrant:action:v1:"
    public static let domainDpopV1 = "passgrant:dpop:v1:"
    public static let domainVerificationCodeV1 = "passgrant:vcode:v1:"
    public static let domainRevokeV1 = "passgrant:revoke:v1:"

    private static let vcodeAlphabet: [Character] = Array("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")

    /// Computes SHA-256 digest bytes using Apple CryptoKit.
    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// Computes SHA-256 digest of a UTF-8 string and encodes as unpadded base64url.
    public static func sha256Base64URL(_ utf8String: String) -> String {
        sha256Base64URL(Data(utf8String.utf8))
    }

    /// Computes SHA-256 digest of raw bytes and encodes as unpadded base64url.
    public static func sha256Base64URL(_ data: Data) -> String {
        PassgrantBase64URL.encode(sha256(data))
    }

    /// Computes `bodyHash = base64url(SHA-256(rawRequestBodyBytes))`.
    public static func computeBodyHash(_ body: Data) -> String {
        sha256Base64URL(body)
    }

    /// Computes `actionDigest = base64url(SHA-256("passgrant:action:v1:" || JCS(input)))`.
    public static func computeActionDigest(_ input: PassgrantActionDigestInput) throws -> String {
        let canonical = try PassgrantJCS.canonicalize(input.toJSONValue())
        return sha256Base64URL(domainActionV1 + canonical)
    }

    /// Computes `actionDigest` directly from a `PassgrantJSONValue`.
    public static func computeActionDigest(jsonValue: PassgrantJSONValue) throws -> String {
        let canonical = try PassgrantJCS.canonicalize(jsonValue)
        return sha256Base64URL(domainActionV1 + canonical)
    }

    /// Computes `mandateDigest = base64url(SHA-256("passgrant:mandate:v1:" || JCS(payload)))`.
    public static func computeMandateDigest(payload: PassgrantJSONValue) throws -> String {
        let canonical = try PassgrantJCS.canonicalize(payload)
        return sha256Base64URL(domainMandateV1 + canonical)
    }

    /// Computes `revokeChallenge = base64url(SHA-256("passgrant:revoke:v1:" || mandateId))`.
    public static func computeRevokeChallenge(mandateId: String) -> String {
        sha256Base64URL(domainRevokeV1 + mandateId)
    }

    /// Derives the deterministic 8-character human verification code (`XXXX-XXXX`) from `actionDigest`.
    ///
    /// Algorithm (SPEC.md §2.3):
    /// 1. `H = SHA-256(UTF-8("passgrant:vcode:v1:" || actionDigest))`
    /// 2. Interpret `H[0..4]` as unsigned 40-bit big-endian integer.
    /// 3. Split into eight 5-bit indices (MSB first) into `23456789ABCDEFGHJKLMNPQRSTUVWXYZ`.
    /// 4. Format as `XXXX-XXXX`.
    public static func deriveVerificationCode(actionDigest: String) -> String {
        let hash = Array(sha256(Data((domainVerificationCodeV1 + actionDigest).utf8)))
        var bits: UInt64 = 0
        for i in 0..<5 {
            bits = (bits << 8) | UInt64(hash[i])
        }
        var chars: [Character] = []
        chars.reserveCapacity(9)
        for i in stride(from: 7, through: 0, by: -1) {
            let idx = Int((bits >> UInt64(i * 5)) & 31)
            chars.append(vcodeAlphabet[idx])
            if i == 4 {
                chars.append("-")
            }
        }
        return String(chars)
    }

    /// Recomputes `actionDigest` locally and compares it against `expectedDigest` in constant time.
    public static func verifyActionDigest(
        input: PassgrantActionDigestInput,
        expectedDigest: String
    ) throws {
        let actual = try computeActionDigest(input)
        if !constantTimeEqual(Data(actual.utf8), Data(expectedDigest.utf8)) {
            throw PassgrantError.actionDigestMismatch(expected: expectedDigest, actual: actual)
        }
    }

    /// Constant-time byte comparison.
    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        if lhs.count != rhs.count {
            return false
        }
        var diff: UInt8 = 0
        for i in 0..<lhs.count {
            diff |= lhs[lhs.startIndex + i] ^ rhs[rhs.startIndex + i]
        }
        return diff == 0
    }
}
