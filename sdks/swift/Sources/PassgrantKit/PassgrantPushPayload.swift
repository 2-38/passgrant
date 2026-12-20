import Foundation

/// Parsed Passgrant push notification metadata extracted from APNs `userInfo`.
/// Enforces the zero-secret push invariant from `docs/native-approver-sdk.md` §3.
public struct PassgrantPushPayload: Sendable, Equatable {
    public let version: Int
    public let approvalId: String
    public let approvalUrl: URL?
    public let rpId: String?
    public let verificationCode: String?
    public let actionDigest: String?
    public let expiresAt: Int64?
    public let alertTitle: String?
    public let alertBody: String?

    private static let forbiddenSecretKeys: Set<String> = [
        "approvalProof",
        "approval_proof",
        "mandate",
        "mandateChain",
        "privateKey",
        "privateJwk"
    ]

    public init(
        version: Int = 1,
        approvalId: String,
        approvalUrl: URL? = nil,
        rpId: String? = nil,
        verificationCode: String? = nil,
        actionDigest: String? = nil,
        expiresAt: Int64? = nil,
        alertTitle: String? = nil,
        alertBody: String? = nil
    ) {
        self.version = version
        self.approvalId = approvalId
        self.approvalUrl = approvalUrl
        self.rpId = rpId
        self.verificationCode = verificationCode
        self.actionDigest = actionDigest
        self.expiresAt = expiresAt
        self.alertTitle = alertTitle
        self.alertBody = alertBody
    }

    /// Safely extracts a `PassgrantPushPayload` from an APNs `userInfo` dictionary.
    public static func parse(userInfo: [AnyHashable: Any]) throws -> PassgrantPushPayload {
        for key in forbiddenSecretKeys {
            if userInfo[key] != nil {
                throw PassgrantError.invalidPushPayload("Push payload must not contain secret key '\(key)'")
            }
        }

        let container: [String: Any]
        if let nested = userInfo["passgrant"] as? [String: Any] {
            container = nested
        } else if let nestedAny = userInfo["passgrant"] as? [AnyHashable: Any] {
            var converted: [String: Any] = [:]
            for (k, v) in nestedAny {
                if let s = k as? String { converted[s] = v }
            }
            container = converted
        } else {
            throw PassgrantError.invalidPushPayload("Missing 'passgrant' dictionary in APNs userInfo")
        }

        for key in forbiddenSecretKeys {
            if container[key] != nil {
                throw PassgrantError.invalidPushPayload("Push payload must not contain secret key '\(key)'")
            }
        }

        func integer(_ key: String) throws -> Int64? {
            guard let raw = container[key] else { return nil }
            if let number = raw as? NSNumber,
               CFGetTypeID(number) != CFBooleanGetTypeID(),
               let value = number as? Int64 {
                return value
            }
            if let text = raw as? String, let value = Int64(text.trimmingCharacters(in: .whitespacesAndNewlines)) {
                return value
            }
            throw PassgrantError.invalidPushPayload("Invalid integer field '\(key)'")
        }

        guard let version = try integer("v") else {
            throw PassgrantError.invalidPushPayload("Missing 'passgrant.v' version")
        }
        guard version == 1 else {
            throw PassgrantError.invalidPushPayload("Unsupported Passgrant push payload version \(version)")
        }

        guard let approvalId = (container["approvalId"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !approvalId.isEmpty else {
            throw PassgrantError.invalidPushPayload("Missing or empty 'approvalId'")
        }

        let approvalUrl: URL?
        if let rawUrl = container["approvalUrl"] as? String, !rawUrl.isEmpty {
            guard let parsed = URL(string: rawUrl), let scheme = parsed.scheme?.lowercased() else {
                throw PassgrantError.invalidPushPayload("Invalid 'approvalUrl': \(rawUrl)")
            }
            let host = parsed.host?.lowercased() ?? ""
            let isLocalDev = host == "localhost" || host == "127.0.0.1"
            guard scheme == "https" || (scheme == "http" && isLocalDev) else {
                throw PassgrantError.invalidPushPayload("approvalUrl must use https (got '\(scheme)')")
            }
            approvalUrl = parsed
        } else {
            approvalUrl = nil
        }

        func optionalString(_ key: String) throws -> String? {
            guard let raw = container[key] else { return nil }
            guard let value = (raw as? String)?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !value.isEmpty else {
                throw PassgrantError.invalidPushPayload("Invalid string field '\(key)'")
            }
            return value
        }

        let rpId = try optionalString("rpId")
        let verificationCode = try optionalString("verificationCode")
        if let code = verificationCode, !isValidVerificationCodeFormat(code) {
            throw PassgrantError.invalidPushPayload("Invalid verificationCode format '\(code)'")
        }

        let actionDigest = try optionalString("actionDigest")
        if let digest = actionDigest {
            _ = try PassgrantBase64URL.decode(digest)
            if let code = verificationCode {
                let derived = PassgrantDigest.deriveVerificationCode(actionDigest: digest)
                if derived != code {
                    throw PassgrantError.verificationCodeMismatch(expected: derived, actual: code)
                }
            }
        }

        let expiresAt = try integer("expiresAt")

        var alertTitle: String?
        var alertBody: String?
        if let aps = userInfo["aps"] as? [String: Any] {
            if let alertDict = aps["alert"] as? [String: Any] {
                alertTitle = alertDict["title"] as? String
                alertBody = alertDict["body"] as? String
            } else if let alertStr = aps["alert"] as? String {
                alertBody = alertStr
            }
        }

        return PassgrantPushPayload(
            version: Int(version),
            approvalId: approvalId,
            approvalUrl: approvalUrl,
            rpId: rpId,
            verificationCode: verificationCode,
            actionDigest: actionDigest,
            expiresAt: expiresAt,
            alertTitle: alertTitle,
            alertBody: alertBody
        )
    }

    private static func isValidVerificationCodeFormat(_ code: String) -> Bool {
        let chars = Array(code)
        guard chars.count == 9, chars[4] == "-" else { return false }
        let alphabet = Set("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")
        for (idx, ch) in chars.enumerated() where idx != 4 {
            if !alphabet.contains(ch) {
                return false
            }
        }
        return true
    }
}
