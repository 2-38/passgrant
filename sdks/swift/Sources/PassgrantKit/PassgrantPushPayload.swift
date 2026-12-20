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

        let version: Int
        if let intV = container["v"] as? Int {
            version = intV
        } else if let numV = container["v"] as? NSNumber {
            version = numV.intValue
        } else if let strV = container["v"] as? String, let parsed = Int(strV) {
            version = parsed
        } else {
            throw PassgrantError.invalidPushPayload("Missing or invalid 'passgrant.v' version")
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

        let rpId = (container["rpId"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyRpId = (rpId?.isEmpty == false) ? rpId : nil

        let verificationCode = (container["verificationCode"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyCode = (verificationCode?.isEmpty == false) ? verificationCode : nil
        if let code = nonEmptyCode, !isValidVerificationCodeFormat(code) {
            throw PassgrantError.invalidPushPayload("Invalid verificationCode format '\(code)'")
        }

        let actionDigest = (container["actionDigest"] as? String)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let nonEmptyDigest = (actionDigest?.isEmpty == false) ? actionDigest : nil
        if let digest = nonEmptyDigest {
            _ = try PassgrantBase64URL.decode(digest)
            if let code = nonEmptyCode {
                let derived = PassgrantDigest.deriveVerificationCode(actionDigest: digest)
                if derived != code {
                    throw PassgrantError.verificationCodeMismatch(expected: derived, actual: code)
                }
            }
        }

        let expiresAt: Int64?
        if let int64Val = container["expiresAt"] as? Int64 {
            expiresAt = int64Val
        } else if let intVal = container["expiresAt"] as? Int {
            expiresAt = Int64(intVal)
        } else if let numVal = container["expiresAt"] as? NSNumber {
            expiresAt = numVal.int64Value
        } else if let strVal = container["expiresAt"] as? String, let parsed = Int64(strVal) {
            expiresAt = parsed
        } else {
            expiresAt = nil
        }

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
            version: version,
            approvalId: approvalId,
            approvalUrl: approvalUrl,
            rpId: nonEmptyRpId,
            verificationCode: nonEmptyCode,
            actionDigest: nonEmptyDigest,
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
