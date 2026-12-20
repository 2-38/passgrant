import Foundation

public enum PassgrantApprovalStatus: String, Sendable, Equatable, Codable {
    case pending
    case approved
    case rejected
    case expired
}

public enum PassgrantDecision: String, Sendable, Equatable, Codable {
    case approve
    case reject
}

public enum PassgrantRiskLevel: String, Sendable, Equatable, Codable {
    case low
    case medium
    case high
}

public struct PassgrantActionSummaryField: Sendable, Equatable, Codable {
    public let label: String
    public let value: String

    public init(label: String, value: String) {
        self.label = label
        self.value = value
    }

    public func toJSONValue() -> PassgrantJSONValue {
        .object([
            "label": .string(label),
            "value": .string(value)
        ])
    }
}

/// Structured WYSIWYS summary displayed to the human approver.
/// Preserves unknown/additional JSON fields so local `actionDigest` recomputation remains exact.
public struct PassgrantActionSummary: Sendable, Equatable, Codable {
    public let title: String
    public let description: String?
    public let agentName: String?
    public let resource: String?
    public let amount: String?
    public let risk: PassgrantRiskLevel?
    public let fields: [PassgrantActionSummaryField]?
    public let additionalFields: [String: PassgrantJSONValue]

    public init(
        title: String,
        description: String? = nil,
        agentName: String? = nil,
        resource: String? = nil,
        amount: String? = nil,
        risk: PassgrantRiskLevel? = nil,
        fields: [PassgrantActionSummaryField]? = nil,
        additionalFields: [String: PassgrantJSONValue] = [:]
    ) {
        self.title = title
        self.description = description
        self.agentName = agentName
        self.resource = resource
        self.amount = amount
        self.risk = risk
        self.fields = fields
        self.additionalFields = additionalFields
    }

    private struct DynamicCodingKey: CodingKey {
        var stringValue: String
        var intValue: Int?
        init?(stringValue: String) {
            self.stringValue = stringValue
            self.intValue = nil
        }
        init?(intValue: Int) {
            self.stringValue = String(intValue)
            self.intValue = intValue
        }
    }

    private static let knownKeys: Set<String> = [
        "title", "description", "agentName", "resource", "amount", "risk", "fields"
    ]

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: DynamicCodingKey.self)
        guard let titleKey = DynamicCodingKey(stringValue: "title") else {
            throw DecodingError.dataCorrupted(.init(codingPath: decoder.codingPath, debugDescription: "Missing key"))
        }
        self.title = try container.decode(String.self, forKey: titleKey)
        self.description = try DynamicCodingKey(stringValue: "description").flatMap {
            try container.decodeIfPresent(String.self, forKey: $0)
        }
        self.agentName = try DynamicCodingKey(stringValue: "agentName").flatMap {
            try container.decodeIfPresent(String.self, forKey: $0)
        }
        self.resource = try DynamicCodingKey(stringValue: "resource").flatMap {
            try container.decodeIfPresent(String.self, forKey: $0)
        }
        self.amount = try DynamicCodingKey(stringValue: "amount").flatMap {
            try container.decodeIfPresent(String.self, forKey: $0)
        }
        self.risk = try DynamicCodingKey(stringValue: "risk").flatMap {
            try container.decodeIfPresent(PassgrantRiskLevel.self, forKey: $0)
        }
        self.fields = try DynamicCodingKey(stringValue: "fields").flatMap {
            try container.decodeIfPresent([PassgrantActionSummaryField].self, forKey: $0)
        }

        var extras: [String: PassgrantJSONValue] = [:]
        for key in container.allKeys where !Self.knownKeys.contains(key.stringValue) {
            extras[key.stringValue] = try container.decode(PassgrantJSONValue.self, forKey: key)
        }
        self.additionalFields = extras
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: DynamicCodingKey.self)
        try container.encode(title, forKey: DynamicCodingKey(stringValue: "title")!)
        if let description { try container.encode(description, forKey: DynamicCodingKey(stringValue: "description")!) }
        if let agentName { try container.encode(agentName, forKey: DynamicCodingKey(stringValue: "agentName")!) }
        if let resource { try container.encode(resource, forKey: DynamicCodingKey(stringValue: "resource")!) }
        if let amount { try container.encode(amount, forKey: DynamicCodingKey(stringValue: "amount")!) }
        if let risk { try container.encode(risk, forKey: DynamicCodingKey(stringValue: "risk")!) }
        if let fields { try container.encode(fields, forKey: DynamicCodingKey(stringValue: "fields")!) }
        for (key, value) in additionalFields {
            if let dynamicKey = DynamicCodingKey(stringValue: key) {
                try container.encode(value, forKey: dynamicKey)
            }
        }
    }

    public func toJSONValue() -> PassgrantJSONValue {
        var map = additionalFields
        map["title"] = .string(title)
        if let description { map["description"] = .string(description) }
        if let agentName { map["agentName"] = .string(agentName) }
        if let resource { map["resource"] = .string(resource) }
        if let amount { map["amount"] = .string(amount) }
        if let risk { map["risk"] = .string(risk.rawValue) }
        if let fields { map["fields"] = .array(fields.map { $0.toJSONValue() }) }
        return .object(map)
    }
}

/// Canonical input structure hashed into `actionDigest` (SPEC.md §5.1).
public struct PassgrantActionDigestInput: Sendable, Equatable, Codable {
    public let rpId: String
    public let method: String
    public let path: String
    public let bodyHash: String
    public let summary: PassgrantActionSummary
    public let agentJkt: String
    public let rootMandateId: String
    public let idempotencyKey: String

    public init(
        rpId: String,
        method: String,
        path: String,
        bodyHash: String,
        summary: PassgrantActionSummary,
        agentJkt: String,
        rootMandateId: String,
        idempotencyKey: String
    ) {
        self.rpId = rpId
        self.method = method
        self.path = path
        self.bodyHash = bodyHash
        self.summary = summary
        self.agentJkt = agentJkt
        self.rootMandateId = rootMandateId
        self.idempotencyKey = idempotencyKey
    }

    public func toJSONValue() -> PassgrantJSONValue {
        .object([
            "rpId": .string(rpId),
            "method": .string(method),
            "path": .string(path),
            "bodyHash": .string(bodyHash),
            "summary": summary.toJSONValue(),
            "agentJkt": .string(agentJkt),
            "rootMandateId": .string(rootMandateId),
            "idempotencyKey": .string(idempotencyKey)
        ])
    }
}

public struct PassgrantAllowedCredential: Sendable, Equatable, Codable {
    public let type: String
    public let id: String

    public init(type: String = "public-key", id: String) {
        self.type = type
        self.id = id
    }
}

public struct PassgrantWebAuthnOptions: Sendable, Equatable, Codable {
    public let rpId: String
    public let challenge: String
    public let userVerification: String
    public let timeout: Int?
    public let allowCredentials: [PassgrantAllowedCredential]?

    public init(
        rpId: String,
        challenge: String,
        userVerification: String = "required",
        timeout: Int? = nil,
        allowCredentials: [PassgrantAllowedCredential]? = nil
    ) {
        self.rpId = rpId
        self.challenge = challenge
        self.userVerification = userVerification
        self.timeout = timeout
        self.allowCredentials = allowCredentials
    }
}

/// Pending approval metadata returned by `GET /approvals/:approvalId`.
public struct PassgrantApprovalRecord: Sendable, Equatable, Codable {
    public let approvalId: String
    public let rootMandateId: String
    public let mandateId: String
    public let rootMandateRevoked: Bool
    public let revokeChallenge: String
    public let agentName: String
    public let agentJkt: String
    public let verificationCode: String
    public let actionDigest: String
    public let method: String
    public let path: String
    public let scope: String
    public let summary: PassgrantActionSummary
    public let status: PassgrantApprovalStatus
    public let createdAt: Int64
    public let expiresAt: Int64
    public let decidedAt: Int64?
    public let webauthn: PassgrantWebAuthnOptions

    public init(
        approvalId: String,
        rootMandateId: String,
        mandateId: String,
        rootMandateRevoked: Bool,
        revokeChallenge: String,
        agentName: String,
        agentJkt: String,
        verificationCode: String,
        actionDigest: String,
        method: String,
        path: String,
        scope: String,
        summary: PassgrantActionSummary,
        status: PassgrantApprovalStatus,
        createdAt: Int64,
        expiresAt: Int64,
        decidedAt: Int64? = nil,
        webauthn: PassgrantWebAuthnOptions
    ) {
        self.approvalId = approvalId
        self.rootMandateId = rootMandateId
        self.mandateId = mandateId
        self.rootMandateRevoked = rootMandateRevoked
        self.revokeChallenge = revokeChallenge
        self.agentName = agentName
        self.agentJkt = agentJkt
        self.verificationCode = verificationCode
        self.actionDigest = actionDigest
        self.method = method
        self.path = path
        self.scope = scope
        self.summary = summary
        self.status = status
        self.createdAt = createdAt
        self.expiresAt = expiresAt
        self.decidedAt = decidedAt
        self.webauthn = webauthn
    }

    /// Validates all local cryptographic invariants on the approval record (fail-closed):
    /// 1. `webauthn.challenge == actionDigest`
    /// 2. `webauthn.userVerification == "required"`
    /// 3. `deriveVerificationCode(actionDigest) == verificationCode`
    /// 4. `computeRevokeChallenge(rootMandateId) == revokeChallenge`
    /// 5. If `expectedActionDigest` is supplied, matches `actionDigest` in constant time.
    public func verifyIntegrity(expectedActionDigest: String? = nil) throws {
        if webauthn.userVerification != "required" {
            throw PassgrantError.userVerificationRequired(received: webauthn.userVerification)
        }
        if !PassgrantDigest.constantTimeEqual(Data(webauthn.challenge.utf8), Data(actionDigest.utf8)) {
            throw PassgrantError.challengeMismatch(expected: actionDigest, actual: webauthn.challenge)
        }
        let derivedCode = PassgrantDigest.deriveVerificationCode(actionDigest: actionDigest)
        if derivedCode != verificationCode {
            throw PassgrantError.verificationCodeMismatch(expected: derivedCode, actual: verificationCode)
        }
        let derivedRevoke = PassgrantDigest.computeRevokeChallenge(mandateId: rootMandateId)
        if !PassgrantDigest.constantTimeEqual(Data(derivedRevoke.utf8), Data(revokeChallenge.utf8)) {
            throw PassgrantError.revokeChallengeMismatch(expected: derivedRevoke, actual: revokeChallenge)
        }
        if let expected = expectedActionDigest,
           !PassgrantDigest.constantTimeEqual(Data(expected.utf8), Data(actionDigest.utf8)) {
            throw PassgrantError.actionDigestMismatch(expected: expected, actual: actionDigest)
        }
    }
}

/// WebAuthn assertion payload submitted to `POST /approvals/:id/decide` and `POST /mandates/:id/revoke`.
public struct PassgrantAssertionPayload: Sendable, Equatable, Codable {
    public let credentialId: String
    public let clientDataJSON: String
    public let authenticatorData: String
    public let signature: String
    public let userHandle: String?

    public init(
        credentialId: String,
        clientDataJSON: String,
        authenticatorData: String,
        signature: String,
        userHandle: String? = nil
    ) {
        self.credentialId = credentialId
        self.clientDataJSON = clientDataJSON
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.userHandle = userHandle
    }
}

public struct PassgrantDecisionResponse: Sendable, Equatable, Codable {
    public let approvalId: String
    public let status: PassgrantApprovalStatus
    public let decidedAt: Int64?

    public init(approvalId: String, status: PassgrantApprovalStatus, decidedAt: Int64? = nil) {
        self.approvalId = approvalId
        self.status = status
        self.decidedAt = decidedAt
    }
}

public struct PassgrantRevokeResponse: Sendable, Equatable, Codable {
    public let mandateId: String
    public let revoked: Bool
    public let revokedAt: Int64
    public let reason: String

    public init(mandateId: String, revoked: Bool, revokedAt: Int64, reason: String) {
        self.mandateId = mandateId
        self.revoked = revoked
        self.revokedAt = revokedAt
        self.reason = reason
    }
}
