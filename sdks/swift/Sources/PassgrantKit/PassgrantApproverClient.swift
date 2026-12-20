import Foundation

/// HTTP/JSON client implementing the Passgrant v0.1 Native Approver SDK contract (`docs/native-approver-sdk.md`).
public final class PassgrantApproverClient: Sendable {
    public let baseURL: URL
    private let session: URLSession
    private let passkeyProvider: (any PassgrantPasskeyProvider)?
    private let defaultHeaders: [String: String]

    public init(
        baseURL: URL,
        session: URLSession = .shared,
        passkeyProvider: (any PassgrantPasskeyProvider)? = nil,
        defaultHeaders: [String: String] = [:]
    ) {
        self.baseURL = baseURL
        self.session = session
        self.passkeyProvider = passkeyProvider
        self.defaultHeaders = defaultHeaders
    }

    /// Loads a pending record for display only. The clock returns Unix seconds.
    public func fetchApprovalFromPush(
        _ push: PassgrantPushPayload,
        nowSeconds: () -> Int64 = { Int64(Date().timeIntervalSince1970) }
    ) async throws -> PassgrantApprovalRecord {
        guard push.version == 1, push.approvalId.wholeMatch(of: /[A-Za-z0-9_-]+/) != nil else {
            throw PassgrantError.invalidPushPayload("Invalid push version or approval ID")
        }
        let record = try await fetchApproval(
            id: push.approvalId, expectedActionDigest: push.actionDigest, delegate: RejectRedirects()
        )
        guard record.approvalId == push.approvalId,
              push.rpId.map({ $0.utf8.elementsEqual(record.webauthn.rpId.utf8) }) ?? true,
              push.verificationCode.map({ $0 == record.verificationCode }) ?? true,
              push.expiresAt.map({ $0 == record.expiresAt }) ?? true else {
            throw PassgrantError.invalidPushPayload("Notification does not match approval")
        }
        guard record.status == .pending, !record.rootMandateRevoked,
              record.expiresAt <= 9_007_199_254_740_991, record.expiresAt > nowSeconds() else {
            throw PassgrantError.invalidPushPayload("Approval is unavailable")
        }
        return record
    }

    private final class RejectRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
            completionHandler: @escaping @Sendable (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }
    }

    /// Fetches `GET /approvals/:id` and verifies all local cryptographic invariants
    /// (`webauthn.challenge == actionDigest`, `UV == "required"`, `verificationCode`, `revokeChallenge`,
    /// and optional `expectedActionDigest`).
    public func fetchApproval(
        id: String,
        expectedActionDigest: String? = nil
    ) async throws -> PassgrantApprovalRecord {
        try await fetchApproval(id: id, expectedActionDigest: expectedActionDigest, delegate: nil)
    }

    private func fetchApproval(
        id: String, expectedActionDigest: String?, delegate: (any URLSessionTaskDelegate)?
    ) async throws -> PassgrantApprovalRecord {
        let url = try endpointURL(pathComponents: ["approvals", id])
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        applyDefaultHeaders(to: &request)

        let (data, response) = try await session.data(for: request, delegate: delegate)
        try validateHTTPResponse(response, data: data)

        let record: PassgrantApprovalRecord
        do {
            record = try JSONDecoder().decode(PassgrantApprovalRecord.self, from: data)
        } catch {
            throw PassgrantError.decodingError(error.localizedDescription)
        }

        try record.verifyIntegrity(expectedActionDigest: expectedActionDigest)
        return record
    }

    /// Submits a signed WebAuthn assertion to `POST /approvals/:id/decide`.
    public func submitDecision(
        id: String,
        decision: PassgrantDecision,
        assertion: PassgrantAssertionPayload
    ) async throws -> PassgrantDecisionResponse {
        struct DecideBody: Encodable {
            let decision: PassgrantDecision
            let assertion: PassgrantAssertionPayload
        }

        let url = try endpointURL(pathComponents: ["approvals", id, "decide"])
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        applyDefaultHeaders(to: &request)
        request.httpBody = try JSONEncoder().encode(DecideBody(decision: decision, assertion: assertion))

        let (data, response) = try await session.data(for: request)
        try validateHTTPResponse(response, data: data)

        do {
            return try JSONDecoder().decode(PassgrantDecisionResponse.self, from: data)
        } catch {
            throw PassgrantError.decodingError(error.localizedDescription)
        }
    }

    /// Verifies record integrity, prompts the configured `PassgrantPasskeyProvider` with
    /// `challenge = record.actionDigest` and `userVerification = "required"`, and submits the decision.
    public func decide(
        record: PassgrantApprovalRecord,
        decision: PassgrantDecision,
        expectedActionDigest: String? = nil
    ) async throws -> PassgrantDecisionResponse {
        try record.verifyIntegrity(expectedActionDigest: expectedActionDigest)
        guard let provider = passkeyProvider else {
            throw PassgrantError.passkeyProviderUnavailable
        }
        let passkeyRequest = PassgrantPasskeyRequest(
            rpId: record.webauthn.rpId,
            challenge: record.actionDigest,
            userVerification: "required",
            allowCredentials: record.webauthn.allowCredentials ?? [],
            timeoutMs: record.webauthn.timeout
        )
        let assertion = try await provider.assert(request: passkeyRequest)
        return try await submitDecision(id: record.approvalId, decision: decision, assertion: assertion)
    }

    /// Convenience helper to approve a pending step-up record with a native Passkey assertion.
    public func approve(
        record: PassgrantApprovalRecord,
        expectedActionDigest: String? = nil
    ) async throws -> PassgrantDecisionResponse {
        try await decide(record: record, decision: .approve, expectedActionDigest: expectedActionDigest)
    }

    /// Convenience helper to reject a pending step-up record with a native Passkey assertion.
    public func reject(
        record: PassgrantApprovalRecord,
        expectedActionDigest: String? = nil
    ) async throws -> PassgrantDecisionResponse {
        try await decide(record: record, decision: .reject, expectedActionDigest: expectedActionDigest)
    }

    /// Triggers the O(1) Root Mandate Kill Switch via `POST /mandates/:rootMandateId/revoke`.
    ///
    /// If `assertion` is omitted, prompts the configured `PassgrantPasskeyProvider` using
    /// `challenge = PassgrantDigest.computeRevokeChallenge(mandateId: rootMandateId)` and `rpId`.
    public func revokeRootMandate(
        rootMandateId: String,
        rpId: String? = nil,
        allowCredentials: [PassgrantAllowedCredential] = [],
        reason: String = "kill_switch_from_native_app",
        assertion: PassgrantAssertionPayload? = nil
    ) async throws -> PassgrantRevokeResponse {
        let resolvedAssertion: PassgrantAssertionPayload
        if let provided = assertion {
            resolvedAssertion = provided
        } else {
            guard let provider = passkeyProvider else {
                throw PassgrantError.passkeyProviderUnavailable
            }
            let effectiveRpId = rpId ?? baseURL.host ?? ""
            guard !effectiveRpId.isEmpty else {
                throw PassgrantError.passkeyFailed("rpId is required to request a revoke Passkey assertion")
            }
            let revokeChallenge = PassgrantDigest.computeRevokeChallenge(mandateId: rootMandateId)
            let passkeyRequest = PassgrantPasskeyRequest(
                rpId: effectiveRpId,
                challenge: revokeChallenge,
                userVerification: "required",
                allowCredentials: allowCredentials
            )
            resolvedAssertion = try await provider.assert(request: passkeyRequest)
        }

        struct RevokeBody: Encodable {
            let reason: String
            let assertion: PassgrantAssertionPayload
        }

        let url = try endpointURL(pathComponents: ["mandates", rootMandateId, "revoke"])
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        applyDefaultHeaders(to: &request)
        request.httpBody = try JSONEncoder().encode(RevokeBody(reason: reason, assertion: resolvedAssertion))

        let (data, response) = try await session.data(for: request)
        try validateHTTPResponse(response, data: data)

        do {
            return try JSONDecoder().decode(PassgrantRevokeResponse.self, from: data)
        } catch {
            throw PassgrantError.decodingError(error.localizedDescription)
        }
    }

    private func endpointURL(pathComponents: [String]) throws -> URL {
        var url = baseURL
        for component in pathComponents {
            guard !component.isEmpty else {
                throw PassgrantError.invalidURL("Empty path component")
            }
            url.appendPathComponent(component, isDirectory: false)
        }
        return url
    }

    private func applyDefaultHeaders(to request: inout URLRequest) {
        for (name, value) in defaultHeaders {
            request.setValue(value, forHTTPHeaderField: name)
        }
    }

    private func validateHTTPResponse(_ response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw PassgrantError.invalidResponse
        }
        guard (200...299).contains(http.statusCode) else {
            struct ServerErrorBody: Decodable {
                let error: String?
                let message: String?
            }
            let parsed = try? JSONDecoder().decode(ServerErrorBody.self, from: data)
            throw PassgrantError.httpError(
                statusCode: http.statusCode,
                code: parsed?.error,
                message: parsed?.message
            )
        }
    }
}
