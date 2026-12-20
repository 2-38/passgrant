import Foundation
import Testing
@testable import PassgrantKit

// MARK: - Mock URLProtocol

private final class MockURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static nonisolated(unsafe) var handlers: [String: Handler] = [:]

    static func register(id: String, handler: @escaping Handler) {
        lock.lock()
        handlers[id] = handler
        lock.unlock()
    }

    static func unregister(id: String) {
        lock.lock()
        handlers.removeValue(forKey: id)
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        let id = request.value(forHTTPHeaderField: "X-Mock-Test-Id") ?? ""
        Self.lock.lock()
        let handler = Self.handlers[id]
        Self.lock.unlock()

        guard let handler else {
            client?.urlProtocol(self, didFailWithError: PassgrantError.invalidResponse)
            return
        }

        // URLSession moves httpBody into httpBodyStream in URLProtocol; materialize it for inspection.
        var normalizedRequest = request
        if normalizedRequest.httpBody == nil, let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            let bufferSize = 4096
            var buffer = [UInt8](repeating: 0, count: bufferSize)
            while stream.hasBytesAvailable {
                let read = stream.read(&buffer, maxLength: bufferSize)
                if read > 0 {
                    data.append(buffer, count: read)
                } else {
                    break
                }
            }
            stream.close()
            normalizedRequest.httpBody = data
        }

        do {
            let (response, data) = try handler(normalizedRequest)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

// MARK: - Mock Passkey Provider

private actor MockPasskeyProvider: PassgrantPasskeyProvider {
    private var _requests: [PassgrantPasskeyRequest] = []
    private let resultProvider: @Sendable (PassgrantPasskeyRequest) throws -> PassgrantAssertionPayload

    var requests: [PassgrantPasskeyRequest] {
        _requests
    }

    init(
        resultProvider: @escaping @Sendable (PassgrantPasskeyRequest) throws -> PassgrantAssertionPayload = { request in
            let clientData = "{\"type\":\"webauthn.get\",\"challenge\":\"\(request.challenge)\",\"origin\":\"https://\(request.rpId)\"}"
            return PassgrantAssertionPayload(
                credentialId: "cred_mock_001",
                clientDataJSON: PassgrantBase64URL.encode(Data(clientData.utf8)),
                authenticatorData: PassgrantBase64URL.encode(Data(repeating: 0x05, count: 37)),
                signature: PassgrantBase64URL.encode(Data(repeating: 0xAB, count: 64)),
                userHandle: PassgrantBase64URL.encode(Data("sub_opaque_alice_01".utf8))
            )
        }
    ) {
        self.resultProvider = resultProvider
    }

    func assert(request: PassgrantPasskeyRequest) async throws -> PassgrantAssertionPayload {
        _requests.append(request)
        return try resultProvider(request)
    }
}

private final class RequestCounter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func increment() { lock.withLock { value += 1 } }
    var count: Int { lock.withLock { value } }
}

// MARK: - Helpers

private func loadConformanceVectors() throws -> PassgrantJSONValue {
    let envPath = ProcessInfo.processInfo.environment["PASSGRANT_VECTORS_PATH"]
    let candidateURLs: [URL] = [
        envPath.map { URL(fileURLWithPath: $0) },
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // PassgrantKitTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // swift
            .deletingLastPathComponent() // sdks
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("conformance/vectors.json")
    ].compactMap { $0 }

    for url in candidateURLs where FileManager.default.fileExists(atPath: url.path) {
        let data = try Data(contentsOf: url)
        return try PassgrantJSONValue.parse(data: data)
    }
    throw PassgrantError.decodingError("conformance/vectors.json not found in \(candidateURLs.map(\.path))")
}

private func makeMockClient(
    testId: String,
    passkeyProvider: (any PassgrantPasskeyProvider)? = nil,
    handler: @escaping MockURLProtocol.Handler
) -> PassgrantApproverClient {
    MockURLProtocol.register(id: testId, handler: handler)
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [MockURLProtocol.self]
    let session = URLSession(configuration: config)
    return PassgrantApproverClient(
        baseURL: URL(string: "https://passgrant.example")!,
        session: session,
        passkeyProvider: passkeyProvider,
        defaultHeaders: ["X-Mock-Test-Id": testId]
    )
}

private func makeValidApprovalJSON(
    approvalId: String = "apr_test_001",
    status: PassgrantApprovalStatus = .pending,
    revoked: Bool = false,
    actionDigest: String = "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
    verificationCode: String = "KHPP-59FT",
    challengeOverride: String? = nil,
    userVerification: String = "required",
    revokeChallengeOverride: String? = nil
) throws -> Data {
    let rootMandateId = "mnd_root_001"
    let revokeChallenge = revokeChallengeOverride ?? PassgrantDigest.computeRevokeChallenge(mandateId: rootMandateId)
    let record = PassgrantApprovalRecord(
        approvalId: approvalId,
        rootMandateId: rootMandateId,
        mandateId: "sub_child_001",
        rootMandateRevoked: revoked,
        revokeChallenge: revokeChallenge,
        agentName: "nightly-release-bot",
        agentJkt: "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
        verificationCode: verificationCode,
        actionDigest: actionDigest,
        method: "POST",
        path: "/api/v1/deployments?dryRun=0",
        scope: "deployments:prod",
        summary: PassgrantActionSummary(
            title: "Deploy release v2.4.0 to production",
            description: "Production rollout requested via delegated mandate.",
            agentName: "nightly-release-bot",
            resource: "prod-cluster-tokyo",
            amount: "4,800 JPY",
            risk: .high,
            fields: [PassgrantActionSummaryField(label: "Release", value: "v2.4.0")]
        ),
        status: status,
        createdAt: 1766200000,
        expiresAt: 1766200300,
        webauthn: PassgrantWebAuthnOptions(
            rpId: "passgrant.example",
            challenge: challengeOverride ?? actionDigest,
            userVerification: userVerification,
            timeout: 300000,
            allowCredentials: [PassgrantAllowedCredential(type: "public-key", id: "cred_mock_001")]
        )
    )
    return try JSONEncoder().encode(record)
}

// MARK: - Conformance & Crypto Tests

@Suite("PassgrantKit Conformance and Crypto")
struct PassgrantCryptoTests {
    @Test("conformance/vectors.json JCS, mandate digest, bodyHash, actionDigest, verificationCode")
    func testConformanceVectors() throws {
        let root = try loadConformanceVectors()
        guard case .object(let rootObj) = root else {
            Issue.record("vectors.json root must be object")
            return
        }

        // 1. JCS vectors
        if case .array(let jcsCases) = rootObj["jcs"] {
            #expect(jcsCases.count == 3)
            for item in jcsCases {
                guard case .object(let entry) = item,
                      let input = entry["input"],
                      case .string(let expectedCanonical) = entry["canonical"] else {
                    Issue.record("Malformed JCS vector")
                    continue
                }
                let actual = try PassgrantJCS.canonicalize(input)
                #expect(actual == expectedCanonical)
            }
        } else {
            Issue.record("Missing jcs array in vectors.json")
        }

        // 2. Root mandate digest
        if case .object(let rootMandate) = rootObj["rootMandate"],
           let payload = rootMandate["payload"],
           case .string(let expectedCanonical) = rootMandate["canonicalJson"],
           case .string(let expectedDigest) = rootMandate["digest"] {
            #expect(try PassgrantJCS.canonicalize(payload) == expectedCanonical)
            #expect(try PassgrantDigest.computeMandateDigest(payload: payload) == expectedDigest)
        } else {
            Issue.record("Missing rootMandate vector")
        }

        // 3. DPoP bodyHash
        if case .object(let dpop) = rootObj["dpop"],
           case .string(let body) = dpop["body"],
           case .string(let expectedBodyHash) = dpop["bodyHash"] {
            #expect(PassgrantDigest.computeBodyHash(Data(body.utf8)) == expectedBodyHash)
        } else {
            Issue.record("Missing dpop vector")
        }

        // 4. Action digest & verification code
        if case .object(let action) = rootObj["action"],
           let inputValue = action["input"],
           case .string(let expectedDigest) = action["actionDigest"],
           case .string(let expectedCode) = action["verificationCode"] {
            let digestFromValue = try PassgrantDigest.computeActionDigest(jsonValue: inputValue)
            #expect(digestFromValue == expectedDigest)

            // Also verify via typed PassgrantActionDigestInput
            let encodedInput = try JSONEncoder().encode(inputValue)
            let typedInput = try JSONDecoder().decode(PassgrantActionDigestInput.self, from: encodedInput)
            let digestFromTyped = try PassgrantDigest.computeActionDigest(typedInput)
            #expect(digestFromTyped == expectedDigest)

            let vcode = PassgrantDigest.deriveVerificationCode(actionDigest: digestFromTyped)
            #expect(vcode == expectedCode)

            try PassgrantDigest.verifyActionDigest(input: typedInput, expectedDigest: expectedDigest)

            let tamperedDigest = "A" + String(expectedDigest.dropFirst())
            #expect(throws: PassgrantError.actionDigestMismatch(expected: tamperedDigest, actual: expectedDigest)) {
                try PassgrantDigest.verifyActionDigest(input: typedInput, expectedDigest: tamperedDigest)
            }
        } else {
            Issue.record("Missing action vector")
        }
    }

    @Test("Base64URL round-trip and strict validation")
    func testBase64URL() throws {
        let samples: [Data] = [
            Data(),
            Data([0x00]),
            Data([0xFB, 0xFF, 0xFE, 0x01, 0x02]),
            Data("passgrant:action:v1:hello".utf8)
        ]
        for sample in samples {
            let encoded = PassgrantBase64URL.encode(sample)
            #expect(!encoded.contains("+"))
            #expect(!encoded.contains("/"))
            #expect(!encoded.contains("="))
            let decoded = try PassgrantBase64URL.decode(encoded)
            #expect(decoded == sample)
        }

        #expect(throws: PassgrantError.self) {
            _ = try PassgrantBase64URL.decode("abc+def")
        }
        #expect(throws: PassgrantError.self) {
            _ = try PassgrantBase64URL.decode("abc=")
        }
        #expect(throws: PassgrantError.self) {
            _ = try PassgrantBase64URL.decode("a")
        }
    }
}

// MARK: - APNs Push Payload Tests

@Suite("PassgrantKit APNs Push Payload")
struct PassgrantPushPayloadTests {
    @Test("Parses valid APNs payload with approvalId, rpId, verificationCode, and actionDigest")
    func testValidAPNsPayload() throws {
        let userInfo: [AnyHashable: Any] = [
            "aps": [
                "alert": [
                    "title": "Passgrant Approval Required",
                    "body": "[KHPP-59FT] Deploy release v2.4.0 to production"
                ],
                "sound": "default",
                "interruption-level": "time-sensitive",
                "category": "PASSGRANT_STEP_UP"
            ],
            "passgrant": [
                "v": 1,
                "approvalId": "apr_test_001",
                "approvalUrl": "https://approve.passgrant.example/approve/apr_test_001",
                "rpId": "passgrant.example",
                "verificationCode": "KHPP-59FT",
                "actionDigest": "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
                "expiresAt": 1766200300
            ]
        ]

        let parsed = try PassgrantPushPayload.parse(userInfo: userInfo)
        #expect(parsed.version == 1)
        #expect(parsed.approvalId == "apr_test_001")
        #expect(parsed.rpId == "passgrant.example")
        #expect(parsed.verificationCode == "KHPP-59FT")
        #expect(parsed.actionDigest == "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk")
        #expect(parsed.approvalUrl?.absoluteString == "https://approve.passgrant.example/approve/apr_test_001")
        #expect(parsed.expiresAt == 1766200300)
        #expect(parsed.alertTitle == "Passgrant Approval Required")
        #expect(parsed.alertBody == "[KHPP-59FT] Deploy release v2.4.0 to production")
    }

    @Test("Rejects push payloads containing forbidden secrets, bad URLs, or mismatched verification codes")
    func testRejectsUnsafeAPNsPayloads() {
        for value: Any in ["bad", 1.5, true] {
            #expect(throws: PassgrantError.self) {
                try PassgrantPushPayload.parse(userInfo: [
                    "passgrant": ["v": 1, "approvalId": "apr_demo", "expiresAt": value] as [String: Any]
                ])
            }
        }
        // Forbidden secret key
        let withSecret: [AnyHashable: Any] = [
            "passgrant": [
                "v": 1,
                "approvalId": "apr_001",
                "approvalProof": "apf_should_never_be_in_push"
            ]
        ]
        #expect(throws: PassgrantError.self) {
            _ = try PassgrantPushPayload.parse(userInfo: withSecret)
        }

        // Insecure http URL for remote host
        let insecureUrl: [AnyHashable: Any] = [
            "passgrant": [
                "v": 1,
                "approvalId": "apr_001",
                "approvalUrl": "http://evil.example/approve/apr_001"
            ]
        ]
        #expect(throws: PassgrantError.self) {
            _ = try PassgrantPushPayload.parse(userInfo: insecureUrl)
        }

        // Mismatched verificationCode vs actionDigest
        let mismatchedCode: [AnyHashable: Any] = [
            "passgrant": [
                "v": 1,
                "approvalId": "apr_001",
                "verificationCode": "2222-2222",
                "actionDigest": "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
            ]
        ]
        #expect(throws: PassgrantError.verificationCodeMismatch(expected: "KHPP-59FT", actual: "2222-2222")) {
            _ = try PassgrantPushPayload.parse(userInfo: mismatchedCode)
        }

        // Unsupported version
        let badVersion: [AnyHashable: Any] = [
            "passgrant": [
                "v": 2,
                "approvalId": "apr_001"
            ]
        ]
        #expect(throws: PassgrantError.self) {
            _ = try PassgrantPushPayload.parse(userInfo: badVersion)
        }
    }
}

// MARK: - Approver Client & ViewModel Tests

@Suite("PassgrantApproverClient and Tamper Rejection")
struct PassgrantApproverClientTests {
    @Test("Notification opens only a matching, live approval without invoking a passkey")
    func testFetchApprovalFromPush() async throws {
        let fixture = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("push-example.json")
        let fields = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: fixture))
        let full = try PassgrantPushPayload.parse(userInfo: ["passgrant": fields])
        let minimal = try PassgrantPushPayload.parse(userInfo: [
            "passgrant": ["v": 1, "approvalId": full.approvalId] as [String: Any]
        ])
        let data = try makeValidApprovalJSON(approvalId: full.approvalId)
        let provider = MockPasskeyProvider()
        let counter = RequestCounter()
        let id = UUID().uuidString
        defer { MockURLProtocol.unregister(id: id) }
        let client = makeMockClient(testId: id, passkeyProvider: provider) { request in
            counter.increment()
            #expect(request.httpMethod == "GET")
            #expect(request.url?.absoluteString == "https://passgrant.example/approvals/apr_demo_001")
            return (HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
        }
        let expiry = try #require(full.expiresAt)
        for push in [minimal, full] {
            let record = try await client.fetchApprovalFromPush(push) { expiry - 1 }
            #expect(record.approvalId == full.approvalId)
        }
        let mismatches: [PassgrantPushPayload] = [
            .init(approvalId: full.approvalId, rpId: "PASSGRANT.example"),
            .init(approvalId: full.approvalId, verificationCode: "2222-2222"),
            .init(approvalId: full.approvalId, actionDigest: "AAAA"),
            .init(approvalId: full.approvalId, expiresAt: expiry + 1)
        ]
        for push in mismatches {
            await #expect(throws: PassgrantError.self) {
                try await client.fetchApprovalFromPush(push) { expiry - 1 }
            }
        }
        await #expect(throws: PassgrantError.self) {
            try await client.fetchApprovalFromPush(minimal) { expiry }
        }
        await #expect(throws: PassgrantError.self) {
            try await client.fetchApprovalFromPush(.init(approvalId: "..")) { expiry - 1 }
        }
        #expect(counter.count == 3 + mismatches.count)
        #expect(await provider.requests.isEmpty)
    }

    @Test("Notification rejects a different record, completed or revoked approval")
    func testUnavailableRecords() async throws {
        let push = PassgrantPushPayload(approvalId: "apr_test_001")
        for data in try [
            makeValidApprovalJSON(approvalId: "apr_other"),
            makeValidApprovalJSON(status: .approved),
            makeValidApprovalJSON(revoked: true),
            makeValidApprovalJSON(userVerification: "preferred")
        ] {
            let id = UUID().uuidString
            defer { MockURLProtocol.unregister(id: id) }
            let client = makeMockClient(testId: id) { request in
                (HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.self) {
                try await client.fetchApprovalFromPush(push) { 1766200299 }
            }
        }
    }

    @Test("Full fetch -> approve -> reject -> kill switch flow with MockURLProtocol and MockPasskeyProvider")
    func testFullApproverFlow() async throws {
        let testId = UUID().uuidString
        defer { MockURLProtocol.unregister(id: testId) }

        let mockPasskey = MockPasskeyProvider()
        let approvalData = try makeValidApprovalJSON()

        let client = makeMockClient(testId: testId, passkeyProvider: mockPasskey) { request in
            let url = request.url!
            let path = url.path
            if request.httpMethod == "GET" && path == "/approvals/apr_test_001" {
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, approvalData)
            }
            if request.httpMethod == "POST" && path == "/approvals/apr_test_001/decide" {
                let body = request.httpBody ?? Data()
                let json = try PassgrantJSONValue.parse(data: body)
                guard case .object(let obj) = json,
                      case .string(let decision) = obj["decision"],
                      case .object(let assertion) = obj["assertion"],
                      case .string(let credId) = assertion["credentialId"] else {
                    throw PassgrantError.decodingError("Invalid decide body")
                }
                #expect(credId == "cred_mock_001")
                let status = decision == "approve" ? "approved" : "rejected"
                let responseObj = PassgrantDecisionResponse(
                    approvalId: "apr_test_001",
                    status: PassgrantApprovalStatus(rawValue: status)!,
                    decidedAt: 1766200150
                )
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, try JSONEncoder().encode(responseObj))
            }
            if request.httpMethod == "POST" && path == "/mandates/mnd_root_001/revoke" {
                let body = request.httpBody ?? Data()
                let json = try PassgrantJSONValue.parse(data: body)
                guard case .object(let obj) = json,
                      case .string(let reason) = obj["reason"],
                      case .object(_) = obj["assertion"] else {
                    throw PassgrantError.decodingError("Invalid revoke body")
                }
                let responseObj = PassgrantRevokeResponse(
                    mandateId: "mnd_root_001",
                    revoked: true,
                    revokedAt: 1766200200,
                    reason: reason
                )
                let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (resp, try JSONEncoder().encode(responseObj))
            }
            let resp = HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (resp, Data("{\"error\":\"not_found\",\"message\":\"Unknown route\"}".utf8))
        }

        // 1. Fetch
        let record = try await client.fetchApproval(
            id: "apr_test_001",
            expectedActionDigest: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
        )
        #expect(record.verificationCode == "KHPP-59FT")
        #expect(record.summary.title == "Deploy release v2.4.0 to production")

        // 2. Approve
        let approveResp = try await client.approve(record: record)
        #expect(approveResp.status == .approved)
        let reqsAfterApprove = await mockPasskey.requests
        #expect(reqsAfterApprove.count == 1)
        #expect(reqsAfterApprove[0].challenge == record.actionDigest)
        #expect(reqsAfterApprove[0].userVerification == "required")
        #expect(reqsAfterApprove[0].rpId == "passgrant.example")

        // 3. Reject
        let rejectResp = try await client.reject(record: record)
        #expect(rejectResp.status == .rejected)
        let reqsAfterReject = await mockPasskey.requests
        #expect(reqsAfterReject.count == 2)

        // 4. Kill Switch
        let revokeResp = try await client.revokeRootMandate(
            rootMandateId: record.rootMandateId,
            rpId: record.webauthn.rpId,
            allowCredentials: record.webauthn.allowCredentials ?? [],
            reason: "kill_switch_test"
        )
        #expect(revokeResp.revoked == true)
        #expect(revokeResp.mandateId == "mnd_root_001")
        let reqsAfterRevoke = await mockPasskey.requests
        #expect(reqsAfterRevoke.count == 3)
        #expect(reqsAfterRevoke[2].challenge == PassgrantDigest.computeRevokeChallenge(mandateId: "mnd_root_001"))
        #expect(reqsAfterRevoke[2].userVerification == "required")
    }

    @Test("Rejects tampered actionDigest, challenge mismatch, UV downgrade, and bad verificationCode")
    func testRejectsTampering() async throws {
        // 1. expectedActionDigest mismatch
        do {
            let testId = UUID().uuidString
            defer { MockURLProtocol.unregister(id: testId) }
            let data = try makeValidApprovalJSON()
            let client = makeMockClient(testId: testId) { req in
                (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.actionDigestMismatch(
                expected: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                actual: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk"
            )) {
                _ = try await client.fetchApproval(
                    id: "apr_test_001",
                    expectedActionDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                )
            }
        }

        // 2. webauthn.challenge != actionDigest
        do {
            let testId = UUID().uuidString
            defer { MockURLProtocol.unregister(id: testId) }
            let data = try makeValidApprovalJSON(challengeOverride: "tampered_challenge_value")
            let client = makeMockClient(testId: testId) { req in
                (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.challengeMismatch(
                expected: "6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk",
                actual: "tampered_challenge_value"
            )) {
                _ = try await client.fetchApproval(id: "apr_test_001")
            }
        }

        // 3. UV downgrade
        do {
            let testId = UUID().uuidString
            defer { MockURLProtocol.unregister(id: testId) }
            let data = try makeValidApprovalJSON(userVerification: "preferred")
            let client = makeMockClient(testId: testId) { req in
                (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.userVerificationRequired(received: "preferred")) {
                _ = try await client.fetchApproval(id: "apr_test_001")
            }
        }

        // 4. verificationCode mismatch
        do {
            let testId = UUID().uuidString
            defer { MockURLProtocol.unregister(id: testId) }
            let data = try makeValidApprovalJSON(verificationCode: "2222-2222")
            let client = makeMockClient(testId: testId) { req in
                (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.verificationCodeMismatch(expected: "KHPP-59FT", actual: "2222-2222")) {
                _ = try await client.fetchApproval(id: "apr_test_001")
            }
        }

        // 5. revokeChallenge mismatch
        do {
            let testId = UUID().uuidString
            defer { MockURLProtocol.unregister(id: testId) }
            let data = try makeValidApprovalJSON(revokeChallengeOverride: "tampered_revoke")
            let client = makeMockClient(testId: testId) { req in
                (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, data)
            }
            await #expect(throws: PassgrantError.self) {
                _ = try await client.fetchApproval(id: "apr_test_001")
            }
        }
    }

    @Test("Maps HTTP error payloads cleanly")
    func testHTTPErrorMapping() async throws {
        let testId = UUID().uuidString
        defer { MockURLProtocol.unregister(id: testId) }
        let client = makeMockClient(testId: testId) { req in
            let body = Data("{\"error\":\"approval_not_found\",\"message\":\"Approval request not found\"}".utf8)
            return (HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!, body)
        }

        await #expect(throws: PassgrantError.httpError(
            statusCode: 404,
            code: "approval_not_found",
            message: "Approval request not found"
        )) {
            _ = try await client.fetchApproval(id: "apr_missing")
        }
    }

    @Test("PassgrantApprovalViewModel drives load and approve transitions")
    @MainActor
    func testViewModelFlow() async throws {
        let testId = UUID().uuidString
        defer { MockURLProtocol.unregister(id: testId) }

        let approvalData = try makeValidApprovalJSON()
        let decideData = try JSONEncoder().encode(
            PassgrantDecisionResponse(approvalId: "apr_test_001", status: .approved, decidedAt: 1766200150)
        )
        let client = makeMockClient(testId: testId, passkeyProvider: MockPasskeyProvider()) { req in
            if req.httpMethod == "GET" {
                return (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, approvalData)
            }
            return (HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!, decideData)
        }

        let vm = PassgrantApprovalViewModel(client: client, approvalId: "apr_test_001")
        await vm.load()
        #expect(vm.record?.verificationCode == "KHPP-59FT")
        #expect(vm.errorMessage == nil)

        await vm.approve()
        if case .approved(let resp) = vm.outcome {
            #expect(resp.status == .approved)
        } else {
            Issue.record("Expected approved outcome, got \(String(describing: vm.outcome))")
        }
    }
}
