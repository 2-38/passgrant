import Foundation
import PassgrantKit

// In an app, pass the APNs userInfo and a client configured by the app.
func loadForDisplay(
    _ userInfo: [AnyHashable: Any], client: PassgrantApproverClient
) async throws -> PassgrantApprovalRecord {
    let push = try PassgrantPushPayload.parse(userInfo: userInfo)
    return try await client.fetchApprovalFromPush(push)
}

// Exercise the public API offline. Only a mock GET is allowed.
final class LocalAPI: URLProtocol, @unchecked Sendable {
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        precondition(request.httpMethod == "GET")
        precondition(request.url?.absoluteString == "https://api.example/approvals/apr_demo")
        let response = HTTPURLResponse(url: request.url!, statusCode: 410, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }
}

let config = URLSessionConfiguration.ephemeral
config.protocolClasses = [LocalAPI.self]
let client = PassgrantApproverClient(
    baseURL: URL(string: "https://api.example")!,
    session: URLSession(configuration: config)
)
do {
    _ = try await loadForDisplay(["passgrant": ["v": "1", "approvalId": "apr_demo"]], client: client)
    fatalError("Expected the unavailable record to be rejected")
} catch PassgrantError.httpError(let status, _, _) where status == 410 {
    print("Approval unavailable. No action taken.")
}
