import Foundation

/// Parameters passed to a native Passkey authenticator.
public struct PassgrantPasskeyRequest: Sendable, Equatable {
    public let rpId: String
    /// Base64URL-encoded challenge (`actionDigest` for Step-Up approvals or `revokeChallenge` for Kill Switch).
    public let challenge: String
    /// Always `"required"` (`UV=1`).
    public let userVerification: String
    public let allowCredentials: [PassgrantAllowedCredential]
    public let timeoutMs: Int?

    public init(
        rpId: String,
        challenge: String,
        userVerification: String = "required",
        allowCredentials: [PassgrantAllowedCredential] = [],
        timeoutMs: Int? = nil
    ) {
        self.rpId = rpId
        self.challenge = challenge
        self.userVerification = userVerification
        self.allowCredentials = allowCredentials
        self.timeoutMs = timeoutMs
    }
}

/// Protocol abstracting OS Passkey assertion prompts so applications can use
/// `ASAuthorizationPasskeyProvider` in production and mock providers in unit tests.
public protocol PassgrantPasskeyProvider: Sendable {
    func assert(request: PassgrantPasskeyRequest) async throws -> PassgrantAssertionPayload
}

#if canImport(AuthenticationServices)
import AuthenticationServices

#if canImport(UIKit)
import UIKit
public typealias PassgrantPresentationAnchor = UIWindow
#elseif canImport(AppKit)
import AppKit
public typealias PassgrantPresentationAnchor = NSWindow
#endif

/// Production Apple `AuthenticationServices` Passkey provider for iOS 16+ and macOS 13+.
///
/// Uses `ASAuthorizationPlatformPublicKeyCredentialProvider` with:
/// - `challenge = PassgrantBase64URL.decode(request.challenge)`
/// - `userVerificationPreference = .required` (`UV=1`)
/// - `allowedCredentials` mapped from `request.allowCredentials`
@available(iOS 16.0, macOS 13.0, *)
public final class ASAuthorizationPasskeyProvider: PassgrantPasskeyProvider, @unchecked Sendable {
    public typealias AnchorProvider = @MainActor () -> PassgrantPresentationAnchor

    private let anchorProvider: AnchorProvider

    public init(anchorProvider: @escaping AnchorProvider) {
        self.anchorProvider = anchorProvider
    }

    public func assert(request: PassgrantPasskeyRequest) async throws -> PassgrantAssertionPayload {
        guard request.userVerification == "required" else {
            throw PassgrantError.userVerificationRequired(received: request.userVerification)
        }
        let challengeBytes = try PassgrantBase64URL.decode(request.challenge)
        let allowedDescriptors: [ASAuthorizationPlatformPublicKeyCredentialDescriptor] =
            try request.allowCredentials.map { cred in
                let idBytes = try PassgrantBase64URL.decode(cred.id)
                return ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: idBytes)
            }

        return try await performAuthorization(
            rpId: request.rpId,
            challengeBytes: challengeBytes,
            allowedCredentials: allowedDescriptors
        )
    }

    @MainActor
    private func performAuthorization(
        rpId: String,
        challengeBytes: Data,
        allowedCredentials: [ASAuthorizationPlatformPublicKeyCredentialDescriptor]
    ) async throws -> PassgrantAssertionPayload {
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let assertionRequest = provider.createCredentialAssertionRequest(challenge: challengeBytes)
        assertionRequest.userVerificationPreference = .required
        if !allowedCredentials.isEmpty {
            assertionRequest.allowedCredentials = allowedCredentials
        }

        let anchor = anchorProvider()

        return try await withCheckedThrowingContinuation { continuation in
            let delegate = AuthorizationDelegate(anchor: anchor, continuation: continuation)
            let controller = ASAuthorizationController(authorizationRequests: [assertionRequest])
            controller.delegate = delegate
            controller.presentationContextProvider = delegate
            delegate.retainController(controller)
            controller.performRequests()
        }
    }
}

@available(iOS 16.0, macOS 13.0, *)
@MainActor
private final class AuthorizationDelegate: NSObject,
    ASAuthorizationControllerDelegate,
    ASAuthorizationControllerPresentationContextProviding {

    private let anchor: PassgrantPresentationAnchor
    private var continuation: CheckedContinuation<PassgrantAssertionPayload, Error>?
    private var retainedController: ASAuthorizationController?
    private var selfRetain: AuthorizationDelegate?

    init(
        anchor: PassgrantPresentationAnchor,
        continuation: CheckedContinuation<PassgrantAssertionPayload, Error>
    ) {
        self.anchor = anchor
        self.continuation = continuation
        super.init()
        self.selfRetain = self
    }

    func retainController(_ controller: ASAuthorizationController) {
        self.retainedController = controller
    }

    private func finish(with result: Result<PassgrantAssertionPayload, Error>) {
        guard let cont = continuation else { return }
        continuation = nil
        retainedController = nil
        selfRetain = nil
        switch result {
        case .success(let payload):
            cont.resume(returning: payload)
        case .failure(let error):
            cont.resume(throwing: error)
        }
    }

    func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        anchor
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        guard let credential = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion else {
            finish(with: .failure(PassgrantError.passkeyFailed("Unexpected credential type")))
            return
        }

        let userHandle: String? = credential.userID.flatMap { data in
            data.isEmpty ? nil : PassgrantBase64URL.encode(data)
        }

        let payload = PassgrantAssertionPayload(
            credentialId: PassgrantBase64URL.encode(credential.credentialID),
            clientDataJSON: PassgrantBase64URL.encode(credential.rawClientDataJSON),
            authenticatorData: PassgrantBase64URL.encode(credential.rawAuthenticatorData),
            signature: PassgrantBase64URL.encode(credential.signature),
            userHandle: userHandle
        )
        finish(with: .success(payload))
    }

    func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        let nsError = error as NSError
        if nsError.domain == ASAuthorizationError.errorDomain,
           nsError.code == ASAuthorizationError.canceled.rawValue {
            finish(with: .failure(PassgrantError.passkeyCancelled))
        } else {
            finish(with: .failure(PassgrantError.passkeyFailed(error.localizedDescription)))
        }
    }
}
#endif
