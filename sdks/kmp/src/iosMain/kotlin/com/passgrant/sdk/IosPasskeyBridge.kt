package com.passgrant.sdk

import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

/**
 * Callback interface invoked from Swift (`PassgrantKit` / `ASAuthorizationController`)
 * when an iOS Passkey assertion finishes.
 */
interface IosPasskeyAssertionCallback {
    fun onSuccess(assertion: WebAuthnAssertionPayload)
    fun onCancelled()
    fun onFailure(message: String)
}

/**
 * Swift-implemented bridge connecting `passgrant-kmp` `iosMain` to Apple `AuthenticationServices`
 * (`ASAuthorizationPlatformPublicKeyCredentialProvider` with `userVerificationPreference = .required`).
 */
interface IosPasskeyBridge {
    fun requestAssertion(
        rpId: String,
        challengeBase64Url: String,
        allowCredentialIds: List<String>,
        callback: IosPasskeyAssertionCallback
    )
}

/**
 * [PasskeyAuthenticator] adapter delegating iOS Passkey prompts to [IosPasskeyBridge].
 */
class IosPasskeyAuthenticator(
    private val bridge: IosPasskeyBridge
) : PasskeyAuthenticator {
    override suspend fun assert(request: PasskeyRequest): WebAuthnAssertionPayload {
        if (request.userVerification != "required") {
            throw PassgrantError.UserVerificationRequired(request.userVerification)
        }
        Base64Url.decode(request.challenge)
        return suspendCoroutine { continuation ->
            bridge.requestAssertion(
                rpId = request.rpId,
                challengeBase64Url = request.challenge,
                allowCredentialIds = request.allowCredentials.map { it.id },
                callback = object : IosPasskeyAssertionCallback {
                    override fun onSuccess(assertion: WebAuthnAssertionPayload) {
                        continuation.resume(assertion)
                    }

                    override fun onCancelled() {
                        continuation.resumeWithException(PassgrantError.PasskeyCancelled())
                    }

                    override fun onFailure(message: String) {
                        continuation.resumeWithException(PassgrantError.PasskeyFailed(message))
                    }
                }
            )
        }
    }
}
