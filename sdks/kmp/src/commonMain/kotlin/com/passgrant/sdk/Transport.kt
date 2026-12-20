package com.passgrant.sdk

data class HttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: String? = null
)

data class HttpResponse(
    val statusCode: Int,
    val body: String,
    val headers: Map<String, String> = emptyMap()
)

/**
 * Platform-agnostic HTTP transport abstraction for `PassgrantApproverClient`.
 */
interface HttpTransport {
    suspend fun send(request: HttpRequest): HttpResponse
}

/**
 * Parameters passed to a native Passkey authenticator (`CredentialManager` / `ASAuthorization`).
 */
data class PasskeyRequest(
    val rpId: String,
    val challenge: String,
    val userVerification: String = "required",
    val allowCredentials: List<AllowedCredential> = emptyList(),
    val timeoutMs: Int? = null
)

/**
 * Platform-agnostic OS Passkey authenticator contract.
 */
interface PasskeyAuthenticator {
    suspend fun assert(request: PasskeyRequest): WebAuthnAssertionPayload
}
