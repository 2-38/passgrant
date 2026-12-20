package com.passgrant.sdk

/**
 * Builds `requestJson` for Android `androidx.credentials.GetPublicKeyCredentialOption`
 * enforcing `challenge = actionDigest` (or `revokeChallenge`) and `userVerification = "required"` (`UV=1`).
 */
object CredentialManagerRequestBuilder {
    fun buildRequestJson(request: PasskeyRequest): String {
        if (request.userVerification != "required") {
            throw PassgrantError.UserVerificationRequired(request.userVerification)
        }
        if (request.rpId.isBlank()) {
            throw PassgrantError.PasskeyFailed("rpId must not be blank")
        }
        // Validate strict base64url challenge encoding before passing to CredentialManager.
        Base64Url.decode(request.challenge)

        val map = LinkedHashMap<String, JsonValue>()
        map["challenge"] = JsonValue.Str(request.challenge)
        map["rpId"] = JsonValue.Str(request.rpId)
        map["userVerification"] = JsonValue.Str("required")
        request.timeoutMs?.let { map["timeout"] = JsonValue.Integer(it.toLong()) }
        if (request.allowCredentials.isNotEmpty()) {
            map["allowCredentials"] = JsonValue.Arr(
                request.allowCredentials.map { cred ->
                    Base64Url.decode(cred.id)
                    cred.toJsonValue()
                }
            )
        }
        return CanonicalJson.canonicalize(JsonValue.Obj(map))
    }

    fun buildForApproval(record: ApprovalRecord): String {
        record.verifyIntegrity()
        return buildRequestJson(
            PasskeyRequest(
                rpId = record.webauthn.rpId,
                challenge = record.actionDigest,
                userVerification = "required",
                allowCredentials = record.webauthn.allowCredentials,
                timeoutMs = record.webauthn.timeout
            )
        )
    }

    fun buildForRevoke(
        rootMandateId: String,
        rpId: String,
        allowCredentials: List<AllowedCredential> = emptyList()
    ): String {
        return buildRequestJson(
            PasskeyRequest(
                rpId = rpId,
                challenge = PassgrantDigest.computeRevokeChallenge(rootMandateId),
                userVerification = "required",
                allowCredentials = allowCredentials
            )
        )
    }
}

/**
 * Parses Android `PublicKeyCredential.authenticationResponseJson` returned by
 * `androidx.credentials.CredentialManager` into Passgrant's [WebAuthnAssertionPayload].
 */
object CredentialManagerResponseParser {
    fun parseAuthenticationResponseJson(authenticationResponseJson: String): WebAuthnAssertionPayload {
        val root = CanonicalJson.parse(authenticationResponseJson).asObject().fields
        val credentialId = root.optionalString("id")
            ?: root.optionalString("rawId")
            ?: throw PassgrantError.SerializationError("Missing 'id' or 'rawId' in CredentialManager response")

        val response = root["response"]?.asObject()?.fields
            ?: throw PassgrantError.SerializationError("Missing 'response' object in CredentialManager response")

        val clientDataJSON = response.requireString("clientDataJSON")
        val authenticatorData = response.requireString("authenticatorData")
        val signature = response.requireString("signature")
        val userHandle = response.optionalString("userHandle")?.takeIf { it.isNotEmpty() }

        // Validate base64url encoding of all binary WebAuthn fields.
        Base64Url.decode(credentialId)
        Base64Url.decode(clientDataJSON)
        Base64Url.decode(authenticatorData)
        Base64Url.decode(signature)
        if (userHandle != null) Base64Url.decode(userHandle)

        return WebAuthnAssertionPayload(
            credentialId = credentialId,
            clientDataJSON = clientDataJSON,
            authenticatorData = authenticatorData,
            signature = signature,
            userHandle = userHandle
        )
    }
}

/**
 * Functional adapter implemented by Android app code calling:
 * ```kotlin
 * val option = GetPublicKeyCredentialOption(requestJson)
 * val result = credentialManager.getCredential(activity, GetCredentialRequest(listOf(option)))
 * (result.credential as PublicKeyCredential).authenticationResponseJson
 * ```
 */
fun interface AndroidCredentialManagerExecutor {
    suspend fun getPublicKeyCredentialJson(requestJson: String): String
}

/**
 * [PasskeyAuthenticator] implementation connecting `PassgrantApproverClient` to Android `CredentialManager`.
 */
class CredentialManagerPasskeyAuthenticator(
    private val executor: AndroidCredentialManagerExecutor
) : PasskeyAuthenticator {
    override suspend fun assert(request: PasskeyRequest): WebAuthnAssertionPayload {
        val requestJson = CredentialManagerRequestBuilder.buildRequestJson(request)
        val responseJson = executor.getPublicKeyCredentialJson(requestJson)
        return CredentialManagerResponseParser.parseAuthenticationResponseJson(responseJson)
    }
}
