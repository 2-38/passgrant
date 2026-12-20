package com.passgrant.sdk

/**
 * Multiplatform HTTP/JSON client implementing the Passgrant v0.1 Native Approver SDK contract.
 */
class PassgrantApproverClient(
    baseUrl: String,
    private val httpTransport: HttpTransport,
    private val passkeyAuthenticator: PasskeyAuthenticator? = null,
    private val defaultHeaders: Map<String, String> = emptyMap()
) {
    val baseUrl: String = baseUrl.trimEnd('/')

    /** Loads a pending record for display only. The clock returns Unix seconds. */
    @OptIn(kotlin.time.ExperimentalTime::class)
    suspend fun fetchApprovalFromPush(
        push: PushNotificationPayload,
        nowSeconds: () -> Long = { kotlin.time.Clock.System.now().epochSeconds }
    ): ApprovalRecord {
        if (push.version != 1 || !Regex("[A-Za-z0-9_-]+").matches(push.approvalId)) {
            throw PassgrantError.InvalidPushPayload("Invalid push version or approval ID")
        }
        val record = fetchApproval(push.approvalId, expectedActionDigest = push.actionDigest)
        if (record.approvalId != push.approvalId ||
            (push.rpId != null && push.rpId != record.webauthn.rpId) ||
            (push.verificationCode != null && push.verificationCode != record.verificationCode) ||
            (push.expiresAt != null && push.expiresAt != record.expiresAt)
        ) {
            throw PassgrantError.InvalidPushPayload("Notification does not match approval")
        }
        if (record.status != ApprovalStatus.PENDING || record.rootMandateRevoked ||
            record.expiresAt > 9_007_199_254_740_991L || record.expiresAt <= nowSeconds()
        ) {
            throw PassgrantError.InvalidPushPayload("Approval is unavailable")
        }
        return record
    }

    /**
     * Fetches `GET /approvals/:approvalId` and verifies all local cryptographic invariants
     * (`webauthn.challenge == actionDigest`, `UV == "required"`, `verificationCode`,
     * `revokeChallenge`, and optional `expectedActionDigest`).
     */
    suspend fun fetchApproval(
        approvalId: String,
        expectedActionDigest: String? = null
    ): ApprovalRecord {
        val url = "$baseUrl/approvals/${encodePathSegment(approvalId)}"
        val response = httpTransport.send(
            HttpRequest(
                method = "GET",
                url = url,
                headers = defaultHeaders + mapOf(
                    "Accept" to "application/json",
                    "Cache-Control" to "no-store"
                )
            )
        )
        ensureSuccess(response)
        val record = ApprovalRecord.fromJson(response.body)
        record.verifyIntegrity(expectedActionDigest = expectedActionDigest)
        return record
    }

    /**
     * Submits a signed WebAuthn assertion to `POST /approvals/:approvalId/decide`.
     */
    suspend fun submitDecision(
        approvalId: String,
        decision: Decision,
        assertion: WebAuthnAssertionPayload
    ): DecisionResult {
        val url = "$baseUrl/approvals/${encodePathSegment(approvalId)}/decide"
        val payload = JsonValue.Obj(
            linkedMapOf(
                "decision" to JsonValue.Str(decision.wireValue),
                "assertion" to assertion.toJsonValue()
            )
        )
        val response = httpTransport.send(
            HttpRequest(
                method = "POST",
                url = url,
                headers = defaultHeaders + mapOf(
                    "Content-Type" to "application/json; charset=utf-8",
                    "Accept" to "application/json"
                ),
                body = CanonicalJson.canonicalize(payload)
            )
        )
        ensureSuccess(response)
        return DecisionResult.fromJson(response.body)
    }

    /**
     * Validates record integrity, prompts the configured [PasskeyAuthenticator] with
     * `challenge = record.actionDigest` and `userVerification = "required"`, and submits approval.
     */
    suspend fun approve(
        record: ApprovalRecord,
        expectedActionDigest: String? = null
    ): DecisionResult = decide(record, Decision.APPROVE, expectedActionDigest)

    /**
     * Validates record integrity, prompts the configured [PasskeyAuthenticator] with
     * `challenge = record.actionDigest` and `userVerification = "required"`, and submits rejection.
     */
    suspend fun reject(
        record: ApprovalRecord,
        expectedActionDigest: String? = null
    ): DecisionResult = decide(record, Decision.REJECT, expectedActionDigest)

    private suspend fun decide(
        record: ApprovalRecord,
        decision: Decision,
        expectedActionDigest: String?
    ): DecisionResult {
        record.verifyIntegrity(expectedActionDigest = expectedActionDigest)
        val authenticator = passkeyAuthenticator
            ?: throw PassgrantError.PasskeyUnavailable()
        val assertion = authenticator.assert(
            PasskeyRequest(
                rpId = record.webauthn.rpId,
                challenge = record.actionDigest,
                userVerification = "required",
                allowCredentials = record.webauthn.allowCredentials,
                timeoutMs = record.webauthn.timeout
            )
        )
        return submitDecision(record.approvalId, decision, assertion)
    }

    /**
     * Triggers the O(1) Root Mandate Kill Switch via `POST /mandates/:rootMandateId/revoke`.
     *
     * When [assertion] is null, computes `revokeChallenge = SHA-256("passgrant:revoke:v1:" || rootMandateId)`
     * and requests a `UV=1` Passkey assertion from [passkeyAuthenticator].
     */
    suspend fun revokeRootMandate(
        rootMandateId: String,
        rpId: String? = null,
        allowCredentials: List<AllowedCredential> = emptyList(),
        reason: String = "kill_switch_from_native_app",
        assertion: WebAuthnAssertionPayload? = null
    ): RevokeResult {
        val resolvedAssertion = assertion ?: run {
            val authenticator = passkeyAuthenticator
                ?: throw PassgrantError.PasskeyUnavailable()
            val effectiveRpId = rpId ?: extractHost(baseUrl)
                ?: throw PassgrantError.PasskeyFailed("rpId is required for revoke Passkey assertion")
            val revokeChallenge = PassgrantDigest.computeRevokeChallenge(rootMandateId)
            authenticator.assert(
                PasskeyRequest(
                    rpId = effectiveRpId,
                    challenge = revokeChallenge,
                    userVerification = "required",
                    allowCredentials = allowCredentials
                )
            )
        }

        val url = "$baseUrl/mandates/${encodePathSegment(rootMandateId)}/revoke"
        val body = JsonValue.Obj(
            linkedMapOf(
                "reason" to JsonValue.Str(reason),
                "assertion" to resolvedAssertion.toJsonValue()
            )
        )
        val response = httpTransport.send(
            HttpRequest(
                method = "POST",
                url = url,
                headers = defaultHeaders + mapOf(
                    "Content-Type" to "application/json; charset=utf-8",
                    "Accept" to "application/json"
                ),
                body = CanonicalJson.canonicalize(body)
            )
        )
        ensureSuccess(response)
        return RevokeResult.fromJson(response.body)
    }

    private fun ensureSuccess(response: HttpResponse) {
        if (response.statusCode in 200..299) return
        val parsed = try {
            CanonicalJson.parse(response.body).asObject().fields
        } catch (_: Throwable) {
            null
        }
        throw PassgrantError.HttpError(
            statusCode = response.statusCode,
            code = parsed?.optionalString("error"),
            serverMessage = parsed?.optionalString("message")
        )
    }

    private fun encodePathSegment(segment: String): String {
        val bytes = segment.encodeToByteArray()
        val sb = StringBuilder(bytes.size)
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            val isUnreserved = (c in 'A'.code..'Z'.code) ||
                (c in 'a'.code..'z'.code) ||
                (c in '0'.code..'9'.code) ||
                c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code
            if (isUnreserved) {
                sb.append(c.toChar())
            } else {
                sb.append('%')
                sb.append(c.toString(16).uppercase().padStart(2, '0'))
            }
        }
        return sb.toString()
    }

    private fun extractHost(url: String): String? {
        val afterScheme = url.substringAfter("://", "")
        if (afterScheme.isEmpty()) return null
        val authority = afterScheme.substringBefore('/')
        val hostPort = authority.substringAfter('@')
        val host = hostPort.substringBefore(':')
        return host.ifEmpty { null }
    }
}
