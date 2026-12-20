package com.passgrant.sdk

enum class ApprovalStatus(val wireValue: String) {
    PENDING("pending"),
    APPROVED("approved"),
    REJECTED("rejected"),
    EXPIRED("expired");

    companion object {
        fun fromWire(value: String): ApprovalStatus =
            entries.firstOrNull { it.wireValue == value }
                ?: throw PassgrantError.SerializationError("Unknown ApprovalStatus '$value'")
    }
}

enum class Decision(val wireValue: String) {
    APPROVE("approve"),
    REJECT("reject")
}

enum class RiskLevel(val wireValue: String) {
    LOW("low"),
    MEDIUM("medium"),
    HIGH("high");

    companion object {
        fun fromWire(value: String): RiskLevel =
            entries.firstOrNull { it.wireValue == value }
                ?: throw PassgrantError.SerializationError("Unknown RiskLevel '$value'")
    }
}

data class ActionSummaryField(
    val label: String,
    val value: String
) {
    fun toJsonValue(): JsonValue.Obj = JsonValue.Obj(
        linkedMapOf(
            "label" to JsonValue.Str(label),
            "value" to JsonValue.Str(value)
        )
    )

    companion object {
        fun fromJsonValue(value: JsonValue): ActionSummaryField {
            val obj = value.asObject().fields
            return ActionSummaryField(
                label = obj.requireString("label"),
                value = obj.requireString("value")
            )
        }
    }
}

/**
 * Structured WYSIWYS summary rendered to the human approver.
 * Preserves unknown keys in [additionalFields] so local `actionDigest` recomputation remains exact.
 */
data class ActionSummary(
    val title: String,
    val description: String? = null,
    val agentName: String? = null,
    val resource: String? = null,
    val amount: String? = null,
    val risk: RiskLevel? = null,
    val fields: List<ActionSummaryField>? = null,
    val additionalFields: Map<String, JsonValue> = emptyMap()
) {
    fun toJsonValue(): JsonValue.Obj {
        val map = LinkedHashMap<String, JsonValue>(additionalFields)
        map["title"] = JsonValue.Str(title)
        description?.let { map["description"] = JsonValue.Str(it) }
        agentName?.let { map["agentName"] = JsonValue.Str(it) }
        resource?.let { map["resource"] = JsonValue.Str(it) }
        amount?.let { map["amount"] = JsonValue.Str(it) }
        risk?.let { map["risk"] = JsonValue.Str(it.wireValue) }
        fields?.let { list -> map["fields"] = JsonValue.Arr(list.map { it.toJsonValue() }) }
        return JsonValue.Obj(map)
    }

    companion object {
        private val KNOWN_KEYS = setOf(
            "title", "description", "agentName", "resource", "amount", "risk", "fields"
        )

        fun fromJsonValue(value: JsonValue): ActionSummary {
            val obj = value.asObject().fields
            val extras = LinkedHashMap<String, JsonValue>()
            for ((k, v) in obj) {
                if (k !in KNOWN_KEYS) extras[k] = v
            }
            return ActionSummary(
                title = obj.requireString("title"),
                description = obj.optionalString("description"),
                agentName = obj.optionalString("agentName"),
                resource = obj.optionalString("resource"),
                amount = obj.optionalString("amount"),
                risk = obj.optionalString("risk")?.let { RiskLevel.fromWire(it) },
                fields = obj["fields"]?.takeIf { it !is JsonValue.Null }?.asArray()?.items?.map {
                    ActionSummaryField.fromJsonValue(it)
                },
                additionalFields = extras
            )
        }
    }
}

/**
 * Canonical input hashed into `actionDigest` (SPEC.md §5.1).
 */
data class ActionDigestInput(
    val rpId: String,
    val method: String,
    val path: String,
    val bodyHash: String,
    val summary: ActionSummary,
    val agentJkt: String,
    val rootMandateId: String,
    val idempotencyKey: String
) {
    fun toJsonValue(): JsonValue.Obj = JsonValue.Obj(
        linkedMapOf(
            "rpId" to JsonValue.Str(rpId),
            "method" to JsonValue.Str(method),
            "path" to JsonValue.Str(path),
            "bodyHash" to JsonValue.Str(bodyHash),
            "summary" to summary.toJsonValue(),
            "agentJkt" to JsonValue.Str(agentJkt),
            "rootMandateId" to JsonValue.Str(rootMandateId),
            "idempotencyKey" to JsonValue.Str(idempotencyKey)
        )
    )

    companion object {
        fun fromJsonValue(value: JsonValue): ActionDigestInput {
            val obj = value.asObject().fields
            return ActionDigestInput(
                rpId = obj.requireString("rpId"),
                method = obj.requireString("method"),
                path = obj.requireString("path"),
                bodyHash = obj.requireString("bodyHash"),
                summary = ActionSummary.fromJsonValue(
                    obj["summary"] ?: throw PassgrantError.SerializationError("Missing 'summary'")
                ),
                agentJkt = obj.requireString("agentJkt"),
                rootMandateId = obj.requireString("rootMandateId"),
                idempotencyKey = obj.requireString("idempotencyKey")
            )
        }
    }
}

data class AllowedCredential(
    val type: String = "public-key",
    val id: String
) {
    fun toJsonValue(): JsonValue.Obj = JsonValue.Obj(
        linkedMapOf(
            "type" to JsonValue.Str(type),
            "id" to JsonValue.Str(id)
        )
    )

    companion object {
        fun fromJsonValue(value: JsonValue): AllowedCredential {
            val obj = value.asObject().fields
            return AllowedCredential(
                type = obj.optionalString("type") ?: "public-key",
                id = obj.requireString("id")
            )
        }
    }
}

data class WebAuthnOptions(
    val rpId: String,
    val challenge: String,
    val userVerification: String = "required",
    val timeout: Int? = null,
    val allowCredentials: List<AllowedCredential> = emptyList()
) {
    fun toJsonValue(): JsonValue.Obj {
        val map = LinkedHashMap<String, JsonValue>()
        map["rpId"] = JsonValue.Str(rpId)
        map["challenge"] = JsonValue.Str(challenge)
        map["userVerification"] = JsonValue.Str(userVerification)
        timeout?.let { map["timeout"] = JsonValue.Integer(it.toLong()) }
        map["allowCredentials"] = JsonValue.Arr(allowCredentials.map { it.toJsonValue() })
        return JsonValue.Obj(map)
    }

    companion object {
        fun fromJsonValue(value: JsonValue): WebAuthnOptions {
            val obj = value.asObject().fields
            val creds = obj["allowCredentials"]
                ?.takeIf { it !is JsonValue.Null }
                ?.asArray()
                ?.items
                ?.map { AllowedCredential.fromJsonValue(it) }
                ?: emptyList()
            return WebAuthnOptions(
                rpId = obj.requireString("rpId"),
                challenge = obj.requireString("challenge"),
                userVerification = obj.requireString("userVerification"),
                timeout = obj.optionalLong("timeout")?.toInt(),
                allowCredentials = creds
            )
        }
    }
}

/**
 * Pending approval metadata returned by `GET /approvals/:approvalId`.
 */
data class ApprovalRecord(
    val approvalId: String,
    val rootMandateId: String,
    val mandateId: String,
    val rootMandateRevoked: Boolean,
    val revokeChallenge: String,
    val agentName: String,
    val agentJkt: String,
    val verificationCode: String,
    val actionDigest: String,
    val method: String,
    val path: String,
    val scope: String,
    val summary: ActionSummary,
    val status: ApprovalStatus,
    val createdAt: Long,
    val expiresAt: Long,
    val decidedAt: Long? = null,
    val webauthn: WebAuthnOptions
) {
    /**
     * Enforces all local cryptographic invariants (fail-closed):
     * - `webauthn.userVerification == "required"`
     * - `webauthn.challenge == actionDigest`
     * - `deriveVerificationCode(actionDigest) == verificationCode`
     * - `computeRevokeChallenge(rootMandateId) == revokeChallenge`
     * - If `expectedActionDigest` is provided, verifies constant-time equality.
     */
    fun verifyIntegrity(expectedActionDigest: String? = null) {
        if (webauthn.userVerification != "required") {
            throw PassgrantError.UserVerificationRequired(webauthn.userVerification)
        }
        if (!PassgrantDigest.constantTimeEquals(
                webauthn.challenge.encodeToByteArray(),
                actionDigest.encodeToByteArray()
            )
        ) {
            throw PassgrantError.ChallengeMismatch(expected = actionDigest, actual = webauthn.challenge)
        }
        val derivedCode = PassgrantDigest.deriveVerificationCode(actionDigest)
        if (derivedCode != verificationCode) {
            throw PassgrantError.VerificationCodeMismatch(expected = derivedCode, actual = verificationCode)
        }
        val derivedRevoke = PassgrantDigest.computeRevokeChallenge(rootMandateId)
        if (!PassgrantDigest.constantTimeEquals(
                derivedRevoke.encodeToByteArray(),
                revokeChallenge.encodeToByteArray()
            )
        ) {
            throw PassgrantError.RevokeChallengeMismatch(expected = derivedRevoke, actual = revokeChallenge)
        }
        if (expectedActionDigest != null && !PassgrantDigest.constantTimeEquals(
                expectedActionDigest.encodeToByteArray(),
                actionDigest.encodeToByteArray()
            )
        ) {
            throw PassgrantError.ActionDigestMismatch(expected = expectedActionDigest, actual = actionDigest)
        }
    }

    companion object {
        fun fromJson(rawJson: String): ApprovalRecord = fromJsonValue(CanonicalJson.parse(rawJson))

        fun fromJsonValue(value: JsonValue): ApprovalRecord {
            val obj = value.asObject().fields
            return ApprovalRecord(
                approvalId = obj.requireString("approvalId"),
                rootMandateId = obj.requireString("rootMandateId"),
                mandateId = obj.requireString("mandateId"),
                rootMandateRevoked = obj["rootMandateRevoked"]?.asBoolean() ?: false,
                revokeChallenge = obj.requireString("revokeChallenge"),
                agentName = obj.optionalString("agentName") ?: "AI Agent",
                agentJkt = obj.requireString("agentJkt"),
                verificationCode = obj.requireString("verificationCode"),
                actionDigest = obj.requireString("actionDigest"),
                method = obj.requireString("method"),
                path = obj.requireString("path"),
                scope = obj.requireString("scope"),
                summary = ActionSummary.fromJsonValue(
                    obj["summary"] ?: throw PassgrantError.SerializationError("Missing 'summary'")
                ),
                status = ApprovalStatus.fromWire(obj.requireString("status")),
                createdAt = obj.requireLong("createdAt"),
                expiresAt = obj.requireLong("expiresAt"),
                decidedAt = obj.optionalLong("decidedAt"),
                webauthn = WebAuthnOptions.fromJsonValue(
                    obj["webauthn"] ?: throw PassgrantError.SerializationError("Missing 'webauthn'")
                )
            )
        }
    }
}

data class WebAuthnAssertionPayload(
    val credentialId: String,
    val clientDataJSON: String,
    val authenticatorData: String,
    val signature: String,
    val userHandle: String? = null
) {
    fun toJsonValue(): JsonValue.Obj {
        val map = LinkedHashMap<String, JsonValue>()
        map["credentialId"] = JsonValue.Str(credentialId)
        map["clientDataJSON"] = JsonValue.Str(clientDataJSON)
        map["authenticatorData"] = JsonValue.Str(authenticatorData)
        map["signature"] = JsonValue.Str(signature)
        userHandle?.let { map["userHandle"] = JsonValue.Str(it) }
        return JsonValue.Obj(map)
    }

    companion object {
        fun fromJsonValue(value: JsonValue): WebAuthnAssertionPayload {
            val obj = value.asObject().fields
            return WebAuthnAssertionPayload(
                credentialId = obj.requireString("credentialId"),
                clientDataJSON = obj.requireString("clientDataJSON"),
                authenticatorData = obj.requireString("authenticatorData"),
                signature = obj.requireString("signature"),
                userHandle = obj.optionalString("userHandle")
            )
        }
    }
}

data class DecisionResult(
    val approvalId: String,
    val status: ApprovalStatus,
    val decidedAt: Long? = null
) {
    companion object {
        fun fromJson(rawJson: String): DecisionResult {
            val obj = CanonicalJson.parse(rawJson).asObject().fields
            return DecisionResult(
                approvalId = obj.requireString("approvalId"),
                status = ApprovalStatus.fromWire(obj.requireString("status")),
                decidedAt = obj.optionalLong("decidedAt")
            )
        }
    }
}

data class RevokeResult(
    val mandateId: String,
    val revoked: Boolean,
    val revokedAt: Long,
    val reason: String
) {
    companion object {
        fun fromJson(rawJson: String): RevokeResult {
            val obj = CanonicalJson.parse(rawJson).asObject().fields
            return RevokeResult(
                mandateId = obj.requireString("mandateId"),
                revoked = obj["revoked"]?.asBoolean()
                    ?: throw PassgrantError.SerializationError("Missing 'revoked'"),
                revokedAt = obj.requireLong("revokedAt"),
                reason = obj.requireString("reason")
            )
        }
    }
}

data class PushNotificationPayload(
    val version: Int = 1,
    val approvalId: String,
    val approvalUrl: String? = null,
    val rpId: String? = null,
    val verificationCode: String? = null,
    val actionDigest: String? = null,
    val title: String? = null,
    val expiresAt: Long? = null
)

internal fun Map<String, JsonValue>.requireString(key: String): String =
    this[key]?.asString() ?: throw PassgrantError.SerializationError("Missing string field '$key'")

internal fun Map<String, JsonValue>.optionalString(key: String): String? =
    this[key]?.takeIf { it !is JsonValue.Null }?.asString()

internal fun Map<String, JsonValue>.requireLong(key: String): Long =
    this[key]?.asLong() ?: throw PassgrantError.SerializationError("Missing integer field '$key'")

internal fun Map<String, JsonValue>.optionalLong(key: String): Long? =
    this[key]?.takeIf { it !is JsonValue.Null }?.asLong()
