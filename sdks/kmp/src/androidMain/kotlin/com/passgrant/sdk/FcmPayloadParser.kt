package com.passgrant.sdk

/**
 * Safe parser for Firebase Cloud Messaging (FCM) `RemoteMessage.data` payloads.
 * Enforces the zero-secret push invariant defined in `docs/native-approver-sdk.md` §3.
 */
object FcmPayloadParser {
    private val FORBIDDEN_SECRET_KEYS = setOf(
        "approvalProof",
        "approval_proof",
        "mandate",
        "mandateChain",
        "privateKey",
        "privateJwk"
    )

    private val VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ".toSet()

    fun parse(data: Map<String, String>): PushNotificationPayload {
        for (secretKey in FORBIDDEN_SECRET_KEYS) {
            if (data.containsKey(secretKey)) {
                throw PassgrantError.InvalidPushPayload("Push payload must not contain secret key '$secretKey'")
            }
        }

        val rawVersion = data["passgrant_v"] ?: data["v"]
            ?: throw PassgrantError.InvalidPushPayload("Missing 'passgrant_v' field")
        val version = rawVersion.trim().toIntOrNull()
            ?: throw PassgrantError.InvalidPushPayload("Invalid 'passgrant_v' value '$rawVersion'")
        if (version != 1) {
            throw PassgrantError.InvalidPushPayload("Unsupported Passgrant push payload version $version")
        }

        val approvalId = (data["approvalId"] ?: data["approval_id"])?.trim().orEmpty()
        if (approvalId.isEmpty()) {
            throw PassgrantError.InvalidPushPayload("Missing or empty 'approvalId'")
        }

        val approvalUrl = (data["approvalUrl"] ?: data["approval_url"])?.trim()?.takeIf { it.isNotEmpty() }
        if (approvalUrl != null && !isSafeUrl(approvalUrl)) {
            throw PassgrantError.InvalidPushPayload("approvalUrl must use https (got '$approvalUrl')")
        }

        fun hint(key: String, alias: String): String? {
            val value = (data[key] ?: data[alias])?.trim() ?: return null
            if (value.isEmpty()) throw PassgrantError.InvalidPushPayload("Empty field '$key'")
            return value
        }

        val rpId = hint("rpId", "rp_id")
        val verificationCode = hint("verificationCode", "verification_code")
        if (verificationCode != null && !isValidVerificationCode(verificationCode)) {
            throw PassgrantError.InvalidPushPayload("Invalid verificationCode format '$verificationCode'")
        }

        val actionDigest = hint("actionDigest", "action_digest")
        if (actionDigest != null) {
            Base64Url.decode(actionDigest)
            if (verificationCode != null) {
                val derived = PassgrantDigest.deriveVerificationCode(actionDigest)
                if (derived != verificationCode) {
                    throw PassgrantError.VerificationCodeMismatch(expected = derived, actual = verificationCode)
                }
            }
        }

        val expiresAt = hint("expiresAt", "expires_at")?.let { raw ->
            raw.toLongOrNull() ?: throw PassgrantError.InvalidPushPayload("Invalid expiresAt '$raw'")
        }

        val title = data["title"]?.trim()?.takeIf { it.isNotEmpty() }

        return PushNotificationPayload(
            version = version,
            approvalId = approvalId,
            approvalUrl = approvalUrl,
            rpId = rpId,
            verificationCode = verificationCode,
            actionDigest = actionDigest,
            title = title,
            expiresAt = expiresAt
        )
    }

    private fun isSafeUrl(url: String): Boolean {
        val lower = url.lowercase()
        if (lower.startsWith("https://")) return true
        if (lower.startsWith("http://localhost") || lower.startsWith("http://127.0.0.1")) return true
        return false
    }

    private fun isValidVerificationCode(code: String): Boolean {
        if (code.length != 9 || code[4] != '-') return false
        for (i in code.indices) {
            if (i == 4) continue
            if (code[i] !in VCODE_ALPHABET) return false
        }
        return true
    }
}
