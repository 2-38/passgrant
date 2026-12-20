package com.passgrant.sdk

/**
 * Cryptographic digest and verification code utilities conforming to Passgrant v0.1 (`SPEC.md`).
 */
object PassgrantDigest {
    const val DOMAIN_MANDATE_V1 = "passgrant:mandate:v1:"
    const val DOMAIN_ACTION_V1 = "passgrant:action:v1:"
    const val DOMAIN_DPOP_V1 = "passgrant:dpop:v1:"
    const val DOMAIN_VCODE_V1 = "passgrant:vcode:v1:"
    const val DOMAIN_REVOKE_V1 = "passgrant:revoke:v1:"

    private const val VCODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

    fun sha256(bytes: ByteArray): ByteArray = Sha256.digest(bytes)

    fun sha256Base64Url(utf8: String): String = Base64Url.encode(sha256(utf8.encodeToByteArray()))

    fun sha256Base64Url(bytes: ByteArray): String = Base64Url.encode(sha256(bytes))

    /** Computes `bodyHash = base64url(SHA-256(rawRequestBodyBytes))`. */
    fun computeBodyHash(body: ByteArray): String = sha256Base64Url(body)

    /** Computes `actionDigest = base64url(SHA-256("passgrant:action:v1:" || JCS(input)))`. */
    fun computeActionDigest(input: ActionDigestInput): String {
        val canonical = CanonicalJson.canonicalize(input.toJsonValue())
        return sha256Base64Url(DOMAIN_ACTION_V1 + canonical)
    }

    fun computeActionDigest(jsonValue: JsonValue): String {
        val canonical = CanonicalJson.canonicalize(jsonValue)
        return sha256Base64Url(DOMAIN_ACTION_V1 + canonical)
    }

    /** Computes `mandateDigest = base64url(SHA-256("passgrant:mandate:v1:" || JCS(payload)))`. */
    fun computeMandateDigest(payload: JsonValue): String {
        val canonical = CanonicalJson.canonicalize(payload)
        return sha256Base64Url(DOMAIN_MANDATE_V1 + canonical)
    }

    /** Computes `revokeChallenge = base64url(SHA-256("passgrant:revoke:v1:" || mandateId))`. */
    fun computeRevokeChallenge(mandateId: String): String = sha256Base64Url(DOMAIN_REVOKE_V1 + mandateId)

    /**
     * Derives the deterministic 8-character human verification code (`XXXX-XXXX`) from `actionDigest`.
     */
    fun deriveVerificationCode(actionDigest: String): String {
        val hash = sha256((DOMAIN_VCODE_V1 + actionDigest).encodeToByteArray())
        var bits = 0L
        for (i in 0 until 5) {
            bits = (bits shl 8) or (hash[i].toLong() and 0xFFL)
        }
        val sb = StringBuilder(9)
        for (i in 7 downTo 0) {
            val idx = ((bits ushr (i * 5)) and 31L).toInt()
            sb.append(VCODE_ALPHABET[idx])
            if (i == 4) sb.append('-')
        }
        return sb.toString()
    }

    /**
     * Recomputes `actionDigest` locally and compares against `expectedDigest` in constant time.
     */
    fun verifyActionDigest(input: ActionDigestInput, expectedDigest: String) {
        val actual = computeActionDigest(input)
        if (!constantTimeEquals(actual.encodeToByteArray(), expectedDigest.encodeToByteArray())) {
            throw PassgrantError.ActionDigestMismatch(expected = expectedDigest, actual = actual)
        }
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or ((a[i].toInt() and 0xFF) xor (b[i].toInt() and 0xFF))
        }
        return diff == 0
    }
}
