package com.passgrant.sdk

/**
 * Pure Kotlin strict RFC 4648 Section 5 unpadded Base64URL codec.
 */
object Base64Url {
    private const val ENCODE_TABLE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (i in ENCODE_TABLE.indices) {
            this[ENCODE_TABLE[i].code] = i
        }
    }

    fun encode(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val out = StringBuilder(((bytes.size + 2) / 3) * 4)
        var i = 0
        while (i < bytes.size) {
            val b0 = bytes[i].toInt() and 0xFF
            val hasB1 = (i + 1) < bytes.size
            val hasB2 = (i + 2) < bytes.size
            val b1 = if (hasB1) bytes[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) bytes[i + 2].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            out.append(ENCODE_TABLE[(triple ushr 18) and 0x3F])
            out.append(ENCODE_TABLE[(triple ushr 12) and 0x3F])
            if (hasB1) out.append(ENCODE_TABLE[(triple ushr 6) and 0x3F])
            if (hasB2) out.append(ENCODE_TABLE[triple and 0x3F])
            i += 3
        }
        return out.toString()
    }

    fun decode(input: String): ByteArray {
        if (input.isEmpty()) return ByteArray(0)
        val rem = input.length % 4
        if (rem == 1) {
            throw PassgrantError.InvalidBase64Url("Invalid base64url length ${input.length}")
        }

        val sextets = IntArray(input.length)
        for (i in input.indices) {
            val code = input[i].code
            val v = if (code < 128) DECODE_TABLE[code] else -1
            if (v < 0) {
                throw PassgrantError.InvalidBase64Url("Unexpected character '${input[i]}'")
            }
            sextets[i] = v
        }

        val fullGroups = input.length / 4
        val extraBytes = when (rem) {
            2 -> 1
            3 -> 2
            else -> 0
        }
        val out = ByteArray(fullGroups * 3 + extraBytes)
        var inIdx = 0
        var outIdx = 0

        for (g in 0 until fullGroups) {
            val triple = (sextets[inIdx] shl 18) or
                (sextets[inIdx + 1] shl 12) or
                (sextets[inIdx + 2] shl 6) or
                sextets[inIdx + 3]
            out[outIdx++] = ((triple ushr 16) and 0xFF).toByte()
            out[outIdx++] = ((triple ushr 8) and 0xFF).toByte()
            out[outIdx++] = (triple and 0xFF).toByte()
            inIdx += 4
        }

        if (rem == 2) {
            val v = (sextets[inIdx] shl 6) or sextets[inIdx + 1]
            out[outIdx] = ((v ushr 4) and 0xFF).toByte()
        } else if (rem == 3) {
            val v = (sextets[inIdx] shl 12) or (sextets[inIdx + 1] shl 6) or sextets[inIdx + 2]
            out[outIdx++] = ((v ushr 10) and 0xFF).toByte()
            out[outIdx] = ((v ushr 2) and 0xFF).toByte()
        }

        return out
    }
}
