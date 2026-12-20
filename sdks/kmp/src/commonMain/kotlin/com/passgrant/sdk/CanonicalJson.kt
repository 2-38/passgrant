package com.passgrant.sdk

import kotlin.math.abs
import kotlin.math.truncate

/**
 * Lightweight zero-dependency JSON AST used for strict parsing and RFC 8785 JCS serialization.
 */
sealed class JsonValue {
    data object Null : JsonValue()
    data class Bool(val value: Boolean) : JsonValue()
    data class Integer(val value: Long) : JsonValue()
    data class Number(val value: Double) : JsonValue()
    data class Str(val value: String) : JsonValue()
    data class Arr(val items: List<JsonValue>) : JsonValue()
    data class Obj(val fields: Map<String, JsonValue>) : JsonValue()

    fun asObject(): Obj = this as? Obj
        ?: throw PassgrantError.SerializationError("Expected JSON object")

    fun asArray(): Arr = this as? Arr
        ?: throw PassgrantError.SerializationError("Expected JSON array")

    fun asString(): String = (this as? Str)?.value
        ?: throw PassgrantError.SerializationError("Expected JSON string")

    fun asBoolean(): Boolean = (this as? Bool)?.value
        ?: throw PassgrantError.SerializationError("Expected JSON boolean")

    fun asLong(): Long = when (this) {
        is Integer -> value
        is Number -> {
            if (truncate(value) == value && value.isFinite()) value.toLong()
            else throw PassgrantError.SerializationError("Expected integer JSON number")
        }
        else -> throw PassgrantError.SerializationError("Expected JSON integer")
    }

    fun asInt(): Int = asLong().toInt()
}

/**
 * Strict RFC 8259 JSON parser and RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
 */
object CanonicalJson {
    fun parse(json: String): JsonValue {
        val parser = Parser(json)
        val value = parser.parseValue()
        parser.skipWhitespace()
        if (!parser.isAtEnd()) {
            throw PassgrantError.SerializationError("Unexpected trailing characters at index ${parser.pos}")
        }
        return value
    }

    fun canonicalize(value: JsonValue): String = when (value) {
        JsonValue.Null -> "null"
        is JsonValue.Bool -> if (value.value) "true" else "false"
        is JsonValue.Integer -> value.value.toString()
        is JsonValue.Number -> formatDouble(value.value)
        is JsonValue.Str -> escapeString(value.value)
        is JsonValue.Arr -> value.items.joinToString(prefix = "[", postfix = "]", separator = ",") {
            canonicalize(it)
        }
        is JsonValue.Obj -> {
            val sortedKeys = value.fields.keys.sortedWith(::compareUtf16CodeUnits)
            sortedKeys.joinToString(prefix = "{", postfix = "}", separator = ",") { key ->
                "${escapeString(key)}:${canonicalize(value.fields.getValue(key))}"
            }
        }
    }

    fun canonicalize(rawJson: String): String = canonicalize(parse(rawJson))

    /**
     * Compares two strings strictly by UTF-16 code unit order per RFC 8785 Section 3.2.3.
     * In Kotlin, `Char` is a 16-bit UTF-16 code unit, so `String.compareTo` compares UTF-16 code units.
     */
    fun compareUtf16CodeUnits(a: String, b: String): Int {
        val len = minOf(a.length, b.length)
        for (i in 0 until len) {
            val diff = a[i].code - b[i].code
            if (diff != 0) return diff
        }
        return a.length - b.length
    }

    fun escapeString(input: String): String {
        val sb = StringBuilder(input.length + 2)
        sb.append('"')
        for (ch in input) {
            when (ch) {
                '\b' -> sb.append("\\b")
                '\t' -> sb.append("\\t")
                '\n' -> sb.append("\\n")
                '\u000C' -> sb.append("\\f")
                '\r' -> sb.append("\\r")
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                else -> {
                    if (ch.code < 0x20) {
                        val hex = ch.code.toString(16).padStart(4, '0')
                        sb.append("\\u").append(hex)
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun formatDouble(value: Double): String {
        if (value.isNaN() || value.isInfinite()) {
            throw PassgrantError.InvalidCanonicalJson("RFC 8785 JCS does not permit NaN or Infinity")
        }
        if (value == 0.0) return "0"
        val absVal = abs(value)
        if (truncate(value) == value && absVal < 9_007_199_254_740_992.0 && absVal < 1e21) {
            return value.toLong().toString()
        }
        val raw = value.toString()
        return if (raw.endsWith(".0")) {
            raw.dropLast(2)
        } else {
            raw.replace('E', 'e')
        }
    }

    private class Parser(private val src: String) {
        var pos: Int = 0

        fun isAtEnd(): Boolean = pos >= src.length

        fun skipWhitespace() {
            while (pos < src.length) {
                when (src[pos]) {
                    ' ', '\t', '\r', '\n' -> pos++
                    else -> return
                }
            }
        }

        fun parseValue(): JsonValue {
            skipWhitespace()
            if (isAtEnd()) throw PassgrantError.SerializationError("Unexpected end of JSON input")
            return when (val ch = src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> JsonValue.Str(parseString())
                't' -> parseLiteral("true", JsonValue.Bool(true))
                'f' -> parseLiteral("false", JsonValue.Bool(false))
                'n' -> parseLiteral("null", JsonValue.Null)
                '-', in '0'..'9' -> parseNumber()
                else -> throw PassgrantError.SerializationError("Unexpected character '$ch' at index $pos")
            }
        }

        private fun parseLiteral(expected: String, result: JsonValue): JsonValue {
            if (!src.startsWith(expected, pos)) {
                throw PassgrantError.SerializationError("Expected '$expected' at index $pos")
            }
            pos += expected.length
            return result
        }

        private fun parseObject(): JsonValue.Obj {
            pos++ // '{'
            skipWhitespace()
            val map = LinkedHashMap<String, JsonValue>()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return JsonValue.Obj(map)
            }
            while (true) {
                skipWhitespace()
                if (isAtEnd() || src[pos] != '"') {
                    throw PassgrantError.SerializationError("Expected string key at index $pos")
                }
                val key = parseString()
                skipWhitespace()
                if (isAtEnd() || src[pos] != ':') {
                    throw PassgrantError.SerializationError("Expected ':' after key '$key' at index $pos")
                }
                pos++
                val value = parseValue()
                map[key] = value
                skipWhitespace()
                if (isAtEnd()) throw PassgrantError.SerializationError("Unterminated JSON object")
                when (src[pos]) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return JsonValue.Obj(map)
                    }
                    else -> throw PassgrantError.SerializationError("Expected ',' or '}' at index $pos")
                }
            }
        }

        private fun parseArray(): JsonValue.Arr {
            pos++ // '['
            skipWhitespace()
            val items = ArrayList<JsonValue>()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return JsonValue.Arr(items)
            }
            while (true) {
                items.add(parseValue())
                skipWhitespace()
                if (isAtEnd()) throw PassgrantError.SerializationError("Unterminated JSON array")
                when (src[pos]) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return JsonValue.Arr(items)
                    }
                    else -> throw PassgrantError.SerializationError("Expected ',' or ']' at index $pos")
                }
            }
        }

        private fun parseString(): String {
            pos++ // opening '"'
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (isAtEnd()) throw PassgrantError.SerializationError("Unterminated escape sequence")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (pos + 4 > src.length) {
                                    throw PassgrantError.SerializationError("Incomplete \\u escape at index $pos")
                                }
                                val hex = src.substring(pos, pos + 4)
                                val code = hex.toIntOrNull(16)
                                    ?: throw PassgrantError.SerializationError("Invalid \\u escape '$hex'")
                                pos += 4
                                sb.append(code.toChar())
                            }
                            else -> throw PassgrantError.SerializationError("Invalid escape '\\$esc'")
                        }
                    }
                    else -> {
                        if (ch.code < 0x20) {
                            throw PassgrantError.SerializationError("Unescaped control character in JSON string")
                        }
                        sb.append(ch)
                    }
                }
            }
            throw PassgrantError.SerializationError("Unterminated JSON string")
        }

        private fun parseNumber(): JsonValue {
            val start = pos
            if (src[pos] == '-') pos++
            if (isAtEnd()) throw PassgrantError.SerializationError("Invalid number at index $start")
            if (src[pos] == '0') {
                pos++
            } else if (src[pos] in '1'..'9') {
                while (pos < src.length && src[pos] in '0'..'9') pos++
            } else {
                throw PassgrantError.SerializationError("Invalid number at index $start")
            }

            var isFloat = false
            if (pos < src.length && src[pos] == '.') {
                isFloat = true
                pos++
                val fracStart = pos
                while (pos < src.length && src[pos] in '0'..'9') pos++
                if (pos == fracStart) throw PassgrantError.SerializationError("Expected digits after '.'")
            }
            if (pos < src.length && (src[pos] == 'e' || src[pos] == 'E')) {
                isFloat = true
                pos++
                if (pos < src.length && (src[pos] == '+' || src[pos] == '-')) pos++
                val expStart = pos
                while (pos < src.length && src[pos] in '0'..'9') pos++
                if (pos == expStart) throw PassgrantError.SerializationError("Expected digits in exponent")
            }

            val token = src.substring(start, pos)
            if (!isFloat) {
                val longVal = token.toLongOrNull()
                if (longVal != null) {
                    return JsonValue.Integer(if (longVal == 0L) 0L else longVal)
                }
            }
            val dblVal = token.toDoubleOrNull()
                ?: throw PassgrantError.SerializationError("Invalid number '$token'")
            if (!dblVal.isFinite()) {
                throw PassgrantError.InvalidCanonicalJson("Non-finite number '$token'")
            }
            return JsonValue.Number(if (dblVal == 0.0) 0.0 else dblVal)
        }
    }
}
