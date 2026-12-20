import Foundation

/// Sendable JSON value representation used for deterministic RFC 8785 JCS serialization.
public enum PassgrantJSONValue: Sendable, Equatable, Codable {
    case null
    case bool(Bool)
    case integer(Int64)
    case number(Double)
    case string(String)
    case array([PassgrantJSONValue])
    case object([String: PassgrantJSONValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let boolVal = try? container.decode(Bool.self) {
            self = .bool(boolVal)
        } else if let intVal = try? container.decode(Int64.self) {
            self = .integer(intVal)
        } else if let doubleVal = try? container.decode(Double.self) {
            self = .number(doubleVal)
        } else if let stringVal = try? container.decode(String.self) {
            self = .string(stringVal)
        } else if let arrayVal = try? container.decode([PassgrantJSONValue].self) {
            self = .array(arrayVal)
        } else if let objectVal = try? container.decode([String: PassgrantJSONValue].self) {
            self = .object(objectVal)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value"
            )
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .null:
            try container.encodeNil()
        case .bool(let value):
            try container.encode(value)
        case .integer(let value):
            try container.encode(value)
        case .number(let value):
            try container.encode(value)
        case .string(let value):
            try container.encode(value)
        case .array(let value):
            try container.encode(value)
        case .object(let value):
            try container.encode(value)
        }
    }

    /// Parses raw UTF-8 JSON bytes into a `PassgrantJSONValue`.
    public static func parse(data: Data) throws -> PassgrantJSONValue {
        do {
            return try JSONDecoder().decode(PassgrantJSONValue.self, from: data)
        } catch {
            throw PassgrantError.invalidCanonicalJSON(error.localizedDescription)
        }
    }

    /// Parses a JSON string into a `PassgrantJSONValue`.
    public static func parse(jsonString: String) throws -> PassgrantJSONValue {
        guard let data = jsonString.data(using: .utf8) else {
            throw PassgrantError.invalidCanonicalJSON("Invalid UTF-8 string")
        }
        return try parse(data: data)
    }
}

/// RFC 8785 JSON Canonicalization Scheme (JCS) serializer.
public enum PassgrantJCS {
    /// Serializes a `PassgrantJSONValue` into a deterministic RFC 8785 JCS string.
    public static func canonicalize(_ value: PassgrantJSONValue) throws -> String {
        switch value {
        case .null:
            return "null"
        case .bool(let flag):
            return flag ? "true" : "false"
        case .integer(let intVal):
            return String(intVal)
        case .number(let numVal):
            return try formatNumber(numVal)
        case .string(let strVal):
            return escapeString(strVal)
        case .array(let items):
            let serialized = try items.map { try canonicalize($0) }
            return "[\(serialized.joined(separator: ","))]"
        case .object(let dict):
            let sortedKeys = dict.keys.sorted(by: compareUTF16CodeUnits)
            var parts: [String] = []
            parts.reserveCapacity(sortedKeys.count)
            for key in sortedKeys {
                guard let child = dict[key] else { continue }
                parts.append("\(escapeString(key)):\(try canonicalize(child))")
            }
            return "{\(parts.joined(separator: ","))}"
        }
    }

    /// Parses raw JSON text and re-serializes it using RFC 8785 JCS.
    public static func canonicalize(jsonString: String) throws -> String {
        let value = try PassgrantJSONValue.parse(jsonString: jsonString)
        return try canonicalize(value)
    }

    /// Compares two strings strictly by UTF-16 code unit order per RFC 8785 Section 3.2.3.
    public static func compareUTF16CodeUnits(_ lhs: String, _ rhs: String) -> Bool {
        var i = lhs.utf16.startIndex
        var j = rhs.utf16.startIndex
        while i < lhs.utf16.endIndex && j < rhs.utf16.endIndex {
            let a = lhs.utf16[i]
            let b = rhs.utf16[j]
            if a != b {
                return a < b
            }
            i = lhs.utf16.index(after: i)
            j = rhs.utf16.index(after: j)
        }
        return lhs.utf16.count < rhs.utf16.count
    }

    /// Escapes a JSON string according to RFC 8785 Section 3.2.2.2.
    public static func escapeString(_ input: String) -> String {
        var output = "\""
        output.reserveCapacity(input.count + 2)
        for scalar in input.unicodeScalars {
            switch scalar.value {
            case 0x08: output.append("\\b")
            case 0x09: output.append("\\t")
            case 0x0A: output.append("\\n")
            case 0x0C: output.append("\\f")
            case 0x0D: output.append("\\r")
            case 0x22: output.append("\\\"")
            case 0x5C: output.append("\\\\")
            case 0x00..<0x20:
                let hex = String(scalar.value, radix: 16, uppercase: false)
                let padded = String(repeating: "0", count: max(0, 4 - hex.count)) + hex
                output.append("\\u\(padded)")
            default:
                output.unicodeScalars.append(scalar)
            }
        }
        output.append("\"")
        return output
    }

    /// Formats IEEE-754 double values matching ES6 `Number.prototype.toString` / RFC 8785 Section 3.2.2.3.
    private static func formatNumber(_ value: Double) throws -> String {
        if value.isNaN || value.isInfinite {
            throw PassgrantError.invalidCanonicalJSON("RFC 8785 JCS does not permit NaN or Infinity")
        }
        if value == 0 {
            return "0"
        }
        let absValue = abs(value)
        // Exact integer within IEEE-754 safe range [-(2^53 - 1), 2^53 - 1]
        if value.rounded(.towardZero) == value && absValue < 9_007_199_254_740_992.0 && absValue < 1e21 {
            return String(Int64(value))
        }
        // Let Foundation's JSONEncoder serialize the finite Double using shortest representation,
        // then normalize exponent formatting to ECMA-262 style (lowercase 'e', no leading zeros in exponent).
        let encoded = try JSONEncoder().encode([value])
        guard let rawArray = String(data: encoded, encoding: .utf8),
              rawArray.count >= 2 else {
            throw PassgrantError.invalidCanonicalJSON("Failed to format number \(value)")
        }
        let raw = String(rawArray.dropFirst().dropLast())
        if raw.hasSuffix(".0") {
            return String(raw.dropLast(2))
        }
        return raw.replacingOccurrences(of: "E", with: "e")
    }
}
