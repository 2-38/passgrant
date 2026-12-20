import Foundation

/// Strict RFC 4648 Section 5 unpadded Base64URL encoder and decoder.
public enum PassgrantBase64URL {
    /// Encodes raw bytes as unpadded base64url.
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// Decodes a strict unpadded base64url string.
    /// Rejects standard base64 characters (`+`, `/`), padding (`=`), whitespace, or invalid lengths.
    public static func decode(_ string: String) throws -> Data {
        for scalar in string.unicodeScalars {
            let v = scalar.value
            let isUpper = (v >= 65 && v <= 90)   // A-Z
            let isLower = (v >= 97 && v <= 122)  // a-z
            let isDigit = (v >= 48 && v <= 57)   // 0-9
            let isUrlSafe = (v == 45 || v == 95) // - or _
            if !(isUpper || isLower || isDigit || isUrlSafe) {
                throw PassgrantError.invalidBase64URL("Unexpected character '\(scalar)'")
            }
        }

        let remainder = string.count % 4
        if remainder == 1 {
            throw PassgrantError.invalidBase64URL("Invalid base64url length \(string.count)")
        }

        let padding: String
        switch remainder {
        case 2: padding = "=="
        case 3: padding = "="
        default: padding = ""
        }

        let standard = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/") + padding

        guard let data = Data(base64Encoded: standard) else {
            throw PassgrantError.invalidBase64URL("Malformed base64url sequence")
        }
        return data
    }
}
