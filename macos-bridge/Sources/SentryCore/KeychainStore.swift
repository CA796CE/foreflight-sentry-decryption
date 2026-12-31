import Foundation
import Security

public enum SentryKeyKind: String, CaseIterable, Sendable {
    case ownshipKey = "ownship_ahrs_aes128_key"
    case trafficKey = "traffic_aes128_key"

    public var envVarName: String {
        switch self {
        case .ownshipKey: return "SENTRY_OWNSHIP_KEY"
        case .trafficKey: return "SENTRY_TRAFFIC_KEY"
        }
    }

    public var displayName: String {
        switch self {
        case .ownshipKey: return "Ownship / AHRS Key (AES-128)"
        case .trafficKey: return "Traffic Key (AES-128, Optional)"
        }
    }
}

public enum KeychainStoreError: Error, LocalizedError {
    case invalidHexKey
    case osStatus(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .invalidHexKey:
            return "Key must be exactly 32 hexadecimal characters (16 bytes / 128 bits)."
        case .osStatus(let status):
            #if os(macOS)
            if let msg = SecCopyErrorMessageString(status, nil) as String? {
                return "Keychain error (\(status)): \(msg)"
            }
            #endif
            return "Keychain error (\(status))."
        }
    }
}

/// macOS Keychain storage for user-supplied 128-bit AES hex keys.
/// No proprietary keys are embedded in this application.
public final class KeychainStore: Sendable {
    public let service: String

    public init(service: String = "org.freeavionics.SentryBridge.keys") {
        self.service = service
    }

    /// Validates and parses a 32-hex-character (16-byte) AES-128 key.
    public static func parseHexKey(_ hex: String) -> Data? {
        let cleaned = hex
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: ":", with: "")
            .replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: "0X", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count == 32, let data = Data(hexString: cleaned), data.count == 16 else {
            return nil
        }
        return data
    }

    public func save(hex: String, for kind: SentryKeyKind) throws {
        guard let keyData = Self.parseHexKey(hex) else {
            throw KeychainStoreError.invalidHexKey
        }
        let normalizedHex = keyData.hexString(separatedBy: "")
        guard let encoded = normalizedHex.data(using: .utf8) else {
            throw KeychainStoreError.invalidHexKey
        }

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: kind.rawValue
        ]

        let attributes: [String: Any] = [
            kSecValueData as String: encoded,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock
        ]

        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        if updateStatus == errSecItemNotFound {
            var addQuery = query
            addQuery[kSecValueData as String] = encoded
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
            let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
            guard addStatus == errSecSuccess else {
                throw KeychainStoreError.osStatus(addStatus)
            }
            return
        }
        throw KeychainStoreError.osStatus(updateStatus)
    }

    public func loadHex(for kind: SentryKeyKind, allowEnvFallback: Bool = true) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: kind.rawValue,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess, let data = result as? Data, let str = String(data: data, encoding: .utf8) {
            return str
        }
        if allowEnvFallback, let envVal = ProcessInfo.processInfo.environment[kind.envVarName],
           let parsed = Self.parseHexKey(envVal) {
            return parsed.hexString(separatedBy: "")
        }
        return nil
    }

    public func loadKeyBytes(for kind: SentryKeyKind, allowEnvFallback: Bool = true) -> Data? {
        guard let hex = loadHex(for: kind, allowEnvFallback: allowEnvFallback) else { return nil }
        return Self.parseHexKey(hex)
    }

    public func delete(for kind: SentryKeyKind) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: kind.rawValue
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainStoreError.osStatus(status)
        }
    }
}
