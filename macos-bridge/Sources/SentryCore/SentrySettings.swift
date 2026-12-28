import Foundation

/// Parsed view of GET http://192.168.4.1/settings/ JSON.
/// Verified hardware key: {"led":{"brightness": 0..100}}
/// Logging and AHRS keys are dynamically bound from the live /settings/ JSON so we never write unverified keys.
public struct SentrySettingsSnapshot: Equatable, Sendable {
    public let rawJSON: String
    public let ledBrightness: Int?
    public let loggingEnabled: Bool?
    /// Exact key path discovered in /settings/ for logging (e.g., ["logging"] or ["log", "enabled"]).
    public let loggingKeyPath: [String]?
    public let ahrsSectionSummary: String?
    public let topLevelKeys: [String]

    public init(
        rawJSON: String,
        ledBrightness: Int? = nil,
        loggingEnabled: Bool? = nil,
        loggingKeyPath: [String]? = nil,
        ahrsSectionSummary: String? = nil,
        topLevelKeys: [String] = []
    ) {
        self.rawJSON = rawJSON
        self.ledBrightness = ledBrightness
        self.loggingEnabled = loggingEnabled
        self.loggingKeyPath = loggingKeyPath
        self.ahrsSectionSummary = ahrsSectionSummary
        self.topLevelKeys = topLevelKeys
    }
}

public enum SentrySettingsParser {
    private static let candidateLoggingTopKeys = [
        "logging", "flightLogging", "flightLog", "datalog", "dataLogging", "logEnabled", "sdLogging"
    ]
    private static let candidateLoggingSubKeys = [
        "enabled", "enable", "active", "flightLog", "logging"
    ]

    public static func parse(_ jsonString: String) -> SentrySettingsSnapshot? {
        guard let data = jsonString.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        let pretty: String = {
            if let pd = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys]),
               let s = String(data: pd, encoding: .utf8) {
                return s
            }
            return jsonString
        }()

        // 1. Verified LED brightness key: led.brightness
        let ledObj = (root["led"] as? [String: Any]) ?? (root["LED"] as? [String: Any])
        let ledBrightness: Int? = {
            if let n = ledObj?["brightness"] as? Int { return n }
            if let n = ledObj?["brightness"] as? Double { return Int(round(n)) }
            if let n = ledObj?["brightness"] as? NSNumber { return n.intValue }
            return nil
        }()

        // 2. Dynamically detect logging key path from live /settings/
        var logEnabled: Bool? = nil
        var logPath: [String]? = nil

        for key in candidateLoggingTopKeys {
            if let val = root[key] {
                if let b = asBool(val) {
                    logEnabled = b
                    logPath = [key]
                    break
                } else if let nested = val as? [String: Any] {
                    for sub in candidateLoggingSubKeys {
                        if let subVal = nested[sub], let b = asBool(subVal) {
                            logEnabled = b
                            logPath = [key, sub]
                            break
                        }
                    }
                    if logPath != nil { break }
                }
            }
        }
        if logPath == nil, let logObj = root["log"] as? [String: Any] {
            for sub in candidateLoggingSubKeys {
                if let subVal = logObj[sub], let b = asBool(subVal) {
                    logEnabled = b
                    logPath = ["log", sub]
                    break
                }
            }
        }

        // 3. Inspect any ahrs section if present
        var ahrsSummary: String? = nil
        if let ahrsObj = root["ahrs"] as? [String: Any],
           let ad = try? JSONSerialization.data(withJSONObject: ahrsObj, options: [.sortedKeys]),
           let s = String(data: ad, encoding: .utf8) {
            ahrsSummary = s
        }

        return SentrySettingsSnapshot(
            rawJSON: pretty,
            ledBrightness: ledBrightness,
            loggingEnabled: logEnabled,
            loggingKeyPath: logPath,
            ahrsSectionSummary: ahrsSummary,
            topLevelKeys: root.keys.sorted()
        )
    }

    /// Builds a partial JSON payload for verified LED brightness: {"led":{"brightness": 0..100}}
    public static func encodeLEDBrightnessPayload(_ percent: Int) -> Data? {
        let clamped = max(0, min(100, percent))
        let obj: [String: Any] = ["led": ["brightness": clamped]]
        return try? JSONSerialization.data(withJSONObject: obj)
    }

    /// Builds a partial JSON payload for a dynamically discovered key path (e.g. ["logging"] or ["log","enabled"]).
    public static func encodeBoolPayload(keyPath: [String], value: Bool) -> Data? {
        guard !keyPath.isEmpty else { return nil }
        var obj: Any = value
        for key in keyPath.reversed() {
            obj = [key: obj]
        }
        return try? JSONSerialization.data(withJSONObject: obj)
    }

    private static func asBool(_ any: Any) -> Bool? {
        if let b = any as? Bool { return b }
        if let n = any as? Int { return n != 0 }
        if let s = any as? String {
            let l = s.lowercased()
            if l == "true" || l == "enable" || l == "enabled" || l == "1" { return true }
            if l == "false" || l == "disable" || l == "disabled" || l == "0" { return false }
        }
        return nil
    }
}

public extension SentryHTTPClient {
    static func postSettingsPayload(host: String, jsonBody: Data) async throws -> String {
        guard let url = URL(string: "http://\(host)/settings/?action=set") else {
            throw URLError(.badURL)
        }
        var req = URLRequest(url: url, timeoutInterval: 4.0)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.httpBody = jsonBody
        let (data, resp) = try await URLSession.shared.data(for: req)
        if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "SentryHTTP", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return String(data: data, encoding: .utf8) ?? "OK"
    }
}
