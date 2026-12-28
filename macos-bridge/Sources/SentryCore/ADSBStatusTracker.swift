import Foundation

/// ForeFlight-style Device Status & ADS-B / Traffic summary snapshot.
public struct ADSBStatusSnapshot: Equatable, Sendable {
    public var uplinkTowerCount: Int = 0
    public var uplinkPacketCount: Int = 0
    public var radarFrameCount: Int = 0
    public var textReportCount: Int = 0
    public var lastUplink: Date?
    public var lastRadarUpdate: Date?
    public var lastTextUpdate: Date?

    public var lastTraffic978: Date?
    public var lastTraffic1090: Date?
    public var lastTrafficTISB: Date?

    public var ownshipDetected: Bool = false
    public var lastOwnship: Date?

    public init() {}

    public var signalStatusText: String {
        if uplinkTowerCount > 0 {
            return uplinkTowerCount == 1 ? "1 Tower" : "\(uplinkTowerCount) Towers"
        }
        if uplinkPacketCount > 0 {
            return "Uplink Active"
        }
        return "No Towers"
    }

    public static func relativeTimeString(from date: Date?, now: Date = Date()) -> String {
        guard let date else { return "None" }
        let dt = max(0, now.timeIntervalSince(date))
        if dt < 10 { return "Moments ago" }
        if dt < 60 { return "\(Int(dt))s ago" }
        if dt < 3600 { return "\(Int(dt / 60))m ago" }
        return "\(Int(dt / 3600))h ago"
    }

    /// Updates FIS-B weather / tower counters from a GDL90 0x07 Uplink frame.
    public mutating func ingestUplink0x07(_ body: Data, at timestamp: Date = Date()) {
        guard body.count >= 4, body[0] == 0x07 else { return }
        uplinkPacketCount += 1
        lastUplink = timestamp
        // UAT Uplink payload starts at byte 4; inspect APDU product IDs if present
        if body.count >= 14 {
            let apduLen = (Int(body[12]) << 1) | (Int(body[13]) >> 7)
            if apduLen > 0 && body.count >= 16 {
                let productID = ((Int(body[13] & 0x1F) << 6) | (Int(body[14]) >> 2))
                switch productID {
                case 63, 64: // Regional / CONUS NEXRAD
                    radarFrameCount += 1
                    lastRadarUpdate = timestamp
                case 413: // FIS-B Text (METAR / TAF / PIREP / NOTAM)
                    textReportCount += 1
                    lastTextUpdate = timestamp
                default:
                    break
                }
            }
        }
    }

    /// Updates traffic timestamps from GDL90 0x14 (checking address type for TIS-B).
    public mutating func ingestTraffic0x14(_ body: Data, at timestamp: Date = Date()) {
        guard body.count >= 28, body[0] == 0x14 else { return }
        let addrType = body[1] & 0x0F
        if addrType == 2 || addrType == 3 {
            lastTrafficTISB = timestamp
        } else {
            lastTraffic1090 = timestamp
        }
    }

    public mutating func ingestTraffic1090(at timestamp: Date = Date()) {
        lastTraffic1090 = timestamp
    }

    public mutating func ingestTraffic978(at timestamp: Date = Date()) {
        lastTraffic978 = timestamp
    }

    public mutating func ingestOwnship(hasValidPosition: Bool, at timestamp: Date = Date()) {
        if hasValidPosition {
            ownshipDetected = true
            lastOwnship = timestamp
        }
    }

    public mutating func ingestStats(_ stats: SentryStatsSnapshot) {
        if let rootData = stats.rawJSON.data(using: .utf8),
           let root = try? JSONSerialization.jsonObject(with: rootData) as? [String: Any],
           let host = root["host"] as? [String: Any] {
            if let tc = host["UplinkTowerCount"] as? Int {
                uplinkTowerCount = tc
            }
            if let up = host["UplinkPkts"] as? Int, up > uplinkPacketCount {
                uplinkPacketCount = up
            }
        }
        if stats.gpsFix == true {
            ownshipDetected = true
            lastOwnship = stats.timestamp
        }
    }
}
