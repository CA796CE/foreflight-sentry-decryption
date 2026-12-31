import Foundation

// MARK: - GDL90 CRC-16-CCITT (Garmin / FAA GDL90 Public ICD)

public enum GDL90CRC {
    /// Precomputed 256-entry CRC-16-CCITT lookup table (polynomial 0x1021).
    public static let table: [UInt16] = {
        var t = [UInt16](repeating: 0, count: 256)
        for i in 0..<256 {
            var c = UInt16(i << 8)
            for _ in 0..<8 {
                if (c & 0x8000) != 0 {
                    c = (c << 1) ^ 0x1021
                } else {
                    c = c << 1
                }
            }
            t[i] = c
        }
        return t
    }()

    /// Computes GDL90 16-bit FCS over message body bytes (excluding flag and CRC bytes).
    public static func compute(_ data: Data) -> UInt16 {
        var crc: UInt16 = 0
        for byte in data {
            let idx = Int(crc >> 8)
            crc = table[idx] ^ (crc << 8) ^ UInt16(byte)
        }
        return crc
    }

    /// Validates a destuffed GDL90 payload that includes the trailing 2-byte little-endian FCS.
    public static func verify(destuffedWithCRC data: Data) -> Bool {
        guard data.count >= 3 else { return false }
        let body = data.dropLast(2)
        let expected = compute(Data(body))
        let lo = UInt16(data[data.index(data.endIndex, offsetBy: -2)])
        let hi = UInt16(data[data.index(data.endIndex, offsetBy: -1)])
        let actual = lo | (hi << 8)
        return expected == actual
    }
}

// MARK: - GDL90 Framing

public enum GDL90FrameSource: String, Codable, Sendable {
    case udpDirect = "UDP"
    case decrypted0x26 = "0x26 Decrypted"
    case transcoded = "Transcoded"
    case synthetic = "Synthetic"
    case replay = "Replay"
}

public struct GDL90Frame: Identifiable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let body: Data
    public let messageID: UInt8
    public let crcValid: Bool
    public let source: GDL90FrameSource
    public let note: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        body: Data,
        crcValid: Bool,
        source: GDL90FrameSource = .udpDirect,
        note: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.body = body
        self.messageID = body.first ?? 0
        self.crcValid = crcValid
        self.source = source
        self.note = note
    }

    public var messageName: String {
        GDL90MessageNames.name(for: messageID, body: body)
    }
}

public enum GDL90MessageNames {
    public static func name(for id: UInt8, body: Data? = nil) -> String {
        switch id {
        case 0x00: return "Heartbeat"
        case 0x07: return "Uplink Data"
        case 0x0A: return "Ownship Report"
        case 0x0B: return "Ownship Geo Alt"
        case 0x14: return "Traffic Report"
        case 0x21: return "Sentry 1090ES Raw"
        case 0x24: return "Sentry 978 UAT Raw"
        case 0x25: return "Sentry Status"
        case 0x26: return "Sentry Encrypted"
        case 0x27: return "Sentry Telemetry"
        case 0x28:
            if let b = body, b.count >= 2 {
                switch b[1] {
                case 0x00: return "Sentry AHRS"
                case 0x01: return "Sentry Baro"
                case 0x03: return "Sentry Battery"
                case 0x06: return "Sentry CO/Sensor"
                default: return String(format: "Sentry 0x28.%02X", b[1])
                }
            }
            return "Sentry AHRS"
        case 0x4C: return "Stratux AHRS"
        case 0x65:
            if let b = body, b.count >= 2 {
                if b[1] == 0x00 { return "ForeFlight ID" }
                if b[1] == 0x01 { return "ForeFlight AHRS" }
            }
            return "ForeFlight Ext"
        default:
            return String(format: "Msg 0x%02X", id)
        }
    }
}

public enum GDL90Framer {
    public static let flagByte: UInt8 = 0x7E
    public static let escapeByte: UInt8 = 0x7D
    public static let escapeXOR: UInt8 = 0x20

    /// Wraps a GDL90 message body with little-endian CRC-16-CCITT, byte stuffing, and 0x7E flags.
    public static func frame(body: Data) -> Data {
        let crc = GDL90CRC.compute(body)
        var raw = Data(capacity: body.count + 2)
        raw.append(body)
        raw.append(UInt8(crc & 0xFF))
        raw.append(UInt8((crc >> 8) & 0xFF))

        var out = Data(capacity: raw.count + 8)
        out.append(flagByte)
        for byte in raw {
            if byte == flagByte || byte == escapeByte {
                out.append(escapeByte)
                out.append(byte ^ escapeXOR)
            } else {
                out.append(byte)
            }
        }
        out.append(flagByte)
        return out
    }

    /// Destuffs a single GDL90 frame payload (without outer 0x7E flag bytes).
    public static func destuff(_ payload: Data) -> Data {
        var out = Data(capacity: payload.count)
        var i = payload.startIndex
        while i < payload.endIndex {
            let b = payload[i]
            if b == escapeByte {
                let next = payload.index(after: i)
                if next < payload.endIndex {
                    out.append(payload[next] ^ escapeXOR)
                    i = payload.index(after: next)
                } else {
                    break
                }
            } else {
                out.append(b)
                i = payload.index(after: i)
            }
        }
        return out
    }

    /// Splits a UDP datagram (or buffer) on 0x7E flags, destuffs each frame, and checks its CRC-16.
    public static func extractFrames(
        from data: Data,
        source: GDL90FrameSource = .udpDirect,
        timestamp: Date = Date()
    ) -> [GDL90Frame] {
        var frames: [GDL90Frame] = []
        var current = Data()
        var inFrame = false

        for byte in data {
            if byte == flagByte {
                if inFrame && !current.isEmpty {
                    let destuffed = destuff(current)
                    if destuffed.count >= 3 {
                        let valid = GDL90CRC.verify(destuffedWithCRC: destuffed)
                        let body = Data(destuffed.dropLast(2))
                        frames.append(GDL90Frame(timestamp: timestamp, body: body, crcValid: valid, source: source))
                    }
                    current.removeAll(keepingCapacity: true)
                }
                inFrame = true
            } else if inFrame {
                current.append(byte)
            }
        }

        // Also handle datagrams that omitted leading/trailing 0x7E if split chunks exist
        if frames.isEmpty && !data.isEmpty {
            let parts = data.split(separator: flagByte, omittingEmptySubsequences: true)
            for part in parts {
                let destuffed = destuff(Data(part))
                guard destuffed.count >= 3 else { continue }
                let valid = GDL90CRC.verify(destuffedWithCRC: destuffed)
                let body = Data(destuffed.dropLast(2))
                frames.append(GDL90Frame(timestamp: timestamp, body: body, crcValid: valid, source: source))
            }
        }

        return frames
    }
}

// MARK: - Standard GDL90 Message Encoders / Decoders

public struct GDL90Ownship: Sendable {
    public let latitude: Double
    public let longitude: Double
    public let altitudeFeet: Int?
    public let groundSpeedKnots: Int?
    public let trackDegrees: Double?
    public let callsign: String

    public static func decode0x0A(_ body: Data) -> GDL90Ownship? {
        guard body.count >= 28, body[0] == 0x0A else { return nil }
        let lat = decodeSigned24(body[5], body[6], body[7]) * (180.0 / Double(1 << 23))
        let lon = decodeSigned24(body[8], body[9], body[10]) * (180.0 / Double(1 << 23))
        let altRaw = (Int(body[11]) << 4) | (Int(body[12]) >> 4)
        let alt: Int? = (altRaw == 0xFFF) ? nil : (altRaw * 25 - 1000)
        let hvRaw = (Int(body[14]) << 4) | (Int(body[15]) >> 4)
        let gs: Int? = (hvRaw == 0xFFF) ? nil : hvRaw
        let trk = Double(body[17]) * (360.0 / 256.0)
        let callBytes = body[19..<27]
        let call = String(bytes: callBytes, encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return GDL90Ownship(
            latitude: lat,
            longitude: lon,
            altitudeFeet: alt,
            groundSpeedKnots: gs,
            trackDegrees: trk,
            callsign: call
        )
    }

    public static func encode0x0A(
        icao: UInt32 = 0xA00001,
        latitude: Double,
        longitude: Double,
        altitudeFeet: Int?,
        groundSpeedKnots: Int?,
        trackDegrees: Double?,
        verticalSpeedFPM: Int? = 0,
        callsign: String = "SENTRY"
    ) -> Data {
        var b = encodeTrafficOrOwnship(
            messageID: 0x0A,
            icao: icao,
            latitude: latitude,
            longitude: longitude,
            altitudeFeet: altitudeFeet,
            groundSpeedKnots: groundSpeedKnots,
            trackDegrees: trackDegrees,
            verticalSpeedFPM: verticalSpeedFPM,
            callsign: callsign,
            emitterCategory: 1
        )
        b[0] = 0x0A
        return b
    }

    public static func encode0x0B(geoAltitudeFeet: Int) -> Data {
        var b = Data(count: 5)
        b[0] = 0x0B
        let encoded = Int16(clamping: geoAltitudeFeet / 5)
        let u = UInt16(bitPattern: encoded)
        b[1] = UInt8((u >> 8) & 0xFF)
        b[2] = UInt8(u & 0xFF)
        b[3] = 0x00 // vertical metrics valid
        b[4] = 0x0A
        return b
    }
}

public func encodeSigned24LatLon(_ degrees: Double) -> (UInt8, UInt8, UInt8) {
    let scaled = Int(round(degrees * (Double(1 << 23) / 180.0)))
    let masked = scaled & 0xFFFFFF
    return (
        UInt8((masked >> 16) & 0xFF),
        UInt8((masked >> 8) & 0xFF),
        UInt8(masked & 0xFF)
    )
}

public func decodeSigned24(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8) -> Double {
    let raw = (Int(b0) << 16) | (Int(b1) << 8) | Int(b2)
    let signed = (raw & 0x800000) != 0 ? (raw - 0x1000000) : raw
    return Double(signed)
}

/// Encodes a standard 28-byte GDL90 Ownship (0x0A) or Traffic Report (0x14).
public func encodeTrafficOrOwnship(
    messageID: UInt8 = 0x14,
    icao: UInt32,
    latitude: Double,
    longitude: Double,
    altitudeFeet: Int?,
    groundSpeedKnots: Int?,
    trackDegrees: Double?,
    verticalSpeedFPM: Int?,
    callsign: String?,
    emitterCategory: UInt8 = 1
) -> Data {
    var b = Data(count: 28)
    b[0] = messageID
    b[1] = 0x00 // Traffic alert = 0, Address type = 0 (ADS-B ICAO)
    b[2] = UInt8((icao >> 16) & 0xFF)
    b[3] = UInt8((icao >> 8) & 0xFF)
    b[4] = UInt8(icao & 0xFF)

    let (lat0, lat1, lat2) = encodeSigned24LatLon(latitude)
    b[5] = lat0; b[6] = lat1; b[7] = lat2
    let (lon0, lon1, lon2) = encodeSigned24LatLon(longitude)
    b[8] = lon0; b[9] = lon1; b[10] = lon2

    let altEnc: Int
    if let alt = altitudeFeet {
        altEnc = max(0, min(0xFFE, (alt + 1000) / 25))
    } else {
        altEnc = 0xFFF
    }
    b[11] = UInt8((altEnc >> 4) & 0xFF)
    b[12] = UInt8(((altEnc & 0xF) << 4) | 0x09) // airborne + true track valid
    b[13] = (11 << 4) | 10 // NIC=11, NACp=10

    let hv: Int
    if let gs = groundSpeedKnots {
        hv = max(0, min(0xFFE, gs))
    } else {
        hv = 0xFFF
    }
    let vv: Int
    if let vs = verticalSpeedFPM {
        vv = Int(round(Double(vs) / 64.0)) & 0xFFF
    } else {
        vv = 0x800 // invalid vertical velocity per GDL90 ICD
    }
    b[14] = UInt8((hv >> 4) & 0xFF)
    b[15] = UInt8(((hv & 0xF) << 4) | ((vv >> 8) & 0xF))
    b[16] = UInt8(vv & 0xFF)

    if let trk = trackDegrees {
        let norm = ((trk.truncatingRemainder(dividingBy: 360.0)) + 360.0).truncatingRemainder(dividingBy: 360.0)
        b[17] = UInt8(Int(norm * 256.0 / 360.0) & 0xFF)
    } else {
        b[17] = 0
    }

    b[18] = emitterCategory

    let cleanCall = (callsign ?? "").uppercased().padding(toLength: 8, withPad: " ", startingAt: 0)
    let ascii = Array(cleanCall.utf8.prefix(8))
    for i in 0..<8 {
        b[19 + i] = i < ascii.count ? ascii[i] : 0x20
    }
    b[27] = 0x00 // Emergency/priority code = none
    return b
}

// MARK: - ForeFlight Extended GDL90 AHRS (0x65 Sub-ID 0x01)

public struct ForeFlightAHRS: Equatable, Sendable {
    public let rollDegrees: Double?
    public let pitchDegrees: Double?
    public let headingDegrees: Double?
    public let headingIsMagnetic: Bool
    public let indicatedAirspeedKnots: UInt16?
    public let trueAirspeedKnots: UInt16?

    public init(
        rollDegrees: Double?,
        pitchDegrees: Double?,
        headingDegrees: Double? = nil,
        headingIsMagnetic: Bool = false,
        indicatedAirspeedKnots: UInt16? = nil,
        trueAirspeedKnots: UInt16? = nil
    ) {
        self.rollDegrees = rollDegrees
        self.pitchDegrees = pitchDegrees
        self.headingDegrees = headingDegrees
        self.headingIsMagnetic = headingIsMagnetic
        self.indicatedAirspeedKnots = indicatedAirspeedKnots
        self.trueAirspeedKnots = trueAirspeedKnots
    }

    /// Encodes a 12-byte ForeFlight 0x65 0x01 AHRS message body (big-endian, 0.1 deg scale).
    public func encodeBody() -> Data {
        var b = Data(count: 12)
        b[0] = 0x65
        b[1] = 0x01

        let rollRaw: Int16 = {
            guard let r = rollDegrees, r.isFinite else { return 0x7FFF }
            let clamped = max(-180.0, min(180.0, r))
            return Int16(clamping: Int(round(clamped * 10.0)))
        }()
        let pitchRaw: Int16 = {
            guard let p = pitchDegrees, p.isFinite else { return 0x7FFF }
            let clamped = max(-90.0, min(90.0, p))
            return Int16(clamping: Int(round(clamped * 10.0)))
        }()

        let rollU = UInt16(bitPattern: rollRaw)
        let pitchU = UInt16(bitPattern: pitchRaw)
        b[2] = UInt8((rollU >> 8) & 0xFF)
        b[3] = UInt8(rollU & 0xFF)
        b[4] = UInt8((pitchU >> 8) & 0xFF)
        b[5] = UInt8(pitchU & 0xFF)

        let hdgU: UInt16 = {
            guard let h = headingDegrees, h.isFinite else { return 0xFFFF }
            let norm = ((h.truncatingRemainder(dividingBy: 360.0)) + 360.0).truncatingRemainder(dividingBy: 360.0)
            let tenths = UInt16(min(3600, max(0, Int(round(norm * 10.0)))))
            return headingIsMagnetic ? (tenths | 0x8000) : tenths
        }()
        b[6] = UInt8((hdgU >> 8) & 0xFF)
        b[7] = UInt8(hdgU & 0xFF)

        let iasU = indicatedAirspeedKnots ?? 0xFFFF
        b[8] = UInt8((iasU >> 8) & 0xFF)
        b[9] = UInt8(iasU & 0xFF)

        let tasU = trueAirspeedKnots ?? 0xFFFF
        b[10] = UInt8((tasU >> 8) & 0xFF)
        b[11] = UInt8(tasU & 0xFF)

        return b
    }

    /// Decodes a 12-byte ForeFlight 0x65 0x01 AHRS message body.
    public static func decodeBody(_ body: Data) -> ForeFlightAHRS? {
        guard body.count >= 12, body[0] == 0x65, body[1] == 0x01 else { return nil }
        let rollU = (UInt16(body[2]) << 8) | UInt16(body[3])
        let pitchU = (UInt16(body[4]) << 8) | UInt16(body[5])
        let hdgU = (UInt16(body[6]) << 8) | UInt16(body[7])
        let iasU = (UInt16(body[8]) << 8) | UInt16(body[9])
        let tasU = (UInt16(body[10]) << 8) | UInt16(body[11])

        let roll: Double? = (rollU == 0x7FFF) ? nil : Double(Int16(bitPattern: rollU)) / 10.0
        let pitch: Double? = (pitchU == 0x7FFF) ? nil : Double(Int16(bitPattern: pitchU)) / 10.0
        let hdg: Double? = (hdgU == 0xFFFF) ? nil : Double(hdgU & 0x7FFF) / 10.0
        let hdgMag = (hdgU != 0xFFFF) && ((hdgU & 0x8000) != 0)
        let ias: UInt16? = (iasU == 0xFFFF) ? nil : iasU
        let tas: UInt16? = (tasU == 0xFFFF) ? nil : tasU

        return ForeFlightAHRS(
            rollDegrees: roll,
            pitchDegrees: pitch,
            headingDegrees: hdg,
            headingIsMagnetic: hdgMag,
            indicatedAirspeedKnots: ias,
            trueAirspeedKnots: tas
        )
    }
}

// MARK: - Heartbeat Helper (0x00)

public enum GDL90Heartbeat {
    public static func encodeBody(gpsValid: Bool = true, timestamp: Date = Date()) -> Data {
        var b = Data(count: 7)
        b[0] = 0x00
        b[1] = gpsValid ? 0x81 : 0x01 // GPS pos valid + UAT initialized
        let cal = Calendar(identifier: .gregorian)
        let comps = cal.dateComponents(in: TimeZone(secondsFromGMT: 0)!, from: timestamp)
        let secsSinceMidnight = (comps.hour ?? 0) * 3600 + (comps.minute ?? 0) * 60 + (comps.second ?? 0)
        let ts17 = UInt32(secsSinceMidnight) & 0x1FFFF
        b[2] = UInt8(((ts17 >> 16) & 0x01) << 7) | 0x01 // UTC OK
        b[3] = UInt8(ts17 & 0xFF)
        b[4] = UInt8((ts17 >> 8) & 0xFF)
        b[5] = 0x00
        b[6] = 0x00
        return b
    }
}

// MARK: - Hex Helpers

public extension Data {
    func hexString(separatedBy separator: String = " ") -> String {
        map { String(format: "%02X", $0) }.joined(separator: separator)
    }

    init?(hexString: String) {
        let cleaned = hexString
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "0x", with: "")
            .replacingOccurrences(of: "0X", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard cleaned.count % 2 == 0, !cleaned.isEmpty else { return nil }
        var bytes = Data(capacity: cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            guard let b = UInt8(cleaned[idx..<next], radix: 16) else { return nil }
            bytes.append(b)
            idx = next
        }
        self = bytes
    }
}
