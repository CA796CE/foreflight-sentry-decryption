import Foundation

public struct TrafficTarget: Identifiable, Equatable, Sendable {
    public var id: UInt32 { icao }
    public let icao: UInt32
    public var callsign: String?
    public var latitude: Double?
    public var longitude: Double?
    public var altitudeFeet: Int?
    public var groundSpeedKnots: Int?
    public var trackDegrees: Double?
    public var verticalSpeedFPM: Int?
    public var source: String
    public var lastSeen: Date

    public var icaoHex: String {
        String(format: "%06X", icao)
    }
}

/// Clean-room Mode-S Extended Squitter (DF17/DF18) & 978 UAT transcoder for Sentry 0x21 / 0x24 messages.
/// Emits standard 28-byte GDL90 0x14 Traffic Reports.
/// Sentry 0x21 wire offset (body[4..<18] = 14-byte 112-bit Mode-S frame) follows MIT-licensed
/// CA796CE/foreflight-sentry-decryption documentation.
public final class TrafficTranscoder {
    private static let callsignCharset = Array("#ABCDEFGHIJKLMNOPQRSTUVWXYZ##### ###############0123456789######")

    public private(set) var targets: [UInt32: TrafficTarget] = [:]
    public var ownshipReference: (lat: Double, lon: Double)?

    public init() {}

    public func updateOwnshipReference(lat: Double, lon: Double) {
        if abs(lat) > 0.0001 || abs(lon) > 0.0001 {
            ownshipReference = (lat, lon)
        }
    }

    public func reset() {
        targets.removeAll()
        ownshipReference = nil
    }

    /// Processes a Sentry 0x21 raw 1090ES frame and returns a standard 28-byte GDL90 0x14 body when position is decoded.
    public func process0x21(_ body: Data, timestamp: Date = Date()) -> Data? {
        guard body.count >= 18, body[0] == 0x21 else { return nil }
        let msg = Data(body[body.index(body.startIndex, offsetBy: 4) ..< body.index(body.startIndex, offsetBy: 18)])
        return processModeS112(msg, source: "1090ES (0x21)", timestamp: timestamp)
    }

    /// Processes a 14-byte (112-bit) Mode-S DF17/DF18 Extended Squitter frame.
    public func processModeS112(_ msg: Data, source: String = "1090ES", timestamp: Date = Date()) -> Data? {
        guard msg.count == 14 else { return nil }
        let df = (msg[0] >> 3) & 0x1F
        guard df == 17 || df == 18 else { return nil }

        let icao = (UInt32(msg[1]) << 16) | (UInt32(msg[2]) << 8) | UInt32(msg[3])
        let tc = (msg[4] >> 3) & 0x1F

        var target = targets[icao] ?? TrafficTarget(icao: icao, source: source, lastSeen: timestamp)
        target.lastSeen = timestamp
        target.source = source

        var emitted0x14: Data? = nil

        if (1...4).contains(tc) {
            target.callsign = decodeCallsign(msg)
        } else if tc == 19 {
            if let vel = decodeVelocity(msg) {
                target.groundSpeedKnots = vel.gsKnots
                target.trackDegrees = vel.trackDeg
                target.verticalSpeedFPM = vel.vsFPM
            }
        } else if (9...18).contains(tc) || (20...22).contains(tc) {
            target.altitudeFeet = decodeAltitude(msg, tc: tc)
            if let ref = ownshipReference,
               let pos = decodeCPRLocal(msg: msg, refLat: ref.lat, refLon: ref.lon) {
                target.latitude = pos.lat
                target.longitude = pos.lon
                emitted0x14 = encodeTrafficOrOwnship(
                    messageID: 0x14,
                    icao: icao,
                    latitude: pos.lat,
                    longitude: pos.lon,
                    altitudeFeet: target.altitudeFeet,
                    groundSpeedKnots: target.groundSpeedKnots,
                    trackDegrees: target.trackDegrees,
                    verticalSpeedFPM: target.verticalSpeedFPM,
                    callsign: target.callsign,
                    emitterCategory: 1
                )
            }
        }

        targets[icao] = target
        return emitted0x14
    }

    /// Processes a Sentry 0x24 raw 978 UAT ADS-B frame (4-byte Sentry header + >=18-byte UAT ADS-B payload).
    public func process0x24(_ body: Data, timestamp: Date = Date()) -> Data? {
        guard body.count >= 22, body[0] == 0x24 else { return nil }
        let uat = Data(body.dropFirst(4))
        guard uat.count >= 18 else { return nil }

        let icao = (UInt32(uat[1]) << 16) | (UInt32(uat[2]) << 8) | UInt32(uat[3])
        guard icao != 0 else { return nil }

        let latRaw = (UInt32(uat[4]) << 15) | (UInt32(uat[5]) << 7) | (UInt32(uat[6]) >> 1)
        let lonRaw = ((UInt32(uat[6]) & 0x01) << 23) | (UInt32(uat[7]) << 15) | (UInt32(uat[8]) << 7) | (UInt32(uat[9]) >> 1)
        let latSigned = (latRaw & 0x400000) != 0 ? Int(latRaw) - 0x800000 : Int(latRaw)
        let lonSigned = (lonRaw & 0x800000) != 0 ? Int(lonRaw) - 0x1000000 : Int(lonRaw)

        let lat = Double(latSigned) * (360.0 / Double(1 << 24))
        let lon = Double(lonSigned) * (360.0 / Double(1 << 24))
        guard abs(lat) <= 90.0, abs(lon) <= 180.0, (abs(lat) > 0.0001 || abs(lon) > 0.0001) else {
            return nil
        }

        let altRaw = ((Int(uat[10]) << 4) | (Int(uat[11]) >> 4)) & 0xFFF
        let alt: Int? = (altRaw == 0) ? nil : (altRaw * 25 - 1025)

        var target = targets[icao] ?? TrafficTarget(icao: icao, source: "978 UAT (0x24)", lastSeen: timestamp)
        target.latitude = lat
        target.longitude = lon
        target.altitudeFeet = alt
        target.source = "978 UAT (0x24)"
        target.lastSeen = timestamp
        targets[icao] = target

        return encodeTrafficOrOwnship(
            messageID: 0x14,
            icao: icao,
            latitude: lat,
            longitude: lon,
            altitudeFeet: alt,
            groundSpeedKnots: target.groundSpeedKnots,
            trackDegrees: target.trackDegrees,
            verticalSpeedFPM: target.verticalSpeedFPM,
            callsign: target.callsign,
            emitterCategory: 1
        )
    }

    /// Updates target table from an already-decoded standard GDL90 0x14 Traffic Report.
    public func ingestStandard0x14(_ body: Data, timestamp: Date = Date()) {
        guard body.count >= 28, body[0] == 0x14 else { return }
        let icao = (UInt32(body[2]) << 16) | (UInt32(body[3]) << 8) | UInt32(body[4])
        let lat = decodeSigned24(body[5], body[6], body[7]) * (180.0 / Double(1 << 23))
        let lon = decodeSigned24(body[8], body[9], body[10]) * (180.0 / Double(1 << 23))
        let altRaw = (Int(body[11]) << 4) | (Int(body[12]) >> 4)
        let alt: Int? = (altRaw == 0xFFF) ? nil : (altRaw * 25 - 1000)
        let hvRaw = (Int(body[14]) << 4) | (Int(body[15]) >> 4)
        let gs: Int? = (hvRaw == 0xFFF) ? nil : hvRaw
        let trk = Double(body[17]) * (360.0 / 256.0)
        let call = String(bytes: body[19..<27], encoding: .ascii)?.trimmingCharacters(in: .whitespacesAndNewlines)

        targets[icao] = TrafficTarget(
            icao: icao,
            callsign: call?.isEmpty == true ? nil : call,
            latitude: lat,
            longitude: lon,
            altitudeFeet: alt,
            groundSpeedKnots: gs,
            trackDegrees: trk,
            verticalSpeedFPM: nil,
            source: "GDL90 0x14",
            lastSeen: timestamp
        )
    }

    // MARK: - Mode-S Field Decoders

    private func decodeCallsign(_ msg: Data) -> String {
        let b5 = UInt64(msg[5]), b6 = UInt64(msg[6]), b7 = UInt64(msg[7])
        let b8 = UInt64(msg[8]), b9 = UInt64(msg[9]), b10 = UInt64(msg[10])
        let bits: UInt64 = (b5 << 40) | (b6 << 32) | (b7 << 24) | (b8 << 16) | (b9 << 8) | b10
        var out = ""
        for i in 0..<8 {
            let shift = UInt64((7 - i) * 6)
            let idx = Int((bits >> shift) & 0x3F)
            out.append(Self.callsignCharset[idx])
        }
        return out.replacingOccurrences(of: "#", with: "").trimmingCharacters(in: .whitespaces)
    }

    private func decodeAltitude(_ msg: Data, tc: UInt8) -> Int? {
        let altBits = (Int(msg[5]) << 4) | (Int(msg[6]) >> 4)
        if altBits == 0 { return nil }
        if (20...22).contains(tc) {
            return Int(round(Double(altBits) * 3.28084))
        }
        let qBit = (altBits & 0x10) != 0
        if qBit {
            let n = ((altBits & 0xFE0) >> 1) | (altBits & 0x0F)
            return n * 25 - 1000
        }
        return nil
    }

    private func decodeVelocity(_ msg: Data) -> (gsKnots: Int, trackDeg: Double, vsFPM: Int?)? {
        let subtype = msg[4] & 0x07
        guard subtype == 1 || subtype == 2 else { return nil }
        let scale = (subtype == 2) ? 4.0 : 1.0

        let ewDir = (msg[5] & 0x04) != 0
        let ewVelRaw = ((Int(msg[5] & 0x03) << 8) | Int(msg[6]))
        let nsDir = (msg[7] & 0x80) != 0
        let nsVelRaw = ((Int(msg[7] & 0x7F) << 3) | (Int(msg[8]) >> 5))

        guard ewVelRaw > 0, nsVelRaw > 0 else { return nil }
        let vx = Double(ewVelRaw - 1) * (ewDir ? -1.0 : 1.0) * scale
        let vy = Double(nsVelRaw - 1) * (nsDir ? -1.0 : 1.0) * scale

        let gs = Int(round(hypot(vx, vy)))
        var trk = atan2(vx, vy) * 180.0 / .pi
        if trk < 0 { trk += 360.0 }

        let vrSign = (msg[8] & 0x08) != 0
        let vrRaw = ((Int(msg[8] & 0x07) << 6) | (Int(msg[9]) >> 2))
        let vs: Int? = (vrRaw == 0) ? nil : (vrRaw - 1) * 64 * (vrSign ? -1 : 1)

        return (gs, trk, vs)
    }

    private func decodeCPRLocal(msg: Data, refLat: Double, refLon: Double) -> (lat: Double, lon: Double)? {
        let isOdd = (msg[6] & 0x04) != 0
        let cprLatRaw = ((Int(msg[6] & 0x03) << 15) | (Int(msg[7]) << 7) | (Int(msg[8]) >> 1))
        let cprLonRaw = ((Int(msg[8] & 0x01) << 16) | (Int(msg[9]) << 8) | Int(msg[10]))

        let cprLat = Double(cprLatRaw) / 131072.0
        let cprLon = Double(cprLonRaw) / 131072.0

        let dLat = 360.0 / (isOdd ? 59.0 : 60.0)
        let j = floor(refLat / dLat) + floor(0.5 + (mod(refLat, dLat) / dLat) - cprLat)
        let lat = dLat * (j + cprLat)
        guard lat >= -90.0 && lat <= 90.0 else { return nil }

        let nlVal = max(1, Self.cprNL(lat) - (isOdd ? 1 : 0))
        let dLon = 360.0 / Double(nlVal)
        let m = floor(refLon / dLon) + floor(0.5 + (mod(refLon, dLon) / dLon) - cprLon)
        var lon = dLon * (m + cprLon)
        if lon > 180.0 { lon -= 360.0 }
        if lon < -180.0 { lon += 360.0 }

        return (lat, lon)
    }

    private func mod(_ x: Double, _ y: Double) -> Double {
        let r = x.truncatingRemainder(dividingBy: y)
        return r >= 0 ? r : r + y
    }

    public static func cprNL(_ lat: Double) -> Int {
        let absLat = abs(lat)
        if absLat >= 87.0 { return 1 }
        if absLat == 0.0 { return 59 }
        let nz = 15.0
        let a = 1.0 - cos(.pi / (2.0 * nz))
        let b = pow(cos(absLat * .pi / 180.0), 2.0)
        let val = 1.0 - a / b
        if val <= -1.0 { return 1 }
        if val >= 1.0 { return 59 }
        return max(1, Int(floor(2.0 * .pi / acos(val))))
    }

    public static func encodeSyntheticDF17Position(
        icao: UInt32,
        lat: Double,
        lon: Double,
        altitudeFeet: Int,
        isOdd: Bool = false
    ) -> Data {
        var msg = Data(count: 14)
        msg[0] = (17 << 3) | 5
        msg[1] = UInt8((icao >> 16) & 0xFF)
        msg[2] = UInt8((icao >> 8) & 0xFF)
        msg[3] = UInt8(icao & 0xFF)
        msg[4] = (11 << 3)

        let n = max(0, min(0x7FF, (altitudeFeet + 1000) / 25))
        let altBits = ((n & 0x7F0) << 1) | 0x10 | (n & 0x0F)
        msg[5] = UInt8((altBits >> 4) & 0xFF)

        let dLat = 360.0 / (isOdd ? 59.0 : 60.0)
        let yz = Int(floor(131072.0 * ((lat.truncatingRemainder(dividingBy: dLat) + dLat).truncatingRemainder(dividingBy: dLat) / dLat) + 0.5)) & 0x1FFFF
        let nlVal = max(1, cprNL(lat) - (isOdd ? 1 : 0))
        let dLon = 360.0 / Double(nlVal)
        let xz = Int(floor(131072.0 * ((lon.truncatingRemainder(dividingBy: dLon) + dLon).truncatingRemainder(dividingBy: dLon) / dLon) + 0.5)) & 0x1FFFF

        msg[6] = UInt8(((altBits & 0x0F) << 4) | (isOdd ? 0x04 : 0x00) | ((yz >> 15) & 0x03))
        msg[7] = UInt8((yz >> 7) & 0xFF)
        msg[8] = UInt8(((yz & 0x7F) << 1) | ((xz >> 16) & 0x01))
        msg[9] = UInt8((xz >> 8) & 0xFF)
        msg[10] = UInt8(xz & 0xFF)
        return msg
    }

    public static func encodeSyntheticDF17Callsign(icao: UInt32, callsign: String) -> Data {
        var msg = Data(count: 14)
        msg[0] = (17 << 3) | 5
        msg[1] = UInt8((icao >> 16) & 0xFF)
        msg[2] = UInt8((icao >> 8) & 0xFF)
        msg[3] = UInt8(icao & 0xFF)
        msg[4] = (4 << 3)

        let padded = callsign.uppercased().padding(toLength: 8, withPad: " ", startingAt: 0)
        var bits: UInt64 = 0
        for ch in padded.prefix(8) {
            let idx = callsignCharset.firstIndex(of: ch) ?? 32
            bits = (bits << 6) | UInt64(idx & 0x3F)
        }
        msg[5] = UInt8((bits >> 40) & 0xFF)
        msg[6] = UInt8((bits >> 32) & 0xFF)
        msg[7] = UInt8((bits >> 24) & 0xFF)
        msg[8] = UInt8((bits >> 16) & 0xFF)
        msg[9] = UInt8((bits >> 8) & 0xFF)
        msg[10] = UInt8(bits & 0xFF)
        return msg
    }

    public static func encodeSyntheticDF17Velocity(icao: UInt32, gsKnots: Int, trackDeg: Double, vsFPM: Int) -> Data {
        var msg = Data(count: 14)
        msg[0] = (17 << 3) | 5
        msg[1] = UInt8((icao >> 16) & 0xFF)
        msg[2] = UInt8((icao >> 8) & 0xFF)
        msg[3] = UInt8(icao & 0xFF)
        msg[4] = (19 << 3) | 1

        let rad = trackDeg * .pi / 180.0
        let vx = Double(gsKnots) * sin(rad)
        let vy = Double(gsKnots) * cos(rad)
        let ewDir: UInt8 = vx < 0 ? 1 : 0
        let nsDir: UInt8 = vy < 0 ? 1 : 0
        let ewVel = max(1, min(1023, Int(round(abs(vx))) + 1))
        let nsVel = max(1, min(1023, Int(round(abs(vy))) + 1))

        msg[5] = (ewDir << 2) | UInt8((ewVel >> 8) & 0x03)
        msg[6] = UInt8(ewVel & 0xFF)
        msg[7] = (nsDir << 7) | UInt8((nsVel >> 3) & 0x7F)

        let vrSign: UInt8 = vsFPM < 0 ? 1 : 0
        let vrVal = max(1, min(511, Int(round(Double(abs(vsFPM)) / 64.0)) + 1))
        msg[8] = UInt8((nsVel & 0x07) << 5) | (vrSign << 3) | UInt8((vrVal >> 6) & 0x07)
        msg[9] = UInt8((vrVal & 0x3F) << 2)
        return msg
    }
}
