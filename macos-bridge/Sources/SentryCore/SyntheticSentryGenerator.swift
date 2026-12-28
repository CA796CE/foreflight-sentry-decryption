import Foundation

/// Generates a realistic synthetic Sentry stream (UDP GDL90 frames + /stats JSON)
/// for bench/UI verification before connecting to physical Sentry hardware.
public final class SyntheticSentryGenerator {
    private var tick: Int = 0
    private let baseLat = 10.0000 // arbitrary synthetic origin
    private let baseLon = 20.0000

    public init() {}

    public func reset() {
        tick = 0
    }

    /// Generates one 5 Hz batch of framed GDL90 datagrams and optional /stats JSON.
    /// When encryptWithKey is non-nil, wraps the 0x28 AHRS and 0x0A ownship inside AES-128-ECB-CTS 0x26 frames.
    public func nextStep(encryptWithKey: Data?) -> (datagrams: [Data], statsJSON: String?) {
        tick += 1
        let t = Double(tick) * 0.2 // 5 Hz step
        var datagrams: [Data] = []

        // Smooth banking turn and gentle pitch oscillation
        let rollDeg = 22.0 * sin(t * 0.45)
        let pitchDeg = 6.5 * sin(t * 0.30) + 1.5
        let yawDeg = (t * 6.0).truncatingRemainder(dividingBy: 360.0)

        // 0x28 Subtype 0 AHRS at 5 Hz
        let ahrsBody = AHRS0x28Decoder.encodeForTesting(
            rollDeg: rollDeg,
            pitchDeg: pitchDeg,
            yawDeg: yawDeg,
            accel: (Float(0.05 * sin(t)), Float(0.35 * sin(t * 0.45)), -0.98),
            gyro: (Float(0.15 * cos(t * 0.45)), Float(0.05 * cos(t * 0.30)), 0.08),
            orientationFlag: 1
        )
        if let key = encryptWithKey, let enc = SentryDecryptor.encrypt0x26Body(innerBody: ahrsBody, envelopeByte: 0x00, key: key) {
            datagrams.append(GDL90Framer.frame(body: enc))
        } else {
            datagrams.append(GDL90Framer.frame(body: ahrsBody))
        }

        // 1 Hz standard messages + 0x25 ID + 0x21 raw traffic
        if tick % 5 == 1 {
            // Heartbeat
            datagrams.append(GDL90Framer.frame(body: GDL90Heartbeat.encodeBody(gpsValid: true)))

            // 0x25 Identification
            var id25 = Data([0x25, 0x01, 0x01, 0x00, 0x20, 0x03]) // fw 1.0.32, hw 3
            var serial: UInt64 = 0x0000_0000_1234_5678
            withUnsafeBytes(of: &serial) { id25.append(contentsOf: $0) }
            id25.append(contentsOf: [UInt8](repeating: 0xFF, count: 12))
            datagrams.append(GDL90Framer.frame(body: id25))

            // Ownship 0x0A + Geo Alt 0x0B
            let ownLat = baseLat + 0.01 * sin(t * 0.05)
            let ownLon = baseLon + 0.01 * cos(t * 0.05)
            let ownBody = GDL90Ownship.encode0x0A(
                icao: 0xAB1234,
                latitude: ownLat,
                longitude: ownLon,
                altitudeFeet: 4500,
                groundSpeedKnots: 145,
                trackDegrees: yawDeg,
                callsign: "TEST01"
            )
            if let key = encryptWithKey, let enc = SentryDecryptor.encrypt0x26Body(innerBody: ownBody, envelopeByte: 0x00, key: key) {
                datagrams.append(GDL90Framer.frame(body: enc))
            } else {
                datagrams.append(GDL90Framer.frame(body: ownBody))
            }
            datagrams.append(GDL90Framer.frame(body: GDL90Ownship.encode0x0B(geoAltitudeFeet: 4550)))

            // Synthetic 0x21 raw 1090ES traffic targets
            let planes: [(UInt32, String, Double, Double, Int, Int, Double)] = [
                (0xA12345, "TEST03", baseLat + 0.045, baseLon - 0.030 + 0.002 * sin(t * 0.1), 8500, 245, 110),
                (0xA67890, "TEST02", baseLat - 0.025, baseLon + 0.040 + 0.001 * cos(t * 0.1), 3200, 118, 285),
                (0xAC0FFEE, "TEST04", baseLat + 0.060, baseLon + 0.020, 11200, 290, 42)
            ]
            for (icao, call, lat, lon, alt, gs, trk) in planes {
                let hdr = Data([0x21, 0x00, 0x00, 0x00])
                let csFrame = hdr + TrafficTranscoder.encodeSyntheticDF17Callsign(icao: icao, callsign: call)
                let velFrame = hdr + TrafficTranscoder.encodeSyntheticDF17Velocity(icao: icao, gsKnots: gs, trackDeg: trk, vsFPM: 0)
                let posFrame = hdr + TrafficTranscoder.encodeSyntheticDF17Position(icao: icao, lat: lat, lon: lon, altitudeFeet: alt)
                datagrams.append(GDL90Framer.frame(body: csFrame))
                datagrams.append(GDL90Framer.frame(body: velFrame))
                datagrams.append(GDL90Framer.frame(body: posFrame))
            }
        }

        // /stats JSON at ~2.5 Hz
        var statsJSON: String? = nil
        if tick % 2 == 0 {
            let obj: [String: Any] = [
                "firmware": "1.0.32-sim",
                "sensor": [
                    "imu": ["roll": round(rollDeg * 100) / 100, "pitch": round(pitchDeg * 100) / 100],
                    "co": ["ppm": 0.0],
                    "baro": ["pressure": 1013.25]
                ],
                "battery": ["percent": 87],
                "gps": ["fix": true, "satellites": 11]
            ]
            if let data = try? JSONSerialization.data(withJSONObject: obj),
               let str = String(data: data, encoding: .utf8) {
                statsJSON = str
            }
        }

        return (datagrams, statsJSON)
    }
}
