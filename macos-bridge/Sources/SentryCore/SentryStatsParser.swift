import Foundation

public struct SentryStatsSnapshot: Equatable, Sendable {
    public let timestamp: Date
    public let rollDeg: Double?
    public let pitchDeg: Double?
    public let coPPM: Double?
    public let coSensorState: Int?
    public let pressureHPa: Double?
    public let baroAltitudeM: Double?
    public let baroTempC: Double?
    public let ambientTempC: Double?
    public let batteryPercent: Double?
    public let batteryVoltageMV: Int?
    public let gpsFix: Bool?
    public let gpsFixType: Int?
    public let satellites: Int?
    public let firmwareVersion: String?
    public let uptimeSeconds: Int?
    public let packets1090ES: Int?
    public let trafficCount: Int?
    public let rawJSON: String

    public init(
        timestamp: Date = Date(),
        rollDeg: Double? = nil,
        pitchDeg: Double? = nil,
        coPPM: Double? = nil,
        coSensorState: Int? = nil,
        pressureHPa: Double? = nil,
        baroAltitudeM: Double? = nil,
        baroTempC: Double? = nil,
        ambientTempC: Double? = nil,
        batteryPercent: Double? = nil,
        batteryVoltageMV: Int? = nil,
        gpsFix: Bool? = nil,
        gpsFixType: Int? = nil,
        satellites: Int? = nil,
        firmwareVersion: String? = nil,
        uptimeSeconds: Int? = nil,
        packets1090ES: Int? = nil,
        trafficCount: Int? = nil,
        rawJSON: String
    ) {
        self.timestamp = timestamp
        self.rollDeg = rollDeg
        self.pitchDeg = pitchDeg
        self.coPPM = coPPM
        self.coSensorState = coSensorState
        self.pressureHPa = pressureHPa
        self.baroAltitudeM = baroAltitudeM
        self.baroTempC = baroTempC
        self.ambientTempC = ambientTempC
        self.batteryPercent = batteryPercent
        self.batteryVoltageMV = batteryVoltageMV
        self.gpsFix = gpsFix
        self.gpsFixType = gpsFixType
        self.satellites = satellites
        self.firmwareVersion = firmwareVersion
        self.uptimeSeconds = uptimeSeconds
        self.packets1090ES = packets1090ES
        self.trafficCount = trafficCount
        self.rawJSON = rawJSON
    }
}

/// JSON parser for ws://192.168.4.1/stats payloads (verified on Sentry 1.0.37-Sentry-MY23 and generic variants).
public enum SentryStatsParser {
    public static func parse(_ jsonString: String, timestamp: Date = Date()) -> SentryStatsSnapshot? {
        guard let data = jsonString.data(using: .utf8),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }

        let pretty: String = {
            if let prettyData = try? JSONSerialization.data(withJSONObject: root, options: [.prettyPrinted, .sortedKeys]),
               let s = String(data: prettyData, encoding: .utf8) {
                return s
            }
            return jsonString
        }()

        let sensor = root["sensor"] as? [String: Any]
        let imu = (sensor?["imu"] as? [String: Any]) ?? (root["imu"] as? [String: Any]) ?? (root["ahrs"] as? [String: Any])
        let baro = (sensor?["baro"] as? [String: Any]) ?? (sensor?["pressure"] as? [String: Any])
        let ats = sensor?["ats"] as? [String: Any]
        let coObj = (sensor?["co"] as? [String: Any]) ?? (root["co"] as? [String: Any])
        let battery = (root["battery"] as? [String: Any]) ?? (root["power"] as? [String: Any])
        let host = root["host"] as? [String: Any]
        let hostGPS = host?["GPS"] as? [String: Any]
        let gps = hostGPS ?? (root["gps"] as? [String: Any])
        let traffic = root["traffic"] as? [String: Any]

        let roll = asDouble(imu?["roll"])
        let pitch = asDouble(imu?["pitch"])

        let co = asDouble(root["CO_SENSOR_PPM"])
            ?? asDouble(coObj?["ppm"])
            ?? asDouble(coObj?["value"])
            ?? asDouble(sensor?["co"])
            ?? asDouble(root["coPPM"])
        let coState = asInt(root["CO_SENSOR_STATE"])

        let pressure = asDouble(baro?["pressure_mbar"])
            ?? asDouble(baro?["pressure"])
            ?? asDouble(baro?["hpa"])
            ?? asDouble(sensor?["pressure"])
            ?? asDouble(root["pressure"])
        let baroAltM = asDouble(baro?["altitude_m"])
        let baroTempC = asDouble(baro?["temp_c"])
        let ambientTempC = asDouble(ats?["temp_c"])

        let battPct = asDouble(root["batteryCapacity_%"])
            ?? asDouble(battery?["percent"])
            ?? asDouble(battery?["soc"])
            ?? asDouble(battery?["level"])
            ?? asDouble(root["batteryPercent"])
        let battMV = asInt(root["batteryVoltage_mv"]) ?? asInt(battery?["voltage_mv"])

        let fixType = asInt(gps?["FixType"]) ?? asInt(gps?["fixType"])
        let gpsFix: Bool? = {
            if let ft = fixType { return ft > 0 }
            if let b = gps?["fix"] as? Bool { return b }
            if let n = asDouble(gps?["fix"]) { return n > 0 }
            if let s = gps?["status"] as? String { return s.lowercased().contains("fix") || s.lowercased() == "ok" }
            return nil
        }()
        let sats = asInt(gps?["NumSats"])
            ?? asInt(gps?["satellites"])
            ?? asInt(gps?["sats"])
            ?? asInt(gps?["numSV"])

        let fw = (root["deviceVersion"] as? String)
            ?? (root["firmware"] as? String)
            ?? (root["version"] as? String)
            ?? ((root["system"] as? [String: Any])?["firmware"] as? String)

        let uptime = asInt(root["uptime_s"])
        let pkts1090 = asInt(host?["1090esPkts"])
        let trafficCnt = asInt(traffic?["numTrafficElements"])

        return SentryStatsSnapshot(
            timestamp: timestamp,
            rollDeg: roll,
            pitchDeg: pitch,
            coPPM: co,
            coSensorState: coState,
            pressureHPa: pressure,
            baroAltitudeM: baroAltM,
            baroTempC: baroTempC,
            ambientTempC: ambientTempC,
            batteryPercent: battPct,
            batteryVoltageMV: battMV,
            gpsFix: gpsFix,
            gpsFixType: fixType,
            satellites: sats,
            firmwareVersion: fw,
            uptimeSeconds: uptime,
            packets1090ES: pkts1090,
            trafficCount: trafficCnt,
            rawJSON: pretty
        )
    }

    private static func asDouble(_ any: Any?) -> Double? {
        if let d = any as? Double { return d }
        if let i = any as? Int { return Double(i) }
        if let n = any as? NSNumber { return n.doubleValue }
        if let s = any as? String { return Double(s) }
        return nil
    }

    private static func asInt(_ any: Any?) -> Int? {
        if let i = any as? Int { return i }
        if let d = any as? Double { return Int(d) }
        if let n = any as? NSNumber { return n.intValue }
        if let s = any as? String { return Int(s) }
        return nil
    }
}
