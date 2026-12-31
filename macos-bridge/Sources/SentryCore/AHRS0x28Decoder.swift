import Foundation

/// ForeFlight-compatible Sentry mount locations.
/// "Sentry should be mounted vertically on a side window with the LED indicators facing up
///  or flat on the dash with the LED indicators facing towards the nose of the aircraft."
public enum SentryMountLocation: String, CaseIterable, Identifiable, Codable, Sendable {
    case leftWindow = "Left Window"
    case dash = "Dash"
    case rightWindow = "Right Window"

    public var id: String { rawValue }

    /// Unit quaternion q_mount describing the Sentry's body orientation relative to a level Dash frame.
    /// Body frame: +X = right wing (pitch axis), +Y = nose (roll axis), +Z = up (yaw axis).
    /// To recover aircraft attitude from sensor quaternion: q_aircraft = q_sensor * q_mount.conjugate.
    public var mountQuaternion: (w: Double, x: Double, y: Double, z: Double) {
        let s = sqrt(0.5) // sin(45 deg) = cos(45 deg)
        switch self {
        case .dash:
            return (1.0, 0.0, 0.0, 0.0)
        case .leftWindow:
            // Pitch +90 deg around X (LEDs up), then Yaw -90 deg around Z (top face pointing right into cabin)
            // q_z(-90) * q_x(+90) = (0.5, 0.5, -0.5, -0.5)
            return (0.5, 0.5, -0.5, -0.5)
        case .rightWindow:
            // Pitch +90 deg around X (LEDs up), then Yaw +90 deg around Z (top face pointing left into cabin)
            // q_z(+90) * q_x(+90) = (0.5, 0.5, 0.5, 0.5)
            _ = s
            return (0.5, 0.5, 0.5, 0.5)
        }
    }
}

public struct AHRSCalibration: Equatable, Codable, Sendable {
    public var mountLocation: SentryMountLocation
    public var swapAxes: Bool
    public var invertRoll: Bool
    public var invertPitch: Bool
    public var rollOffsetDeg: Double
    public var pitchOffsetDeg: Double
    /// Fine user trim adjustments (ForeFlight 4-way pitch/bank trim arrows, 0.5 deg steps).
    public var rollTrimDeg: Double
    public var pitchTrimDeg: Double

    public init(
        mountLocation: SentryMountLocation = .dash,
        swapAxes: Bool = false,
        invertRoll: Bool = false,
        invertPitch: Bool = false,
        rollOffsetDeg: Double = 0.0,
        pitchOffsetDeg: Double = 0.0,
        rollTrimDeg: Double = 0.0,
        pitchTrimDeg: Double = 0.0
    ) {
        self.mountLocation = mountLocation
        self.swapAxes = swapAxes
        self.invertRoll = invertRoll
        self.invertPitch = invertPitch
        self.rollOffsetDeg = rollOffsetDeg
        self.pitchOffsetDeg = pitchOffsetDeg
        self.rollTrimDeg = rollTrimDeg
        self.pitchTrimDeg = pitchTrimDeg
    }

    public func apply(rawRoll: Double, rawPitch: Double) -> (roll: Double, pitch: Double) {
        var r = swapAxes ? rawPitch : rawRoll
        var p = swapAxes ? rawRoll : rawPitch
        if invertRoll { r = -r }
        if invertPitch { p = -p }
        return (r - rollOffsetDeg + rollTrimDeg, p - pitchOffsetDeg + pitchTrimDeg)
    }

    /// Computes offsets so the current raw reading becomes 0 deg roll and 0 deg pitch (preserving or resetting trim).
    public mutating func zeroLevel(currentRawRoll: Double, currentRawPitch: Double, clearTrim: Bool = false) {
        let base = AHRSCalibration(mountLocation: mountLocation, swapAxes: swapAxes, invertRoll: invertRoll, invertPitch: invertPitch)
        let (r, p) = base.apply(rawRoll: currentRawRoll, rawPitch: currentRawPitch)
        rollOffsetDeg = r
        pitchOffsetDeg = p
        if clearTrim {
            rollTrimDeg = 0.0
            pitchTrimDeg = 0.0
        }
    }
}

/// Detects when the Sentry is stationary for >= 2 seconds to support ForeFlight-style "Auto Zero Pitch & Bank".
public final class AutoZeroDetector {
    private var samples: [(time: Date, roll: Double, pitch: Double)] = []
    private var hasAutoZeroedWhileStationary = false
    private let windowSeconds: TimeInterval
    private let maxSpreadDeg: Double
    private let rearmDeltaDeg: Double

    public init(windowSeconds: TimeInterval = 2.0, maxSpreadDeg: Double = 0.35, rearmDeltaDeg: Double = 3.0) {
        self.windowSeconds = windowSeconds
        self.maxSpreadDeg = maxSpreadDeg
        self.rearmDeltaDeg = rearmDeltaDeg
    }

    public func reset() {
        samples.removeAll()
        hasAutoZeroedWhileStationary = false
    }

    /// Returns true once when the unit has remained stationary for the full window.
    public func ingest(roll: Double, pitch: Double, gyroMagDegPerSec: Double? = nil, at timestamp: Date = Date()) -> Bool {
        samples.append((timestamp, roll, pitch))
        let cutoff = timestamp.addingTimeInterval(-windowSeconds * 1.25)
        samples.removeAll { $0.time < cutoff }

        guard let first = samples.first, timestamp.timeIntervalSince(first.time) >= windowSeconds * 0.9, samples.count >= 4 else {
            return false
        }

        let rolls = samples.map(\.roll)
        let pitches = samples.map(\.pitch)
        let rollSpread = (rolls.max() ?? 0) - (rolls.min() ?? 0)
        let pitchSpread = (pitches.max() ?? 0) - (pitches.min() ?? 0)

        if rollSpread > rearmDeltaDeg || pitchSpread > rearmDeltaDeg {
            hasAutoZeroedWhileStationary = false
            return false
        }

        let gyroQuiet = (gyroMagDegPerSec ?? 0.0) < 2.0
        if !hasAutoZeroedWhileStationary && rollSpread <= maxSpreadDeg && pitchSpread <= maxSpreadDeg && gyroQuiet {
            hasAutoZeroedWhileStationary = true
            return true
        }
        return false
    }
}

public struct AHRS0x28Reading: Equatable, Sendable {
    public let subtype: UInt8
    public let qw: Double
    public let qx: Double
    public let qy: Double
    public let qz: Double
    public let accelX: Double?
    public let accelY: Double?
    public let accelZ: Double?
    public let gyroX: Double?
    public let gyroY: Double?
    public let gyroZ: Double?
    public let orientationFlag: UInt8?

    public let rawRollDeg: Double
    public let rawPitchDeg: Double
    public let rawYawDeg: Double

    public init(
        subtype: UInt8,
        qw: Double, qx: Double, qy: Double, qz: Double,
        accelX: Double? = nil, accelY: Double? = nil, accelZ: Double? = nil,
        gyroX: Double? = nil, gyroY: Double? = nil, gyroZ: Double? = nil,
        orientationFlag: UInt8? = nil
    ) {
        self.subtype = subtype
        self.qw = qw; self.qx = qx; self.qy = qy; self.qz = qz
        self.accelX = accelX; self.accelY = accelY; self.accelZ = accelZ
        self.gyroX = gyroX; self.gyroY = gyroY; self.gyroZ = gyroZ
        self.orientationFlag = orientationFlag

        let euler = Self.eulerFromQuaternion(w: qw, x: qx, y: qy, z: qz)
        self.rawRollDeg = euler.roll
        self.rawPitchDeg = euler.pitch
        self.rawYawDeg = euler.yaw
    }

    public var gyroMagnitudeDegPerSec: Double? {
        guard let gx = gyroX, let gy = gyroY, let gz = gyroZ else { return nil }
        return sqrt(gx*gx + gy*gy + gz*gz)
    }

    /// Computes roll/pitch/yaw after applying the selected ForeFlight mount rotation (Dash / Left Window / Right Window).
    public func eulerDegrees(for mount: SentryMountLocation) -> (roll: Double, pitch: Double, yaw: Double) {
        if mount == .dash {
            return (rawRollDeg, rawPitchDeg, rawYawDeg)
        }
        let m = mount.mountQuaternion
        // Conjugate of unit mount quaternion
        let mc = (w: m.w, x: -m.x, y: -m.y, z: -m.z)
        let q = Self.multiplyQuaternions((qw, qx, qy, qz), mc)
        return Self.eulerFromQuaternion(w: q.w, x: q.x, y: q.y, z: q.z)
    }

    public static func multiplyQuaternions(
        _ a: (w: Double, x: Double, y: Double, z: Double),
        _ b: (w: Double, x: Double, y: Double, z: Double)
    ) -> (w: Double, x: Double, y: Double, z: Double) {
        (
            w: a.w*b.w - a.x*b.x - a.y*b.y - a.z*b.z,
            x: a.w*b.x + a.x*b.w + a.y*b.z - a.z*b.y,
            y: a.w*b.y - a.x*b.z + a.y*b.w + a.z*b.x,
            z: a.w*b.z + a.x*b.y - a.y*b.x + a.z*b.w
        )
    }

    public static func eulerFromQuaternion(w qw: Double, x qx: Double, y qy: Double, z qz: Double) -> (roll: Double, pitch: Double, yaw: Double) {
        let norm = sqrt(qw*qw + qx*qx + qy*qy + qz*qz)
        let w = norm > 1e-9 ? qw / norm : 1.0
        let x = norm > 1e-9 ? qx / norm : 0.0
        let y = norm > 1e-9 ? qy / norm : 0.0
        let z = norm > 1e-9 ? qz / norm : 0.0

        // Verified against live Sentry 1.0.37-Sentry-MY23 /stats sensor.imu.roll & pitch:
        // Sentry body X-axis rotation maps to pitch and Y-axis rotation maps to roll.
        let sinpCosp = 2.0 * (w * x + y * z)
        let cospCosp = 1.0 - 2.0 * (x * x + y * y)
        let pitchRad = atan2(sinpCosp, cospCosp)

        let sinr = max(-1.0, min(1.0, 2.0 * (w * y - z * x)))
        let rollRad = asin(sinr)

        let sinyCosp = 2.0 * (w * z + x * y)
        let cosyCosp = 1.0 - 2.0 * (y * y + z * z)
        let yawRad = atan2(sinyCosp, cosyCosp)

        return (rollRad * 180.0 / .pi, pitchRad * 180.0 / .pi, yawRad * 180.0 / .pi)
    }
}

/// Decoded Sentry 0x28 Subtype 0x01 Barometer frame (16 bytes).
public struct SentryBaro0x2801: Equatable, Sendable {
    public let pressureMbar: Double
    public let altitudeMeters: Double
    public let tempCelsius: Double

    public static func decode(_ body: Data) -> SentryBaro0x2801? {
        guard body.count >= 14, body[0] == 0x28, body[1] == 0x01 else { return nil }
        guard let pRaw = AHRS0x28Decoder.readInt32LE(body, offset: 2),
              let aRaw = AHRS0x28Decoder.readInt32LE(body, offset: 6),
              let tRaw = AHRS0x28Decoder.readInt32LE(body, offset: 10) else { return nil }
        return SentryBaro0x2801(
            pressureMbar: Double(pRaw) / 100.0,
            altitudeMeters: Double(aRaw) / 1000.0,
            tempCelsius: Double(tRaw) / 100.0
        )
    }
}

/// Decoded Sentry 0x28 Subtype 0x03 Battery/Power frame (17 bytes).
public struct SentryBattery0x2803: Equatable, Sendable {
    public let voltageMV: Int
    public let capacityPercent: Int

    public static func decode(_ body: Data) -> SentryBattery0x2803? {
        guard body.count >= 7, body[0] == 0x28, body[1] == 0x03 else { return nil }
        let v = Int(body[2]) | (Int(body[3]) << 8)
        let pct = Int(body[6])
        return SentryBattery0x2803(voltageMV: v, capacityPercent: pct)
    }
}

/// Clean-room decoder for Sentry proprietary 0x28 Subtype 0 AHRS frames (66 bytes on Sentry 1.0.37).
public enum AHRS0x28Decoder {
    public static func decode(_ body: Data) -> AHRS0x28Reading? {
        guard body.count >= 18, body[0] == 0x28, body[1] == 0x00 else { return nil }

        guard let qw = readFloatLE(body, offset: 2),
              let qx = readFloatLE(body, offset: 6),
              let qy = readFloatLE(body, offset: 10),
              let qz = readFloatLE(body, offset: 14),
              qw.isFinite, qx.isFinite, qy.isFinite, qz.isFinite else {
            return nil
        }

        let norm = sqrt(qw*qw + qx*qx + qy*qy + qz*qz)
        guard norm > 1e-6 else { return nil }

        var ax: Double?; var ay: Double?; var az: Double?
        var gx: Double?; var gy: Double?; var gz: Double?
        var orient: UInt8? = nil

        if body.count >= 66 {
            ax = readInt32LE(body, offset: 18).map { Double($0) / 1000.0 }
            ay = readInt32LE(body, offset: 22).map { Double($0) / 1000.0 }
            az = readInt32LE(body, offset: 26).map { Double($0) / 1000.0 }
            gx = readInt32LE(body, offset: 30).map { Double($0) / 1000.0 }
            gy = readInt32LE(body, offset: 34).map { Double($0) / 1000.0 }
            gz = readInt32LE(body, offset: 38).map { Double($0) / 1000.0 }
        } else {
            if body.count >= 30 {
                ax = readFloatLE(body, offset: 18).map(Double.init)
                ay = readFloatLE(body, offset: 22).map(Double.init)
                az = readFloatLE(body, offset: 26).map(Double.init)
            }
            if body.count >= 42 {
                gx = readFloatLE(body, offset: 30).map(Double.init)
                gy = readFloatLE(body, offset: 34).map(Double.init)
                gz = readFloatLE(body, offset: 38).map(Double.init)
            }
            if body.count >= 43 {
                orient = body[42]
            }
        }

        return AHRS0x28Reading(
            subtype: body[1],
            qw: Double(qw), qx: Double(qx), qy: Double(qy), qz: Double(qz),
            accelX: ax, accelY: ay, accelZ: az,
            gyroX: gx, gyroY: gy, gyroZ: gz,
            orientationFlag: orient
        )
    }

    /// Encodes roll/pitch/yaw (degrees) into a 66-byte Sentry 0x28 Subtype 0 payload for tests & synthetic mode.
    public static func encodeForTesting(
        rollDeg: Double,
        pitchDeg: Double,
        yawDeg: Double = 0.0,
        mount: SentryMountLocation = .dash,
        accel: (Float, Float, Float) = (0, 0, 1.0),
        gyro: (Float, Float, Float) = (0, 0, 0),
        orientationFlag: UInt8 = 0
    ) -> Data {
        let cx = cos(pitchDeg * .pi / 360.0)
        let sx = sin(pitchDeg * .pi / 360.0)
        let cy = cos(rollDeg * .pi / 360.0)
        let sy = sin(rollDeg * .pi / 360.0)
        let cz = cos(yawDeg * .pi / 360.0)
        let sz = sin(yawDeg * .pi / 360.0)

        let qAircraft = (
            w: cx * cy * cz + sx * sy * sz,
            x: sx * cy * cz - cx * sy * sz,
            y: cx * sy * cz + sx * cy * sz,
            z: cx * cy * sz - sx * sy * cz
        )
        let qSensor = (mount == .dash)
            ? qAircraft
            : AHRS0x28Reading.multiplyQuaternions(qAircraft, mount.mountQuaternion)

        var data = Data(capacity: 66)
        data.append(0x28)
        data.append(0x00)
        appendFloatLE(&data, Float(qSensor.w))
        appendFloatLE(&data, Float(qSensor.x))
        appendFloatLE(&data, Float(qSensor.y))
        appendFloatLE(&data, Float(qSensor.z))
        appendInt32LE(&data, Int32(round(accel.0 * 1000.0)))
        appendInt32LE(&data, Int32(round(accel.1 * 1000.0)))
        appendInt32LE(&data, Int32(round(accel.2 * 1000.0)))
        appendInt32LE(&data, Int32(round(gyro.0 * 1000.0)))
        appendInt32LE(&data, Int32(round(gyro.1 * 1000.0)))
        appendInt32LE(&data, Int32(round(gyro.2 * 1000.0)))
        data.append(contentsOf: [UInt8](repeating: 0, count: 24))
        _ = orientationFlag
        return data
    }

    static func readFloatLE(_ data: Data, offset: Int) -> Float? {
        guard offset + 4 <= data.count else { return nil }
        let start = data.index(data.startIndex, offsetBy: offset)
        let b0 = UInt32(data[start])
        let b1 = UInt32(data[data.index(start, offsetBy: 1)]) << 8
        let b2 = UInt32(data[data.index(start, offsetBy: 2)]) << 16
        let b3 = UInt32(data[data.index(start, offsetBy: 3)]) << 24
        return Float(bitPattern: b0 | b1 | b2 | b3)
    }

    static func readInt32LE(_ data: Data, offset: Int) -> Int32? {
        guard offset + 4 <= data.count else { return nil }
        let start = data.index(data.startIndex, offsetBy: offset)
        let b0 = UInt32(data[start])
        let b1 = UInt32(data[data.index(start, offsetBy: 1)]) << 8
        let b2 = UInt32(data[data.index(start, offsetBy: 2)]) << 16
        let b3 = UInt32(data[data.index(start, offsetBy: 3)]) << 24
        return Int32(bitPattern: b0 | b1 | b2 | b3)
    }

    private static func appendFloatLE(_ data: inout Data, _ value: Float) {
        let bits = value.bitPattern.littleEndian
        withUnsafeBytes(of: bits) { data.append(contentsOf: $0) }
    }

    private static func appendInt32LE(_ data: inout Data, _ value: Int32) {
        let bits = value.littleEndian
        withUnsafeBytes(of: bits) { data.append(contentsOf: $0) }
    }
}
