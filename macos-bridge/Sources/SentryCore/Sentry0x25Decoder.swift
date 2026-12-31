import Foundation

/// Decoded Sentry/Scout 0x25 Identification message (from cbpowell Part 2 wire format).
/// Byte 0: 0x25
/// Byte 1: 0x01
/// Bytes 2..13: Primary 12-byte record: [0..2] firmware version, [3] hardware ID, [4..11] serial (UInt64 LE)
/// Bytes 14..25: Optional secondary 12-byte record (all 0xFF if absent)
public struct SentryDeviceRecord: Equatable, Sendable {
    public let firmwareMajor: UInt8
    public let firmwareMinor: UInt8
    public let firmwarePatch: UInt8
    public let hardwareID: UInt8
    public let serialNumber: UInt64

    public var firmwareVersionString: String {
        "\(firmwareMajor).\(firmwareMinor).\(firmwarePatch)"
    }
}

public struct SentryIdentification0x25: Equatable, Sendable {
    public let subtype: UInt8
    public let primary: SentryDeviceRecord
    public let secondary: SentryDeviceRecord?

    public static func decode(_ body: Data) -> SentryIdentification0x25? {
        guard body.count >= 14, body[0] == 0x25 else { return nil }
        guard let primary = decodeRecord(body, offset: 2) else { return nil }
        var secondary: SentryDeviceRecord? = nil
        if body.count >= 26 {
            let slice = body[body.index(body.startIndex, offsetBy: 14) ..< body.index(body.startIndex, offsetBy: 26)]
            if !slice.allSatisfy({ $0 == 0xFF }) {
                secondary = decodeRecord(body, offset: 14)
            }
        }
        return SentryIdentification0x25(subtype: body[1], primary: primary, secondary: secondary)
    }

    private static func decodeRecord(_ data: Data, offset: Int) -> SentryDeviceRecord? {
        guard offset + 12 <= data.count else { return nil }
        let s = data.index(data.startIndex, offsetBy: offset)
        let maj = data[s]
        let min = data[data.index(s, offsetBy: 1)]
        let pat = data[data.index(s, offsetBy: 2)]
        let hw = data[data.index(s, offsetBy: 3)]
        var serial: UInt64 = 0
        for i in 0..<8 {
            serial |= UInt64(data[data.index(s, offsetBy: 4 + i)]) << UInt64(i * 8)
        }
        return SentryDeviceRecord(
            firmwareMajor: maj,
            firmwareMinor: min,
            firmwarePatch: pat,
            hardwareID: hw,
            serialNumber: serial
        )
    }
}
