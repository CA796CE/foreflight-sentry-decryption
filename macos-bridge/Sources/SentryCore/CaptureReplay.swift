import Foundation

public enum CaptureRecordKind: String, Codable, Sendable {
    case udp4000
    case statsWS
}

public struct CaptureRecord: Codable, Equatable, Sendable {
    public let timestamp: TimeInterval
    public let kind: CaptureRecordKind
    public let hex: String?
    public let json: String?

    public init(timestamp: TimeInterval = Date().timeIntervalSince1970, kind: CaptureRecordKind, hex: String? = nil, json: String? = nil) {
        self.timestamp = timestamp
        self.kind = kind
        self.hex = hex
        self.json = json
    }
}

public final class CaptureRecorder {
    private var fileHandle: FileHandle?
    public private(set) var currentFileURL: URL?
    public private(set) var recordCount: Int = 0
    private let encoder = JSONEncoder()

    public init() {}

    public static var defaultCapturesDirectory: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Documents")
        return docs.appendingPathComponent("SentryBridgeCaptures", isDirectory: true)
    }

    @discardableResult
    public func start(directory: URL = CaptureRecorder.defaultCapturesDirectory) throws -> URL {
        stop()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd_HH-mm-ss"
        let filename = "sentry-capture-\(df.string(from: Date())).jsonl"
        let url = directory.appendingPathComponent(filename)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        fileHandle = try FileHandle(forWritingTo: url)
        currentFileURL = url
        recordCount = 0
        return url
    }

    public func writeUDP(_ datagram: Data, timestamp: Date = Date()) {
        writeRecord(CaptureRecord(timestamp: timestamp.timeIntervalSince1970, kind: .udp4000, hex: datagram.hexString(separatedBy: "")))
    }

    public func writeStatsJSON(_ json: String, timestamp: Date = Date()) {
        writeRecord(CaptureRecord(timestamp: timestamp.timeIntervalSince1970, kind: .statsWS, json: json))
    }

    public func writeRecord(_ record: CaptureRecord) {
        guard let fh = fileHandle, let data = try? encoder.encode(record) else { return }
        fh.write(data)
        fh.write(Data([0x0A]))
        recordCount += 1
    }

    public func stop() {
        try? fileHandle?.close()
        fileHandle = nil
    }

    deinit { stop() }
}

public enum CaptureReplayer {
    public static func loadRecords(from url: URL) throws -> [CaptureRecord] {
        let content = try String(contentsOf: url, encoding: .utf8)
        let decoder = JSONDecoder()
        var records: [CaptureRecord] = []
        for line in content.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, let data = trimmed.data(using: .utf8) else { continue }
            if let rec = try? decoder.decode(CaptureRecord.self, from: data) {
                records.append(rec)
            }
        }
        return records
    }
}
