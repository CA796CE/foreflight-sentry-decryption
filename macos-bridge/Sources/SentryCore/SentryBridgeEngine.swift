import Foundation
import Combine

public enum AHRSSourceMode: String, CaseIterable, Identifiable, Sendable {
    case auto = "Auto (0x28 -> /stats)"
    case decrypted0x28Only = "0x28 Decrypted Only"
    case statsWSOnly = "/stats WebSocket Only"

    public var id: String { rawValue }
}

public enum ActiveAHRSSource: String, Sendable {
    case decrypted0x28 = "0x28 Decrypted"
    case statsWebSocket = "/stats WebSocket"
    case none = "None"
}

public struct MessageIDStat: Identifiable, Sendable {
    public var id: UInt8 { messageID }
    public let messageID: UInt8
    public let name: String
    public let count: Int
    public let hz: Double
}

@MainActor
public final class SentryBridgeEngine: ObservableObject {
    // MARK: Connection & Mode State
    @Published public var sentryHost: String = "192.168.4.1"
    @Published public var listenPort: UInt16 = 4000
    @Published public var isConnected: Bool = false
    @Published public var wsConnected: Bool = false
    @Published public var compatibilityModeEnabled: Bool = false
    @Published public var syntheticModeEnabled: Bool = false
    @Published public var syntheticEncrypt0x26: Bool = true
    @Published public var statusMessage: String = "Idle — connect to Sentry Wi-Fi or enable Synthetic Test Mode."

    // MARK: AHRS State & ForeFlight AHRS Controls
    @Published public var ahrsSourcePreference: AHRSSourceMode = .auto
    @Published public var activeAHRSSource: ActiveAHRSSource = .none
    @Published public var rollDegrees: Double = 0.0
    @Published public var pitchDegrees: Double = 0.0
    @Published public var rawRollDegrees: Double = 0.0
    @Published public var rawPitchDegrees: Double = 0.0
    @Published public var ahrsHz: Double = 0.0
    @Published public var latest0x28: AHRS0x28Reading?
    @Published public var latestBaro: SentryBaro0x2801?
    @Published public var latestBattery: SentryBattery0x2803?
    @Published public var calibration: AHRSCalibration = AHRSCalibration()
    @Published public var autoZeroEnabled: Bool = false {
        didSet {
            autoZeroDetector.reset()
        }
    }

    // MARK: Sentry Device Controls (/settings/)
    @Published public var ledBrightness: Double = 50.0
    @Published public var loggingEnabled: Bool = false
    @Published public var latestSettings: SentrySettingsSnapshot?
    @Published public var settingsJSON: String = ""

    // MARK: ForeFlight-style ADS-B & Traffic Status
    @Published public var adsbStatus: ADSBStatusSnapshot = ADSBStatusSnapshot()

    // MARK: Decryption & Keys State
    @Published public var hasOwnshipKey: Bool = false
    @Published public var hasTrafficKey: Bool = false
    @Published public var ownshipKeyPreview: String = "Not set"
    @Published public var trafficKeyPreview: String = "Not set"
    @Published public var decrypted0x26Count: Int = 0
    @Published public var skipped0x26Count: Int = 0
    @Published public var failed0x26Count: Int = 0
    @Published public var lastDecryptionError: String?

    // MARK: Telemetry & Inspector State
    @Published public var deviceID: SentryIdentification0x25?
    @Published public var latestOwnship: GDL90Ownship?
    @Published public var latestStats: SentryStatsSnapshot?
    @Published public var recentFrames: [GDL90Frame] = []
    @Published public var messageStats: [MessageIDStat] = []
    @Published public var trafficTargets: [TrafficTarget] = []

    // MARK: GDL90 Rebroadcast State
    @Published public var rebroadcastEnabled: Bool = false
    @Published public var targetHost: String = "255.255.255.255"
    @Published public var targetPort: UInt16 = 4000
    @Published public var txPacketCount: Int = 0
    @Published public var txAHRSCount: Int = 0
    @Published public var txTrafficCount: Int = 0

    // MARK: Capture & Replay State
    @Published public var isRecording: Bool = false
    @Published public var recordingURL: URL?
    @Published public var recordedCount: Int = 0
    @Published public var isReplaying: Bool = false
    @Published public var replayProgress: String = ""

    // MARK: Private Services
    public let keychain: KeychainStore
    private var cachedOwnshipKey: Data?
    private var cachedTrafficKey: Data?

    private let discovery = SentryDiscoveryAnnouncer()
    private let udpListener = GDL90UDPListener()
    private let broadcaster = GDL90UDPBroadcaster()
    private let statsWS = SentryStatsWebSocketClient()
    private let transcoder = TrafficTranscoder()
    private let recorder = CaptureRecorder()
    private let syntheticGen = SyntheticSentryGenerator()
    private let autoZeroDetector = AutoZeroDetector()

    private var syntheticTimer: Timer?
    private var rateTimer: Timer?
    private var replayTask: Task<Void, Never>?

    private var totalCountByID: [UInt8: Int] = [:]
    private var windowCountByID: [UInt8: Int] = [:]
    private var ahrsUpdateTimestamps: [Date] = []
    private var last0x28Timestamp: Date?

    private let maxFrameHistory = 250

    public init(keychain: KeychainStore = KeychainStore()) {
        self.keychain = keychain
        reloadKeysFromKeychain()
        startRateTimer()
    }

    // MARK: - Keychain Management

    public func reloadKeysFromKeychain() {
        cachedOwnshipKey = keychain.loadKeyBytes(for: .ownshipKey)
        cachedTrafficKey = keychain.loadKeyBytes(for: .trafficKey)
        hasOwnshipKey = (cachedOwnshipKey != nil)
        hasTrafficKey = (cachedTrafficKey != nil)
        ownshipKeyPreview = maskKey(cachedOwnshipKey)
        trafficKeyPreview = maskKey(cachedTrafficKey)
    }

    public func saveKey(hex: String, kind: SentryKeyKind) throws {
        try keychain.save(hex: hex, for: kind)
        reloadKeysFromKeychain()
        lastDecryptionError = nil
        statusMessage = "Saved \(kind.displayName) to macOS Keychain."
    }

    public func clearKey(kind: SentryKeyKind) throws {
        try keychain.delete(for: kind)
        reloadKeysFromKeychain()
        statusMessage = "Cleared \(kind.displayName) from macOS Keychain."
    }

    private func maskKey(_ data: Data?) -> String {
        guard let data, data.count == 16 else { return "Not set" }
        let hex = data.hexString(separatedBy: "")
        return "\(hex.prefix(4))••••••••••••••••••••••••\(hex.suffix(4))"
    }

    // MARK: - Connection Control

    public func connect() {
        stopSyntheticMode()
        stopReplay()
        disconnect()

        do {
            try udpListener.start(port: listenPort) { [weak self] datagram in
                Task { @MainActor [weak self] in
                    self?.handleUDPDatagram(datagram, source: .udpDirect)
                }
            }
            discovery.start(intervalSeconds: 5.0)
            statsWS.connect(
                host: sentryHost,
                onMessage: { [weak self] text in
                    Task { @MainActor [weak self] in
                        self?.handleStatsJSON(text)
                    }
                },
                onStateChange: { [weak self] connected, err in
                    Task { @MainActor [weak self] in
                        self?.wsConnected = connected
                        if let err, self?.isConnected == true {
                            self?.statusMessage = "UDP :\(self?.listenPort ?? 4000) active; /stats WS retrying (\(err))"
                        }
                    }
                }
            )
            isConnected = true
            statusMessage = "Listening on UDP :\(listenPort), announcing :63093, connecting ws://\(sentryHost)/stats"
            Task { await refreshSentrySettings() }
        } catch {
            statusMessage = "Failed to start UDP listener: \(error.localizedDescription)"
        }
    }

    public func disconnect() {
        udpListener.stop()
        discovery.stop()
        statsWS.disconnect()
        isConnected = false
        wsConnected = false
        statusMessage = "Disconnected."
    }

    // MARK: - Sentry /settings/ HTTP Controls

    public func refreshSentrySettings() async {
        do {
            let json = try await SentryHTTPClient.fetchSettings(host: sentryHost)
            if let snap = SentrySettingsParser.parse(json) {
                latestSettings = snap
                settingsJSON = snap.rawJSON
                if let b = snap.ledBrightness { ledBrightness = Double(b) }
                if let log = snap.loggingEnabled { loggingEnabled = log }
            } else {
                settingsJSON = json
            }
        } catch {
            settingsJSON = "Unable to reach http://\(sentryHost)/settings/ (\(error.localizedDescription))"
        }
    }

    public func setCompatibilityMode(_ enabled: Bool) async {
        do {
            let reply = try await SentryHTTPClient.setPublicGDL90(host: sentryHost, enabled: enabled)
            compatibilityModeEnabled = enabled
            statusMessage = "Set publicGDL90=\(enabled) on \(sentryHost): \(reply)"
            await refreshSentrySettings()
        } catch {
            statusMessage = "Failed to set publicGDL90=\(enabled): \(error.localizedDescription)"
        }
    }

    public func applyLEDBrightness(_ percent: Int) async {
        let clamped = max(0, min(100, percent))
        guard let body = SentrySettingsParser.encodeLEDBrightnessPayload(clamped) else { return }
        do {
            let reply = try await SentryHTTPClient.postSettingsPayload(host: sentryHost, jsonBody: body)
            ledBrightness = Double(clamped)
            statusMessage = "Set Sentry LED brightness to \(clamped)%: \(reply)"
        } catch {
            statusMessage = "Failed to set LED brightness: \(error.localizedDescription)"
        }
    }

    public func applyLogging(_ enabled: Bool) async {
        guard let keyPath = latestSettings?.loggingKeyPath,
              let body = SentrySettingsParser.encodeBoolPayload(keyPath: keyPath, value: enabled) else {
            statusMessage = "Logging key not yet discovered — click Fetch /settings/ while connected to Sentry Wi-Fi."
            return
        }
        do {
            let reply = try await SentryHTTPClient.postSettingsPayload(host: sentryHost, jsonBody: body)
            loggingEnabled = enabled
            statusMessage = "Set Sentry \(keyPath.joined(separator: "."))=\(enabled): \(reply)"
            await refreshSentrySettings()
        } catch {
            statusMessage = "Failed to set Sentry logging: \(error.localizedDescription)"
        }
    }

    // MARK: - Synthetic Test Mode

    public func setSyntheticMode(_ enabled: Bool) {
        if enabled {
            disconnect()
            stopReplay()
            syntheticGen.reset()
            syntheticModeEnabled = true
            statusMessage = "Synthetic Test Mode running (5 Hz AHRS + 1 Hz ownship & 0x21 traffic)."
            syntheticTimer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
                Task { @MainActor [weak self] in
                    self?.stepSynthetic()
                }
            }
        } else {
            stopSyntheticMode()
        }
    }

    private func stopSyntheticMode() {
        syntheticTimer?.invalidate()
        syntheticTimer = nil
        syntheticModeEnabled = false
    }

    private func stepSynthetic() {
        let encKey: Data? = syntheticEncrypt0x26 ? (cachedOwnshipKey ?? Data(repeating: 0x5A, count: 16)) : nil
        let (datagrams, stats) = syntheticGen.nextStep(encryptWithKey: encKey)
        for dg in datagrams {
            handleUDPDatagram(dg, source: .synthetic)
        }
        if let s = stats {
            handleStatsJSON(s)
        }
    }

    // MARK: - Capture & Replay

    public func startRecording() {
        do {
            let url = try recorder.start()
            recordingURL = url
            recordedCount = 0
            isRecording = true
            statusMessage = "Recording capture to \(url.lastPathComponent)"
        } catch {
            statusMessage = "Capture failed: \(error.localizedDescription)"
        }
    }

    public func stopRecording() {
        recorder.stop()
        isRecording = false
        statusMessage = "Saved capture (\(recordedCount) records) to \(recordingURL?.lastPathComponent ?? "")."
    }

    public func startReplay(from url: URL) {
        disconnect()
        stopSyntheticMode()
        stopReplay()
        do {
            let records = try CaptureReplayer.loadRecords(from: url)
            guard !records.isEmpty else {
                statusMessage = "Capture file has no records."
                return
            }
            isReplaying = true
            replayProgress = "0 / \(records.count)"
            statusMessage = "Replaying \(url.lastPathComponent) (\(records.count) records)..."

            replayTask = Task { @MainActor [weak self] in
                guard let self else { return }
                var prevTS = records.first?.timestamp ?? 0
                for (idx, rec) in records.enumerated() {
                    if Task.isCancelled { break }
                    let delta = max(0, min(1.0, rec.timestamp - prevTS))
                    prevTS = rec.timestamp
                    if idx > 0 && delta > 0.002 {
                        try? await Task.sleep(nanoseconds: UInt64(delta * 1_000_000_000))
                    }
                    if Task.isCancelled { break }
                    switch rec.kind {
                    case .udp4000:
                        if let hex = rec.hex, let data = Data(hexString: hex) {
                            self.handleUDPDatagram(data, source: .replay)
                        }
                    case .statsWS:
                        if let json = rec.json {
                            self.handleStatsJSON(json)
                        }
                    }
                    self.replayProgress = "\(idx + 1) / \(records.count)"
                }
                self.isReplaying = false
                self.statusMessage = "Replay finished (\(records.count) records)."
            }
        } catch {
            statusMessage = "Replay failed: \(error.localizedDescription)"
        }
    }

    public func stopReplay() {
        replayTask?.cancel()
        replayTask = nil
        isReplaying = false
    }

    // MARK: - AHRS Mount, Zero, & 4-Way Fine Trim

    public func setMountLocation(_ mount: SentryMountLocation) {
        calibration.mountLocation = mount
        autoZeroDetector.reset()
        recomputeCurrentAttitude()
        statusMessage = "AHRS mount set to \(mount.rawValue)."
    }

    public func zeroLevelAHRS() {
        calibration.zeroLevel(currentRawRoll: rawRollDegrees, currentRawPitch: rawPitchDegrees, clearTrim: true)
        recomputeCurrentAttitude()
        statusMessage = String(format: "AHRS zeroed (offsets: roll %.1f°, pitch %.1f°).", calibration.rollOffsetDeg, calibration.pitchOffsetDeg)
    }

    public func trimPitch(delta: Double) {
        calibration.pitchTrimDeg = max(-20.0, min(20.0, calibration.pitchTrimDeg + delta))
        recomputeCurrentAttitude()
    }

    public func trimRoll(delta: Double) {
        calibration.rollTrimDeg = max(-20.0, min(20.0, calibration.rollTrimDeg + delta))
        recomputeCurrentAttitude()
    }

    public func resetTrim() {
        calibration.pitchTrimDeg = 0.0
        calibration.rollTrimDeg = 0.0
        recomputeCurrentAttitude()
    }

    public func resetCalibration() {
        let currentMount = calibration.mountLocation
        calibration = AHRSCalibration(mountLocation: currentMount)
        autoZeroDetector.reset()
        recomputeCurrentAttitude()
        statusMessage = "AHRS calibration & trim reset."
    }

    private func recomputeCurrentAttitude() {
        if let q = latest0x28, activeAHRSSource == .decrypted0x28 {
            let e = q.eulerDegrees(for: calibration.mountLocation)
            rawRollDegrees = e.roll
            rawPitchDegrees = e.pitch
        }
        let (r, p) = calibration.apply(rawRoll: rawRollDegrees, rawPitch: rawPitchDegrees)
        rollDegrees = r
        pitchDegrees = p
    }

    public func clearInspector() {
        recentFrames.removeAll()
        totalCountByID.removeAll()
        windowCountByID.removeAll()
        messageStats.removeAll()
        trafficTargets.removeAll()
        transcoder.reset()
        adsbStatus = ADSBStatusSnapshot()
        decrypted0x26Count = 0
        skipped0x26Count = 0
        failed0x26Count = 0
        txPacketCount = 0
        txAHRSCount = 0
        txTrafficCount = 0
    }

    // MARK: - Core Processing Pipeline

    public func handleUDPDatagram(_ datagram: Data, source: GDL90FrameSource) {
        if isRecording && source != .replay {
            recorder.writeUDP(datagram)
            recordedCount = recorder.recordCount
        }
        let frames = GDL90Framer.extractFrames(from: datagram, source: source)
        for frame in frames {
            ingestFrame(frame)
        }
    }

    private func ingestFrame(_ frame: GDL90Frame) {
        recordFrameHistory(frame)
        guard frame.crcValid else { return }

        let body = frame.body
        switch frame.messageID {
        case 0x00:
            rebroadcastIfEnabled(body: body)

        case 0x07:
            adsbStatus.ingestUplink0x07(body, at: frame.timestamp)
            rebroadcastIfEnabled(body: body)

        case 0x0A:
            if let own = GDL90Ownship.decode0x0A(body) {
                latestOwnship = own
                let validPos = abs(own.latitude) > 0.0001 || abs(own.longitude) > 0.0001
                adsbStatus.ingestOwnship(hasValidPosition: validPos, at: frame.timestamp)
                transcoder.updateOwnshipReference(lat: own.latitude, lon: own.longitude)
            }
            rebroadcastIfEnabled(body: body)

        case 0x0B:
            rebroadcastIfEnabled(body: body)

        case 0x14:
            transcoder.ingestStandard0x14(body, timestamp: frame.timestamp)
            adsbStatus.ingestTraffic0x14(body, at: frame.timestamp)
            refreshTrafficList()
            rebroadcastIfEnabled(body: body, isTraffic: true)

        case 0x21:
            adsbStatus.ingestTraffic1090(at: frame.timestamp)
            if let body0x14 = transcoder.process0x21(body, timestamp: frame.timestamp) {
                refreshTrafficList()
                let tFrame = GDL90Frame(timestamp: frame.timestamp, body: body0x14, crcValid: true, source: .transcoded, note: "From 0x21 1090ES")
                recordFrameHistory(tFrame)
                rebroadcastIfEnabled(body: body0x14, isTraffic: true)
            } else {
                refreshTrafficList()
            }

        case 0x24:
            adsbStatus.ingestTraffic978(at: frame.timestamp)
            if let body0x14 = transcoder.process0x24(body, timestamp: frame.timestamp) {
                refreshTrafficList()
                let tFrame = GDL90Frame(timestamp: frame.timestamp, body: body0x14, crcValid: true, source: .transcoded, note: "From 0x24 978 UAT")
                recordFrameHistory(tFrame)
                rebroadcastIfEnabled(body: body0x14, isTraffic: true)
            }

        case 0x25:
            if let idInfo = SentryIdentification0x25.decode(body) {
                deviceID = idInfo
            }

        case 0x26:
            let result = SentryDecryptor.decrypt0x26(
                body: body,
                ownshipKey: cachedOwnshipKey,
                trafficKey: cachedTrafficKey
            )
            switch result {
            case .decrypted(let innerBody, let usedKey, let crcOK):
                decrypted0x26Count += 1
                lastDecryptionError = nil
                let innerFrame = GDL90Frame(
                    timestamp: frame.timestamp,
                    body: innerBody,
                    crcValid: true,
                    source: .decrypted0x26,
                    note: "Key: \(usedKey.rawValue)\(crcOK ? " (CRC OK)" : "")"
                )
                ingestFrame(innerFrame)
            case .missingKey:
                skipped0x26Count += 1
            case .failed(let reason):
                failed0x26Count += 1
                lastDecryptionError = reason
            }

        case 0x28:
            if body.count >= 2 {
                switch body[1] {
                case 0x00:
                    if let ahrs = AHRS0x28Decoder.decode(body) {
                        latest0x28 = ahrs
                        last0x28Timestamp = frame.timestamp
                        if ahrsSourcePreference != .statsWSOnly {
                            let e = ahrs.eulerDegrees(for: calibration.mountLocation)
                            updateAttitude(
                                rawRoll: e.roll,
                                rawPitch: e.pitch,
                                gyroMag: ahrs.gyroMagnitudeDegPerSec,
                                source: .decrypted0x28,
                                at: frame.timestamp
                            )
                        }
                    }
                case 0x01:
                    if let baro = SentryBaro0x2801.decode(body) {
                        latestBaro = baro
                    }
                case 0x03:
                    if let batt = SentryBattery0x2803.decode(body) {
                        latestBattery = batt
                    }
                default:
                    break
                }
            }

        case 0x65:
            // Do NOT re-rebroadcast inbound 0x65 frames to prevent UDP :4000 broadcast loopback.
            break

        default:
            break
        }
    }

    public func handleStatsJSON(_ text: String) {
        if isRecording {
            recorder.writeStatsJSON(text)
            recordedCount = recorder.recordCount
        }
        guard let snap = SentryStatsParser.parse(text) else { return }
        latestStats = snap
        adsbStatus.ingestStats(snap)

        let hasRecent0x28: Bool = {
            guard let ts = last0x28Timestamp else { return false }
            return Date().timeIntervalSince(ts) < 1.5
        }()

        if let r = snap.rollDeg, let p = snap.pitchDeg {
            let shouldUseStats = (ahrsSourcePreference == .statsWSOnly) || (ahrsSourcePreference == .auto && !hasRecent0x28)
            if shouldUseStats {
                updateAttitude(rawRoll: r, rawPitch: p, gyroMag: nil, source: .statsWebSocket, at: snap.timestamp)
            }
        }
    }

    private func updateAttitude(rawRoll: Double, rawPitch: Double, gyroMag: Double?, source: ActiveAHRSSource, at timestamp: Date) {
        activeAHRSSource = source
        rawRollDegrees = rawRoll
        rawPitchDegrees = rawPitch

        if autoZeroEnabled && autoZeroDetector.ingest(roll: rawRoll, pitch: rawPitch, gyroMagDegPerSec: gyroMag, at: timestamp) {
            calibration.zeroLevel(currentRawRoll: rawRoll, currentRawPitch: rawPitch, clearTrim: false)
            statusMessage = "Auto-Zeroed pitch & bank while stationary."
        }

        let (calRoll, calPitch) = calibration.apply(rawRoll: rawRoll, rawPitch: rawPitch)
        rollDegrees = calRoll
        pitchDegrees = calPitch

        ahrsUpdateTimestamps.append(timestamp)
        let cutoff = timestamp.addingTimeInterval(-2.0)
        ahrsUpdateTimestamps.removeAll { $0 < cutoff }
        ahrsHz = Double(ahrsUpdateTimestamps.count) / 2.0

        let ffAHRS = ForeFlightAHRS(rollDegrees: calRoll, pitchDegrees: calPitch)
        rebroadcastIfEnabled(body: ffAHRS.encodeBody(), isAHRS: true)
    }

    private func rebroadcastIfEnabled(body: Data, isAHRS: Bool = false, isTraffic: Bool = false) {
        guard rebroadcastEnabled else { return }
        let framed = GDL90Framer.frame(body: body)
        if broadcaster.send(framed, host: targetHost, port: targetPort) {
            txPacketCount += 1
            if isAHRS { txAHRSCount += 1 }
            if isTraffic { txTrafficCount += 1 }
        }
    }

    private func recordFrameHistory(_ frame: GDL90Frame) {
        totalCountByID[frame.messageID, default: 0] += 1
        windowCountByID[frame.messageID, default: 0] += 1
        recentFrames.insert(frame, at: 0)
        if recentFrames.count > maxFrameHistory {
            recentFrames.removeLast(recentFrames.count - maxFrameHistory)
        }
    }

    private func refreshTrafficList() {
        let cutoff = Date().addingTimeInterval(-60)
        trafficTargets = transcoder.targets.values
            .filter { $0.lastSeen > cutoff }
            .sorted { ($0.callsign ?? $0.icaoHex) < ($1.callsign ?? $1.icaoHex) }
    }

    private func startRateTimer() {
        rateTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.updateMessageRates()
            }
        }
    }

    private func updateMessageRates() {
        let ids = totalCountByID.keys.sorted()
        messageStats = ids.map { mid in
            MessageIDStat(
                messageID: mid,
                name: GDL90MessageNames.name(for: mid),
                count: totalCountByID[mid] ?? 0,
                hz: Double(windowCountByID[mid] ?? 0)
            )
        }
        windowCountByID.removeAll(keepingCapacity: true)
    }
}
