import SwiftUI
import AppKit
import SentryCore

@main
struct SentryBridgeApp: App {
    @StateObject private var engine = SentryBridgeEngine()

    var body: some Scene {
        WindowGroup("SentryBridge — Sentry to GDL90 AHRS") {
            ContentView(engine: engine)
                .frame(minWidth: 1180, minHeight: 780)
        }
        .windowStyle(.titleBar)
    }
}

struct ContentView: View {
    @ObservedObject var engine: SentryBridgeEngine
    @State private var selectedTab: SidebarTab = .dashboard

    enum SidebarTab: String, CaseIterable, Identifiable {
        case dashboard = "AHRS & Controls"
        case status = "Device & ADS-B Status"
        case inspector = "Packets & Traffic"
        case keys = "Decryption & Keys"
        case stats = "/stats & Settings"

        var id: String { rawValue }
        var icon: String {
            switch self {
            case .dashboard: return "gauge.with.dots.needle.33percent"
            case .status: return "antenna.radiowaves.left.and.right"
            case .inspector: return "waveform.path.ecg"
            case .keys: return "key.fill"
            case .stats: return "doc.text.magnifyingglass"
            }
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            ConnectionBarView(engine: engine)
            Divider()
            NavigationSplitView {
                List(SidebarTab.allCases, selection: $selectedTab) { tab in
                    Label(tab.rawValue, systemImage: tab.icon)
                        .tag(tab)
                }
                .listStyle(.sidebar)
                .frame(minWidth: 195)
            } detail: {
                switch selectedTab {
                case .dashboard:
                    DashboardView(engine: engine)
                case .status:
                    DeviceADSBStatusView(engine: engine)
                case .inspector:
                    PacketTrafficInspectorView(engine: engine)
                case .keys:
                    KeysDecryptionView(engine: engine)
                case .stats:
                    StatsSettingsView(engine: engine)
                }
            }
            Divider()
            StatusFooterView(engine: engine)
        }
    }
}

// MARK: - Top Connection Bar

struct ConnectionBarView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        HStack(spacing: 12) {
            HStack(spacing: 6) {
                Text("Sentry IP:")
                    .font(.caption.bold())
                    .foregroundColor(.secondary)
                TextField("192.168.4.1", text: $engine.sentryHost)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 118)
                    .disabled(engine.isConnected)
            }

            Button(action: {
                if engine.isConnected { engine.disconnect() } else { engine.connect() }
            }) {
                Label(engine.isConnected ? "Disconnect" : "Connect", systemImage: engine.isConnected ? "bolt.slash.fill" : "bolt.fill")
            }
            .buttonStyle(.borderedProminent)
            .tint(engine.isConnected ? .red : .blue)

            Divider().frame(height: 20)

            Toggle("publicGDL90", isOn: Binding(
                get: { engine.compatibilityModeEnabled },
                set: { newVal in Task { await engine.setCompatibilityMode(newVal) } }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
            .help("POST http://<SentryIP>/settings/?action=set {\"publicGDL90\":true/false}")

            Divider().frame(height: 20)

            Button(action: {
                if engine.isRecording { engine.stopRecording() } else { engine.startRecording() }
            }) {
                Label(engine.isRecording ? "Stop Capture (\(engine.recordedCount))" : "Capture", systemImage: engine.isRecording ? "stop.circle.fill" : "record.circle")
            }
            .tint(engine.isRecording ? .red : .primary)

            Button(action: openReplayFile) {
                Label(engine.isReplaying ? "Stop Replay" : "Replay…", systemImage: engine.isReplaying ? "stop.fill" : "play.circle")
            }

            Spacer()

            Toggle("Synthetic Test", isOn: Binding(
                get: { engine.syntheticModeEnabled },
                set: { engine.setSyntheticMode($0) }
            ))
            .toggleStyle(.switch)
            .controlSize(.small)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .background(.bar)
    }

    private func openReplayFile() {
        if engine.isReplaying {
            engine.stopReplay()
            return
        }
        let panel = NSOpenPanel()
        panel.title = "Select SentryBridge Capture (.jsonl)"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.directoryURL = CaptureRecorder.defaultCapturesDirectory
        if panel.runModal() == .OK, let url = panel.url {
            engine.startReplay(from: url)
        }
    }
}

// MARK: - Dashboard (ForeFlight AHRS Setup + Device Controls + Rebroadcast)

struct DashboardView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(alignment: .top, spacing: 16) {
                    AHRSPanelView(engine: engine)
                    VStack(spacing: 14) {
                        DeviceControlsCardView(engine: engine)
                        RebroadcastPanelView(engine: engine)
                        QuickDecryptionCardView(engine: engine)
                    }
                    .frame(maxWidth: 410)
                }

                GroupBox("Active Traffic (\(engine.trafficTargets.count))") {
                    if engine.trafficTargets.isEmpty {
                        Text("No traffic decoded yet. Connect to Sentry or enable Synthetic Test Mode.")
                            .foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                    } else {
                        TrafficTableView(targets: engine.trafficTargets)
                            .frame(minHeight: 140, maxHeight: 200)
                    }
                }
            }
            .padding(16)
        }
    }
}

struct AHRSPanelView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var sourceBadgeColor: Color {
        switch engine.activeAHRSSource {
        case .decrypted0x28: return .green
        case .statsWebSocket: return .orange
        case .none: return .gray
        }
    }

    var body: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("Sentry AHRS Setup & Calibration")
                        .font(.headline)
                    Spacer()
                    Text(engine.activeAHRSSource.rawValue)
                        .font(.caption.bold())
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(sourceBadgeColor.opacity(0.2))
                        .foregroundColor(sourceBadgeColor)
                        .cornerRadius(6)
                    Text(String(format: "%.1f Hz", engine.ahrsHz))
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.secondary)
                }

                // ForeFlight-style Mount Location Picker
                VStack(alignment: .leading, spacing: 6) {
                    Text("Mount Location")
                        .font(.caption.bold())
                        .foregroundColor(.secondary)
                    Picker("Mount Location", selection: Binding(
                        get: { engine.calibration.mountLocation },
                        set: { engine.setMountLocation($0) }
                    )) {
                        ForEach(SentryMountLocation.allCases) { mount in
                            Text(mount.rawValue).tag(mount)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    Text("Sentry should be mounted vertically on a side window with the LED indicators facing up or flat on the dash with the LED indicators facing towards the nose of the aircraft.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }

                // Horizon + 4-way Fine Trim + Readouts
                HStack(alignment: .center, spacing: 18) {
                    VStack(spacing: 8) {
                        ArtificialHorizonView(
                            rollDegrees: engine.rollDegrees,
                            pitchDegrees: engine.pitchDegrees,
                            isActive: engine.activeAHRSSource != .none
                        )
                        .frame(width: 215, height: 215)

                        // ForeFlight 4-way Pitch & Bank Fine Trim Controls (0.5 deg steps)
                        HStack(spacing: 8) {
                            Button(action: { engine.trimRoll(delta: -0.5) }) {
                                Image(systemName: "arrow.down.left")
                                    .frame(width: 28, height: 24)
                            }
                            .help("Trim Bank Left (-0.5°)")

                            Button(action: { engine.trimPitch(delta: 0.5) }) {
                                Image(systemName: "arrow.up")
                                    .frame(width: 28, height: 24)
                            }
                            .help("Trim Pitch Up (+0.5°)")

                            Button(action: { engine.trimPitch(delta: -0.5) }) {
                                Image(systemName: "arrow.down")
                                    .frame(width: 28, height: 24)
                            }
                            .help("Trim Pitch Down (-0.5°)")

                            Button(action: { engine.trimRoll(delta: 0.5) }) {
                                Image(systemName: "arrow.down.right")
                                    .frame(width: 28, height: 24)
                            }
                            .help("Trim Bank Right (+0.5°)")
                        }
                        .buttonStyle(.bordered)

                        Text(String(format: "Trim: Roll %+.1f° · Pitch %+.1f°", engine.calibration.rollTrimDeg, engine.calibration.pitchTrimDeg))
                            .font(.caption2.monospacedDigit())
                            .foregroundColor(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 18) {
                            VStack(alignment: .leading) {
                                Text("BANK / ROLL")
                                    .font(.caption2.bold())
                                    .foregroundColor(.secondary)
                                Text(String(format: "%+.1f°", engine.rollDegrees))
                                    .font(.system(size: 28, weight: .semibold, design: .monospaced))
                            }
                            VStack(alignment: .leading) {
                                Text("PITCH")
                                    .font(.caption2.bold())
                                    .foregroundColor(.secondary)
                                Text(String(format: "%+.1f°", engine.pitchDegrees))
                                    .font(.system(size: 28, weight: .semibold, design: .monospaced))
                            }
                        }

                        Picker("Source:", selection: $engine.ahrsSourcePreference) {
                            ForEach(AHRSSourceMode.allCases) { mode in
                                Text(mode.rawValue).tag(mode)
                            }
                        }
                        .pickerStyle(.menu)

                        Divider()

                        Toggle("Auto Zero Pitch & Bank", isOn: $engine.autoZeroEnabled)
                            .toggleStyle(.switch)
                            .controlSize(.small)
                        Text("Auto-Zero resets pitch and roll automatically when stationary (~2s).")
                            .font(.caption2)
                            .foregroundColor(.secondary)

                        HStack(spacing: 8) {
                            Button("Zero Pitch & Bank") { engine.zeroLevelAHRS() }
                                .buttonStyle(.borderedProminent)
                            Button("Reset Trim") { engine.resetTrim() }
                            Button("Reset All") { engine.resetCalibration() }
                        }

                        HStack(spacing: 12) {
                            Toggle("Swap Axes", isOn: $engine.calibration.swapAxes)
                            Toggle("Inv Roll", isOn: $engine.calibration.invertRoll)
                            Toggle("Inv Pitch", isOn: $engine.calibration.invertPitch)
                        }
                        .toggleStyle(.checkbox)
                        .font(.caption)
                    }
                }

                if let q = engine.latest0x28 {
                    Divider()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(String(format: "0x28 Quat: w=%.4f  x=%.4f  y=%.4f  z=%.4f", q.qw, q.qx, q.qy, q.qz))
                        if let ax = q.accelX, let ay = q.accelY, let az = q.accelZ {
                            Text(String(format: "Accel (g): x=%+.3f  y=%+.3f  z=%+.3f", ax, ay, az))
                        }
                        if let gx = q.gyroX, let gy = q.gyroY, let gz = q.gyroZ {
                            Text(String(format: "Gyro (°/s): x=%+.3f  y=%+.3f  z=%+.3f", gx, gy, gz))
                        }
                    }
                    .font(.caption.monospaced())
                    .foregroundColor(.secondary)
                }
            }
            .padding(6)
        }
    }
}

// MARK: - ForeFlight-style Device Controls (LED Brightness + Logging)

struct DeviceControlsCardView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        GroupBox("Sentry Device Controls") {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("LED Brightness")
                        .font(.caption.bold())
                    Spacer()
                    Text("\(Int(round(engine.ledBrightness)))%")
                        .font(.caption.monospacedDigit())
                        .foregroundColor(.secondary)
                }
                Slider(value: $engine.ledBrightness, in: 0...100, step: 1) { editing in
                    if !editing {
                        let val = Int(round(engine.ledBrightness))
                        Task { await engine.applyLEDBrightness(val) }
                    }
                }

                Divider()

                HStack {
                    Toggle("Logging (On-Device)", isOn: Binding(
                        get: { engine.loggingEnabled },
                        set: { newVal in Task { await engine.applyLogging(newVal) } }
                    ))
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .disabled(engine.latestSettings?.loggingKeyPath == nil)

                    Spacer()

                    Button("Fetch /settings/") {
                        Task { await engine.refreshSentrySettings() }
                    }
                    .controlSize(.small)
                }

                if let lp = engine.latestSettings?.loggingKeyPath {
                    Text("Bound to /settings/ key: \(lp.joined(separator: "."))")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                } else {
                    Text("Connect to Sentry & click Fetch /settings/ to bind the exact firmware logging key.")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                }
            }
            .padding(6)
        }
    }
}

// MARK: - ForeFlight-style Device & ADS-B / Traffic Status Tab

struct DeviceADSBStatusView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                GroupBox("STATUS") {
                    VStack(spacing: 8) {
                        StatusRow(label: "Connection", value: engine.isConnected ? "Connected" : (engine.syntheticModeEnabled ? "Synthetic Mode" : "Disconnected"), valueColor: engine.isConnected ? .green : .secondary)
                        Divider()
                        StatusRow(label: "Sentry Firmware", value: engine.latestStats?.firmwareVersion ?? engine.deviceID?.primary.firmwareVersionString ?? "—")
                        Divider()
                        StatusRow(label: "Battery", value: {
                            if let pct = engine.latestStats?.batteryPercent, let mv = engine.latestStats?.batteryVoltageMV {
                                return String(format: "%.0f%% (%.2f V)", pct, Double(mv)/1000.0)
                            }
                            if let b = engine.latestBattery {
                                return String(format: "%d%% (%.2f V)", b.capacityPercent, Double(b.voltageMV)/1000.0)
                            }
                            return "—"
                        }(), valueColor: .green)
                        Divider()
                        StatusRow(label: "CO Detector", value: engine.latestStats?.coPPM.map { String(format: "%.0f ppm", $0) } ?? "—", valueColor: (engine.latestStats?.coPPM ?? 0) > 25 ? .red : .green)
                    }
                    .padding(6)
                }

                GroupBox("DATA (ADS-B / FIS-B)") {
                    VStack(spacing: 8) {
                        StatusRow(label: "Signal Status", value: engine.adsbStatus.signalStatusText, valueColor: engine.adsbStatus.uplinkTowerCount > 0 ? .green : .secondary)
                        Divider()
                        StatusRow(label: "Local / National Radar Update", value: ADSBStatusSnapshot.relativeTimeString(from: engine.adsbStatus.lastRadarUpdate))
                        Divider()
                        StatusRow(label: "Radar Frames", value: "\(engine.adsbStatus.radarFrameCount)")
                        Divider()
                        StatusRow(label: "Text Update (METAR/TAF/NOTAM)", value: ADSBStatusSnapshot.relativeTimeString(from: engine.adsbStatus.lastTextUpdate))
                        Divider()
                        StatusRow(label: "Text Report Count", value: "\(engine.adsbStatus.textReportCount)")
                        Divider()
                        StatusRow(label: "Total Uplink Frames (0x07)", value: "\(engine.adsbStatus.uplinkPacketCount)")
                    }
                    .padding(6)
                }

                GroupBox("TRAFFIC") {
                    VStack(spacing: 8) {
                        StatusRow(label: "Traffic Update (978 / UAT)", value: ADSBStatusSnapshot.relativeTimeString(from: engine.adsbStatus.lastTraffic978))
                        Divider()
                        StatusRow(label: "Traffic Update (1090ES)", value: ADSBStatusSnapshot.relativeTimeString(from: engine.adsbStatus.lastTraffic1090), valueColor: engine.adsbStatus.lastTraffic1090 != nil ? .green : .secondary)
                        Divider()
                        StatusRow(label: "Traffic Update (TIS-B)", value: ADSBStatusSnapshot.relativeTimeString(from: engine.adsbStatus.lastTrafficTISB))
                        Divider()
                        StatusRow(label: "Ownship", value: engine.adsbStatus.ownshipDetected ? "Detected" : "Not Detected", valueColor: engine.adsbStatus.ownshipDetected ? .green : .orange)
                        Divider()
                        StatusRow(label: "Active Tracked Aircraft", value: "\(engine.trafficTargets.count)")
                    }
                    .padding(6)
                }
            }
            .padding(20)
        }
    }
}

struct StatusRow: View {
    let label: String
    let value: String
    var valueColor: Color = .primary

    var body: some View {
        HStack {
            Text(label)
                .font(.body)
            Spacer()
            Text(value)
                .font(.body.monospacedDigit())
                .foregroundColor(valueColor)
        }
    }
}

struct RebroadcastPanelView: View {
    @ObservedObject var engine: SentryBridgeEngine
    @State private var portText: String = "4000"

    var body: some View {
        GroupBox("GDL90 Output / Bridge (0x00, 0x0A, 0x0B, 0x14, 0x65 0x01)") {
            VStack(alignment: .leading, spacing: 10) {
                Toggle("Enable UDP Rebroadcast", isOn: $engine.rebroadcastEnabled)
                    .toggleStyle(.switch)

                HStack {
                    Text("Target IP:")
                        .font(.caption.bold())
                    TextField("255.255.255.255", text: $engine.targetHost)
                        .textFieldStyle(.roundedBorder)
                    Text("Port:")
                        .font(.caption.bold())
                    TextField("4000", text: $portText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 64)
                        .onChange(of: portText) { _, val in
                            if let p = UInt16(val) { engine.targetPort = p }
                        }
                }

                HStack(spacing: 8) {
                    Button("Broadcast (255.255.255.255)") { engine.targetHost = "255.255.255.255" }
                        .controlSize(.small)
                    Button("Localhost (127.0.0.1)") { engine.targetHost = "127.0.0.1" }
                        .controlSize(.small)
                }

                Divider()
                HStack(spacing: 16) {
                    StatBadge(label: "TX Total", value: "\(engine.txPacketCount)", color: .blue)
                    StatBadge(label: "0x65 AHRS", value: "\(engine.txAHRSCount)", color: .green)
                    StatBadge(label: "0x14 Traffic", value: "\(engine.txTrafficCount)", color: .purple)
                }
            }
            .padding(6)
        }
    }
}

struct QuickDecryptionCardView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        GroupBox("0x26 AES-128-ECB-CTS Decryption") {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("Ownship/AHRS Key:")
                        .font(.caption.bold())
                    Text(engine.ownshipKeyPreview)
                        .font(.caption.monospaced())
                        .foregroundColor(engine.hasOwnshipKey ? .green : .secondary)
                }
                HStack(spacing: 14) {
                    StatBadge(label: "Decrypted", value: "\(engine.decrypted0x26Count)", color: .green)
                    StatBadge(label: "Skipped", value: "\(engine.skipped0x26Count)", color: .orange)
                    StatBadge(label: "Failed", value: "\(engine.failed0x26Count)", color: .red)
                }
                if engine.syntheticModeEnabled {
                    Toggle("Encrypt synthetic 0x28/0x0A as 0x26", isOn: $engine.syntheticEncrypt0x26)
                        .toggleStyle(.checkbox)
                        .font(.caption)
                }
                if let err = engine.lastDecryptionError {
                    Text(err)
                        .font(.caption2)
                        .foregroundColor(.red)
                        .lineLimit(2)
                }
            }
            .padding(6)
        }
    }
}

struct StatBadge: View {
    let label: String
    let value: String
    let color: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption2)
                .foregroundColor(.secondary)
            Text(value)
                .font(.headline.monospacedDigit())
                .foregroundColor(color)
        }
    }
}

// MARK: - Decryption & Keys Tab

struct KeysDecryptionView: View {
    @ObservedObject var engine: SentryBridgeEngine
    @State private var ownshipInput: String = ""
    @State private var trafficInput: String = ""
    @State private var feedback: String?
    @State private var feedbackIsError: Bool = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text("Keychain-Backed AES-128 Decryption Keys")
                    .font(.title2.bold())
                Text("SentryBridge does not embed or distribute any proprietary keys. Enter your own 32-character hexadecimal (128-bit) AES key below; it is stored securely in your macOS Keychain under service org.freeavionics.SentryBridge.keys.")
                    .font(.callout)
                    .foregroundColor(.secondary)

                GroupBox("Ownship / AHRS Key (0x26 AES-128-ECB-CTS)") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Stored:")
                                .font(.caption.bold())
                            Text(engine.ownshipKeyPreview)
                                .font(.caption.monospaced())
                                .foregroundColor(engine.hasOwnshipKey ? .green : .secondary)
                        }
                        HStack {
                            SecureField("32 hex chars (e.g. 00112233445566778899AABBCCDDEEFF)", text: $ownshipInput)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                            Button("Save to Keychain") { save(.ownshipKey, input: ownshipInput) }
                                .buttonStyle(.borderedProminent)
                            Button("Clear") { clear(.ownshipKey) }
                                .disabled(!engine.hasOwnshipKey)
                        }
                    }
                    .padding(8)
                }

                GroupBox("Traffic Key (Optional 0x26 Fallback)") {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Stored:")
                                .font(.caption.bold())
                            Text(engine.trafficKeyPreview)
                                .font(.caption.monospaced())
                                .foregroundColor(engine.hasTrafficKey ? .green : .secondary)
                        }
                        HStack {
                            SecureField("32 hex chars (optional)", text: $trafficInput)
                                .textFieldStyle(.roundedBorder)
                                .font(.system(.body, design: .monospaced))
                            Button("Save to Keychain") { save(.trafficKey, input: trafficInput) }
                            Button("Clear") { clear(.trafficKey) }
                                .disabled(!engine.hasTrafficKey)
                        }
                    }
                    .padding(8)
                }

                if let fb = feedback {
                    Text(fb)
                        .font(.callout)
                        .foregroundColor(feedbackIsError ? .red : .green)
                }

                GroupBox("Synthetic Testing Helper") {
                    HStack {
                        Text("For Synthetic Test Mode only (non-proprietary dummy key 5A5A…5A5A):")
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Spacer()
                        Button("Save Synthetic Dummy Key") {
                            save(.ownshipKey, input: String(repeating: "5A", count: 16))
                        }
                    }
                    .padding(8)
                }

                QuickDecryptionCardView(engine: engine)
            }
            .padding(20)
        }
    }

    private func save(_ kind: SentryKeyKind, input: String) {
        do {
            try engine.saveKey(hex: input, kind: kind)
            feedback = "Saved \(kind.displayName) to macOS Keychain."
            feedbackIsError = false
            if kind == .ownshipKey { ownshipInput = "" } else { trafficInput = "" }
        } catch {
            feedback = error.localizedDescription
            feedbackIsError = true
        }
    }

    private func clear(_ kind: SentryKeyKind) {
        do {
            try engine.clearKey(kind: kind)
            feedback = "Removed \(kind.displayName) from Keychain."
            feedbackIsError = false
        } catch {
            feedback = error.localizedDescription
            feedbackIsError = true
        }
    }
}

// MARK: - Live Packet & Traffic Inspector Tab

struct PacketTrafficInspectorView: View {
    @ObservedObject var engine: SentryBridgeEngine
    @State private var selectedFilterID: UInt8? = nil
    @State private var selectedFrameID: UUID? = nil

    var filteredFrames: [GDL90Frame] {
        guard let f = selectedFilterID else { return engine.recentFrames }
        return engine.recentFrames.filter { $0.messageID == f }
    }

    var selectedFrame: GDL90Frame? {
        guard let id = selectedFrameID else { return filteredFrames.first }
        return filteredFrames.first(where: { $0.id == id }) ?? filteredFrames.first
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 8) {
                    Button(action: { selectedFilterID = nil }) {
                        Text("All (\(engine.recentFrames.count))")
                    }
                    .buttonStyle(.bordered)
                    .tint(selectedFilterID == nil ? .blue : .secondary)

                    ForEach(engine.messageStats) { stat in
                        Button(action: {
                            selectedFilterID = (selectedFilterID == stat.messageID) ? nil : stat.messageID
                        }) {
                            Text(String(format: "0x%02X %@ · %d (%.0f Hz)", stat.messageID, stat.name, stat.count, stat.hz))
                                .font(.caption.monospacedDigit())
                        }
                        .buttonStyle(.bordered)
                        .tint(selectedFilterID == stat.messageID ? .blue : .secondary)
                    }

                    Spacer()
                    Button("Clear") { engine.clearInspector() }
                        .buttonStyle(.bordered)
                }
                .padding(10)
            }
            Divider()

            HSplitView {
                List(filteredFrames, selection: $selectedFrameID) { frame in
                    HStack {
                        Text(String(format: "0x%02X", frame.messageID))
                            .font(.caption.bold().monospaced())
                            .frame(width: 42, alignment: .leading)
                        Text(frame.messageName)
                            .font(.caption)
                            .frame(width: 130, alignment: .leading)
                        Text(frame.source.rawValue)
                            .font(.caption2)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(.secondary.opacity(0.15))
                            .cornerRadius(4)
                        Spacer()
                        Text("\(frame.body.count) B")
                            .font(.caption2.monospacedDigit())
                            .foregroundColor(.secondary)
                        Circle()
                            .fill(frame.crcValid ? Color.green : Color.red)
                            .frame(width: 7, height: 7)
                    }
                    .tag(frame.id)
                }
                .frame(minWidth: 380)

                VSplitView {
                    GroupBox("Selected Frame Hex Dump") {
                        if let f = selectedFrame {
                            ScrollView {
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("\(String(format: "0x%02X", f.messageID)) — \(f.messageName) (\(f.body.count) bytes) · Source: \(f.source.rawValue) · CRC: \(f.crcValid ? "VALID" : "INVALID")")
                                        .font(.caption.bold())
                                    if let note = f.note {
                                        Text(note).font(.caption2).foregroundColor(.secondary)
                                    }
                                    Text(formatHexDump(f.body))
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                }
                                .padding(8)
                            }
                        } else {
                            Text("Select a frame to inspect its payload.")
                                .foregroundColor(.secondary)
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
                    }
                    .frame(minHeight: 200)

                    GroupBox("Decoded Traffic (\(engine.trafficTargets.count))") {
                        TrafficTableView(targets: engine.trafficTargets)
                    }
                    .frame(minHeight: 180)
                }
            }
        }
    }

    private func formatHexDump(_ data: Data) -> String {
        var lines: [String] = []
        let bytes = Array(data)
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            let chunk = bytes[offset ..< min(offset + 16, bytes.count)]
            let hexPart = chunk.map { String(format: "%02X", $0) }.joined(separator: " ")
            let paddedHex = hexPart.padding(toLength: 47, withPad: " ", startingAt: 0)
            let asciiPart = chunk.map { (32...126).contains($0) ? String(UnicodeScalar($0)) : "." }.joined()
            lines.append(String(format: "%04X  %@  |%@|", offset, paddedHex, asciiPart))
        }
        return lines.joined(separator: "\n")
    }
}

struct TrafficTableView: View {
    let targets: [TrafficTarget]

    var body: some View {
        Table(targets) {
            TableColumn("ICAO") { t in Text(t.icaoHex).font(.caption.monospaced()) }.width(64)
            TableColumn("Callsign") { t in Text(t.callsign ?? "—").font(.caption.bold()) }.width(82)
            TableColumn("Alt (ft)") { t in Text(t.altitudeFeet.map { "\($0)" } ?? "—").font(.caption.monospacedDigit()) }.width(68)
            TableColumn("GS (kt)") { t in Text(t.groundSpeedKnots.map { "\($0)" } ?? "—").font(.caption.monospacedDigit()) }.width(58)
            TableColumn("Trk") { t in Text(t.trackDegrees.map { String(format: "%.0f°", $0) } ?? "—").font(.caption.monospacedDigit()) }.width(48)
            TableColumn("Position") { t in
                if let lat = t.latitude, let lon = t.longitude {
                    Text(String(format: "%.4f, %.4f", lat, lon)).font(.caption.monospacedDigit())
                } else {
                    Text("—").foregroundColor(.secondary)
                }
            }
            TableColumn("Source") { t in Text(t.source).font(.caption2) }.width(105)
        }
    }
}

// MARK: - /stats & Settings Tab

struct StatsSettingsView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        HSplitView {
            GroupBox("ws://\(engine.sentryHost)/stats Telemetry") {
                VStack(alignment: .leading, spacing: 10) {
                    if let s = engine.latestStats {
                        VStack(alignment: .leading, spacing: 8) {
                            HStack(spacing: 18) {
                                StatBadge(label: "Roll", value: s.rollDeg.map { String(format: "%.2f°", $0) } ?? "—", color: .blue)
                                StatBadge(label: "Pitch", value: s.pitchDeg.map { String(format: "%.2f°", $0) } ?? "—", color: .blue)
                                StatBadge(label: "CO (ppm)", value: s.coPPM.map { String(format: "%.0f", $0) } ?? "—", color: .green)
                                StatBadge(label: "Pressure", value: (s.pressureHPa ?? engine.latestBaro?.pressureMbar).map { String(format: "%.1f mbar", $0) } ?? "—", color: .orange)
                                StatBadge(label: "Battery", value: {
                                    if let pct = s.batteryPercent, let mv = s.batteryVoltageMV {
                                        return String(format: "%.0f%% (%.2fV)", pct, Double(mv)/1000.0)
                                    } else if let b = engine.latestBattery {
                                        return String(format: "%d%% (%.2fV)", b.capacityPercent, Double(b.voltageMV)/1000.0)
                                    }
                                    return s.batteryPercent.map { String(format: "%.0f%%", $0) } ?? "—"
                                }(), color: .green)
                                StatBadge(label: "GPS", value: {
                                    let fixStr = (s.gpsFix == true) ? "FIX" : "NO FIX"
                                    if let sats = s.satellites { return "\(sats) sats (\(fixStr))" }
                                    return fixStr
                                }(), color: s.gpsFix == true ? .green : .purple)
                            }
                            HStack(spacing: 18) {
                                if let fw = s.firmwareVersion { StatBadge(label: "Device FW", value: fw, color: .secondary) }
                                if let t = s.baroTempC { StatBadge(label: "Baro Temp", value: String(format: "%.1f°C", t), color: .secondary) }
                                if let t = s.ambientTempC { StatBadge(label: "Ambient", value: String(format: "%.1f°C", t), color: .secondary) }
                                if let up = s.uptimeSeconds { StatBadge(label: "Uptime", value: "\(up)s", color: .secondary) }
                                if let p1090 = s.packets1090ES { StatBadge(label: "1090ES Pkts", value: "\(p1090)", color: .secondary) }
                            }
                        }
                        Divider()
                        ScrollView {
                            Text(s.rawJSON)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    } else {
                        Text("No /stats WebSocket messages received yet.")
                            .foregroundColor(.secondary)
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
                .padding(8)
            }

            GroupBox("http://\(engine.sentryHost)/settings/") {
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        Button("Fetch /settings/") {
                            Task { await engine.refreshSentrySettings() }
                        }
                        Spacer()
                        Button("Enable publicGDL90") {
                            Task { await engine.setCompatibilityMode(true) }
                        }
                        Button("Disable publicGDL90") {
                            Task { await engine.setCompatibilityMode(false) }
                        }
                    }
                    Divider()
                    ScrollView {
                        Text(engine.settingsJSON.isEmpty ? "Click Fetch /settings/ while connected to Sentry Wi-Fi." : engine.settingsJSON)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                .padding(8)
            }
        }
        .padding(12)
    }
}

// MARK: - Footer

struct StatusFooterView: View {
    @ObservedObject var engine: SentryBridgeEngine

    var body: some View {
        HStack(spacing: 12) {
            Circle()
                .fill(engine.isConnected ? Color.green : (engine.syntheticModeEnabled ? Color.blue : Color.gray))
                .frame(width: 8, height: 8)
            Text(engine.statusMessage)
                .font(.caption)
                .lineLimit(1)
            Spacer()
            if let id = engine.deviceID {
                Text("Sentry FW \(id.primary.firmwareVersionString) · HW \(id.primary.hardwareID) · SN \(String(format: "%016llX", id.primary.serialNumber))")
                    .font(.caption2.monospaced())
                    .foregroundColor(.secondary)
            }
            if engine.isReplaying {
                Text("Replay: \(engine.replayProgress)")
                    .font(.caption2.monospacedDigit())
                    .foregroundColor(.blue)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 6)
        .background(.bar)
    }
}
