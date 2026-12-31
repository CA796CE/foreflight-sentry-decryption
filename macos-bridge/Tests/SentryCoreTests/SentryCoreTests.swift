import XCTest
@testable import SentryCore

final class SentryCoreTests: XCTestCase {

    // MARK: - 1. GDL90 CRC-16-CCITT & Framing Tests

    func testGDL90CRCKnownHeartbeatVector() {
        let body = Data([0x00, 0x81, 0x41, 0xDB, 0xD0, 0x08, 0x02])
        let crc = GDL90CRC.compute(body)
        XCTAssertEqual(crc, 0x8BB3, String(format: "Expected 0x8BB3, got 0x%04X", crc))

        let framed = GDL90Framer.frame(body: body)
        XCTAssertEqual(framed.first, 0x7E)
        XCTAssertEqual(framed.last, 0x7E)
        let extracted = GDL90Framer.extractFrames(from: framed)
        XCTAssertEqual(extracted.count, 1)
        XCTAssertTrue(extracted[0].crcValid)
        XCTAssertEqual(extracted[0].body, body)
    }

    func testGDL90ByteStuffingRoundTripWith7EAnd7D() {
        let body = Data([0x28, 0x00, 0x7E, 0x7D, 0x00, 0x5E, 0x5D, 0x7E, 0x7D])
        let framed = GDL90Framer.frame(body: body)
        let inner = framed.dropFirst().dropLast()
        XCTAssertFalse(inner.contains(0x7E))

        let frames = GDL90Framer.extractFrames(from: framed)
        XCTAssertEqual(frames.count, 1)
        XCTAssertTrue(frames[0].crcValid)
        XCTAssertEqual(frames[0].body, body)
    }

    // MARK: - 2. AES-128-ECB-CTS 0x26 Round-Trip Tests (Synthetic Key Only)

    func testAES128ECB_CTSRoundTripExact16AndNonAligned29And66Bytes() {
        let syntheticKey = Data((0..<16).map { UInt8($0 * 11 + 3) })

        // Exact 32 bytes (2 blocks)
        let plain32 = Data((0..<32).map { UInt8($0) })
        let ct32 = SentryDecryptor.encryptAES128ECB_CTS(plaintext: plain32, key: syntheticKey)!
        XCTAssertEqual(ct32.count, 32)
        XCTAssertNotEqual(ct32, plain32)
        XCTAssertEqual(SentryDecryptor.decryptAES128ECB_CTS(ciphertext: ct32, key: syntheticKey), plain32)

        // Scout 29-byte 0x14 Traffic Report (r = 13, 3 stolen bytes per cbpowell Part 3)
        var plain29 = encodeTrafficOrOwnship(
            messageID: 0x14, icao: 0xA1B2C3, latitude: 10.05, longitude: 20.05,
            altitudeFeet: 5500, groundSpeedKnots: 165, trackDegrees: 90, verticalSpeedFPM: 500, callsign: "TEST01"
        )
        plain29.append(0x42)
        XCTAssertEqual(plain29.count, 29)
        let ct29 = SentryDecryptor.encryptAES128ECB_CTS(plaintext: plain29, key: syntheticKey)!
        XCTAssertEqual(ct29.count, 29)
        XCTAssertEqual(SentryDecryptor.decryptAES128ECB_CTS(ciphertext: ct29, key: syntheticKey), plain29)

        // Captured 66-byte 0x28 0x00 AHRS payload (wrapped as 68-byte 0x26 frame, r = 2)
        let ahrs66 = AHRS0x28Decoder.encodeForTesting(rollDeg: -18.5, pitchDeg: 7.2)
        XCTAssertEqual(ahrs66.count, 66)
        let body0x26 = SentryDecryptor.encrypt0x26Body(innerBody: ahrs66, envelopeByte: 0x00, key: syntheticKey)!
        XCTAssertEqual(body0x26[0], 0x26)
        XCTAssertEqual(body0x26.count, 68)

        let res = SentryDecryptor.decrypt0x26(body: body0x26, ownshipKey: syntheticKey)
        switch res {
        case .decrypted(let inner, let usedKey, _):
            XCTAssertEqual(usedKey, .ownshipKey)
            XCTAssertEqual(inner, ahrs66)
            let decoded = AHRS0x28Decoder.decode(inner)!
            XCTAssertEqual(decoded.rawRollDeg, -18.5, accuracy: 0.05)
            XCTAssertEqual(decoded.rawPitchDeg, 7.2, accuracy: 0.05)
        default:
            XCTFail("Expected successful 0x26 CTS decryption")
        }

        // Missing key -> .missingKey
        if case .missingKey = SentryDecryptor.decrypt0x26(body: body0x26, ownshipKey: nil, trafficKey: nil) {
            // expected
        } else {
            XCTFail("Expected .missingKey when no key is supplied")
        }

        // Wrong key -> .failed
        let wrongKey = Data(repeating: 0xEE, count: 16)
        if case .failed = SentryDecryptor.decrypt0x26(body: body0x26, ownshipKey: wrongKey) {
            // expected
        } else {
            XCTFail("Expected .failed when wrong key is supplied")
        }
    }

    // MARK: - 3. 0x28 Quaternion -> Roll/Pitch & Calibration Tests

    func testAHRS0x28QuaternionAndCalibration() {
        let level = AHRS0x28Decoder.decode(AHRS0x28Decoder.encodeForTesting(rollDeg: 0, pitchDeg: 0))!
        XCTAssertEqual(level.rawRollDeg, 0.0, accuracy: 0.01)
        XCTAssertEqual(level.rawPitchDeg, 0.0, accuracy: 0.01)

        let banked = AHRS0x28Decoder.decode(AHRS0x28Decoder.encodeForTesting(rollDeg: 30.0, pitchDeg: 15.0))!
        XCTAssertEqual(banked.rawRollDeg, 30.0, accuracy: 0.05)
        XCTAssertEqual(banked.rawPitchDeg, 15.0, accuracy: 0.05)

        var cal = AHRSCalibration(swapAxes: false, invertRoll: false, invertPitch: false)
        cal.zeroLevel(currentRawRoll: 3.5, currentRawPitch: -2.0)
        let (zeroR, zeroP) = cal.apply(rawRoll: 3.5, rawPitch: -2.0)
        XCTAssertEqual(zeroR, 0.0, accuracy: 0.001)
        XCTAssertEqual(zeroP, 0.0, accuracy: 0.001)
    }

    // MARK: - 4. 0x25 Identification Decoder Test

    func testSentry0x25IdentificationDecoder() {
        var body = Data([0x25, 0x01, 2, 4, 45, 0x53])
        var sn: UInt64 = 0x0000_0000_1234_5678
        withUnsafeBytes(of: &sn) { body.append(contentsOf: $0) }
        body.append(contentsOf: [UInt8](repeating: 0xFF, count: 12))

        let decoded = SentryIdentification0x25.decode(body)!
        XCTAssertEqual(decoded.subtype, 0x01)
        XCTAssertEqual(decoded.primary.firmwareVersionString, "2.4.45")
        XCTAssertEqual(decoded.primary.hardwareID, 0x53)
        XCTAssertEqual(decoded.primary.serialNumber, 0x0000_0000_1234_5678)
        XCTAssertNil(decoded.secondary)
    }

    // MARK: - 5. /stats WebSocket JSON Parser Tests

    func testSentryStatsParserGenericSchema() {
        let json = """
        {
          "firmware": "1.0.32",
          "sensor": {
            "imu": { "roll": -12.4, "pitch": 4.8 },
            "co": { "ppm": 2.5 },
            "baro": { "pressure": 1012.8 }
          },
          "battery": { "percent": 91 },
          "gps": { "fix": true, "satellites": 12 }
        }
        """
        let snap = SentryStatsParser.parse(json)!
        XCTAssertEqual(snap.rollDeg ?? 0, -12.4, accuracy: 0.001)
        XCTAssertEqual(snap.pitchDeg ?? 0, 4.8, accuracy: 0.001)
        XCTAssertEqual(snap.coPPM ?? 0, 2.5, accuracy: 0.001)
        XCTAssertEqual(snap.pressureHPa ?? 0, 1012.8, accuracy: 0.001)
        XCTAssertEqual(snap.batteryPercent ?? 0, 91.0, accuracy: 0.001)
        XCTAssertEqual(snap.gpsFix, true)
        XCTAssertEqual(snap.satellites, 12)
        XCTAssertEqual(snap.firmwareVersion, "1.0.32")
    }

    func testSentryStatsParserRealMY23Schema() {
        let json = """
        {
          "CO_SENSOR_ADC_MV": 142,
          "CO_SENSOR_PPM": 0,
          "CO_SENSOR_STATE": 1,
          "batteryCapacity_%": 90,
          "batteryVoltage_mv": 4048,
          "deviceVersion": "1.0.37-Sentry-MY23",
          "host": {
            "1090esPkts": 47,
            "GPS": { "FixType": 0, "GnssAlt": 0, "NumSats": 0 }
          },
          "sensor": {
            "ats": { "temp_c": 25.05 },
            "baro": { "altitude_m": -44.94, "pressure_mbar": 1018.663, "temp_c": 34.02 },
            "imu": { "pitch": 2.9874, "roll": 3.0697 }
          },
          "traffic": { "numTrafficElements": 0 },
          "uptime_s": 456
        }
        """
        let snap = SentryStatsParser.parse(json)!
        XCTAssertEqual(snap.rollDeg ?? 0, 3.0697, accuracy: 0.0001)
        XCTAssertEqual(snap.pitchDeg ?? 0, 2.9874, accuracy: 0.0001)
        XCTAssertEqual(snap.coPPM ?? -1, 0.0, accuracy: 0.001)
        XCTAssertEqual(snap.coSensorState, 1)
        XCTAssertEqual(snap.pressureHPa ?? 0, 1018.663, accuracy: 0.001)
        XCTAssertEqual(snap.baroAltitudeM ?? 0, -44.94, accuracy: 0.01)
        XCTAssertEqual(snap.baroTempC ?? 0, 34.02, accuracy: 0.01)
        XCTAssertEqual(snap.ambientTempC ?? 0, 25.05, accuracy: 0.01)
        XCTAssertEqual(snap.batteryPercent ?? 0, 90.0, accuracy: 0.01)
        XCTAssertEqual(snap.batteryVoltageMV, 4048)
        XCTAssertEqual(snap.gpsFix, false)
        XCTAssertEqual(snap.gpsFixType, 0)
        XCTAssertEqual(snap.satellites, 0)
        XCTAssertEqual(snap.firmwareVersion, "1.0.37-Sentry-MY23")
        XCTAssertEqual(snap.uptimeSeconds, 456)
        XCTAssertEqual(snap.packets1090ES, 47)
    }

    // MARK: - 6. Captured Sentry 0x28 Subtypes (0x00 AHRS, 0x01 Baro, 0x03 Battery)

    func testRealSentry0x28Subtypes() {
        // 66-byte 0x28 0x00 AHRS (matches /stats roll=3.07 deg, pitch=2.99 deg, accelZ=0.989 g)
        let ahrsHex = "28005f742e3f1a24193d2e6656ba061c3bbfe9ffffffd5ffffffdd030000e7010000f30000000dffffff0000000000000000000000002ae4ffff36f3ffff00000000"
        let ahrs = AHRS0x28Decoder.decode(Data(hexString: ahrsHex)!)!
        XCTAssertEqual(ahrs.rawRollDeg, 3.07, accuracy: 0.02)
        XCTAssertEqual(ahrs.rawPitchDeg, 2.99, accuracy: 0.02)
        XCTAssertEqual(ahrs.accelX ?? 0, -0.023, accuracy: 0.001)
        XCTAssertEqual(ahrs.accelY ?? 0, -0.043, accuracy: 0.001)
        XCTAssertEqual(ahrs.accelZ ?? 0, 0.989, accuracy: 0.001)

        // 16-byte 0x28 0x01 Barometer
        let baroHex = "2801ee8d01001b4fffff490d00000000"
        let baro = SentryBaro0x2801.decode(Data(hexString: baroHex)!)!
        XCTAssertEqual(baro.pressureMbar, 1018.70, accuracy: 0.01)
        XCTAssertEqual(baro.altitudeMeters, -45.285, accuracy: 0.001)
        XCTAssertEqual(baro.tempCelsius, 34.01, accuracy: 0.01)

        // 17-byte 0x28 0x03 Battery
        let battHex = "2803d00f4b0d5a2b00961000005e020000"
        let batt = SentryBattery0x2803.decode(Data(hexString: battHex)!)!
        XCTAssertEqual(batt.voltageMV, 4048)
        XCTAssertEqual(batt.capacityPercent, 90)
    }

    // MARK: - 7. 0x21 Mode-S DF17 -> GDL90 0x14 Traffic Transcoding Test

    func testTrafficTranscoder0x21To0x14() {
        let transcoder = TrafficTranscoder()
        transcoder.updateOwnshipReference(lat: 10.0000, lon: 20.0000)

        let icao: UInt32 = 0xA4B5C6
        let hdr = Data([0x21, 0x00, 0x00, 0x00])

        let csBody = hdr + TrafficTranscoder.encodeSyntheticDF17Callsign(icao: icao, callsign: "TEST01")
        XCTAssertNil(transcoder.process0x21(csBody))

        let velBody = hdr + TrafficTranscoder.encodeSyntheticDF17Velocity(icao: icao, gsKnots: 180, trackDeg: 270, vsFPM: -512)
        XCTAssertNil(transcoder.process0x21(velBody))

        let posBody = hdr + TrafficTranscoder.encodeSyntheticDF17Position(icao: icao, lat: 10.0600, lon: 19.9600, altitudeFeet: 6500)
        let body0x14 = transcoder.process0x21(posBody)
        XCTAssertNotNil(body0x14)
        XCTAssertEqual(body0x14?.count, 28)
        XCTAssertEqual(body0x14?[0], 0x14)

        let target = transcoder.targets[icao]!
        XCTAssertEqual(target.callsign, "TEST01")
        XCTAssertEqual(target.altitudeFeet, 6500)
        XCTAssertEqual(target.groundSpeedKnots, 180)
        XCTAssertEqual(target.latitude ?? 0, 10.0600, accuracy: 0.001)
        XCTAssertEqual(target.longitude ?? 0, 19.9600, accuracy: 0.001)

        let framed = GDL90Framer.frame(body: body0x14!)
        let parsed = GDL90Framer.extractFrames(from: framed)
        XCTAssertEqual(parsed.count, 1)
        XCTAssertTrue(parsed[0].crcValid)
    }

    // MARK: - 8. ForeFlight 0x65 0x01 AHRS Encoding Test

    func testForeFlight0x6501AHRSEncodeDecode() {
        let ahrs = ForeFlightAHRS(rollDegrees: -24.6, pitchDegrees: 8.3)
        let body = ahrs.encodeBody()
        XCTAssertEqual(body.count, 12)
        XCTAssertEqual(body[0], 0x65)
        XCTAssertEqual(body[1], 0x01)
        XCTAssertEqual(body[6], 0xFF); XCTAssertEqual(body[7], 0xFF)
        XCTAssertEqual(body[8], 0xFF); XCTAssertEqual(body[9], 0xFF)
        XCTAssertEqual(body[10], 0xFF); XCTAssertEqual(body[11], 0xFF)

        let decoded = ForeFlightAHRS.decodeBody(body)!
        XCTAssertEqual(decoded.rollDegrees ?? 0, -24.6, accuracy: 0.05)
        XCTAssertEqual(decoded.pitchDegrees ?? 0, 8.3, accuracy: 0.05)
        XCTAssertNil(decoded.headingDegrees)
        XCTAssertNil(decoded.indicatedAirspeedKnots)
        XCTAssertNil(decoded.trueAirspeedKnots)
    }

    // MARK: - 9. Capture & Replay JSONL Round-Trip Test

    func testCaptureReplayRoundTrip() throws {
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("SentryBridgeTest-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let recorder = CaptureRecorder()
        let url = try recorder.start(directory: tmpDir)
        let dg = GDL90Framer.frame(body: GDL90Heartbeat.encodeBody())
        recorder.writeUDP(dg)
        recorder.writeStatsJSON("{\"sensor\":{\"imu\":{\"roll\":1.5,\"pitch\":-0.5}}}")
        recorder.stop()

        let loaded = try CaptureReplayer.loadRecords(from: url)
        XCTAssertEqual(loaded.count, 2)
        XCTAssertEqual(loaded[0].kind, .udp4000)
        XCTAssertEqual(Data(hexString: loaded[0].hex ?? ""), dg)
        XCTAssertEqual(loaded[1].kind, .statsWS)
    }

    // MARK: - 10. Mount Location 3D Quaternion Rotation Tests

    func testMountLocationQuaternionRotations() {
        for mount in SentryMountLocation.allCases {
            // Level aircraft in each mount orientation -> should decode to 0 deg roll, 0 deg pitch
            let levelBody = AHRS0x28Decoder.encodeForTesting(rollDeg: 0.0, pitchDeg: 0.0, mount: mount)
            let levelReading = AHRS0x28Decoder.decode(levelBody)!
            let levelEuler = levelReading.eulerDegrees(for: mount)
            XCTAssertEqual(levelEuler.roll, 0.0, accuracy: 0.05, "Level roll failed for \(mount.rawValue)")
            XCTAssertEqual(levelEuler.pitch, 0.0, accuracy: 0.05, "Level pitch failed for \(mount.rawValue)")

            // Banked +18 deg roll, +9 deg pitch in each mount orientation
            let tiltedBody = AHRS0x28Decoder.encodeForTesting(rollDeg: 18.0, pitchDeg: 9.0, mount: mount)
            let tiltedReading = AHRS0x28Decoder.decode(tiltedBody)!
            let tiltedEuler = tiltedReading.eulerDegrees(for: mount)
            XCTAssertEqual(tiltedEuler.roll, 18.0, accuracy: 0.1, "Tilted roll failed for \(mount.rawValue)")
            XCTAssertEqual(tiltedEuler.pitch, 9.0, accuracy: 0.1, "Tilted pitch failed for \(mount.rawValue)")
        }
    }

    // MARK: - 11. Zero Pitch & Bank + 4-Way Fine Trim Tests

    func testZeroAndFourWayFineTrim() {
        var cal = AHRSCalibration(mountLocation: .rightWindow)
        cal.zeroLevel(currentRawRoll: 4.0, currentRawPitch: -2.5, clearTrim: true)
        var (r, p) = cal.apply(rawRoll: 4.0, rawPitch: -2.5)
        XCTAssertEqual(r, 0.0, accuracy: 0.001)
        XCTAssertEqual(p, 0.0, accuracy: 0.001)

        // Apply 4-way trim: +1.0 deg pitch up, -0.5 deg roll left
        cal.pitchTrimDeg += 1.0
        cal.rollTrimDeg -= 0.5
        (r, p) = cal.apply(rawRoll: 4.0, rawPitch: -2.5)
        XCTAssertEqual(r, -0.5, accuracy: 0.001)
        XCTAssertEqual(p, 1.0, accuracy: 0.001)
    }

    // MARK: - 12. Auto-Zero Stationary Detector Test

    func testAutoZeroStationaryDetector() {
        let det = AutoZeroDetector(windowSeconds: 2.0, maxSpreadDeg: 0.35, rearmDeltaDeg: 3.0)
        let t0 = Date(timeIntervalSince1970: 1000)
        XCTAssertFalse(det.ingest(roll: 3.0, pitch: 2.0, gyroMagDegPerSec: 0.2, at: t0))
        XCTAssertFalse(det.ingest(roll: 3.05, pitch: 2.02, gyroMagDegPerSec: 0.2, at: t0.addingTimeInterval(0.7)))
        XCTAssertFalse(det.ingest(roll: 3.02, pitch: 1.98, gyroMagDegPerSec: 0.1, at: t0.addingTimeInterval(1.4)))
        // At 2.1s stationary -> fires once
        XCTAssertTrue(det.ingest(roll: 3.04, pitch: 2.01, gyroMagDegPerSec: 0.1, at: t0.addingTimeInterval(2.1)))
        // Remains stationary -> does not fire again
        XCTAssertFalse(det.ingest(roll: 3.03, pitch: 2.00, gyroMagDegPerSec: 0.1, at: t0.addingTimeInterval(2.6)))
    }

    // MARK: - 13. Sentry /settings/ JSON Parsing & Serialization Test

    func testSentrySettingsParserAndEncoding() {
        let json = """
        {
          "led": { "brightness": 37 },
          "logging": true,
          "ahrs": { "mount": "right" },
          "wifi": { "ssid": "Sentry_1234" }
        }
        """
        let snap = SentrySettingsParser.parse(json)!
        XCTAssertEqual(snap.ledBrightness, 37)
        XCTAssertEqual(snap.loggingEnabled, true)
        XCTAssertEqual(snap.loggingKeyPath, ["logging"])
        XCTAssertNotNil(snap.ahrsSectionSummary)

        let ledPayload = SentrySettingsParser.encodeLEDBrightnessPayload(75)!
        let ledObj = try! JSONSerialization.jsonObject(with: ledPayload) as! [String: [String: Int]]
        XCTAssertEqual(ledObj["led"]?["brightness"], 75)

        let logPayload = SentrySettingsParser.encodeBoolPayload(keyPath: ["log", "enabled"], value: false)!
        let logObj = try! JSONSerialization.jsonObject(with: logPayload) as! [String: [String: Bool]]
        XCTAssertEqual(logObj["log"]?["enabled"], false)
    }

    // MARK: - 14. ADS-B & Traffic Status Tracker Test

    func testADSBStatusTracker() {
        var st = ADSBStatusSnapshot()
        XCTAssertEqual(st.signalStatusText, "No Towers")
        XCTAssertEqual(ADSBStatusSnapshot.relativeTimeString(from: nil), "None")

        let now = Date()
        st.ingestTraffic1090(at: now.addingTimeInterval(-3))
        st.ingestTraffic978(at: now.addingTimeInterval(-25))
        st.ingestOwnship(hasValidPosition: true, at: now)
        st.uplinkTowerCount = 2

        XCTAssertEqual(st.signalStatusText, "2 Towers")
        XCTAssertEqual(ADSBStatusSnapshot.relativeTimeString(from: st.lastTraffic1090, now: now), "Moments ago")
        XCTAssertEqual(ADSBStatusSnapshot.relativeTimeString(from: st.lastTraffic978, now: now), "25s ago")
        XCTAssertTrue(st.ownshipDetected)
    }
}
