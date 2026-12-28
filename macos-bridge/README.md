# SentryBridge — macOS bridge and `SentryCore` library

Native macOS SwiftUI app and SwiftPM library that connect to a uAvionix
**ForeFlight Sentry / Sentry Plus**, decode its stream, and rebroadcast standard
GDL90 plus ForeFlight AHRS (`0x65 0x01`) on UDP port 4000 for other EFBs.

- Wire protocol: [`../docs/PROTOCOL.md`](../docs/PROTOCOL.md)
- Integration guide: [`../docs/SDK_INTEGRATION.md`](../docs/SDK_INTEGRATION.md)

> **No proprietary keys are included.** The AES-128 key is entered by the user
> in the app and stored in the macOS Keychain
> (`org.freeavionics.SentryBridge.keys`), or read from the optional environment
> variables `SENTRY_OWNSHIP_KEY` / `SENTRY_TRAFFIC_KEY`.

## Features

- Discovery announce on UDP `63093` and GDL90 reception on UDP `4000`
- `0x26` AES-128-ECB Ciphertext Stealing decryption with a user-supplied key
- `0x28 0x00` quaternion AHRS (~5 Hz), barometer, battery, GPS telemetry, and `0x21`/`0x24` → `0x14` traffic transcoding
- Artificial horizon, Mount Location (Left Window / Dash / Right Window), Auto-Zero, Zero Pitch & Bank, and 0.5° trim
- `ws://192.168.4.1/stats` telemetry and `/settings/` controls (LED brightness, `publicGDL90`)
- ADS-B / traffic status panel, packet inspector, synthetic test mode
- `.jsonl` capture to `~/Documents/SentryBridgeCaptures/` and offline replay
- UDP rebroadcast of standard GDL90 + `0x65 0x01`

## Build

Requires macOS 14+ and Swift 5.10+ (Xcode 15+).

```bash
cd macos-bridge
swift build
swift test
./scripts/build-app.sh
open build/SentryBridge.app
```

`SentryCore` builds for macOS 14+, iOS 17+, and visionOS 1+.

## Layout

| Path | Contents |
| --- | --- |
| `Package.swift` | SwiftPM package: library `SentryCore`, executable `SentryBridge` |
| `Sources/SentryCore/` | Framing/CRC, decryption, decoders, traffic transcoder, networking, settings, `/stats`, capture/replay |
| `Sources/SentryBridgeApp/` | SwiftUI macOS app |
| `Tests/SentryCoreTests/` | Unit tests using synthetic keys and synthetic data |
| `scripts/build-app.sh` | Builds and ad-hoc signs `build/SentryBridge.app` |
