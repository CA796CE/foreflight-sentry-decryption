# Sentry SDK & Integration Guide

Language-agnostic guide for building software that reads a uAvionix
**ForeFlight Sentry / Sentry Plus** and re-emits standard GDL90 plus ForeFlight
AHRS (`0x65 0x01`) for other EFBs and displays. Byte-level formats are in
[`PROTOCOL.md`](PROTOCOL.md). A working Swift implementation — the `SentryCore`
SwiftPM library and the native macOS SwiftUI app **SentryBridge** — is in
[`../macos-bridge/`](../macos-bridge/).

> **No keys are included or distributed here or in `macos-bridge/`.** Keys are
> supplied by the user at runtime and kept in the OS keychain or an environment
> variable. Do not commit keys, captures, serial numbers, or positions.

---

## 1. Architecture

```text
                    Sentry Wi-Fi AP (192.168.4.1)
 ┌──────────────┐  UDP :63093 announce (every ~5 s)   ┌─────────────────────────┐
 │              │ ─────────────────────────────────▶ │                         │
 │    Sentry    │  UDP :4000  0x25 / 0x26 (encrypted) │      Bridge / SDK       │
 │              │ ─────────────────────────────────▶ │                         │
 │              │  ws /stats  JSON telemetry (~2 Hz)  │  frame → CRC → decrypt  │
 │              │ ◀────────────────────────────────▶ │  → decode → calibrate   │
 │              │  HTTP /settings/  read / write      │  → transcode → emit     │
 └──────────────┘                                     └───────────┬─────────────┘
                                                                  │ UDP :4000
                                                                  ▼
                                              EFB / display: standard GDL90
                                              (0x00, 0x0A, 0x0B, 0x14)
                                              + ForeFlight AHRS (0x65 0x01)
```

Pipeline stages:

| Stage | Input | Output | Spec |
| --- | --- | --- | --- |
| Discovery | timer | `{"App":"<name>","GDL90":{"port":4000}}` to UDP `:63093` | §1 |
| Framing | UDP `:4000` datagram | CRC-checked message bodies | §2 |
| Decryption | `0x26` body + user key | inner message (`0x28 xx`, `0x27 00`, `0x21`) | §3 |
| AHRS decode | `0x28 0x00` | quaternion, accel, gyro → roll/pitch | §4.2 |
| Calibration | roll/pitch | mount rotation, zero offsets, trim | §4 |
| Traffic | `0x21` / `0x24` | standard `0x14` | §4.8 |
| Telemetry | `/stats` JSON | CO, battery, baro, GPS, fallback attitude | §5 |
| Settings | HTTP | LED brightness, `publicGDL90` | §6 |
| Output | all of the above | framed GDL90 + `0x65 0x01` to the EFB | §4.9 |

Two integration styles:

1. **Out-of-process bridge.** Run a bridge (for example the macOS app in
   `macos-bridge/`) that outputs standard GDL90 + `0x65 0x01` on UDP `:4000`.
   The consuming app only needs a standard GDL90 parser.
2. **In-process.** Implement the pipeline from [`PROTOCOL.md`](PROTOCOL.md) in the
   target language, or link `SentryCore` from a Swift project.

---

## 2. Key storage

- A key is 16 bytes (AES-128), usually entered as 32 hexadecimal characters.
- **Never hardcode a key** in source, tests, docs, or sample captures.
- Load order that works well:
  1. OS keychain / credential store (macOS Keychain, iOS Keychain, Windows
     Credential Manager, Linux Secret Service).
  2. Environment variable for CLI tools and tests, e.g. `SENTRY_OWNSHIP_KEY`
     (and optionally `SENTRY_TRAFFIC_KEY` if a device/firmware uses a separate
     traffic key).
  3. Otherwise: no key. Still run in `publicGDL90` mode or use `/stats`.
- Validate length (exactly 16 bytes) and hex characters before saving.
- Unit tests should use a synthetic key generated in the test, never a real one.

Swift (`SentryCore`):

```swift
import SentryCore

let keychain = KeychainStore()   // default service: org.freeavionics.SentryBridge.keys
try keychain.save(hex: userEnteredHexKey, for: .ownshipKey)   // user-supplied at runtime
let key: Data? = keychain.loadKeyBytes(for: .ownshipKey)     // falls back to SENTRY_OWNSHIP_KEY
try keychain.delete(for: .ownshipKey)
```

Python:

```python
import os

def load_key() -> bytes | None:
    hexkey = os.environ.get("SENTRY_OWNSHIP_KEY")   # or read from the OS keychain
    if not hexkey:
        return None
    key = bytes.fromhex(hexkey.strip())
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes (32 hex chars)")
    return key
```

---

## 3. Pipeline pseudocode

```text
every 5 s:  send_udp_broadcast(63093, '{"App":"MyBridge","GDL90":{"port":4000}}')

on udp_4000_datagram(d):
    for body in gdl90_extract_frames(d):          # split 0x7E, destuff 0x7D, verify CRC
        switch body[0]:
        case 0x25:  device = parse_0x25(body)      # firmware, hardware id (do not log serial publicly)
        case 0x26:
            if key is none: count_encrypted(); continue
            inner = decrypt_cts(body[2:], key)
            handle_inner(inner)
        case 0x00, 0x0A, 0x0B, 0x14:               # publicGDL90 mode: standard, pass through
            if body[0] == 0x0A: traffic.set_ownship_reference(body)
            emit(frame(body))
        case 0x21, 0x24:
            if report = traffic.transcode(body): emit(frame(report))
        case 0x65:
            pass                                   # never re-forward AHRS output (loopback)
        default: count_unknown(body[0])

handle_inner(inner):
    switch inner[0..1]:
    case 0x28 0x00:
        q = read_quaternion(inner)
        (roll, pitch) = euler(mount_rotate(q, mount))
        if auto_zero: maybe_zero(roll, pitch)
        (roll, pitch) = apply_offsets_and_trim(roll, pitch)
        emit(frame(encode_0x65_01(roll, pitch)))
    case 0x28 0x01:  baro = parse_baro(inner)
    case 0x28 0x03:  battery = parse_battery(inner)
    case 0x28 0x06:  status = parse_status(inner)
    case 0x27 0x00:  gps = parse_gps(inner)        # timestamp verified; position TBD without fix
    case 0x21 ...:   if report = traffic.transcode(inner): emit(frame(report))
```

GDL90 CRC table (any language):

```text
for i in 0..255:
    crc = i << 8
    for _ in 0..7:
        crc = ((crc << 1) ^ 0x1021) if (crc & 0x8000) else (crc << 1)
        crc &= 0xFFFF
    table[i] = crc
```

### Swift (`SentryCore`, low-level)

```swift
import Foundation
import SentryCore

let transcoder = TrafficTranscoder()
let key: Data? = KeychainStore().loadKeyBytes(for: .ownshipKey)

func onDatagram(_ datagram: Data) {
    for frame in GDL90Framer.extractFrames(from: datagram) where frame.crcValid {
        switch frame.messageID {
        case 0x26:
            if case .decrypted(let inner, _, _) = SentryDecryptor.decrypt0x26(body: frame.body, ownshipKey: key) {
                if inner.count >= 2, inner[0] == 0x28, inner[1] == 0x00,
                   let ahrs = AHRS0x28Decoder.decode(inner) {
                    let e = ahrs.eulerDegrees(for: .dash)
                    let out = GDL90Framer.frame(body: ForeFlightAHRS(rollDegrees: e.roll, pitchDegrees: e.pitch).encodeBody())
                    _ = out // send to EFB
                } else if inner.first == 0x21, let t = transcoder.process0x21(inner) {
                    _ = GDL90Framer.frame(body: t)
                }
            }
        case 0x21:
            if let t = transcoder.process0x21(frame.body) { _ = GDL90Framer.frame(body: t) }
        default:
            break
        }
    }
}
```

### Swift (`SentryCore`, high-level engine)

```swift
import SentryCore

await MainActor.run {
    let engine = SentryBridgeEngine()
    engine.setMountLocation(.rightWindow)
    engine.autoZeroEnabled = true
    engine.targetHost = "255.255.255.255"
    engine.targetPort = 4000
    engine.rebroadcastEnabled = true
    engine.sentryHost = "192.168.4.1"
    engine.connect()
    // engine.$rollDegrees / $pitchDegrees / $trafficTargets / $adsbStatus publish live values
}
```

### Python (sketch)

```python
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def aes_ecb_dec(key: bytes, block: bytes) -> bytes:
    d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return d.update(block) + d.finalize()

def decrypt_cts(c: bytes, key: bytes) -> bytes:
    n, r = len(c), len(c) % 16
    if r == 0:
        return b"".join(aes_ecb_dec(key, c[i:i+16]) for i in range(0, n, 16))
    if n <= 16:
        raise ValueError("CTS ciphertext must exceed one block")
    prefix_len = n - 16 - r
    out = b"".join(aes_ecb_dec(key, c[i:i+16]) for i in range(0, prefix_len, 16))
    l, t = c[prefix_len:n-16], c[n-16:]
    d = aes_ecb_dec(key, t)
    prev = aes_ecb_dec(key, l + d[:16-r])
    return out + prev + d[16-r:]

def parse_ahrs_0x28_00(p: bytes):
    import struct
    w, x, y, z = struct.unpack_from("<4f", p, 2)
    ax, ay, az = (v / 1000 for v in struct.unpack_from("<3i", p, 18))
    gx, gy, gz = (v / 1000 for v in struct.unpack_from("<3i", p, 30))
    return (w, x, y, z), (ax, ay, az), (gx, gy, gz)
```

### Rust (sketch)

```rust
// Cargo: aes, cipher (block decryption), byteorder or manual LE reads
use aes::Aes128;
use cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};

fn dec_block(cipher: &Aes128, b: &[u8]) -> [u8; 16] {
    let mut block = GenericArray::clone_from_slice(b);
    cipher.decrypt_block(&mut block);
    block.into()
}

pub fn decrypt_cts(key: &[u8; 16], c: &[u8]) -> Option<Vec<u8>> {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let (n, r) = (c.len(), c.len() % 16);
    if n < 16 { return None; }
    if r == 0 {
        return Some(c.chunks(16).flat_map(|b| dec_block(&cipher, b)).collect());
    }
    if n <= 16 { return None; }
    let prefix_len = n - 16 - r;
    let mut out: Vec<u8> = c[..prefix_len].chunks(16).flat_map(|b| dec_block(&cipher, b)).collect();
    let d = dec_block(&cipher, &c[n - 16..]);
    let mut prev_ct = c[prefix_len..n - 16].to_vec();
    prev_ct.extend_from_slice(&d[..16 - r]);
    out.extend_from_slice(&dec_block(&cipher, &prev_ct));
    out.extend_from_slice(&d[16 - r..]);
    Some(out)
}
```

(The sketches show the algorithm only; add framing, CRC, and output handling.)

---

## 4. Mount Location, Auto-Zero, Zero Pitch & Bank, and trim

State to keep per installation:

```text
mount          : Dash | LeftWindow | RightWindow
roll_offset    : degrees   (set by Zero / Auto-Zero)
pitch_offset   : degrees
roll_trim      : degrees   (fine trim, 0.5° steps)
pitch_trim     : degrees
```

1. **Mount rotation.** `q_aircraft = q_sensor * conjugate(q_mount)`, with
   `q_mount` from [`PROTOCOL.md` §4.2](PROTOCOL.md). Dash is identity.
2. **Euler extraction** using the Sentry axis convention (X → pitch, Y → roll).
3. **Zero Pitch & Bank** (manual): store the current mount-corrected roll/pitch
   as `roll_offset` / `pitch_offset`.
4. **Auto-Zero Pitch & Bank**: when enabled, zero once the unit has been
   stationary for about 2 s. A practical detector: over a sliding ~2 s window,
   roll and pitch spread ≤ ~0.35°, and gyro magnitude < ~2°/s. Fire only once
   per stationary period; re-arm after the attitude moves by more than ~3°.
5. **Fine trim**: four arrows adjust `pitch_trim` / `roll_trim` by ±0.5°.
   **Reset Trim** sets both to 0.
6. **Output**:
   `roll_out = roll_mounted - roll_offset + roll_trim`,
   `pitch_out = pitch_mounted - pitch_offset + pitch_trim`.

Swift:

```swift
var cal = AHRSCalibration(mountLocation: .rightWindow)
let autoZero = AutoZeroDetector(windowSeconds: 2.0, maxSpreadDeg: 0.35)

let m = reading.eulerDegrees(for: cal.mountLocation)
if autoZero.ingest(roll: m.roll, pitch: m.pitch, gyroMagDegPerSec: reading.gyroMagnitudeDegPerSec) {
    cal.zeroLevel(currentRawRoll: m.roll, currentRawPitch: m.pitch)
}
cal.pitchTrimDeg += 0.5          // one trim-arrow press
let (roll, pitch) = cal.apply(rawRoll: m.roll, rawPitch: m.pitch)
```

Mount Location, zero offsets, and trim are client-side corrections applied by the
bridge; they are independent of the Sentry's own `ahrs` settings.

---

## 5. Settings and telemetry

```bash
# Read settings
curl -s http://192.168.4.1/settings/

# LED brightness 0..100
curl -X POST -H 'Content-Type: application/json' \
     -d '{"led":{"brightness":60}}' 'http://192.168.4.1/settings/?action=set'

# Compatibility mode (plaintext GDL90). Persists across reboot; not shown by GET.
curl -X POST -d '{"publicGDL90":true}'  'http://192.168.4.1/settings/?action=set'
curl -X POST -d '{"publicGDL90":false}' 'http://192.168.4.1/settings/?action=set'
```

`/stats` can be consumed with any WebSocket library
(`ws://192.168.4.1/stats`). Parse defensively: key names vary by firmware.
Useful fields: `sensor.imu.roll`, `sensor.imu.pitch`, `CO_SENSOR_PPM`,
`batteryCapacity_%`, `batteryVoltage_mv`, `sensor.baro.pressure_mbar`,
`host.GPS.FixType`, `host.GPS.NumSats`, `host.UplinkTowerCount`,
`traffic.numTrafficElements`.

A status panel in the style of ForeFlight's device page can show: connection
state, firmware (`deviceVersion` / `0x25`), battery, CO, signal status
(tower count, or "No Towers"), FIS-B uplink counts, time since last 978/UAT,
1090ES, and TIS-B message, and ownship detected / not detected.

---

## 6. Offline capture and replay (`.jsonl`)

A simple line-delimited JSON format records both UDP datagrams and `/stats`
messages with timestamps, so decoding can be developed and regression-tested
without hardware. One JSON object per line:

```json
{"timestamp": 1700000000.125, "kind": "udp4000", "hex": "7e2501...7e"}
{"timestamp": 1700000000.500, "kind": "statsWS", "json": "{\"deviceVersion\":\"...\"}"}
```

| Field | Meaning |
| --- | --- |
| `timestamp` | Unix epoch seconds (floating point) when the record was received |
| `kind` | `udp4000` (raw UDP datagram, may hold several GDL90 frames) or `statsWS` (one `/stats` JSON message) |
| `hex` | For `udp4000`: the datagram bytes as lowercase hex, including `0x7E` flags and stuffing |
| `json` | For `statsWS`: the raw JSON text |

Replay: read lines in order, hex-decode `udp4000` records and feed them to the
same datagram handler used live; pass `statsWS` records to the `/stats` parser.
Optionally pace replay by `timestamp` differences.

> **Captures are sensitive.** They contain the device serial (in `0x25`), and
> with a GPS fix or nearby traffic they contain positions, ICAO addresses, and
> callsigns. Keep captures local and never commit them (see this repo's
> `.gitignore` and anonymity notes).

---

## 7. macOS bridge (`macos-bridge/`)

```bash
cd macos-bridge
swift build            # builds SentryCore + SentryBridge
swift test             # unit tests (synthetic keys and synthetic data only)
./scripts/build-app.sh # builds and ad-hoc signs build/SentryBridge.app
open build/SentryBridge.app
```

Requirements: macOS 14+, Swift 5.10+ (Xcode 15+). `SentryCore` also targets
iOS 17+ and visionOS 1+. On Apple platforms, allow local network access
(`NSLocalNetworkUsageDescription`, and `NSAllowsLocalNetworking` for plain HTTP
to `192.168.4.1`); `scripts/build-app.sh` writes these into the app bundle.

The app provides: live connection and discovery, `0x26` decryption with a
Keychain-stored user key, packet inspector, artificial horizon, Mount Location,
Auto-Zero, Zero Pitch & Bank with trim arrows, LED brightness, `/settings/`
viewer, `/stats` telemetry, ADS-B/traffic status, UDP rebroadcast of standard
GDL90 + `0x65 0x01`, a synthetic test mode, and `.jsonl` capture.

To use `SentryCore` from another Swift package in this repo, depend on it by
path (`.package(path: "../macos-bridge")`) or from a checkout of
`CA796CE/foreflight-sentry-decryption`, and import `SentryCore`.

---

## 8. Checklist for a new integration

- [ ] Send the `:63093` discovery announce periodically.
- [ ] Verify GDL90 CRC with the non-XMODEM recurrence; destuff before checking.
- [ ] Implement CTS, not plain ECB, for `0x26` payloads whose length is not a multiple of 16.
- [ ] Load keys at runtime only; never commit them.
- [ ] Map quaternion axes as X → pitch, Y → roll; apply mount rotation before zero/trim.
- [ ] Do not re-forward self-emitted `0x65` frames received on `:4000`.
- [ ] Restore `publicGDL90=false` after testing compatibility mode.
- [ ] Keep captures, serials, positions, and callsigns out of commits and bug reports.
