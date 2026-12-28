# ForeFlight Sentry Wire Protocol Specification

Hardware-verified wire protocol for the uAvionix **ForeFlight Sentry / Sentry Plus**
portable ADS-B / GPS / AHRS receiver, covering the default (encrypted) `0x26` stream,
the decoded proprietary messages carried inside it, the plaintext
`publicGDL90` ("compatibility") mode, and the device's HTTP / WebSocket services.

**Verified live against:**

- Device firmware (`/stats` `deviceVersion`): `1.0.37-Sentry-MY23`
- `0x25` Identification firmware: `2.4.45`, Hardware ID `0x53` (`'S'`)

This complements the notes elsewhere in this repo: [`../README.md`](../README.md)
(`publicGDL90`), [`../foreflight-connection-flow.md`](../foreflight-connection-flow.md)
(connection sequence), [`../encrypt-mode-traffic.md`](../encrypt-mode-traffic.md)
(encrypted-mode traffic), and [`../publicgdl90-test.md`](../publicgdl90-test.md).
For building a bridge on top of this spec, see [`SDK_INTEGRATION.md`](SDK_INTEGRATION.md);
a working macOS implementation lives in [`../macos-bridge/`](../macos-bridge/).

> **No keys in this document.** It describes wire formats and algorithms only.
> No decryption keys are included, and every byte example below is synthetic or
> redacted. Device serials, positions, and observed traffic identifiers are
> deliberately omitted.

---

## 1. Network & transport

The Sentry hosts an open Wi-Fi access point; the device is the gateway at
`192.168.4.1`.

| Channel | Protocol / port | Direction | Purpose |
| --- | --- | --- | --- |
| Discovery announce | UDP broadcast `:63093` | Client → Sentry (repeat about every 5 s) | Registers the client so the Sentry unicasts GDL90 to it on UDP `:4000`. Payload is JSON, e.g. `{"App":"ForeFlight","GDL90":{"port":4000}}`. The announce selects the GDL90 port, **not** the encryption mode. |
| GDL90 stream | UDP `:4000` | Sentry → client (unicast) | GDL90-framed messages. Default mode: `0x25` + `0x26`. `publicGDL90=true`: `0x00`, `0x0A`, `0x0B`, `0x21`, `0x25` (and occasional plaintext `0x27`/`0x28`). |
| Telemetry | WebSocket `ws://192.168.4.1/stats` | Sentry → client (~2 Hz) | Plaintext JSON: IMU roll/pitch, CO sensor, barometer, battery, GPS, NMEA and packet counters. Available regardless of `publicGDL90`. |
| Settings | HTTP `http://192.168.4.1/settings/` | Client ↔ Sentry | `GET /settings/` (or `GET /settings/?action=get`) reads settings JSON; `POST /settings/?action=set` writes a partial JSON object. |

A fresh client IP receives **no** UDP `:4000` traffic until it has sent the
discovery announce. Re-send it periodically; the registration is not permanent.

> **UDP `:4000` loopback caveat.** A bridge that listens on `0.0.0.0:4000` and
> rebroadcasts its own output (for example ForeFlight AHRS `0x65 0x01`) to
> `255.255.255.255:4000`, the subnet broadcast, or `127.0.0.1:4000` will receive
> its own outbound packets back on the listening socket. **Never decode-and-forward
> inbound `0x65` frames that the bridge itself emitted**, or the output rate grows
> without bound. Options: ignore `0x65` on input, send output to a different port,
> or bind the listener so it does not accept broadcast/loopback copies.

---

## 2. GDL90 framing and CRC-16

1. **Flags and byte-stuffing.** Every frame starts and ends with the flag byte
   `0x7E`. Inside the frame (message body + 2-byte FCS), a `0x7E` is sent as
   `0x7D 0x5E` and a `0x7D` as `0x7D 0x5D` (escape byte `0x7D` followed by
   `byte XOR 0x20`).
2. **CRC-16-CCITT, GDL90 variant (not XMODEM).** Build the 256-entry table from
   polynomial `0x1021`; initial CRC is `0x0000`. For each byte `b` of the
   unescaped message body:

   ```text
   crc = (table[(crc >> 8) & 0xFF] ^ ((crc << 8) & 0xFFFF) ^ b) & 0xFFFF
   ```

   The FCS is appended **little-endian**: `[crc & 0xFF, (crc >> 8) & 0xFF]`.
3. **Known test vector** (GDL90 ICD heartbeat): body `00 81 41 DB D0 08 02` →
   FCS `0x8BB3`, transmitted as `B3 8B`.

One UDP datagram may contain several concatenated `0x7E ... 0x7E` frames.
The CRC covers the message body exactly as carried, so a `0x26` frame's CRC is
computed over the **ciphertext** envelope, before decryption.

Decoding order: split on `0x7E` → remove byte-stuffing → check the last two
bytes against the CRC of the preceding bytes → the first body byte is the message ID.

---

## 3. `0x26` encrypted envelope (AES-128-ECB with Ciphertext Stealing)

After unframing, destuffing, and CRC verification, a `0x26` body is:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | Message ID `0x26` |
| 1 | 1 | Envelope byte (observed `0x00`) |
| 2 .. end | N | Ciphertext `C`, `N >= 16`. **N need not be a multiple of 16.** |

The cipher is AES-128 in ECB mode with **Ciphertext Stealing (CTS)** for the
trailing partial block. CTS is why decrypted inner messages can have lengths
such as 17, 18, 39, 43, or 66 bytes.

### Decryption algorithm

Let `r = N mod 16`.

- **If `r == 0`:** decrypt each 16-byte block of `C` independently with
  AES-128-ECB. Plaintext length is `N`.
- **If `1 <= r <= 15`:** the ciphertext must be longer than one block
  (`N > 16`).
  1. `prefixLen = N - 16 - r` (a multiple of 16, `>= 0`). Decrypt
     `C[0 ..< prefixLen]` block by block → `P_prefix`.
  2. Split the remainder into `L = C[prefixLen ..< N - 16]` (length `r`) and
     `T = C[N - 16 ..< N]` (the final full 16-byte block).
  3. `D_T = AES-128-ECB-Decrypt(T)`.
  4. The **last `r` bytes** of `D_T`, `D_T[16 - r ..< 16]`, are the final `r`
     plaintext bytes `P_tail`. The **first `16 - r` bytes** of `D_T` are the
     stolen tail of the preceding ciphertext block.
  5. Rebuild that preceding block: `C_prev = L || D_T[0 ..< 16 - r]` (16 bytes),
     and decrypt it → `P_prev`.
  6. Plaintext = `P_prefix || P_prev || P_tail`, length `N`.

Pseudocode:

```text
function decrypt_cts(C, key):
    N = len(C); r = N mod 16
    if r == 0:
        return concat(AES_ECB_dec(key, C[i .. i+16]) for i in 0, 16, ..., N-16)
    assert N > 16
    prefixLen = N - 16 - r
    P_prefix  = concat(AES_ECB_dec(key, C[i .. i+16]) for i in 0, 16, ..., prefixLen-16)
    L = C[prefixLen .. N-16]          # r bytes
    T = C[N-16 .. N]                  # 16 bytes
    D = AES_ECB_dec(key, T)
    P_prev = AES_ECB_dec(key, L + D[0 .. 16-r])
    P_tail = D[16-r .. 16]
    return P_prefix + P_prev + P_tail
```

The first one or two plaintext bytes are the **inner message ID** (and subtype).
A correct key yields a known inner ID (`0x21`, `0x27`, `0x28`, ...) and
structured fields; a wrong key yields noise. Use that as the validity check —
the GDL90 CRC does not cover the plaintext.

### Observed `0x26` frame catalog (`1.0.37-Sentry-MY23`, indoor, no GPS fix)

| `0x26` body length | Ciphertext `N` | `r` | Approx. rate | Inner message | Contents |
| --- | --- | --- | --- | --- | --- |
| 68 B | 66 B | 2 | ~5 Hz | `0x28 0x00` | AHRS: quaternion + accel + gyro |
| 18 B | 16 B | 0 | ~1 Hz | `0x28 0x01` | Barometer |
| 18 B | 16 B | 0 | ~1 Hz | `0x28 0x02` | All-zero payload in captures; meaning unknown |
| 19 B | 17 B | 1 | ~0.2 Hz | `0x28 0x03` | Battery |
| 41 B | 39 B | 7 | ~0.2 Hz | `0x28 0x06` | Sensor/status record with UTC timestamp |
| 45 B | 43 B | 11 | ~1 Hz | `0x27 0x00` | GPS / ownship telemetry |
| 20 B | 18 B | 2 | when traffic received | `0x21` | Raw 1090ES Mode S DF17/DF18 |

Notes:

- Every `0x26` frame in the verification captures, including the inner `0x21`
  traffic frames, decrypted to a structured message with the single ownship key.
  [`../encrypt-mode-traffic.md`](../encrypt-mode-traffic.md) reports that on the
  firmware tested there, a length-20 encrypted traffic class did **not** decrypt
  with that key. Treat encrypted-traffic behavior as possibly firmware-dependent;
  `publicGDL90` mode remains the reliable way to get plaintext `0x21` traffic.
- Scout receivers have been reported to carry 29-byte inner `0x14` traffic
  reports (`r = 13`) inside 31-byte `0x26` frames.

---

## 4. Message layouts

All multi-byte integers below are little-endian unless marked otherwise.
Offsets are relative to the start of the (inner, decrypted) message body.

### 4.1 `0x25` — Device Identification (26 bytes, plaintext, ~1 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0 | 1 | UInt8 | Message ID `0x25` |
| 1 | 1 | UInt8 | Subtype `0x01` |
| 2..4 | 3 | 3 × UInt8 | Primary firmware version `major.minor.patch` (e.g. `02 04 2D` = `2.4.45`) |
| 5 | 1 | UInt8 | Hardware ID (e.g. `0x53` = `'S'`) |
| 6..13 | 8 | UInt64 LE | 64-bit device serial number |
| 14..25 | 12 | 12 × UInt8 | Secondary device record, same 12-byte layout; all `0xFF` if absent |

Synthetic example (serial `0x0000000012345678`, secondary absent):

```text
25 01 02 04 2D 53 78 56 34 12 00 00 00 00 FF FF FF FF FF FF FF FF FF FF FF FF
```

### 4.2 `0x28 0x00` — AHRS (66 bytes, ~5 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x28 0x00` |
| 2..17 | 16 | 4 × Float32 LE | Unit quaternion `(w, x, y, z)` |
| 18..29 | 12 | 3 × Int32 LE | Accelerometer `(ax, ay, az)` in **milli-g** (÷ 1000 → g). Flat and level, Z ≈ `+990` (+0.990 g) |
| 30..41 | 12 | 3 × Int32 LE | Gyro rates `(gx, gy, gz)` in **milli-deg/s** (÷ 1000 → deg/s) |
| 42..65 | 24 | 6 × Int32 LE | Reserved / internal AHRS state (not decoded) |

**Body axis convention** (matches `/stats` `sensor.imu.roll` / `sensor.imu.pitch`
to about 0.01°):

- Body **+X** = lateral, toward the right wing. Rotation about X is **pitch**:
  `pitch = atan2(2*(w*x + y*z), 1 - 2*(x*x + y*y))`
- Body **+Y** = longitudinal, toward the nose. Rotation about Y is **roll**:
  `roll = asin(clamp(2*(w*y - z*x), -1, 1))`
- Body **+Z** = vertical, up. Rotation about Z is **yaw**:
  `yaw = atan2(2*(w*z + x*y), 1 - 2*(y*y + z*z))`

Convert radians to degrees after evaluating. Normalize the quaternion first.

**Mount Location rotations.** ForeFlight offers three mounting positions. Model
each as a unit quaternion `q_mount` describing the sensor body relative to the
level Dash frame, and recover aircraft attitude with
`q_aircraft = q_sensor * conjugate(q_mount)`:

| Mount Location | Orientation | `q_mount (w, x, y, z)` |
| --- | --- | --- |
| Dash | Flat on the dash, LEDs toward the nose | `(1, 0, 0, 0)` |
| Left Window | Vertical on the left window, LEDs up | `(0.5, 0.5, -0.5, -0.5)` |
| Right Window | Vertical on the right window, LEDs up | `(0.5, 0.5, 0.5, 0.5)` |

Then apply the same Euler extraction to `q_aircraft`. These rotations are
derived from the mounting geometry; the Dash case is the one verified directly
against `/stats`.

Shorter `0x28 0x00` variants have been seen on other firmware/devices where the
accelerometer and gyro are Float32 rather than Int32; check the length before
choosing the element type.

### 4.3 `0x28 0x01` — Barometer (16 bytes, ~1 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x28 0x01` |
| 2..5 | 4 | Int32 LE | Pressure in 0.01 mbar (÷ 100 → mbar/hPa) |
| 6..9 | 4 | Int32 LE | Pressure altitude in **mm** (÷ 1000 → m) |
| 10..13 | 4 | Int32 LE | Barometer temperature in 0.01 °C (÷ 100 → °C) |
| 14..15 | 2 | — | `00 00` observed |

All three values track `/stats` `sensor.baro.pressure_mbar`, `altitude_m`, and
`temp_c`.

### 4.4 `0x28 0x02` — unknown (16 bytes, ~1 Hz)

`28 02` followed by 14 zero bytes in every observed frame. Listed for
completeness; meaning unknown.

### 4.5 `0x28 0x03` — Battery (17 bytes, ~0.2 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x28 0x03` |
| 2..3 | 2 | UInt16 LE | Battery voltage in **mV** (matches `/stats` `batteryVoltage_mv`) |
| 4..5 | 2 | UInt16 LE | Not decoded |
| 6 | 1 | UInt8 | State of charge in **%** (matches `/stats` `batteryCapacity_%`) |
| 7..16 | 10 | — | Not decoded (includes slowly increasing counters) |

### 4.6 `0x28 0x06` — sensor/status record (39 bytes, ~0.2 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x28 0x06` |
| 2 | 1 | UInt8 | `0x01` observed |
| 3..4 | 2 | UInt16 LE | Not decoded (slowly varying, ~990 in captures) |
| 5..6 | 2 | — | `00 00` observed |
| 7..10 | 4 | UInt32 LE | Not decoded (varying) |
| 11..14 | 4 | UInt32 LE | UTC timestamp, seconds (equals `/stats` `host.GPS.UTCTime`) |
| 15..38 | 24 | — | `00` observed |

The CO reading itself is available in plaintext from `/stats`
(`CO_SENSOR_PPM`, `CO_SENSOR_STATE`, `CO_SENSOR_ADC_MV`).

### 4.7 `0x27 0x00` — GPS / ownship telemetry (43 bytes, ~1 Hz)

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x27 0x00` |
| 2 | 1 | UInt8 | `0x00` observed |
| 3..6 | 4 | UInt32 LE | UTC timestamp, seconds (equals `/stats` `host.GPS.UTCTime`) |
| 7..30 | 24 | — | `00` observed while there was no GPS fix |
| 31..38 | 8 | — | `55` × 8 observed while there was no GPS fix (likely a "no position" fill) |
| 39..42 | 4 | — | `00` observed |

The verification captures were taken indoors with `FixType = 0`, so the
position, altitude, and velocity fields could not be confirmed. Older notes in
this repo describe a `0x27` message with header `27 03`; the subtype byte may
differ by firmware. Until a fix-present capture is decoded, use the standard
plaintext ownship `0x0A` / geo-altitude `0x0B` (available in `publicGDL90` mode)
or `/stats` GPS fields for position.

### 4.8 `0x21` — raw 1090ES ADS-B → standard GDL90 `0x14`

`0x21` appears in plaintext in `publicGDL90` mode and as an inner message of
`0x26` in the default mode.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 1 | `0x21` |
| 1..3 | 3 | Header, observed `FF FF FF` |
| 4..17 | 14 | Raw 112-bit Mode S Extended Squitter (DF17, or DF18) |

Transcoding to a standard 28-byte GDL90 `0x14` Traffic Report:

1. DF = `msg[0] >> 3`; ICAO24 = `msg[1..3]`.
2. Type code TC = `msg[4] >> 3`:
   - TC 1–4: callsign / aircraft identification.
   - TC 9–18 (and 20–22): airborne position + altitude. Decode CPR with the
     **local** method using ownship position as reference, so even/odd pairing is
     not required.
   - TC 19: airborne velocity (ground speed, track, vertical rate).
   - TC 5–8: surface position.
3. Merge per-ICAO state and emit `0x14`: `14`, alert/address type, ICAO (3),
   latitude (3, semicircles `2^23/180`), longitude (3), altitude
   (12 bits, `(ft + 1000) / 25`) + misc nibble, NIC/NACp, horizontal velocity
   (12 bits, kt) + vertical velocity (12 bits, 64 ft/min units), track
   (8 bits, `360/256`°), emitter category, callsign (8 ASCII), emergency/priority.
4. Append the GDL90 CRC and frame with `0x7E` / byte-stuffing.

See [`../transcoder/README.md`](../transcoder/README.md) for the existing Python
implementation. Raw 978 MHz UAT reports use proprietary ID `0x24` (4-byte
header + UAT payload) and can be transcoded the same way.

### 4.9 `0x65 0x01` — ForeFlight Extended GDL90 AHRS (output, 12 bytes)

Not emitted by the Sentry in the default encrypted mode; a bridge generates it
from `0x28 0x00` (or from `/stats` roll/pitch) so EFBs that understand
ForeFlight's AHRS message can show attitude.

| Offset | Size | Type | Field |
| --- | --- | --- | --- |
| 0..1 | 2 | UInt8 × 2 | `0x65 0x01` |
| 2..3 | 2 | Int16 **BE** | Roll in 0.1° (right wing down positive); invalid `0x7FFF` |
| 4..5 | 2 | Int16 **BE** | Pitch in 0.1° (nose up positive); invalid `0x7FFF` |
| 6..7 | 2 | UInt16 **BE** | Heading: bit 15 = 1 for magnetic / 0 for true, bits 0..14 = heading in 0.1°; invalid `0xFFFF` |
| 8..9 | 2 | UInt16 **BE** | Indicated airspeed, kt; invalid `0xFFFF` |
| 10..11 | 2 | UInt16 **BE** | True airspeed, kt; invalid `0xFFFF` |

Example with zero roll/pitch and no heading or airspeed:

```text
65 01 00 00 00 00 FF FF FF FF FF FF
```

Reference: [ForeFlight GDL90 Extended Specification](https://www.foreflight.com/connect/spec/).

---

## 5. WebSocket `ws://192.168.4.1/stats` JSON schema (`1.0.37-Sentry-MY23`)

The socket pushes one JSON object about twice per second. Connect with a normal
WebSocket client (no subprotocol required). Observed keys:

| Key | Type | Meaning |
| --- | --- | --- |
| `deviceVersion` | string | Firmware version string, e.g. `"1.0.37-Sentry-MY23"` |
| `uptime_s` | int | Seconds since boot |
| `CO_SENSOR_PPM` | number | Carbon monoxide, ppm |
| `CO_SENSOR_STATE` | int | CO sensor state |
| `CO_SENSOR_ADC_MV` | int | CO sensor ADC reading, mV |
| `batteryCapacity_%` | number | Battery state of charge, 0–100 |
| `batteryVoltage_mv` | int | Battery voltage, mV |
| `sensor.imu.roll`, `sensor.imu.pitch` | double | Attitude, degrees |
| `sensor.baro.pressure_mbar` | double | Pressure, mbar/hPa |
| `sensor.baro.altitude_m` | double | Pressure altitude, m |
| `sensor.baro.temp_c` | double | Barometer temperature, °C |
| `sensor.ats.temp_c`, `sensor.ats.humidity_pRH` | double | Ambient temperature / humidity sensor (humidity read invalid in captures) |
| `sensor.als_Lux` | double | Ambient light |
| `host.GPS.FixType` | int | 0 = no fix, > 0 = fix |
| `host.GPS.NumSats` | int | Satellites used |
| `host.GPS.GnssAlt` | number | GNSS altitude |
| `host.GPS.UTCTime` | int | UTC seconds (may be a GPS-derived clock without a fix) |
| `host.GPS.positionAccuracy_mm`, `verticalAccuracy_mm`, `velocityAccuracy_mmps` | int | Accuracy estimates; large sentinel values when invalid |
| `host.GPS.timeOfFirstFix`, `timeToFirstFix_s` | int | Fix timing |
| `host.1090esPkts`, `host.1090ESPktsPerSec` | int | 1090ES reception counters |
| `host.UATLongPkts`, `host.UATLongPktsPerSec` | int | 978 UAT reception counters |
| `host.UplinkPkts`, `host.UplinkPktsPerSec`, `host.UplinkTowerCount` | int | FIS-B uplink counters / towers heard |
| `host.GDL90.*`, `gdl90.*`, `UDP.*`, `uart.*`, `NMEA.*` | object | Internal receive/transmit, CRC, and NMEA sentence counters |
| `traffic.numTrafficElements`, `numTrafficElements1090ES`, `numTrafficElementsUAT`, `numTrafficValidCoord` | int | Tracked traffic counts |
| `heapAvailable`, `heapLowWaterFree` | int | Free heap |

Key names differ across firmware versions; match keys defensively. `/stats`
roll/pitch is a convenient ~2 Hz fallback attitude source and a cross-check for
the `0x28 0x00` quaternion decode.

---

## 6. HTTP `/settings/` control API

- **Read:** `GET http://192.168.4.1/settings/` → JSON. Top-level sections include
  `client`, `wifi`, `led`, `ahrs`, `coAlarmLevel`, and `Power`
  (see [`../foreflight-connection-flow.md`](../foreflight-connection-flow.md)).
- **Write:** `POST http://192.168.4.1/settings/?action=set` with
  `Content-Type: application/json`. A partial object updates only the keys it
  contains. Success returns HTTP 200 (`Update successful`).

| Setting | Body | Notes |
| --- | --- | --- |
| LED brightness | `{"led":{"brightness": 50}}` | Integer `0..100`. Verified: only `led.brightness` changes. |
| Compatibility mode on | `{"publicGDL90": true}` | UDP `:4000` switches to plaintext standard GDL90 + `0x21`; no key needed. |
| Compatibility mode off | `{"publicGDL90": false}` | Returns to encrypted `0x25`/`0x26`. |

> **`publicGDL90` persistence warning.** The flag is stored in flash, so it
> **persists across reboots**, it applies to **all** connected clients, and it is
> **not echoed** by `GET /settings/`. Set it back to `false` when finished if the
> device should return to its default ForeFlight (encrypted) behavior.

On-device logging: no logging key was confirmed in `GET /settings/` on the
verified firmware. A client that wants to expose a logging toggle should look
for a logging-related key in the live settings JSON and only write a key that is
actually present.

---

## 7. Summary of a bridge data path

1. Join the Sentry AP; send the discovery announce to UDP `:63093` every ~5 s.
2. Receive UDP `:4000`; split, destuff, and CRC-check GDL90 frames.
3. `0x25` → firmware / hardware ID. `0x26` → AES-128-ECB-CTS decrypt → inner ID.
4. Inner `0x28 0x00` → quaternion → mount rotation → zero/trim → `0x65 0x01`.
5. Inner or plaintext `0x21` (and `0x24`) → decode Mode S / UAT → `0x14`.
6. Pass through standard `0x00`, `0x0A`, `0x0B`, `0x14`.
7. Optionally read `/stats` for CO, battery, baro, GPS, and fallback attitude.
8. Send standard GDL90 + `0x65 0x01` to the EFB, avoiding the `:4000` loopback.
