import Foundation
import CommonCrypto

public enum SentryDecryptionStatus: Sendable {
    case decrypted(innerBody: Data, usedKey: SentryKeyKind, innerCRCVerified: Bool)
    case missingKey
    case failed(reason: String)
}

/// Clean-room AES-128-ECB + Ciphertext Stealing (CTS) decryptor for Sentry/Scout 0x26 frames.
/// Wire format (after 0x7E unframing, 0x7D destuffing, and 2-byte CRC removal):
///   Byte 0: 0x26 (message ID)
///   Byte 1: envelope byte (0x00 / 0x01)
///   Bytes 2..end: AES-128-ECB-CTS ciphertext (length N >= 16)
public enum SentryDecryptor {
    /// Known inner GDL90 / uAvionix message IDs after decrypting 0x26.
    public static let knownInnerMessageIDs: Set<UInt8> = [
        0x00, // Heartbeat
        0x07, // Uplink Data
        0x0A, // Ownship Report
        0x0B, // Ownship Geo Alt
        0x14, // Traffic Report (28 bytes, or 29 bytes with Scout geo-alt extension)
        0x21, // Raw 1090ES ADS-B
        0x24, // Raw 978 UAT
        0x25, // Device Status / ID
        0x27, // Proprietary Telemetry
        0x28, // Proprietary AHRS (quaternion + IMU)
        0x4C, // Stratux AHRS
        0x65  // ForeFlight Extended
    ]

    /// Low-level single-block or multi-block AES-128-ECB transform (input must be a multiple of 16 bytes).
    public static func aes128ECB(data: Data, key: Data, operation: CCOperation) -> Data? {
        guard key.count == kCCKeySizeAES128, !data.isEmpty, data.count % kCCBlockSizeAES128 == 0 else {
            return nil
        }
        var out = Data(count: data.count)
        var outLength: size_t = 0
        let status = out.withUnsafeMutableBytes { outBytes in
            data.withUnsafeBytes { inBytes in
                key.withUnsafeBytes { keyBytes in
                    CCCrypt(
                        operation,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode),
                        keyBytes.baseAddress, kCCKeySizeAES128,
                        nil,
                        inBytes.baseAddress, data.count,
                        outBytes.baseAddress, outBytes.count,
                        &outLength
                    )
                }
            }
        }
        guard status == kCCSuccess, outLength == data.count else { return nil }
        return out
    }

    /// Decrypts ciphertext of length N >= 16 using AES-128-ECB with Ciphertext Stealing (CTS).
    /// - If N % 16 == 0: standard AES-128-ECB block decryption.
    /// - If r = N % 16 (1 <= r <= 15):
    ///   1. Decrypt full blocks in [0 ..< N - 16 - r] with AES-128-ECB.
    ///   2. Decrypt final 16-byte block T = ciphertext[(N - 16)..<N] -> D_T.
    ///   3. First (16 - r) bytes of D_T are the stolen tail of C_prev; last r bytes of D_T are final r plaintext bytes.
    ///   4. Reassemble C_prev = ciphertext[(N - 16 - r)..<(N - 16)] + D_T[0..<(16 - r)] and decrypt -> P_prev (16 bytes).
    ///   5. Plaintext = [prefix] + P_prev + D_T[(16 - r)..<16].
    public static func decryptAES128ECB_CTS(ciphertext: Data, key: Data) -> Data? {
        let n = ciphertext.count
        guard key.count == kCCKeySizeAES128, n >= 16 else { return nil }

        let r = n % 16
        if r == 0 {
            return aes128ECB(data: ciphertext, key: key, operation: CCOperation(kCCDecrypt))
        }

        let prefixLen = n - 16 - r
        var plaintext = Data(capacity: n)

        if prefixLen > 0 {
            let prefixCipher = Data(ciphertext[ciphertext.startIndex ..< ciphertext.index(ciphertext.startIndex, offsetBy: prefixLen)])
            guard let prefixPlain = aes128ECB(data: prefixCipher, key: key, operation: CCOperation(kCCDecrypt)) else {
                return nil
            }
            plaintext.append(prefixPlain)
        }

        let leadStart = ciphertext.index(ciphertext.startIndex, offsetBy: prefixLen)
        let tailStart = ciphertext.index(ciphertext.endIndex, offsetBy: -16)
        let leadingFragment = Data(ciphertext[leadStart ..< tailStart]) // length r
        let tailBlock = Data(ciphertext[tailStart ..< ciphertext.endIndex]) // length 16

        guard let decryptedTail = aes128ECB(data: tailBlock, key: key, operation: CCOperation(kCCDecrypt)) else {
            return nil
        }

        let stolenCount = 16 - r
        let stolenBytes = decryptedTail[0 ..< stolenCount]
        let finalPlaintextTail = decryptedTail[stolenCount ..< 16]

        var cPrev = Data(capacity: 16)
        cPrev.append(leadingFragment)
        cPrev.append(stolenBytes)

        guard let pPrev = aes128ECB(data: cPrev, key: key, operation: CCOperation(kCCDecrypt)) else {
            return nil
        }

        plaintext.append(pPrev)
        plaintext.append(finalPlaintextTail)
        return plaintext
    }

    /// Encrypts plaintext of length N >= 16 using AES-128-ECB with Ciphertext Stealing (CTS).
    /// Provided for unit testing and synthetic test mode.
    public static func encryptAES128ECB_CTS(plaintext: Data, key: Data) -> Data? {
        let n = plaintext.count
        guard key.count == kCCKeySizeAES128, n >= 16 else { return nil }

        let r = n % 16
        if r == 0 {
            return aes128ECB(data: plaintext, key: key, operation: CCOperation(kCCEncrypt))
        }

        let prefixLen = n - 16 - r
        var ciphertext = Data(capacity: n)

        if prefixLen > 0 {
            let prefixPlain = Data(plaintext[plaintext.startIndex ..< plaintext.index(plaintext.startIndex, offsetBy: prefixLen)])
            guard let prefixCipher = aes128ECB(data: prefixPlain, key: key, operation: CCOperation(kCCEncrypt)) else {
                return nil
            }
            ciphertext.append(prefixCipher)
        }

        let pPrevStart = plaintext.index(plaintext.startIndex, offsetBy: prefixLen)
        let pPrevEnd = plaintext.index(pPrevStart, offsetBy: 16)
        let pPrev = Data(plaintext[pPrevStart ..< pPrevEnd])
        let pTail = Data(plaintext[pPrevEnd ..< plaintext.endIndex]) // length r

        guard let cPrev = aes128ECB(data: pPrev, key: key, operation: CCOperation(kCCEncrypt)) else {
            return nil
        }

        let leadingFragment = cPrev[0 ..< r]
        let stolenBytes = cPrev[r ..< 16] // length 16 - r

        var tPlain = Data(capacity: 16)
        tPlain.append(stolenBytes)
        tPlain.append(pTail)

        guard let tailCipher = aes128ECB(data: tPlain, key: key, operation: CCOperation(kCCEncrypt)) else {
            return nil
        }

        ciphertext.append(leadingFragment)
        ciphertext.append(tailCipher)
        return ciphertext
    }

    /// Wraps an inner plaintext message body into a 0x26 encrypted body (0x26 + envelope + CTS ciphertext).
    public static func encrypt0x26Body(innerBody: Data, envelopeByte: UInt8 = 0x00, key: Data) -> Data? {
        guard let ct = encryptAES128ECB_CTS(plaintext: innerBody, key: key) else { return nil }
        var body = Data(capacity: 2 + ct.count)
        body.append(0x26)
        body.append(envelopeByte)
        body.append(ct)
        return body
    }

    /// Attempts to decrypt a Sentry/Scout 0x26 message body using user-supplied Keychain keys.
    /// Tries ownshipKey first, then optional trafficKey.
    public static func decrypt0x26(
        body: Data,
        ownshipKey: Data?,
        trafficKey: Data? = nil
    ) -> SentryDecryptionStatus {
        guard body.count >= 18, body[0] == 0x26 else {
            return .failed(reason: "Invalid 0x26 frame length (\(body.count) bytes; need >= 18)")
        }

        var keysToTry: [(SentryKeyKind, Data)] = []
        if let k = ownshipKey, k.count == 16 { keysToTry.append((.ownshipKey, k)) }
        if let k = trafficKey, k.count == 16 { keysToTry.append((.trafficKey, k)) }

        guard !keysToTry.isEmpty else {
            return .missingKey
        }

        let ciphertext = Data(body.dropFirst(2))

        for (kind, key) in keysToTry {
            guard let plain = decryptAES128ECB_CTS(ciphertext: ciphertext, key: key) else {
                continue
            }

            // Case 1: Decrypted payload is itself a 0x7E-framed GDL90 message
            if plain.first == GDL90Framer.flagByte {
                let innerFrames = GDL90Framer.extractFrames(from: plain, source: .decrypted0x26)
                if let validFrame = innerFrames.first(where: { $0.crcValid }) {
                    return .decrypted(innerBody: validFrame.body, usedKey: kind, innerCRCVerified: true)
                }
            }

            // Case 2: Decrypted payload is a raw GDL90/uAvionix message body with trailing CRC-16
            if plain.count >= 3 && GDL90CRC.verify(destuffedWithCRC: plain) {
                let innerBody = Data(plain.dropLast(2))
                if let mid = innerBody.first, knownInnerMessageIDs.contains(mid) {
                    return .decrypted(innerBody: innerBody, usedKey: kind, innerCRCVerified: true)
                }
            }

            // Case 3: Decrypted payload is a raw message body directly (e.g., 29-byte 0x14 traffic or 43-byte 0x28 AHRS)
            if isPlausibleInnerBody(plain) {
                return .decrypted(innerBody: plain, usedKey: kind, innerCRCVerified: false)
            }
        }

        return .failed(reason: "Decrypted payload did not match a valid GDL90/uAvionix message structure (check key)")
    }

    private static func isPlausibleInnerBody(_ plain: Data) -> Bool {
        guard let mid = plain.first, knownInnerMessageIDs.contains(mid) else { return false }
        switch mid {
        case 0x00: return plain.count >= 7
        case 0x0A: return plain.count >= 28
        case 0x0B: return plain.count >= 5
        case 0x14: return plain.count >= 28
        case 0x21: return plain.count >= 18
        case 0x24: return plain.count >= 18
        case 0x25: return plain.count >= 14
        case 0x27: return plain.count >= 16
        case 0x28:
            guard plain.count >= 18, plain[1] == 0x00 else { return plain.count >= 16 }
            if let q = AHRS0x28Decoder.decode(plain) {
                let norm = sqrt(q.qw*q.qw + q.qx*q.qx + q.qy*q.qy + q.qz*q.qz)
                return norm > 0.5 && norm < 1.5
            }
            return false
        case 0x65: return plain.count >= 12
        default: return true
        }
    }
}
