#!/usr/bin/env python3
"""Does the OWNSHIP key decrypt the inner 0x21 TRAFFIC frames?

Context: PR #2 (sentry-protocol-sdk-macos-bridge) reports that on a plain Sentry
running 1.0.37-Sentry-MY23, the inner 0x21 traffic frames carried inside 0x26
decrypt with the SAME AES key as the ownship/AHRS (0x27/0x28) messages. On the
unit this repo was built against (Sentry Plus, firmware 1.0.32) that is NOT the
case, and this script is the focused check that shows it.

It takes the distinct len=20 traffic bodies (26 00 + 18B ciphertext) from a
secure-mode capture, decrypts them with the published ownship key under every
plausible unwrapping, and checks each result for (a) a valid inner 0x21 message
ID and (b) any ground-truth ICAO / callsign decoded from a simultaneous
public-mode capture. A right key lights up (b); a wrong key gives ~0 ICAO hits
and ~1/256 chance 0x21 bytes (pure noise).

  SENTRY_KEY=<hex> ./ownship_key_vs_traffic.py <secure.hex> --public <public.hex>

The key is read from $SENTRY_KEY (see common.py); captures are git-ignored. No
device identifiers, keys, or captures are committed.
"""
import argparse

from Crypto.Cipher import AES

import common


def ecb(key, ct):
    """Plain AES-128-ECB over the whole 16-byte blocks of ct (remainder dropped)."""
    n = (len(ct) // 16) * 16
    return AES.new(key, AES.MODE_ECB).decrypt(ct[:n]) if n else b""


def ecb_cts(key, ct):
    """AES-128-ECB with ciphertext stealing (CS3 ordering) over ct."""
    c = AES.new(key, AES.MODE_ECB)
    L = len(ct)
    if L < 16:
        return b""
    r = L % 16
    if r == 0:
        return c.decrypt(ct)
    head = ct[: L - 16 - r]
    out = bytearray(c.decrypt(head)) if head else bytearray()
    c_last = ct[L - r:]              # final short block (r bytes)
    c_prev = ct[L - 16 - r: L - r]   # preceding full block (16 bytes)
    d = c.decrypt(c_prev)
    p_last = bytes(x ^ y for x, y in zip(c_last, d[:r]))
    out += c.decrypt(c_last + d[r:]) # stolen tail -> previous plaintext block
    out += p_last
    return bytes(out)


# Unwrappings to try. Traffic body is "26 00" + 18B ciphertext (offset-2), but the
# exact 16-byte block boundary is ambiguous, so cover the obvious candidates.
VARIANTS = {
    "off2 ECB-blocks": lambda k, b: ecb(k, b[2:]),
    "off2 ECB-CTS":    lambda k, b: ecb_cts(k, b[2:]),
    "off4 ECB":        lambda k, b: ecb(k, b[4:]),
    "last16 ECB":      lambda k, b: ecb(k, b[-16:]),
    "raw (no decrypt)": lambda k, b: b[2:],
}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("secure_capture", help="secure-mode (encrypted 0x26) capture .hex")
    ap.add_argument("--public", required=True,
                    help="simultaneous public-mode capture, for the ground-truth ICAO oracle")
    a = ap.parse_args()

    key = common.KEY_OWNSHIP
    oracle = common.build_oracle(a.public)
    known = oracle["icaos"]            # ICAO bytes, both byte orders
    cribs = oracle["long_cribs"]       # (label, bytes>=4): callsigns + ME fields
    traffic = common.load_len20(a.secure_capture)
    print(f"distinct len=20 traffic frames: {len(traffic)}   "
          f"ground-truth ICAOs: {len(oracle['raw_icaos'])}   "
          f"callsign cribs: {sum(1 for l, _ in cribs if l.startswith('call_'))}")
    print()
    print(f"{'variant':20} {'inner_0x21':>10} {'icao_hits':>10} {'crib_hits':>10}")

    for name, fn in VARIANTS.items():
        inner21 = 0
        icao_hits = set()
        crib_hits = set()
        for body in traffic:
            pt = fn(key, body)
            if not pt:
                continue
            if pt[0] == 0x21:
                inner21 += 1
            for ic in known:
                if ic in pt:
                    icao_hits.add(ic.hex())
            for label, cr in cribs:
                if cr in pt:
                    crib_hits.add(label)
        extra = ""
        if icao_hits:
            extra = "  ICAO:" + ",".join(sorted(icao_hits))
        print(f"{name:20} {inner21:>10} {len(icao_hits):>10} {len(crib_hits):>10}{extra}")

    print()
    print("~0 ICAO/crib hits and inner_0x21 near (frames / 256) => the ownship key")
    print("does NOT decrypt traffic on this firmware; traffic uses a separate key.")
    print("A matching key would instead resolve most ground-truth ICAOs.")


if __name__ == "__main__":
    main()
