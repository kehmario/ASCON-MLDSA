#!/usr/bin/env python3
# ============================================================================
# ascon_uart.py  -  host driver + reference for the Arty A7 Ascon-AEAD128 core
#
# Provides:
#   * a pure-Python Ascon-AEAD128 (NIST SP 800-232) implementation used for
#     local cross-checking and for verifying board responses,
#   * a serial client that speaks the wrapper's framed protocol,
#   * a self-test against the bundled implementation, and
#   * a CLI for encrypting / decrypting via the board.
#
# Examples:
#   python3 ascon_uart.py selftest
#   python3 ascon_uart.py encrypt --port /dev/ttyUSB1 \
#       --key 000102...0F --nonce 101112...1F --ad 3031...3F --msg 2021...2F
#   python3 ascon_uart.py decrypt --port /dev/ttyUSB1 --key ... --nonce ... \
#       --ad ... --ct <hex> --tag <hex>
# ============================================================================
import argparse, sys

MASK64 = (1 << 64) - 1
IV = 0x00001000808C0001
RC = [0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B]

def rotr(x, n):
    return ((x >> n) | (x << (64 - n))) & MASK64

def b2w(b):                 # 8 bytes little-endian -> 64-bit word
    return int.from_bytes(b, 'little')

def w2b(w):                 # 64-bit word -> 8 bytes little-endian
    return (w & MASK64).to_bytes(8, 'little')

def keephigh(k):            # mask keeping high (8-k) bytes
    return (MASK64 << (8 * k)) & MASK64

def perm(S, rounds):
    start = 12 - rounds
    x0, x1, x2, x3, x4 = S
    for r in range(start, 12):
        x2 ^= RC[r]
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = x0 ^ ((~x1) & x2)
        t1 = x1 ^ ((~x2) & x3)
        t2 = x2 ^ ((~x3) & x4)
        t3 = x3 ^ ((~x4) & x0)
        t4 = x4 ^ ((~x0) & x1)
        t1 ^= t0; t0 ^= t4; t3 ^= t2; t2 ^= MASK64
        x0 = t0 ^ rotr(t0, 19) ^ rotr(t0, 28)
        x1 = t1 ^ rotr(t1, 61) ^ rotr(t1, 39)
        x2 = t2 ^ rotr(t2, 1)  ^ rotr(t2, 6)
        x3 = t3 ^ rotr(t3, 10) ^ rotr(t3, 17)
        x4 = t4 ^ rotr(t4, 7)  ^ rotr(t4, 41)
    return [x0 & MASK64, x1 & MASK64, x2 & MASK64, x3 & MASK64, x4 & MASK64]

def _absorb_ad(S, ad):
    if len(ad) == 0:
        return
    i = 0
    while len(ad) - i >= 16:
        S[0] ^= b2w(ad[i:i+8]); S[1] ^= b2w(ad[i+8:i+16])
        S[:] = perm(S, 8); i += 16
    rem = ad[i:]; n = len(rem)
    if n >= 8:
        S[0] ^= b2w(rem[0:8])
        S[1] ^= int.from_bytes(rem[8:], 'little') ^ (0x01 << (8 * (n - 8)))
    else:
        S[0] ^= int.from_bytes(rem, 'little') ^ (0x01 << (8 * n))
    S[:] = perm(S, 8)

def ascon_encrypt(key, nonce, ad, pt):
    K0, K1 = b2w(key[0:8]), b2w(key[8:16])
    N0, N1 = b2w(nonce[0:8]), b2w(nonce[8:16])
    S = perm([IV, K0, K1, N0, N1], 12)
    S[3] ^= K0; S[4] ^= K1
    _absorb_ad(S, ad)
    S[4] ^= 0x8000000000000000
    out = bytearray(); i = 0; L = len(pt)
    while L - i >= 16:
        m0, m1 = b2w(pt[i:i+8]), b2w(pt[i+8:i+16])
        c0, c1 = S[0] ^ m0, S[1] ^ m1
        out += w2b(c0) + w2b(c1)
        S[0], S[1] = c0, c1
        S = perm(S, 8); i += 16
    rem = pt[i:]; n = len(rem)
    if n >= 8:
        m0 = b2w(rem[0:8]); m1 = int.from_bytes(rem[8:], 'little')
        c0 = S[0] ^ m0; c1 = S[1] ^ m1
        out += w2b(c0) + w2b(c1)[:n-8]
        S[0] = c0
        S[1] = c1 ^ (0x01 << (8 * (n - 8)))
    else:
        m0 = int.from_bytes(rem, 'little')
        c0 = S[0] ^ m0
        out += w2b(c0)[:n]
        S[0] = c0 ^ (0x01 << (8 * n))
    S[2] ^= K0; S[3] ^= K1
    S = perm(S, 12)
    tag = w2b(S[3] ^ K0) + w2b(S[4] ^ K1)
    return bytes(out), tag

def ascon_decrypt(key, nonce, ad, ct, tag):
    K0, K1 = b2w(key[0:8]), b2w(key[8:16])
    N0, N1 = b2w(nonce[0:8]), b2w(nonce[8:16])
    S = perm([IV, K0, K1, N0, N1], 12)
    S[3] ^= K0; S[4] ^= K1
    _absorb_ad(S, ad)
    S[4] ^= 0x8000000000000000
    out = bytearray(); i = 0; L = len(ct)
    while L - i >= 16:
        c0, c1 = b2w(ct[i:i+8]), b2w(ct[i+8:i+16])
        out += w2b(S[0] ^ c0) + w2b(S[1] ^ c1)
        S[0], S[1] = c0, c1
        S = perm(S, 8); i += 16
    rem = ct[i:]; n = len(rem)
    if n >= 8:
        c0 = b2w(rem[0:8]); c1 = int.from_bytes(rem[8:], 'little')
        out += w2b(S[0] ^ c0) + w2b(S[1] ^ c1)[:n-8]
        S[0] = c0
        S[1] = ((S[1] & keephigh(n - 8)) | c1) ^ (0x01 << (8 * (n - 8)))
    else:
        c0 = int.from_bytes(rem, 'little')
        out += w2b(S[0] ^ c0)[:n]
        S[0] = ((S[0] & keephigh(n)) | c0) ^ (0x01 << (8 * n))
    S[2] ^= K0; S[3] ^= K1
    S = perm(S, 12)
    exp = w2b(S[3] ^ K0) + w2b(S[4] ^ K1)
    return bytes(out), (exp == tag)

# ----------------------------------------------------------------------------
# framed protocol
# ----------------------------------------------------------------------------
def build_frame(cmd, key, nonce, ad, msg, tag=None):
    f = bytearray()
    f.append(cmd)
    f += key; f += nonce
    f += len(ad).to_bytes(2, 'big')
    f += len(msg).to_bytes(2, 'big')
    f += ad; f += msg
    if cmd == 0x02:
        f += tag
    return bytes(f)

def board_encrypt(ser, key, nonce, ad, pt):
    ser.reset_input_buffer()
    ser.write(build_frame(0x01, key, nonce, ad, pt))
    resp = _read_exact(ser, len(pt) + 16)
    return resp[:len(pt)], resp[len(pt):]

def board_decrypt(ser, key, nonce, ad, ct, tag):
    ser.reset_input_buffer()
    ser.write(build_frame(0x02, key, nonce, ad, ct, tag))
    resp = _read_exact(ser, len(ct) + 1)
    return resp[:len(ct)], (resp[len(ct)] == 0x01)

def _read_exact(ser, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = ser.read(n - len(buf))
        if not chunk:
            raise TimeoutError(f"got {len(buf)}/{n} bytes from board")
        buf += chunk
    return bytes(buf)

# ----------------------------------------------------------------------------
# self-test
# ----------------------------------------------------------------------------
def selftest():
    key = bytes(range(16))
    non = bytes(range(0x10, 0x20))
    cases = [
        (b'', b'', "4F9C278211BEC9316BF68F46EE8B2EC6"),
    ]
    ok = True
    # functional round-trip across many lengths
    for al in range(0, 40):
        for pl in range(0, 40):
            ad = bytes((0x30 + i) & 0xFF for i in range(al))
            pt = bytes((0x20 + i) & 0xFF for i in range(pl))
            ct, tag = ascon_encrypt(key, non, ad, pt)
            dt, good = ascon_decrypt(key, non, ad, ct, tag)
            if dt != pt or not good:
                print(f"ROUNDTRIP FAIL adlen={al} msglen={pl}")
                ok = False
    # known tag for empty/empty
    ct, tag = ascon_encrypt(key, non, b'', b'')
    if tag.hex().upper() != cases[0][2]:
        print("KAT TAG MISMATCH:", tag.hex().upper())
        ok = False
    print("selftest PASSED" if ok else "selftest FAILED")
    return 0 if ok else 1

# ----------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Ascon-AEAD128 host driver")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    for name in ("encrypt", "decrypt"):
        p = sub.add_parser(name)
        p.add_argument("--port", help="serial device; omit to use local reference")
        p.add_argument("--baud", type=int, default=115200)
        p.add_argument("--key", required=True)
        p.add_argument("--nonce", required=True)
        p.add_argument("--ad", default="")
        if name == "encrypt":
            p.add_argument("--msg", required=True)
        else:
            p.add_argument("--ct", required=True)
            p.add_argument("--tag", required=True)
    a = ap.parse_args()

    if a.cmd == "selftest":
        return selftest()

    key = bytes.fromhex(a.key); non = bytes.fromhex(a.nonce); ad = bytes.fromhex(a.ad)
    ser = None
    if a.port:
        import serial  # pyserial
        ser = serial.Serial(a.port, a.baud, timeout=5)

    if a.cmd == "encrypt":
        pt = bytes.fromhex(a.msg)
        if ser:
            ct, tag = board_encrypt(ser, key, non, ad, pt)
            rct, rtag = ascon_encrypt(key, non, ad, pt)
            match = (ct == rct and tag == rtag)
            print("ct =", ct.hex())
            print("tag=", tag.hex())
            print("reference match:", match)
        else:
            ct, tag = ascon_encrypt(key, non, ad, pt)
            print("ct =", ct.hex())
            print("tag=", tag.hex())
    else:
        ct = bytes.fromhex(a.ct); tag = bytes.fromhex(a.tag)
        if ser:
            pt, ok = board_decrypt(ser, key, non, ad, ct, tag)
            print("pt =", pt.hex())
            print("auth ok:", ok)
        else:
            pt, ok = ascon_decrypt(key, non, ad, ct, tag)
            print("pt =", pt.hex())
            print("auth ok:", ok)
    if ser:
        ser.close()
    return 0

if __name__ == "__main__":
    sys.exit(main())
