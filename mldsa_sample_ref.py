#!/usr/bin/env python3
"""Reference for the four ML-DSA (FIPS 204) samplers, matching the reference
construction (cross-checked against dilithium-py). SHAKE from hashlib.

  rej_uniform(rho32, i, j)        -> 256 coeffs in [0,q)          (SHAKE-128)
  rej_bounded(rhop64, nonce, eta) -> 256 coeffs in [-eta,eta]     (SHAKE-256)
  expand_mask(rhop64, nonce, g1)  -> 256 coeffs in (-g1, g1]      (SHAKE-256)
  sample_in_ball(ctilde, tau)     -> 256 coeffs, tau of them +-1  (SHAKE-256)
"""
import hashlib

Q = 8380417

def _shake128(data, n):
    return hashlib.shake_128(data).digest(n)

def _shake256(data, n):
    return hashlib.shake_256(data).digest(n)

def rej_uniform(rho, i, j, outbytes=2016):
    seed = rho + bytes([j, i])
    buf = _shake128(seed, outbytes)
    coeffs = []; pos = 0
    while len(coeffs) < 256:
        t = buf[pos] | (buf[pos+1] << 8) | (buf[pos+2] << 16)
        t &= 0x7FFFFF
        pos += 3
        if t < Q:
            coeffs.append(t)
    return coeffs

def _coeff_from_half_byte(b, eta):
    if eta == 2:
        if b < 15:
            return 2 - (b % 5)
    else:  # eta == 4
        if b < 9:
            return 4 - b
    return None

def rej_bounded(rhop, nonce, eta, outbytes=816):
    seed = rhop + nonce.to_bytes(2, "little")
    buf = _shake256(seed, outbytes)
    coeffs = []; pos = 0
    while len(coeffs) < 256:
        b = buf[pos]; pos += 1
        c0 = _coeff_from_half_byte(b & 0xF, eta)
        if c0 is not None:
            coeffs.append(c0)
        c1 = _coeff_from_half_byte(b >> 4, eta)
        if c1 is not None and len(coeffs) < 256:
            coeffs.append(c1)
    return coeffs

def expand_mask(rhop, nonce, gamma1):
    bit = 18 if gamma1 == (1 << 17) else 20
    total = 256 * bit // 8
    seed = rhop + nonce.to_bytes(2, "little")
    buf = _shake256(seed, total)
    r = int.from_bytes(buf, "little")
    mask = (1 << bit) - 1
    return [gamma1 - ((r >> (bit * i)) & mask) for i in range(256)]

def sample_in_ball(ctilde, tau, outbytes=272):
    buf = _shake256(ctilde, outbytes)
    signs = int.from_bytes(buf[:8], "little")
    pos = 8
    c = [0] * 256
    for i in range(256 - tau, 256):
        while True:
            b = buf[pos]; pos += 1
            if b <= i:
                break
        c[i] = c[b]
        c[b] = 1 - 2 * (signs & 1)
        signs >>= 1
    return c
