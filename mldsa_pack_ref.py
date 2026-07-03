#!/usr/bin/env python3
"""Reference ML-DSA bit-(un)packing, LSB-first little-endian, cross-checked
against dilithium-py. Types: t1(10), t0(13), eta(3/4), z(18/20), w1(4/6)."""
Q = 8380417

def _pack(coeffs, bits, nbytes):
    acc = 0
    for i, c in enumerate(coeffs):
        acc |= (c & ((1 << bits) - 1)) << (bits * i)
    return acc.to_bytes(nbytes, "little")

def _unpack(buf, bits, n=256):
    acc = int.from_bytes(buf, "little")
    mask = (1 << bits) - 1
    return [(acc >> (bits * i)) & mask for i in range(n)]

def pack_t1(c):  return _pack(c, 10, 320)
def unpack_t1(b):return _unpack(b, 10)

def pack_t0(c):  return _pack([(1 << 12) - x for x in c], 13, 416)
def unpack_t0(b):return [(1 << 12) - v for v in _unpack(b, 13)]

def pack_eta(c, eta):
    bits, nb = (3, 96) if eta == 2 else (4, 128)
    return _pack([eta - x for x in c], bits, nb)
def unpack_eta(b, eta):
    bits = 3 if eta == 2 else 4
    return [eta - v for v in _unpack(b, bits)]

def pack_z(c, g1):
    bits, nb = (18, 576) if g1 == (1 << 17) else (20, 640)
    return _pack([g1 - x for x in c], bits, nb)
def unpack_z(b, g1):
    bits = 18 if g1 == (1 << 17) else 20
    return [g1 - v for v in _unpack(b, bits)]

def pack_w1(c, g2):
    bits, nb = (6, 192) if g2 == (Q - 1)//88 else (4, 128)
    return _pack(c, bits, nb)
