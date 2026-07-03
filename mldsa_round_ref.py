#!/usr/bin/env python3
"""Reference ML-DSA rounding / hint functions in the reference-C magic-constant
form (what the RTL implements), for q = 8380417. Cross-checked against
dilithium-py's alpha=2*gamma2 formulation.

  power2round(a)      -> (a1, a0)     d = 13
  decompose(a, g2_32) -> (a1, a0)     g2_32=True: gamma2=(q-1)/32, else (q-1)/88
  make_hint(r, z, g2_32) -> 0/1       [[HighBits(r) != HighBits(r+z)]]
  use_hint(h, r, g2_32)  -> a1'
"""
Q = 8380417
D = 13
G2_32 = (Q - 1) // 32      # 261888  (ML-DSA-65/87)
G2_88 = (Q - 1) // 88      #  95232  (ML-DSA-44)

def _s32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x

def _asr(x, n):            # arithmetic shift right on a 32-bit signed value
    return _s32(x) >> n

def caddq(a):
    a = _s32(a)
    if a < 0:  a += Q
    if a >= Q: a -= Q
    return a

def power2round(a):
    a = caddq(a)
    a1 = (a + (1 << (D - 1)) - 1) >> D
    a0 = a - (a1 << D)
    return a1, a0

def decompose(a, g2_32):
    a = caddq(a)
    g2 = G2_32 if g2_32 else G2_88
    a1 = (a + 127) >> 7
    if g2_32:
        a1 = (a1 * 1025 + (1 << 21)) >> 22
        a1 &= 15
    else:
        a1 = (a1 * 11275 + (1 << 23)) >> 24
        a1 ^= _asr(43 - a1, 31) & a1
    a0 = a - a1 * 2 * g2
    a0 -= (_asr((Q - 1) // 2 - a0, 31) & Q)
    return a1, a0

def high_bits(a, g2_32):
    return decompose(a, g2_32)[0]

def make_hint(r, z, g2_32):
    return int(high_bits(r, g2_32) != high_bits(caddq(r + z), g2_32))

def use_hint(h, r, g2_32):
    a1, a0 = decompose(r, g2_32)
    if h == 0:
        return a1
    if g2_32:
        return (a1 + 1) & 15 if a0 > 0 else (a1 - 1) & 15
    else:
        if a0 > 0: return 0  if a1 == 43 else a1 + 1
        else:      return 43 if a1 == 0  else a1 - 1
