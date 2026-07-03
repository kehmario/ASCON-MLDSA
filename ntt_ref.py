#!/usr/bin/env python3
"""Normal-domain (canonical [0,q)) reference NTT for ML-DSA's ring
Z_q[X]/(X^256+1), q = 8380417, using the reference Dilithium zeta schedule
(zeta = 1753, 8-bit bit-reversed exponents). Self-checks NTT-based polynomial
multiplication against schoolbook negacyclic multiplication, derives the
hardware constants, and (when run) generates test vectors for tb_ntt.v.
"""
import random

Q = 8380417
N = 256
ZETA = 1753

def brv8(i):
    return int('{:08b}'.format(i)[::-1], 2)

ZETAS = [pow(ZETA, brv8(i), Q) for i in range(256)]
NINV  = pow(256, Q - 2, Q)
MU    = (1 << 46) // Q          # Barrett constant for 46-bit products

def ntt(a):
    a = a[:]; k = 0; length = 128
    while length > 0:
        start = 0
        while start < 256:
            k += 1; z = ZETAS[k]
            for j in range(start, start + length):
                t = (z * a[j + length]) % Q
                a[j + length] = (a[j] - t) % Q
                a[j]          = (a[j] + t) % Q
            start += 2 * length
        length >>= 1
    return a

def invntt(a):
    a = a[:]; k = 256; length = 1
    while length < 256:
        start = 0
        while start < 256:
            k -= 1; z = (Q - ZETAS[k]) % Q
            for j in range(start, start + length):
                t = a[j]
                a[j]          = (t + a[j + length]) % Q
                a[j + length] = (((t - a[j + length]) % Q) * z) % Q
            start += 2 * length
        length <<= 1
    return [(x * NINV) % Q for x in a]

def pointwise(ah, bh):
    return [(ah[i] * bh[i]) % Q for i in range(256)]

def schoolbook_negacyclic(a, b):
    c = [0] * 256
    for i in range(256):
        for j in range(256):
            k = i + j
            v = a[i] * b[j]
            if k < 256:
                c[k] = (c[k] + v) % Q
            else:
                c[k - 256] = (c[k - 256] - v) % Q
    return [x % Q for x in c]

def polymul_ntt(a, b):
    return invntt(pointwise(ntt(a), ntt(b)))

def selfcheck():
    random.seed(1)
    for _ in range(50):
        a = [random.randrange(Q) for _ in range(256)]
        b = [random.randrange(Q) for _ in range(256)]
        if polymul_ntt(a, b) != schoolbook_negacyclic(a, b):
            return False
        if invntt(ntt(a)) != a:
            return False
    return True

def w(f, vals):
    for v in vals:
        f.write(f"{v:06x}\n")

def gen():
    random.seed(7)
    fwd_in = []; fwd_exp = []; inv_in = []; inv_exp = []; mul_a = []; mul_b = []; mul_exp = []
    for _ in range(4):
        a = [random.randrange(Q) for _ in range(256)]
        fwd_in += a; fwd_exp += ntt(a)
        b = [random.randrange(Q) for _ in range(256)]
        inv_in += b; inv_exp += invntt(b)
    for _ in range(4):
        a = [random.randrange(Q) for _ in range(256)]
        b = [random.randrange(Q) for _ in range(256)]
        mul_a += a; mul_b += b; mul_exp += schoolbook_negacyclic(a, b)
    base = '/home/claude/ascon_arty/sim/'
    with open(base+'ntt_fwd_in.mem','w')  as f: w(f, fwd_in)
    with open(base+'ntt_fwd_exp.mem','w') as f: w(f, fwd_exp)
    with open(base+'ntt_inv_in.mem','w')  as f: w(f, inv_in)
    with open(base+'ntt_inv_exp.mem','w') as f: w(f, inv_exp)
    with open(base+'ntt_mul_a.mem','w')   as f: w(f, mul_a)
    with open(base+'ntt_mul_b.mem','w')   as f: w(f, mul_b)
    with open(base+'ntt_mul_exp.mem','w') as f: w(f, mul_exp)
    with open(base+'ntt_zetas.mem','w')   as f: w(f, ZETAS)
    print(f"constants: Q={Q} NINV={NINV} MU={MU} ZETAS[1]={ZETAS[1]}")
    print("generated 4 fwd, 4 inv, 4 mul vectors + zeta table")

if __name__ == '__main__':
    print("selfcheck:", "PASS" if selfcheck() else "FAIL")
    gen()
