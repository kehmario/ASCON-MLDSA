#!/usr/bin/env python3
"""Reference ML-DSA (FIPS 204) modular arithmetic and NTT, ported directly from
the CRYSTALS-Dilithium reference C (ntt.c / reduce.c). Used to (a) confirm the
domain invariants and (b) generate vectors for the RTL testbench.
"""
Q     = 8380417
QINV  = 58728449          # q^{-1} mod 2^32
MONT  = 4193792           # 2^32 mod q
F     = 41978             # mont^2 / 256 mod q
N     = 256

zetas = [
         0,    25847, -2608894,  -518909,   237124,  -777960,  -876248,   466468,
   1826347,  2353451,  -359251, -2091905,  3119733, -2884855,  3111497,  2680103,
   2725464,  1024112, -1079900,  3585928,  -549488, -1119584,  2619752, -2108549,
  -2118186, -3859737, -1399561, -3277672,  1757237,   -19422,  4010497,   280005,
   2706023,    95776,  3077325,  3530437, -1661693, -3592148, -2537516,  3915439,
  -3861115, -3043716,  3574422, -2867647,  3539968,  -300467,  2348700,  -539299,
  -1699267, -1643818,  3505694, -3821735,  3507263, -2140649, -1600420,  3699596,
    811944,   531354,   954230,  3881043,  3900724, -2556880,  2071892, -2797779,
  -3930395, -1528703, -3677745, -3041255, -1452451,  3475950,  2176455, -1585221,
  -1257611,  1939314, -4083598, -1000202, -3190144, -3157330, -3632928,   126922,
   3412210,  -983419,  2147896,  2715295, -2967645, -3693493,  -411027, -2477047,
   -671102, -1228525,   -22981, -1308169,  -381987,  1349076,  1852771, -1430430,
  -3343383,   264944,   508951,  3097992,    44288, -1100098,   904516,  3958618,
  -3724342,    -8578,  1653064, -3249728,  2389356,  -210977,   759969, -1316856,
    189548, -3553272,  3159746, -1851402, -2409325,  -177440,  1315589,  1341330,
   1285669, -1584928,  -812732, -1439742, -3019102, -3881060, -3628969,  3839961,
   2091667,  3407706,  2316500,  3817976, -3342478,  2244091, -2446433, -3562462,
    266997,  2434439, -1235728,  3513181, -3520352, -3759364, -1197226, -3193378,
    900702,  1859098,   909542,   819034,   495491, -1613174,   -43260,  -522500,
   -655327, -3122442,  2031748,  3207046, -3556995,  -525098,  -768622, -3595838,
    342297,   286988, -2437823,  4108315,  3437287, -3342277,  1735879,   203044,
   2842341,  2691481, -2590150,  1265009,  4055324,  1247620,  2486353,  1595974,
  -3767016,  1250494,  2635921, -3548272, -2994039,  1869119,  1903435, -1050970,
  -1333058,  1237275, -3318210, -1430225,  -451100,  1312455,  3306115, -1962642,
  -1279661,  1917081, -2546312, -1374803,  1500165,   777191,  2235880,  3406031,
   -542412, -2831860, -1671176, -1846953, -2584293, -3724270,   594136, -3776993,
  -2013608,  2432395,  2454455,  -164721,  1957272,  3369112,   185531, -1207385,
  -3183426,   162844,  1616392,  3014001,   810149,  1652634, -3694233, -1799107,
  -3038916,  3523897,  3866901,   269760,  2213111,  -975884,  1717735,   472078,
    -426683,  1723600, -1803090,  1910376, -1667432, -1104333,  -260646, -3833893,
  -2939036, -2235985,  -420899, -2286327,   183443,  -976891,  1612842, -3545687,
   -554416,  3919660,   -48306, -1362209,  3937738,  1400424,  -846154,  1976782
]

def s32(x):
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x >= 0x80000000 else x

def montgomery_reduce(a):
    lo = s32(a & 0xFFFFFFFF)
    t  = s32(lo * QINV)
    return (a - t * Q) >> 32          # arithmetic shift (Python floor matches)

def ntt(a):
    a = a[:]; k = 0; length = 128
    while length > 0:
        start = 0
        while start < N:
            k += 1; zeta = zetas[k]
            for j in range(start, start + length):
                t = montgomery_reduce(zeta * a[j + length])
                a[j + length] = a[j] - t
                a[j]          = a[j] + t
            start += 2 * length
        length >>= 1
    return a

def invntt_tomont(a):
    a = a[:]; k = 256; length = 1
    while length < N:
        start = 0
        while start < N:
            k -= 1; zeta = -zetas[k]
            for j in range(start, start + length):
                t = a[j]
                a[j]          = t + a[j + length]
                a[j + length] = t - a[j + length]
                a[j + length] = montgomery_reduce(zeta * a[j + length])
            start += 2 * length
        length <<= 1
    for j in range(N):
        a[j] = montgomery_reduce(F * a[j])
    return a

def pointwise_montgomery(a, b):
    return [montgomery_reduce(a[i] * b[i]) for i in range(N)]

def modq(x):
    return x % Q

def schoolbook_negacyclic(a, b):
    c = [0] * N
    for i in range(N):
        for j in range(N):
            k = i + j
            v = a[i] * b[j]
            if k >= N:
                c[k - N] -= v
            else:
                c[k] += v
    return [modq(x) for x in c]

if __name__ == "__main__":
    import random
    random.seed(1)
    # invariant 1: invntt_tomont(ntt(a)) == a * MONT mod q
    a = [random.randrange(Q) for _ in range(N)]
    r = invntt_tomont(ntt(a))
    ok1 = all(modq(r[i]) == modq(a[i] * MONT) for i in range(N))
    print("invntt(ntt(a)) == a*R mod q :", ok1)

    # invariant 2: ntt->pointwise->invntt equals schoolbook product (mod q),
    # determine the montgomery factor
    b = [random.randrange(Q) for _ in range(N)]
    c = invntt_tomont(pointwise_montgomery(ntt(a), ntt(b)))
    sb = schoolbook_negacyclic(a, b)
    same_plain = all(modq(c[i]) == sb[i] for i in range(N))
    same_mont  = all(modq(c[i]) == modq(sb[i] * MONT) for i in range(N))
    print("pipeline == schoolbook          :", same_plain)
    print("pipeline == schoolbook * R mod q :", same_mont)
