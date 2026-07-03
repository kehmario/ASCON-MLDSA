#!/usr/bin/env python3
"""End-to-end ML-DSA (FIPS 204) reference built by composing the same verified
primitive references the RTL implements:
  mldsa_ref         - NTT / invNTT / pointwise Montgomery
  mldsa_sample_ref  - RejNTTPoly, RejBoundedPoly, ExpandMask, SampleInBall
  mldsa_round_ref   - Power2Round / Decompose / MakeHint / UseHint
  mldsa_pack_ref    - bit packing
This exists to prove those blocks compose into standard ML-DSA (validated
against the NIST ACVP vectors), giving the oracle for the RTL sign/verify FSMs.
"""
import hashlib
import mldsa_ref as N
import mldsa_sample_ref as S
import mldsa_round_ref as RND
import mldsa_pack_ref as PK

Q = 8380417

PARAMS = {
    "ML-DSA-44": dict(k=4, l=4, eta=2, gamma1=1<<17, g2_32=False, tau=39, beta=78,  omega=80, ctilde=32),
    "ML-DSA-65": dict(k=6, l=5, eta=4, gamma1=1<<19, g2_32=True,  tau=49, beta=196, omega=55, ctilde=48),
    "ML-DSA-87": dict(k=8, l=7, eta=2, gamma1=1<<19, g2_32=True,  tau=60, beta=120, omega=75, ctilde=64),
}
D = 13
GAMMA2 = {True: (Q-1)//32, False: (Q-1)//88}

def H(data, n):
    return hashlib.shake_256(data).digest(n)

def _addmod(a, b):
    return [(a[i] + b[i]) % Q for i in range(256)]

def keygen_internal(xi, pset):
    p = PARAMS[pset]; k, l, eta = p["k"], p["l"], p["eta"]
    seed = H(xi + bytes([k, l]), 128)
    rho, rhop, K = seed[:32], seed[32:96], seed[96:128]

    # Ahat: k x l uniform NTT-domain polys
    Ahat = [[S.rej_uniform(rho, i, j) for j in range(l)] for i in range(k)]
    # s1 (l), s2 (k) bounded
    s1 = [S.rej_bounded(rhop, i, eta)     for i in range(l)]
    s2 = [S.rej_bounded(rhop, l + i, eta) for i in range(k)]

    # t = A*s1 + s2
    s1hat = [N.ntt(s1[j][:]) for j in range(l)]
    t = []
    for i in range(k):
        acc = [0] * 256
        for j in range(l):
            prod = N.pointwise_montgomery(Ahat[i][j], s1hat[j])
            acc = [acc[c] + prod[c] for c in range(256)]
        ti = N.invntt_tomont(acc)
        ti = _addmod(ti, s2[i])
        t.append(ti)

    # power2round
    t1 = []; t0 = []
    for i in range(k):
        r = [RND.power2round(c) for c in t[i]]
        t1.append([x[0] for x in r]); t0.append([x[1] for x in r])

    # encode pk, sk
    pk = rho + b"".join(PK.pack_t1(t1[i]) for i in range(k))
    tr = H(pk, 64)
    sk = (rho + K + tr
          + b"".join(PK.pack_eta(s1[i], eta) for i in range(l))
          + b"".join(PK.pack_eta(s2[i], eta) for i in range(k))
          + b"".join(PK.pack_t0(t0[i]) for i in range(k)))
    return pk, sk


def _center(c):
    r = c % Q
    return r - Q if r > Q // 2 else r

def _inf_norm(poly):
    m = 0
    for c in poly:
        r = c % Q
        v = r if r <= Q // 2 else Q - r
        if v > m: m = v
    return m

def _es_bytes(eta):
    return 96 if eta == 2 else 128

def sk_decode(sk, pset):
    p = PARAMS[pset]; k, l, eta = p["k"], p["l"], p["eta"]
    rho, K, tr = sk[:32], sk[32:64], sk[64:128]
    off = 128; es = _es_bytes(eta)
    s1 = [PK.unpack_eta(sk[off + i*es: off+(i+1)*es], eta) for i in range(l)]; off += l*es
    s2 = [PK.unpack_eta(sk[off + i*es: off+(i+1)*es], eta) for i in range(k)]; off += k*es
    t0 = [PK.unpack_t0(sk[off + i*416: off+(i+1)*416])      for i in range(k)]
    return rho, K, tr, s1, s2, t0

def pk_decode(pk, pset):
    k = PARAMS[pset]["k"]
    rho = pk[:32]
    t1 = [PK.unpack_t1(pk[32 + i*320: 32+(i+1)*320]) for i in range(k)]
    return rho, t1

def _w1_encode(w1, pset):
    g2 = GAMMA2[PARAMS[pset]["g2_32"]]
    return b"".join(PK.pack_w1(w1[i], g2) for i in range(PARAMS[pset]["k"]))

def _hint_pack(h, pset):
    k, omega = PARAMS[pset]["k"], PARAMS[pset]["omega"]
    y = bytearray(omega + k); idx = 0
    for i in range(k):
        for j in range(256):
            if h[i][j]:
                y[idx] = j; idx += 1
        y[omega + i] = idx
    return bytes(y)

def _hint_unpack(buf, pset):
    k, omega = PARAMS[pset]["k"], PARAMS[pset]["omega"]
    h = [[0]*256 for _ in range(k)]; idx = 0
    for i in range(k):
        if buf[omega + i] < idx or buf[omega + i] > omega:
            return None
        first = idx
        while idx < buf[omega + i]:
            if idx > first and buf[idx-1] >= buf[idx]:
                return None
            h[i][buf[idx]] = 1; idx += 1
    for i in range(idx, omega):
        if buf[i] != 0:
            return None
    return h

def _matrix_ntt_mul(Ahat, vhat, k, l):
    """rows i: invntt( sum_j Ahat[i][j] o vhat[j] )."""
    out = []
    for i in range(k):
        acc = [0]*256
        for j in range(l):
            pr = N.pointwise_montgomery(Ahat[i][j], vhat[j])
            acc = [acc[c] + pr[c] for c in range(256)]
        out.append(N.invntt_tomont(acc))
    return out

def sign_internal(sk, Mprime, rnd, pset):
    p = PARAMS[pset]
    k, l, eta = p["k"], p["l"], p["eta"]
    g2_32, gamma1, tau = p["g2_32"], p["gamma1"], p["tau"]
    beta, omega, ctb = p["beta"], p["omega"], p["ctilde"]
    gamma2 = GAMMA2[g2_32]

    rho, K, tr, s1, s2, t0 = sk_decode(sk, pset)
    Ahat = [[S.rej_uniform(rho, i, j) for j in range(l)] for i in range(k)]
    s1hat = [N.ntt(s1[j][:]) for j in range(l)]
    s2hat = [N.ntt(s2[i][:]) for i in range(k)]
    t0hat = [N.ntt(t0[i][:]) for i in range(k)]

    mu    = H(tr + Mprime, 64)
    rhopp = H(K + rnd + mu, 64)
    kappa = 0
    while True:
        y = [S.expand_mask(rhopp, kappa + i, gamma1) for i in range(l)]
        yhat = [N.ntt(y[j][:]) for j in range(l)]
        w = _matrix_ntt_mul(Ahat, yhat, k, l)
        w1 = [[RND.high_bits(c, g2_32) for c in w[i]] for i in range(k)]
        ctilde = H(mu + _w1_encode(w1, pset), ctb)
        c = S.sample_in_ball(ctilde, tau)
        chat = N.ntt(c[:])
        cs1 = [N.invntt_tomont(N.pointwise_montgomery(chat, s1hat[j])) for j in range(l)]
        cs2 = [N.invntt_tomont(N.pointwise_montgomery(chat, s2hat[i])) for i in range(k)]
        z  = [[y[j][c] + cs1[j][c] for c in range(256)] for j in range(l)]
        w_cs2 = [[(w[i][c] - cs2[i][c]) for c in range(256)] for i in range(k)]
        r0 = [[RND.decompose(w_cs2[i][c], g2_32)[1] for c in range(256)] for i in range(k)]

        if max(_inf_norm(z[j]) for j in range(l)) >= gamma1 - beta:
            kappa += l; continue
        if max(_inf_norm(r0[i]) for i in range(k)) >= gamma2 - beta:
            kappa += l; continue

        ct0 = [N.invntt_tomont(N.pointwise_montgomery(chat, t0hat[i])) for i in range(k)]
        h = [[RND.make_hint((w_cs2[i][c] + ct0[i][c]) % Q, (-ct0[i][c]) % Q, g2_32)
              for c in range(256)] for i in range(k)]
        if max(_inf_norm(ct0[i]) for i in range(k)) >= gamma2:
            kappa += l; continue
        if sum(sum(h[i]) for i in range(k)) > omega:
            kappa += l; continue

        zc = [[_center(z[j][c]) for c in range(256)] for j in range(l)]
        sig = ctilde + b"".join(PK.pack_z(zc[j], gamma1) for j in range(l)) + _hint_pack(h, pset)
        return sig

def verify_internal(pk, Mprime, sig, pset):
    p = PARAMS[pset]
    k, l = p["k"], p["l"]
    g2_32, gamma1, tau = p["g2_32"], p["gamma1"], p["tau"]
    beta, ctb = p["beta"], p["ctilde"]
    zbytes = 576 if gamma1 == (1 << 17) else 640

    rho, t1 = pk_decode(pk, pset)
    ctilde = sig[:ctb]
    off = ctb
    z = [PK.unpack_z(sig[off + j*zbytes: off+(j+1)*zbytes], gamma1) for j in range(l)]
    off += l*zbytes
    h = _hint_unpack(sig[off:], pset)
    if h is None:
        return False

    Ahat = [[S.rej_uniform(rho, i, j) for j in range(l)] for i in range(k)]
    tr = H(pk, 64); mu = H(tr + Mprime, 64)
    c = S.sample_in_ball(ctilde, tau); chat = N.ntt(c[:])
    zhat = [N.ntt(z[j][:]) for j in range(l)]
    t1hat = [N.ntt([(t1[i][cc] << D) for cc in range(256)]) for i in range(k)]

    wapprox = []
    for i in range(k):
        acc = [0]*256
        for j in range(l):
            pr = N.pointwise_montgomery(Ahat[i][j], zhat[j])
            acc = [acc[cc] + pr[cc] for cc in range(256)]
        ct = N.pointwise_montgomery(chat, t1hat[i])
        acc = [acc[cc] - ct[cc] for cc in range(256)]
        wapprox.append(N.invntt_tomont(acc))

    w1 = [[RND.use_hint(h[i][cc], wapprox[i][cc], g2_32) for cc in range(256)] for i in range(k)]
    ctilde2 = H(mu + _w1_encode(w1, pset), ctb)
    if max(_inf_norm(z[j]) for j in range(l)) >= gamma1 - beta:
        return False
    return ctilde == ctilde2


def _format_pure(M, ctx):
    assert len(ctx) <= 255
    return bytes([0, len(ctx)]) + ctx + M

def sign(sk, M, ctx, rnd, pset):
    return sign_internal(sk, _format_pure(M, ctx), rnd, pset)

def verify(pk, M, sig, ctx, pset):
    return verify_internal(pk, _format_pure(M, ctx), sig, pset)


if __name__ == "__main__":
    import validate_acvp   # runs full ACVP validation on import? no-op guard
    print("use validate_acvp.py to run the ACVP suite")
