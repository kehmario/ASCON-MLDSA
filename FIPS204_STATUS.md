# FIPS 204 (ML-DSA) — status and roadmap

This documents the FIPS 204 (ML-DSA / CRYSTALS-Dilithium) work being added to
the project. ML-DSA is far larger than the Ascon AEAD core, so it is being
built and verified in stages. Each stage is checked against an authoritative
oracle in simulation before the next is started — the same discipline used for
the Ascon core (official KAT) — rather than landing a large block of unverified
RTL.

## Done and verified

**SHAKE-128 / SHAKE-256** (`rtl/keccakf.v`, `rtl/shake.v`)

* `keccakf.v` — Keccak-f[1600] permutation, one round per clock (24 cycles),
  25 little-endian lanes, full theta/rho/pi/chi/iota.
* `shake.v` — sponge with byte-memory input/output, SHAKE domain suffix and
  pad10*1 padding, rate 168 (SHAKE-128) or 136 (SHAKE-256), multi-block absorb
  and squeeze.
* Verified by `sim/tb_shake.v` against Python `hashlib.shake_128/256` across 11
  cases: empty message, rate boundaries (167/168/169 and 135/136/137 bytes),
  and long squeezes (up to 504 bytes) that span multiple output blocks. All
  pass. Regenerate vectors with `sim/gen_shake.py`.

```bash
cd sim
python3 ../sim/gen_shake.py        # or: python3 gen_shake.py
iverilog -g2012 -o tb_shake tb_shake.v ../rtl/shake.v ../rtl/keccakf.v
vvp tb_shake
```

This block is synthesizable and ready to drop into the build; it is not yet
wired to the top-level UART command set because there is no ML-DSA datapath to
feed it yet.

**Modular arithmetic + NTT** (`rtl/mldsa_ntt.v`, ref `host/mldsa_ref.py`)

* 256-coefficient, 32-bit signed polynomial engine, one butterfly per clock.
  `op=0` forward NTT, `op=1` inverse NTT (Montgomery domain), `op=2` pointwise
  Montgomery multiply. Signed Montgomery reduction with q = 8380417.
* Zeta ROM (`sim/zetas.mem`, 256 entries) matches the Dilithium reference table
  bit-exactly; constants QINV = 58728449, MONT = 2^32 mod q = 4193792,
  F = mont^2/256 = 41978.
* Verified by `sim/tb_mldsa_ntt.v` against `host/mldsa_ref.py` (itself checked
  for the invariants `invntt(ntt(a)) == a·R mod q` and NTT-multiply ==
  schoolbook negacyclic product mod q): forward NTT, inverse NTT, pointwise,
  direct inverse-of-pointwise, and full multiply all pass. Regenerate vectors
  with `sim/gen_ntt_vectors.py`.

```bash
cd sim
python3 gen_ntt_vectors.py
iverilog -g2012 -o tb_ntt tb_mldsa_ntt.v ../rtl/mldsa_ntt.v
vvp tb_ntt
```

**Parameters** (`rtl/mldsa_params.vh`) — all three sets (ML-DSA-44/65/87)
defined and checked against FIPS 204 (k, l, η, τ, β, γ1, γ2, ω, challenge-hash
length, pk/sk/sig byte sizes). Select with `define MLDSA_44|65|87 (default 65).

**Samplers** (`rtl/mldsa_sample.v`, ref `host/mldsa_sample_ref.py`)

* One module, four modes, driving the shared SHAKE core and writing 256 signed
  coefficients: `mode=0` uniform RejNTTPoly for matrix A (SHAKE-128, 23-bit
  rejection), `mode=1` RejBoundedPoly for s1/s2 (SHAKE-256, η=2 and η=4 half-
  byte maps), `mode=2` ExpandMask for y (SHAKE-256, 18/20-bit unpack, both γ1),
  `mode=3` SampleInBall challenge (SHAKE-256, 8 sign bytes + rejection
  Fisher-Yates).
* The reference `host/mldsa_sample_ref.py` is cross-checked against the
  independent `dilithium-py` implementation for all four samplers across both
  η, both γ1, and all three τ — exact match.
* Verified by `sim/tb_mldsa_sample.v` against reference vectors: 8 tests (two
  matrix-A entries, η=4, η=2, γ1=2^19, γ1=2^17, τ=49, τ=60) all pass.
  Regenerate with `sim/gen_sample_vectors.py`.

```bash
cd sim
python3 gen_sample_vectors.py
iverilog -g2012 -o tb_samp tb_mldsa_sample.v ../rtl/mldsa_sample.v ../rtl/shake.v ../rtl/keccakf.v
vvp tb_samp
```

**Rounding / hint** (`rtl/mldsa_round.v`, ref `host/mldsa_round_ref.py`)

* Per-coefficient Power2Round (d=13), Decompose/HighBits/LowBits, MakeHint,
  UseHint over 256-coeff polynomials, reference-C magic-constant form, both γ2
  = (q-1)/32 and (q-1)/88.
* Reference cross-checked against `dilithium-py` (its α=2γ2 formulation) over
  20000+ random values plus boundary cases for every function and both γ2.
* Verified by `sim/tb_mldsa_round.v`: 7 tests (power2round, decompose ×2,
  makehint ×2, usehint ×2) all pass.

**Bit-packing** (`rtl/mldsa_pack.v`, ref `host/mldsa_pack_ref.py`)

* Serial LSB-first (un)packer: t1 (10b), t0 (13b, 2^12−c), s1/s2 (3b/4b, η−c),
  z (18b/20b, γ1−c), w1 (6b/4b). Both pack and unpack directions.
* Reference cross-checked against `dilithium-py` bit_pack methods; RTL verified
  by `sim/tb_mldsa_pack.v`: 14 tests (8 pack + 6 unpack) all pass.

```bash
cd sim
python3 gen_round_vectors.py && iverilog -g2012 -o tb_round tb_mldsa_round.v ../rtl/mldsa_round.v && vvp tb_round
python3 gen_pack_vectors.py  && iverilog -g2012 -o tb_pack  tb_mldsa_pack.v  ../rtl/mldsa_pack.v  && vvp tb_pack
```

**End-to-end reference, ACVP-validated** (`host/mldsa_full_ref.py`)

* Full ML-DSA KeyGen / Sign / Verify built by *composing the same primitive
  references the RTL implements* (NTT, samplers, rounding/hint, packing) — not a
  separate implementation. This proves those building blocks are correct and
  sufficient for complete ML-DSA.
* Validated against the official **NIST ACVP** vectors (`host/fetch_acvp.py`
  downloads them; `host/validate_acvp.py` runs the suite):
  - KeyGen: 75 / 75
  - SigGen (internal + external-pure): 180 / 180
  - SigVer (internal + external-pure): 90 / 90
  across ML-DSA-44 / 65 / 87. (Pre-hash HashML-DSA and external-μ modes are not
  yet wrapped.)
* This is the oracle for the RTL KeyGen/Sign/Verify FSMs: every intermediate
  polynomial (Â, s1/s2, t, w, c, z, h, …) can be dumped from it and checked
  against the hardware.

```bash
cd host
python3 fetch_acvp.py       # once, needs network
python3 validate_acvp.py
```

## Remaining stages (not yet implemented)

1. **KeyGen / Sign / Verify FSMs (RTL)**: orchestrate the verified primitive
   modules over polyvec memories — matrix expand + multiply, the bounded signing
   rejection loop, hint generation, pk/sk/sig container assembly, and the
   signature hint-list encoding. Verify byte-exact against `mldsa_full_ref.py`
   and the ACVP vectors.

   * **KeyGen (DONE, verified byte-exact vs ACVP for all three sets):**
     `rtl/mldsa_keygen.v` is the full controller. Front end: seed expansion
     `H(xi||k||l) -> rho||rho'||K` (shared `shake`) and sampling of s1 (l) and
     s2 (k) via `mldsa_sample`. Back end: `s1hat = NTT(s1)`, matrix multiply
     `t = A*s1 + s2` (per-row sample of A, pointwise-Montgomery accumulate, and
     inverse NTT via `mldsa_ntt`), `Power2Round` (`mldsa_round`), packing of
     t1/t0/eta (`mldsa_pack`), `tr = H(pk)`, and assembly of
     `pk = rho||t1` and `sk = rho||K||tr||s1||s2||t0`.
     `sim/gen_keygen_vectors.py [44|65|87]` dumps the reference intermediates and
     the ACVP pk/sk; `sim/tb_mldsa_keygen.v` reads the set from `kg_meta.mem` and
     checks every intermediate (rho/rho'/K, s1, s2, s1hat, t, t1, t0) against the
     reference AND the final pk/sk byte-exact against the official NIST ACVP
     vector. Result for ML-DSA-44 / 65 / 87: **all intermediates + pk + sk PASS.**
     (The `mldsa_sample` SHAKE-output copy was pipelined to 1 byte/cycle,
     re-verified 8/8.)
   * **Verify (DONE, verified vs ACVP for ML-DSA-44):** `rtl/mldsa_verify.v`
     implements Verify_internal: pkDecode (unpack t1) and sigDecode (unpack z +
     hint-bit decode), `tr = H(pk)`, `mu = H(tr||M')`, `c = SampleInBall(ctilde)`,
     `w' = invNTT(A*NTT(z) - NTT(c)*NTT(t1<<d))`, `w1' = UseHint(h,w')`,
     `ctilde' = H(mu||w1Encode(w1'))`, and the accept decision
     `||z||<gamma1-beta && ctilde==ctilde' && hint valid`.
     `sim/gen_verify_vectors.py` + `sim/tb_mldsa_verify.v` check every stage
     (mu, t1, z, c, h, ctilde') against the reference and the accept/reject
     decision against the official ACVP sigVer vector — accept case and a
     corrupted-ctilde reject case both PASS.
   * **Sign (DONE, verified vs ACVP for ML-DSA-44):** `rtl/mldsa_sign.v`
     implements Sign_internal (deterministic, rnd=0): skDecode + NTT(s1,s2,t0),
     `mu = H(tr||M')`, `rhopp = H(K||rnd||mu)`, then the signing loop —
     `y = ExpandMask(rhopp, kappa)`, `w = invNTT(A*NTT(y))`, `w1 = HighBits(w)`,
     `ctilde = H(mu||w1Encode)`, `c = SampleInBall(ctilde)`, `z = y + c*s1`,
     `r0 = LowBits(w - c*s2)`, the norm checks on z and r0, `h = MakeHint`,
     the ct0 / hint-weight checks, the kappa-retry path, and signature encoding
     (`ctilde || pack_z(z) || HintBitPack(h)`).  `sim/gen_sign_vectors.py` +
     `sim/tb_mldsa_sign.v` check every stage (s1hat/s2hat/t0hat, mu, rhopp, y,
     ctilde, z, h) and the full signature byte-for-byte against the official
     ACVP sigGen (deterministic internal) vector — all PASS, siglen 2420.

   With KeyGen, Verify, and Sign all validated byte-exact against ACVP, the
   three ML-DSA-44 operations form a complete signature scheme in RTL.

```bash
cd sim
python3 gen_keygen_vectors.py 44     # or 65 / 87
iverilog -g2012 -o tb_kg tb_mldsa_keygen.v ../rtl/mldsa_keygen.v \
    ../rtl/mldsa_sample.v ../rtl/shake.v ../rtl/keccakf.v \
    ../rtl/mldsa_ntt.v ../rtl/mldsa_round.v ../rtl/mldsa_pack.v && vvp tb_kg
```

2. **Integration**: add ML-DSA opcodes to `ascon_axis_wrapper` (e.g. 0x10
   keygen, 0x11 sign, 0x12 verify) so signatures share the UART/AXIS path, and
   extend the Python host driver with an ML-DSA reference + selftest.

## Scope notes

* Recommend targeting one parameter set first — **ML-DSA-65** (k=6, l=5) is a
  reasonable default — then parameterizing for ML-DSA-44 / ML-DSA-87.
* ML-DSA signatures are large (ML-DSA-65 ≈ 3309 bytes; public key ≈ 1952 bytes;
  secret key ≈ 4032 bytes). The framed protocol's 2-byte length fields already
  cover these; on-chip buffering and the message-hash (`mu`) computation should
  be sized accordingly.
* Keccak dominates the runtime of ML-DSA; the single shared permutation here is
  area-efficient but serial. A throughput-oriented build would add a second
  SHAKE instance or pipeline the permutation.
