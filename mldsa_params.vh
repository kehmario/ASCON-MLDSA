// ============================================================================
// mldsa_params.vh  -  FIPS 204 ML-DSA parameter definitions.
//
// Shared constants (identical for all parameter sets) plus per-set parameters
// for ML-DSA-44, ML-DSA-65, and ML-DSA-87. Select a set by defining exactly one
// of MLDSA_44 / MLDSA_65 / MLDSA_87 before including this file (default 65).
//
// The NTT / modular-arithmetic layer (keccak, shake, mldsa_ntt) is independent
// of the parameter set; these values drive the sampling, packing, and
// sign/verify stages still to come.
// ============================================================================
`ifndef MLDSA_PARAMS_VH
`define MLDSA_PARAMS_VH

// ---- shared (all sets) ----
localparam integer MLDSA_Q     = 8380417;      // 2^23 - 2^13 + 1
localparam integer MLDSA_N     = 256;
localparam integer MLDSA_D     = 13;           // dropped bits in t
localparam integer MLDSA_QINV  = 58728449;     // q^{-1} mod 2^32
localparam integer MLDSA_MONT  = 4193792;      // 2^32 mod q
localparam integer MLDSA_ROOT  = 1753;         // primitive 512th root of unity
localparam integer MLDSA_SEEDBYTES     = 32;
localparam integer MLDSA_CRHBYTES      = 64;
localparam integer MLDSA_TRBYTES       = 64;
localparam integer MLDSA_RNDBYTES      = 32;
localparam integer MLDSA_POLYT1_PACK   = 320;  // bytes per packed t1 poly (10 bits)
localparam integer MLDSA_POLYT0_PACK   = 416;  // bytes per packed t0 poly (13 bits)

`ifndef MLDSA_44
`ifndef MLDSA_65
`ifndef MLDSA_87
`define MLDSA_65
`endif
`endif
`endif

`ifdef MLDSA_44
  localparam integer MLDSA_K       = 4;
  localparam integer MLDSA_L       = 4;
  localparam integer MLDSA_ETA     = 2;
  localparam integer MLDSA_TAU     = 39;
  localparam integer MLDSA_BETA    = 78;        // TAU*ETA
  localparam integer MLDSA_GAMMA1  = 131072;    // 2^17
  localparam integer MLDSA_GAMMA2  = 95232;     // (q-1)/88
  localparam integer MLDSA_OMEGA   = 80;
  localparam integer MLDSA_CTILDE  = 32;        // challenge-hash bytes
  localparam integer MLDSA_PK_BYTES  = 1312;
  localparam integer MLDSA_SK_BYTES  = 2560;
  localparam integer MLDSA_SIG_BYTES = 2420;
`endif

`ifdef MLDSA_65
  localparam integer MLDSA_K       = 6;
  localparam integer MLDSA_L       = 5;
  localparam integer MLDSA_ETA     = 4;
  localparam integer MLDSA_TAU     = 49;
  localparam integer MLDSA_BETA    = 196;       // TAU*ETA
  localparam integer MLDSA_GAMMA1  = 524288;    // 2^19
  localparam integer MLDSA_GAMMA2  = 261888;    // (q-1)/32
  localparam integer MLDSA_OMEGA   = 55;
  localparam integer MLDSA_CTILDE  = 48;
  localparam integer MLDSA_PK_BYTES  = 1952;
  localparam integer MLDSA_SK_BYTES  = 4032;
  localparam integer MLDSA_SIG_BYTES = 3309;
`endif

`ifdef MLDSA_87
  localparam integer MLDSA_K       = 8;
  localparam integer MLDSA_L       = 7;
  localparam integer MLDSA_ETA     = 2;
  localparam integer MLDSA_TAU     = 60;
  localparam integer MLDSA_BETA    = 120;       // TAU*ETA
  localparam integer MLDSA_GAMMA1  = 524288;    // 2^19
  localparam integer MLDSA_GAMMA2  = 261888;    // (q-1)/32
  localparam integer MLDSA_OMEGA   = 75;
  localparam integer MLDSA_CTILDE  = 64;
  localparam integer MLDSA_PK_BYTES  = 2592;
  localparam integer MLDSA_SK_BYTES  = 4896;
  localparam integer MLDSA_SIG_BYTES = 4627;
`endif

`endif
