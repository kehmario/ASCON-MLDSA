# Synthesis / build instructions (Arty A7-100T)

Target board: Digilent Arty A7-100T — Xilinx Artix-7 **XC7A100T**, package
`csg324`, speed grade `-1` (Vivado part string `xc7a100tcsg324-1`). Any recent
Vivado (2020.2 or later, ML Edition / Standard) works; no board files are
required because the scripts target the part directly. There is no Vivado in the
development sandbox — build on a machine with Vivado installed.

Two things can be synthesized, and they are at different maturity levels:

| Target | What it is | Output |
|--------|------------|--------|
| `arty_a7_ascon_top` | complete Ascon-AEAD128 UART accelerator | **bitstream** |
| ML-DSA primitives   | verified but not yet integrated | out-of-context area/timing only |

---

## 1. Ascon bitstream (the real build)

### Batch flow (recommended)

```bash
cd synth
vivado -mode batch -source build_ascon.tcl
```

This reads the six Ascon RTL files and the constraints, runs
synth → opt → place → phys_opt → route, and writes to `../build/`:

* `arty_a7_ascon_top.bit` — the bitstream
* `utilization.rpt`, `timing.rpt`, `drc.rpt` — reports

The design is a single 100 MHz clock domain (`CLK100MHZ`, 10 ns) with one
permutation round per cycle, so timing closure at 100 MHz is comfortable and
utilization is a small fraction of the XC7A100T (~101k logic cells, 135 block
RAMs, 240 DSPs). Check `timing.rpt` shows WNS ≥ 0.

### GUI flow (equivalent)

1. Create Project → RTL project, no sources yet → part `xc7a100tcsg324-1`.
2. Add Sources → the six files in `rtl/`: `arty_a7_ascon_top.v`,
   `ascon_axis_wrapper.v`, `ascon_aead_core.v`, `ascon_perm.v`,
   `axis_uart_rx.v`, `axis_uart_tx.v`. Set `arty_a7_ascon_top` as top.
3. Add Constraints → `constraints/arty_a7_100t.xdc`.
4. Run Synthesis → Run Implementation → Generate Bitstream.

### Program the board

* USB-JTAG (volatile): Hardware Manager → Open Target → Auto Connect →
  Program Device → select `arty_a7_ascon_top.bit`.
* SPI flash (persists across power cycles): uncomment the `write_cfgmem` line at
  the bottom of `build_ascon.tcl` to emit an `.mcs`, then in Hardware Manager
  add the configuration memory device (Arty A7 flash is `s25fl128sxxxxxx0-spi-x1_x2_x4`)
  and program it.

### Talk to it

The UART is on the same USB cable (`uart_txd_in` / `uart_rxd_out`, 115200 8N1).
Use the host driver:

```bash
python3 host/ascon_uart.py --port /dev/ttyUSB1 selftest
```

See the top-level `README.md` for the framing protocol and LED meanings.

---

## 2. ML-DSA primitives (out-of-context estimates)

The FIPS 204 modules (`keccakf`, `shake`, `mldsa_ntt`, `mldsa_sample`,
`mldsa_round`, `mldsa_pack`) are verified in simulation but are **not yet wired
into a top-level** — there is no signature datapath, no I/O, and no entry in the
Ascon top. You therefore cannot build a "bitstream with ML-DSA" yet; that
arrives with the KeyGen/Sign/Verify integration stage (see `FIPS204_STATUS.md`).

What you *can* do now is out-of-context synthesis to confirm each module maps to
the fabric and to get area/timing numbers:

```bash
cd sim                                   # so zetas.mem resolves for the NTT ROM
vivado -mode batch -source ../synth/synth_mldsa_ooc.tcl
```

Reports land in `build/ooc/<module>_util.rpt` and `_timing.rpt`.

Notes:

* `mldsa_ntt.v` loads its zeta ROM with `$readmemh("zetas.mem", ...)`, resolved
  relative to Vivado's launch directory — hence running from `sim/`. If you
  build elsewhere, copy `sim/zetas.mem` next to the launch directory.
* These modules use 32×32 signed multipliers (Montgomery reduction, the
  decompose magic-constant reductions). Vivado will map them to DSP48 slices; a
  single 100 MHz butterfly is fine, but if you later pipeline for throughput the
  multiplier is the path to register.
* `rtl/mldsa_params.vh` selects the parameter set with `` `define MLDSA_44|65|87 ``
  (default 65). It is not needed for the current primitive OOC runs (those
  modules take widths/flags as ports), but the sign/verify FSMs will include it.

---

## 3. Simulation (what this sandbox actually runs)

All verification here is Icarus Verilog, not Vivado. To reproduce:

```bash
cd sim
# Ascon core / wrapper / top
iverilog -g2012 -o tb_core   tb_ascon_core.v ../rtl/ascon_aead_core.v ../rtl/ascon_perm.v && vvp tb_core
# ML-DSA primitives
iverilog -g2012 -o tb_shake  tb_shake.v ../rtl/shake.v ../rtl/keccakf.v && vvp tb_shake
iverilog -g2012 -o tb_ntt    tb_mldsa_ntt.v ../rtl/mldsa_ntt.v && vvp tb_ntt
iverilog -g2012 -o tb_samp   tb_mldsa_sample.v ../rtl/mldsa_sample.v ../rtl/shake.v ../rtl/keccakf.v && vvp tb_samp
iverilog -g2012 -o tb_round  tb_mldsa_round.v ../rtl/mldsa_round.v && vvp tb_round
iverilog -g2012 -o tb_pack   tb_mldsa_pack.v ../rtl/mldsa_pack.v && vvp tb_pack
```
