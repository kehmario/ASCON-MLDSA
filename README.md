# Ascon-AEAD128 on the Arty A7-100T with an AXI-Stream UART front-end

A synthesizable Verilog implementation of the **NIST SP 800-232 Ascon-AEAD128**
authenticated cipher for the Digilent **Arty A7-100T** (Xilinx Artix-7
`XC7A100T`). A UART link carries a small framed protocol; bytes are bridged to
the crypto core through an AXI-Stream interface. The design does both
**encryption** and **decryption** (with tag verification).

The core is verified in simulation against the official Ascon known-answer
tests: all 144 boundary-covering vectors pass for encrypt and decrypt, the full
byte-stream path passes 26 frame tests, and the complete UART chain passes a
bit-level serial test.

## Variant note (NIST vs legacy)

This implements the **NIST-standardised Ascon-AEAD128** from SP 800-232, *not*
the older "Ascon-128" v1.2 submission. The differences that matter for
interoperability: the NIST variant uses a **16-byte rate** (it absorbs/squeezes
two 64-bit words per permutation) and **little-endian** byte ordering, whereas
the legacy v1.2 uses an 8-byte rate and big-endian loading. Test vectors come
from the reference `LWC_AEAD_KAT_128_128.txt` in the `ascon/ascon-c` repository.

## Directory layout

```
rtl/    ascon_perm.v          permutation engine (1 round / clock)
        ascon_aead_core.v     AEAD FSM (init / AD / msg / finalize)
        ascon_axis_wrapper.v  frame parser + byte<->block packing
        axis_uart_rx.v        UART receiver  -> AXI-Stream master
        axis_uart_tx.v        AXI-Stream slave -> UART transmitter
        arty_a7_ascon_top.v   board top level
constraints/arty_a7_100t.xdc  pin + timing constraints
host/   ascon_uart.py         Python reference + serial driver + selftest
sim/    tb_ascon_core.v       core KAT testbench
        tb_axis_wrapper.v     byte-stream frame testbench
        tb_top.v              full UART-chain testbench
        gen_vectors.py        builds vectors.mem from the official KAT
        gen_frames.py         builds frame stimuli from the official KAT
```

## Frame protocol

UART is **8N1**, default **115200 baud**, 100 MHz system clock. Multi-byte
header fields are sent most-significant-byte first for the two length fields;
key and nonce are sent in natural byte order (byte 0 first). Payload bytes pack
into the core's 16-byte blocks little-endian.

Host -> FPGA:

| offset | field   | size | notes                                  |
|--------|---------|------|----------------------------------------|
| 0      | cmd     | 1    | `0x01` encrypt, `0x02` decrypt         |
| 1      | key     | 16   | byte 0 first                           |
| 17     | nonce   | 16   | byte 0 first                           |
| 33     | adlen   | 2    | big-endian                             |
| 35     | msglen  | 2    | big-endian                             |
| 37     | AD      | adlen|                                        |
| ...    | message | msglen| plaintext (enc) or ciphertext (dec)   |
| ...    | tag     | 16   | decrypt only                           |

FPGA -> Host:

* encrypt: `msglen` ciphertext bytes, then the 16-byte tag.
* decrypt: `msglen` plaintext bytes, then 1 status byte (`0x01` authenticated,
  `0x00` tag mismatch). The recovered plaintext is always returned; check the
  status byte before trusting it.

Maximum lengths are set by the block-count parameters (`AD_BLKS`, `MSG_BLKS`,
default 64), giving up to 1008 bytes of AD and 1008 bytes of message. Raise the
parameters for larger payloads.

## LEDs

* `led[0]` heartbeat (~1.5 Hz at 100 MHz)
* `led[1]` operation in progress
* `led[2]` reserved (held low)
* `led[3]` UART RX overrun, sticky until reset

## Build with Vivado

1. Create a project for part `xc7a100tcsg324-1`.
2. Add all sources in `rtl/` and the constraints file
   `constraints/arty_a7_100t.xdc`.
3. Set `arty_a7_ascon_top` as the top module.
4. Run synthesis, implementation, and generate the bitstream.
5. Open the Hardware Manager, connect the Arty over USB, and program the device.

A non-project Tcl flow is equivalent:

```tcl
read_verilog [glob rtl/*.v]
read_xdc constraints/arty_a7_100t.xdc
synth_design -top arty_a7_ascon_top -part xc7a100tcsg324-1
opt_design; place_design; route_design
write_bitstream -force arty_ascon.bit
```

## Host usage

Requires Python 3 and (for the board) `pyserial`. The Arty's USB-UART usually
enumerates as `/dev/ttyUSB1` on Linux.

```bash
# verify the bundled reference (no hardware needed)
python3 host/ascon_uart.py selftest

# encrypt on the board and compare against the local reference
python3 host/ascon_uart.py encrypt --port /dev/ttyUSB1 \
    --key   000102030405060708090A0B0C0D0E0F \
    --nonce 101112131415161718191A1B1C1D1E1F \
    --ad    3031323334353637 \
    --msg   202122232425262728292A2B2C2D2E2F

# decrypt on the board (supply ciphertext + tag)
python3 host/ascon_uart.py decrypt --port /dev/ttyUSB1 \
    --key ... --nonce ... --ad ... --ct <hex> --tag <hex>
```

Omitting `--port` runs the pure-Python reference locally, which is handy for
generating expected values.

## Simulation

Uses Icarus Verilog (`iverilog`/`vvp`). The vector and frame `.mem` files are
checked in; regenerate them from the official KAT with the `gen_*.py` scripts if
desired.

```bash
cd sim

# core against 144 official KAT vectors (encrypt + decrypt + corrupt-tag)
iverilog -g2012 -o tb_core tb_ascon_core.v ../rtl/ascon_aead_core.v ../rtl/ascon_perm.v
vvp tb_core

# byte-stream wrapper, 26 frame tests
iverilog -g2012 -o tb_axis tb_axis_wrapper.v ../rtl/ascon_axis_wrapper.v \
    ../rtl/ascon_aead_core.v ../rtl/ascon_perm.v
vvp tb_axis

# full UART chain (scaled baud for speed)
iverilog -g2012 -o tb_top tb_top.v ../rtl/arty_a7_ascon_top.v \
    ../rtl/axis_uart_rx.v ../rtl/axis_uart_tx.v ../rtl/ascon_axis_wrapper.v \
    ../rtl/ascon_aead_core.v ../rtl/ascon_perm.v
vvp tb_top
```

## Verification summary

* **Core:** 144 KAT vectors covering every block-boundary combination of AD and
  message length in {0,1,7,8,9,15,16,17,23,24,31,32} bytes — all pass for both
  encryption and decryption; a corrupted tag correctly reports authentication
  failure.
* **Wrapper:** 26 frame tests (encrypt + decrypt) exercised through the
  AXI-Stream ports with handshaking — all pass.
* **Top level:** the complete UART RX -> AEAD -> UART TX chain passes bit-level
  serial tests.
* **Host reference:** matches all 1089 records of the official KAT for both
  directions.

## Implementation notes

* The permutation runs one round per clock; `p^12` (init/finalize) takes 12
  cycles, `p^8` (AD/message) takes 8. The 320-bit state is `{x0,x1,x2,x3,x4}`.
* Byte ordering is little-endian throughout (first byte in the least
  significant position of a word), matching the NIST test vectors.
* The wrapper zero-fills partial and empty trailing blocks; the core applies the
  Ascon `0x01` padding bit and the domain-separation constant internally.
* UART input and the reset button are treated as asynchronous and pass through
  two-flop synchronisers; the XDC marks them as false paths.
