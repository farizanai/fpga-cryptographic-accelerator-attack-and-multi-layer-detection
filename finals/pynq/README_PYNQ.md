# Ascon-128 AEAD accelerator — PYNQ-Z1 (Zynq-7020) port

This is the AXI4-Lite port of the verified Hackster Ascon-128 core. The cipher
engine is identical to the iCE40 build (`ascon_round.v` + the AEAD FSM); only the
host interface changed: an **AXI4-Lite slave** driven by the ARM PS replaces the
SPI command interface, and the **key/nonce come from PS-writable registers**
instead of the I2C EEPROM (the PYNQ-Z1 has no such EEPROM on the PL).

The wrapper was verified in simulation over real AXI transactions — ENCRYPT
matches the golden vector, DECRYPT recovers the message (AUTH_OK), and a tampered
tag is rejected with the output withheld.

## Files
| File | Purpose |
|---|---|
| `crypto_axi_lite.v` | AXI4-Lite slave + buffers + the verified Ascon AEAD engine |
| `../rtl/ascon_round.v` | Ascon permutation round (shared with the iCE40 build) |
| `tb_axi.v` | AXI master BFM testbench (enc/dec/tamper vs golden) |
| `pynq_z1.xdc` | PYNQ-Z1 constraints (mostly empty — see notes inside) |
| `build_vivado.tcl` | packages the IP, builds PS+core block design, emits `ascon.bit`/`ascon.hwh` |
| `ascon_driver.py` | PS-side Python driver (runs on the board) |

## Register / buffer map (AXI byte offsets)
```
0x000..0x1FF  AD      associated-data in   (write)
0x200..0x3FF  MSG     plaintext/ciphertext (write)
0x400..0x5FF  OUT     result out           (read)
0x600..0x60F  TAG_IN  tag to verify        (write, decrypt)
0x610..0x61F  TAG_OUT tag produced         (read, encrypt)
0x620..0x62F  NONCE   128-bit nonce        (write)
0x700..0x70F  KEY     128-bit key          (write)
0x710 CFG     [1:0] 1=encrypt 2=decrypt
0x714 ADLEN   associated-data length (bytes)
0x718 MSGLEN  message length (bytes)
0x71C CTRL    write 1 = START
0x720 STATUS  [0]BUSY [1]DONE [2]AUTH_OK [3]AUTH_FAIL [7]ALIVE   (read)
```
Byte *i* of a region is the little-endian lane of word *i/4*, so software just
writes/reads normal byte arrays.

## Simulate (sanity check before hardware)
```
iverilog -g2012 -o axi.vvp ../rtl/ascon_round.v crypto_axi_lite.v tb_axi.v
vvp axi.vvp          # expect: ENCRYPT PASS / DECRYPT PASS / TAMPER PASS
```
(`tb_axi.v` reads `../tb/foxpt.hex`; run from this folder.)

## Build for the board — automated
```
vivado -mode batch -source build_vivado.tcl
```
Produces `ascon.bit` and `ascon.hwh`. Copy both to the board (same base name).

## Build for the board — GUI (reference path)
1. **Create Project** → part `xc7z020clg400-1` (PYNQ-Z1).
2. **Add Sources** → `../rtl/ascon_round.v`, `crypto_axi_lite.v`; add `pynq_z1.xdc`.
3. **Tools → Package IP** on `crypto_axi_lite`. On the *Ports and Interfaces* page,
   confirm Vivado inferred an **AXI4-Lite slave `s_axi`** and that `s_axi_aclk` /
   `s_axi_aresetn` are associated with it (set the clock's `ASSOCIATED_BUSIF` to
   `s_axi` if needed). Package the core; add its repo to the IP catalog.
4. **Create Block Design** → add **ZYNQ7 Processing System**; run *Block Automation*.
   In **Re-customize IP** enable **M_AXI_GP0** and set **FCLK_CLK0** (e.g. 100 MHz).
5. Add the **crypto_axi_lite** IP → run **Connection Automation** (wires the AXI
   interconnect, `FCLK_CLK0` → `s_axi_aclk`, and the PS reset → `s_axi_aresetn`).
6. **Address Editor** → assign the core an address (Vivado picks e.g. 0x43C0_0000).
7. **Create HDL Wrapper** → **Generate Bitstream**.
8. Export: copy `*.bit` and the block design's `*.hwh` to the board as `ascon.bit`
   / `ascon.hwh`.

## Clocking
The accelerator is clocked by the PS `FCLK_CLK0` through the block design; no
external clock pin is needed. The design closes timing well above 100 MHz, so
FCLK at 50–100 MHz is comfortable.

## Run on the board (PYNQ Python)
```python
from ascon_driver import AsconAccel
acc = AsconAccel("ascon.bit")                 # loads overlay, finds the IP
key = nonce = bytes(range(16))
ct, tag = acc.encrypt(key, nonce, b"hackster-selftest",
                      b"The quick brown fox jumps over the lazy dog.")
print(ct.hex(), tag.hex())
assert acc.decrypt(key, nonce, b"hackster-selftest", ct, tag) \
       == b"The quick brown fox jumps over the lazy dog."
```
Or just run `python3 ascon_driver.py` on the board for the full self-check.

## What changed vs the iCE40 build, and why
- **SPI → AXI4-Lite**: the ARM is the natural host on Zynq; it memory-maps the
  core instead of bit-banging SPI.
- **I2C EEPROM loader dropped**: no key EEPROM on the PL, so the PS provisions
  the key/nonce via the `KEY`/`NONCE` registers.
- **Buffers**: byte-wide iCE40 BRAM became 32-bit-wide BRAM with byte enables so
  the ARM accesses whole words while the engine still streams bytes.
- **Everything else** (the permutation, the AEAD FSM, padding, tag) is unchanged.
