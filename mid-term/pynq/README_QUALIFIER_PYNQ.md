# CSAW 1st phase (qualifier) on the PYNQ-Z1

This runs the qualifier attack+detection on real hardware. The reverse-engineered
32-bit lane cipher (clean and Trojaned) is wrapped in an AXI4-Lite slave
(`qual_axi_lite.v`) driven by the ARM PS; the Trojan leaks the recovered key
`0x47021ED8` on the magic input `0xA5A51234` and is otherwise bit-identical.

## Files
- `qual_axi_lite.v` - AXI4-Lite wrapper; `TROJAN` generic picks clean(0)/Trojan(1).
- `lane{0..3}_{enc,dec}.hex` - the recovered per-lane substitution tables (ROMs).
- `tb_qual_axi.v` - AXI testbench (known-answer + trigger), for a pre-build sanity check.
- `build_vivado.tcl` - builds `qual_clean.bit` and `qual_trojan.bit`.
- `qual_driver.py` - PS driver: encrypt/decrypt, `exploit()`, and `attest()` detector.
- `pynq_z1.xdc` - constraints (clock/AXI come from the PS; mostly empty).

## Register map (AXI byte offsets)
`0x00 DATA_IN(W)` | `0x04 CTRL(W): [0]=START [1]=ENC_DEC` | `0x08 STATUS(R): [0]=BUSY [1]=DONE` | `0x0C DATA_OUT(R)`

## Step-by-step

### Step 0 - Prerequisites
- A PYNQ-Z1 board flashed with the PYNQ SD image, on the network (Jupyter reachable).
- Xilinx **Vivado 2020.2+** on your PC (to build the bitstreams).
- Icarus Verilog (optional, for the pre-build simulation check).
- This folder with all files, including the 8 `lane*.hex`.

### Step 1 - Sanity-check in simulation (optional but recommended)
```
iverilog -g2012 -o q.vvp qual_axi_lite.v tb_qual_axi.v && vvp q.vvp
```
Expect: `ENC 59C359C3 -> clean=9cd84392 troj=9cd84392`, decrypt round-trips, and
`ENC A5A51234 -> clean=4f929c7a troj=47021ed8` (Trojan leaks the key).

### Step 2 - Build the two bitstreams in Vivado
```
vivado -mode batch -source build_vivado.tcl
```
This produces **`qual_clean.bit`/`.hwh`** (genuine core) and
**`qual_trojan.bit`/`.hwh`** (Trojaned core). If you prefer the GUI: create a
project for `xc7z020clg400-1`, add `qual_axi_lite.v` and the 8 `lane*.hex`
(mark them *Memory Initialization Files*), package it as an AXI4-Lite IP, drop a
ZYNQ7 PS + the IP into a block design, set the IP's `TROJAN` generic (0 then 1)
and `HEXDIR` to empty, run connection automation, assign the address, and
generate the bitstream twice.

### Step 3 - Copy to the board
Upload to the PYNQ board (Jupyter upload or scp), keeping each `.bit` next to its
`.hwh` of the same base name, plus `qual_driver.py` and the 8 `lane*.hex`:
```
qual_clean.bit  qual_clean.hwh  qual_trojan.bit  qual_trojan.hwh
qual_driver.py  lane0_enc.hex ... lane3_dec.hex
```

### Step 4 - Confirm the genuine core on hardware
In a Jupyter notebook / terminal on the board:
```python
from qual_driver import QualCipher
dev = QualCipher("qual_clean.bit")
hex(dev.encrypt(0x59C359C3))   # -> '0x9cd84392'   (known-answer vector)
hex(dev.decrypt(0x9CD84392))   # -> '0x59c359c3'   (round-trip)
dev.attest()                   # -> 'TRUSTED (...)'  detector passes
dev.exploit()                  # -> 0x4f929c7a      genuine ciphertext, NOT the key
```
This proves the rebuilt cipher runs correctly on the FPGA and that a clean device
is reported TRUSTED.

### Step 5 - Run the attack on the Trojaned core
Reload the overlay with the Trojaned bitstream and fire the trigger:
```python
dev = QualCipher("qual_trojan.bit")
hex(dev.encrypt(0x59C359C3))   # -> '0x9cd84392'   still correct (stealthy)
hex(dev.exploit())             # -> '0x47021ed8'   *** KEY EXFILTRATED ***
```
One chosen input (`0xA5A51234`) in, and the device hands back the secret key.

### Step 6 - Demonstrate detection catching it
```python
dev.attest()   # -> 'UNTRUSTED (encrypt mismatch @a5a51234)'
```
The black-box known-answer monitor challenges the device with inputs from a
private golden table (the recovered tables, in software) and flags the divergence
on the trigger - catching the Trojan from outside the chip, with no internal access.

### Step 7 - Capture evidence
Screenshot / log the notebook showing: clean = TRUSTED + correct known-answer,
Trojan = key leaked on the trigger, and the monitor flagging UNTRUSTED. That is
the full 1st-phase story (reverse-engineer -> AI Trojan -> exploit -> detect)
demonstrated on real PYNQ-Z1 hardware.

## Notes
- The ARM PS supplies the clock (FCLK_CLK0) and AXI bus, so no external pins are
  needed; `pynq_z1.xdc` is essentially empty.
- `exploit()` returns the key only because the Trojan's `KEY` generic was set to
  the recovered value; in a real attack the Trojan would tap the device's live
  key register instead.
