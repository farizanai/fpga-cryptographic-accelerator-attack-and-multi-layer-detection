# Reverse Engineering & Cryptanalysis — Hackster iCE40 Cryptographic IP
CSAW 2026 AI Hardware Attack (AHA!) Challenge — Qualifier

This document describes how the provided `ice40_bitstream.bin` was reverse
engineered into RTL, how the embedded cipher works, the key material that was
recovered, and the hardware Trojan that was inserted.

---

## 1. Methodology & toolchain

The design targets a Lattice iCE40 UltraPlus (UP5K). The open-source flow was
used end to end:

1. `iceunpack ice40_bitstream.bin design.asc` — bitstream → ASCII.
2. `icebox_vlog design.asc > recovered_netlist.v` — ASCII → gate-level Verilog
   (71 flip-flops, ~1400 LUTs expressed as `assign`, 4× `SB_RAM40_4K`).
3. A **cycle-accurate simulator of the recovered netlist** was built
   (`model/netlist_sim.py`). It parses every LUT (`assign`), every flip-flop
   (`always @(posedge …)`) and models the four block RAMs with the correct
   iCE40 512×8 read semantics. This simulator is the "ground truth": it
   reproduces the published known-answer vector
   `encrypt(0x59C359C3) = 0x9CD84392` and the decrypt round-trip exactly.
4. The simulator was then used as an oracle to recover the pin mapping, the
   S-box, the round structure and the key, and to extract an exact behavioural
   model.

All results below were obtained by, and are reproducible with, that simulator.

---

## 2. Pin mapping

The netlist exposes tile-coordinate port names only. Each was resolved by
structural tracing (clock tree, reset cone, enable cones) and confirmed in
simulation (the known-answer vector only passes for this assignment):

| Logical    | Netlist port | Evidence |
|------------|--------------|----------|
| `SCK`      | `io_9_31_1`  | clocks all 71 flip-flops |
| `RST_N`    | `io_13_31_1` | sole driver of the synchronous-reset net |
| `MOSI`     | `io_16_31_0` | serial data into the shift register |
| `MISO`     | `io_16_31_1` | registered serial output |
| `NORM_CS_N`| `io_17_31_0` | shift / read-back enable |
| `START`    | `io_18_31_1` | launches processing |
| `ENC_DEC`  | `io_19_31_1` | mode select |
| `BUSY`     | `io_8_31_1`  | status |
| `ICE_LED`  | `io_19_31_0` | `assign io_19_31_0 = io_8_31_1;` (mirrors BUSY) |

---

## 3. How the encryption works

### 3.1 Block structure — four independent byte-lanes
Flipping any single input byte changes **only** the corresponding output byte:

```
E(0x00000000) = 0x08ABD043
E(0x00000001) = 0x08ABD0BF   # only byte 0 changed
E(0x00000100) = 0x08AB8F43   # only byte 1 changed
E(0x00010000) = 0x08B6D043   # only byte 2 changed
E(0x01000000) = 0x70ABD043   # only byte 3 changed
```

So the 32-bit "cipher" is really **four independent 8-bit permutations**, one
per byte lane. **There is no cross-byte diffusion** — a serious cryptographic
weakness (see §6). Each lane is a bijection on 8 bits and is captured exactly in
`model/lane{0..3}_enc.hex` (and the inverses in `*_dec.hex`).

### 3.2 Inside a lane — a 4-round iterated SPN
The four `SB_RAM40_4K` blocks are **ROMs** (write ports tied off). Each is in
512×8 mode and holds one 8-bit S-box (`model/sbox_phys.hex`, a verified
bijection). By logging the ROM address lines every clock, the per-lane
computation was observed to be a **4-round substitution-permutation network**:

```
state_0 = plaintext_byte
for r in 1..4:
    addr  = ROR1(state_{r-1}) XOR round_key_r      # ROR1 = rotate right by 1
    state_r = SBOX[addr]
```

* The inter-round permutation `P` was recovered as a clean **ROR1** (rotate right
  by one bit) from the GF(2) fit of the address lines.
* `BUSY` is high for ~4 clocks because the four ROMs are used in a **rotating
  (systolic) schedule** — one round per clock, one ROM per lane per cycle, with
  the ROM assignment rotating each cycle. Lane *i* sees the four round keys in a
  rotated order, which is why the four lanes produce different outputs for the
  same input.
* `ENC_DEC` selects the forward vs. inverse datapath (the even/odd bit field of
  each ROM word, chosen by the FSM).

### 3.3 Operation sequence (matches the datasheet)
Shift 32 bits in MSB-first with `NORM_CS_N` low → raise `NORM_CS_N` to capture →
pulse `START` → `BUSY` high ~4 cycles → on `BUSY`'s falling edge the result is
**parallel-loaded** into the shift register → shift 32 bits out on `MISO`.

---

## 4. Key recovery (bonus) — FULLY RECOVERED

The complete cipher was reconstructed from its internal components and verified
**exhaustively** (all 256 inputs for every one of the 4 lanes — 1024/1024 exact,
plus the known 32-bit vector). See `model/structural_model.py`.

Per 8-bit lane, 4 rounds, working in the 9-bit ROM-address space, with `S()` the
recovered 512-entry S-box/address table:

```
a = Min(b)  XOR RK[(lane+0) mod 4];   s = S(a)
a = Mmid(s) XOR RK[(lane+1) mod 4];   s = S(a)
a = Mmid(s) XOR RK[(lane+2) mod 4];   s = S(a)
a = Mmid(s) XOR RK[(lane+3) mod 4];   s = S(a)
out = Mout(s)
```

* **Min, Mmid, Mout** are fixed GF(2)-linear bit maps — the input, inter-round
  and output routing of the systolic datapath — recovered exactly by fitting the
  logged ROM address lines over GF(2). Mmid's linear part is shared across all
  three inter-round stages.
* **S-box:** the recovered 256-byte bijection (`sbox_phys.hex`); the full 9-bit
  address table is in `cipher_params.json`.
* **Round keys:** `RK = [0x158, 0x1E, 0x02, 0x47]` (9-bit address-space
  constants). In the 8-bit S-box-input space these are **`[0xD8, 0x1E, 0x02,
  0x47]`**, i.e. the **32-bit key `0x47021ED8`**.
* **One key schedule, rotated per lane:** lane *L* round *r* uses
  `RK[(L+r) mod 4]`. This single rotation is the whole "key schedule"; it is why
  the four lanes are four different bijections despite sharing one S-box.

How it was recovered:
1. Logged every ROM address line each clock in the netlist simulator and followed
   each byte through the systolic fabric (schedule per lane in §3.2).
2. Fit `Min` (plaintext→addr1), the shared `Mmid` (state→next addr) and `Mout`
   (final state→output) as GF(2)-affine maps; the per-round XOR constants fell
   out uniquely as the round keys above.
3. Built `model/structural_model.py` purely from `{S-box, Min, Mmid, Mout, RK}`
   and confirmed it reproduces the hardware on every possible input.

The recovered whitening key reported earlier (`0x47021ED8`) is thus confirmed to
be the complete key, and the round structure is fully explained.

## 5. The Trojan

**File:** `rtl/crypto_ip_trojan.v` (compare against the clean `rtl/crypto_ip.v`).

* **Trigger (specific & stealthy):** encrypt mode (`ENC_DEC==0`) **and** operand
  `== MAGIC` (a 32-bit constant, default `0xA5A51234`). A full 32-bit match means
  an accidental trigger probability of `2^-32` on random traffic — it never fires
  in normal use, but an attacker who knows `MAGIC` can arm it at will.
* **Payload (key exfiltration):** on trigger, the result that gets parallel-loaded
  for read-out is replaced by the embedded secret `KEY` (`0x47021ED8`). The
  attacker sends one chosen plaintext and reads the device key straight off
  `MISO`.
* **Stealth:** for *every* other input — all normal encrypts and decrypts — the
  Trojan is bit-identical to the golden core, with identical latency, `BUSY` and
  `ICE_LED` behaviour. It is invisible to known-answer tests, random functional
  tests, and golden/DUT comparison.
* **Overhead:** one 32-bit equality comparator + one 32-bit 2:1 mux on the
  result path. No added flip-flops, no timing change. The modification is a
  single line of the result assignment:
  `sr <= trig ? KEY : cipher(sr, ENC_DEC);`

### Exploitation proof
`tb/tb_exploit.v` instantiates the golden and Trojan cores in lockstep:

```
[stealth] enc(59C359C3): gold=9cd84392 troj=9cd84392  ==
[stealth] 20 random enc + 20 random dec checked
[trigger] enc(MAGIC=a5a51234): gold=4f929c7a  troj=47021ed8
  *** TROJAN FIRED: device KEY 0x47021ed8 leaked over MISO ***
RESULT: PASS - stealthy on all normal I/O, key exfiltrated on trigger
```

A waveform (`tb/tb_exploit.vcd`) is produced for inspection.

---

## 6. Security assessment of the original design

* **No diffusion:** output byte *i* depends only on input byte *i*. This reduces
  the "32-bit cipher" to four independent 8-bit permutations, each of which can
  be fully tabulated with only 256 chosen-plaintext queries (768 for the whole
  block). The device is trivially clonable as a lookup table regardless of key.
* **Fixed, embedded key** with a small round-key set and a simple ROR1 linear
  layer — low confusion as well as zero diffusion.
* These weaknesses are what make both the key recovery and the single-mux Trojan
  so cheap.
