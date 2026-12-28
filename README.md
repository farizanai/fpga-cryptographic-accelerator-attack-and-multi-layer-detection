# A Simplified Cryptographic Acceleration on FPGA: Attack and Detection

<p align="center">
  <img src="docs/overview.gif" width="100%" alt="Overview: Bitstream to Reverse Engineer to Recover Key to AI Trojan to Detect">
</p>

**AI-assisted reverse engineering, hardware-Trojan insertion, and black-box / side-channel detection on an FPGA cryptographic accelerator.**

This repository accompanies the CSAW AI Hardware Attack Challenge work and the
IEEE HOST-style paper *"From Bitstream to Backdoor"* (`paper/host_paper.pdf`).
It carries a single, deliberately simplified cryptographic accelerator through
the complete life cycle of an AI-assisted hardware attack **and its defense**,
entirely on real hardware (Digilent PYNQ-Z1 / Xilinx Zynq-7020).

> ⚠️ **Responsible use.** This code was produced for a *sanctioned* security
> research competition, whose rules require the Trojan to be AI-authored and
> documented. It is published for education and reproducible research. Do not
> deploy hardware Trojans or key-recovery techniques against systems you do not
> own or are not authorized to test.

---

## The story in one picture

```
 bitstream ──▶ netlist recovery ──▶ cycle-accurate oracle
      │                                   │
      │                        1024-query per-lane sweep
      ▼                                   ▼
 recover 32-bit key  ◀── GF(2) linear solve ── full cipher tables
      │
      ▼
 AI-authored Trojan (leaks key on a rare trigger)
      │
      ▼
 Detection:  output-based known-answer monitor  +  on-chip XADC side-channel ML
```

## Key results (measured on PYNQ-Z1)

**Reverse engineering.** The cipher is four independent 8-bit lanes with no
cross-lane diffusion. The full structure and the 32-bit key `0x47021ED8` are
recovered in **1024 oracle queries** via a GF(2) linear solve, verified against
the test vector `0x59C359C3 → 0x9CD84392` and all 1024 inputs.

**Trojan.** On the magic input `0xA5A51234` the dormant Trojan returns the key
`0x47021ED8` instead of the genuine ciphertext `0x4F929C7A`; byte-identical on
every other input.

**Resource footprint (post-implementation, Zynq-7020):**

| Resource | Clean | Trojan-Active | Trojan-Dormant | Available |
|---|---|---|---|---|
| LUT | 77 | 95 | 96 | 53,200 |
| FF  | 110 | 114 | 142 | 106,400 |

**Detection boundary (output-based probes):**

| Device | Random (1024 q) | Exhaustive per-lane (1024 q) | Targeted @trigger |
|---|---|---|---|
| Clean | pass | pass | pass |
| Trojan-Active | FLAGGED (31) | FLAGGED (784) | — |
| Trojan-Dormant | **missed** | **missed** | **KEY-LEAK** |

The dormant trigger spans all four lanes at once (1-in-2³²), so neither random
sampling nor exhaustive per-lane testing reaches it — motivating the
side-channel layer. See the paper for the XADC side-channel pilot.

---

## Repository layout

```
paper/            IEEE HOST-style paper (LaTeX source + PDF)
qualifier/        32-bit cipher (iCE40 target), the core attack + detection kit
  rtl/            recovered cipher, Trojan variants, AXI wrapper
  model/          recovered lane tables (hex) + reference models
  tools/          key recovery, Trojan insertion, verification, area report
  tb/             testbenches
  pynq/           PYNQ-Z1 AXI port + detection tooling (see below)
  docs/           reverse-engineering + AI methodology write-ups
finals/           Ascon-128 accelerator (CSAW finals)
presentation/     slide decks (.pptm / .pptx)
docs/             project description + figures
```

### Detection kit (`qualifier/pynq/`)

| File | Purpose |
|---|---|
| `qual_axi_lite.v` | AXI4-Lite cipher core; clean / dormant / active Trojan builds |
| `build_vivado.tcl` | Builds all three bitstreams |
| `qual_driver.py` | PS-side driver (encrypt/decrypt/attest) |
| `detect.py` | Output-based detector: random, exhaustive per-lane, targeted probes |
| `collect_xadc.py` | On-chip XADC (power/thermal) side-channel trace collection |
| `train_detector.py` | Lightweight ML detector with session-split eval + label-swap control |
| `README_QUALIFIER_PYNQ.md`, `README_DETECTION.md` | Step-by-step runbooks |

## Reproduce

**Reverse engineering & key recovery (no hardware needed):**
```bash
cd qualifier && make            # or: python tools/recover.py
```

**On the PYNQ-Z1 board** — see `qualifier/pynq/README_QUALIFIER_PYNQ.md` (build
bitstreams in Vivado, run the driver/detector in Jupyter) and
`qualifier/pynq/README_DETECTION.md` (the detection experiments).

**Build the paper:**
```bash
cd paper && pdflatex host_paper.tex && pdflatex host_paper.tex
```

## Platforms
- **Target:** Lattice iCE40 bitstream, SPI interface (reverse-engineered).
- **Re-implementation & experiments:** Digilent PYNQ-Z1 (Xilinx Zynq-7020,
  `xc7z020clg400-1`), AXI4-Lite, Vivado, PYNQ/Jupyter.

## License
MIT — see `LICENSE`.
