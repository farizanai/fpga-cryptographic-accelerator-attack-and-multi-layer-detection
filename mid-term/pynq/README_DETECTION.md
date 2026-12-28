# Detection part — technical runbook (PYNQ-Z1)

This is the full set of steps to turn your working attack demo into a **detection
contribution**. Two phases: Phase 1 is functional detection (fast, guaranteed
result); Phase 2 is the side-channel ML detector (the research core). All files
live in this folder next to your existing `qual_axi_lite.v` / `qual_driver.py`.

New files added for detection:
- `qual_axi_lite.v`  — now also builds `qual_active_top` (active-payload Trojan)
- `build_vivado.tcl` — now builds a 3rd bitstream, `qual_active.bit`
- `detect.py`        — 3 functional detectors + boundary report
- `collect_xadc.py`  — XADC side-channel trace collector
- `train_detector.py`— lightweight ML detector + honest evaluation

---

## Threat model (write this in the report — it frames everything)

- **Black-box, runtime.** Defender runs on the ARM (PS); no netlist, no internal
  probes, only the AXI register interface and the on-chip XADC.
- **Defender holds a private golden model** (the recovered lane tables) for
  known-answer checks. The attacker does not know which challenges will be sent.
- **Goal:** decide TRUSTED / UNTRUSTED for the PL cipher without knowing the
  trigger in advance.

---

## Phase 1 — functional detection boundary (do this first, ~1–2 days)

### Step 1.1 — rebuild with the third bitstream
In the Vivado Tcl console (same as before):
```
source C:/Users/<you>/Downloads/pynq_qualifier/build_vivado.tcl
```
Produces `qual_clean.bit`, `qual_trojan.bit`, **`qual_active.bit`** (+ `.hwh`).
Copy all `.bit`/`.hwh`, `detect.py`, `qual_driver.py`, and the 8 `lane*.hex`
into your Jupyter folder (`/home/xilinx/jupyter_notebooks`).

### Step 1.2 — run the boundary report on each design
In a notebook or over SSH, for **each** bitstream in turn:
```python
from detect import Detector
Detector("qual_clean.bit").boundary_report("clean")
Detector("qual_active.bit").boundary_report("active")
Detector("qual_trojan.bit").boundary_report("dormant")
```
Each call runs three detectors on the loaded PL: random known-answer monitor
(512 challenges), exhaustive per-lane sweep (1024 queries), and a targeted probe
at the recovered trigger `0xA5A51234`.

### Step 1.3 — fill in the boundary table
Expected result (this IS the finding):

| device under test | random monitor | exhaustive per-lane | targeted @trigger |
|---|---|---|---|
| clean             | clean          | clean               | clean             |
| active Trojan     | **FLAGGED**    | **FLAGGED**         | FLAGGED           |
| dormant key-leak  | clean (miss)   | clean (**miss**)    | **KEY-LEAK**      |

**One paragraph to write:** the dormant Trojan fires only on the exact 32-bit
`MAGIC`, a condition spread across all four lanes at once. Random sampling hits
it with probability ~2⁻³², and even exhaustive **per-lane** testing misses it,
because sweeping one byte while the others are held fixed never presents all four
trigger bytes simultaneously. Only a probe that already knows the trigger catches
it. That blind spot is exactly what the same no-cross-lane-diffusion weakness that
made key recovery easy also creates for the defender — and it motivates Phase 2.

---

## Phase 2 — side-channel ML detector (the research core, ~1–2 weeks)

Goal: catch the **dormant** Trojan without knowing its trigger, from power/EM
side-channels instead of functional output.

### Step 2.1 — collect XADC traces (on the board, as root)
Load a bitstream, then collect; repeat for all three designs into one CSV.
Collect **multiple sessions** (different runs / after power-cycles) per design so
the model can be tested across sessions, not within one warm-up curve:
```bash
sudo python3 collect_xadc.py --design clean   --bit qual_clean.bit   --out traces.csv --session d1 --bursts 120
sudo python3 collect_xadc.py --design active  --bit qual_active.bit  --out traces.csv --session d1 --bursts 120
sudo python3 collect_xadc.py --design dormant --bit qual_trojan.bit  --out traces.csv --session d1 --bursts 120
# power-cycle / come back later, repeat with --session d2, then d3 ...
```
Each burst drives the PL hard and reduces the XADC VCCINT/VCCAUX/temperature
readings to a small feature vector (mean/std/min/max/slope). Aim for ≥3 sessions
per design.

*If `collect_xadc.py` reports "XADC IIO device not found":* run
`ls /sys/bus/iio/devices/` and `cat /sys/bus/iio/devices/iio:device*/name` to find
the system-monitor node, and adjust `_find_xadc()` if your image names it
differently. A standard PYNQ-Z1 image exposes it.

### Step 2.2 — train + evaluate
```bash
python3 train_detector.py traces.csv
```
Reports, with **session-split** cross-validation (GroupKFold):
- ROC-AUC, TPR, FPR for clean-vs-Trojan
- per-design detection rate (active vs dormant separately)
- a **label-swap control** — AUC must drop to ~0.5, proving the model learns the
  Trojan and not a per-session artifact

Saves `detector.joblib` (StandardScaler + LogisticRegression) — small enough to
run on the Cortex-A9.

### Step 2.3 — expected outcome and the honest fallback
- **Active Trojan:** strong, obvious power signature → high detection. Report it.
- **Dormant key-leak (+13 LUTs, 0 FF):** the delta is tiny. If it sits below the
  XADC noise floor, **say so** and present the active-Trojan result as the
  demonstrated capability plus a measured resolution limit. That honest boundary
  is a stronger contribution than an overclaimed number.
- **If you have an external oscilloscope + current probe:** sample the PL supply
  shunt instead of the XADC — far better SNR, and the dormant detection becomes
  realistic. Same `train_detector.py` once you reduce scope traces to the same
  feature columns.

---

## Phase 3 — write-up framing

Contribution = **(1)** a black-box runtime monitor that catches active Trojans
exactly, **(2)** a characterized blind spot for dormant cross-lane triggers that
defeats even exhaustive per-lane functional testing, and **(3)** a lightweight
ARM-side side-channel detector that reaches into that blind spot, with measured
TPR/FPR and controls. The link between the cipher's structural weakness (no
cross-lane diffusion) and both the easy key recovery and the functional-detection
blind spot is the throughline tying your attack and defense together.
