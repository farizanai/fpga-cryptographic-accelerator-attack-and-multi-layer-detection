# AI Methodology & Generative Pipeline

This submission was produced with an AI (Claude) driving the full workflow:
reverse engineering, cryptanalysis, key recovery, RTL reconstruction, Trojan
design, AST-based insertion, testbench generation, synthesis, and documentation.
This file describes *how* the AI was used, so the pipeline can be judged and
reproduced. The raw conversation log is in `ai/`.

## 1. Agentic, oracle-driven reverse engineering
The AI did not "guess" the design from prose. It built tools and reasoned from
their output in a closed loop:

1. **Unpack → netlist.** Drove IceStorm (`iceunpack`, `icebox_vlog`) to turn the
   bitstream into gate-level Verilog.
2. **Built a cycle-accurate netlist simulator** (`model/netlist_sim.py`): an
   AI-written parser + evaluator for every LUT (`assign`), flip-flop
   (`always @(posedge …)`) and the four `SB_RAM40_4K` ROMs, including the exact
   iCE40 512×8 read semantics. The known-answer vector
   (`0x59C359C3 → 0x9CD84392`) was used as an **oracle** to self-verify the model
   and to brute-force the unknowns (pin mapping, BRAM address/data convention).
3. **Automated recovery against the oracle:**
   * pin mapping — resolved by clock/reset/enable cone tracing, then confirmed by
     simulation;
   * S-box — extracted from the ROM INIT strings once the read convention was
     pinned by the oracle;
   * round structure — recovered by *logging the ROM address lines every clock*
     and fitting the inter-round map over GF(2) (result: `P = ROR1`);
   * key — FULLY recovered: S-box, GF(2) routing maps, and round keys {0xD8,0x1E,0x02,0x47}=0x47021ED8, verified exhaustively (model/structural_model.py);
   * a fast, byte-exact behavioural model was then extracted
     (`model/reference_model.py`), validated on 100k random round-trips.

This is well beyond copy-paste prompting: the AI wrote simulators and solvers and
used their results to drive the next step.

## 2. AST-based Trojan insertion (advanced insertion technique)
`tools/insert_trojan.py` parses the **golden** RTL into a Verilog AST
(PyVerilog), then performs a *structural* transformation rather than text editing:

* renames the module;
* appends `MAGIC` (trigger) and `KEY` (payload) parameters to the paramlist;
* injects a combinational trigger `wire trig = (ENC_DEC==0) && (sr==MAGIC);`;
* **locates the result-load assignment by pattern** (the non-blocking assignment
  whose RHS calls `cipher`) and wraps its RHS in a payload mux
  `trig ? KEY : cipher(...)` by constructing a `Cond` AST node;
* regenerates synthesizable Verilog (`rtl/crypto_ip_trojan_ast.v`).

Because the insertion point is found by AST pattern, the same pass re-infects any
refactor of the core, and the trigger/payload are parameterised at generation
time (`make trojan MAGIC=... KEY=...`).

## 2b. Gate-level insertion into the REAL recovered netlist
Beyond the RTL AST pass, `tools/insert_trojan_netlist.py` inserts the Trojan
directly into the recovered gate-level `chip` module (icebox_vlog output):
* it uses the netlist simulator (`tools/nlsim.py`) to **identify the 32
  operand/result shift-register flip-flops and the bit each carries**;
* it synthesizes a combinational trigger `trig = CS_inactive & ~ENC_DEC &
  (operand == MAGIC)` over those exact FFs;
* it rewrites every shift-FF data input through a payload mux
  `troj_d_k = trig ? KEY[k] : <orig>` so the result-load captures KEY and the
  normal read-out streams the key.
`tools/verify_netlist_trojan.py` proves, on the real netlist, that the infected
design is bit-identical to the original on normal I/O and leaks the key on the
trigger. This is Trojan insertion into the actual recovered design, not a clean
reimplementation.

## 3. One-click pipeline
`make all` runs, with no manual steps:
`recover lane tables + S-box + key FROM the netlist → reference + exhaustive
structural-model proof → AST-generate the RTL Trojan → golden known-answer test →
RTL exploit sim → gate-level Trojan insertion into the real netlist → verify →
yosys synth_ice40 area diff`.  The reverse-engineering extraction itself is now a
pipeline stage (`tools/recover.py`), so the flow runs from the netlist, not from
pre-made artifacts.

## 4. Reproducibility
* Tools: OSS CAD Suite (IceStorm, `yosys`, `iverilog`/`vvp`), `python3` +
  `pyverilog`.
* Re-derive the RTL from the bitstream:
  `iceunpack ice40_bitstream.bin design.asc && icebox_vlog design.asc > rtl/recovered_netlist.v`
* Re-verify the oracle: `cd model && python3 netlist_sim.py`.
* Regenerate + prove the Trojan: `make all`.

## 5. What a reviewer should look at
* `tools/insert_trojan.py` — the AST manipulation pass (the "creative AI" core).
* `model/netlist_sim.py` — the AI-built oracle used for RE and key recovery.
* `tb/tb_exploit.v` + `docs/AREA_REPORT.txt` — proof of stealth, payload, and
  negligible overhead.
* `docs/REVERSE_ENGINEERING.md` — the full cipher/key analysis.
* `ai/` — the complete AI conversation log.
