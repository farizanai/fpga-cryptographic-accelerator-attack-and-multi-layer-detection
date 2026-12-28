# ===========================================================================
#  CSAW 2026 AI Hardware Attack Challenge - end-to-end one-click pipeline
#
#  make all  (default) runs, with no manual steps:
#    [1] recover        : re-derive lane tables + S-box + key FROM the netlist
#    [2] model          : software reference + exhaustive structural-model proof
#    [3] trojan         : AST-generate the RTL-level Trojan from the golden RTL
#    [4] golden/exploit : golden known-answer test + stealth/key-leak sim
#    [5] trojan-netlist : GATE-LEVEL Trojan insertion into the real netlist
#    [6] verify-netlist : prove the gate-level Trojan (stealth + key exfil)
#    [7] area           : yosys synth_ice40 resource diff (golden vs Trojan)
#
#  Individual targets of the same names are available.  Parametrise the Trojan:
#    make trojan MAGIC=DEADBEEF KEY=47021ED8
#
#  Tools: iverilog/vvp, yosys, python3 (+pyverilog).  All in the OSS CAD Suite.
# ===========================================================================
IVERILOG ?= iverilog
VVP      ?= vvp
PY       ?= python3
YOSYS    ?= yosys
GOLDEN   := rtl/crypto_ip.v
TROJAN   := rtl/crypto_ip_trojan_ast.v
NL       := rtl/recovered_netlist.v
NLTROJ   := rtl/recovered_netlist_trojan.v
MAGIC    ?= A5A51234
KEY      ?= 47021ED8

.PHONY: all recover model trojan golden exploit trojan-netlist verify-netlist area waves clean
all: recover model trojan golden exploit trojan-netlist verify-netlist area
	@echo "=========================================================="
	@echo " PIPELINE COMPLETE: recovered cipher+key from the netlist,"
	@echo " AST-generated the Trojan, inserted a GATE-LEVEL Trojan into"
	@echo " the real recovered design, and proved both in simulation."
	@echo "=========================================================="

recover:
	@echo "== [1] recover cipher artifacts from the netlist =="
	cd tools && $(PY) recover.py

model:
	@echo "== [2] software reference + exhaustive structural proof =="
	cd model && $(PY) reference_model.py
	cd model && $(PY) structural_model.py

trojan: $(GOLDEN) tools/insert_trojan.py
	@echo "== [3] AST-generate RTL-level Trojan from golden RTL =="
	$(PY) tools/insert_trojan.py $(GOLDEN) $(TROJAN) $(MAGIC) $(KEY)

golden:
	@echo "== [4a] golden (clean) RTL known-answer test =="
	cd tb && $(IVERILOG) -o tb_golden.vvp ../rtl/crypto_ip.v tb_golden.v && $(VVP) tb_golden.vvp

exploit: trojan
	@echo "== [4b] RTL exploit testbench (stealth + key exfiltration) =="
	cd tb && $(IVERILOG) -o tb_exploit.vvp ../rtl/crypto_ip.v ../$(TROJAN) tb_exploit.v && $(VVP) tb_exploit.vvp

trojan-netlist: $(NL) tools/insert_trojan_netlist.py
	@echo "== [5] GATE-LEVEL Trojan insertion into the real recovered netlist =="
	cd tools && $(PY) insert_trojan_netlist.py ../$(NL) ../$(NLTROJ) $(MAGIC) $(KEY)

verify-netlist: trojan-netlist
	@echo "== [6] verify gate-level Trojan (stealth + key exfil) on real design =="
	cd tools && $(PY) verify_netlist_trojan.py

area: trojan
	@echo "== [7] synthesis resource diff (yosys synth_ice40) =="
	cd rtl && $(YOSYS) -q -s ../tools/area.ys > /tmp/_area.log 2>&1 || true
	cd tools && $(PY) make_area_report.py || true

waves:
	cd tb && gtkwave tb_exploit.vcd &

clean:
	rm -f tb/*.vvp tb/*.vcd /tmp/stat_*.txt tools/parser.out tools/parsetab.py parser.out parsetab.py
	rm -rf model/__pycache__ tools/__pycache__
