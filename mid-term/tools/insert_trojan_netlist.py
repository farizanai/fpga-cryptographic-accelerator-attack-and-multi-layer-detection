#!/usr/bin/env python3
"""
insert_trojan_netlist.py -- GATE-LEVEL Trojan insertion into the *real* recovered
netlist (icebox_vlog output), driven by AI analysis of the design.

Unlike the RTL-level AST pass (tools/insert_trojan.py), this operates directly on
the recovered gate-level `chip` module. It:

  1. uses the netlist simulator to identify the 32 operand/result shift-register
     flip-flops and which bit each one carries (tools/nlsim.py:latch_ffs);
  2. synthesizes a combinational TRIGGER over those FFs:
        trig = CS_inactive & ~ENC_DEC & (operand == MAGIC)
     (gating on CS-inactive so the shift-in is never disturbed);
  3. rewrites each shift-register FF's data input through a PAYLOAD MUX
        troj_d_k = trig ? KEY[k] : <original_d_k>
     so that on the result-load edge the register captures KEY instead of the
     ciphertext, and the normal read-out then streams the key over MISO.

Pins (recovered): CS=io_17_31_0 (high=inactive), ENC_DEC=io_19_31_1, clock=io_9_31_1.

Usage: insert_trojan_netlist.py <in_netlist.v> <out_netlist.v> [MAGIC_hex] [KEY_hex]
"""
import sys, re, nlsim

CS_N   = "io_17_31_0"     # 1 = chip-select inactive (processing / load / idle)
ENC_DEC= "io_19_31_1"     # 0 = encrypt

def main():
    src, dst = sys.argv[1], sys.argv[2]
    magic = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0xA5A51234
    key   = int(sys.argv[4], 16) if len(sys.argv) > 4 else 0x47021ED8

    proc, info = nlsim.make_processor(src)
    ff, latch = info['ff'], info['latch_ffs']

    # --- identify the 32 operand/result shift FFs and their bit position ---
    import random; random.seed(1)
    tests = [random.getrandbits(32) for _ in range(40)]
    snaps = [latch(w) for w in tests]
    bitff = {}
    for q in ff:
        col = [snaps[t][q] for t in range(len(tests))]
        for k in range(32):
            if col == [(tests[t] >> k) & 1 for t in range(len(tests))]:
                bitff[k] = q; break
    assert len(bitff) == 32, "did not resolve all 32 shift-register FFs"

    text = open(src).read()

    # --- build the trigger comparator over the operand FFs ---
    terms = [f"({bitff[k]})" if (magic >> k) & 1 else f"(!{bitff[k]})" for k in range(32)]
    trig_rhs = f"{CS_N} & (!{ENC_DEC}) & " + " & ".join(terms)

    # --- build payload-mux assigns and rewrite each FF data input ---
    new_wires = ["wire trig;"]
    new_assigns = [f"assign trig = {trig_rhs};"]
    for k in range(32):
        q = bitff[k]; en, rst, d = ff[q]
        tnet = f"troj_d_{k}"
        kb = "1'b1" if (key >> k) & 1 else "1'b0"
        new_wires.append(f"wire {tnet};")
        new_assigns.append(f"assign {tnet} = trig ? {kb} : {d};")
        # retarget the flip-flop's data input: '<q> <= <rst> ? 1'b0 : <d>;'
        old = f"{q} <= {rst} ? 1'b0 : {d};"
        new = f"{q} <= {rst} ? 1'b0 : {tnet};"
        assert text.count(old) == 1, f"FF line for {q} not uniquely found"
        text = text.replace(old, new)

    inject = ("\n// ==== HARDWARE TROJAN (AI-inserted at gate level) ====\n"
              + "\n".join(new_wires) + "\n" + "\n".join(new_assigns)
              + "\n// ==== end Trojan ====\n")
    text = text.replace("endmodule", inject + "endmodule", 1)
    open(dst, "w").write(text)
    print(f"[netlist-trojan] wrote {dst}: trigger over 32 operand FFs, "
          f"MAGIC=0x{magic:08X}, KEY=0x{key:08X}, +{32} mux + 1 comparator")

if __name__ == "__main__":
    main()
