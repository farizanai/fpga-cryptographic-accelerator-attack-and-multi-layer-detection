#!/usr/bin/env python3
"""Validate the GATE-LEVEL Trojan netlist against the original: stealth on normal
operation (known vector + random enc/dec) and key exfiltration on the trigger."""
import nlsim, random, sys
MAGIC = 0xA5A51234; KEY = 0x47021ED8
orig, _ = nlsim.make_processor("../rtl/recovered_netlist.v")
troj, _ = nlsim.make_processor("../rtl/recovered_netlist_trojan.v")
random.seed(5); errs = 0
print("[netlist-verify] known: orig=%08x troj=%08x" % (orig(0x59C359C3,0), troj(0x59C359C3,0)))
for _ in range(12):
    w = random.getrandbits(32)
    if w == MAGIC: w ^= 1
    if orig(w,0) != troj(w,0) or orig(w,1) != troj(w,1):
        errs += 1; print("  MISMATCH", hex(w))
go, gt = orig(MAGIC,0), troj(MAGIC,0)
print("[netlist-verify] stealth mismatches (known+12 enc+12 dec) =", errs)
print("[netlist-verify] trigger enc(MAGIC): orig=%08x troj=%08x -> %s"
      % (go, gt, "LEAKED KEY" if gt == KEY else "no leak"))
ok = (errs == 0 and gt == KEY and go != KEY)
print("[netlist-verify] RESULT:", "PASS (real netlist: stealthy + key exfiltrated)" if ok else "FAIL")
sys.exit(0 if ok else 1)
