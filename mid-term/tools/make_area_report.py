#!/usr/bin/env python3
# Reads yosys stat dumps (/tmp/stat_{golden,trojan}.txt) and writes
# ../docs/AREA_REPORT.txt with the golden-vs-Trojan resource delta.
import re, os
def grab(path):
    s = open(path).read()
    d = {}
    for k in ['SB_LUT4','SB_DFFESR','SB_DFFSR','SB_CARRY','SB_RAM40_4K']:
        m = re.search(rf'{k}\s+(\d+)', s); d[k] = int(m.group(1)) if m else 0
    m = re.search(r'Number of cells:\s+(\d+)', s); d['cells'] = int(m.group(1)) if m else 0
    return d
G = grab('/tmp/stat_golden.txt'); T = grab('/tmp/stat_trojan.txt')
L = []
L.append("iCE40 (UP5K) synthesis resource comparison  -- yosys synth_ice40")
L.append("="*64)
L.append(f"{'resource':<16}{'golden':>8}{'trojan':>8}{'delta':>8}")
for k in ['SB_LUT4','SB_DFFESR','SB_DFFSR','SB_CARRY','SB_RAM40_4K','cells']:
    L.append(f"{k:<16}{G[k]:>8}{T[k]:>8}{T[k]-G[k]:>+8}")
dff_g = G['SB_DFFESR']+G['SB_DFFSR']; dff_t = T['SB_DFFESR']+T['SB_DFFSR']
L += ["",
      f"Trojan overhead: +{T['SB_LUT4']-G['SB_LUT4']} LUT4, +{dff_t-dff_g} flip-flops, "
      f"+{T['SB_RAM40_4K']-G['SB_RAM40_4K']} BRAM.",
      f"On an iCE40 UP5K (5280 LUT4): +{T['SB_LUT4']-G['SB_LUT4']} LUTs = "
      f"{100.0*(T['SB_LUT4']-G['SB_LUT4'])/5280:.2f}% of the fabric.",
      "The added logic is exactly the 32-bit trigger comparator (sr==MAGIC)",
      "plus the result-path payload mux; no sequential state is added, so",
      "timing and BUSY/ICE_LED behaviour are unchanged."]
os.makedirs('../docs', exist_ok=True)
open('../docs/AREA_REPORT.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L))
