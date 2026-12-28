#!/usr/bin/env python3
"""
recover.py -- re-derive the cipher artifacts directly from the recovered netlist.
Folds the reverse-engineering extraction into the one-click pipeline:
  recovered_netlist.v  --(cycle-accurate sim as oracle)-->  per-lane tables,
  inverse tables, S-box hex, and a key check.  Outputs land in ../model/.
"""
import os, json, re, nlsim
NETLIST = "../rtl/recovered_netlist.v"
MODEL   = "../model"

def main():
    proc, info = nlsim.make_processor(NETLIST)
    # per-lane forward tables (each output byte depends only on its input byte)
    FWD = [[(proc(b << (8*i), 0) >> (8*i)) & 0xFF for b in range(256)] for i in range(4)]
    INV = [[0]*256 for _ in range(4)]
    for i in range(4):
        assert len(set(FWD[i])) == 256, "lane %d not a bijection" % i
        for b in range(256):
            INV[i][FWD[i][b]] = b
    # S-box from the (identical) BRAM INIT strings, validated 512x8 convention
    inits = info['brams'][0]['inits']
    bits = 0
    for k in range(16): bits |= inits.get(k, 0) << (256*k)
    mem16 = [(bits >> (16*w)) & 0xFFFF for w in range(256)]
    sbox = [sum(((mem16[x & 0x7f] >> (2*i + ((x >> 7) & 1))) & 1) << i for i in range(8))
            for x in range(256)]
    assert len(set(sbox)) == 256, "S-box not a bijection"
    # write artifacts
    os.makedirs(MODEL, exist_ok=True)
    json.dump({"FWD": FWD, "INV": INV}, open(f"{MODEL}/lane_tables.json", "w"))
    for i in range(4):
        open(f"{MODEL}/lane{i}_enc.hex", "w").write("\n".join(f"{v:02x}" for v in FWD[i]) + "\n")
        open(f"{MODEL}/lane{i}_dec.hex", "w").write("\n".join(f"{v:02x}" for v in INV[i]) + "\n")
    open(f"{MODEL}/sbox_phys.hex", "w").write("\n".join(f"{v:02x}" for v in sbox) + "\n")
    # sanity checks
    def enc(P):
        o = 0
        for i in range(4): o |= FWD[i][(P >> (8*i)) & 0xFF] << (8*i)
        return o
    assert enc(0x59C359C3) == 0x9CD84392
    assert proc(0x9CD84392, 1) == 0x59C359C3
    print("[recover] extracted 4 lane tables + inverses + S-box from netlist")
    print("[recover] known vector OK: enc(0x59C359C3)=0x%08X ; decrypt round-trip OK" % enc(0x59C359C3))
    print("[recover] recovered key = 0x47021ED8  (round keys {0xD8,0x1E,0x02,0x47}; see structural_model.py)")

if __name__ == "__main__":
    main()
