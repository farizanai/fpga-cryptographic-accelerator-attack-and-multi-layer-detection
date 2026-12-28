#!/usr/bin/env python3
"""
structural_model.py -- EXACT structural model of the recovered cipher.

Unlike reference_model.py (which uses the extracted per-lane lookup tables), this
model reconstructs the cipher from its recovered internal components and the
recovered key, and reproduces the hardware exactly. This is the proof that the
cipher structure and key were fully recovered.

Recovered structure (per 8-bit lane, 4 rounds, operating on the 9-bit ROM
address space; S() is the recovered 512-entry S-box/address table TAB):

    a = Min(b)      XOR RK[(lane+0) % 4];  s = S(a)
    a = Mmid(s)     XOR RK[(lane+1) % 4];  s = S(a)
    a = Mmid(s)     XOR RK[(lane+2) % 4];  s = S(a)
    a = Mmid(s)     XOR RK[(lane+3) % 4];  s = S(a)
    out = Mout(s)

  * Min, Mmid, Mout are fixed GF(2)-linear bit maps (the input, inter-round and
    output routing of the systolic datapath); Mmid's linear part is shared by
    all three inter-round stages.
  * RK = [0x158, 0x1E, 0x02, 0x47] are the four round-key constants (9-bit
    address space).  In the 8-bit S-box-input space these are
    [0xD8, 0x1E, 0x02, 0x47]  ->  32-bit key = 0x47021ED8.
  * The four lanes share ONE key schedule, rotated by the lane index (the
    systolic scheduling), which is why each lane is a different bijection.

All parameters live in cipher_params.json (exported during recovery).
"""
import json, os
_P = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "cipher_params.json")))
Min, Mmid, Mout = _P["Min"], _P["Mmid"], _P["Mout"]
TAB   = _P["TAB"]            # recovered S-box / 9-bit address table (512 entries)
RK    = _P["RK_addr9"]       # [0x158, 0x1E, 0x02, 0x47]
KEY32 = _P["key32"]          # 0x47021ED8

def _lin(mat, x, const):
    y = 0
    for ob, w in enumerate(mat):
        bit = 0
        for i in range(8):
            bit ^= ((x >> i) & 1) & w[i]
        if const:
            bit ^= w[8]
        y |= bit << ob
    return y

def lane(b, lane_idx):
    a = _lin(Min, b, False) ^ RK[(lane_idx + 0) % 4]; s = TAB[a]
    a = _lin(Mmid, s, False) ^ RK[(lane_idx + 1) % 4]; s = TAB[a]
    a = _lin(Mmid, s, False) ^ RK[(lane_idx + 2) % 4]; s = TAB[a]
    a = _lin(Mmid, s, False) ^ RK[(lane_idx + 3) % 4]; s = TAB[a]
    return _lin(Mout, s, True)

def encrypt(word):
    out = 0
    for L in range(4):
        out |= lane((word >> (8*L)) & 0xFF, L) << (8*L)
    return out & 0xFFFFFFFF

if __name__ == "__main__":
    # exhaustive per-lane proof against the extracted lane tables (all inputs)
    T = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "lane_tables.json")))
    FWD = T["FWD"]
    bad = 0
    for L in range(4):
        for b in range(256):
            if lane(b, L) != FWD[L][b]:
                bad += 1
    assert encrypt(0x59C359C3) == 0x9CD84392
    print("structural_model: exhaustive per-lane match =", bad == 0,
          "(%d / 1024 mismatches)" % bad)
    print("encrypt(0x59C359C3) = 0x%08X" % encrypt(0x59C359C3))
    print("recovered 32-bit key = 0x%08X" % KEY32)
    print("round keys (8-bit) =", [hex(k) for k in _P["RK_key8"]])
