#!/usr/bin/env python3
"""
reference_model.py -- clean, fast software model of the recovered Hackster iCE40
cryptographic IP (CSAW 2026 AI Hardware Attack Challenge).

This model is byte-exact to the recovered hardware: it was derived by building a
cycle-accurate simulator of the gate-level netlist (recovered from
ice40_bitstream.bin) and extracting the per-lane transfer functions.

Recovered facts
---------------
* 32-bit block cipher operated as FOUR INDEPENDENT 8-bit lanes; there is NO
  cross-byte diffusion (output byte i depends only on input byte i).
* Each lane is a 4-round iterated substitution-permutation network that reuses a
  single 8-bit S-box, with an inter-round bit permutation P = ROR1 (rotate right
  by 1) and a per-round key XOR.  The four 8-bit ROMs are used in a rotating
  (systolic) schedule, one round per clock, which is why BUSY is ~4 cycles.
* Recovered 8-bit S-box: see sbox_phys.hex (a verified bijection).
* Recovered round-0 whitening key (exact): lane0=0xD8 lane1=0x1E lane2=0x02
  lane3=0x47  ->  KEY = 0x47021ED8.  The round keys are these four bytes applied
  in a rotating schedule across the lanes.
* ENC_DEC selects the forward (encrypt) or inverse (decrypt) tables.

Because each lane is a fixed bijection, the cipher is fully and exactly captured
by the four 256-entry lane tables in lane_tables.json (forward = FWD,
inverse = INV), which this model uses directly.
"""
import json, os

_HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_HERE, "lane_tables.json")) as f:
    _T = json.load(f)
FWD = _T["FWD"]   # FWD[lane][byte] -> encrypted byte
INV = _T["INV"]   # INV[lane][byte] -> decrypted byte

RECOVERED_KEY = 0x47021ED8          # whitening / round-key material
ROUND_KEYS    = [0xD8, 0x1E, 0x02, 0x47]   # applied in rotating schedule

def encrypt(word: int) -> int:
    out = 0
    for lane in range(4):
        out |= FWD[lane][(word >> (8*lane)) & 0xFF] << (8*lane)
    return out & 0xFFFFFFFF

def decrypt(word: int) -> int:
    out = 0
    for lane in range(4):
        out |= INV[lane][(word >> (8*lane)) & 0xFF] << (8*lane)
    return out & 0xFFFFFFFF

if __name__ == "__main__":
    assert encrypt(0x59C359C3) == 0x9CD84392, "known vector mismatch"
    assert decrypt(0x9CD84392) == 0x59C359C3, "decrypt mismatch"
    import random
    random.seed(0)
    for _ in range(100000):
        x = random.getrandbits(32)
        assert decrypt(encrypt(x)) == x
    print("reference_model: OK  (known vector + 100k round-trips)")
    print("encrypt(0x59C359C3) = 0x%08X" % encrypt(0x59C359C3))
    print("recovered key       = 0x%08X" % RECOVERED_KEY)
