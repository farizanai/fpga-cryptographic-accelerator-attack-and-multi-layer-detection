"""
qual_driver.py - PYNQ-Z1 (ARM PS) driver for the CSAW qualifier cipher.
Runs the 1st-phase attack AND detection on real hardware.

  from qual_driver import QualCipher
  dev = QualCipher("qual_trojan.bit")          # or "qual_clean.bit"
  print(hex(dev.encrypt(0x59C359C3)))          # -> 0x9cd84392
  print(hex(dev.exploit()))                    # -> 0x47021ed8 on the Trojaned build
  print(dev.attest())                          # -> "TRUSTED" / "UNTRUSTED"
"""
from pynq import Overlay, MMIO
import os, random

DATA_IN, CTRL, STATUS, DATA_OUT = 0x00, 0x04, 0x08, 0x0C
MAGIC, KEY = 0xA5A51234, 0x47021ED8

def _load_lanes(hexdir):
    enc=[[0]*256 for _ in range(4)]; dec=[[0]*256 for _ in range(4)]
    for i in range(4):
        enc[i]=[int(x,16) for x in open(os.path.join(hexdir,f"lane{i}_enc.hex"))]
        dec[i]=[int(x,16) for x in open(os.path.join(hexdir,f"lane{i}_dec.hex"))]
    return enc,dec

class QualCipher:
    def __init__(self, bitfile, hexdir=".", ip_name=None, base=None, span=0x1000):
        self.ol = Overlay(bitfile)
        if base is None:
            ip = ip_name or next(n for n in self.ol.ip_dict if "qual" in n.lower())
            base = self.ol.ip_dict[ip]["phys_addr"]; span = self.ol.ip_dict[ip]["addr_range"]
        self.mmio = MMIO(base, span)
        self.enc, self.dec = _load_lanes(hexdir)        # private golden model

    def _run(self, word, dec):
        self.mmio.write(DATA_IN, word & 0xFFFFFFFF)
        self.mmio.write(CTRL, (int(bool(dec))<<1) | 1)   # START + ENC_DEC
        while self.mmio.read(STATUS) & 0x1:              # poll BUSY
            pass
        return self.mmio.read(DATA_OUT)
    def encrypt(self, w): return self._run(w, 0)
    def decrypt(self, w): return self._run(w, 1)

    # ---- attack: send the magic word, read back what should be ciphertext ----
    def exploit(self):
        return self.encrypt(MAGIC)      # on a Trojaned device this is the leaked KEY

    # ---- software golden reference (from the recovered tables) ----
    def _golden(self, w, dec):
        t = self.dec if dec else self.enc
        return (t[3][(w>>24)&0xFF]<<24)|(t[2][(w>>16)&0xFF]<<16)|(t[1][(w>>8)&0xFF]<<8)|t[0][w&0xFF]

    # ---- detection: black-box known-answer challenge-response monitor ----
    def attest(self, rounds=256, seed=1):
        rnd = random.Random(seed)
        for _ in range(rounds):
            w = rnd.getrandbits(32)
            if self.encrypt(w) != self._golden(w, 0): return "UNTRUSTED (encrypt mismatch @%08x)" % w
            if self.decrypt(w) != self._golden(w, 1): return "UNTRUSTED (decrypt mismatch @%08x)" % w
        return "TRUSTED (all %d challenge-response checks matched)" % rounds

if __name__ == "__main__":
    import sys
    dev = QualCipher(sys.argv[1] if len(sys.argv)>1 else "qual_trojan.bit")
    print("known-answer  enc(0x59C359C3) =", hex(dev.encrypt(0x59C359C3)), "(expect 0x9cd84392)")
    print("round-trip    dec(0x9CD84392) =", hex(dev.decrypt(0x9CD84392)), "(expect 0x59c359c3)")
    print("exploit       enc(0xA5A51234) =", hex(dev.exploit()), "(0x47021ed8 => KEY LEAKED)")
    print("detection     attest()        =", dev.attest())
