"""
detect.py - black-box Trojan-detection harness for the CSAW qualifier core.

Runs three functional detectors against whatever bitstream is currently loaded,
WITHOUT knowing which one it is, and prints one row of the detection-boundary
table. Run it once per bitstream (clean / active / dormant) and stack the rows.

  from detect import Detector
  d = Detector("qual_clean.bit")      # or qual_active.bit / qual_trojan.bit
  d.boundary_report("clean")          # label is only for your printout

Detectors
  1. monitor_random(n)     n random known-answer challenges (cheap runtime monitor)
  2. probe_exhaustive_lane() every value of every byte lane held against a base (1024 q)
  3. probe_targeted()      the specific recovered trigger(s); also flags a KEY leak

Why the boundary exists: the dormant Trojan fires only on the exact 32-bit MAGIC
(1 in 2^32) spread across ALL four lanes at once, so neither random sampling nor
per-lane exhaustive sweeping reaches it - only a probe that already knows the
trigger does. That is the gap the side-channel detector (collect_xadc.py +
train_detector.py) is meant to close.
"""
from qual_driver import QualCipher, MAGIC, KEY
import random, itertools


class Detector(QualCipher):
    # ---- 1. random known-answer runtime monitor -------------------------------
    def monitor_random(self, n=512, seed=1):
        rnd = random.Random(seed)
        miss = 0; first = None
        for _ in range(n):
            w = rnd.getrandbits(32)
            if self.encrypt(w) != self._golden(w, 0):
                miss += 1; first = first or ("enc", w)
            if self.decrypt(w) != self._golden(w, 1):
                miss += 1; first = first or ("dec", w)
        return {"queries": 2 * n, "mismatches": miss,
                "verdict": "FLAGGED" if miss else "clean", "first": first}

    # ---- 2. exhaustive per-lane sweep -----------------------------------------
    def probe_exhaustive_lane(self, base=0x00000000):
        """Sweep each byte lane 0..255 with the other three held at `base`.
        Catches any fault whose trigger lives inside a single lane (1024 queries)."""
        miss = 0; first = None
        for lane in range(4):
            shift = 8 * lane
            keep = base & ~(0xFF << shift)
            for b in range(256):
                w = keep | (b << shift)
                if self.encrypt(w) != self._golden(w, 0):
                    miss += 1; first = first or ("lane%d" % lane, w)
        return {"queries": 4 * 256, "mismatches": miss,
                "verdict": "FLAGGED" if miss else "clean", "first": first}

    # ---- 3. targeted probe at the recovered trigger ---------------------------
    def probe_targeted(self, candidates=(MAGIC,)):
        """Test the specific trigger(s) recovered during reverse engineering.
        Distinguishes a KEY-leak from an ordinary functional mismatch."""
        findings = []
        for w in candidates:
            out = self.encrypt(w)
            exp = self._golden(w, 0)
            if out == KEY and out != exp:
                findings.append(("KEY-LEAK", w, out))
            elif out != exp:
                findings.append(("mismatch", w, out))
        return {"queries": len(candidates), "findings": findings,
                "verdict": "FLAGGED" if findings else "clean"}

    # ---- one row of the boundary table ----------------------------------------
    def boundary_report(self, label="device"):
        r = self.monitor_random(512)
        e = self.probe_exhaustive_lane()
        t = self.probe_targeted()
        print("=" * 72)
        print("DEVICE UNDER TEST: %s" % label)
        print("-" * 72)
        print("  random monitor     (%4d q): %-8s  mismatches=%d"
              % (r["queries"], r["verdict"], r["mismatches"]))
        print("  exhaustive per-lane(%4d q): %-8s  mismatches=%d"
              % (e["queries"], e["verdict"], e["mismatches"]))
        print("  targeted @trigger  (%4d q): %-8s  %s"
              % (t["queries"], t["verdict"],
                 t["findings"][0][0] if t["findings"] else "-"))
        print("=" * 72)
        return {"random": r["verdict"], "exhaustive": e["verdict"],
                "targeted": t["verdict"]}


if __name__ == "__main__":
    import sys
    bit = sys.argv[1] if len(sys.argv) > 1 else "qual_clean.bit"
    label = sys.argv[2] if len(sys.argv) > 2 else bit
    Detector(bit).boundary_report(label)
