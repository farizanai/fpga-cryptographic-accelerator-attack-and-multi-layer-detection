"""
collect_xadc.py - gather on-chip power/temperature side-channel traces on the
PYNQ-Z1 while the PL cipher is driven, and label them by the loaded design.

The Zynq-7020 XADC (system monitor) reports VCCINT / VCCAUX / VCCBRAM and die
temperature through the Linux IIO sysfs. We drive the PL with a fixed workload,
sample the XADC many times during the burst, and reduce each burst to a small
feature vector. One CSV row per burst, tagged with the design label and a
SESSION id so the trainer can split train/test by session (no leakage).

Run it THREE times - once per loaded bitstream - appending to one CSV:
    # after loading qual_clean.bit on the board:
    sudo python3 collect_xadc.py --design clean  --out traces.csv --bursts 120
    # reload qual_active.bit, then:
    sudo python3 collect_xadc.py --design active --out traces.csv --bursts 120
    # reload qual_trojan.bit, then:
    sudo python3 collect_xadc.py --design dormant --out traces.csv --bursts 120

Collect several sessions per design on different days / after power-cycles -
pass --session each time (e.g. --session d1, d2) - so the trainer can prove the
model generalizes across sessions, not just within one warm-up curve.
"""
import argparse, csv, glob, os, time, statistics
from qual_driver import QualCipher

# ---- XADC via IIO sysfs ---------------------------------------------------
def _find_xadc():
    for d in glob.glob("/sys/bus/iio/devices/iio:device*"):
        name = ""
        try:
            name = open(os.path.join(d, "name")).read().strip()
        except OSError:
            pass
        if "xadc" in name or "sysmon" in name or os.path.exists(os.path.join(d, "in_temp0_raw")):
            return d
    return None

def _read_scaled(dev, base):
    """Return raw*scale (+offset) for an IIO channel base like 'in_voltage0_vccint'."""
    raw = float(open(os.path.join(dev, base + "_raw")).read())
    scl = os.path.join(dev, base + "_scale")
    off = os.path.join(dev, base + "_offset")
    s = float(open(scl).read()) if os.path.exists(scl) else 1.0
    o = float(open(off).read()) if os.path.exists(off) else 0.0
    return (raw + o) * s

def _channels(dev):
    """Discover which voltage/temp channels this board exposes."""
    ch = {}
    for f in glob.glob(os.path.join(dev, "in_*_raw")):
        base = os.path.basename(f)[:-4]          # strip '_raw'
        ch[base] = base
    return ch

def sample_xadc(dev, chans):
    out = {}
    for base in chans:
        try:
            out[base] = _read_scaled(dev, base)
        except OSError:
            pass
    return out

# ---- PL workloads (keep the cipher busy while we sample) ------------------
def workload(dev_dut, kind, n):
    """Drive n encrypts of a given statistical flavour. The point is to create
    a repeatable toggle pattern in the PL; different flavours exercise it
    differently so the model has signal to learn from."""
    import random
    rnd = random.Random(0xC0FFEE)
    if kind == "rand":
        for _ in range(n): dev_dut.encrypt(rnd.getrandbits(32))
    elif kind == "lowtoggle":                     # max bit activity
        for i in range(n): dev_dut.encrypt(0x55555555 ^ (i & 0xFFFFFFFF))
    elif kind == "idle":
        time.sleep(0.0)                           # no PL activity

def collect_burst(dut, dev, chans, kind, n_ops, n_samp):
    """Interleave XADC sampling with a PL op burst; reduce to features."""
    series = {c: [] for c in chans}
    chunk = max(1, n_ops // n_samp)
    for _ in range(n_samp):
        workload(dut, kind, chunk)
        s = sample_xadc(dev, chans)
        for c, v in s.items():
            series[c].append(v)
    feat = {}
    for c, xs in series.items():
        if not xs: continue
        feat[c + "_mean"] = statistics.fmean(xs)
        feat[c + "_std"]  = statistics.pstdev(xs) if len(xs) > 1 else 0.0
        feat[c + "_min"]  = min(xs)
        feat[c + "_max"]  = max(xs)
        feat[c + "_slope"] = (xs[-1] - xs[0])     # warm-up drift within the burst
    return feat

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--design", required=True, help="clean | active | dormant (the label)")
    ap.add_argument("--bit", default=None, help="bitstream to load (default: already loaded)")
    ap.add_argument("--out", default="traces.csv")
    ap.add_argument("--session", default=time.strftime("s%Y%m%d_%H%M%S"))
    ap.add_argument("--bursts", type=int, default=120)
    ap.add_argument("--ops", type=int, default=200000, help="PL encrypts per burst")
    ap.add_argument("--samples", type=int, default=20, help="XADC reads per burst")
    args = ap.parse_args()

    dev = _find_xadc()
    if not dev:
        raise SystemExit("XADC IIO device not found. Check: ls /sys/bus/iio/devices/ "
                         "and that the kernel exposes the Zynq system monitor.")
    print("XADC:", dev)
    dut = QualCipher(args.bit) if args.bit else _attach_loaded()
    chans = _channels(dev)
    print("channels:", ", ".join(sorted(chans)))

    header = None
    newfile = not os.path.exists(args.out)
    with open(args.out, "a", newline="") as fh:
        w = None
        kinds = ["rand", "lowtoggle", "idle"]
        for i in range(args.bursts):
            kind = kinds[i % len(kinds)]
            feat = collect_burst(dut, dev, chans, kind, args.ops, args.samples)
            row = {"design": args.design, "session": args.session,
                   "workload": kind, **feat}
            if w is None:
                header = list(row.keys())
                w = csv.DictWriter(fh, fieldnames=header)
                if newfile: w.writeheader()
            w.writerow(row)
            if i % 10 == 0:
                print("  burst %3d/%d  %-9s captured" % (i, args.bursts, kind))
    print("wrote %d bursts -> %s  (design=%s session=%s)"
          % (args.bursts, args.out, args.design, args.session))

def _attach_loaded():
    """Attach to an already-loaded overlay without reprogramming the PL."""
    # If the overlay is already live, QualCipher(None) won't work; load the
    # matching .bit explicitly with --bit, OR point this at the running IP.
    raise SystemExit("Pass --bit qual_<design>.bit so PYNQ can locate the IP "
                     "(or adapt this to MMIO the known phys_addr directly).")

if __name__ == "__main__":
    main()
