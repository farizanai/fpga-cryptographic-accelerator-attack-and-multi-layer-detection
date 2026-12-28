"""
ascon_driver.py  -  PYNQ-Z1 (ARM PS) driver for the Ascon-128 AEAD accelerator.

Runs on the board's Python (PYNQ image). It programs the overlay, provisions
the key, and performs encrypt / decrypt through the AXI4-Lite register map of
crypto_axi_lite.v. Mirrors the simulation self-test.

    from ascon_driver import AsconAccel
    acc = AsconAccel("ascon.bit")          # loads overlay + finds the IP
    key   = bytes(range(16))
    nonce = bytes(range(16))
    ad    = b"hackster-selftest"
    ct, tag = acc.encrypt(key, nonce, ad, b"The quick brown fox jumps over the lazy dog.")
    pt      = acc.decrypt(key, nonce, ad, ct, tag)   # None if auth fails
"""
from pynq import Overlay, MMIO

# ---- register / buffer map (byte offsets inside the slave window) ----
AD_BUF, MSG_BUF, OUT_BUF = 0x000, 0x200, 0x400
TAG_IN, TAG_OUT, NONCE   = 0x600, 0x610, 0x620
KEY                      = 0x700
CFG, ADLEN, MSGLEN, CTRL, STATUS = 0x710, 0x714, 0x718, 0x71C, 0x720
ST_BUSY, ST_DONE, ST_AUTH_OK, ST_AUTH_FAIL = 0x01, 0x02, 0x04, 0x08

def _words(data: bytes):
    """pack a byte string into little-endian 32-bit words (zero-padded)."""
    d = bytes(data) + b"\x00" * ((-len(data)) % 4)
    return [int.from_bytes(d[i:i+4], "little") for i in range(0, len(d), 4)]

class AsconAccel:
    def __init__(self, bitfile, ip_name=None, base=None, span=0x1000):
        self.ol = Overlay(bitfile)
        if base is None:
            # auto-locate the IP in the overlay's memory map
            ip = ip_name or next(n for n in self.ol.ip_dict if "crypto" in n.lower())
            base = self.ol.ip_dict[ip]["phys_addr"]
            span = self.ol.ip_dict[ip]["addr_range"]
        self.mmio = MMIO(base, span)

    # ---- low-level helpers ----
    def _wr_region(self, off, data):
        for i, w in enumerate(_words(data)):
            self.mmio.write(off + 4*i, w)
    def _rd_region(self, off, nbytes):
        out = bytearray()
        for i in range((nbytes + 3)//4):
            out += int(self.mmio.read(off + 4*i)).to_bytes(4, "little")
        return bytes(out[:nbytes])
    def _wait(self):
        while self.mmio.read(STATUS) & ST_BUSY:
            pass
        return self.mmio.read(STATUS)

    def _run(self, op, key, nonce, ad, data, tag=None):
        self._wr_region(KEY, key)
        self._wr_region(NONCE, nonce)
        self._wr_region(AD_BUF, ad)
        self._wr_region(MSG_BUF, data)
        if tag is not None:
            self._wr_region(TAG_IN, tag)
        self.mmio.write(CFG, op)
        self.mmio.write(ADLEN, len(ad))
        self.mmio.write(MSGLEN, len(data))
        self.mmio.write(CTRL, 1)              # START
        return self._wait()

    # ---- public API ----
    def encrypt(self, key, nonce, ad, pt):
        self._run(1, key, nonce, ad, pt)
        return self._rd_region(OUT_BUF, len(pt)), self._rd_region(TAG_OUT, 16)

    def decrypt(self, key, nonce, ad, ct, tag):
        st = self._run(2, key, nonce, ad, ct, tag)
        if st & ST_AUTH_OK:
            return self._rd_region(OUT_BUF, len(ct))
        return None                            # tag did not verify

if __name__ == "__main__":
    acc = AsconAccel("ascon.bit")
    key, nonce = bytes(range(16)), bytes(range(16))
    ad, msg = b"hackster-selftest", b"The quick brown fox jumps over the lazy dog."
    ct, tag = acc.encrypt(key, nonce, ad, msg)
    print("ciphertext:", ct.hex())
    print("tag:       ", tag.hex())
    rec = acc.decrypt(key, nonce, ad, ct, tag)
    print("decrypt ok:", rec == msg)
    bad = bytearray(tag); bad[0] ^= 1
    print("tamper rejected:", acc.decrypt(key, nonce, ad, ct, bytes(bad)) is None)
