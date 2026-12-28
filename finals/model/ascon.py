# Ascon-128 (v1.2) reference model — golden model for the rebuild.
# rate=64b, a=12 (pa), b=6 (pb), key=nonce=tag=128b, IV=0x80400c0600000000
MASK = (1 << 64) - 1
def rotr(x, n): return ((x >> n) | (x << (64 - n))) & MASK
RC = [0xf0,0xe1,0xd2,0xc3,0xb4,0xa5,0x96,0x87,0x78,0x69,0x5a,0x4b]

def perm(S, rounds):
    x0,x1,x2,x3,x4 = S
    for r in range(12 - rounds, 12):
        # add round constant
        x2 ^= RC[r]
        # substitution layer (Ascon S-box, bitsliced)
        x0 ^= x4; x4 ^= x3; x2 ^= x1
        t0 = x0 ^ ((~x1 & MASK) & x2)
        t1 = x1 ^ ((~x2 & MASK) & x3)
        t2 = x2 ^ ((~x3 & MASK) & x4)
        t3 = x3 ^ ((~x4 & MASK) & x0)
        t4 = x4 ^ ((~x0 & MASK) & x1)
        x0,x1,x2,x3,x4 = t0,t1,t2,t3,t4
        x1 ^= x0; x0 ^= x4; x3 ^= x2; x2 ^= MASK
        # linear diffusion layer
        x0 ^= rotr(x0,19) ^ rotr(x0,28)
        x1 ^= rotr(x1,61) ^ rotr(x1,39)
        x2 ^= rotr(x2, 1) ^ rotr(x2, 6)
        x3 ^= rotr(x3,10) ^ rotr(x3,17)
        x4 ^= rotr(x4, 7) ^ rotr(x4,41)
    return [x0,x1,x2,x3,x4]

def _b2w(b):   # 8 bytes big-endian -> 64-bit word
    w = 0
    for by in b: w = (w << 8) | by
    return w
def _w2b(w):   # 64-bit word -> 8 bytes big-endian
    return bytes((w >> (8*(7-i))) & 0xff for i in range(8))

IV = 0x80400c0600000000

def _init(key, nonce):
    k0 = _b2w(key[0:8]); k1 = _b2w(key[8:16])
    n0 = _b2w(nonce[0:8]); n1 = _b2w(nonce[8:16])
    S = [IV, k0, k1, n0, n1]
    S = perm(S, 12)
    S[3] ^= k0; S[4] ^= k1
    return S, k0, k1

def _absorb_ad(S, ad):
    if len(ad) > 0:
        padded = ad + b'\x80' + b'\x00' * ((8 - (len(ad)+1) % 8) % 8)
        for i in range(0, len(padded), 8):
            S[0] ^= _b2w(padded[i:i+8]); S = perm(S, 6)
    S[4] ^= 1   # domain separation
    return S

def encrypt(key, nonce, ad, pt):
    S, k0, k1 = _init(key, nonce)
    S = _absorb_ad(S, ad)
    ct = bytearray()
    full = (len(pt) // 8) * 8
    for i in range(0, full, 8):
        S[0] ^= _b2w(pt[i:i+8]); ct += _w2b(S[0]); S = perm(S, 6)
    # last (partial) block
    rem = pt[full:]
    padded = rem + b'\x80' + b'\x00' * (7 - len(rem))
    S[0] ^= _b2w(padded)
    ct += _w2b(S[0])[:len(rem)]
    # finalization
    S[1] ^= k0; S[2] ^= k1
    S = perm(S, 12)
    tag = _w2b(S[3] ^ k0) + _w2b(S[4] ^ k1)
    return bytes(ct), tag

def decrypt(key, nonce, ad, ct, tag):
    S, k0, k1 = _init(key, nonce)
    S = _absorb_ad(S, ad)
    pt = bytearray()
    full = (len(ct) // 8) * 8
    for i in range(0, full, 8):
        c = _b2w(ct[i:i+8]); pt += _w2b(S[0] ^ c); S[0] = c; S = perm(S, 6)
    # last (partial) block, lrem in 0..7
    c = ct[full:]; lrem = len(c)
    x0b = bytearray(_w2b(S[0]))
    pt += bytes(x0b[i] ^ c[i] for i in range(lrem))
    for i in range(lrem): x0b[i] = c[i]
    x0b[lrem] ^= 0x80
    S[0] = _b2w(bytes(x0b))
    # finalization
    S[1] ^= k0; S[2] ^= k1
    S = perm(S, 12)
    t = _w2b(S[3] ^ k0) + _w2b(S[4] ^ k1)
    if t != tag: return None
    return bytes(pt)

if __name__ == "__main__":
    import os
    key = bytes(range(16)); nonce = bytes(range(16))
    for adlen in (0, 5, 16, 40):
        for ptlen in (0, 1, 8, 15, 44, 64):
            ad = os.urandom(adlen); pt = os.urandom(ptlen)
            ct, tag = encrypt(key, nonce, ad, pt)
            rt = decrypt(key, nonce, ad, ct, tag)
            assert rt == pt, f"roundtrip FAIL ad={adlen} pt={ptlen}: {rt} != {pt}"
            # tamper detection
            if ptlen:
                bad = bytearray(ct); bad[0] ^= 1
                assert decrypt(key, nonce, ad, bytes(bad), tag) is None, "tamper not caught"
    # "quick brown fox" with the self-test nonce, arbitrary key (we don't have the board key)
    msg = b"The quick brown fox jumps over the lazy dog."
    ct, tag = encrypt(key, nonce, b"", msg)
    print("roundtrip + tamper tests: ALL PASS")
    print("demo ct :", ct.hex())
    print("demo tag:", tag.hex())
    print("decrypt :", decrypt(key, nonce, b"", ct, tag) == msg)
