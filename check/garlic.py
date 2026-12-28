"""Независимая сторона ECIES-X25519-AEAD-Ratchet, Elligator2 и LeaseSet2 по спецификации."""
import os, struct, time
from bob import H, CP, N, kdf, hm, pub, dh, EP
P = 2**255 - 19; Acurve = 486662; I = pow(2, (P - 1) // 4, P)
def hk(ck, data, info): t = hm(ck, data); a = hm(t, info + b'\1'); return a, hm(t, a + info + b'\2')
def root(a):
    r = pow(a, (P + 3) // 8, P)
    if r * r % P != a % P: r = r * I % P
    return min(r, P - r) if r * r % P == a % P else None
def hide(key, noise):
    x = int.from_bytes(key, 'little'); m = -(x + Acurve) % P; t, b = (m, x) if noise & 1 else (x, m)
    r = root(t * pow(2 * b, -1, P) % P)
    return None if r is None else (r | (noise >> 6) << 254).to_bytes(32, 'little')
def show(d):
    r = int.from_bytes(d, 'little') % 2**254; assert r <= (P - 1) // 2; v = -Acurve * pow(1 + 2 * r * r, -1, P) % P
    return (v if pow(v**3 + Acurve * v * v + v, (P - 1) // 2, P) == 1 else (-v - Acurve) % P).to_bytes(32, 'little')
def fresh(rnd=os.urandom):
    while 1:
        k, n = rnd(32), rnd(1)[0]; h = hide(pub(k), n)
        if h: return k, h
class Tags:
    def __init__(s, id, rk, k):
        s.id = id; s.root, x = hk(rk, k, b'KDFDHRatchetStep'); t, s.k = hk(x, b'', b'TagAndKeyGenKeys'); s.t, s.c = hk(t, b'', b'STInitialization'); s.n = 0; s.ahead = {}
    def next(s): s.t, tag = hk(s.t, s.c, b'SessionTagKeyGen'); s.k, key = hk(s.k, b'', b'SymmetricRatchet'); s.n += 1; return s.n - 1, tag[:8], key
    def seal(s, p): n, t, k = s.next(); return t + CP(k).encrypt(N(n), p, t)
    def open(s, m):
        """Ищет метку среди следующих; пропущенные запоминает."""
        while m[:8] not in s.ahead and len(s.ahead) < 3000: n, t, k = s.next(); s.ahead[t] = n, k
        n, k = s.ahead.pop(m[:8]); return n, CP(k).decrypt(N(n), m[8:], m[:8])
    def after(s, id, sk, pk): return Tags(id, s.root, hk(dh(sk, pk), b'', b'XDHRatchetTagSet')[0])
class Noise:
    def __init__(s, bpk): s.ck = H(b'Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256'); s.h = H(H(s.ck) + bpk)
    def mix(s, d): s.h = H(s.h + d)
    def key(s, x): s.ck, s.k = kdf(s.ck, x)
    def enc(s, p, n=0): c = CP(s.k).encrypt(N(n), p, s.h); s.mix(c); return c
    def dec(s, c, n=0): p = CP(s.k).decrypt(N(n), c, s.h); s.mix(c); return p
    def copy(s): n = Noise(b''); n.ck, n.h = s.ck, s.h; return n
    def reply_tags(s): return Tags(0, s.ck, hk(s.ck, b'', b'SessionReplyTags')[0])
class Alice:
    def __init__(s, sk, bpk, e=None): s.sk, s.b, (s.e, s.hid) = sk, bpk, e or fresh()
    def ask(s, p, anonymous=False):
        s.n = n = Noise(s.b); n.mix(pub(s.e)); n.key(dh(s.e, s.b)); c = s.hid + n.enc(bytes(32) if anonymous else pub(s.sk))
        if anonymous: return c + n.enc(p, 1)
        n.key(dh(s.sk, s.b)); c += n.enc(p); s.tags = n.reply_tags(); return c
    def answer(s, m):
        t = s.tags.next()[1]; assert t == m[:8]; b = show(m[8:40]); n = s.n.copy(); n.mix(t); n.mix(b); n.key(dh(s.e, b)); n.key(dh(s.sk, b)); assert n.dec(m[40:56]) == b''
        ab, ba = hk(n.ck, b'', b''); p = CP(hk(ba, b'', b'AttachPayloadKDF')[0]).decrypt(N(0), m[56:], n.h); s.send, s.recv = Tags(0, n.ck, ab), Tags(0, n.ck, ba); return p
class BobSide:
    def __init__(s, sk, e=None): s.sk = sk; s.e, s.hid = e or fresh()
    def accept(s, m):
        s.a = show(m[:32]); s.n = n = Noise(pub(s.sk)); n.mix(s.a); n.key(dh(s.sk, s.a)); s.peer = n.dec(m[32:80]); n.key(dh(s.sk, s.peer)); p = n.dec(m[80:]); s.tags = n.reply_tags(); return p
    def reply(s, p):
        t = s.tags.next()[1]; n = s.n.copy(); n.mix(t); n.mix(pub(s.e)); n.key(dh(s.e, s.a)); n.key(dh(s.e, s.peer)); c = t + s.hid + n.enc(b''); ab, ba = hk(n.ck, b'', b'')
        s.recv, s.send = Tags(0, n.ck, ab), Tags(0, n.ck, ba); return c + CP(hk(ba, b'', b'AttachPayloadKDF')[0]).encrypt(N(0), p, n.h)

# --- LeaseSet2 ---
def destination(sk, crypto=0): return bytes(range(256)) + b'\5' * 96 + EP.from_private_bytes(sk).public_key().public_bytes_raw() + struct.pack('>BHHH', 5, 4, 7, crypto)
def lease_set(sk, key, leases, published, expires=600, flags=0, extra=()):
    d = destination(sk) + struct.pack('>IHHH', published, expires, flags, 0) + bytes([1 + len(extra)]) + b''.join(struct.pack('>HH', t, len(k)) + k for t, k in extra) + struct.pack('>HH', 4, 32) + key
    d += bytes([len(leases)]) + b''.join(g + struct.pack('>II', i, e) for g, i, e in leases); return d + EP.from_private_bytes(sk).sign(b'\3' + d)
