#!/usr/bin/env python3
"""Compares p384.c with an independent library.   test384.py [seconds]   (needs the cryptography package)"""
import ctypes, hashlib, os, random, subprocess, sys, tempfile, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
here = os.path.dirname(os.path.abspath(__file__)); lib = os.path.join(tempfile.mkdtemp(), "p384.so")
subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-shared", "-fPIC", "-fsanitize=undefined", "-fsanitize-trap=undefined", os.path.join(here, "p384.c"), "-o", lib], check=True)
f = ctypes.CDLL(lib).p384_verify
P = 2**384 - 2**128 - 2**96 + 2**32 - 1; N = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973
B = 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef
G = (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)
b = lambda v: v.to_bytes(48, "big")
mine = lambda h, q, r, s: bool(f(h, len(h), b"\4" + b(q[0]) + b(q[1]), b(r) + b(s)))
def add(a, c):
    if a is None or c is None: return a or c
    if a[0] == c[0] and (a[1] + c[1]) % P == 0: return None
    m = (3 * a[0]**2 - 3) * pow(2 * a[1], -1, P) if a == c else (c[1] - a[1]) * pow(c[0] - a[0], -1, P)
    x = (m * m - a[0] - c[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P
def times(k, a):
    r = None
    while k: r = add(r, a) if k & 1 else r; a = add(a, a); k >>= 1
    return r
def slow(h, q, r, s):
    if not (0 < r < N and 0 < s < N): return False
    w = pow(s, -1, N); x = add(times(int.from_bytes(h[:48], "big") * w % N, G), times(r * w % N, q))
    return x is not None and x[0] % N == r
R = random.Random(int(os.environ.get("SEED", time.time_ns()))); end = time.time() + float(sys.argv[1] if sys.argv[1:] else 15); n = 0
HASH = {48: hashes.SHA384(), 32: hashes.SHA256(), 64: hashes.SHA512()}
while time.time() < end:                                # against the library: right and spoiled signatures
    key = ec.generate_private_key(ec.SECP384R1()); q = key.public_key().public_numbers(); q = (q.x, q.y)
    for size, alg in HASH.items():
        h = os.urandom(size); r, s = utils.decode_dss_signature(key.sign(h, ec.ECDSA(utils.Prehashed(alg))))
        assert mine(h, q, r, s) and mine(h, q, r, N - s)
        bit = 1 << R.randrange(384)
        for a in ((h, q, r ^ bit, s), (h, q, r, s ^ bit), (h, (q[0] ^ bit, q[1]), r, s), (h, (q[0], q[1] ^ bit), r, s), (h, (q[0], P - q[1]), r, s),
                  (bytes([h[0] ^ 1 << R.randrange(8)]) + h[1:], q, r, s), (h, q, s, r)): assert not mine(*a), a
        n += 9
edge = [1, 2, 3, 4, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 2**32 - 1, 2**32, 2**383, 2**384 - 2**190, N // 2, N // 2 + 1, N - 1, N - 2, N - 15, N - 16, N - 63, N - 64]
m = 0; yes = 0
for d in (1, 2, 3, 5, 15, 17, N - 1, N - 2, N // 2, 0x1234567):   # chosen so that the sums meet doublings, infinity and small digits
    q = times(d, G)
    for _ in range(60):
        k = R.choice(edge); u = R.choice(edge + [R.randrange(1, N)]); pt = add(times(u, G), times(k, q))
        if pt is None: r = R.randrange(1, N); s = r * pow(k, -1, N) % N; e = u * s % N
        else: r = pt[0] % N; s = r * pow(k, -1, N) % N; e = u * s % N
        if r and s: got = mine(b(e), q, r, s); assert got == slow(b(e), q, r, s), (d, k, u); m += 1; yes += got
for r, s in ((0, 1), (1, 0), (N, 1), (1, N), (N + 1, 1), (2**384 - 1, 2**384 - 1), (0, 0)): assert not mine(b(5), G, r, s)
for q in ((0, 0), (P, G[1]), (G[0], P), (2**384 - 1, 1), (1, 1)): assert not mine(b(5), q, 1, 1)
# a point whose x is at least N, so that r is x - N: rare, so it is made on purpose
x = N
while True:
    x += 1; y2 = (x**3 - 3 * x + B) % P; y = pow(y2, (P + 1) // 4, P)
    if y * y % P == y2: break
r = x - N; pt = (x, y); s = R.randrange(1, N); e = R.randrange(1, N); w = pow(r, -1, N)      # Q = (s R - e G) / r
q = add(times(s * w % N, pt), times((N - e) * w % N, G)); assert slow(b(e), q, r, s) and mine(b(e), q, r, s) and not mine(b(e), q, r + 1, s)
print("p384: %d against the library, %d edge cases (%d right ones), all agree" % (n, m, yes))
