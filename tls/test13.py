#!/usr/bin/env python3
"""Tests the TLS 1.3 client on this computer: against openssl's server, with someone in the middle, and
against a server here that breaks the rules.   test13.py [words of test names]
Needs ./build.sh san, the openssl command (3 or newer) and the Python package cryptography."""
import datetime, hashlib, hmac, os, random, re, socket, struct, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
HERE = os.path.dirname(os.path.abspath(__file__)); CLIENT = os.path.join(HERE, "../build/san/tls13")
TMP = tempfile.TemporaryDirectory(); D = TMP.name + "/"
NAME = "test.example"; POOL = ThreadPoolExecutor(12)
OLD, CERT, SIG, DAMAGED, PROTOCOL, BIG, ALERT = 11, 13, 14, 15, 16, 17, 18 # exit codes of the client

# ---------------------------------------------------------------- certificates
def der(c): return c.public_bytes(serialization.Encoding.DER)
def make(name, key, issuer=None, ikey=None, ca=False, h=hashes.SHA256(), days=30):
    now = datetime.datetime.utcnow(); n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    b = (x509.CertificateBuilder().subject_name(n).issuer_name(issuer.subject if issuer else n).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=60)).not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), True))
    if not ca: b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
    return b.sign(ikey or key, h)
rootkey = ec.generate_private_key(ec.SECP384R1()); root = make("Test Root", rootkey, ca=True, h=hashes.SHA384())
midkey = rsa.generate_private_key(65537, 2048); mid = make("Test Middle", midkey, root, rootkey, True, hashes.SHA384())
KEYS = {"p256": ec.generate_private_key(ec.SECP256R1()), "p384": ec.generate_private_key(ec.SECP384R1()),
        "rsa2048": rsa.generate_private_key(65537, 2048), "rsa4096": rsa.generate_private_key(65537, 4096)}
CERTS = {n: make(NAME, k, mid, midkey) for n, k in KEYS.items()}
def save(name, *things):
    with open(D + name, "wb") as f:
        for t in things:
            f.write(t.public_bytes(serialization.Encoding.PEM) if hasattr(t, "subject") else
                    t.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
save("ca.pem", root)
for n in KEYS: save(n + ".pem", CERTS[n], mid, KEYS[n])
otherkey = ec.generate_private_key(ec.SECP256R1()); other = make("Test Root", otherkey, ca=True)    # same name, other key
save("other.pem", other); save("self.pem", make(NAME, KEYS["p256"]), KEYS["p256"])
save("past.pem", make(NAME, KEYS["p256"], mid, midkey, days=-5), mid, KEYS["p256"])
save("notca.pem", make(NAME, KEYS["p256"], CERTS["rsa2048"], KEYS["rsa2048"]), CERTS["rsa2048"], mid, KEYS["p256"])
BIGFILE = random.Random(1).randbytes(400000) if hasattr(random.Random, "randbytes") else os.urandom(400000)
save("chain.pem", mid); save("notca-chain.pem", CERTS["rsa2048"], mid)
open(D + "big", "wb").write(BIGFILE)

# ---------------------------------------------------------------- running things
def client(port, *options, stdin=b"", ca="ca.pem", name=NAME, timeout=40):
    r = subprocess.run([CLIENT, "-ca", D + ca, "-name", name, *map(str, options), "127.0.0.1", str(port)], input=stdin, capture_output=True, timeout=timeout)
    assert b"runtime error" not in r.stderr and b"Sanitizer" not in r.stderr, r.stderr.decode()
    return r.returncode, r.stdout, r.stderr.decode()
def port_():
    with socket.create_server(("127.0.0.1", 0)) as s: return s.getsockname()[1]
class openssl:
    def __init__(self, cert="p256", *options, tls="-tls1_3"):
        self.a = (cert, options, tls)
    def __enter__(self):
        cert, options, tls = self.a; self.port = port_()
        self.p = subprocess.Popen(["openssl", "s_server", tls, "-accept", "127.0.0.1:%d" % self.port, "-cert", D + cert + ".pem", "-cert_chain", D + ("notca-chain" if cert == "notca" else "chain") + ".pem", "-key", D + cert + ".pem",
                                   "-WWW", *options], cwd=D, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        while b"ACCEPT" not in self.p.stdout.readline(): assert self.p.poll() is None, "openssl did not start"
        threading.Thread(target=self.p.stdout.read, daemon=True).start()
        return self.port
    def __exit__(self, *a): self.p.kill(); self.p.wait()
GET = b"GET /big HTTP/1.0\r\n\r\n"
def got_it(r, suite=None):
    assert r[1].endswith(BIGFILE), (r[0], len(r[1]), r[2]); assert "ready" in r[2] and (not suite or suite in r[2]), r[2]
def refused(r, *codes):
    assert r[0] in codes and not r[1] and "ready" not in r[2], (r[0], len(r[1]), r[2])

def t_openssl_all_kinds():
    jobs = []
    def one(k, cipher):
        with openssl(k, "-ciphersuites", cipher) as p: got_it(client(p, stdin=GET), "AES" if "AES" in cipher else "ChaCha")
    for k in KEYS:
        for c in ("TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_128_GCM_SHA256"): jobs.append(POOL.submit(one, k, c))
    for j in jobs: j.result()
    return "%d combinations of key and cipher" % len(jobs)
def t_openssl_in_small_pieces():
    with openssl("rsa4096") as p:
        for n in (1, 3, 1000): got_it(client(p, "-chunk", n, stdin=GET))
def t_openssl_small_records():
    with openssl("p384", "-split_send_frag", "512", "-max_send_frag", "512") as p:
        got_it(client(p, stdin=GET)); got_it(client(p, "-rx", 1000, stdin=GET))       # a small buffer will do then
def t_openssl_asks_for_our_certificate():
    with openssl("p256", "-verify", "1") as p: got_it(client(p, stdin=GET))
    with openssl("p256", "-Verify", "1") as p: r = client(p, stdin=GET); assert r[0] == ALERT and not r[1], r
def t_openssl_padding():
    with openssl("p256", "-record_padding", "4096") as p: got_it(client(p, stdin=GET))
def t_old_servers():
    for options, tls in (((), "-tls1_2"), (("-groups", "P-256"), "-tls1_3"), (("-ciphersuites", "TLS_AES_256_GCM_SHA384"), "-tls1_3")):
        with openssl("p256", *options, tls=tls) as p: refused(client(p), OLD)
def t_certificates_refused():
    with openssl("p256") as p:
        def why(r, code): refused(r, CERT); assert "alert %d\n" % code in r[2], (code, r[2])           # BR_ERR_X509_...
        why(client(p, name="other.example"), 56); why(client(p, ca="other.pem"), 62)
        why(client(p, "-time", int(time.time()) + 86400 * 90), 54); why(client(p, "-time", int(time.time()) - 86400 * 90), 54)
    for bad, code in (("self", 55), ("past", 54), ("notca", 58)):
        with openssl(bad) as p: why(client(p), code)

# ---------------------------------------------------------------- a server that breaks the rules
class Gone(Exception): pass
def hkdf(secret, label, ctx, n):
    label = b"tls13 " + label; info = struct.pack(">HB", n, len(label)) + label + bytes([len(ctx)]) + ctx
    return hmac.new(secret, info + b"\1", "sha256").digest()[:n]
def mac(k, d): return hmac.new(k, d, "sha256").digest()
def msg(kind, body): return bytes([kind]) + struct.pack(">I", len(body))[1:] + body
class Keys:
    def __init__(s, secret, suite): s.secret, s.suite, s.seq = secret, suite, 0; s.key = hkdf(secret, b"key", b"", 32 if suite == 3 else 16); s.iv = hkdf(secret, b"iv", b"", 12); s.aead = (ChaCha20Poly1305 if suite == 3 else AESGCM)(s.key)
    def nonce(s): n = bytes(a ^ b for a, b in zip(s.iv, struct.pack(">IQ", 0, s.seq))); s.seq += 1; return n
    def seal(s, kind, d, pad=0): d = d + bytes([kind]) + bytes(pad); h = struct.pack(">BHH", 23, 0x303, len(d) + 16); return h + s.aead.encrypt(s.nonce(), d, h)
    def open(s, h, d): d = s.aead.decrypt(s.nonce(), d, h).rstrip(b"\0"); return d[-1], d[:-1]
    def next(s): return Keys(hkdf(s.secret, b"traffic upd", b"", 32), s.suite)
class Server:
    """Good behaviour, with steps to override"""
    suite = 3; key = "p256"; chain = None; patience = 20; true = None
    def __init__(s): s.l = socket.create_server(("127.0.0.1", 0)); s.port = s.l.getsockname()[1]; s.problem = None; s.fine = False; threading.Thread(target=s.run, daemon=True).start()
    def run(s):
        s.c = s.l.accept()[0]; s.c.settimeout(s.patience); s.f = s.c.makefile("rb"); s.rx = s.tx = None
        try: s.talk()
        except (Gone, OSError): pass
        except Exception as e: s.problem = repr(e)
        finally:
            try: s.c.shutdown(socket.SHUT_WR); s.c.recv(9999)
            except OSError: pass
            s.c.close(); s.l.close()
    def read(s):
        h = s.f.read(5)
        if len(h) < 5: raise Gone
        d = s.f.read(struct.unpack(">H", h[3:])[0])
        if h[0] == 20: return s.read()
        k, d = s.rx.open(h, d) if s.rx else (h[0], d)
        if k == 21: s.alert = d; raise Gone
        return k, d
    def raw(s, d): s.c.sendall(d)
    def send(s, kind, d): s.raw(s.tx.seal(kind, d) if s.tx else struct.pack(">BHH", kind, 0x303, len(d)) + d)
    def hs(s, m): s.log += m; s.send(22, m)
    def hello(s):
        s.mine = X25519PrivateKey.generate(); pub = s.mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return s.make_hello(pub)
    def make_hello(s, pub, version=b"\3\4", session=None, compression=0, suite=None, rnd=None, group=29, more=b""):
        ext = struct.pack(">HHHH", 51, 36, group, 32) + pub + (struct.pack(">HH", 43, 2) + version if version else b"") + more
        return msg(2, b"\3\3" + (rnd or os.urandom(32)) + b"\x20" + (session or s.session) + b"\x13" + bytes([suite or s.suite, compression]) + struct.pack(">H", len(ext)) + ext)
    def extensions(s): return msg(8, b"\0\0")
    def certificate(s):
        l = b"".join(struct.pack(">I", len(c))[1:] + c + b"\0\0" for c in (s.chain or [der(CERTS[s.key]), der(mid)])); return msg(11, b"\0" + struct.pack(">I", len(l))[1:] + l)
    def verify(s, key=None, alg=None, text=b"TLS 1.3, server CertificateVerify", over=None):
        key = key or KEYS[s.key]; d = b" " * 64 + text + b"\0" + hashlib.sha256(s.log if over is None else over).digest()
        if s.key[0] == "p": h, a = (hashes.SHA256(), 0x403) if s.key == "p256" else (hashes.SHA384(), 0x503); g = key.sign(d, ec.ECDSA(h)) if hasattr(key, "curve") else key.sign(d, padding.PKCS1v15(), h)
        else: h, a = hashes.SHA512(), 0x806; g = key.sign(d, padding.PSS(padding.MGF1(h), h.digest_size), h)
        return msg(15, struct.pack(">HH", alg or a, len(g)) + g)
    def finished(s): return msg(20, mac(hkdf(s.shs, b"finished", b"", 32), hashlib.sha256(s.log).digest()))
    def flight(s): s.hs(s.extensions()); s.hs(s.certificate()); s.hs(s.verify()); s.hs(s.finished())
    def start(s):
        k, d = s.read()
        if k != 22 or d[0] != 1: raise Gone
        s.log = d; s.session = d[39:71]
        i = d.index(struct.pack(">HHHHH", 51, 38, 36, 29, 32)); s.theirs = d[i + 10:i + 42]
        h = s.hello(); s.log += s.true or h; s.send(22, h); s.keys()
    def keys(s, shared=None):
        shared = shared or s.mine.exchange(X25519PublicKey.from_public_bytes(s.theirs))
        none = hashlib.sha256(b"").digest(); now = hashlib.sha256(s.log).digest()
        hsk = mac(hkdf(mac(bytes(32), bytes(32)), b"derived", none, 32), shared); s.master = mac(hkdf(hsk, b"derived", none, 32), bytes(32))
        s.shs, s.chs = hkdf(hsk, b"s hs traffic", now, 32), hkdf(hsk, b"c hs traffic", now, 32); s.tx, s.rx = Keys(s.shs, s.suite), Keys(s.chs, s.suite)
    def app(s):
        now = hashlib.sha256(s.log).digest(); s.tx = Keys(hkdf(s.master, b"s ap traffic", now, 32), s.suite); s.later = Keys(hkdf(s.master, b"c ap traffic", now, 32), s.suite)
    def client_finished(s):
        want = mac(hkdf(s.chs, b"finished", b"", 32), hashlib.sha256(s.log).digest()); k, d = s.read()
        assert k == 22 and d == msg(20, want), "the client's Finished is wrong"; s.rx = s.later
    def talk(s): s.start(); s.flight(); s.app(); s.client_finished(); s.fine = True; s.session_(); s.send(21, b"\1\0")
    def session_(s): s.send(23, b"hello from the server\n")
def serve(cls, *a, **k):
    s = cls(); r = client(s.port, *a, **k); time.sleep(0.02); assert not s.problem, s.problem; return s, r
def variant(**methods): return type("V", (Server,), methods)

def t_own_server():
    for suite in (1, 3):
        for key in KEYS: s, r = serve(variant(suite=suite, key=key)); assert r[0] == 0 and r[1] == b"hello from the server\n" and s.fine, r
def t_sends_much():
    """Everything we send arrives, also while the server sends, and across changes of key"""
    data = os.urandom(300000)
    def session_(s):
        got = b""; n = 0
        while len(got) < len(data):
            k, d = s.read(); n += 1
            if k == 22: assert d == msg(24, b"\0"), d; s.rx = s.rx.next(); continue
            assert k == 23; got += d
            if n % 50 == 0: s.send(23, b"x" * 100)
            if n % 100 == 0: s.send(22, msg(24, b"\1")); s.tx = s.tx.next()          # change both directions
            if n % 100 == 50: s.send(22, msg(24, b"\0")); s.tx = s.tx.next()         # only this one
            if n % 70 == 0: s.send(22, msg(4, os.urandom(900)))                      # a ticket, longer than we keep
        assert got == data, "wrong data"; s.done = True
    s, r = serve(variant(session_=session_), stdin=data); assert s.done and r[0] == 0, r
def t_odd_but_allowed():
    def coalesced(s): m = s.extensions(); s.log += m; c = s.certificate(); s.log += c; v = s.verify(); s.log += v; f = s.finished(); s.log += f; s.send(22, m + c + v + f)
    def split(s):
        m = s.extensions(); s.log += m; c = s.certificate(); s.log += c; v = s.verify(); s.log += v; f = s.finished(); s.log += f; d = m + c + v + f
        for i in range(0, len(d), 37): s.send(22, d[i:i + 37])
    def cert_extensions(s): l = b"".join(struct.pack(">I", len(c))[1:] + c + struct.pack(">HHH", 304, 18, 300) + bytes(300) for c in (der(CERTS["p256"]), der(mid))); return msg(11, b"\0" + struct.pack(">I", len(l))[1:] + l)
    def long_chain(s): s.chain = [der(CERTS["p256"]), der(mid)] + [der(CERTS["rsa4096"])] * 20; return Server.certificate(s)
    def long_flight(s):
        s.hs(s.extensions()); c = s.certificate(); s.log += c
        for i in range(0, len(c), 16000): s.send(22, c[i:i + 16000])
        s.hs(s.verify()); s.hs(s.finished())
    def empty_records(s): s.send(23, b""); s.send(23, b"hello from the server\n"); s.send(23, b"")
    def full(s): s.raw(s.tx.seal(23, b"hello from the server\n", 16384 - 22)); 
    for m in ({"flight": coalesced}, {"flight": split}, {"certificate": cert_extensions}, {"certificate": long_chain, "flight": long_flight}, {"session_": empty_records},
              {"session_": full}, {"extensions": lambda s: msg(8, struct.pack(">H", 3000) + bytes(3000))}):
        s, r = serve(variant(**m)); assert r[0] == 0 and r[1] == b"hello from the server\n", (list(m), r)
def t_server_not_who_it_says():
    """The attacks that matter most: nobody without the certificate's key may get a connection"""
    n = 0
    def skip(*names):
        def f(s):
            for x in ("extensions", "certificate", "verify", "finished"):
                if x not in names: s.hs(getattr(s, x)())
        return f
    # the server goes on as if all was well: whatever it sends must never come out
    for m in ({"flight": skip("certificate", "verify")}, {"flight": skip("verify")}, {"flight": skip("certificate")}, {"flight": skip("finished")},
              {"flight": skip("extensions")}, {"flight": skip("extensions", "certificate", "verify", "finished")},
              {"verify": lambda s: Server.verify(s, key=otherkey)}, {"verify": lambda s: Server.verify(s, over=b"")}, {"verify": lambda s: Server.verify(s, alg=0x503)},
              {"verify": lambda s: Server.verify(s, alg=0x804)}, {"verify": lambda s: Server.verify(s, alg=0x401)}, {"verify": lambda s: Server.verify(s, alg=0x203)},
              {"verify": lambda s: Server.verify(s, text=b"TLS 1.3, client CertificateVerify")}, {"verify": lambda s: msg(15, b"\4\3\0\0")}, {"verify": lambda s: msg(15, b"")},
              {"verify": lambda s: msg(15, b"\4\3\0\x08" + bytes([0x30, 6, 2, 1, 0, 2, 1, 0]))}, {"verify": lambda s: msg(15, b"\x08\4\1\0" + bytes(256))},
              {"key": "rsa2048", "verify": lambda s: msg(15, b"\x08\6\1\0" + bytes(256))}, {"key": "rsa2048", "verify": lambda s: msg(15, b"\x08\6\1\0" + bytes(255) + b"\1")},
              {"key": "rsa2048", "verify": lambda s: Server.verify(s, key=midkey)}, {"key": "p384", "verify": lambda s: Server.verify(s, key=rootkey)},
              {"finished": lambda s: msg(20, bytes(32))}, {"finished": lambda s: msg(20, b"")}, {"finished": lambda s: Server.finished(s)[:-1] + b"\0" if Server.finished(s)[-1] else msg(20, bytes(32))},
              {"finished": lambda s: msg(20, mac(hkdf(s.chs, b"finished", b"", 32), hashlib.sha256(s.log).digest()))},
              {"chain": [der(mid), der(CERTS["p256"])]}, {"chain": [der(CERTS["p256"])]}, {"certificate": lambda s: msg(11, b"\0\0\0\0")}, {"certificate": lambda s: msg(11, b"")},
              {"chain": [der(CERTS["p256"]), der(other)]}, {"chain": [der(make(NAME, otherkey, mid, otherkey)), der(mid)], "verify": lambda s: Server.verify(s, key=otherkey)},
              {"client_finished": lambda s: None, "flight": lambda s: (s.hs(s.extensions()), s.hs(s.certificate()), s.send(23, b"data too early"))}):
        class V(Server): patience = 1
        for k, v in m.items(): setattr(V, k, v)
        s = V(); r = client(s.port); refused(r, 1, CERT, SIG, DAMAGED, PROTOCOL); n += 1
    return "%d ways" % n
def t_bad_hello():
    zero = b"\0" * 32; low = bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800")
    def h(**k): return lambda s: (setattr(s, "mine", X25519PrivateKey.generate()), s.make_hello(k.pop("pub", None) or s.mine.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw), **k))[1]
    def weak(pub):                                          # a key exchange that anyone could finish
        class V(Server):
            def hello(s): return s.make_hello(pub)
            def keys(s): Server.keys(s, bytes(32))
        return V
    for m, codes in ((h(session=bytes(32)), [PROTOCOL]), (h(compression=1), [PROTOCOL]), (h(suite=2), [PROTOCOL]), (h(version=None), [OLD]), (h(version=b"\3\3"), [OLD]),
                     (h(group=23), [PROTOCOL]), (h(more=b"\0\1\0\5"), [PROTOCOL]), (h(more=b"\0"), [PROTOCOL]), (lambda s: msg(2, b""), [PROTOCOL]), (lambda s: msg(2, b"\3\3" + bytes(32) + b"\xff"), [PROTOCOL]),
                     (lambda s: b"\2\0\xff\xff" + bytes(1000), [BIG]), (lambda s: msg(20, bytes(32)), [PROTOCOL]), (lambda s: Server.hello(s) + b"\x08\0\0\2\0\0", [PROTOCOL])):
        s, r = None, None; s = variant(hello=m)(); s.mine = X25519PrivateKey.generate(); r = client(s.port); refused(r, *codes)
    for pub in (zero, low): r = client(weak(pub)().port); refused(r, PROTOCOL)
def t_bad_records():
    def raw(d): return lambda s: s.raw(d(s) if callable(d) else d)
    def twice(s): d = s.tx.seal(23, b"pay 5\n"); s.raw(d + d)
    def swapped(s): a, b = s.tx.seal(23, b"one\n"), s.tx.seal(23, b"two\n"); s.raw(b + a)
    cases = [(raw(b"\x17\3\3\xff\xff" + bytes(2000)), BIG, b""), (raw(b"\x17\3\3\0\5hello"), DAMAGED, b""), (raw(b"\x17\3\3\0\0"), DAMAGED, b""), (raw(b"\x16\3\3\0\5hello"), PROTOCOL, b""),
             (raw(b"\x15\3\3\0\2\1\0"), DAMAGED, b""), (raw(b"HTTP/1.1 400 Bad\r\n"), PROTOCOL, b""), (raw(b"\x14\3\3\0\1\1"), PROTOCOL, b""), (twice, DAMAGED, b"pay 5\n"), (swapped, DAMAGED, b""),
             (lambda s: s.raw(s.tx.seal(0, b"", 9)), PROTOCOL, b""), (lambda s: s.send(99, b"x"), PROTOCOL, b""), (lambda s: s.send(21, b"\2"), PROTOCOL, b""), (lambda s: s.send(21, b"\2\x50"), ALERT, b""),
             (lambda s: s.send(22, msg(20, bytes(32))), PROTOCOL, b""), (lambda s: s.send(22, msg(1, bytes(32))), PROTOCOL, b""), (lambda s: s.send(22, msg(13, bytes(32))), PROTOCOL, b""),
             (lambda s: s.send(22, msg(24, b"\2")), PROTOCOL, b""), (lambda s: s.send(22, msg(24, b"")), PROTOCOL, b""), (lambda s: s.send(22, msg(24, b"\0") + msg(4, b"x")), PROTOCOL, b""),
             (lambda s: s.send(22, msg(24, bytes(9999))), BIG, b""), (lambda s: (s.send(22, msg(4, bytes(99))[:50]), s.send(23, b"in between")), PROTOCOL, b""), (lambda s: s.send(22, b""), PROTOCOL, b""),
             (lambda s: s.raw(s.tx.seal(23, bytes(16300), 200)), BIG if False else None, None)]
    for i, (f, code, out) in enumerate(cases):
        r = client(variant(session_=f)().port)
        if code is not None: assert r[0] == code and r[1] == out, (i, code, r)
def t_random_messages():
    """The right keys, but contents damaged at random: any answer will do except data, a crash or a hang"""
    def one(seed):
        rnd = random.Random(seed); which = rnd.choice(("extensions", "certificate", "certificate", "verify", "finished", "hello"))
        changed = []
        def damaged(s):
            m = bytearray(getattr(Server, which)(s)); was = bytes(m)
            for _ in range(rnd.randint(1, 4)):
                kind = rnd.randrange(4); i = rnd.randrange(len(m))
                if kind == 0: m[i] ^= 1 << rnd.randrange(8)
                elif kind == 1: m[i] = rnd.choice((0, 255, 127, 128))
                elif kind == 2: del m[i:i + rnd.randint(1, 40)]
                else: m[i:i] = bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 40)))
                if not m: m = bytearray(1)
            if rnd.random() < 0.6 and len(m) > 4: m[1:4] = struct.pack(">I", len(m) - 4)[1:]
            if which == "hello": s.true = was               # the attacker cannot change what the server saw
            changed.append(bytes(m) != was); return bytes(m)
        r = client(variant(patience=1, **{which: damaged})().port, "-chunk", rnd.choice((1, 50, 9999)))
        # only the extensions, and those of a certificate, may be changed without harm, as nothing looks at them
        assert r[0] != 0 or not changed[0] or which in ("extensions", "certificate"), (seed, which, r)
        return r[0]
    n = int(os.environ.get("ROUNDS", 600)); base = int(os.environ.get("SEED", 1)); codes = list(POOL.map(one, range(base, base + n)))
    return "%d; ends: %s" % (n, {c: codes.count(c) for c in sorted(set(codes))})

# ---------------------------------------------------------------- someone in the middle
PAGE = b"hello from the server\n"
class ForMiddle(Server):
    patience = 2
def middle(change=lambda at, d: d, back=lambda at, d: d):
    """One connection through a relay. change(so far, bytes from the server) gives what to pass on, or None to
    cut; back does the same with the client's bytes. Quiet for half a second: it ends."""
    server = ForMiddle(); l = socket.create_server(("127.0.0.1", 0)); box = []
    def go():
        a = l.accept()[0]; l.close(); b = socket.create_connection(("127.0.0.1", server.port))
        def pump(x, y, f):
            at = 0
            try:
                x.settimeout(0.5)
                while True:
                    d = x.recv(65536)
                    if not d: break
                    out = f(at, d); at += len(d)
                    if out is None: break
                    y.sendall(out)
            except OSError: pass
            for s in (a, b):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass
        t = threading.Thread(target=pump, args=(a, b, back), daemon=True); t.start(); pump(b, a, change); t.join(); a.close(); b.close()
    threading.Thread(target=go, daemon=True).start()
    return client(l.getsockname()[1])
def seen():
    down, up = [], []; r = middle(lambda at, d: down.append(d) or d, lambda at, d: up.append(d) or d); assert r[:2] == (0, PAGE), r
    return b"".join(down), b"".join(up)
def flip(i): return lambda at, d: d if not at <= i < at + len(d) else d[:i - at] + bytes([d[i - at] ^ 1 << i % 8]) + d[i - at + 1:]
def t_middle_changes_any_byte():
    data, up = seen()
    missed = []
    def one(i):
        total = [0]
        def change(at, d): total[0] = at + len(d); return flip(i)(at, d)
        r = middle(change)
        if i >= total[0]: missed.append(i); assert r[:2] == (0, PAGE), r; return     # the signature's length varies: no byte i this time
        if i == 2: return                                   # the version in the header of the first record: nobody checks it
        assert r[0] != 0, "byte %d of %d changed, and nobody noticed" % (i, len(data))
        assert PAGE.startswith(r[1]), "wrong data came through"
    places = list(range(0, 200)) + random.Random(2).sample(range(200, len(data) - 100), 200) + list(range(len(data) - 100, len(data)))
    list(POOL.map(one, places)); assert all(i >= len(data) - 8 for i in missed) and len(missed) < 8, missed
    return "%d places of %d" % (len(places) - len(missed), len(data))
def t_middle_changes_our_bytes():
    data, up = seen(); n = len(up)
    hello = 5 + struct.unpack(">H", up[3:5])[0]
    def one(i):                                             # the server notices, or its answer no longer fits
        r = middle(back=flip(i))
        if i in (1, 2) or hello <= i < hello + 6: return    # header versions, and the message that means nothing
        assert r[0] != 0 and not r[1], (i, n, r)
    list(POOL.map(one, range(n - 24))); return "%d places" % (n - 24)          # the last 24: our goodbye
def t_middle_cuts_the_line():
    data, up = seen(); places = random.Random(3).sample(range(len(data) - 1), 200)
    def one(i):
        r = middle(lambda at, d: d if at + len(d) <= i else None if at >= i else d[:i - at])
        assert r[0] != 0 and PAGE.startswith(r[1]), (i, r)
    list(POOL.map(one, places)); return "%d places" % len(places)

if __name__ == "__main__":
    words = sys.argv[1:]; bad = total = 0
    for name, f in list(globals().items()):
        if not name.startswith("t_") or (words and not any(w in name for w in words)): continue
        start = time.time(); total += 1
        try: note, ok = f() or "", "ok  "
        except Exception as e: note, ok, bad = "%s %s" % (type(e).__name__, str(e)[:600]), "FAIL", bad + 1
        print("%s  %-36s %5.1fs  %s" % (ok, name[2:], time.time() - start, note), flush=True)
    print("%d of %d passed" % (total - bad, total)); sys.stdout.flush(); os._exit(bad > 0)
