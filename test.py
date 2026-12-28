#!/usr/bin/env python3
"""Tests the small SSH client against real and hostile servers.

  python3 -m venv VENV && VENV/bin/pip install asyncssh
  ./build.sh san && ./build.sh arm && VENV/bin/python test.py [words of test names]

OpenSSH's own server runs as this user on a free port of 127.0.0.1, with its own settings and
keys in build/test; the computer's own SSH server and ~/.ssh are not used. asyncssh is a second,
independent server that can also be made to misbehave.
"""
import asyncio, getpass, hashlib, os, pty, re, select, shutil, socket, struct, subprocess, sys, threading, time, warnings
from concurrent.futures import ThreadPoolExecutor
warnings.filterwarnings("ignore")
import asyncssh

HERE = os.path.dirname(os.path.abspath(__file__))
DIR = os.path.join(HERE, "build", os.environ.get("TESTDIR", "test"))
CLI = os.path.join(HERE, "build", "san", "hushssh")
ELF = os.path.join(HERE, "build", "arm", "hushssh.elf")
USER = getpass.getuser()
STACK_LIMIT, STATE_LIMIT = 4000, 4400          # bytes, on a 32 bit processor
SEQ = b"".join(b"%d\n" % i for i in range(1, 30001))
os.makedirs(DIR, exist_ok=True)


def path(name): return os.path.join(DIR, name)
def write(name, text):
    with open(path(name), "w") as f: f.write(text)
    os.chmod(path(name), 0o600)
def free_port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]
def wait_port(port):
    for _ in range(100):
        try: socket.create_connection(("127.0.0.1", port), 1).close(); return
        except OSError: time.sleep(0.05)
    raise RuntimeError("the server did not start")


homes = 0
def home(key=True):
    """A new folder for the client, so that each test knows no servers yet"""
    global homes
    homes += 1
    h = path("home%d" % homes)
    shutil.rmtree(h, ignore_errors=True); os.makedirs(h, 0o700)
    if key: shutil.copy(path("clienthome/key"), h + "/key")
    return h

def run(port, *args, user=USER, stdin=b"", h=None, new=True, timeout=40, host="127.0.0.1"):
    cmd = [CLI, "--home", h or home()] + (["--accept-new"] if new else []) + list(args) + ["%s@%s:%d" % (user, host, port)]
    p = subprocess.run(cmd, input=stdin, capture_output=True, timeout=timeout, start_new_session=True)
    err = p.stderr.decode("latin1")
    assert "Sanitizer" not in err and "runtime error" not in err, err[-3000:]
    return p.returncode, p.stdout, err

def expect_refused(result, *words):
    code, out, err = result
    assert code == 255 and not out, (code, out[:200], err)
    assert not words or any(w in err for w in words), err


# ---------------------------------------------------------------- OpenSSH

servers = []
def openssh(name, extra="", hostkeys=("hk",)):
    port = free_port()
    write(name, "Port %d\nListenAddress 127.0.0.1\n%sAuthorizedKeysFile %s\nPidFile none\nStrictModes no\n"
          "UsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nMaxStartups 500\n%s"
          % (port, "".join("HostKey %s\n" % path(k) for k in hostkeys), path("auth"), extra))
    servers.append(subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", path(name)], stderr=open(path(name + ".log"), "w")))
    wait_port(port)
    return port

def setup():
    for k, kind in (("hk", ["ecdsa", "-b", "256"]), ("hk2", ["ecdsa", "-b", "256"]), ("rsa1", ["rsa", "-b", "4096"]),
                    ("rsa2", ["rsa", "-b", "8192"])):
        if not os.path.exists(path(k)):
            subprocess.run(["ssh-keygen", "-q", "-t", *kind, "-N", "", "-f", path(k)], check=True)
    os.makedirs(path("clienthome"), 0o700, exist_ok=True)
    pub = subprocess.run([CLI, "--home", path("clienthome"), "--keygen"], capture_output=True, check=True).stdout
    write("auth", pub.decode())
    write("banner", "Welcome\x1b[2J\x07 all\n")
    global PLAIN, REKEY, OTHERKEY, BIG
    pen = "" if "unsupported" in subprocess.run(["/usr/sbin/sshd", "-t", "-o", "PerSourcePenalties=no", "-h", path("hk")],
                                                capture_output=True, text=True).stderr.lower() else "PerSourcePenalties no\n"
    PLAIN = openssh("plain", pen + "Banner %s\n" % path("banner"))
    REKEY = openssh("rekey", pen + "RekeyLimit 50K\n")
    BIG = openssh("big", pen, ("hk", "rsa1", "rsa2"))


def t_openssh_command():
    code, out, err = run(PLAIN, "--exec", "echo hello; echo bad >&2; exit 7")
    assert code == 7 and sorted(out.split()) == [b"bad", b"hello"], (code, out, err)

def t_openssh_banner_is_cleaned():
    code, out, err = run(PLAIN, "--exec", "true")
    assert "Welcome[2J all\n" in err and "\x1b" not in err, repr(err)

def t_openssh_long_output():
    for args in ([], ["--window", "600", "--slow"], ["--window", "60000"]):
        code, out, err = run(PLAIN, *args, "--no-pty", "--exec", "seq 1 30000" if "--slow" not in args else "seq 1 3000")
        want = SEQ if "--slow" not in args else SEQ[:SEQ.index(b"\n3001\n") + 1]
        assert out == want and code == 0, (args, code, len(out), err)

def t_openssh_client_rekeys():
    code, out, err = run(PLAIN, "--rekey", "5000", "--no-pty", "--exec", "seq 1 30000")
    assert out == SEQ and code == 0, (code, len(out), err)

def t_openssh_server_rekeys():
    code, out, err = run(REKEY, "--no-pty", "--exec", "seq 1 30000")
    assert out == SEQ and code == 0, (code, len(out), err)

def t_openssh_both_rekey_with_input():
    n = 120000
    code, out, err = run(REKEY, "--rekey", "7000", "--no-pty", "--exec", "head -c %d" % n, stdin=SEQ[:n])
    assert out == SEQ[:n] and code == 0, (code, len(out), err)

def t_openssh_long_hostkey_list():
    code, out, err = run(BIG, "--exec", "echo ok")
    assert out.strip() == b"ok" and code == 0, (code, out, err)

def t_openssh_shell():
    fd, tty = pty.openpty()
    p = subprocess.Popen([CLI, "--home", home(), "--accept-new", "%s@127.0.0.1:%d" % (USER, PLAIN)],
                         stdin=tty, stdout=tty, stderr=tty, start_new_session=True)
    os.close(tty)
    out, sent, end = b"", False, time.time() + 25
    while time.time() < end:
        if select.select([fd], [], [], 0.3)[0]:
            try: d = os.read(fd, 4096)
            except OSError: break
            if not d: break
            out += d
        elif not sent and len(out) > 20:
            sent = True
            os.write(fd, b"stty size; echo $TERM-$((6*7)); exit 5\r")
    status = p.wait(10)
    assert b"vt100-42" in out and status == 5, (status, out)

def t_openssh_wrong_user():
    expect_refused(run(PLAIN, "--exec", "true", user="nobodyatall"), "login refused")

def t_changed_host_key():
    h = home()
    assert run(PLAIN, "--exec", "true", h=h)[0] == 0
    assert run(PLAIN, "--exec", "true", h=h)[0] == 0
    known = open(h + "/known_hosts").read()
    assert len(known.splitlines()) == 1
    want = subprocess.run(["ssh-keygen", "-lf", path("hk")], capture_output=True, text=True).stdout.split()[1]
    assert want == "SHA256:" + known.split()[1]
    write(os.path.relpath(h, DIR) + "/known_hosts", known.replace(known.split()[1][:6], "AAAAAA"))
    r = run(PLAIN, "--exec", "echo no", h=h)
    expect_refused(r, "host key refused"); assert "different key" in r[2]

def t_unknown_host_without_answer():
    expect_refused(run(PLAIN, "--exec", "echo no", new=False), "host key refused")

def t_parallel_sessions():
    with ThreadPoolExecutor(8) as ex:
        for code, out, err in ex.map(lambda i: run(PLAIN, "--exec", "echo %d" % i), range(16)): assert code == 0, err


# ---------------------------------------------------------------- the emulated microcontroller

def t_microcontroller_memory():
    if not os.path.exists(ELF) or not shutil.which("qemu-system-arm"): return "SKIPPED: it needs ./build.sh arm and qemu-system-arm"
    seed = os.urandom(32).hex(); key = open(path("clienthome/key")).read().strip()
    p = subprocess.run(["qemu-system-arm", "-M", "mps2-an385", "-display", "none", "-monitor", "none", "-icount", "shift=0",
                        "-serial", "tcp:127.0.0.1:%d" % REKEY, "-semihosting-config",
                        "enable=on,target=native,arg=%s %s %s seq 1 30000" % (USER, key, seed), "-kernel", ELF],
                       capture_output=True, timeout=60)
    got = dict(l.rsplit(" ", 1) for l in p.stderr.decode().splitlines() if re.match(r"\w+ \d+$", l))
    assert p.returncode == 0 and p.stdout == SEQ, (p.returncode, len(p.stdout), p.stderr)
    assert int(got["stack"]) <= STACK_LIMIT and int(got["state"]) <= STATE_LIMIT, got
    return "stack %s, state %s, login %.0fM instructions" % (got["stack"], got["state"], int(got["login_kinstr"]) / 1000)


# ---------------------------------------------------------------- someone in the middle

def middle(port, change, quiet=None):
    """A connection through change(offset, bytes) on the way from the server to the client"""
    srv = socket.create_server(("127.0.0.1", 0))
    def pump(a, b, f):
        at = 0
        # A damaged length makes the client wait for bytes that never come: hang up when it is quiet
        if f and quiet: a.settimeout(quiet)
        try:
            while True:
                d = a.recv(65536)
                if not d: break
                n = len(d)
                b.sendall(f(at, d) if f else d)
                at += n
        except OSError: pass
        for s in (a, b):
            try: s.shutdown(socket.SHUT_RDWR)
            except OSError: pass
    def serve():
        c, _ = srv.accept(); srv.close()
        s = socket.create_connection(("127.0.0.1", port))
        threading.Thread(target=pump, args=(c, s, None), daemon=True).start()
        pump(s, c, change)
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]

def packets_of(data):
    """The server's plain text packets: [(type, start, end of payload, end)], and the first encrypted byte"""
    at = data.index(b"\n") + 1; out = []
    while True:
        n = struct.unpack(">I", data[at:at + 4])[0]; pad = data[at + 4]
        out.append((data[at + 5], at, at + 4 + n - pad, at + 4 + n)); at += 4 + n
        if out[-1][0] == 21: return out, at

def layout():
    data = bytearray()
    def f(at, d): data.extend(d); return d
    assert run(middle(PLAIN, f), "--exec", "echo hello")[0] == 0
    return (*packets_of(data), len(data))

def t_middle_changes_any_byte():
    _, crypt, total = layout()
    spots = list(range(0, 60)) + list(range(60, crypt, 5)) + list(range(crypt - 20, crypt + 60)) + list(range(crypt + 60, total - 200, 23))
    def one(i):
        true = bytearray()                 # what the server really sent on this connection
        def f(at, d):
            true.extend(d)
            if at <= i < at + len(d): d = bytearray(d); d[i - at] ^= 1 << (i % 8); d = bytes(d)
            return d
        return i, true, run(middle(PLAIN, f, 1), "--exec", "echo hello")
    with ThreadPoolExecutor(8) as ex:
        for i, true, (code, out, err) in ex.map(one, spots):
            # Only padding before the encryption starts is not covered by a signature
            assert code == 255 or any(pay <= i < end for _, _, pay, end in packets_of(true)[0]), (i, code, out, err)
            assert out in (b"", b"hello\r\n"), (i, out)
    return "%d places" % len(spots)

def t_middle_cuts_the_line():
    _, crypt, total = layout()
    def one(i):
        def f(at, d): return d[:max(0, i - at)]
        return run(middle(PLAIN, f, 1), "--exec", "echo hello")
    with ThreadPoolExecutor(8) as ex:
        for code, out, err in ex.map(one, range(5, total - 400, 97)): assert code == 255, (code, out, err)

def plain_packet(payload):
    pad = 8 - (5 + len(payload)) % 8
    if pad < 4: pad += 8
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + bytes(pad)

def t_terrapin_attack():
    """An extra packet before the encryption, so that a later one can be dropped unseen"""
    extra = plain_packet(b"\x02" + struct.pack(">I", 0))
    for before in (20, 31, 21):
        packets, _, _ = layout()
        where = [s for t, s, _, _ in packets if t == before][0]
        def f(at, d):
            return d[:where - at] + extra + d[where - at:] if at <= where < at + len(d) else d
        expect_refused(run(middle(PLAIN, f), "--exec", "echo no"))


# ---------------------------------------------------------------- asyncssh, well behaved and not

loop = asyncio.new_event_loop()
PASSWORD = "correct horse"

class Server(asyncssh.SSHServer):
    def connection_made(self, conn): self.conn = conn
    def begin_auth(self, user): return True
    def password_auth_supported(self): return True
    def validate_password(self, user, pw): return user == "ben" and pw == PASSWORD
    def public_key_auth_supported(self): return False

S = lambda b: struct.pack(">I", len(b)) + b
U = lambda v: struct.pack(">I", v)
# What a logged in server sends, and whether the session must survive it
ATTACKS = {
    "ignore": (2, S(b"x" * 100), True),
    "ignorelong": (2, S(b"x" * 30000), True),
    "debuglong": (4, b"\x01" + S(b"y" * 5000) + S(b""), True),
    "unknown": (192, b"what", True),
    "global": (80, S(b"keepalive@x") + b"\x00", True),
    "globallong": (80, S(b"hostkeys-00@openssh.com") + b"\x00" + S(b"k" * 9000), True),
    "globalbad": (80, S(b"x")[:-1], False),
    "globalnever": (80, U(0xFFFFFFFF) + b"abc", False),
    "open": (90, S(b"forwarded-tcpip") + U(5) + U(1000) + U(1000), "Invalid channel number"),
    "openbad": (90, S(b"x") + b"\0", False),
    "request": (98, U(0) + S(b"nonsense") + b"\x01", "Unexpected channel response"),
    "requestbad": (98, U(0) + U(0x7FFFFFFF), False),
    "wrongchannel": (94, U(7) + S(b"stray"), False),
    "datalie": (94, U(0) + U(500) + b"abc", False),
    "datahuge": (94, U(0) + S(b"z" * 3000), False),
    "dataempty": (94, U(0) + S(b""), True),
    "window": (93, U(0) + U(0xFFFFFFFF), False),
    "windowshort": (93, U(0) + b"\1", False),
    "newkeys": (21, b"", False),
    "kexreply": (31, S(b"a") + S(b"b") + S(b"c"), False),
    "kexinitshort": (20, b"abc", False),
    "kexinitnone": (20, bytes(16) + S(b"none") * 10 + b"\0" + U(0), False),
    "authok": (52, b"", False),
    "authfail": (51, S(b"password") + b"\0", False),
    "authchange": (60, S(b"new") + S(b""), False),
    "service": (6, S(b"ssh-userauth"), False),
    "confirm": (91, U(0) * 4, False),
    "goodbye": (1, U(2) + S(b"bye\x1b]0;x\x07") + S(b""), False),
}

async def process(proc):
    cmd = proc.command or ""
    conn = proc.channel.get_connection()
    if cmd.startswith("attack "):
        name = cmd.split()[1]
        proc.stdout.write("before\n")
        t, payload, _ = ATTACKS[name]
        conn.send_packet(t, payload)
        await asyncio.sleep(0.1)
        proc.stdout.write("after\n")
    elif cmd == "keepalive":
        for _ in range(300): proc.stdout.write("%d\n" % (await conn._make_global_request(b"keepalive@openssh.com"))[0])
    elif cmd == "flood":            # far more than the client's window allows, ignoring it
        for _ in range(10): conn.send_packet(94, U(0) + S(b"z" * 1000))
    elif cmd == "fuzz":
        import random
        r = random.Random(int(proc.get_environment().get("X", 0)) or time.time_ns())
        for _ in range(3):
            t = r.choice(list(ATTACKS.values())); b = bytearray(t[1][:1500])
            for _ in range(r.randrange(3)):
                if b: b[r.randrange(len(b))] = r.randrange(256)
            conn.send_packet(r.choice([t[0], t[0], r.randrange(256)]), bytes(b[:r.randrange(len(b) + 1)] if r.random() < .3 else b))
        proc.stdout.write("end\n")
    else:
        proc.stdout.write("you ran " + cmd + "\n")
    proc.exit(0)

def asyncserver(factory=Server, **kw):
    async def start():
        s = await asyncssh.create_server(factory, "127.0.0.1", 0, server_host_keys=kw.pop("server_host_keys", [path("hk2")]),
                                         process_factory=process, encoding="utf-8", **kw)
        return s.get_port() if hasattr(s, "get_port") else s.sockets[0].getsockname()[1]
    return asyncio.run_coroutine_threadsafe(start(), loop).result(10)

def pw(text):
    f = path("pw" + text.replace(" ", "_"))
    if not os.path.exists(f):
        with open(f + ".new%d" % threading.get_ident(), "w") as n: n.write(text + "\n")
        os.rename(n.name, f)
    return ["--password-file", f]

def t_password():
    code, out, err = run(ASYNC, *pw(PASSWORD), "--exec", "abc", user="ben")
    assert code == 0 and b"you ran abc" in out, (code, out, err)
    # with its own key first, which this server does not know
    code, out, err = run(ASYNC, *pw(PASSWORD), "--exec", "abc", user="ben", h=home(key=False))
    assert code == 0 and b"you ran abc" in out, (code, out, err)

def t_password_wrong():
    expect_refused(run(ASYNC, *pw("nope"), "--exec", "abc", user="ben"), "login refused")

def t_password_length_is_hidden():
    seen = []
    for word in ("a", "b" * 60):
        sizes = []
        lock = threading.Lock()
        srv = socket.create_server(("127.0.0.1", 0)); up = bytearray()
        def serve():
            c, _ = srv.accept(); s = socket.create_connection(("127.0.0.1", ASYNC))
            def back():
                try:
                    while True:
                        d = s.recv(65536)
                        if not d: break
                        c.sendall(d)
                except OSError: pass
                try: c.shutdown(socket.SHUT_RDWR)
                except OSError: pass
            threading.Thread(target=back, daemon=True).start()
            try:
                while True:
                    d = c.recv(65536)
                    if not d: break
                    up.extend(d); s.sendall(d)
            except OSError: pass
        threading.Thread(target=serve, daemon=True).start()
        run(srv.getsockname()[1], *pw(word), "--exec", "abc", user="ben", h=home(key=False))
        seen.append(len(up))
    assert seen[0] == seen[1], seen

def t_hostile_packets():
    def one(name):
        return name, run(ASYNC, *pw(PASSWORD), "--no-pty", "--exec", "attack " + name, user="ben")
    with ThreadPoolExecutor(8) as ex:
        for name, (code, out, err) in ex.map(one, ATTACKS):
            if isinstance(ATTACKS[name][2], str): assert code == 255 and ATTACKS[name][2] in err, (name, code, out, err)
            elif ATTACKS[name][2]: assert code == 0 and out == b"before\nafter\n", (name, code, out, err)
            else: assert code == 255 and b"after" not in out, (name, code, out, err)
            assert "\x1b" not in err and "\x07" not in err, (name, err)
    return "%d kinds" % len(ATTACKS)

def t_keepalive_is_answered():
    code, out, err = run(ASYNC, *pw(PASSWORD), "--no-pty", "--exec", "keepalive", user="ben")
    assert code == 0 and out == b"82\n" * 300, (code, out[:100], err)      # 82: request failure, as it should be

def t_hostile_flood():
    code, out, err = run(ASYNC, *pw(PASSWORD), "--slow", "--no-pty", "--exec", "flood", user="ben")
    assert code == 255 and "bad channel data" in err and len(out) <= 2048, (code, len(out), err)

def t_hostile_random():
    def one(i): return run(ASYNC, *pw(PASSWORD), "--no-pty", "--exec", "fuzz", user="ben")
    with ThreadPoolExecutor(8) as ex:
        for code, out, err in ex.map(one, range(200)): assert code in (0, 255), (code, err)
    return "200 sessions"

def t_bad_login_order():
    """A server that says yes before being asked, or sends terminal data before the login"""
    for t, payload in ((52, b""), (94, U(0) + S(b"hello")), (91, U(0) * 4), (80, S(b"x") + b"\1")):
        class Early(Server):
            def begin_auth(self, user):
                if t != 80: self.conn.send_packet(t, payload)
                return True
        code, out, err = run(asyncserver(Early), *pw(PASSWORD), "--no-pty", "--exec", "abc", user="ben", h=home(key=False))
        if t == 80: assert code == 0, err
        elif t != 52: assert code == 255 and not out, (t, code, out, err)

def t_no_common_algorithms():
    for kw, word in (({"kex_algs": ["ecdh-sha2-nistp256"]}, "curve25519"),
                     ({"encryption_algs": ["aes128-ctr"]}, "ChaCha20"),
                     ({"server_host_keys": [path("rsa1")]}, "host key")):
        expect_refused(run(asyncserver(**kw), *pw(PASSWORD), "--exec", "abc", user="ben"), word)

def fake(kind):
    """A server that gets the first key exchange wrong in a chosen way"""
    srv = socket.create_server(("127.0.0.1", 0))
    def serve():
        c, _ = srv.accept()
        try:
            c.sendall(b"SSH-2.0-fake\r\n"); f = c.makefile("rb"); f.readline()
            names = [b"curve25519-sha256" + (b"" if kind == "old" else b",kex-strict-s-v00@openssh.com"), b"ecdsa-sha2-nistp256"] + \
                    [b"chacha20-poly1305@openssh.com"] * 2 + [b"hmac-sha2-256"] * 2 + [b"none"] * 2 + [b""] * 2
            c.sendall(plain_packet(b"\x14" + bytes(16) + b"".join(map(S, names)) + b"\0" + U(0)))
            blob = S(b"ecdsa-sha2-nistp256") + S(b"nistp256") + S(b"\x04" + bytes(64))
            good = bytes.fromhex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                                 "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            if kind != "offcurve": blob = blob[:-64] + good
            sig = lambda r, s: S(S(b"ecdsa-sha2-nistp256") + S(S(r) + S(s)))
            q, g = {"zeropoint": bytes(32), "shortpoint": b"\t" * 31}.get(kind, b"\t" + bytes(31)), sig(b"\1", b"\1")
            if kind == "zerosig": g = sig(b"", b"")
            if kind == "bigsig": g = sig(b"\0" + b"\xff" * 32, b"\0" + b"\xff" * 32)
            if kind == "negsig": g = sig(b"\xff" * 32, b"\1")
            if kind == "longsig": g = sig(b"\1" * 400, b"\1")
            c.sendall(plain_packet(b"\x1f" + S(blob) + S(q) + g) + plain_packet(b"\x15"))
            while f.read1(4096): pass
        except OSError: pass
        c.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]

def t_forged_key_exchange():
    for kind in ("good", "zeropoint", "shortpoint", "offcurve", "zerosig", "bigsig", "negsig", "longsig"):
        r = run(fake(kind), "--exec", "x"); expect_refused(r, "signature is wrong", "bad key exchange")
    expect_refused(run(fake("old"), "--exec", "x"), "too old")
    expect_refused(run(fake("old"), "--allow-old", "--exec", "x"), "signature is wrong")

def t_not_an_ssh_server():
    for reply in (b"HTTP/1.1 400 Bad\r\n" * 80, b"x" * 5000, b"SSH-1.5-old\r\n", b"SSH-2.0-a\r\n" + b"\xff" * 5000,
                  b"SSH-2.0-a\r\n" + bytes(5000), b"SSH-\r\n", b"\n" * 200, b""):
        srv = socket.create_server(("127.0.0.1", 0))
        def serve():
            c, _ = srv.accept()
            try:
                c.sendall(reply); c.shutdown(socket.SHUT_WR)
                while c.recv(4096): pass
            except OSError: pass
            c.close()
        threading.Thread(target=serve, daemon=True).start()
        expect_refused(run(srv.getsockname()[1], "--exec", "x"))


def main():
    global ASYNC
    words = sys.argv[1:]
    tests = [(n[2:], f) for n, f in globals().items() if n.startswith("t_") and (not words or any(w in n for w in words))]
    threading.Thread(target=loop.run_forever, daemon=True).start()
    bad = 0
    try:
        setup(); ASYNC = asyncserver()
        def one(t):
            start = time.time()
            try: return t[0], None, t[1](), time.time() - start
            except Exception as e: return t[0], "%s: %s" % (type(e).__name__, str(e)[:1500]), None, time.time() - start
        with ThreadPoolExecutor(4) as ex:
            for name, err, note, took in ex.map(one, tests):
                bad += err is not None
                print("%s  %-34s %5.1fs  %s" % ("FAIL" if err else "ok  ", name, took, err or note or ""), flush=True)
    finally:
        for s in servers: s.terminate()
    print("%d of %d passed" % (len(tests) - bad, len(tests)), flush=True)
    os._exit(1 if bad or not tests else 0)

if __name__ == "__main__": main()
