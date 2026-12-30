#!/usr/bin/env python3
"""Tests a running ESP-HushWiFi modem over its serial port, against a temporary SSH server
on this computer that accepts only the modem's key.

  modemtest.py PORT FOLDER [words of test names]     (needs pyserial; FOLDER: for keys and logs)
"""
import getpass, os, re, socket, subprocess, sys, threading, time
import serial
from ready import ready

port, folder, *words = sys.argv[1:]
BAUD = 19200
USER = getpass.getuser()
s = serial.Serial(); s.port = port; s.baudrate = BAUD; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
seen = b""

def until(pattern, t=10):
    """What came before and with the pattern; fails after t seconds"""
    global seen
    end = time.time() + t
    while True:
        m = re.search(pattern, seen, re.S)
        if m: got, seen = seen[:m.end()], seen[m.end():]; return got
        assert time.time() < end, "waited for %r, got %r" % (pattern, seen[-300:])
        seen += s.read(4096)
def quiet(t=0.4):
    global seen
    end = time.time() + t
    while time.time() < end:
        d = s.read(4096)
        if d: end = time.time() + t
    seen = b""
def at(cmd, want=rb"\r\n(OK|ERROR)\r\n", t=10):
    quiet(0.1); s.write(cmd.encode() + b"\r"); return until(want, t).decode("latin1")

lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9)); IP = lan.getsockname()[0]; lan.close()
def path(n): return os.path.abspath(os.path.join(folder, n))    # sshd looks for a relative path in the home folder
def server(key="hk", number=0):
    if not os.path.exists(path(key)): subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", path(key)], check=True)
    if not number:
        with socket.socket() as f: f.bind((IP, 0)); number = f.getsockname()[1]
    with open(path("conf"), "w") as f:
        f.write("Port %d\nListenAddress %s\nHostKey %s\nAuthorizedKeysFile %s\nAllowUsers %s\nPidFile none\nStrictModes no\nUsePAM no\n"
                "PasswordAuthentication no\nKbdInteractiveAuthentication no\nPerSourcePenalties no\nAllowTcpForwarding no\n" % (number, IP, path(key), path("auth"), USER))
    p = subprocess.Popen(["/usr/sbin/sshd", "-D", "-e", "-f", path("conf")], stderr=open(path("log"), "w"))
    time.sleep(0.5)
    return p, number

def login(number):
    """Dials, answers the host key question if there is one, waits for the shell; returns (seconds, asked)"""
    quiet(0.1); start = time.time()
    s.write(b"ATDT ssh:%s@%s:%d\r" % (USER.encode(), IP.encode(), number))
    got = until(rb"yes/no\)\? |CONNECT \d+\r\n|NO \w+\r\n|ERROR\r\n", 20)
    asked = b"yes/no" in got
    if asked:
        want = subprocess.run(["ssh-keygen", "-lf", path("hk")], capture_output=True, text=True).stdout.split()[1]
        assert want.encode() in got, (want, got)
        s.write(b"yes\r"); start = time.time()
        got = until(rb"CONNECT \d+\r\n|NO \w+\r\n|ERROR\r\n", 20)
    assert b"CONNECT" in got, got
    return time.time() - start, asked
def shell():
    s.write(b"exec /bin/sh\r"); quiet(0.6)    # a plain shell, whatever the account uses
    # -opost: a Mac's terminal layer doubles a carriage return now and then when it is read slowly
    s.write(b"stty -echo -opost; PS1=; echo RE''ADY\r"); until(rb"READY\n", 15); quiet()
def escape():
    time.sleep(1.2); s.write(b"+++"); until(rb"\r\nOK\r\n", 4)
def memory(): return int(re.search(r"Free memory: (\d+)", at("ATI")).group(1))

def t_wifi():
    i = at("ATI"); assert re.search(r"-\d+ dBm", i), i
    return "%s dBm, %s bytes free" % (re.search(r"(-\d+) dBm", i).group(1), re.search(r"memory: (\d+)", i).group(1))

def t_ssh_login():
    first, asked = login(PORT); shell(); escape(); at("ATH")
    again, asked2 = login(PORT); shell(); escape(); at("ATH")
    assert not asked2
    return "%.1fs after the question, then %.1fs" % (first, again) if asked else "%.1fs, %.1fs" % (first, again)

def t_ssh_long_output():
    login(PORT); shell()
    want = b"".join(b"%d\n" % i for i in range(1, 6001)); start = time.time()
    s.write(b"seq 1 6000; echo E''ND\r"); got = until(rb"END\n", 40); took = time.time() - start
    s.write(b"exit\r"); until(rb"NO CARRIER\r\n")
    assert got == want + b"END\n", (len(got), len(want), got[:100])
    return "%d bytes, %.0f a second of %d" % (len(got), len(got) / took, BAUD / 10)

def t_ssh_pause():
    login(PORT); shell()
    s.write(b"(sleep 3; seq 1 1500; echo E''ND) &\r"); escape()
    mem = memory(); time.sleep(3); assert "OK" in at("AT")
    quiet(0.1); s.write(b"ATO\r"); got = until(rb"END\n", 20)
    assert b"".join(b"%d\n" % i for i in range(1, 1501)) in got, got[-200:]
    escape(); at("ATH")
    return "%d bytes free while connected" % mem

def t_ssh_typing():
    login(PORT); shell()
    text = bytes(33 + i % 90 for i in range(700)).replace(b"+", b"-")
    s.write(b"head -c 700 | shasum\r"); time.sleep(0.5)
    s.write(text[:350] + b"\r" + text[351:] + b"\r"); got = until(rb"[0-9a-f]{40}", 15)
    import hashlib
    assert hashlib.sha1(text[:350] + b"\n" + text[351:]).hexdigest().encode() in got, got
    escape(); at("ATH")

def t_dropped():
    p, n = server(); login(n); shell()
    subprocess.run(["pkill", "-P", str(p.pid)]); p.terminate(); until(rb"NO CARRIER\r\n", 15)
    assert "NO ANSWER" in at("ATDT ssh:%s@%s:%d" % (USER, IP, n), rb"NO \w+\r\n|CONNECT", 20)
    at("AT$FORGET=%s:%d" % (IP, n))

def t_changed_key():
    p, n = server(); login(n); escape(); at("ATH"); p.terminate(); p.wait()
    p, n = server("hk2", n)
    got = at("ATDT ssh:%s@%s:%d" % (USER, IP, n), rb"NO CARRIER\r\n|CONNECT", 20)
    p.terminate(); at("AT$FORGET=%s:%d" % (IP, n))
    assert "different key" in got and "CONNECT" not in got, got

def t_plain():
    srv = socket.create_server((IP, 0)); data = bytes(range(256)) * 24; heard = []
    def serve():
        c, _ = srv.accept(); c.sendall(data); c.settimeout(8); b = b""
        while len(b) < 1024: b += c.recv(4096)
        heard.append(b); c.close()
    threading.Thread(target=serve, daemon=True).start()
    at("ATDT %s:%d" % (IP, srv.getsockname()[1]), rb"CONNECT \d+\r\n")
    got = seen
    end = time.time() + 10
    while len(got) < len(data) and time.time() < end: got += s.read(4096)
    assert got == data, (len(got), len(data))
    s.write(bytes(range(256)) * 4); until(rb"NO CARRIER\r\n", 10)
    assert heard == [bytes(range(256)) * 4]

def t_key_again():
    """AT$KEY used the small stack: an interrupt at its deepest point restarted the modem, once in four times"""
    first = at("AT$KEY", t=15)
    for i in range(40): assert at("AT$KEY", t=15) == first, i

def main():
    global PORT
    tests = [(k[2:], f) for k, f in globals().items() if k.startswith("t_") and (not words or any(w in k for w in words))]
    at("AT"); key = re.search(r"ecdsa-sha2-nistp256 \S+", at("AT$KEY", t=15)).group(0)
    with open(path("auth"), "w") as f: f.write("restrict,pty " + key + "\n")
    main_server, PORT = server(); bad = 0
    try:
        for name, f in tests:
            start = time.time()
            try: note, ok = f() or "", True
            except Exception as e:
                note, ok = "%s: %s" % (type(e).__name__, str(e)[:500]), False
                bad += 1
                time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\x03\rATH\r"); quiet(1)
            print("%s  %-16s %5.1fs  %s" % ("ok  " if ok else "FAIL", name, time.time() - start, note), flush=True)
        at("AT$FORGET=%s:%d" % (IP, PORT))
        print("%d of %d passed; %d bytes free at the end" % (len(tests) - bad, len(tests), memory()))
    finally: main_server.terminate()
    sys.exit(bad > 0)
main()
