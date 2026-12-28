#!/usr/bin/env python3
"""Tests TLS on a running Chimera-HushWiFi modem, against public web servers.
   tlstest.py PORT [words of names]      (needs pyserial, and the modem on the internet)"""
import re, sys, time
import serial
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open()
def until(want, t):
    got = b""; end = time.time() + t
    while time.time() < end:
        got += s.read(500)
        if re.search(want, got, re.S): return got.decode("latin1")
    raise AssertionError("waited too long: %r" % got[-300:])
def at(cmd, want=rb"\r\n(OK|ERROR)\r\n", t=8):
    time.sleep(0.1); s.reset_input_buffer(); s.write(cmd.encode() + b"\r"); return until(want, t)
END = rb"(CONNECT \d+|NO \w+|ERROR)\r\n"
def good(host, path="/", want="HTTP/1.1 200"):
    def f():
        for _ in range(4):
            start = time.time(); got = at("ATDT tls:" + host, END, 40); took = time.time() - start
            if "NO ANSWER" not in got: break
        assert "CONNECT" in got, got.strip()
        s.write(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: test\r\nConnection: close\r\n\r\n" % (path, host.split(":")[0])).encode())
        got = until(rb"NO CARRIER\r\n", 45)
        assert want in got, got[:200]
        return "%.1fs to connect, %d bytes came" % (took, len(got))
    return f
def memory():
    at("ATDT tls:www.debian.org", rb"CONNECT \d+\r\n", 40); time.sleep(1.2); s.write(b"+++"); until(rb"\r\nOK\r\n", 4)
    m = re.search(r"memory: (\d+), largest piece: (\d+)", at("ATI")); at("ATH")
    assert int(m.group(1)) > 6000, m.group(0)
    return "%s bytes free while connected, largest piece %s" % m.groups()
def bad(host, why):
    def f():
        for tries in range(1, 5):                           # badssl.com is often slow, for any computer
            got = at("ATDT tls:" + host, END, 40)
            if "NO ANSWER" not in got: break
        assert "CONNECT" not in got, "it CONNECTED"
        said = re.search(r"Not connected: (.*?)\r", got); assert said and why in said.group(1), got.strip()
        return said.group(1) + (" (no answer %d times before)" % (tries - 1) if tries > 1 else "")
    return f
TESTS = {
    "memory": memory,
    "example": good("example.com"), "letsencrypt": good("letsencrypt.org", "/robots.txt"), "github": good("api.github.com", "/zen"),
    "wikipedia": good("en.wikipedia.org", "/", "HTTP/1.1 301"),
    "sha_rsa4096": good("rsa4096.badssl.com"), "ecc384": good("ecc384.badssl.com"),
    "expired": bad("expired.badssl.com", "expired"), "wrong_name": bad("wrong.host.badssl.com", "another name"),
    "self_signed": bad("self-signed.badssl.com", "known authority"), "untrusted": bad("untrusted-root.badssl.com", "known authority"),
}
words = sys.argv[2:]; failed = 0
time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\rATH\r"); time.sleep(0.5)      # from an earlier run
at("AT")
for n, f in TESTS.items():
    if words and not any(w in n for w in words): continue
    start = time.time()
    try: note, ok = f(), "ok  "
    except Exception as e:
        note, ok, failed = type(e).__name__ + " " + str(e), "FAIL", failed + 1
        time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\rATH\r"); time.sleep(0.5)
    print("%s  %-12s %5.1fs  %s" % (ok, n, time.time() - start, note), flush=True)
i = at("ATI"); print(re.search(r"Free memory.*?\r", i).group(0)); sys.exit(failed > 0)
