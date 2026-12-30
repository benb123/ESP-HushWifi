#!/usr/bin/env python3
"""Tests TLS on a running ESP-HushWiFi modem, against public web servers.
   tlstest.py PORT [words of names]      (needs pyserial, and the modem on the internet)"""
import re, socket, subprocess, sys, tempfile, time
import serial
from ready import ready
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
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
    i = at("ATI"); m = re.search(r"memory: (\d+), largest piece: (\d+)", i); at("ATH"); how = re.search(r"Connected with (.*?)\r", i).group(1)
    assert int(m.group(1)) > 6000, m.group(0)
    return "%s bytes free while connected, largest piece %s; %s" % (*m.groups(), how)
def bad(host, why):
    def f():
        for tries in range(1, 5):                           # badssl.com is often slow, for any computer
            got = at("ATDT tls:" + host, END, 40)
            if "NO ANSWER" not in got: break
        assert "CONNECT" not in got, "it CONNECTED"
        said = re.search(r"Not connected: (.*?)\r", got); assert said and why in said.group(1), got.strip()
        return said.group(1) + (" (no answer %d times before)" % (tries - 1) if tries > 1 else "")
    return f
def here(why, *options):                                    # a server here, made with the openssl command
    def f():
        lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9)); ip = lan.getsockname()[0]
        with socket.create_server((ip, 0)) as x: port = x.getsockname()[1]
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=x", "-days", "2", "-keyout", d + "/k", "-out", d + "/c"], check=True, capture_output=True)
            p = subprocess.Popen(["openssl", "s_server", *options, "-accept", "%s:%d" % (ip, port), "-key", d + "/k", "-cert", d + "/c"],
                                 stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try: time.sleep(1); got = at("ATDT tls:%s:%d" % (ip, port), END, 20); assert why in got, got
            finally: p.kill(); p.wait()
        return why
    return f
TESTS = {
    "memory": memory,
    "example": good("example.com"), "letsencrypt": good("letsencrypt.org", "/robots.txt"), "github": good("api.github.com", "/zen"),
    "wikipedia": good("en.wikipedia.org", "/", "HTTP/1.1 301"),
    "sha_rsa4096": good("rsa4096.badssl.com"), "ecc384": good("ecc384.badssl.com"),
    "expired": bad("expired.badssl.com", "expired"), "wrong_name": bad("wrong.host.badssl.com", "another name"),
    "self_signed": bad("self-signed.badssl.com", "known authority"), "untrusted": bad("untrusted-root.badssl.com", "known authority"),
    # These say why the encryption was refused; with a good one the modem gets as far as the certificate
    "tls13_chacha": here("another name", "-tls1_3", "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256"),
    "tls13_aes": here("another name", "-tls1_3", "-ciphersuites", "TLS_AES_128_GCM_SHA256"),
    "tls12_chacha": here("another name", "-tls1_2", "-cipher", "ECDHE-RSA-CHACHA20-POLY1305"),
    "tls12_aes": here("another name", "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"),
    "weak_rsa": here("outdated", "-tls1_2", "-cipher", "AES128-GCM-SHA256"),
    "weak_cbc": here("outdated", "-tls1_2", "-cipher", "ECDHE-RSA-AES128-SHA256"),
}
words = sys.argv[2:]; failed = 0
s.write(b"\x03"); time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\rATH\r"); time.sleep(0.5)      # from an earlier run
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
