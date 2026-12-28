#!/usr/bin/env python3
"""Tests a running ESP-HushWiFi modem at every usual speed: a long text, a download and an upload.
   speedtest.py PORT [speeds]      (needs pyserial; the modem is at 19200 before and after)"""
import re, socket, sys, threading, time
import serial
from ready import ready
SPEEDS = [int(x) for x in sys.argv[2:]] or [300, 1200, 2400, 4800, 9600, 38400, 57600, 115200]
data = bytes(range(256)) * 64
lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9))
web = socket.create_server((lan.getsockname()[0], 0)); HOST = "%s:%d" % web.getsockname(); came = []
def serve():
    while True:
        c = web.accept()[0]; c.settimeout(20)
        try:
            q = c.recv(999)
            if q.startswith(b"GET"): n = int(q.split()[1][1:]); c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % n + data[:n])
            else:
                while q and not q.endswith(b"END"): q += c.recv(999)
                came.append(q)
        except OSError: pass
        c.close()
threading.Thread(target=serve, daemon=True).start()
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
def ask(command, want, t):
    s.reset_input_buffer(); s.write(command.encode() + b"\r"); got = b""; end = time.time() + t
    while time.time() < end:
        got += s.read(999)
        if re.search(want, got, re.S): return got
    raise AssertionError("%s: waited too long: %r" % (command, got[-200:]))
def speed(b):
    ask("AT$BAUD=%d" % b, rb"\r\nOK\r\n", 4); time.sleep(0.2); s.baudrate = b; time.sleep(0.2); ask("AT", rb"\r\nOK\r\n", 4)
bad = 0
for b in SPEEDS:
    start = time.time()
    try:
        speed(b); n = max(200, min(8000, b // 2))               # more than the four seconds after which the chip's watchdog bites
        help_ = ask("AT?", rb"AT\$FACTORY\r\n\r\nOK\r\n", 40); assert b"AT$KEY" in help_
        got = ask("AT$GET=http://%s/%d" % (HOST, n), rb"CONNECT \d+\r\n.{%d}\r\n(OK|NO CARRIER)\r\n" % n, 30); assert data[:n] + b"\r\nOK\r\n" in got, "wrong data"
        ask("ATDT " + HOST, rb"CONNECT \d+\r\n", 10); up = data[:n // 4].replace(b"+", b""); s.write(up + b"END")
        end = time.time() + 20
        while not came and time.time() < end: time.sleep(0.05)
        assert came and came.pop() == up + b"END", "the upload was wrong"
        time.sleep(0.6); print("ok    %6d baud %5.1fs  %d bytes down, %d up" % (b, time.time() - start, n, len(up)), flush=True)
    except AssertionError as e: bad += 1; print("FAIL  %6d baud  %s" % (b, str(e)[:300]), flush=True); time.sleep(3)
speed(19200); sys.exit(bad > 0)
