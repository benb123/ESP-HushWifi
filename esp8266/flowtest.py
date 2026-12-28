#!/usr/bin/env python3
"""Tests AT$FLOW, Control-S and Control-Q, on a running ESP-HushWiFi modem.
   flowtest.py PORT      (needs pyserial; the modem is at 19200)"""
import re, socket, sys, threading, time
import serial
from ready import ready
STOP, GO = b"\x13", b"\x11"
data = bytes(range(256)) * 36
lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9))
web = socket.create_server((lan.getsockname()[0], 0)); HOST = "%s:%d" % web.getsockname(); came = [b""]
def one(c):
    c.settimeout(60)
    try:
        q = c.recv(999)
        while 0 < len(q) < 4: q += c.recv(999)
        if q.startswith(b"GET"): c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(data) + data)
        elif q.startswith(b"send"): c.sendall(data)
        elif q.startswith(b"keep"):
            came[0] = q
            while not came[0].endswith(b"END"): came[0] += c.recv(999)
    except OSError: pass
    c.close()
def serve():
    while True: threading.Thread(target=one, args=(web.accept()[0],), daemon=True).start()
threading.Thread(target=serve, daemon=True).start()
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.02; s.dtr = False; s.rts = False; s.open(); ready(s)
def until(want, t=10):
    got = b""; end = time.time() + t
    while time.time() < end:
        got += s.read(1)
        if want in got[-len(want) - 2:]: return got
    raise AssertionError("waited too long for %r: %r" % (want, got[-100:]))
def ask(c, want=b"\r\nOK\r\n", t=10): s.reset_input_buffer(); s.write(c.encode() + b"\r"); return until(want, t)
def collect(t):
    got = b""; end = time.time() + t
    while time.time() < end: got += s.read(4000)
    return got
def paused_stream(total, end_word):
    """Pauses again and again; returns all that came and the most that came after a stop"""
    got = b""; worst = 0; last = time.time()
    while not got.endswith(end_word):
        got += collect(0.25); s.write(STOP)
        late = collect(0.12); got += late                   # still under way, in the USB adapter too
        still = collect(0.35); assert not still, "%d bytes came during a pause" % len(still)
        worst = max(worst, len(late)); s.write(GO); assert time.time() - last < 45, "too slow"
    assert got[:len(got) - len(end_word)] == data[:total], "wrong data: %d bytes" % len(got)
    return worst
def download(): ask("AT$GET=http://" + HOST + "/", b"CONNECT 19200\r\n"); return "%d bytes at most after a stop" % paused_stream(len(data), b"\r\nOK\r\n")
def connection(): ask("ATDT " + HOST, b"CONNECT 19200\r\n"); s.write(b"send"); return "%d bytes at most after a stop" % paused_stream(len(data), b"\r\nNO CARRIER\r\n")
def not_sent_on():
    ask("ATDT " + HOST, b"CONNECT 19200\r\n"); s.write(b"keep" + STOP + b"a" + GO + b"bEND"); until(b"NO CARRIER\r\n"); assert came[0] == b"keepabEND", came[0]
def off_passes_all():
    ask("AT$FLOW=0"); ask("ATDT " + HOST, b"CONNECT 19200\r\n"); s.write(b"keep" + STOP + GO + b"END"); until(b"NO CARRIER\r\n"); ask("AT$FLOW=1"); assert came[0] == b"keep" + STOP + GO + b"END", came[0]
def terminal_was_reset():
    """Return, Control-C and +++ get an answer although nobody says Control-Q"""
    s.write(STOP); time.sleep(0.2); ask("AT")
    ask("AT$GET=http://" + HOST + "/", b"CONNECT 19200\r\n"); s.write(STOP); collect(0.5); s.write(b"\x03"); until(b"NO CARRIER\r\n")
    ask("ATDT " + HOST, b"CONNECT 19200\r\n"); s.write(b"send" + STOP); collect(1.3); s.write(b"+++"); until(b"\r\nOK\r\n"); s.write(b"ATH\r"); until(b"\r\nOK\r\n")
def long_text(): s.write(b"AT?\r"); time.sleep(0.1); s.write(STOP); a = collect(0.3); assert not collect(0.5); s.write(GO); a += until(b"\r\nOK\r\n"); assert b"AT$KEY" in a and b"AT$FACTORY" in a, a
def full_speed(): start = time.time(); ask("AT$GET=http://" + HOST + "/", b"CONNECT 19200\r\n"); t = time.time(); n = 0; got = until(b"\r\nOK\r\n", 30); v = len(data) / (time.time() - t); assert v > 1700, "%d a second" % v; return "%d bytes a second of 1920" % v
def remembered(): assert b"flow control: Control-S" in ask("ATI")
bad = 0; ask("AT$FLOW=1")
for f in (remembered, full_speed, download, connection, not_sent_on, off_passes_all, long_text, terminal_was_reset):
    start = time.time()
    try: note, ok = f() or "", "ok  "
    except AssertionError as e: note, ok, bad = str(e)[:300], "FAIL", bad + 1; s.write(GO); time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\x03\rATH\r"); time.sleep(1)
    print("%s  %-15s %5.1fs  %s" % (ok, f.__name__, time.time() - start, note), flush=True)
ask("AT$FLOW=0"); sys.exit(bad > 0)
