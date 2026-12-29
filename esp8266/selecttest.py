#!/usr/bin/env python3
"""Tests AT$SELECT, and AT$HIGHZ with the break that ends it, on a running ESP-HushWiFi modem.
   selecttest.py PORT      (needs pyserial; the modem is at 19200)
It leaves AT$BRKMS at 10. It cannot see the select pins, or whether TX is let go: use a meter for those."""
import sys, time
import serial
from ready import ready
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
def heard(t):
    got = b""; end = time.time() + t
    while time.time() < end: got += s.read(999)
    return got
def ask(c, t=1): s.reset_input_buffer(); s.write(c); return heard(t)
def brk(ms): s.reset_input_buffer(); s.break_condition = True; time.sleep(ms / 1000); s.break_condition = False
def silent(what): got = ask(b"AT\r"); assert b"OK" not in got, "%s: it answered %r" % (what, got)
def back(what, ms=20): brk(ms); got = heard(0.5); assert got == b"\r\nOK\r\n", "%s: not just OK after the break (did it restart?): %r" % (what, got); assert b"OK" in ask(b"AT\r"), what
def select():
    """The modem stays in use"""
    for n in b"01230": assert b"OK" in ask(b"AT$SELECT=%c\r" % n, 0.4); assert b"OK" in ask(b"AT\r", 0.4), "silent after AT$SELECT"
def highz():
    for x in (b"", b"=0", b"=1", b"=2", b"=3"): assert b"OK" in ask(b"AT$HIGHZ" + x + b"\r"); silent("AT$HIGHZ" + x.decode()); back("AT$HIGHZ" + x.decode())
def other_speeds():
    assert b"OK" in ask(b"AT$HIGHZ=1\r")
    for baud in (1200, 9600, 31250, 115200):                 # zeros are the longest LOW that data can be
        s.baudrate = baud; s.write((bytes(range(256)) * 9 + bytes(999))[-baud // 10:]); s.flush(); time.sleep(0.1)
        s.baudrate = 19200; silent("after data at %d" % baud)
    back("other speeds")
def short_break(): assert b"OK" in ask(b"AT$HIGHZ=1\r"); brk(3); silent("a break of 3ms"); back("short break")
def long_quiet(): assert b"OK" in ask(b"AT$HIGHZ=1\r"); time.sleep(3); silent("after a long silence"); back("long silence")
def length():
    """AT$BRKMS: 40 for 300 baud, 1 for MIDI"""
    for n, baud, short, long in ((40, 300, 20, 50), (1, 31250, 0, 5)):
        assert b"OK" in ask(b"AT$BRKMS=%d\r" % n) and b"OK" in ask(b"AT$HIGHZ=1\r"); s.baudrate = baud
        s.write(bytes(40) + bytes(range(0, 256, 9))); s.flush(); time.sleep(0.1); s.baudrate = 19200; silent("data at %d" % baud)
        if short: brk(short); silent("a break of %dms" % short)
        back("AT$BRKMS=%d" % n, long)
    assert b"OK" in ask(b"AT$BRKMS=10\r") and b"break: 10 ms" in ask(b"ATI\r")
def wrong(): assert all(b"ERROR" in ask(b"AT$" + x + b"\r", 0.4) for x in (b"SELECT", b"SELECT=", b"SELECT=4", b"SELECT=11", b"SELECT=x", b"HIGHZ=", b"HIGHZ=4", b"HIGHZ=11", b"HIGHZX", b"BRKMS", b"BRKMS=0", b"BRKMS=3", b"BRKMS=400", b"BRKMS=x", b"HIGHZGPIO=", b"HIGHZGPIO=x", b"HIGHZGPIO=3", b"HIGHZGPIO=6", b"HIGHZGPIO=99"))
bad = 0
for test in (select, highz, other_speeds, short_break, long_quiet, length, wrong):
    try: test(); print("ok  ", test.__name__, flush=True)
    except AssertionError as e: bad += 1; print("BAD ", test.__name__, e, flush=True); brk(400); heard(1)
sys.exit(bad > 0)
