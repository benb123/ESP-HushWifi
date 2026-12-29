#!/usr/bin/env python3
"""Tests AT$SELECT and the break that ends it, on a running ESP-HushWiFi modem.
   selecttest.py PORT      (needs pyserial; the modem is at 19200)
It cannot see the select pins, or whether TX is let go: use a meter for those."""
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
def back(what): brk(400); got = heard(1); assert b"OK" in got, "%s: no OK after the break: %r" % (what, got); assert b"OK" in ask(b"AT\r"), what
def each():
    for n in b"0123": assert b"OK" in ask(b"AT$SELECT=%c\r" % n); silent("selected"); back("selected")
def other_speeds():
    assert b"OK" in ask(b"AT$SELECT=1\r")
    for baud in (300, 1200, 31250, 115200):                 # zeros are the longest LOW that data can be
        s.baudrate = baud; s.write((bytes(range(256)) * 9 + bytes(999))[-baud // 10:]); s.flush(); time.sleep(0.1)
        s.baudrate = 19200; silent("after data at %d" % baud)
    back("other speeds")
def short_break(): assert b"OK" in ask(b"AT$SELECT=1\r"); brk(100); silent("a break of 100ms"); back("short break")
def long_quiet(): assert b"OK" in ask(b"AT$SELECT=1\r"); time.sleep(3); silent("after a long silence"); back("long silence")
def wrong(): assert all(b"ERROR" in ask(b"AT$SELECT" + x + b"\r") for x in (b"", b"=", b"=4", b"=11", b"=x"))
bad = 0
for test in (each, other_speeds, short_break, long_quiet, wrong):
    try: test(); print("ok  ", test.__name__, flush=True)
    except AssertionError as e: bad += 1; print("BAD ", test.__name__, e, flush=True); brk(400); heard(1)
sys.exit(bad > 0)
