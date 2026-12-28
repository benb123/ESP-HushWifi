#!/usr/bin/env python3
"""The computer's end of sshbench.ino: passes the ESP8266's SSH connection on to a server.

  sshbench.py PORT MHZ USER KEYFILE HOST:PORT COMMAND...      (needs pyserial)
"""
import os, select, socket, sys, time
import serial

port, mhz, user, keyfile, server, *command = sys.argv[1:]
s = serial.Serial(); s.port = port; s.baudrate = 115200; s.timeout = 0; s.dtr = False; s.rts = False
s.open()
buf, end = b"", time.time() + 15
while b"SSHBENCH\n" not in buf:
    if time.time() > end: sys.exit("the ESP8266 is not running sshbench: %r" % buf[-200:])
    buf += s.read(500); time.sleep(0.01)
key = open(keyfile).read().strip()
host, p = server.rsplit(":", 1)
net = socket.create_connection((host, int(p)))
s.write(("%s %s %s %s %s\n" % (mhz, user, key, os.urandom(32).hex(), " ".join(command))).encode())
buf, started, end = b"", False, time.time() + 90
hidden = False
while time.time() < end:
    ready = select.select([s] + ([] if hidden else [net]), [], [], 0.2)[0]
    if net in ready:
        d = net.recv(1024)
        if d: s.write(d)
        else: hidden = True
    if s in ready: buf += s.read(4096)
    if not started:
        # the last banners may still be on their way
        while buf.startswith(b"SSHBENCH\n"): buf = buf[9:]
        if len(buf) < 9: continue
        started = True
    while len(buf) >= 2 and len(buf) >= 2 + buf[1]:
        kind, d, buf = buf[:1], buf[2:2 + buf[1]], buf[2 + buf[1]:]
        if kind == b"N":
            try: net.sendall(d)
            except OSError: pass
        elif kind == b"T":
            if d == b"\nEND\n": sys.exit(0)
            sys.stdout.write(d.decode("latin1")); sys.stdout.flush()
        else: sys.exit("lost the thread: %r" % (kind + d)[:80])
sys.exit("no end")
