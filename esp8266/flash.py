#!/usr/bin/env python3
"""Puts firmware on an ESP8266 whose USB adapter cannot reset it (an ESP-01 stick).

  flash.py PORT FILE.bin          asks a running c64modem to wait for new firmware (AT$UPDATE)
  flash.py PORT FILE.bin --wait   waits until the chip is plugged in again in programming mode

Needs esptool 4. The adapter allows one conversation per start, so all of it happens in one.
"""
import fcntl, os, sys, termios, time, warnings
warnings.filterwarnings("ignore")
import esptool, serial

port, image = sys.argv[1:3]
def log(*a): print(time.strftime("%H:%M:%S"), *a, flush=True)
def lock(p): fcntl.ioctl(p.fileno(), termios.TIOCEXCL)      # a terminal program would spoil the writing
def replugged():
    log("waiting: unplug the chip, then plug it in in programming mode")
    start = time.time()
    for there in (False, True):
        while os.path.exists(port) != there:
            if time.time() - start > 3600: sys.exit("nothing was plugged in")
            time.sleep(0.1)
    time.sleep(1.5)

def write():
    esp = esptool.detect_chip(port, 115200, "no_reset", False, 5)
    lock(esp._port)
    esp = esp.run_stub()
    esptool.main(["--chip", "esp8266", "--no-stub", "--before", "no_reset", "--after", "soft_reset", "write_flash",
                  "--flash_mode", "dout", "--flash_size", "1MB", "0", image], esp)
    p = esp._port; p.flush(); time.sleep(0.2)      # or the change of speed spoils the restart command
    p.baudrate = 19200; p.timeout = 0.2; got = b""; end = time.time() + 5
    while time.time() < end: got += p.read(500)
    log("FLASHED; it says", got[-120:])
    p.close()

if "--wait" in sys.argv:
    while True:
        replugged()
        try: write(); break
        except Exception as e: log("that did not work, try again:", type(e).__name__, e)
else:
    for baud in (19200, 115200, 9600, 38400, 57600, 2400, 1200, 4800, 300):
        s = serial.Serial(); s.port = port; s.baudrate = baud; s.timeout = 1; s.dtr = False; s.rts = False; s.open()
        s.write(b"\r"); time.sleep(0.1); s.reset_input_buffer(); s.write(b"AT$UPDATE\r"); got = s.read_until(b"OK\r\n"); s.close()
        if got.endswith(b"OK\r\n"): break
    else: sys.exit("no c64modem answers: use --wait")
    time.sleep(1)
    write()
