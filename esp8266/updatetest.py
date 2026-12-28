#!/usr/bin/env python3
"""Tests updates over WiFi on a running ESP-HushWiFi modem: files it must refuse, then one it
must install.   updatetest.py PORT [only words of test names]      (needs pyserial and the signing key)
For an ESP32: CHIP=esp32 (or esp32s3, esp32c3) in the environment."""
import hashlib, http.server, os, re, socket, subprocess, sys, tempfile, threading, time
import serial
from ready import ready
import sign

HERE = os.path.dirname(os.path.abspath(__file__))
CHIP = os.environ.get("CHIP", "esp8266")
def built(chip): return os.path.join(HERE, "../build/%s/out/modem.ino.bin" % chip)
image = open(built(CHIP), "rb").read()
good = sign.sign(image)
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9)); IP = lan.getsockname()[0]

def at(cmd, want=rb"\r\n(OK|ERROR|NO DIALTONE)\r\n", t=30):
    time.sleep(0.1); s.reset_input_buffer(); s.write(cmd.encode() + b"\r"); got = b""; end = time.time() + t
    while time.time() < end:
        got += s.read(500)
        if re.search(want, got): return got.decode("latin1")
    raise AssertionError("waited too long: %r" % got[-300:])

def changed(at_, bit=1): b = bytearray(good); b[at_] ^= bit; return bytes(b)
def other_key():
    f = tempfile.NamedTemporaryFile(suffix=".pem"); subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", f.name], check=True)
    mine, sign.KEY = sign.KEY, f.name
    try: return sign.sign(image)
    finally: sign.KEY = mine
files = {
    "image_changed": (changed(200000), "not signed"),
    "signature_changed": (changed(-10), "not signed"),
    "build_changed": (changed(-72 + 3, 4), "not signed"),
    "other_key": (other_key(), "not signed"),
    "older_build": (sign.sign(image, 1), "older"),
    "not_signed": (image, "damaged"),
    "cut_off": (good, "cut off"),
    "small": (b"hello", "not firmware"),
}
other = "esp32" if CHIP == "esp8266" else "esp8266"
if os.path.exists(built(other)):                             # signed with the right key, but for another chip
    files["other_chip"] = (sign.sign(open(built(other), "rb").read()), "not firmware" if CHIP == "esp8266" else "not signed")
class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        name = self.path[1:]
        data = good if name == "good" else files[name][0] if name in files else None
        if data is None: self.send_error(404); return
        self.send_response(200); self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data[:250000] if name == "cut_off" else data)
    def log_message(self, *a): pass
web = http.server.ThreadingHTTPServer((IP, 0), Web); threading.Thread(target=web.serve_forever, daemon=True).start()
URL = "AT$UPDATE=http://%s:%d/" % (IP, web.server_port)

words = sys.argv[2:]; bad = 0
def check(name, f):
    global bad
    if words and not any(w in name for w in words): return
    start = time.time()
    try: note, ok = f() or "", True
    except AssertionError as e: note, ok, bad = str(e), False, bad + 1
    print("%s  %-18s %5.1fs  %s" % ("ok  " if ok else "FAIL", name, time.time() - start, note), flush=True)
def refuse(name, why):
    def f():
        got = at(URL + name); assert "Not updated" in got and why in got and "ERROR" in got, got
        return re.search(r"Not updated: (.*?)\r", got).group(1)
    return f
def install():
    before = at("ATI"); got = at(URL + "good"); assert "Install" in got, got       # an ESP8266 is still installing, an ESP32 is done
    start = time.time(); end = start + 40; up = None
    while time.time() < end and not up:
        try: i = at("ATI", rb"\r\nOK\r\n", 1); up = time.time() - start
        except AssertionError: pass
    assert up, "it did not come back"
    while "dBm" not in i and time.time() < end: time.sleep(1); i = at("ATI")
    assert "dBm" in i, "no WiFi after the update: " + i
    return "back after %.0fs, on WiFi, last start: %s" % (up, re.search(r"last start: (.*?)\r", i).group(1))
at("AT")
for n, (d, why) in files.items(): check(n, refuse(n, why))
check("missing", refuse("nothere", "does not have"))
check("install", install)
sys.exit(bad > 0)
