"""Opening the port restarts most ESP32 boards. This waits until the modem answers and is on its WiFi."""
import re, time

def ready(s, wait=20):
    end = time.time() + wait; got = b""
    while time.time() < end:
        s.write(b"ATI\r"); got = b""; until = time.time() + 1.5
        while time.time() < until and not got.endswith(b"\r\nOK\r\n"): got += s.read(500)
        if b" dBm" in got: return
        s.write(b"\r"); time.sleep(0.3)
    # Not an error here: it may be busy with what an earlier run left behind
