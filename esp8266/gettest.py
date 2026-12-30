#!/usr/bin/env python3
"""Tests AT$GET on a running ESP-HushWiFi modem: against a small web server here, which also
misbehaves, then against public ones.   gettest.py PORT [words of names]      (needs pyserial)"""
import re, socket, sys, threading, time
import serial
from ready import ready
s = serial.Serial(); s.port = sys.argv[1]; s.baudrate = 19200; s.timeout = 0.05; s.dtr = False; s.rts = False; s.open(); ready(s)
lan = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); lan.connect(("192.0.2.1", 9)); IP = lan.getsockname()[0]
ALL = bytes(range(256)) * 12                                # every byte value must come through unchanged
def sized(b, more=""): return ("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (len(b), more)).encode() + b
def chunks(b, n, end=b"0\r\n\r\n"):
    return b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"".join(b"%x;x=y\r\n%s\r\n" % (len(b[i:i + n]), b[i:i + n]) for i in range(0, len(b), n)) + end
def to(where, code=302): return ("HTTP/1.1 %d Moved\r\nLocation: %s\r\nContent-Length: 0\r\n\r\n" % (code, where)).encode()
PAGES = {
    "/all": sized(ALL), "/chunks": chunks(ALL, 700), "/small_chunks": chunks(ALL[:600], 7), "/none": sized(b""),
    "/no_size": b"HTTP/1.0 200 OK\r\n\r\n" + ALL, "/cut": sized(ALL)[:-100], "/cut_chunks": chunks(ALL, 700, b""),
    "/bad_chunk": chunks(ALL[:700], 700, b"zz\r\n"), "/missing": b"HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\n\r\nnope",
    "/dir/rel": to("../all?a=b"), "/dir/file": to("next"), "/dir/next": sized(b"next"), "/abs": to("/all", 301), "/loop": to("/loop"),
    "/query?x=http://y": sized(b"query"), "/ask": to("?x=http://y"), "/ask?x=http://y": sized(b"asked"),
    "/nowhere": b"HTTP/1.1 302 Moved\r\n\r\n", "/evil": to("/a\rX-Evil: 1"), "/ftp": to("ftp://example.com/"),
    "/long_header": sized(b"fine", "X-Long: " + "x" * 15000 + "\r\n"), "/endless": b"HTTP/1.1 200 OK\r\nX: " + b"x" * 60000,
    "/junk": b"SSH-2.0-hello\r\n", "/empty": b"", "/early": b"HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\n" + sized(b"late"),
    "/a%20b": sized(b"space"), "/slow": None, "/big": sized(b"0123456789" * 20000),
}
seen = []
def serve(c):
    try:
        c.settimeout(20); q = b""
        while b"\r\n\r\n" not in q:
            b = c.recv(2000)
            if not b: return
            q += b
        path = q.split()[1].decode(); seen.append(q.decode())
        if path == "/../all?a=b" or path == "/dir/../all?a=b": path = "/all"
        if path == "/silent": time.sleep(18); return
        if path == "/slow":
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")
            for b in b"abc": time.sleep(3); c.sendall(bytes([b]))
        else: c.sendall(PAGES.get(path, PAGES["/missing"]))
        c.shutdown(socket.SHUT_WR)
        while c.recv(100): pass
    except OSError: pass
    finally: c.close()
web = socket.create_server((IP, 0)); PORT = web.getsockname()[1]
def accept():
    while True: threading.Thread(target=serve, args=(web.accept()[0],), daemon=True).start()
threading.Thread(target=accept, daemon=True).start()

HEAD = rb"\r\nHTTP (\d+)(?:, (\d+) bytes)?\r\nCONNECT \d+\r\n"
def fetch(url, t=45, stop=None):
    """(status, size told, body, last word); body is None if there was none"""
    time.sleep(0.1); s.reset_input_buffer(); s.write(b"AT$GET=" + url.encode() + b"\r"); got = b""; end = time.time() + t; quiet = time.time()
    while time.time() < end:
        b = s.read(2000); got += b
        if b: quiet = time.time()
        if stop and len(got) > stop: s.write(b"\x03"); stop = None
        # the body may hold the same words, so they count only when nothing follows
        if time.time() - quiet > 0.3 and re.search(rb"\r\n(OK|ERROR|NO \w+)\r\n$", got): break
    else: raise AssertionError("waited too long: %r" % got[-200:])
    m = re.search(HEAD, got); word = got.rstrip().split(b"\r\n")[-1].decode()
    if not m: return None, None, got.decode("latin1"), word
    return int(m[1]), m[2] and int(m[2]), got[m.end():-len(word) - 4], word
def local(path): return "http://%s:%d%s" % (IP, PORT, path)
def whole(path, want, told=True):
    def f():
        code, size, body, word = fetch(local(path))
        assert (code, word) == (200, "OK"), (code, word, body[-100:])
        assert body == want, "%d bytes came, not the right ones: %r" % (len(body), body[:60])
        assert size == (len(want) if told else None), size
    return f
def part(path):
    def f(): code, size, body, word = fetch(local(path)); assert code == 200 and word == "NO CARRIER", (code, word, body[-100:])
    return f
def no(path, why, url=None):
    def f():
        code, size, body, word = fetch(url or local(path)); assert code is None and word == "ERROR" and why in body, (code, word, body)
        return why
    return f
def stop():
    code, size, body, word = fetch(local("/big"), stop=3000); assert word == "NO CARRIER" and len(body) < 9000, (word, len(body))
    return "stopped after %d bytes" % len(body)
def request():
    seen.clear(); fetch(local("/a b#part")); q = seen[0]
    assert q.startswith("GET /a%%20b HTTP/1.1\r\nHost: %s:%d\r\n" % (IP, PORT)), q
def public(url, want):
    def f():
        for _ in range(3):
            code, size, body, word = fetch(url)
            if word != "NO ANSWER": break
        assert code == 200 and word == "OK" and want in body, (code, word, body[-200:])
        return "%d bytes" % len(body)
    return f
def memory():
    s.reset_input_buffer(); s.write(b"ATI\r"); time.sleep(0.8); return int(re.search(rb"memory: (\d+)", s.read(1000))[1])
TESTS = {
    "all_bytes": whole("/all", ALL), "chunks": whole("/chunks", ALL, False), "small_chunks": whole("/small_chunks", ALL[:600], False),
    "empty_page": whole("/none", b""), "no_size": whole("/no_size", ALL, False), "cut_off": part("/cut"), "cut_chunks": part("/cut_chunks"),
    "bad_chunk": part("/bad_chunk"), "missing": no("/missing", "HTTP 404"), "moved": whole("/abs", ALL), "moved_up": whole("/dir/rel", ALL),
    "moved_beside": whole("/dir/file", b"next"), "moved_query": whole("/ask", b"asked"), "query": whole("/query?x=http://y", b"query"),
    "moved_loop": no("/loop", "too many"), "moved_nowhere": no("/nowhere", "no usable"), "moved_evil": no("/evil", "Say AT$GET"),
    "moved_ftp": no("/ftp", "Say AT$GET"), "long_header": whole("/long_header", b"fine"), "endless_header": no("/endless", "makes no sense"),
    "junk": no("/junk", "makes no sense"), "empty_answer": no("/empty", "hung up"), "early_hints": whole("/early", b"late"),
    "silent": no("/silent", "does not answer"), "slow": whole("/slow", b"abc"), "request": request, "stop": stop, "bad_url": no("", "Say AT$GET", "ftp://x/"), "bad_user": no("", "Say AT$GET", "http://a@b/"),
    "tls": public("https://example.com", b"</html>"), "tls_moved": public("http://github.com/robots.txt", b"User-agent"),
    "tls_wikipedia": public("en.wikipedia.org/w/api.php?action=query&meta=siteinfo&format=json", b'"sitename":"Wikipedia"'),
}
s.write(b"\x03"); time.sleep(1.2); s.write(b"+++"); time.sleep(1.3); s.write(b"\rATH\r"); time.sleep(0.5)      # from an earlier run
before = memory(); words = sys.argv[2:]; failed = 0
for n, f in TESTS.items():
    if words and not any(w in n for w in words): continue
    start = time.time()
    try: note, ok = f() or "", "ok  "
    except AssertionError as e: note, ok, failed = str(e), "FAIL", failed + 1
    print("%s  %-15s %5.1fs  %s" % (ok, n, time.time() - start, note), flush=True)
after = memory(); print("free memory: %d before, %d after" % (before, after)); sys.exit(failed > 0)
