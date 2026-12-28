#!/usr/bin/env python3
"""Makes certs.h, the authorities that TLS connections trust, from Mozilla's list.

  gencerts.py cacert.pem      (from https://curl.se/ca/cacert.pem, or the certifi package)

Of each certificate only the hash of its name and its public key are kept: that is all that
checking a server needs.
"""
import base64, hashlib, os, re, sys, time

def tlv(b, at):
    """The element at this place: (tag, start of contents, end)"""
    n = b[at + 1]; p = at + 2
    if n & 0x80: k = n & 0x7F; n = int.from_bytes(b[p:p + k], "big"); p += k
    return b[at], p, p + n
def inside(b, start, end):
    out = []
    while start < end: t, p, e = tlv(b, start); out.append((t, start, p, e)); start = e
    return out

CURVES = {bytes.fromhex("2a8648ce3d030107"): 23, bytes.fromhex("2b81040022"): 24, bytes.fromhex("2b81040023"): 25}
RSA = bytes.fromhex("2a864886f70d010101")
data, rows, skipped = b"", [], 0
for m in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END", open(sys.argv[1]).read(), re.S):
    der = base64.b64decode(m)
    _, p, e = tlv(der, 0); tbs = inside(der, p, e)[0]
    f = inside(der, tbs[2], tbs[3])
    if f[0][0] == 0xA0: f = f[1:]                       # version
    subject, spki = f[4], f[5]
    alg, bits = inside(der, spki[2], spki[3])[:2]
    oids = [der[a:b] for t, _, a, b in inside(der, alg[2], alg[3]) if t == 6]
    key = der[bits[2] + 1:bits[3]]
    if oids[0] == RSA:
        _, a, b = tlv(key, 0); n, x = inside(key, a, b)
        exponent = int.from_bytes(key[x[2]:x[3]], "big")
        assert exponent == 65537 or exponent < 65536
        kind, key = 0, key[n[2]:n[3]].lstrip(b"\0")
        if len(key) > 512: skipped += 1; continue
    else: kind, exponent = CURVES[oids[1]], 0
    # BearSSL looks an authority up by the SHA-256 of its whole name element
    rows.append((hashlib.sha256(der[subject[1]:subject[3]]).digest(), kind, len(data), len(key), exponent % 65537)); data += key

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "certs.h")
with open(out, "w") as f:
    f.write("// Made by gencerts.py on %s from Mozilla's list of certificate authorities,\n"
            "// https://hg.mozilla.org/projects/nss/raw-file/tip/lib/ckfw/builtins/certdata.txt\n//\n"
            "// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0. If a copy\n"
            "// of the MPL was not distributed with this file, You can obtain one at\n"
            "// https://mozilla.org/MPL/2.0/. (Only this file: the rest of the project has its own licence.)\n\n"
            "#define CERTS_TIME %dll     // no clock earlier than this can be right\n"
            "// name: SHA-256 of the subject; kind: 0 RSA, else BearSSL's curve number; e: 0 for 65537\n"
            "struct Authority { uint8_t name[32]; uint16_t kind, at, len, e; };\n"
            "static const Authority AUTHORITIES[] PROGMEM = {\n" % (time.strftime("%Y-%m-%d"), int(time.time()) // 86400 * 86400))
    for h, k, a, n, x in rows: f.write("{{%s},%d,%d,%d,%d},\n" % (",".join("%d" % b for b in h), k, a, n, x))
    f.write("};\nstatic const uint8_t AUTHORITY_KEYS[] PROGMEM = {\n")
    for i in range(0, len(data), 32): f.write(",".join("%d" % b for b in data[i:i + 32]) + ",\n")
    f.write("};\n")
print("%d authorities, %d bytes, %d skipped" % (len(rows), len(rows) * 40 + len(data), skipped))
