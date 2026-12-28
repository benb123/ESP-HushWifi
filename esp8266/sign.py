#!/usr/bin/env python3
"""Signs firmware, so that a modem takes it over WiFi (AT$UPDATE=http://...).

  sign.py --keygen           makes a signing key, and update_key.h with its public half
  sign.py IN.bin OUT.bin     signs; build.sh does this by itself if there is a key

The private key stays in ~/.hushwifi/signing.pem (or $HUSHWIFI_KEY). Whoever has it can put
firmware on every modem built with its public half; without it those modems can only be updated
over the cable. Needs the openssl command.

A signed file is the image, a 4 byte build number, a 64 byte ECDSA P-256 signature and the length
of those two (68, 4 bytes, low byte first). The signature covers
SHA-256(SHA-256(image) + "HushWiFi update 1" + build number). For an ESP32 the text goes on with a
space and the chip's name, so that no modem takes the firmware of another chip.
"""
import hashlib, os, re, struct, subprocess, sys

KEY = os.environ.get("HUSHWIFI_KEY", os.path.expanduser("~/.hushwifi/signing.pem"))
HEADER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "update_key.h")

def ssl(*a, data=None): return subprocess.run(["openssl", *a], input=data, capture_output=True, check=True).stdout
def point(): return ssl("ec", "-in", KEY, "-pubout", "-outform", "DER")[-65:]

def keygen():
    if not os.path.exists(KEY):
        os.makedirs(os.path.dirname(KEY), 0o700, exist_ok=True)
        old = os.umask(0o077)
        ssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", KEY)
        os.umask(old)
    p = point()
    assert len(p) == 65 and p[0] == 4
    rows = ["    " + ", ".join("0x%02x" % b for b in p[i:i + 13]) + "," for i in range(0, 65, 13)]
    with open(HEADER, "w") as f:
        f.write("// Made by sign.py --keygen: firmware from WiFi must be signed with the other half of this key\n"
                "static const uint8_t UPDATE_KEY[65] = {\n" + "\n".join(rows) + "\n};\n")
    print("key in %s, public half in %s" % (KEY, HEADER))

def sign(image, build=None):
    mark = re.search(rb"HUSHBUILD=(\d+)( esp32\w*)?\0", image)
    if build is None: build = int(mark.group(1))
    text = hashlib.sha256(image).digest() + b"HushWiFi update 1" + (mark.group(2) or b"") + struct.pack(">I", build)
    der = ssl("dgst", "-sha256", "-sign", KEY, data=text)
    n = der[3]; r = der[4:4 + n]; s = der[6 + n:]
    assert der[0] == 0x30 and der[2] == 2 and der[4 + n] == 2 and len(s) == der[5 + n]
    raw = b"".join(x.lstrip(b"\0").rjust(32, b"\0") for x in (r, s))
    return image + struct.pack(">I", build) + raw + struct.pack("<I", 68)

if __name__ == "__main__":
    if sys.argv[1:] == ["--keygen"]: keygen()
    elif len(sys.argv) == 3:
        image = open(sys.argv[1], "rb").read()
        if point() != bytes(int(x, 16) for x in re.findall(r"0x(\w\w)", open(HEADER).read())):
            sys.exit("the signing key does not belong to update_key.h")
        open(sys.argv[2], "wb").write(sign(image)); print("signed: " + sys.argv[2])
    else: sys.exit(__doc__)
