#!/usr/bin/env python3
"""Makes p384_table.h: the odd multiples 1G, 3G ... 63G of P-384's base point."""
import os
P = 2**384 - 2**128 - 2**96 + 2**32 - 1
G = (0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7,
     0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f)
def add(a, b):
    m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P) if a == b else (b[1] - a[1]) * pow(b[0] - a[0], -1, P)
    x = (m * m - a[0] - b[0]) % P
    return x, (m * (a[0] - x) - a[1]) % P
g2 = add(G, G); p = G; rows = []
for i in range(32):
    rows.append("{{" + "},{".join(",".join("0x%08x" % (v >> 32 * k & 0xffffffff) for k in range(12)) for v in p) + "}},")
    p = add(p, g2)
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "p384_table.h"), "w") as f:
    f.write("// Made by gen384.py: 1G, 3G ... 63G, x and y, low word first\nstatic const uint32_t TABLE[32][2][12] FLASH = {\n" + "\n".join(rows) + "\n};\n")
