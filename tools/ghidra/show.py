import re, sys, os

import os
PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "docs", "analysis", "all_funcs.txt")

if not os.path.exists(PATH):
    sys.exit("no dump yet: " + PATH)

text = open(PATH, encoding="utf-8", errors="replace").read()
blocks = {}
for m in re.finditer(r"// ==== FUNC rva=0x([0-9a-f]+) va=\S+ name=(\S+) size=(\d+)\n(.*?)(?=\n// ==== FUNC |\Z)",
                     text, re.S):
    rva = int(m.group(1), 16)
    blocks[rva] = (m.group(2), int(m.group(3)), m.group(4))

print("blocks:", len(blocks), "file bytes:", len(text))


def show(rva, maxlines=400):
    b = blocks.get(rva)
    if not b:
        # nearest
        cand = sorted(blocks, key=lambda k: abs(k - rva))[:3]
        print("!! 0x%x not found; nearest: %s" % (rva, ["0x%x" % c for c in cand]))
        return
    name, size, code = b
    lines = code.splitlines()
    print("\n" + "=" * 78)
    print("FUNC 0x%x  %s  size=%d  lines=%d" % (rva, name, size, len(lines)))
    print("=" * 78)
    for ln in lines[:maxlines]:
        print(ln)
    if len(lines) > maxlines:
        print("... (%d more lines)" % (len(lines) - maxlines))


if __name__ == "__main__":
    if len(sys.argv) == 1:
        # index by size desc to find the interesting big ones
        for rva, (name, size, code) in sorted(blocks.items(), key=lambda kv: -kv[1][1])[:40]:
            print("0x%-7x %-24s %5d" % (rva, name, size))
    for a in sys.argv[1:]:
        show(int(a, 0))