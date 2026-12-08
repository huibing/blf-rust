import json, re, sys, struct, collections
import pefile, bdis

funcs = bdis.funcs
strs = bdis.strs
edges = bdis.edges
drefs = bdis.drefs
iatc = bdis.iatc
iat = bdis.iat

# reverse indexes
callers = collections.defaultdict(set)
for f, cs in edges.items():
    for c in cs:
        callers[c].add(f)

xref_str = collections.defaultdict(set)
for f, rs in drefs.items():
    for r in rs:
        if r in strs:
            xref_str[r].add(f)


def who(f):
    nm = bdis.fname(f)
    return nm or ("sub_%x" % f)


def cmd_s(pat, limit=60):
    rx = re.compile(pat, re.I)
    n = 0
    for a, s in sorted(strs.items()):
        if rx.search(s):
            refs = sorted(xref_str.get(a, []))
            print("%08x  %-70r  refs: %s" % (a, s[:70], ", ".join(who(r) for r in refs[:6]) or "-"))
            n += 1
            if n >= limit:
                break
    print("-- %d shown" % n)


def cmd_x(rva):
    print("data xrefs to %08x (%r):" % (rva, strs.get(rva, "")))
    for f in sorted(xref_str.get(rva, [])):
        print("   ", who(f))


def cmd_callers(rva):
    print("callers of %s:" % who(rva))
    for f in sorted(callers.get(rva, [])):
        print("   ", who(f))


def cmd_callees(rva):
    print("callees of %s:" % who(rva))
    for c in sorted(edges.get(rva, [])):
        print("   ", who(c))
    if iatc.get(rva):
        print("   imports:", sorted(iatc[rva]))


def cmd_f(rva, n=0x400):
    bdis.dump(rva, n, raw=True)


def cmd_iat(pat):
    rx = re.compile(pat, re.I)
    for f in sorted(edges):
        hits = [x for x in iatc.get(f, []) if rx.search("%s!%s" % x)]
        if hits:
            print("%-28s %s" % (who(f), ", ".join("%s!%s" % h for h in sorted(hits))))


if __name__ == "__main__":
    c = sys.argv[1]
    a = sys.argv[2] if len(sys.argv) > 2 else ""
    if c == "s":
        cmd_s(a)
    elif c == "x":
        cmd_x(int(a, 0))
    elif c == "callers":
        cmd_callers(int(a, 0))
    elif c == "callees":
        cmd_callees(int(a, 0))
    elif c == "f":
        cmd_f(int(a, 0))
    elif c == "iat":
        cmd_iat(a)