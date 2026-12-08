import json, re, struct, sys, collections
import pefile, bdis

pe = bdis.pe
IB = bdis.IB
funcs = bdis.funcs
strs = bdis.strs


def rdata_qwords():
    out = {}
    for s in pe.sections:
        if s.Name.rstrip(b'\0') in (b'.rdata', b'.data'):
            d = s.get_data()
            for i in range(0, len(d) - 8, 8):
                out[s.VirtualAddress + i] = struct.unpack_from('<Q', d, i)[0]
    return out


Q = rdata_qwords()


def rva_of(v):
    return v - IB if v >= IB else None


def parse_col(col_rva):
    d = bdis.read_rva(col_rva, 24)
    if len(d) < 20:
        return None
    sig, off, cdoff, td, cd = struct.unpack_from('<IIIII', d, 0)
    if sig != 1:
        return None
    return off, td, cd


def td_name(td_rva):
    d = bdis.read_rva(td_rva + 16, 300)
    z = d.find(b'\0')
    if z < 0:
        return None
    try:
        return d[:z].decode('ascii')
    except Exception:
        return None


print("=== vtables with RTTI ===")
seen = set()
for V, q in sorted(Q.items()):
    r = rva_of(q)
    if r is None or r not in funcs:
        continue
    # candidate vtable: q is a function pointer and previous qword is COL
    prev = Q.get(V - 8)
    if prev is None:
        continue
    colr = rva_of(prev)
    if colr is None:
        continue
    c = parse_col(colr)
    if not c:
        continue
    off, td, cd = c
    nm = td_name(td)
    if not nm:
        continue
    key = (V, nm, off)
    if key in seen:
        continue
    seen.add(key)
    print("vtable %08x  base_off=%3d  %s" % (V, off, nm))