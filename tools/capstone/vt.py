import json, struct, sys
import pefile, bdis

pe = bdis.pe
IB = bdis.IB
funcs = bdis.funcs


def qwords(rva, n):
    s = bdis.sec_of(rva)
    off = rva - s.VirtualAddress
    data = s.get_data()[off:off + n * 8]
    return struct.unpack("<%dQ" % n, data)


def vtable(rva, n=16):
    print(f"\n-- vtable @ {rva:#x}")
    for i, q in enumerate(qwords(rva, n)):
        r = q - IB if q >= IB else q
        nm = bdis.fname(r) if r in funcs else None
        print("   [%02d] +%02x  %016x  rva=%08x %s" % (i, i * 8, q, r, nm or ""))


def strings_near(rva, n=8):
    for q in qwords(rva, n):
        r = q - IB if q >= IB else q
        if r in bdis.strs:
            print("   %08x -> %r" % (r, bdis.strs[r]))


if __name__ == "__main__":
    for a in sys.argv[1:]:
        vtable(int(a, 0))