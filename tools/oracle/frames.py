"""Dump every object of a BLF through `binlog.dll` as a canonical line.

Emits exactly what `examples/frames` emits:

    <index> <type> <timestamp> <flags> <fixed-hex> <blob0-hex> ...

`BLReadObjectSecure` hands back the *in-memory* structure — pointers rebuilt,
`mObjectSize` rewritten to the in-memory size — so the on-disk bytes cannot be
compared directly. Instead this walks the layout table (`examples/types_table`)
and dereferences each blob pointer, which yields the same semantic content the
Rust side extracts from the record itself.

Usage:
    python tools/oracle/frames.py <file.blf>
"""

import ctypes as C
import os
import struct
import subprocess
import sys

DLL = os.environ.get(
    "BLF_DLL",
    r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations"
    r"\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll",
)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
GENERIC_READ = 0x80000000


def layout_table():
    """`type -> (fixed_len, scale, adjust, lengths[(off, width)], ptrs[off])`."""
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "types_table"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    rows = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        head, rest = line.split(" forced=", 1)
        t, fixed, scale, _padded, adjust = head.split()
        lens_s = rest[rest.index(" len=[") + 6 : rest.index("] ptr=[")]
        ptr_s = rest[rest.index(" ptr=[") + 6 :].rstrip("]")
        lens = []
        for item in lens_s.split(","):
            if item:
                off, width = item.split(":")
                lens.append((int(off), int(width)))
        ptrs = [int(x) for x in ptr_s.split(",") if x]
        rows[int(t)] = dict(fixed=int(fixed), scale=int(scale), adjust=int(adjust),
                            lens=lens, ptrs=ptrs)
    return rows


def open_dll():
    bl = C.WinDLL(DLL)
    bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
    bl.BLCreateFile.restype = C.c_void_p
    bl.BLCloseHandle.argtypes = [C.c_void_p]
    bl.BLPeekObject.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLReadObjectSecure.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
    bl.BLSkipObject.argtypes = [C.c_void_p, C.c_void_p]
    return bl


def dump(path, out=sys.stdout, table=None):
    """Writes the frame lines for `path`; returns the frame count."""
    table = table if table is not None else layout_table()
    bl = open_dll()
    h = bl.BLCreateFile(path.encode(), GENERIC_READ)
    if not h:
        raise RuntimeError("BLCreateFile failed for %s" % path)

    lines = []
    index = 0
    try:
        hdr = (C.c_ubyte * 64)()
        while bl.BLPeekObject(h, hdr):
            sig, header_size, _ver, size, obj_type = struct.unpack_from("<IHHII", bytes(hdr), 0)
            if sig != 0x4A424F4C:
                raise RuntimeError("bad signature at object %d" % index)

            geom = table.get(obj_type)
            adjust = geom["adjust"] if geom else 0
            inmem = size + adjust
            buf = (C.c_ubyte * (inmem + 8))()
            C.memmove(buf, hdr, min(header_size, 16))
            if not bl.BLReadObjectSecure(h, buf, inmem):
                raise RuntimeError("BLReadObjectSecure failed at object %d (type %d)"
                                   % (index, obj_type))
            record = bytes(buf)

            flags = struct.unpack_from("<I", record, 0x10)[0] if len(record) >= 0x14 else 0
            ts = struct.unpack_from("<Q", record, 0x18)[0] if len(record) >= 0x20 else 0
            if flags & 1:
                ts *= 10000

            if geom is None:
                fixed = bytearray(record[:size])
                blobs = []
            else:
                fixed = bytearray(record[: geom["fixed"]])
                for p in geom["ptrs"]:
                    if p + 8 <= len(fixed):
                        fixed[p : p + 8] = b"\0" * 8
                blobs = []
                for off, width in geom["lens"]:
                    if width == 2:
                        stored = struct.unpack_from("<H", record, off)[0]
                    else:
                        stored = struct.unpack_from("<I", record, off)[0]
                    n = stored * max(geom["scale"], 1)
                    ptr = struct.unpack_from("<Q", record, geom["ptrs"][len(blobs)])[0]
                    blobs.append(C.string_at(ptr, n) if n else b"")
                fixed = bytes(fixed)

            # The DLL rewrites mObjectSize to the in-memory size when it hands
            # back a structure; put the on-disk value back so both sides agree.
            if len(fixed) >= 12:
                fixed = fixed[:8] + struct.pack("<I", size) + fixed[12:]
            line = "%d %d %d %d %s" % (index, obj_type, ts, flags, fixed.hex())
            for b in blobs:
                line += " " + b.hex()
            lines.append(line)
            index += 1
    finally:
        bl.BLCloseHandle(h)

    for line in lines:
        print(line, file=out)
    return index


def main(argv):
    if len(argv) != 1:
        print("usage: frames.py <file.blf>", file=sys.stderr)
        return 2
    n = dump(os.path.abspath(argv[0]))
    print("dumped %d frames" % n, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))