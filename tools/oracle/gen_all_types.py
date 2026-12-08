"""Writes one object of every variable-length type into a single BLF.

The result exercises the reader against all 34 layouts in one file, including
container splitting and the seek index, and is used by `compare_frames.py`.

Usage:
    python tools/oracle/gen_all_types.py [output.blf]
"""

import ctypes as C
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import frames as F  # noqa: E402

TIMESTAMP = 0x1122334455
GENERIC_WRITE = 0x40000000

# binlog.dll can write these but cannot walk past them: its skip path advances
# by the wrong amount, so a file containing them becomes unreadable from that
# point on (BLPeekObject returns FALSE). Verified per type: writing three
# objects and skipping gives 3 for every other type and 1 for these two.
# binlog.dll cannot walk past these: its skip advances by the wrong amount, so
# everything after them is unreadable (BLPeekObject returns FALSE). Verified per
# type by writing three objects and skipping: 3 for every other layout, 1 here.
# They are still covered by the per-type run, which never skips.
DLL_CANNOT_SKIP = {102, 117, 120}


def blob_bytes(j):
    return bytes(((k * 11 + j * 5) & 0xFF) for k in range(6 + j * 4))


def build_object(bl, obj_type, geom):
    """Returns a writable buffer for one object of `obj_type`."""
    fixed = geom["fixed"]
    blobs = [blob_bytes(j) for j in range(len(geom["lens"]))]
    total_blob = sum(len(b) for b in blobs)
    on_disk = fixed + total_blob
    caller_size = on_disk + geom["adjust"]
    size = max(fixed, caller_size, max([p + 8 for p in geom["ptrs"]] or [0]))

    buf = bytearray(size)
    struct.pack_into("<I", buf, 0, 0x4A424F4C)
    struct.pack_into("<H", buf, 4, 0x20)
    struct.pack_into("<H", buf, 6, 1)
    struct.pack_into("<I", buf, 8, caller_size)
    struct.pack_into("<I", buf, 0xC, obj_type)
    struct.pack_into("<Q", buf, 0x18, TIMESTAMP)

    for (off, width), blob in zip(geom["lens"], blobs):
        value = len(blob) // max(geom["scale"], 1)
        if width == 2:
            struct.pack_into("<H", buf, off, value)
        else:
            struct.pack_into("<I", buf, off, value)

    keep = []
    for j, p in enumerate(geom["ptrs"]):
        if j >= len(blobs):
            break
        if p + 8 > len(buf):
            buf.extend(b"\0" * (p + 8 - len(buf)))
        cb = C.create_string_buffer(blobs[j], len(blobs[j]))
        keep.append(cb)
        struct.pack_into("<Q", buf, p, C.cast(cb, C.c_void_p).value)
    return buf, keep


def write_one(out, table, only=None):
    """Writes one object per type (or just `only`) into `out`."""
    bl = C.WinDLL(F.DLL)
    bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
    bl.BLCreateFile.restype = C.c_void_p
    bl.BLCloseHandle.argtypes = [C.c_void_p]
    bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
    bl.BLSetApplication.argtypes = [C.c_void_p] + [C.c_ubyte] * 4

    if os.path.exists(out):
        os.remove(out)
    h = bl.BLCreateFile(out.encode(), GENERIC_WRITE)
    if not h:
        raise RuntimeError("BLCreateFile failed for %s" % out)
    bl.BLSetWriteOptions(h, 6, 0)
    bl.BLSetApplication(h, 2, 7, 5, 158)
    written = 0
    try:
        for t in sorted(table):
            if only is not None and t != only:
                continue
            if only is None and t in DLL_CANNOT_SKIP:
                continue
            buf, keep = build_object(bl, t, table[t])
            arr = (C.c_ubyte * len(buf)).from_buffer(buf)
            if not bl.BLWriteObject(h, arr):
                raise RuntimeError("BLWriteObject failed for type %d" % t)
            del keep
            written += 1
    finally:
        bl.BLCloseHandle(h)
    return written


def main(argv):
    out = argv[0] if argv else os.path.join(ROOT, "tests", "data", "dll_all_types.blf")
    table = F.layout_table()

    bl = C.WinDLL(F.DLL)
    bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
    bl.BLCreateFile.restype = C.c_void_p
    bl.BLCloseHandle.argtypes = [C.c_void_p]
    bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
    bl.BLSetApplication.argtypes = [C.c_void_p] + [C.c_ubyte] * 4

    if os.path.exists(out):
        os.remove(out)
    h = bl.BLCreateFile(out.encode(), GENERIC_WRITE)
    if not h:
        print("BLCreateFile failed", file=sys.stderr)
        return 1
    bl.BLSetWriteOptions(h, 6, 0)
    bl.BLSetApplication(h, 2, 7, 5, 158)

    written = 0
    for t in sorted(table):
        if t in DLL_CANNOT_SKIP:
            continue
        buf, keep = build_object(bl, t, table[t])
        arr = (C.c_ubyte * len(buf)).from_buffer(buf)
        if not bl.BLWriteObject(h, arr):
            print("BLWriteObject failed for type %d" % t, file=sys.stderr)
            bl.BLCloseHandle(h)
            return 1
        del keep
        written += 1
    bl.BLCloseHandle(h)
    print("wrote %d objects to %s" % (written, os.path.relpath(out, ROOT)), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))