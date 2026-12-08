"""Compare every variable-length object type against `binlog.dll`.

For each type the table printed by `examples/types_table` gives the geometry;
this script builds the same deterministic buffer, hands it to `BLWriteObject`,
reads the record back out of the resulting file, and compares it with the bytes
`examples/encode_types` produced.

Usage:
    python tools/oracle/probe_types.py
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
TMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "types_probe")
TIMESTAMP = 0x1122334455
GENERIC_WRITE = 0x40000000


class CANMSG(C.Structure):  # only used to size a scratch buffer
    _pack_ = 8
    _fields_ = [("x", C.c_ubyte * 64)]


def table():
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "types_table"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    rows = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        head, rest = line.split(" forced=", 1)
        t, fixed, scale, padded, adjust = head.split()
        forced_s = rest[: rest.index(" len=[")].strip("[]")
        lens_s = rest[rest.index(" len=[") + 6 : rest.index("] ptr=[")]
        ptr_s = rest[rest.index(" ptr=[") + 6 :].rstrip("]")
        forced = []
        for item in forced_s.split(","):
            if item:
                o, v = item.split(":")
                forced.append((int(o), int(v)))
        lens = []
        for item in lens_s.split(","):
            if item:
                o, w = item.split(":")
                lens.append((int(o), int(w)))
        ptrs = [int(x) for x in ptr_s.split(",") if x]
        rows[int(t)] = dict(
            fixed=int(fixed), scale=int(scale), padded=int(padded),
            adjust=int(adjust), forced=forced, lens=lens, ptrs=ptrs,
        )
    return rows


def rust_records():
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "encode_types"],
        cwd=ROOT, capture_output=True, text=True, check=True,
    ).stdout
    recs = {}
    for line in out.splitlines():
        if not line.strip():
            continue
        t, hexs = line.split()
        recs[int(t)] = bytes.fromhex(hexs)
    return recs


def dll_record(bl, t, geom):
    """Writes one object of type `t` and returns the on-disk record bytes."""
    fixed = geom["fixed"]
    nblob = len(geom["lens"])
    blobs = [bytes(((k * 11 + j * 5) & 0xFF) for k in range(6 + j * 4)) for j in range(nblob)]
    total_blob = sum(len(b) for b in blobs)
    on_disk = fixed + total_blob
    # The caller passes the in-memory size; the dispatch subtracts `adjust`.
    caller_size = on_disk + geom["adjust"]
    bufsize = max(fixed, caller_size, max([p + 8 for p in geom["ptrs"]] or [0]))

    buf = bytearray((i * 7 + 3) & 0xFF for i in range(bufsize))
    struct.pack_into("<I", buf, 0, 0x4A424F4C)
    struct.pack_into("<H", buf, 4, 0x20)
    struct.pack_into("<H", buf, 6, 1)
    struct.pack_into("<I", buf, 8, caller_size)
    struct.pack_into("<I", buf, 0xC, t)
    struct.pack_into("<I", buf, 0x10, 0)
    struct.pack_into("<H", buf, 0x14, 0)  # mClientIndex
    struct.pack_into("<H", buf, 0x16, 0)  # mObjectVersion
    struct.pack_into("<Q", buf, 0x18, TIMESTAMP)

    # The DLL trusts the caller's length fields; a real caller fills them in.
    for (off, width), blob in zip(geom["lens"], blobs):
        value = len(blob) // max(geom["scale"], 1)
        if width == 2:
            struct.pack_into("<H", buf, off, value)
        else:
            struct.pack_into("<I", buf, off, value)

    # Point each pointer slot at its blob. The ctypes buffers must stay alive
    # until BLWriteObject returns.
    keep = []
    for j, p in enumerate(geom["ptrs"]):
        if j >= nblob:
            break
        if p + 8 > len(buf):
            buf.extend(b"\0" * (p + 8 - len(buf)))
        cb = C.create_string_buffer(bytes(blobs[j]), len(blobs[j]))
        keep.append(cb)
        struct.pack_into("<Q", buf, p, C.cast(cb, C.c_void_p).value)

    path = os.path.join(TMP, "t%d.blf" % t)
    os.makedirs(TMP, exist_ok=True)
    if os.path.exists(path):
        os.remove(path)
    h = bl.BLCreateFile(path.encode(), GENERIC_WRITE)
    if not h:
        return None, "BLCreateFile failed"
    bl.BLSetWriteOptions(h, 0, 0)  # stored containers, easy to read back
    # The packers temporarily zero pointer fields inside the caller's struct,
    # so the buffer must be writable.
    arr = (C.c_ubyte * len(buf)).from_buffer(buf)
    ok = bl.BLWriteObject(h, arr)
    bl.BLCloseHandle(h)
    if not ok:
        return None, "BLWriteObject returned FALSE"

    data = open(path, "rb").read()
    # First container starts at 0x90; payload follows its 32-byte header.
    sig, hs, hv, osz, ot = struct.unpack_from("<IHHII", data, 0x90)
    if sig != 0x4A424F4C or ot != 10:
        return None, "unexpected container header"
    payload = data[0x90 + 0x20:0x90 + osz]
    total = on_disk + ((total_blob & 3) if geom["padded"] else 0)
    if len(payload) < total:
        return None, "payload shorter than the expected record (%d < %d)" % (len(payload), total)
    return payload[:total], None


def main():
    bl = C.WinDLL(DLL)
    bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
    bl.BLCreateFile.restype = C.c_void_p
    bl.BLCloseHandle.argtypes = [C.c_void_p]
    bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]

    geom = table()
    rust = rust_records()
    bad = 0
    for t in sorted(geom):
        dll, err = dll_record(bl, t, geom[t])
        if err:
            print("type %-4d DLL FAILED: %s" % (t, err))
            bad += 1
            continue
        r = rust.get(t)
        if r is None:
            print("type %-4d rust record missing" % t)
            bad += 1
            continue
        if dll == r:
            print("type %-4d MATCH (%d bytes)" % (t, len(dll)))
        else:
            bad += 1
            diffs = [i for i in range(min(len(dll), len(r))) if dll[i] != r[i]]
            print("type %-4d MISMATCH dll=%d rust=%d diffs=%d %s" % (
                t, len(dll), len(r), len(diffs),
                [(hex(i), dll[i], r[i]) for i in diffs[:6]]))
    print("\n%d of %d types mismatched" % (bad, len(geom)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())