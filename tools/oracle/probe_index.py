"""Build a BLF with a non-empty seek index and dump both the index entries and
the DLL's own BLSeekTime landings.

Outputs a JSON-ish report on stdout:
  * container table: file offset, first/last timestamp, object count
  * index object: raw 24-byte entries decoded as (u64, u32, u32, u32, u32)
  * for each probe timestamp: which object BLSeekTime lands on
"""

import ctypes as C
import json
import os
import struct
import sys

DLL = os.environ.get(
    "BLF_DLL",
    r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations"
    r"\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll",
)
OUT = os.environ.get("BLF_OUT", os.path.join(os.path.dirname(__file__), "index_probe.blf"))

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000

bl = C.WinDLL(DLL)
bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
bl.BLCreateFile.restype = C.c_void_p
bl.BLCloseHandle.argtypes = [C.c_void_p]
bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
bl.BLSetApplication.argtypes = [C.c_void_p] + [C.c_ubyte] * 4
bl.BLSetMeasurementStartTime.argtypes = [C.c_void_p, C.c_void_p]
bl.BLPeekObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLReadObjectSecure.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
bl.BLSeekTime.argtypes = [C.c_void_p, C.c_ulonglong, C.c_void_p, C.c_void_p, C.c_ushort]
bl.BLSeekTime.restype = C.c_int
bl.BLGetFileStatistics.argtypes = [C.c_void_p, C.c_void_p]


class CANMSG(C.Structure):
    _pack_ = 8
    _fields_ = [
        ("sig", C.c_uint32), ("hdrSize", C.c_uint16), ("hdrVer", C.c_uint16),
        ("objSize", C.c_uint32), ("objType", C.c_uint32),
        ("flags", C.c_uint32), ("client", C.c_uint16), ("objVer", C.c_uint16),
        ("ts", C.c_uint64),
        ("chan", C.c_uint16), ("cflags", C.c_ubyte), ("dlc", C.c_ubyte),
        ("id", C.c_uint32), ("data", C.c_ubyte * 8),
    ]


class ST(C.Structure):
    _fields_ = [(n, C.c_uint16) for n in
                ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour",
                 "wMinute", "wSecond", "wMilliseconds")]


class Stats(C.Structure):
    _pack_ = 8
    _fields_ = [("size", C.c_uint32), ("id", C.c_ubyte), ("major", C.c_ubyte),
                ("minor", C.c_ubyte), ("build", C.c_ubyte),
                ("fileSize", C.c_uint64), ("uncSize", C.c_uint64),
                ("objCount", C.c_uint32), ("objRead", C.c_uint32)]


def build(path, count, level, ts_step, flags):
    if os.path.exists(path):
        os.remove(path)
    h = bl.BLCreateFile(path.encode(), GENERIC_WRITE)
    assert h, "create failed"
    bl.BLSetApplication(h, 2, 7, 5, 158)
    st = ST(2026, 12, 8, 2, 9, 0, 0, 0)
    bl.BLSetMeasurementStartTime(h, C.byref(st))
    assert bl.BLSetWriteOptions(h, level, 0)
    m = CANMSG()
    m.sig = 0x4A424F4C
    m.hdrSize = 32
    m.hdrVer = 1
    m.objSize = C.sizeof(CANMSG)
    m.objType = 1
    m.flags = flags
    m.chan = 1
    m.cflags = 1
    m.dlc = 8
    m.id = 0x100
    for i in range(count):
        m.ts = (i + 1) * ts_step
        for k in range(8):
            m.data[k] = (i + k) & 0xFF
        assert bl.BLWriteObject(h, C.byref(m)), f"write {i} failed"
    bl.BLCloseHandle(h)
    return open(path, "rb").read()


def containers(d):
    """(file_offset, first_ts, last_ts, count) per container."""
    out = []
    o = 0x90
    while o + 32 <= len(d):
        sig, hs, hv, osz, ot = struct.unpack_from("<IHHII", d, o)
        if sig != 0x4A424F4C or ot != 10:
            break
        method, _r, unc, _r2 = struct.unpack_from("<IIII", d, o + 0x10)
        payload = d[o + 0x20:o + osz]
        if method == 2:
            import zlib
            body = zlib.decompress(payload)
        else:
            body = payload
        first = last = None
        n = 0
        p = 0
        while p + 16 <= len(body):
            s2, h2, v2, o2, t2 = struct.unpack_from("<IHHII", body, p)
            if s2 != 0x4A424F4C:
                break
            if t2 == 1:
                fl = struct.unpack_from("<I", body, p + 0x10)[0]
                ts = struct.unpack_from("<Q", body, p + 0x18)[0]
                if fl & 1:
                    ts *= 10000
                first = ts if first is None else first
                last = ts
                n += 1
            p += o2 + ((o2 & 3) if t2 in (6, 7, 8, 9, 32, 33, 65, 69, 71, 72,
                                          76, 77, 78, 79, 80, 81, 83, 84, 85,
                                          90, 92, 93, 96, 97, 102, 117, 120) else 0)
        out.append((o, first, last, n, method, unc))
        o += osz + (((osz - 0x20) & 3) if ot == 10 else 0)
    return out


def index_entries(d):
    """Locate the 0x73 object via header[0x48] and decode its entries."""
    off = struct.unpack_from("<Q", d, 0x48)[0]
    if off == 0:
        return off, None
    sig, hs, hv, osz, ot = struct.unpack_from("<IHHII", d, off)
    if ot != 10:
        return off, ("not a container", ot)
    method, _r, unc, _r2 = struct.unpack_from("<IIII", d, off + 0x10)
    payload = d[off + 0x20:off + osz]
    body = payload if method == 0 else __import__("zlib").decompress(payload)
    p = 0
    while p + 16 <= len(body):
        s2, h2, v2, o2, t2 = struct.unpack_from("<IHHII", body, p)
        if s2 != 0x4A424F4C:
            return off, ("bad sig", hex(s2))
        if t2 == 0x73:
            obj = body[p:p + o2]
            tail = struct.unpack_from("<HHI", obj, 0x30)
            n = (o2 - 0x38) // 0x18
            ents = []
            for i in range(n):
                base = 0x38 + i * 0x18
                a, b, c, d4, e = struct.unpack_from("<QIIII", obj, base)
                ents.append((a, b, c, d4, e))
            return off, {"obj_size": o2, "tail_8_24_seg": tail, "entries": ents}
        p += o2
    return off, ("no 0x73", None)


def seek_landing(path, target):
    h = bl.BLCreateFile(path.encode(), GENERIC_READ)
    ok = bl.BLSeekTime(h, target, None, None, 0)
    res = None
    if ok:
        m = CANMSG()
        got = bl.BLPeekObject(h, C.byref(m))
        if got:
            ok2 = bl.BLReadObjectSecure(h, C.byref(m), C.sizeof(CANMSG))
            if ok2:
                res = {"type": m.objType, "size": m.objSize, "ts": m.ts,
                       "id": hex(m.id)}
            else:
                res = {"read_failed": True}
    bl.BLCloseHandle(h)
    return ok, res


def main():
    count = 4000
    ts_step = 1000  # 10 ms in 10us units
    d = build(OUT, count, 6, ts_step, 0)
    print(f"file {OUT} size={len(d)} objects={count}")
    cs = containers(d)
    print(f"containers={len(cs)}")
    for c in cs[:6]:
        print("  off=%-7d first=%-10s last=%-10s n=%-5d method=%d unc=%d" % c)
    off, info = index_entries(d)
    print(f"index container offset (header[0x48]) = {off}")
    if isinstance(info, dict):
        print(f"  index obj_size={info['obj_size']} tail(u16,u16,u32)={info['tail_8_24_seg']}")
        print(f"  entries={len(info['entries'])}")
        for e in info["entries"][:8]:
            print("    ", e)
        if len(info["entries"]) > 8:
            print("     ... last:", info["entries"][-1])
    else:
        print("  ", info)

    probes = [1, 500_000, 1_000_000, 2_000_000, 3_999_000, 5_000_000]
    print("seek probes (target -> landing):")
    for t in probes:
        ok, res = seek_landing(OUT, t)
        print(f"  target={t:<10} ok={ok} {res}")


if __name__ == "__main__":
    main()