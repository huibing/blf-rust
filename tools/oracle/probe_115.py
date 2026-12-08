import ctypes as C, struct, os

DLL = r"C:\Users\huibing\Documents\deepseek-harness\default-workspace\blf-re\target\binlog.dll"
bl = C.WinDLL(DLL)
bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]; bl.BLCreateFile.restype = C.c_void_p
bl.BLCloseHandle.argtypes = [C.c_void_p]
bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
bl.BLSetApplication.argtypes = [C.c_void_p] + [C.c_ubyte] * 4
bl.BLSetMeasurementStartTime.argtypes = [C.c_void_p, C.c_void_p]
GENERIC_WRITE = 0x40000000


class CANMSG(C.Structure):
    _pack_ = 8
    _fields_ = [("sig", C.c_uint32), ("hdrSize", C.c_uint16), ("hdrVer", C.c_uint16),
                ("objSize", C.c_uint32), ("objType", C.c_uint32),
                ("flags", C.c_uint32), ("client", C.c_uint16), ("objVer", C.c_uint16),
                ("ts", C.c_uint64),
                ("chan", C.c_uint16), ("cflags", C.c_ubyte), ("dlc", C.c_ubyte),
                ("id", C.c_uint32), ("data", C.c_ubyte * 8)]


class ST(C.Structure):
    _fields_ = [(n, C.c_uint16) for n in
                ("wYear", "wMonth", "wDayOfWeek", "wDay", "wHour", "wMinute", "wSecond", "wMilliseconds")]


def build(path, n=4):
    if os.path.exists(path):
        os.remove(path)
    h = bl.BLCreateFile(path.encode(), GENERIC_WRITE)
    assert h
    bl.BLSetApplication(h, 2, 7, 5, 158)
    st = ST(2026, 12, 1, 7, 16, 30, 0, 0)
    bl.BLSetMeasurementStartTime(h, C.byref(st))
    bl.BLSetWriteOptions(h, 0, 0)          # level 0 => 未压缩，便于逐字节比对
    for i in range(n):
        m = CANMSG()
        m.sig = 0x4A424F4C; m.hdrSize = 32; m.hdrVer = 1
        m.objSize = C.sizeof(CANMSG); m.objType = 1
        m.ts = 1000 * (i + 1)
        m.chan = 1; m.cflags = 1; m.dlc = 8; m.id = 0x100 + i
        for k in range(8):
            m.data[k] = 0x10 * i + k
        assert bl.BLWriteObject(h, C.byref(m))
    bl.BLCloseHandle(h)
    return open(path, 'rb').read()


def find_type115(d):
    """locate the type-115 object inside the (uncompressed) containers"""
    o = 0x90
    while o + 16 <= len(d):
        sig, hs, hv, osz, ot = struct.unpack_from('<IHHII', d, o)
        if sig != 0x4A424F4C:
            return None
        body = d[o + 32:o + osz] if ot == 10 else b''
        p = 0
        while p + 16 <= len(body):
            s2, h2, v2, o2, t2 = struct.unpack_from('<IHHII', body, p)
            if s2 != 0x4A424F4C:
                break
            if t2 == 0x73:
                return body[p:p + o2]
            p += o2
        o += osz + (((osz - 0x20) & 3) if ot == 10 else 0)
    return None


A = build(r"C:\Users\huibing\Documents\deepseek-harness\default-workspace\blf-re\rep_a.blf")
B = build(r"C:\Users\huibing\Documents\deepseek-harness\default-workspace\blf-re\rep_b.blf")
print("file A size", len(A), " file B size", len(B), " identical:", A == B)

ta, tb = find_type115(A), find_type115(B)
print("type115 A:", ta.hex(' ') if ta else None)
print("type115 B:", tb.hex(' ') if tb else None)
if ta and tb:
    print("type115 identical:", ta == tb)
    print("diff offsets:", [i for i in range(min(len(ta), len(tb))) if ta[i] != tb[i]])