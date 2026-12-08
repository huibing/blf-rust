import ctypes as C, struct, os, sys

DLL = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
bl = C.WinDLL(DLL)
bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]; bl.BLCreateFile.restype = C.c_void_p
bl.BLCloseHandle.argtypes = [C.c_void_p]
bl.BLWriteObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLSetWriteOptions.argtypes = [C.c_void_p, C.c_uint32, C.c_uint32]
bl.BLSetApplication.argtypes = [C.c_void_p, C.c_ubyte, C.c_ubyte, C.c_ubyte, C.c_ubyte]
bl.BLSetMeasurementStartTime.argtypes = [C.c_void_p, C.c_void_p]
bl.BLFlushFileBuffers.argtypes = [C.c_void_p, C.c_uint32]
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
    _fields_ = [("wYear", C.c_uint16), ("wMonth", C.c_uint16), ("wDayOfWeek", C.c_uint16),
                ("wDay", C.c_uint16), ("wHour", C.c_uint16), ("wMinute", C.c_uint16),
                ("wSecond", C.c_uint16), ("wMilliseconds", C.c_uint16)]


def build(path, comp):
    if os.path.exists(path):
        os.remove(path)
    h = bl.BLCreateFile(path.encode(), GENERIC_WRITE)
    assert h, "create failed"
    bl.BLSetApplication(h, 2, 7, 5, 158)
    st = ST(2026, 12, 1, 7, 16, 30, 0, 0)
    bl.BLSetMeasurementStartTime(h, C.byref(st))
    print(" BLSetWriteOptions(%d) ->" % comp, bl.BLSetWriteOptions(h, comp, 0))
    for i in range(4):
        m = CANMSG()
        m.sig = 0x4A424F4C; m.hdrSize = 32; m.hdrVer = 1
        m.objSize = C.sizeof(CANMSG); m.objType = 1
        m.flags = 0; m.client = 0; m.objVer = 0
        m.ts = 1000 * (i + 1)
        m.chan = 1; m.cflags = 1; m.dlc = 8; m.id = 0x100 + i
        for k in range(8):
            m.data[k] = 0x10 * i + k
        assert bl.BLWriteObject(h, C.byref(m)), "write %d failed" % i
    # No explicit BLFlushFileBuffers: close() does flush -> index -> flush,
    # and an explicit flush here would add a spurious empty container.
    print(" (no explicit flush)")
    bl.BLCloseHandle(h)
    d = open(path, 'rb').read()
    print(" file size", len(d))
    print(" header:", d[:0x30].hex(' '))
    o = 0x90
    print(" first object at 0x90:", d[o:o+32].hex(' '))
    return d


for comp in (6, 0):
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "w%d.blf" % comp)
    print("\n=== compression level", comp)
    d = build(p, comp)
    if len(d) > 0x90:
        sig, hs, hv, osz, ot = struct.unpack_from('<IHHII', d, 0x90)
        print(" container: type=%d size=%d hdrSize=%d" % (ot, osz, hs))
        if ot == 10:
            m, r1, r2, unc = struct.unpack_from('<IIII', d, 0x90 + 0x10)
            print("  method=%d res=%d res2=%d uncSize=%d payload=%d" % (m, r1, r2, unc, osz - 0x20))
            print("  payload head:", d[0x90+0x20:0x90+0x30].hex(' '))
            if m == 2:
                import zlib
                try:
                    print("  zlib.decompress ->", len(zlib.decompress(d[0x90+0x20:0x90+osz])), "bytes")
                except Exception as e:
                    print("  zlib error", e)