import ctypes as C, os, struct, sys

DLL = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
BLF = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\Demo\Logging\test.blf"

bl = C.WinDLL(DLL)
bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
bl.BLCreateFile.restype = C.c_void_p
bl.BLCloseHandle.argtypes = [C.c_void_p]
bl.BLGetFileStatistics.argtypes = [C.c_void_p, C.c_void_p]
bl.BLGetFileStatisticsEx.argtypes = [C.c_void_p, C.c_void_p]
bl.BLPeekObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLReadObjectSecure.argtypes = [C.c_void_p, C.c_void_p, C.c_size_t]
bl.BLSkipObject.argtypes = [C.c_void_p, C.c_void_p]
bl.BLFreeObject.argtypes = [C.c_void_p, C.c_void_p]

GENERIC_READ = 0x80000000
h = bl.BLCreateFile(BLF.encode(), GENERIC_READ)
print("handle =", hex(h or 0))
if not h:
    sys.exit(1)


class Stats(C.Structure):
    _pack_ = 8
    _fields_ = [("size", C.c_uint32), ("id", C.c_ubyte), ("major", C.c_ubyte),
                ("minor", C.c_ubyte), ("build", C.c_ubyte),
                ("fileSize", C.c_uint64), ("uncSize", C.c_uint64),
                ("objCount", C.c_uint32), ("objRead", C.c_uint32)]


s = Stats(); s.size = C.sizeof(Stats)
ok = bl.BLGetFileStatistics(h, C.byref(s))
print("BLGetFileStatistics ->", ok, "size=%d id=%d major=%d minor=%d build=%d fileSize=%d uncSize=%d objCount=%d objRead=%d"
      % (s.size, s.id, s.major, s.minor, s.build, s.fileSize, s.uncSize, s.objCount, s.objRead))

print("\nraw header bytes 0x0c..0x30:", open(BLF, 'rb').read(0x40)[0x0c:0x30].hex(' '))

# object walk
hdr = (C.c_ubyte * 64)()
types = {}
first = []
n = 0
while n < 4000:
    ok = bl.BLPeekObject(h, hdr)
    if not ok:
        break
    sig, hsize, hver, osize, otype = struct.unpack_from("<IHHII", bytes(hdr), 0)
    if sig != 0x4A424F4C:
        print("bad signature at object", n, hex(sig)); break
    types[otype] = types.get(otype, 0) + 1
    if len(first) < 12:
        first.append((n, hex(sig), hsize, hver, osize, otype))
    if not bl.BLSkipObject(h, hdr):
        print("skip failed at", n); break
    n += 1
print("\nobjects walked:", n)
print("types:", dict(sorted(types.items())))
print("first:", first)

s2 = Stats(); s2.size = C.sizeof(Stats)
bl.BLGetFileStatistics(h, C.byref(s2))
print("after walk objRead =", s2.objRead)
bl.BLCloseHandle(h)