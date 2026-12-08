import ctypes as C, struct
DLL=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
bl=C.WinDLL(DLL)
bl.BLCreateFile.argtypes=[C.c_char_p,C.c_uint32]; bl.BLCreateFile.restype=C.c_void_p
bl.BLGetFileStatistics.argtypes=[C.c_void_p,C.c_void_p]
bl.BLPeekObject.argtypes=[C.c_void_p,C.c_void_p]
bl.BLSkipObject.argtypes=[C.c_void_p,C.c_void_p]
bl.BLCloseHandle.argtypes=[C.c_void_p]
class S(C.Structure):
    _pack_=8
    _fields_=[("size",C.c_uint32),("id",C.c_ubyte),("major",C.c_ubyte),("minor",C.c_ubyte),("build",C.c_ubyte),
              ("fileSize",C.c_uint64),("unc",C.c_uint64),("cnt",C.c_uint32),("rd",C.c_uint32)]
for p in (r"w6.blf", r"w0.blf"):
    h=bl.BLCreateFile(p.encode(),0x80000000); s=S(); s.size=C.sizeof(S)
    bl.BLGetFileStatistics(h,C.byref(s))
    print(p,"id=%d major=%d minor=%d build=%d fileSize=%d unc=%d cnt=%d rd=%d"%(s.id,s.major,s.minor,s.build,s.fileSize,s.unc,s.cnt,s.rd))
    hdr=(C.c_ubyte*64)(); types=[]
    while bl.BLPeekObject(h,hdr):
        t=struct.unpack_from("<IHHII",bytes(hdr),0)
        types.append((t[3],t[4]))
        if not bl.BLSkipObject(h,hdr): break
    print("   objects:",types)
    bl.BLCloseHandle(h)
