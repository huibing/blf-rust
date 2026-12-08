import ctypes as C, struct
DLL=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
BLF=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\Demo\Logging\test.blf"
bl=C.WinDLL(DLL)
bl.BLCreateFile.argtypes=[C.c_char_p,C.c_uint32]; bl.BLCreateFile.restype=C.c_void_p
bl.BLReadObjectSecure.argtypes=[C.c_void_p,C.c_void_p,C.c_size_t]
bl.BLPeekObject.argtypes=[C.c_void_p,C.c_void_p]
bl.BLFreeObject.argtypes=[C.c_void_p,C.c_void_p]
bl.BLCloseHandle.argtypes=[C.c_void_p]

for size in (16, 32, 48, 64):
    h=bl.BLCreateFile(BLF.encode(),0x80000000)
    buf=(C.c_ubyte*128)()
    for i in range(128): buf[i]=0xCC
    ok=bl.BLReadObjectSecure(h,buf,size)
    b=bytes(buf)
    print("expectedSize=%-3d ok=%d  first16=%s  bytes48..63=%s" % (size,ok,b[:16].hex(' '),b[48:64].hex(' ')))
    print("      free=%d" % bl.BLFreeObject(h,buf))
    bl.BLCloseHandle(h)
