import struct
p=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\Demo\Logging\test.blf"
d=open(p,'rb').read()
o=d[0x90:0x90+64]
print("container bytes:", o.hex(' '))
print("sig %r hdrSize %d hdrVer %d objSize %d type %d" % (o[0:4], *struct.unpack_from('<HHII',o,4)))
print("after base header:", o[16:48].hex(' '))
print("  as words:", struct.unpack_from('<HHII', o, 16))
print("  tail: ", d[0x90+0x3ac0-32:0x90+0x3ac0].hex(' '))
print("file ends at", len(d), "container end", 0x90+0x3ac0)
