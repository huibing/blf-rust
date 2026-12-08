import zlib, struct
p=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\Demo\Logging\test.blf"
d=open(p,'rb').read()
c=d[0x90:]; obj=struct.unpack_from('<I',c,8)[0]
out=zlib.decompress(c[32:obj])
SPECIAL={6,7,8,9,32,33,65,69,71,72,76,77,78,79,80,81,83,84,85,90,92,93,96,97,102,117,120}
o=0;n=0;types={};bad=0
while o+16<=len(out):
    sig,hs,hv,osz,ot=struct.unpack_from('<IHHII',out,o)
    if sig!=0x4A424F4C:
        bad+=1; break
    types[ot]=types.get(ot,0)+1
    adv=osz+((osz&3) if ot in SPECIAL else 0)
    o+=adv; n+=1
print("objects=%d consumed=%d of %d  desync=%d" % (n,o,len(out),bad))
print("types:",dict(sorted(types.items())))
print("last object end == buffer end:", o==len(out))
