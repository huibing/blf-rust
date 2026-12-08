import zlib, struct
p=r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\Demo\Logging\test.blf"
d=open(p,'rb').read()
c=d[0x90:]
obj=struct.unpack_from('<I',c,8)[0]
print("container objSize",obj,"method",struct.unpack_from('<H',c,16)[0],"uncSize",struct.unpack_from('<I',c,24)[0])
payload=c[32:obj]
print("payload bytes",len(payload),"first",payload[:2].hex())
out=zlib.decompress(payload)
print("decompressed",len(out))
# walk objects inside
o=0;n=0;types={}
while o+16<=len(out):
    sig,hs,hv,osz,ot=struct.unpack_from('<IHHII',out,o)
    if sig!=0x4A424F4C: print("bad sig at",o,hex(sig)); break
    types[ot]=types.get(ot,0)+1
    o+=osz; n+=1
print("objects",n,"consumed",o,"of",len(out),"types",types)
