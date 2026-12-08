import struct
for f in ("w6.blf","w0.blf"):
    d=open(f,"rb").read(); o=0x90; print("\n== %s size=%d" % (f,len(d)))
    while o+16<=len(d):
        sig,hs,hv,osz,ot=struct.unpack_from('<IHHII',d,o)
        print("  off=%d sig=%08x size=%d type=%d" % (o,sig,osz,ot))
        if sig!=0x4A424F4C: break
        pad = ((osz-0x20)&3) if ot==10 else 0
        o += osz + pad
        if ot!=10: break
    print("  end=%d" % o)
