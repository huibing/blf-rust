import struct, bdis, collections
idx = bdis.read_rva(0xf738, 0x7b)
raw = bdis.read_rva(0xf6c0, 32*4)
dwords = struct.unpack_from("<32I", raw, 0)
groups = collections.defaultdict(list)
for i, b in enumerate(idx):
    groups[b].append(6 + i)
print("%-5s %-9s %-6s %s" % ("idx","target","#types","types"))
for b in sorted(groups):
    ts = groups[b]
    t = dwords[b] if b < len(dwords) else None
    show = ",".join(map(str, ts)) if len(ts) <= 12 else ("%d..%d (%d 个)" % (ts[0], ts[-1], len(ts)))
    print("%-5d 0x%-7s %-6d %s" % (b, ("%x"%t) if t else "?", len(ts), show))
