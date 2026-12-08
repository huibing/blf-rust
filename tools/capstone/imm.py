import sys, collections
from capstone import CS_OP_IMM, CS_OP_MEM
import bdis

# scan all instructions for immediate constants / memory displacements
targets = [int(x, 0) for x in sys.argv[1:]]
idx = collections.defaultdict(list)
for f, insns in bdis.insns_by_func.items():
    for ins in insns:
        for op in ins.operands:
            if op.type == CS_OP_IMM:
                idx[op.imm & 0xFFFFFFFF].append((f, ins))
            elif op.type == CS_OP_MEM and op.mem.base != 41:
                idx[op.mem.disp & 0xFFFFFFFF].append((f, ins))
for t in targets:
    print("\n### constant %08x  (%d hits)" % (t, len(idx.get(t, []))))
    seen = set()
    for f, ins in idx.get(t, [])[:60]:
        k = (f, ins.mnemonic)
        if k in seen:
            continue
        seen.add(k)
        print("   %-24s %08x  %s %s" % (bdis.fname(f) or ("sub_%x" % f), ins.address,
                                         ins.mnemonic, ins.op_str))