"""Minimal static-analysis harness for binlog.dll (x64 PE).

Builds: authoritative function ranges from .pdata, a full disassembly index,
direct/indirect call edges, RIP-relative data references and string table.
"""
import json, re, struct, sys, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

DLL = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
OUT = r"C:\Users\huibing\Documents\deepseek-harness\default-workspace\blf-re\index.json"

pe = pefile.PE(DLL)
IB = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def sec_of(rva):
    for s in pe.sections:
        va, vs = s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData)
        if va <= rva < va + vs:
            return s
    return None


def read_rva(rva, n):
    s = sec_of(rva)
    if s is None:
        return b""
    off = rva - s.VirtualAddress
    data = s.get_data()
    return data[off:off + n]


def cstr(rva, maxlen=400):
    raw = read_rva(rva, maxlen)
    z = raw.find(b"\0")
    if z >= 0:
        raw = raw[:z]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


text = None
text_va = None
for s in pe.sections:
    if s.Name.rstrip(b"\0") == b".text":
        text = s.get_data()
        text_va = s.VirtualAddress

# ---- function table from .pdata (RUNTIME_FUNCTION: begin,end,unwind) ----
funcs = {}
pdata = None
pdata_va = None
for s in pe.sections:
    if s.Name.rstrip(b"\0") == b".pdata":
        pdata = s.get_data()
        pdata_va = s.VirtualAddress
entries = len(pdata) // 12
for i in range(entries):
    b, e, u = struct.unpack_from("<III", pdata, i * 12)
    if b == 0:
        continue
    funcs.setdefault(b, e)
print(f"pdata functions: {len(funcs)}")

# ---- disassemble everything in .text, group into functions ----
starts = sorted(funcs)
insns_by_func = collections.defaultdict(list)
for idx, st in enumerate(starts):
    end = funcs[st]
    off = st - text_va
    size = min(end, text_va + len(text)) - st
    if size <= 0:
        continue
    code = text[off:off + size]
    for ins in md.disasm(code, st):
        insns_by_func[st].append(ins)

print("disassembled funcs:", len(insns_by_func),
      "insns:", sum(len(v) for v in insns_by_func.values()))


def target_of(ins):
    """Return (kind, value) for control-transfer / data references."""
    out = []
    if ins.mnemonic in ("call", "jmp"):
        if ins.operands and ins.operands[0].type == CS_OP_IMM:
            out.append(("direct", ins.operands[0].imm))
        elif ins.operands and ins.operands[0].type == CS_OP_MEM:
            m = ins.operands[0].mem
            if m.base == 0x29 + 0:  # placeholder, handled below
                pass
            # RIP-relative memory operand -> IAT or data
            if m.base == 0:
                pass
        # rip-relative detection
        if ins.operands and ins.operands[0].type == CS_OP_MEM and ins.operands[0].mem.base == 0:
            out.append(("mem", ins.operands[0].mem.disp))
    return out


X86_REG_RIP = None
for r in md.reg_name  and []:
    pass

# find RIP register id
RIP = None
for i in range(300):
    n = md.reg_name(i)
    if n == "rip":
        RIP = i
        break
print("RIP reg id", RIP)

# map IAT slot -> imported name
iat = {}
if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
    for d in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in d.imports:
            iat[imp.address - IB] = (d.dll.decode(), imp.name.decode() if imp.name else f"ord#{imp.ordinal}")

edges = collections.defaultdict(set)      # caller -> {callee rva}
iat_calls = collections.defaultdict(set)  # caller -> {(dll,name)}
datarefs = collections.defaultdict(set)   # caller -> {rva}
strings = {}
for f, insns in insns_by_func.items():
    for ins in insns:
        ops = ins.operands
        for op in ops:
            if op.type == CS_OP_MEM and op.mem.base == RIP:
                tgt = ins.address + ins.size + op.mem.disp
                rva = tgt
                if ins.mnemonic in ("call", "jmp"):
                    if rva in iat:
                        iat_calls[f].add(iat[rva])
                    else:
                        datarefs[f].add(rva)
                else:
                    datarefs[f].add(rva)
        if ins.mnemonic in ("call", "jmp") and ops and ops[0].type == CS_OP_IMM:
            t = ops[0].imm
            if ins.mnemonic == "call":
                edges[f].add(t)

# ---- string extraction from .rdata ----
rdata = None
rdata_va = None
for s in pe.sections:
    if s.Name.rstrip(b"\0") == b".rdata":
        rdata = s.get_data()
        rdata_va = s.VirtualAddress

strmap = {}
for m in re.finditer(rb"[\x20-\x7e]{4,200}", rdata):
    strmap[rdata_va + m.start()] = m.group().decode()

# strings referenced by an instruction address that falls inside a string
def string_at(rva):
    if rva in strmap:
        return strmap[rva]
    # check nearest preceding start within 2 bytes
    for d in (0, 1):
        if rva - d in strmap:
            return strmap[rva - d]
    return None


def resolve_export(thunk_rva):
    """Follow jmp thunks to the real implementation."""
    seen = set()
    cur = thunk_rva
    while cur in funcs and cur not in seen:
        seen.add(cur)
        ins = insns_by_func.get(cur, [])
        if len(ins) == 1 and ins[0].mnemonic == "jmp" and ins[0].operands[0].type == CS_OP_IMM:
            cur = ins[0].operands[0].imm - IB
            continue
        break
    return cur


exports = {}
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    nm = (e.name or b"").decode()
    exports[nm] = {"rva": e.address, "impl": resolve_export(e.address),
                   "ordinal": e.ordinal}

json.dump({
    "image_base": IB,
    "exports": exports,
    "funcs": {str(k): v for k, v in funcs.items()},
    "strings": {str(k): v for k, v in strmap.items()},
    "iat": {str(k): v for k, v in iat.items()},
    "edges": {str(k): sorted(v) for k, v in edges.items()},
    "iat_calls": {str(k): sorted(v) for k, v in iat_calls.items()},
    "datarefs": {str(k): sorted(v) for k, v in datarefs.items()},
}, open(OUT, "w"), indent=1)

print("\nEXPORT -> implementation")
for nm, d in sorted(exports.items(), key=lambda x: x[1]["ordinal"]):
    print("  %-32s thunk=%08x impl=%08x" % (nm, d["rva"], d["impl"]))

print("\nstring count", len(strmap), " iat", len(iat))
