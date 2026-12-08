import json, sys, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM, CS_OP_REG

DLL = r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll"
pe = pefile.PE(DLL)
IB = pe.OPTIONAL_HEADER.ImageBase
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
idx = json.load(open(r"C:\Users\huibing\Documents\deepseek-harness\default-workspace\blf-re\index.json"))
funcs = {int(k): v for k, v in idx["funcs"].items()}
strs = {int(k): v for k, v in idx["strings"].items()}
iat = {int(k): tuple(v) for k, v in idx["iat"].items()}
edges = {int(k): set(v) for k, v in idx["edges"].items()}
iatc = {int(k): set(map(tuple, v)) for k, v in idx["iat_calls"].items()}
drefs = {int(k): set(v) for k, v in idx["datarefs"].items()}

text = None; tva = None
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        text = s.get_data(); tva = s.VirtualAddress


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
    return s.get_data()[off:off + n]


def code(rva, n=0x100):
    off = rva - tva
    return text[off:off + n]


def dis(rva, n=0x100, stop_ret=True):
    out = []
    for ins in md.disasm(code(rva, n), rva):
        out.append(ins)
        if stop_ret and ins.mnemonic in ("ret", "int3"):
            break
    return out


def fname(rva):
    # reverse lookup export
    for nm, d in EXPO.items():
        if d["rva"] == rva:
            return nm
    return None


EXPO = {}
for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
    EXPO[(e.name or b"").decode()] = {"rva": e.address, "ordinal": e.ordinal}


def annot(ins):
    note = ""
    ops = ins.operands
    for op in ops:
        if op.type == CS_OP_MEM and op.mem.base == 41:  # rip
            tgt = ins.address + ins.size + op.mem.disp
            rva = tgt
            if rva in iat:
                note += f"   ; {iat[rva][0]}!{iat[rva][1]}"
            elif rva in strs:
                note += f'   ; "{strs[rva]}"'
            elif rva in funcs:
                note += f"   ; func_{rva:x}"
            else:
                note += f"   ; data_{rva:x}"
    if ins.mnemonic in ("call", "jmp") and ops and ops[0].type == CS_OP_IMM:
        t = ops[0].imm
        nm = fname(t)
        note += f"   ; {nm or ('func_%x' % t)}"
    return note


def dump(rva, n=0x100, label=None, raw=False):
    print(f"\n=== {label or ''} @ {rva:#x} ({fname(rva) or 'sub'}) ===")
    for ins in dis(rva, n, stop_ret=not raw):
        print("  %08x  %-24s %s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic + " " + ins.op_str, annot(ins)))


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        dump(0xAF80, 0x120, "export stub region")
    for a in args:
        dump(int(a, 0), 0x200)
