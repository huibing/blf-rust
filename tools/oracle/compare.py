"""Differential test: `binlog.dll` vs the Rust `blf` crate.

For each file it builds the same summary from both sides and diffs it:

    header app=<major>.<minor>.<id> build=<build> format=<v> file_size=<n>
           uncompressed=<n> objects=<n> index=<off>
    objects=<n> sizes=<sum of object_size> records=<sum of record_len> digest=<fnv1a>
    hist <type>=<count>            (one line per type, ascending)

The DLL side uses only `BLGetFileStatistics` + `BLPeekObject`/`BLSkipObject`,
so it exercises the real parser without needing per-type structures.

Usage:
    python tools/oracle/compare.py tests/data/*.blf
    python tools/oracle/compare.py --rust-only tests/data/canoe_test.blf
"""

import ctypes as C
import glob
import os
import struct
import subprocess
import sys

DLL = os.environ.get(
    "BLF_DLL",
    r"C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations"
    r"\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll",
)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

GENERIC_READ = 0x80000000

PADDED = {6, 7, 8, 9, 32, 33, 65, 69, 71, 72, 76, 77, 78, 79, 80, 81,
          83, 84, 85, 90, 92, 93, 96, 97, 102, 117, 120}


class Stats(C.Structure):
    _pack_ = 8
    _fields_ = [("size", C.c_uint32), ("id", C.c_ubyte), ("major", C.c_ubyte),
                ("minor", C.c_ubyte), ("build", C.c_ubyte),
                ("fileSize", C.c_uint64), ("uncSize", C.c_uint64),
                ("objCount", C.c_uint32), ("objRead", C.c_uint32)]


def fnv1a(h, data):
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def dll_summary(path):
    bl = C.WinDLL(DLL)
    bl.BLCreateFile.argtypes = [C.c_char_p, C.c_uint32]
    bl.BLCreateFile.restype = C.c_void_p
    bl.BLCloseHandle.argtypes = [C.c_void_p]
    bl.BLGetFileStatistics.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLPeekObject.argtypes = [C.c_void_p, C.c_void_p]
    bl.BLSkipObject.argtypes = [C.c_void_p, C.c_void_p]

    h = bl.BLCreateFile(path.encode(), GENERIC_READ)
    if not h:
        return None, "BLCreateFile failed"
    st = Stats()
    st.size = C.sizeof(Stats)
    bl.BLGetFileStatistics(h, C.byref(st))

    raw = open(path, "rb").read()
    index_offset = struct.unpack_from("<Q", raw, 0x48)[0] if len(raw) >= 0x50 else 0
    fmt = struct.unpack_from("<I", raw, 0x08)[0] if len(raw) >= 0x0C else 0

    lines = [
        "header app=%d.%d.%d build=%d format=%d file_size=%d uncompressed=%d objects=%d index=%d"
        % (st.major, st.minor, st.id, st.build, fmt, st.fileSize, st.uncSize,
           st.objCount, index_offset)
    ]

    hdr = (C.c_ubyte * 64)()
    hist = {}
    digest = 0xCBF29CE484222325
    n = sizes = records = 0
    while bl.BLPeekObject(h, hdr):
        sig, hs, hv, osz, ot = struct.unpack_from("<IHHII", bytes(hdr), 0)
        if sig != 0x4A424F4C:
            bl.BLCloseHandle(h)
            return None, "bad signature from BLPeekObject at object %d" % n
        hist[ot] = hist.get(ot, 0) + 1
        sizes += osz
        records += osz + ((osz & 3) if ot in PADDED else 0)
        digest = fnv1a(digest, struct.pack("<II", ot, osz))
        n += 1
        if not bl.BLSkipObject(h, hdr):
            break
    bl.BLCloseHandle(h)

    lines.append("objects=%d sizes=%d records=%d digest=%016x" % (n, sizes, records, digest))
    for t in sorted(hist):
        lines.append("hist %d=%d" % (t, hist[t]))
    return lines, None


def rust_summary(path):
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "dump", "--", path],
        cwd=ROOT, capture_output=True, text=True,
    )
    if out.returncode != 0:
        return None, out.stderr.strip() or "cargo run failed"
    return [ln for ln in out.stdout.splitlines() if ln.strip()], None


def main(argv):
    rust_only = "--rust-only" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        paths = sorted(glob.glob(os.path.join(ROOT, "tests", "data", "*.blf")))
    if not paths:
        print("no input files")
        return 2

    failures = 0
    for p in paths:
        p = os.path.abspath(p)
        print(f"\n== {os.path.relpath(p, ROOT)}")
        rs, err = rust_summary(p)
        if err:
            print("  rust: FAILED", err)
            failures += 1
            continue
        for ln in rs:
            print("  rust |", ln)
        if rust_only:
            continue
        ds, err = dll_summary(p)
        if err:
            print("  dll : FAILED", err)
            failures += 1
            continue
        for ln in ds:
            print("  dll  |", ln)
        if rs == ds:
            print("  => MATCH")
        else:
            failures += 1
            print("  => MISMATCH")
            for a, b in zip(rs, ds):
                if a != b:
                    print("     rust:", a)
                    print("     dll :", b)
            if len(rs) != len(ds):
                print("     line counts differ: rust=%d dll=%d" % (len(rs), len(ds)))
    print(f"\n{failures} file(s) mismatched" if failures else "\nall files match")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))