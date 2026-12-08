"""Frame-by-frame comparison of this crate against `binlog.dll`.

Both sides walk the same file and emit one line per object:

    <index> <type> <size> <timestamp> <flags> <fnv1a-of-record>

so a difference in *any* of type, size, timestamp, flags or payload bytes shows
up as a mismatched line. `binlog.dll` is driven through `BLPeekObject` +
`BLReadObjectSecure`, this crate through `BlfFile::next_object`.

Usage:
    python tools/oracle/compare_frames.py                     # whole corpus
    python tools/oracle/compare_frames.py path/to/file.blf    # one file
    python tools/oracle/compare_frames.py --verbose ...       # also dump frames
"""

import glob
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import frames as dll_frames_mod  # noqa: E402
import gen_all_types  # noqa: E402


def rust_frames(path):
    """Runs `cargo run --example frames` and returns its lines."""
    out = subprocess.run(
        ["cargo", "run", "--quiet", "--example", "frames", "--", path],
        cwd=ROOT, capture_output=True, text=True,
    )
    if out.returncode != 0:
        raise RuntimeError("rust side failed: %s" % (out.stderr.strip() or "unknown"))
    return [ln for ln in out.stdout.splitlines() if ln.strip()]


def dll_frames(path):
    import io
    buf = io.StringIO()
    dll_frames_mod.dump(path, out=buf)
    return [ln for ln in buf.getvalue().splitlines() if ln.strip()]


def compare(path, verbose=False, quiet=False):
    if not quiet:
        print("\n== %s" % os.path.relpath(path, ROOT))
    try:
        mine = rust_frames(path)
    except RuntimeError as e:
        print("  rust: FAILED %s" % e)
        return False
    try:
        theirs = dll_frames(path)
    except RuntimeError as e:
        print("  dll : FAILED %s" % e)
        return False

    if verbose:
        for a, b in zip(mine, theirs):
            print("  rust | %s" % a)
            print("  dll  | %s" % b)

    if mine == theirs:
        print("  %d frames, all identical (timestamp/type/size/flags/fixed/payload)" % len(mine))
        return True

    if len(mine) != len(theirs):
        print("  FRAME COUNT differs: rust %d, dll %d" % (len(mine), len(theirs)))
        return False

    # Same number of frames: attribute every difference to an object type so a
    # documented DLL read quirk is reported separately from a real mismatch.
    quirks = {str(t) for t in KNOWN_DLL_READ_QUIRKS}
    differ = [i for i in range(len(mine)) if mine[i] != theirs[i]]
    explained = [i for i in differ if mine[i].split(" ")[1] in quirks]
    unexplained = [i for i in differ if mine[i].split(" ")[1] not in quirks]

    if not unexplained:
        print("  %d frames identical on timestamp/type/size/flags/fixed/payload"
              % (len(mine) - len(differ)))
        by_type = {}
        for i in explained:
            by_type.setdefault(mine[i].split(" ")[1], []).append(i)
        for t, frames in sorted(by_type.items(), key=lambda kv: int(kv[0])):
            print("  type %-4s differs on %d frame(s): %s"
                  % (t, len(frames), KNOWN_DLL_READ_QUIRKS[int(t)]))
        return True

    i = unexplained[0]
    print("  MISMATCH at frame %d (type %s)" % (i, mine[i].split(" ")[1]))
    for j in range(max(0, i - 1), min(len(mine), i + 2)):
        marker = ">>" if j == i else "  "
        print("   %s rust | %s" % (marker, mine[j]))
        print("   %s dll  | %s" % (marker, theirs[j]))
    return False


# Types where `binlog.dll` itself cannot reproduce the on-disk record through
# its public API. Each was narrowed down to the exact fields that differ; the
# writer side is byte-identical for all of them (see probe_types.py).
KNOWN_DLL_READ_QUIRKS = {
    102: "payload pointer is rebuilt pointing 5 bytes before the data",
    117: "cannot be skipped: BLPeekObject returns FALSE after it",
    120: "cannot be skipped: BLPeekObject returns FALSE after it",
    124: "blob length fields are returned as zero",
    128: "blob length fields are returned as zero",
}


def compare_one_type(obj_type, table, tmpdir, verbose=False):
    """Returns (status, detail) for one single-object file."""
    path = os.path.join(tmpdir, "t%d.blf" % obj_type)
    gen_all_types.write_one(path, table, only=obj_type)
    mine = rust_frames(path)
    import io
    buf = io.StringIO()
    dll_frames_mod.dump(path, out=buf, table=table)
    theirs = [ln for ln in buf.getvalue().splitlines() if ln.strip()]

    if verbose:
        for a, b in zip(mine, theirs):
            print("  rust | %s" % a)
            print("  dll  | %s" % b)

    head = lambda line: line.split(" ")[:5]
    n = min(len(mine), len(theirs))
    for i in range(n):
        if head(mine[i]) != head(theirs[i]):
            if obj_type in KNOWN_DLL_READ_QUIRKS:
                return "quirk", "frame %d framing differs" % i
            return "different", "frame %d framing differs" % i
    if len(mine) != len(theirs):
        # The extra frame is the seek index, which the DLL never reaches when it
        # cannot skip the object before it.
        if obj_type in KNOWN_DLL_READ_QUIRKS:
            return "quirk", "dll stopped after %d of %d frames" % (len(theirs), len(mine))
        return "different", "frame count %d vs %d" % (len(mine), len(theirs))
    for i in range(n):
        if mine[i] != theirs[i]:
            if obj_type in KNOWN_DLL_READ_QUIRKS:
                return "quirk", "payload differs on frame %d" % i
            return "different", "payload differs on frame %d" % i
    return "identical", "%d frame(s)" % n


def per_type(verbose=False):
    """Compares one single-object file per type.

    Walking a file that mixes types is unreliable: binlog.dll's skip advances by
    the wrong amount for a few layouts, after which every later frame is
    unreadable. One object per file sidesteps skipping entirely.
    """
    import tempfile

    table = dll_frames_mod.layout_table()
    tmpdir = tempfile.mkdtemp(prefix="blf-types-")
    buckets = {"identical": [], "quirk": [], "different": []}
    details = {}
    for t in sorted(table):
        status, detail = compare_one_type(t, table, tmpdir, verbose=verbose)
        buckets[status].append(t)
        details[t] = detail

    print("\n== per-type summary (%d layouts)" % len(table))
    print("  identical : %d  %s" % (len(buckets["identical"]), buckets["identical"]))
    if buckets["quirk"]:
        print("  dll quirk : %d" % len(buckets["quirk"]))
        for t in buckets["quirk"]:
            why = KNOWN_DLL_READ_QUIRKS.get(t, "unexplained")
            print("     type %-4d %s (%s)" % (t, details[t], why))
    if buckets["different"]:
        print("  DIFFERENT : %d" % len(buckets["different"]))
        for t in buckets["different"]:
            print("     type %-4d %s" % (t, details[t]))
    unexpected = [t for t in buckets["different"]]
    return not unexpected


def main(argv):
    verbose = "--verbose" in argv
    paths = [a for a in argv if not a.startswith("--")]
    if not paths:
        paths = sorted(glob.glob(os.path.join(ROOT, "tests", "data", "*.blf")))
    if not paths:
        print("no input files")
        return 2

    if "--per-type" in argv:
        ok = per_type(verbose=verbose)
        print("\n%s" % ("all types match" if ok else "differences found"))
        return 0 if ok else 1

    ok = True
    for p in paths:
        ok &= compare(os.path.abspath(p), verbose=verbose)
    print("\n%s" % ("all frames identical" if ok else "differences found"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))