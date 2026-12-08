# tools

Harnesses that drive Vector's `binlog.dll` and compare it with this crate. They
are not part of the library and are not needed to use it; they are the evidence
that the implementation is correct.

| Script | Purpose |
|---|---|
| `roundtrip_can.py` | 100 CAN frames, written by one implementation and read by the other, both directions |
| `compare_frames.py` | every frame of a corpus, compared on timestamp, type, size, flags, fixed fields and payload |
| `frames.py` | dumps a file through the DLL in the line format `compare_frames.py` diffs |
| `gen_all_types.py` | writes a corpus with one object per variable-length layout |
| `compare.py` | per-file summary: header fields, object count, size sums, stream digest |
| `probe_types.py` | encoder byte equality for all 34 variable-length layouts |
| `probe_write.py` | writes the small CAN corpora used by the tests |
| `probe_index.py` | seek index contents and `BLSeekTime` landings |
| `probe.py` | open / statistics / walk, with a type histogram |
| `readback.py` | write then read back, checking statistics and object stream |
| `secure.py` | `BLReadObjectSecure` size semantics |
| `walk.py`, `dec.py` | container decoding and object stepping |
| `ctr.py`, `ctrpad.py` | container header and payload padding, byte level |
| `probe_115.py` | compares the seek index object across processes |
| `writetab2.py` | decodes the writer's type dispatch table |

## Requirements

- Windows (the DLL is x64 Windows only).
- Python 3.10+.
- Vector CANoe installed, so that `binlog.dll` is present. Default path:

  `C:\Users\Public\Documents\Vector\CANoe\10.0 (x64)\CANoe Sample Configurations\Programming\BLF_Logging\VS_Project\x64_Release\binlog.dll`

Override with the `BLF_DLL` environment variable.

The scripts that need the Rust side shell out to `cargo run --example …`, so they
must be run from the repository root.

## Results

See the verification section of the top-level [`README.md`](../README.md) for the
current numbers, and [`docs/TEST-PLAN.md`](../docs/TEST-PLAN.md) for the method.