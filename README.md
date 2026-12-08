# blf

[![CI](https://github.com/example/blf/actions/workflows/ci.yml/badge.svg)](https://github.com/example/blf/actions/workflows/ci.yml)

Pure-Rust reader and writer for **Vector BLF** (Binary Logging Format), the log
container used by CANoe / CANalyzer.

Reverse-engineered from `binlog.dll` 4.6.4.0 (x64, SHA-256
`17449cb728864d4502e6e49900e52a67d5170c67a48790ce173663c23aef0a9a`) by
decompiling the shipped binary and diffing the files it produced. No Vector
source or SDK is involved; the format notes in
[`docs/BLF-FORMAT.md`](docs/BLF-FORMAT.md) come from the binary and from files it
wrote.

## Status

| Area | State |
|---|---|
| `LOGG` header, `LOG_CONTAINER`, `LOBJ` object framing | done |
| 4-byte container/object padding | done |
| stored + zlib containers | done |
| records that straddle containers | done |
| statistics | done |
| seek by timestamp (index + fallback) | done |
| restore points | done |
| serialized seek index (`0x73`) | parsed and written |
| writer (containers, header, index) | done — byte-identical at level 0 |
| per-type encoders | all 34 variable-length types, byte-identical |
| metadata (`BLWriteMetadata` / `BLEnumMetadata`) | done |
| provider options | done |
| `IBLCallback` (`BLCreateFileEx2`) | not implemented |
| typed body decode | 8 families (`CanMessage`, `CanFdMessage64`, `EnvironmentVariable`, …) |

Milestones and remaining gaps: [`docs/ROADMAP.md`](docs/ROADMAP.md).
Test strategy: [`docs/TEST-PLAN.md`](docs/TEST-PLAN.md).
Changelog: [`CHANGELOG.md`](CHANGELOG.md).

## Usage

### Reading

```rust
use blf::{object_type_name, BlfFile};

let mut file = BlfFile::open("demo.blf")?;
println!(
    "{} objects, {} bytes, app {}.{}.{} build {}",
    file.header().object_count,
    file.header().file_size,
    file.header().application_major,
    file.header().application_minor,
    file.header().application_id,
    file.header().application_build,
);
while let Some(obj) = file.next_object()? {
    println!(
        "type {:>3} {:<28} size {:>4}",
        obj.header.object_type,
        object_type_name(obj.header.object_type),
        obj.header.object_size
    );
}
# Ok::<(), blf::Error>(())
```

`next_object()` borrows the internal window (zero copy). Use
`next_object_into(&mut Vec<u8>)` for owned bytes, `skip_object()` to advance
only, and `seek_time(ns)` to jump to the first object at or after a timestamp.

`Object::decode()` turns the raw record into a typed value:

```rust
use blf::{BlfFile, Decoded};

let mut f = BlfFile::open("demo.blf")?;
while let Some(obj) = f.next_object()? {
    match obj.decode()? {
        Decoded::CanMessage(m) => println!("{:#x} {:02x?}", m.id, &m.data[..m.dlc as usize]),
        Decoded::EnvironmentVariable(v) => println!("{} = {:?}", v.name_lossy(), v.value(obj.header.object_type)),
        _ => {}
    }
}
# Ok::<(), blf::Error>(())
```

### Writing

```rust
use blf::record::{ObjectSpec, can_message};
use blf::{BlfWriter, WriteOptions};

let mut w = BlfWriter::create("out.blf", WriteOptions::default())?;
for i in 0..3u64 {
    let spec = ObjectSpec::new(1, 1_000 * (i + 1));
    w.write_record(&can_message(spec, 1, 1, 8, 0x100 + i as u32, &[1, 2, 3, 4, 5, 6, 7, 8]))?;
}
w.finish()?;
# Ok::<(), blf::Error>(())
```

For the variable-length types use the typed encoders (`env_var`, `app_text`,
`ethernet_frame`, …) or build a record with `BlobRecord`; `blob_layout` lists
every type's geometry.

## Design notes

* **No `unsafe`** (`unsafe_code = "forbid"`), one dependency (`flate2`, pure-Rust
  backend).
* **Explicit padding**: the format pads containers and 27 variable-length object
  types to 4 bytes and *excludes* that padding from the declared size. It is
  modelled as `ObjectHeader::padding()` / `record_len()` instead of being hidden
  inside the reader.
* **The object stream is continuous**: a record may start in one container and
  finish in the next, so containers are framing, not records.
* **Fail loudly** on corrupt input instead of resynchronising, and reject
  absurd size fields before buffering them.

## Testing

```powershell
cargo test                 # 41 unit/integration tests + 2 doctests
cargo clippy --all-targets -- -D warnings
```

Differential tests against the real DLL (Windows + the CANoe sample install):

```powershell
python tools/oracle/roundtrip_can.py             # 100 frames, rust -> dll and dll -> rust
python tools/oracle/compare_frames.py            # every frame: timestamp + fields + payload
python tools/oracle/compare_frames.py --per-type # same, one file per object type
python tools/oracle/compare.py                   # header/object-count/digest summary
python tools/oracle/probe_types.py               # 34/34 encoder layouts vs DLL
python tools/oracle/probe_index.py               # seek index and BLSeekTime landings
python tools/oracle/probe_write.py               # write corpus with the DLL
```

`compare_frames.py` is the strongest check: both sides parse the same file and
emit one line per object with its timestamp, type, on-disk size, flags, every
fixed field and every payload byte.

## Layout

```
src/types.rs    on-disk structs, object type table, padding rule, header codec
src/reader.rs   streaming reader (header -> container -> objects), seek, restore points
src/writer.rs   container framing, close sequence, seek index, metadata
src/record.rs   per-type layout table and record builders
src/options.rs  provider options registry, metadata blob type
src/error.rs    error type
tests/          reader, writer, metadata, robustness (mutation fuzzing)
tools/oracle/   python ctypes probes that drive binlog.dll as a test oracle
tools/ghidra/   headless decompiler script used to produce docs/analysis
tools/capstone/ lightweight disassembler/index used before Ghidra was set up
docs/           format notes, roadmap, test plan, decompiled corpus
```

## Licence

MIT (see [`LICENSE-MIT`](LICENSE-MIT)). The BLF format itself is
Vector Informatik's; this crate is an independent reimplementation for
interoperability.