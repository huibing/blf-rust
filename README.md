# blf

[![CI](https://github.com/example/blf/actions/workflows/ci.yml/badge.svg)](https://github.com/example/blf/actions/workflows/ci.yml)

A pure-Rust reader and writer for **BLF** (Binary Logging Format), the log
container written by Vector CANoe / CANalyzer. No Vector SDK, no C++ runtime, no
`unsafe`: one dependency (`flate2`, pure-Rust backend).

The interesting part of this crate is not the format — it is the **evidence that
the implementation is correct**. Everything here is verified against Vector's own
`binlog.dll`: files are exchanged in both directions and compared frame by frame.
That method and its results are described first.

## Verification

### Why a DLL is the right oracle

A format implementation can be self-consistent and still wrong: write a file,
read it back with the same code, and every test passes. The only way to know the
bytes are right is to have an independent implementation read them — and the
only authoritative implementation of BLF is the one Vector ships.

So `binlog.dll` 4.6.4.0 (x64) is used as the oracle in four complementary ways.
In all of them the **expected values are recomputed by the harness**, never taken
from either implementation, so agreement means both are right rather than both
being wrong the same way.

| Layer | Question it answers | Runs in CI |
|---|---|---|
| Round trip, both directions | do the two implementations agree on real files, field by field? | Rust half only |
| Frame-by-frame over a corpus | does every object match in timestamp, type, size, flags and payload? | no |
| Encoder byte equality | does the writer emit exactly the bytes the DLL emits? | no |
| Aggregate digest | same object stream, same header, same sizes? | no |

The DLL half needs the proprietary library and a Windows host, so those live in
`tools/oracle/` and are run locally; `cargo test` covers the Rust half.

### 1. Round trip in both directions

`tools/oracle/roundtrip_can.py` writes 100 CAN frames with one implementation and
reads them back with the other:

```
rust -> dll   examples/write_frames writes 100 frames, binlog.dll reads them
dll  -> rust  binlog.dll writes 100 frames, examples/can_frames reads them
```

Frame `i` is defined once, in the harness:

```
timestamp = (i + 1) * 1000      channel = 1 + i % 2     flags = i % 2
dlc       = 8                   id      = 0x100 + i     data[k] = (i*7 + k*13) & 0xFF
```

and every field of every frame is checked against that definition — timestamp,
channel, flags, DLC, identifier and all eight payload bytes.

Result:

```
== rust -> dll
  examples/write_frames wrote 1616 bytes
  binlog.dll read: 100 frames, all fields match (ts/channel/flags/dlc/id/data)

== dll -> rust
  binlog.dll wrote 1614 bytes
  blf read: 100 frames, all fields match (ts/channel/flags/dlc/id/data)

== byte level
  decompressed object streams are byte-identical (4856 bytes, index garbage masked)
```

The last line is the strongest statement available: the two files are not merely
semantically equal, their decompressed object streams are the same bytes. The
2-byte file size difference comes from the compressed stream only — see
[known divergences](#known-divergences).

The Rust half of the same test is also a plain cargo test
(`tests/roundtrip_can.rs`, stored and zlib containers), so CI keeps it honest
without the DLL.

### 2. Frame by frame over a corpus

`tools/oracle/compare_frames.py` makes both sides parse the same file and emit
one line per object:

```
<index> <type> <timestamp> <flags> <fixed-hex> <blob0-hex> <blob1-hex> ...
```

That covers the timestamp, object type, on-disk size, flags, every fixed field and
every payload byte. The Rust side slices the record itself; the DLL side drives
`BLPeekObject` + `BLReadObjectSecure` and dereferences the payload pointers.

Result over the corpus (CANoe-written files, DLL-written files, a 4000-object file
with a seek index, and a file holding one object of every variable-length type):

```
tests/data/canoe_test.blf       1668 frames, all identical
tests/data/dll_all_types.blf      30 of 32 identical, 2 explained below
tests/data/dll_indexed.blf      4001 frames, all identical
tests/data/dll_metadata.blf        2 frames, all identical
tests/data/dll_raw.blf             5 frames, all identical
tests/data/dll_zlib.blf            5 frames, all identical
```

**5713 frames, 5711 identical.** Running one object per file
(`--per-type`) covers all 34 variable-length layouts: **31 identical, 3 explained
by defects in the DLL's own reader** (section 5 below).

This layer found a real bug in the reader: types 117 and 120 were treated as
4-byte padded, although their records are not, so the reader advanced two bytes
too far and every following record was unreadable. A unit test now keeps the
padding table and the layout table in agreement for every type id.

### 3. Encoder byte equality

`tools/oracle/probe_types.py` feeds the same geometry and field values to both
implementations for every variable-length object type, and compares the resulting
records byte for byte:

```
34 of 34 types byte-identical
```

The Rust writer emits exactly what the DLL emits, for all 34 layouts, including
the fields the DLL pins to fixed values.

### 4. Aggregate digest

`tools/oracle/compare.py` compares a summary of each file — header fields, object
count, sum of sizes, and an FNV-1a digest over the `(type, size)` stream:

```
6 of 6 files match
```

### 5. Where the DLL itself is wrong

Three defects in `binlog.dll`'s read path were found by the frame comparison and
are excluded from the results above, each narrowed to the exact bytes:

| Type | Defect |
|---|---|
| 102 | the payload pointer is rebuilt pointing 5 bytes before the data |
| 124, 128 | the variable-length length fields are returned as zero |
| 117, 120 | `BLSkipObject` advances by the wrong amount, after which `BLPeekObject` returns FALSE and the rest of the file is unreadable |

The DLL also writes three regions of uninitialised stack memory into the files it
produces (a container header field, the seek index object, and the metadata
marker). This crate writes zeros there, so its output is reproducible and leaks
nothing; the comparison masks exactly those bytes.

## Known divergences

| Area | Difference | Why |
|---|---|---|
| Compressed containers | different bytes, identical content | the DLL links zlib 1.2.3, this crate uses miniz_oxide |
| Uninitialised fields | zeros here, stack garbage there | see above; deliberate |
| Corrupt input | returns an error | the DLL resynchronises on a best-effort basis |
| Object types | 88 of 129 have typed decoders (every bus Vector still sells) | the rest are exposed as raw record bytes |

Stored (uncompressed) output is byte-identical to the DLL apart from the
uninitialised regions, which is what the 100-frame round trip above demonstrates.

## Usage

### Reading

```rust
use blf::{BlfFile, Decoded};

let mut file = BlfFile::open("demo.blf")?;
while let Some(obj) = file.next_object()? {
    match obj.decode()? {
        Decoded::CanMessage(m) => {
            println!("{:#x} dlc {} {:02x?}", m.id, m.dlc, &m.data[..m.dlc as usize])
        }
        Decoded::EnvironmentVariable(v) => {
            println!("{} = {:?}", v.name_lossy(), v.value(obj.header.object_type))
        }
        _ => {}
    }
}
```

`next_object()` borrows the internal window (zero copy). Use
`next_object_into(&mut Vec<u8>)` for owned bytes, `skip_object()` to advance only,
and `seek_time(ns)` to jump to the first object at or after a timestamp.
`position()` / `set_restore_point()` mirror `BLMoveToRestorePoint`.

Typed decoders cover 88 of the 129 object types declared in `binlog_objects.h`:
the whole CAN family (messages, error and overload frames, driver statistics,
errors, hardware sync, CAN FD), the whole LIN family (messages, all error and
event types, statistics, disturbance and long-dominant-signal records), the
Ethernet / WLAN / AFDX family (frames, errors, link status, statistics) and the
whole FlexRay family (data and sync frames, V6 messages, receive messages, start
of cycle, status and error records) — plus ARINC 429 words, errors, status and
per-label bus statistics, J1708 messages, GPS samples, the real-time clock,
K-Line status, queue data-loss markers, serial port events, global markers,
application triggers, function bus and trigger-condition declarations, and
environment variables, application text, system variables and event comments.
What remains is MOST (27, a bus Vector no longer sells) and the reserved ids
declared without a structure.
Anything else decodes to `Decoded::Raw` with the record bytes intact;
`tools/oracle/decoder_gap.py` reports what is missing.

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
```

`BlfWriter` handles container framing, compression, the close sequence and the
serialized seek index. For the variable-length types use the typed encoders
(`env_var`, `app_text`, `ethernet_frame`, …) or build a record with `BlobRecord`;
`blob_layout` describes each type's geometry. Metadata goes through
`write_metadata`, which must be called before any other object — the same
constraint the DLL imposes.

## Design notes

* **No `unsafe`** (`unsafe_code = "forbid"`), one dependency.
* **Padding is explicit.** The format pads containers and 25 variable-length
  object types to 4 bytes and excludes that padding from the declared size.
  Getting this wrong desynchronises the stream, so it is modelled as
  `ObjectHeader::padding()` / `record_len()` rather than hidden in the reader.
* **The object stream is continuous.** A record may start in one container and
  finish in the next, so containers are framing, not records. The reader keeps a
  sliding window with container-boundary spans and hands out slices of it.
* **Fail loudly.** Corrupt input returns an error, and absurd size fields are
  rejected before anything is buffered.

## Testing

```powershell
cargo test --all-targets                     # 66 tests + 3 doctests, no DLL needed
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check

# the declared MSRV is 1.85, and CI runs both it and stable, so check both
cargo +1.85 clippy --all-targets -- -D warnings
cargo +1.85 test --all-targets
```

Differential tests against Vector's DLL (Windows + a CANoe installation):

```powershell
python tools/oracle/roundtrip_can.py             # 100 frames, both directions
python tools/oracle/roundtrip_can.py --file X    # decoded CAN messages of any file
python tools/oracle/compare_frames.py            # every frame of the corpus
python tools/oracle/compare_frames.py --per-type # same, one file per object type
python tools/oracle/compare.py                   # header/object-count/digest summary
python tools/oracle/probe_types.py               # 34 encoder layouts
python tools/oracle/decoder_gap.py               # which object types lack a decoder
```

Set `BLF_DLL` if `binlog.dll` is not at the default CANoe path.

## Layout

```
src/types.rs    on-disk structures, object type table, padding rule, header codec
src/reader.rs   streaming reader, seek, restore points, metadata
src/writer.rs   container framing, close sequence, seek index, metadata
src/record.rs   per-type layout table and record builders
src/body.rs     typed object decoding
src/options.rs  provider option registry
src/error.rs    error type
tests/          reader, writer, body, metadata, round-trip, robustness
tools/oracle/   harnesses that drive binlog.dll as the verification oracle
examples/       dump, frames, can_frames, write_frames, encode_types, ...
```

## Licence

MIT (see [`LICENSE-MIT`](LICENSE-MIT)). BLF is Vector Informatik's format; this
crate is an independent implementation for interoperability.