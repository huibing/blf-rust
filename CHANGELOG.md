# Changelog

All notable changes to this crate. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[SemVer](https://semver.org/).

## [0.1.0] — unreleased

First version. Correctness is established against Vector's `binlog.dll` 4.6.4.0
(x64): files are exchanged in both directions and compared frame by frame, and
the writer's records are compared byte for byte for all variable-length object
types. See the verification section of the README for the method and results.

### Added

**Reading**

- `BlfFile`: streaming reader over `LOGG` files — file header, `LOG_CONTAINER`
  framing (stored and zlib), 4-byte padding, `next_object` /
  `next_object_into` / `skip_object`.
- Container payloads are treated as one continuous byte stream, so records that
  straddle two containers decode correctly (verified against the DLL).
- `position` / `seek_to_position` / `rewind` and the `set_restore_point` /
  `move_to_restore_point` / `clear_restore_points` trio.
- `seek_time` / `seek_time_with_progress`: serialized-index lookup plus
  sequential fallback, with the same landing object as `BLSeekTime`.
- `index_entries`: access to the parsed `0x73` seek index.
- `statistics` (equivalent to `BLGetFileStatistics`).
- `read_metadata`: reassembles `BLWriteMetadata` payloads.

**Writing**

- `BlfWriter`: header, container framing at a 131072-byte capacity, zlib or
  stored containers, record splitting at container boundaries, close sequence
  (flush → index → flush → header rewrite) and the serialized seek index with
  the reference implementation's adaptive segment size.
- `write_record` for the types whose on-disk form equals the in-memory struct.
- `BlobRecord` plus `blob_layout`: all 34 variable-length types, including the
  word-counted lengths of `TEST_STRUCT` and the fields `binlog.dll` forces.
- Typed encoders: `can_message`, `can_fd_message64`, `env_var`, `app_text`,
  `event_comment`, `ethernet_frame`, `sys_variable`, `global_marker`,
  `trigger_condition`.
- `write_metadata`, enforcing that metadata precedes all other objects.

**Typed decoding**

- `Object::decode()` returns `Decoded`, covering CAN messages (1), CAN error
  frames (2), CAN FD (100/101), environment variables (6-9) with
  `EnvValue::{Int,Double,String,Data}`, application text (65), Ethernet frames
  (71), system variables (72) and event comments (92). Other types decode to
  `Decoded::Raw`.
- `Object::timestamp()` — the record's timestamp normalised to nanoseconds via
  `mObjectFlags` (bit 0 = 10 µs units), the same value `seek_time` compares
  against. `Object::raw_timestamp()` and `Object::timestamp_flags()` expose the
  on-disk field and the unit selector, plus the free functions
  `object_raw_timestamp` / `object_flags` for callers holding a bare record.
- `Object::original_timestamp()` exposes `VBLObjectHeader2::mOriginalTimeStamp`
  (`+0x20`, 40-byte header variant only) — the timestamp the object had before a
  rewrite, *not* the object's own time.
- `can_fd_message64` now emits the full 144-byte structure, which is how the
  reference implementation stores these records.

**Options**

- `ProviderOptions`: typed `(provider, name)` registry matching
  `BLGet/SetProviderOptionInt|Str|Var`.
- `set_notification_event`: callback fired on every container flush.

### Verification

- 54 tests: reader (18), writer (12), metadata (8), body (7), round-trip (2),
  robustness (4), layout (2), doctests (3).
- `tools/oracle/compare.py`: DLL and this crate produce identical summaries
  (header fields, object count, size sums, FNV-1a digest of the object stream)
  for the whole corpus.
- `tools/oracle/probe_types.py`: 34/34 variable-length types are byte-identical
  to the DLL.
- `tools/oracle/compare_frames.py`: both sides parse the same file and emit one
  line per object (timestamp, type, size, flags, fixed fields, payloads). 5711
  of 5713 frames over the corpus are identical; the two exceptions are types
  whose length fields the DLL itself returns as zero.
- `tools/oracle/roundtrip_can.py`: 100 CAN frames written by this crate are read
  back field-by-field by the DLL, and 100 frames written by the DLL are read
  back by this crate; the expected values are recomputed independently in the
  script. Both directions match, and the decompressed object streams are
  byte-identical apart from the DLL's uninitialised index bytes.
- Level 0 output is byte-identical to the DLL apart from two regions the DLL
  fills with uninitialised stack bytes (container header `+0x1C`, index object
  `+0x20..0x30`, metadata `+0x2C`).

### Fixed

- `compact` rebased the container spans but never dropped the ones it had fully
  consumed. Since `container_at` / `offset_in_container` only break out of their
  scan on a `buf_start` greater than the query offset, the zero-`buf_start`
  leftovers were visited on every record: the lookups degraded to O(containers
  read so far), i.e. quadratic over a long sequential read. Consumed spans are
  now pruned (and the list is rebased in place, without the temporary `Vec`).
  Unit tests in `src/reader.rs` pin the list to a small constant on a file with
  150 containers and check that `Position` still round-trips after compaction.
- `examples/encode_types` built its hex dump with `map(format!)`, which
  `clippy::format_collect` rejects on the declared MSRV (1.85). It now appends
  to a pre-sized `String`.
- The `rust-version = "1.85"` declaration was already in place but never
  exercised locally, which is how the lint above slipped through: clippy 1.99 no
  longer ships `format_collect`. The README and test plan now call for running
  the gate with `cargo +1.85` as well, matching what CI does.

- `write_record` padded records a second time when the encoder had already
  padded them, shifting every following record by up to 3 bytes. The rule is now
  "`write_record` writes a complete record verbatim; encoders pad".
- Types 117 and 120 were treated as 4-byte padded. Their records are not
  aligned, so the reader advanced 2 bytes too far and every following record was
  unreadable. Found by the frame-by-frame comparison; a unit test now
  keeps the padding table and the layout table in agreement.

### Known differences

- Compressed containers are not byte-identical: the DLL uses zlib 1.2.3, this
  crate uses `flate2`/miniz_oxide. Decompressed content is identical and the
  DLL reads the output correctly.
- Uninitialised regions that the DLL writes are written as zeros here, so files
  are reproducible and leak nothing.
- Unknown compression methods and corrupt input produce errors instead of the
  DLL's best-effort resynchronisation.

### Not implemented

- `BLCreateFileEx2`'s `IBLCallback` (`eStreamInit` / `eStreamConnected` /
  `eStreamBroken`).
- Typed decoding of object bodies: callers get the raw record bytes.