# Test plan

Goal: prove that this crate and Vector's `binlog.dll` agree, not that the crate
agrees with itself.

Three definitions of "correct", in increasing strength:

1. **Same semantics** — for the same file, both implementations report the same
   objects, timestamps and payloads.
2. **Same bytes in** — for the same content, both produce the same on-disk
   records (achievable for stored containers).
3. **Same API behaviour** — return values, statistics fields, seek landings and
   error cases behave alike.

Nothing below trusts either implementation as the reference: the expected values
are recomputed by the harness.

---

## 1. Layers

### L1 — unit tests (no DLL)

Pure logic, run on every commit:

| Case | Assertion |
|---|---|
| File header | field offsets, version handling, index offset at `0x48` |
| Object header | signatures, `mHeaderSize`, `mObjectSize`, type |
| Padding | the 25 padded layouts pad by `size & 3`, the rest do not |
| Containers | method 0/2, uncompressed size, payload length, padding |
| Record length | padding table and layout table agree for every type id |
| Typed decoding | field extraction for all 88 types, truncation returns an error |
| Decoder coverage | `SUPPORTED_TYPES` and `decode()` agree for every type id |
| Errors | non-BLF input, truncated header/container, unknown compression, zlib damage |

### L1.5 — robustness

`tests/robustness.rs` mutates the corpus deterministically (byte flips,
truncation, 32-bit word overwrites, range fills) and feeds random garbage, 584
cases in total. Each runs the whole read pipeline inside `catch_unwind` and must
return an `Error`, never panic. Two targeted cases assert that absurd size fields
(`mObjectSize = 0xFFFFFFFF`) are rejected before anything is buffered.

### L2 — round trip in both directions

`tools/oracle/roundtrip_can.py`, 100 CAN frames:

```
rust -> dll   examples/write_frames writes, binlog.dll reads
dll  -> rust  binlog.dll writes, examples/can_frames reads
```

Frame `i` is defined once in the harness — timestamp `(i+1)*1000`, channel
`1 + i%2`, flags `i%2`, dlc 8, id `0x100+i`, `data[k] = (i*7+k*13) & 0xFF` — and
every field of every frame is compared against it. The two files' decompressed
object streams are compared byte for byte as well.

`roundtrip_can.py --file <path>` applies the same field comparison to an
existing log, whichever CAN layout it uses (type 1 or type 86), and is the way to
check a real measurement against the DLL.

### L3 — frame by frame over a corpus

`tools/oracle/compare_frames.py`. Both sides parse the same file and emit one
line per object:

```
<index> <type> <timestamp> <flags> <fixed-hex> <blob0-hex> ...
```

covering timestamp, type, on-disk size, flags, every fixed field and every
payload byte. `--per-type` runs one object per file, which covers every layout
without relying on the DLL's ability to skip past an object.

### L4 — encoder byte equality

`tools/oracle/probe_types.py`. For each variable-length layout both
implementations receive the same geometry and field values, and the resulting
records are compared byte for byte.

### L5 — aggregate digest

`tools/oracle/compare.py`. Compares a summary per file: header fields, object
count, sum of sizes, and an FNV-1a digest over the `(type, size)` stream.

---

## 2. Corpus

| File | Contents | Purpose |
|---|---|---|
| `canoe_test.blf` | 1000 CAN messages + 668 environment variables, written by CANoe | real-world producer |
| `dll_raw.blf` | 4 CAN messages, stored containers | byte-level parity at level 0 |
| `dll_zlib.blf` | 4 CAN messages, compressed | compressed path |
| `dll_indexed.blf` | 4000 CAN messages, seek index, records spanning containers | scale, index, splitting |
| `dll_metadata.blf` | one metadata blob | metadata round trip |
| `dll_all_types.blf` | one object per variable-length layout | record lengths for all layouts |

Generated with `tools/oracle/gen_all_types.py` and `probe_write.py`.

---

## 3. Acceptance criteria per API

| API | Criterion |
|---|---|
| `BLCreateFile` / `Ex` / `Ex2` | opens CANoe and DLL files; callbacks out of scope |
| `BLCloseHandle` | read mode releases resources; write mode flushes, writes the index and rewrites the header |
| `BLPeekObject` | 16-byte base header, containers transparent |
| `BLReadObjectSecure` | truncation when `expectedSize < mObjectSize`, zero-fill when larger |
| `BLSkipObject` | padded layouts advance by `size + (size & 3)`; `0x73` is not counted |
| `BLFreeObject` | releasing a decoded object is a no-op here |
| `BLWriteObject` | 34 layouts byte-identical; other types written verbatim |
| `BLSetWriteOptions` | level clamped to 0–9; level 0 selects stored containers |
| `BLSetApplication` | four bytes land at `0x0C`, `0x0E`, `0x0F`, `0x24` |
| `BLSetMeasurementStartTime` | 16 bytes at `0x28` |
| `BLGetFileStatistics` / `Ex` | fields match; `objects_read` tracks progress |
| `BLSeekTime` | same landing object as the DLL, with and without an index |
| `BLFlushFileBuffers` | flushes the pending container; output size matches |
| `BLSetRestorePoint` / `Move` / `Clear` | round trip through recorded positions |
| `BLWriteMetadata` / `BLEnumMetadata` | chunked at 2048 bytes, must precede other objects |
| `BLGet/SetProviderOption*` | typed registry; a type mismatch returns `None` |
| `BLSetNotificationEvent` | hook fires on every container flush |

---

## 4. Running

```powershell
# everything that does not need the DLL
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check

# MSRV (declared in Cargo.toml, tested by CI alongside stable)
cargo +1.85 clippy --all-targets -- -D warnings
cargo +1.85 test --all-targets

# differential runs against Vector's DLL (Windows + CANoe installation)
python tools/oracle/roundtrip_can.py
python tools/oracle/compare_frames.py
python tools/oracle/compare_frames.py --per-type
python tools/oracle/compare.py
python tools/oracle/probe_types.py
```

Set `BLF_DLL` if `binlog.dll` is not at the default CANoe path.

---

## 5. Deliberate differences

| Area | Difference | Reason |
|---|---|---|
| Compressed containers | different bytes, same content | zlib 1.2.3 vs miniz_oxide |
| Uninitialised fields | zeros here | reproducible output, no data leak |
| Corrupt input | error | silent resynchronisation hides damage |
| Seek index entries | every 1000 objects | the DLL records one object later; both are valid indexes |
| Object types | 8 decoded, rest raw | raw bytes are always available |

The differential harnesses mask exactly the uninitialised bytes and skip nothing
else, so a real divergence cannot hide behind the list above.