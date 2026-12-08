# Status and roadmap

What is implemented, what is verified, and what is left.

## Implemented

### Reading

| Feature | Notes |
|---|---|
| `LOGG` file header | all fields, including the seek-index offset at `0x48` |
| `LOG_CONTAINER` framing | stored and zlib payloads, 4-byte padding |
| Object records | 16-byte base header, per-type record lengths |
| Records spanning containers | the payload stream is treated as continuous |
| Statistics | equivalent to `BLGetFileStatistics` |
| Seek by timestamp | serialized index plus sequential fallback, progress callback |
| Restore points | position, move, clear |
| Metadata | reassembly of `BLWriteMetadata` blobs |
| Typed decoding | CAN (types 1 and 86), CAN error, CAN driver statistics and errors, CAN FD, env vars, app text, Ethernet, sys vars, comments |

### Writing

| Feature | Notes |
|---|---|
| Header | written at open, rewritten at close with final sizes |
| Container framing | 131072-byte payload capacity, records split at the boundary |
| Compression | stored or zlib, level 0–9 |
| Seek index | adaptive segment size, written into its own container |
| Variable-length types | all 34 layouts, via a declarative table |
| Typed encoders | CAN, CAN FD, env vars, app text, comment, Ethernet, sys var, marker, trigger |
| Metadata | chunked, constrained to precede all other objects |
| Provider options | typed `(provider, name)` registry |
| Notification hook | callback on every container flush |

## Verified

| Check | Result |
|---|---|
| Round trip, 100 CAN frames, both directions | all fields match; object streams byte-identical |
| Frame by frame over the corpus | 5713 frames, 5711 identical |
| Frame by frame, one file per layout | 31 of 34 identical, 3 explained by DLL defects |
| Encoder byte equality | 34 of 34 layouts |
| Aggregate digest | 6 of 6 files |
| `cargo test` | 56 tests + 3 doctests |
| Robustness | 584 mutated/random inputs, no panics |

Details and commands: [`TEST-PLAN.md`](TEST-PLAN.md) and the README.

## Remaining

1. **`IBLCallback`** (`BLCreateFileEx2`). The callback interface used by the
   network transport path is not implemented; opening a local file works. The
   event names are `eStreamInit`, `eStreamConnected` and `eStreamBroken`, and the
   callback only fires for remote streams, which is why it is hard to exercise
   without a server.
2. **Typed decoding for the remaining object types.** 11 families are covered;
   the others (LIN, FlexRay, MOST, WLAN, …) are exposed as raw record bytes
   through `Object::data`.
   Adding one is mechanical: a struct plus a decoder in `src/body.rs`.
3. **Typed encoders for the less common layouts.** `BlobRecord` already covers
   every variable-length type; the convenience wrappers exist for the common
   ones only.
4. **Windows-specific paths.** Only `BLCreateFile`-style local files are
   modelled; `BLCreateFileEx`'s `lpServer` / `lpHost` have no equivalent.

## Non-goals

- Byte-identical compressed output. The reference DLL links zlib 1.2.3 and this
  crate uses miniz_oxide, so compressed streams differ even though the content
  is identical. Stored (level 0) output *is* byte-identical.
- Reproducing the DLL's uninitialised fields. Three regions are written as
  zeros here so files are reproducible and leak nothing.
- Resynchronising on corrupt input. This crate returns an error instead.