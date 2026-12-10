//! Streaming reader for BLF files.
//!
//! # Format recap
//!
//! A BLF file is a 144-byte `LOGG` header followed by `LOG_CONTAINER` objects.
//! Each container holds a slice of the object stream, either stored raw or as
//! a zlib stream. Containers and some objects are padded to a 4-byte boundary;
//! **the padding is not included in the declared size**, which is the single
//! most common source of desynchronization when writing a parser.
//!
//! # The object stream is continuous
//!
//! Containers are *framing*, not records: the writer fills each container
//! buffer to its capacity regardless of object boundaries, so **a single
//! object can straddle two containers**. Verified against `binlog.dll`, which
//! returns the real continuation bytes for such an object rather than the next
//! container's header.
//!
//! The reader therefore presents one continuous byte stream: container
//! payloads are appended to a sliding window as they are read, and records are
//! sliced out of that window. `binlog.dll` behaves the same way through
//! `func_11180`.
//!
//! Container objects never surface to the caller, exactly like the DLL.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};

use crate::body::Decoded;
use crate::error::{Error, Result};
use crate::options::{Metadata, ProviderOptions};
use crate::types::{
    CONTAINER_HEADER_EXTRA, Compression, FILE_HEADER_SIZE, FileHeader, FileStatistics, IndexEntry,
    MAX_RECORD_SIZE, OBJ_TYPE_APP_TEXT, OBJ_TYPE_INDEX, OBJ_TYPE_LOG_CONTAINER,
    OBJECT_HEADER_BASE_SIZE, ObjectHeader, Position, object_timestamp,
};

/// One object as seen by the caller.
#[derive(Debug)]
pub struct Object<'a> {
    /// Parsed 16-byte header.
    pub header: ObjectHeader,
    /// Raw record bytes, header included, trailing padding excluded.
    ///
    /// This is exactly what `BLReadObjectSecure` copies into the caller's
    /// structure (truncated to the caller's size).
    pub data: &'a [u8],
    /// File offset of the container this record starts in.
    pub container_offset: u64,
    /// Offset of the record inside that container's decompressed payload.
    pub offset_in_container: usize,
}

impl Object<'_> {
    /// The type-specific body, i.e. everything after the 16-byte base header.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        let n = (OBJECT_HEADER_BASE_SIZE as usize).min(self.data.len());
        &self.data[n..]
    }

    /// Decodes the record into a typed body, when this crate knows the type.
    ///
    /// Returns [`Decoded::Raw`] for types without a decoder; `data` is still
    /// available in that case.
    ///
    /// # Errors
    /// Returns [`Error::Truncated`] when the record is shorter than its type
    /// requires.
    pub fn decode(&self) -> Result<Decoded> {
        crate::body::decode(&self.header, self.data)
    }

    /// Normalised timestamp of this record, in nanoseconds.
    ///
    /// `mObjectTimeStamp` (`+0x18`) with `mObjectFlags` applied: bit 0 means
    /// the raw field is in 10 microsecond units, bit 1 means nanoseconds. This
    /// is the same value [`crate::object_timestamp`] returns and the one
    /// [`BlfFile::seek_time`] compares its target against.
    ///
    /// Returns `None` only for a record too short to hold the field.
    #[must_use]
    pub fn timestamp(&self) -> Option<u64> {
        crate::types::object_timestamp(self.data)
    }

    /// Raw `mObjectTimeStamp` (`+0x18`), in whatever unit
    /// [`Self::timestamp_flags`] selects.
    ///
    /// Use [`Self::timestamp`] unless the on-disk value itself is needed.
    #[must_use]
    pub fn raw_timestamp(&self) -> Option<u64> {
        crate::types::object_raw_timestamp(self.data)
    }

    /// `mObjectFlags` (`+0x10`), which selects the unit of
    /// [`Self::raw_timestamp`]: bit 0 = 10 microsecond units, bit 1 =
    /// nanoseconds.
    #[must_use]
    pub fn timestamp_flags(&self) -> Option<u32> {
        crate::types::object_flags(self.data)
    }

    /// The `VBLObjectHeader2::mOriginalTimeStamp` (`+0x20`), when the record
    /// uses the 40-byte header variant.
    ///
    /// This is the timestamp the object had before a rewrite, not the object's
    /// own time — use [`Self::timestamp`] for that. Like the other raw field it
    /// is returned un-normalised.
    #[must_use]
    pub fn original_timestamp(&self) -> Option<u64> {
        if self.header.header_size < 0x28 || self.data.len() < 0x28 {
            return None;
        }
        Some(u64::from_le_bytes([
            self.data[0x20],
            self.data[0x21],
            self.data[0x22],
            self.data[0x23],
            self.data[0x24],
            self.data[0x25],
            self.data[0x26],
            self.data[0x27],
        ]))
    }

    /// Position of this record, suitable for [`BlfFile::seek_to_position`].
    #[must_use]
    pub fn position(&self) -> Position {
        Position {
            container_offset: self.container_offset,
            offset_in_container: u32::try_from(self.offset_in_container).unwrap_or(u32::MAX),
        }
    }
}

/// Maps a range of the sliding window back to the container it came from.
#[derive(Debug, Clone, Copy)]
struct Span {
    /// First byte of this container's payload inside `buf`.
    buf_start: usize,
    /// File offset of the container.
    container_offset: u64,
    /// Payload offset that `buf_start` corresponds to. Non-zero once
    /// compaction has trimmed the front of a payload.
    payload_base: usize,
}

/// A BLF file opened for reading.
pub struct BlfFile<R> {
    reader: R,
    header: FileHeader,
    /// Sliding window of concatenated, decompressed container payloads.
    buf: Vec<u8>,
    /// Cursor inside `buf`.
    pos: usize,
    /// Container boundaries inside `buf`, ascending.
    spans: Vec<Span>,
    /// Next byte to read from `reader`.
    file_pos: u64,
    /// Reached end of file.
    eof: bool,
    /// Business objects returned so far (`0x73` excluded, like the DLL).
    objects_read: u32,
    /// Lazily loaded seek index.
    index: Option<Vec<IndexEntry>>,
    /// Positions recorded by [`BlfFile::set_restore_point`].
    restore_points: Vec<Position>,
    /// `BLGet/SetProviderOption*` registry.
    provider_options: ProviderOptions,
}

impl<R> std::fmt::Debug for BlfFile<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlfFile")
            .field("header", &self.header)
            .field("objects_read", &self.objects_read)
            .field("buffered", &self.buf.len())
            .field("cursor", &self.pos)
            .field("file_pos", &self.file_pos)
            .finish_non_exhaustive()
    }
}

impl BlfFile<BufReader<File>> {
    /// Opens a BLF file from disk.
    ///
    /// # Errors
    /// Propagates I/O errors and header validation failures.
    pub fn open<P: AsRef<std::path::Path>>(path: P) -> Result<Self> {
        let f = File::open(path)?;
        Self::new(BufReader::new(f))
    }
}

impl<R: Read + Seek> BlfFile<R> {
    /// Creates a reader over an arbitrary `Read + Seek` source.
    ///
    /// # Errors
    /// Propagates I/O errors and header validation failures.
    pub fn new(mut reader: R) -> Result<Self> {
        reader.seek(SeekFrom::Start(0))?;
        // Read what is available (up to the fixed header size) so that a
        // wrong signature is reported as such instead of as an I/O error.
        let mut raw = Vec::with_capacity(FILE_HEADER_SIZE as usize);
        (&mut reader)
            .take(u64::from(FILE_HEADER_SIZE))
            .read_to_end(&mut raw)?;
        let header = FileHeader::parse(&raw)?;
        Ok(Self {
            reader,
            header,
            buf: Vec::new(),
            pos: 0,
            spans: Vec::new(),
            file_pos: u64::from(header.header_size),
            eof: false,
            objects_read: 0,
            index: None,
            restore_points: Vec::new(),
            provider_options: ProviderOptions::default(),
        })
    }

    /// The parsed file header.
    #[must_use]
    pub fn header(&self) -> &FileHeader {
        &self.header
    }

    /// Statistics equivalent to `BLGetFileStatistics`.
    #[must_use]
    pub fn statistics(&self) -> FileStatistics {
        FileStatistics {
            application_id: self.header.application_id,
            application_major: self.header.application_major,
            application_minor: self.header.application_minor,
            application_build: self.header.application_build,
            file_size: self.header.file_size,
            uncompressed_size: self.header.uncompressed_size,
            object_count: self.header.object_count,
            objects_read: self.objects_read,
        }
    }

    /// Returns the next business object, or `None` at end of file.
    ///
    /// The returned view borrows the internal window, so the borrow ends
    /// before the next call. Use [`Self::next_object_into`] to own the bytes.
    ///
    /// # Errors
    /// Returns an error for corrupt headers, truncated payloads, unsupported
    /// compression methods and zlib failures.
    pub fn next_object(&mut self) -> Result<Option<Object<'_>>> {
        self.maybe_compact();
        if !self.fill(OBJECT_HEADER_BASE_SIZE as usize)? {
            return Ok(None);
        }
        let start = self.pos;
        let container_offset = self.container_at(start);
        let header = ObjectHeader::parse(&self.buf[start..], container_offset)?;
        // Reject absurd sizes before buffering them.
        if header.object_size < u32::from(OBJECT_HEADER_BASE_SIZE)
            || header.object_size > MAX_RECORD_SIZE
        {
            return Err(Error::InvalidSize {
                field: "object_size",
                value: u64::from(header.object_size),
            });
        }
        let len = header.record_len();
        if !self.fill(len)? {
            return Err(Error::Truncated {
                what: "object record",
                expected: len,
                available: self.buf.len() - start,
            });
        }
        let offset_in_container = self.offset_in_container(start);
        self.pos += len;
        if header.object_type != OBJ_TYPE_INDEX {
            self.objects_read = self.objects_read.saturating_add(1);
        }
        let data = &self.buf[start..start + header.object_size as usize];
        Ok(Some(Object {
            header,
            data,
            container_offset,
            offset_in_container,
        }))
    }

    /// Same as [`Self::next_object`] but copies the record into `out`.
    ///
    /// # Errors
    /// Same as [`Self::next_object`].
    pub fn next_object_into(&mut self, out: &mut Vec<u8>) -> Result<Option<ObjectHeader>> {
        out.clear();
        let Some(obj) = self.next_object()? else {
            return Ok(None);
        };
        out.extend_from_slice(obj.data);
        Ok(Some(obj.header))
    }

    /// Skips the next object without materializing it.
    ///
    /// # Errors
    /// Same as [`Self::next_object`].
    pub fn skip_object(&mut self) -> Result<bool> {
        Ok(self.next_object()?.is_some())
    }

    // -------------------------------------------------------------- buffering

    /// Ensures `need` bytes are available at the cursor, pulling container
    /// payloads into the window as required. Returns `false` at end of file.
    ///
    /// Never compacts, so offsets into `buf` stay valid for the duration of a
    /// call; [`Self::maybe_compact`] runs at record boundaries instead.
    fn fill(&mut self, need: usize) -> Result<bool> {
        loop {
            if self.buf.len() - self.pos >= need {
                return Ok(true);
            }
            if self.eof {
                return Ok(false);
            }
            if !self.load_next_container()? {
                self.eof = true;
                return Ok(self.buf.len() - self.pos >= need);
            }
        }
    }

    /// Drops consumed bytes once they dominate the window.
    ///
    /// Called at record boundaries so that the amortized cost stays linear.
    fn maybe_compact(&mut self) {
        if self.pos > 0 && (self.pos >= (1 << 20) || self.pos * 2 >= self.buf.len()) {
            self.compact();
        }
    }

    /// Drops consumed bytes from the front of the window.
    fn compact(&mut self) {
        let drop = self.pos;
        if drop == 0 {
            return;
        }
        self.buf.drain(..drop);
        self.pos = 0;
        for s in &mut self.spans {
            if s.buf_start >= drop {
                s.buf_start -= drop;
            } else {
                // The span that contained the old cursor: keep it and record
                // how deep into its payload the new origin sits.
                s.payload_base += drop - s.buf_start;
                s.buf_start = 0;
            }
        }
        // Spans whose payload lies entirely behind the new origin can no longer
        // answer `container_at` / `offset_in_container`, but they would still be
        // visited by both lookups' linear scan (`buf_start == 0` never breaks
        // the loop). Only the last span starting at 0 still holds the cursor,
        // and `buf_start` is non-decreasing, so that zero prefix is contiguous.
        let keep = self
            .spans
            .iter()
            .rposition(|s| s.buf_start == 0)
            .unwrap_or(0);
        self.spans.drain(..keep);
    }

    /// Container file offset for a window offset.
    fn container_at(&self, off: usize) -> u64 {
        let mut found = u64::from(self.header.header_size);
        for s in &self.spans {
            if s.buf_start <= off {
                found = s.container_offset;
            } else {
                break;
            }
        }
        found
    }

    /// Offset inside its container for a window offset.
    fn offset_in_container(&self, off: usize) -> usize {
        let mut base = 0usize;
        let mut payload_base = 0usize;
        for s in &self.spans {
            if s.buf_start <= off {
                base = s.buf_start;
                payload_base = s.payload_base;
            } else {
                break;
            }
        }
        off - base + payload_base
    }

    /// Reads the next container and appends its payload to the window.
    ///
    /// Returns `Ok(false)` at clean end of file.
    fn load_next_container(&mut self) -> Result<bool> {
        if self.at_eof() {
            return Ok(false);
        }
        let offset = self.file_pos;
        let mut base = [0u8; OBJECT_HEADER_BASE_SIZE as usize];
        if !self.read_exact_at_file(&mut base)? {
            return Ok(false);
        }
        let header = ObjectHeader::parse(&base, offset)?;

        if header.object_type != OBJ_TYPE_LOG_CONTAINER {
            // Bare object at top level: append the whole record.
            let size = header.object_size as usize;
            if size < OBJECT_HEADER_BASE_SIZE as usize {
                return Err(Error::InvalidSize {
                    field: "object_size",
                    value: u64::from(header.object_size),
                });
            }
            let mut rec = vec![0u8; size];
            rec[..OBJECT_HEADER_BASE_SIZE as usize].copy_from_slice(&base);
            self.read_required(&mut rec[OBJECT_HEADER_BASE_SIZE as usize..])?;
            let start = self.buf.len();
            self.buf.extend_from_slice(&rec);
            self.spans.push(Span {
                buf_start: start,
                container_offset: offset,
                payload_base: 0,
            });
            return Ok(true);
        }

        let payload = self.read_container_payload(&header)?;
        let start = self.buf.len();
        self.buf.extend_from_slice(&payload);
        self.spans.push(Span {
            buf_start: start,
            container_offset: offset,
            payload_base: 0,
        });
        Ok(true)
    }

    /// Reads and inflates one container payload, leaving the file cursor after
    /// the container's trailing padding.
    fn read_container_payload(&mut self, header: &ObjectHeader) -> Result<Vec<u8>> {
        if header.header_size > 0x20 || header.object_size < 0x20 {
            return Err(Error::InvalidSize {
                field: "container header_size/object_size",
                value: u64::from(header.object_size),
            });
        }
        if header.object_size > MAX_RECORD_SIZE {
            return Err(Error::InvalidSize {
                field: "container object_size",
                value: u64::from(header.object_size),
            });
        }
        let ext_len = 0x20usize.saturating_sub(usize::from(header.header_size));
        let mut ext = [0u8; 16];
        self.read_required(&mut ext[..ext_len])?;
        let method = u32::from_le_bytes([ext[0], ext[1], ext[2], ext[3]]);
        let uncompressed = u32::from_le_bytes([ext[8], ext[9], ext[10], ext[11]]);
        let payload_len = header
            .object_size
            .saturating_sub(CONTAINER_HEADER_EXTRA + u32::from(OBJECT_HEADER_BASE_SIZE))
            as usize;

        let mut payload = vec![0u8; payload_len];
        self.read_required(&mut payload)?;

        // The payload is padded so the next container starts 4-byte aligned;
        // the padding is not part of `object_size`.
        let pad = payload_len & 3;
        if pad != 0 {
            let mut skip = [0u8; 3];
            self.read_required(&mut skip[..pad])?;
        }

        match Compression::from_u32(method)? {
            Compression::None => Ok(payload),
            Compression::Zlib => {
                let mut out = Vec::with_capacity(uncompressed as usize);
                flate2::read::ZlibDecoder::new(&payload[..])
                    .read_to_end(&mut out)
                    .map_err(Error::Inflate)?;
                if out.len() != uncompressed as usize {
                    return Err(Error::ContainerSizeMismatch {
                        declared: uncompressed,
                        actual: out.len(),
                    });
                }
                Ok(out)
            }
        }
    }

    /// True when the declared file size has been consumed.
    ///
    /// Only trusted when it is larger than the header, so writers that leave
    /// `file_size` at zero do not truncate the stream.
    fn at_eof(&self) -> bool {
        let declared = self.header.file_size;
        declared > u64::from(self.header.header_size) && self.file_pos >= declared
    }

    // ---------------------------------------------------------------- seeking

    /// The current resumable position.
    ///
    /// This is the pair used by `BLSetRestorePoint` / `BLMoveToRestorePoint`:
    /// container file offset plus offset inside the decompressed payload.
    #[must_use]
    pub fn position(&self) -> Position {
        Position {
            container_offset: self.container_at(self.pos),
            offset_in_container: u32::try_from(self.offset_in_container(self.pos))
                .unwrap_or(u32::MAX),
        }
    }

    /// Moves to a position previously returned by [`Self::position`] or
    /// [`Object::position`].
    ///
    /// # Errors
    /// Returns an error when the container cannot be read or the offset lies
    /// outside its payload.
    pub fn seek_to_position(&mut self, p: Position) -> Result<()> {
        self.buf.clear();
        self.spans.clear();
        self.pos = 0;
        self.eof = false;
        self.file_pos = p.container_offset;

        let mut base = [0u8; OBJECT_HEADER_BASE_SIZE as usize];
        self.read_required(&mut base)?;
        let header = ObjectHeader::parse(&base, p.container_offset)?;
        if header.object_type != OBJ_TYPE_LOG_CONTAINER {
            return Err(Error::InvalidSize {
                field: "container type at offset",
                value: u64::from(header.object_type),
            });
        }
        let payload = self.read_container_payload(&header)?;
        if payload.len() < p.offset_in_container as usize {
            return Err(Error::InvalidSize {
                field: "offset_in_container",
                value: u64::from(p.offset_in_container),
            });
        }
        self.buf.extend_from_slice(&payload);
        self.spans.push(Span {
            buf_start: 0,
            container_offset: p.container_offset,
            payload_base: 0,
        });
        self.pos = p.offset_in_container as usize;
        Ok(())
    }

    /// Rewinds to the first object of the file.
    ///
    /// # Errors
    /// Propagates I/O errors.
    pub fn rewind(&mut self) -> Result<()> {
        self.file_pos = u64::from(self.header.header_size);
        self.buf.clear();
        self.spans.clear();
        self.pos = 0;
        self.eof = false;
        self.objects_read = 0;
        Ok(())
    }

    /// Records the current position, returning its index.
    ///
    /// Mirrors `BLSetRestorePoint`, including its return value (the index the
    /// new point was stored at).
    pub fn set_restore_point(&mut self) -> usize {
        let idx = self.restore_points.len();
        self.restore_points.push(self.position());
        idx
    }

    /// Number of recorded restore points.
    #[must_use]
    pub fn restore_point_count(&self) -> usize {
        self.restore_points.len()
    }

    /// Moves to a recorded restore point.
    ///
    /// Returns `Ok(false)` when `index` is out of range, matching the DLL's
    /// `FALSE` return.
    ///
    /// # Errors
    /// Propagates container read errors.
    pub fn move_to_restore_point(&mut self, index: usize) -> Result<bool> {
        let Some(p) = self.restore_points.get(index).copied() else {
            return Ok(false);
        };
        self.seek_to_position(p)?;
        Ok(true)
    }

    /// Drops every recorded restore point.
    pub fn clear_restore_points(&mut self) {
        self.restore_points.clear();
    }

    /// Seeks to the first object whose timestamp is `>= target`.
    ///
    /// Uses the serialized index when the file carries one, otherwise scans
    /// sequentially from the start. On success the next
    /// [`Self::next_object`] returns exactly the object that was found; on
    /// `None` the file has no such object.
    ///
    /// `target` is compared against timestamps normalised to nanoseconds, i.e.
    /// after applying the 10-microsecond scaling bit — the same rule as
    /// `BLSeekTime`.
    ///
    /// # Errors
    /// Propagates I/O, container and decompression errors.
    pub fn seek_time(&mut self, target: u64) -> Result<Option<ObjectHeader>> {
        self.seek_time_with_progress(target, 0, |_| true)
    }

    /// [`Self::seek_time`] with a progress callback.
    ///
    /// `progress` receives the fraction of objects consumed and returns
    /// `false` to abort (the DLL's callback contract: non-zero aborts). It is
    /// invoked at most once every `rate_ms` milliseconds; `rate_ms == 0`
    /// disables the callback.
    ///
    /// # Errors
    /// Propagates I/O, container and decompression errors.
    pub fn seek_time_with_progress<F>(
        &mut self,
        target: u64,
        rate_ms: u16,
        mut progress: F,
    ) -> Result<Option<ObjectHeader>>
    where
        F: FnMut(f32) -> bool,
    {
        self.ensure_index()?;

        // Pick the last index entry strictly before `target`; if there is
        // none, start from the beginning.
        let start = {
            let idx = self.index.as_deref().unwrap_or(&[]);
            let mut chosen = None;
            for e in idx {
                if e.timestamp >= target {
                    break;
                }
                chosen = Some(e.position());
            }
            chosen
        };
        match start {
            Some(p) => self.seek_to_position(p)?,
            None => self.rewind()?,
        }

        let total = self.header.object_count.max(1);
        let mut next_tick = std::time::Instant::now();
        loop {
            // Take the position from the object we just read: `position()` may
            // describe the container about to be loaded rather than the record.
            let (header, ts, saved) = {
                let Some(obj) = self.next_object()? else {
                    return Ok(None);
                };
                (
                    obj.header,
                    object_timestamp(obj.data).unwrap_or(0),
                    obj.position(),
                )
            };
            if ts >= target {
                self.seek_to_position(saved)?;
                // The staged object was not consumed.
                self.objects_read = self.objects_read.saturating_sub(1);
                return Ok(Some(header));
            }
            if rate_ms > 0 && next_tick.elapsed().as_millis() >= u128::from(rate_ms) {
                #[allow(clippy::cast_precision_loss)]
                let done = self.objects_read as f32 / total as f32;
                if !progress(done) {
                    self.seek_to_position(saved)?;
                    return Ok(None);
                }
                next_tick = std::time::Instant::now();
            }
        }
    }

    /// Loads the serialized index once, on first use.
    fn ensure_index(&mut self) -> Result<()> {
        if self.index.is_some() {
            return Ok(());
        }
        let offset = self.header.index_offset;
        let entries = if offset == 0 {
            Vec::new()
        } else {
            self.read_index_at(offset)?
        };
        self.index = Some(entries);
        Ok(())
    }

    /// The loaded index entries (empty when the file has none).
    ///
    /// # Errors
    /// Propagates container read errors on first access.
    pub fn index_entries(&mut self) -> Result<&[IndexEntry]> {
        self.ensure_index()?;
        Ok(self.index.as_deref().unwrap_or(&[]))
    }

    /// Reads the index container without disturbing the current position.
    fn read_index_at(&mut self, offset: u64) -> Result<Vec<IndexEntry>> {
        let saved_file_pos = self.file_pos;
        let result = self.parse_index_container(offset);
        self.file_pos = saved_file_pos;
        result
    }

    fn parse_index_container(&mut self, offset: u64) -> Result<Vec<IndexEntry>> {
        self.file_pos = offset;
        let mut base = [0u8; OBJECT_HEADER_BASE_SIZE as usize];
        self.read_required(&mut base)?;
        let header = ObjectHeader::parse(&base, offset)?;
        if header.object_type != OBJ_TYPE_LOG_CONTAINER {
            return Ok(Vec::new());
        }
        let body = self.read_container_payload(&header)?;

        let mut p = 0usize;
        while p + OBJECT_HEADER_BASE_SIZE as usize <= body.len() {
            let oh = ObjectHeader::parse(&body[p..], offset)?;
            if oh.object_type == OBJ_TYPE_INDEX {
                let end = (p + oh.object_size as usize).min(body.len());
                let obj = &body[p..end];
                let mut entries = Vec::new();
                let mut q = 0x38usize; // fixed header before the entries
                while q + IndexEntry::SIZE <= obj.len() {
                    if let Some(e) = IndexEntry::parse(&obj[q..]) {
                        entries.push(e);
                    }
                    q += IndexEntry::SIZE;
                }
                return Ok(entries);
            }
            let step = oh.record_len();
            if step == 0 {
                break;
            }
            p += step;
        }
        Ok(Vec::new())
    }

    /// Reassembles every metadata blob, mirroring `BLEnumMetadata`.
    ///
    /// The reference implementation scans the object stream from its start,
    /// accumulates the chunks of each blob until the "remaining" count is
    /// reached, and hands the result to a callback. This method does the same
    /// and restores the current position afterwards.
    ///
    /// # Errors
    /// Propagates I/O, container and decompression errors.
    pub fn read_metadata(&mut self) -> Result<Vec<Metadata>> {
        let saved = self.position();
        self.rewind()?;
        let result = self.collect_metadata();
        let restore = self.seek_to_position(saved);
        match result {
            Ok(v) => {
                restore?;
                Ok(v)
            }
            Err(e) => Err(e),
        }
    }

    fn collect_metadata(&mut self) -> Result<Vec<Metadata>> {
        let mut out = Vec::new();
        let mut acc: Vec<u8> = Vec::new();
        let mut acc_kind = 0u8;
        while let Some(obj) = self.next_object()? {
            // The reference implementation stops at the first object that is
            // not application text, so metadata can only live at the very
            // start of the stream.
            if obj.header.object_type != OBJ_TYPE_APP_TEXT {
                break;
            }
            if obj.data.len() < 0x30 {
                break;
            }
            let marker = u32::from_le_bytes([
                obj.data[0x20],
                obj.data[0x21],
                obj.data[0x22],
                obj.data[0x23],
            ]);
            if marker != 2 {
                continue;
            }
            let word = u32::from_le_bytes([
                obj.data[0x24],
                obj.data[0x25],
                obj.data[0x26],
                obj.data[0x27],
            ]);
            let n = u32::from_le_bytes([
                obj.data[0x28],
                obj.data[0x29],
                obj.data[0x2A],
                obj.data[0x2B],
            ]) as usize;
            let kind = (word >> 24) as u8;
            let remaining = (word & 0x00FF_FFFF) as usize;
            let end = (0x30 + n).min(obj.data.len());
            let chunk = &obj.data[0x30..end];

            if n < remaining {
                acc.extend_from_slice(chunk);
                acc_kind = kind;
            } else if acc.is_empty() {
                out.push(Metadata {
                    kind,
                    data: chunk.to_vec(),
                });
            } else {
                acc.extend_from_slice(chunk);
                out.push(Metadata {
                    kind: acc_kind,
                    data: std::mem::take(&mut acc),
                });
            }
        }
        Ok(out)
    }

    /// Provider option registry, mirroring `BLGet/SetProviderOption*`.
    #[must_use]
    pub fn provider_options(&self) -> &ProviderOptions {
        &self.provider_options
    }

    /// Mutable access to the provider option registry.
    pub fn provider_options_mut(&mut self) -> &mut ProviderOptions {
        &mut self.provider_options
    }

    // ------------------------------------------------------------------- i/o

    /// Like [`Self::read_exact_at_file`] but treats a clean EOF as truncation.
    fn read_required(&mut self, buf: &mut [u8]) -> Result<()> {
        if self.read_exact_at_file(buf)? {
            Ok(())
        } else {
            Err(Error::Truncated {
                what: "file data",
                expected: buf.len(),
                available: 0,
            })
        }
    }

    /// Reads exactly `buf.len()` bytes, advancing `file_pos`.
    ///
    /// Returns `Ok(false)` when the source ends before the first byte, which
    /// is a clean end of file rather than an error.
    fn read_exact_at_file(&mut self, buf: &mut [u8]) -> Result<bool> {
        if buf.is_empty() {
            return Ok(true);
        }
        self.reader.seek(SeekFrom::Start(self.file_pos))?;
        let mut filled = 0;
        while filled < buf.len() {
            match self.reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        self.file_pos += filled as u64;
        if filled == buf.len() {
            Ok(true)
        } else if filled == 0 {
            Ok(false)
        } else {
            Err(Error::Truncated {
                what: "file data",
                expected: buf.len(),
                available: filled,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Cursor;

    use crate::record::{ObjectSpec, can_message};
    use crate::writer::{BlfWriter, WriteOptions};

    use super::BlfFile;

    /// 400 CAN records written into 128-byte containers, so records are split
    /// across boundaries and roughly 150 containers are produced.
    fn many_small_containers() -> Vec<u8> {
        let opts = WriteOptions {
            compression: 0,
            container_capacity: 128,
            write_index: false,
            ..WriteOptions::default()
        };
        let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts).expect("writer");
        for i in 0..400u32 {
            let spec = ObjectSpec::new(1, 1000 * (u64::from(i) + 1));
            let low = u8::try_from(i % 256).expect("byte");
            let data: Vec<u8> = (0..8u8).map(|k| k.wrapping_add(low)).collect();
            w.write_record(&can_message(spec, 1, 1, 8, 0x100 + i, &data))
                .expect("write");
        }
        w.finish().expect("finish").into_inner()
    }

    /// The window must stay small and `spans` must not grow with the number of
    /// containers: consumed spans are pruned by `compact`, otherwise both
    /// lookups would scan a list proportional to the whole file.
    #[test]
    fn compaction_prunes_consumed_spans() {
        let mut f = BlfFile::new(Cursor::new(many_small_containers())).expect("open");
        let mut containers = BTreeSet::new();
        let mut max_spans = 0usize;
        let mut max_buffered = 0usize;
        loop {
            let container = {
                let Some(obj) = f.next_object().expect("object") else {
                    break;
                };
                obj.position().container_offset
            };
            containers.insert(container);
            max_spans = max_spans.max(f.spans.len());
            max_buffered = max_buffered.max(f.buf.len());
        }
        assert!(
            containers.len() > 100,
            "expected many containers, got {}",
            containers.len()
        );
        assert!(
            max_spans <= 8,
            "spans grew to {} while reading {} containers",
            max_spans,
            containers.len()
        );
        assert!(max_buffered < 4096, "window grew to {max_buffered} bytes");
    }

    /// `Position` is `(container_offset, offset_in_container)`, so it must
    /// survive every compaction that happened in between.
    #[test]
    fn position_round_trips_after_compaction() {
        let mut f = BlfFile::new(Cursor::new(many_small_containers())).expect("open");
        let mut anchor = None;
        let mut read = 0usize;
        while let Some(obj) = f.next_object().expect("object") {
            if read == 7 {
                anchor = Some((obj.position(), obj.data.to_vec()));
            }
            read += 1;
        }
        assert_eq!(read, 400);
        let (pos, expected) = anchor.expect("anchor");
        assert!(pos.container_offset > 0x90, "anchor in the first container");

        f.seek_to_position(pos).expect("seek");
        let obj = f.next_object().expect("object").expect("record");
        assert_eq!(obj.data, &expected[..], "record bytes after seek");
        assert_eq!(obj.position(), pos, "position is stable");
    }

    /// `timestamp` applies `mObjectFlags`; `raw_timestamp` keeps the on-disk
    /// value, and `original_timestamp` is only the 40-byte header variant.
    #[test]
    fn timestamp_applies_the_object_flags() {
        let opts = WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        };
        let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts).expect("writer");
        // flags bit 0: the raw field counts 10 microsecond units.
        let mut spec = ObjectSpec::new(1, 1234);
        spec.flags = 1;
        w.write_record(&can_message(spec, 1, 1, 8, 0x100, &[0u8; 8]))
            .expect("write");
        let bytes = w.finish().expect("finish").into_inner();

        let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
        let obj = f.next_object().expect("object").expect("record");
        assert_eq!(obj.raw_timestamp(), Some(1234));
        assert_eq!(obj.timestamp_flags(), Some(1));
        assert_eq!(obj.timestamp(), Some(12_340_000));
        assert_eq!(obj.timestamp(), crate::types::object_timestamp(obj.data));
        assert_eq!(obj.original_timestamp(), None, "32-byte header");
    }

    /// A record that straddles a container boundary still reports the position
    /// of its *start*, which lives in the previous container.
    #[test]
    fn straddling_record_reports_its_start_container() {
        let mut f = BlfFile::new(Cursor::new(many_small_containers())).expect("open");
        let mut straddling = 0usize;
        let mut previous_end = None;
        while let Some(obj) = f.next_object().expect("object") {
            let pos = obj.position();
            if let Some((end_container, end_offset)) = previous_end {
                if pos.container_offset != end_container {
                    straddling += 1;
                    // The start must be strictly behind that container's end.
                    assert!(pos.container_offset > 0x90);
                    assert!(end_offset > 0, "previous container was not full");
                }
            }
            previous_end = Some((pos.container_offset, pos.offset_in_container));
        }
        assert!(
            straddling > 10,
            "expected straddling records, got {straddling}"
        );
    }
}
