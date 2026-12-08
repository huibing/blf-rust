//! Writer for BLF files.
//!
//! Mirrors `binlog.dll`'s write path:
//!
//! 1. [`BlfWriter::new`] emits the 144-byte `LOGG` header with placeholder
//!    sizes.
//! 2. Each object is appended to an in-memory container buffer of
//!    [`WriteOptions::container_capacity`] bytes. When the buffer is exactly
//!    full it is compressed and written, and the remainder of the record
//!    continues in the next container — **so a record may straddle
//!    containers**, exactly like the reference implementation.
//! 3. [`BlfWriter::finish`] flushes the pending container, writes the
//!    serialized seek index (a type `0x73` object) into its own container,
//!    then rewrites the header with the final sizes, object count, last object
//!    time and index offset.
//!
//! The close order (flush → index → flush → patch header) is the one used by
//! the reference DLL; note that the first flush emits an **empty** container when
//! nothing is pending, which the reference implementation also does.

use std::fs::File;
use std::io::{BufWriter, Seek, SeekFrom, Write};

use crate::error::{Error, Result};
use crate::options::{METADATA_CHUNK, ProviderOptions};
use crate::types::{
    CONTAINER_HEADER_EXTRA, FILE_HEADER_SIZE, FORMAT_VERSION_BINLOG_DLL, FileHeader, IndexEntry,
    OBJ_TYPE_APP_TEXT, OBJ_TYPE_INDEX, OBJ_TYPE_LOG_CONTAINER, OBJECT_HEADER_BASE_SIZE,
    OBJECT_SIGNATURE, SystemTime, normalise_timestamp,
};

/// Default container payload capacity, in uncompressed bytes.
///
/// Matches the reference implementation, which fills a container to exactly
/// this size before flushing (observed on files with several thousand
/// objects).
pub const DEFAULT_CONTAINER_CAPACITY: usize = 0x20000;

/// How the file is written.
#[derive(Debug, Clone)]
pub struct WriteOptions {
    /// Compression level, `0..=9`. `0` stores containers raw
    /// (`compression_method = 0`); anything else uses zlib
    /// (`compression_method = 2`).
    pub compression: u8,
    /// Application id written at header offset `0x0C`.
    pub application_id: u8,
    /// Application major version (`0x0E`).
    pub application_major: u8,
    /// Application minor version (`0x0F`).
    pub application_minor: u8,
    /// Application build (`0x24`).
    pub application_build: u8,
    /// Measurement start time (`0x28`).
    pub measurement_start: SystemTime,
    /// Uncompressed container capacity before flushing.
    pub container_capacity: usize,
    /// Write the serialized seek index at close (`StoreIndex`).
    pub write_index: bool,
    /// Value for header offset `0x08`.
    pub format_version: u32,
}

impl Default for WriteOptions {
    fn default() -> Self {
        Self {
            compression: 6,
            application_id: 0,
            application_major: 0,
            application_minor: 0,
            application_build: 0,
            measurement_start: SystemTime::default(),
            container_capacity: DEFAULT_CONTAINER_CAPACITY,
            write_index: true,
            format_version: FORMAT_VERSION_BINLOG_DLL,
        }
    }
}

/// Writes a BLF file.
pub struct BlfWriter<W: Write + Seek> {
    w: W,
    opts: WriteOptions,
    /// Uncompressed payload of the container being built.
    buf: Vec<u8>,
    /// Bytes already written (i.e. the offset of the next container).
    file_size: u64,
    /// Running total of `header + containers + uncompressed payloads`.
    uncompressed: u64,
    /// Business objects written (type `0x73` excluded).
    objects: u32,
    /// Highest normalised timestamp seen so far.
    max_timestamp: u64,
    /// Flags belonging to the object that produced `max_timestamp`.
    max_flags: u32,
    /// Seek index under construction.
    index: Vec<IndexEntry>,
    /// Objects remaining before the next index entry is recorded.
    countdown: u32,
    /// Current index segment size.
    per_segment: u32,
    /// Application-text objects written so far.
    app_text_objects: u32,
    /// `BLGet/SetProviderOption*` registry.
    provider_options: ProviderOptions,
    /// `BLSetNotificationEvent` hook.
    notification: Option<Box<dyn FnMut() + Send>>,
}

impl<W: Write + Seek> std::fmt::Debug for BlfWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlfWriter")
            .field("options", &self.opts)
            .field("bytes_written", &self.file_size)
            .field("objects", &self.objects)
            .field("pending", &self.buf.len())
            .finish_non_exhaustive()
    }
}

impl BlfWriter<BufWriter<File>> {
    /// Creates a new file at `path`.
    ///
    /// # Errors
    /// Propagates I/O errors.
    pub fn create<P: AsRef<std::path::Path>>(path: P, opts: WriteOptions) -> Result<Self> {
        let f = File::create(path)?;
        Self::new(BufWriter::new(f), opts)
    }
}

impl<W: Write + Seek> BlfWriter<W> {
    /// Starts a file on an arbitrary `Write + Seek` sink.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSize`] for an out-of-range compression level or
    /// a container capacity below one object header.
    pub fn new(mut w: W, opts: WriteOptions) -> Result<Self> {
        if opts.compression > 9 {
            return Err(Error::InvalidSize {
                field: "compression level",
                value: u64::from(opts.compression),
            });
        }
        if opts.container_capacity < OBJECT_HEADER_BASE_SIZE as usize {
            return Err(Error::InvalidSize {
                field: "container_capacity",
                value: opts.container_capacity as u64,
            });
        }

        let header = FileHeader {
            header_size: FILE_HEADER_SIZE,
            format_version: opts.format_version,
            application_id: opts.application_id,
            compression_level: opts.compression,
            application_major: opts.application_major,
            application_minor: opts.application_minor,
            file_size: u64::from(FILE_HEADER_SIZE),
            uncompressed_size: u64::from(FILE_HEADER_SIZE),
            object_count: 0,
            application_build: opts.application_build,
            measurement_start_time: opts.measurement_start,
            last_object_time: SystemTime::default(),
            index_offset: 0,
        };
        w.seek(SeekFrom::Start(0))?;
        w.write_all(&header.to_bytes())?;

        Ok(Self {
            w,
            buf: Vec::with_capacity(opts.container_capacity),
            file_size: u64::from(FILE_HEADER_SIZE),
            uncompressed: u64::from(FILE_HEADER_SIZE),
            objects: 0,
            max_timestamp: 0,
            max_flags: 0,
            index: Vec::new(),
            countdown: 1000,
            per_segment: 1000,
            app_text_objects: 0,
            provider_options: ProviderOptions::default(),
            notification: None,
            opts,
        })
    }

    /// Number of business objects written so far.
    #[must_use]
    pub fn objects_written(&self) -> u32 {
        self.objects
    }

    /// Bytes written so far, including containers already flushed.
    #[must_use]
    pub fn bytes_written(&self) -> u64 {
        self.file_size
    }

    /// Writes one complete on-disk record (header + body, no padding).
    ///
    /// Use this for the object types whose on-disk layout equals the in-memory
    /// structure (everything not in [`crate::record::blob_layout`]). Padding is applied
    /// automatically for the types that need it.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSize`] when the record is too short to contain
    /// an object header, and propagates I/O errors.
    pub fn write_record(&mut self, record: &[u8]) -> Result<()> {
        if record.len() < OBJECT_HEADER_BASE_SIZE as usize {
            return Err(Error::InvalidSize {
                field: "record length",
                value: record.len() as u64,
            });
        }
        let object_type =
            u32::from_le_bytes([record[0x0C], record[0x0D], record[0x0E], record[0x0F]]);
        self.write_bytes(record)?;
        self.note_object(object_type, record);
        Ok(())
    }

    /// Writes a record assembled from a fixed prefix plus variable blobs.
    ///
    /// This is the shape every "special" object type uses on disk: the
    /// in-memory structure is written up to `prefix.len()`, the pointers it
    /// contained are replaced by the blob bytes, and the whole thing is padded
    /// to 4 bytes when the type requires it.
    ///
    /// `prefix` must already contain the object header with the final
    /// `mObjectSize`.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSize`] for a too-short prefix and propagates
    /// I/O errors.
    pub fn write_with_blobs(&mut self, prefix: &[u8], blobs: &[&[u8]]) -> Result<()> {
        if prefix.len() < OBJECT_HEADER_BASE_SIZE as usize {
            return Err(Error::InvalidSize {
                field: "record prefix length",
                value: prefix.len() as u64,
            });
        }
        let object_type =
            u32::from_le_bytes([prefix[0x0C], prefix[0x0D], prefix[0x0E], prefix[0x0F]]);
        let blob_total: usize = blobs.iter().map(|b| b.len()).sum();

        self.write_bytes(prefix)?;
        for b in blobs {
            self.write_bytes(b)?;
        }
        if crate::types::is_padded_object_type(object_type) {
            let pad = blob_total & 3;
            if pad != 0 {
                self.write_bytes(&[0u8; 3][..pad])?;
            }
        }
        // Index bookkeeping needs the timestamp, which lives in the prefix.
        let mut head = [0u8; 0x20];
        let n = prefix.len().min(0x20);
        head[..n].copy_from_slice(&prefix[..n]);
        self.note_object(object_type, &head);
        Ok(())
    }

    /// Flushes the pending container (even when empty) and finalises the file.
    ///
    /// # Errors
    /// Propagates I/O errors.
    pub fn finish(mut self) -> Result<W> {
        // 1. flush whatever is pending (an empty container is written too,
        //    matching the reference implementation).
        self.flush_container()?;

        // 2. write the serialized index into its own container.
        let mut index_offset = 0u64;
        // The reference implementation writes the index object even when it
        // has zero entries, so a file with `StoreIndex` on always has one.
        if self.opts.write_index {
            let index_container_start = self.file_size;
            self.write_index_object()?;
            self.flush_container()?;
            index_offset = index_container_start;
        }

        // 3. patch the header with the final values.
        let header = FileHeader {
            header_size: FILE_HEADER_SIZE,
            format_version: self.opts.format_version,
            application_id: self.opts.application_id,
            compression_level: self.opts.compression,
            application_major: self.opts.application_major,
            application_minor: self.opts.application_minor,
            file_size: self.file_size,
            uncompressed_size: self.uncompressed,
            object_count: self.objects,
            application_build: self.opts.application_build,
            measurement_start_time: self.opts.measurement_start,
            last_object_time: self.last_object_time(),
            index_offset,
        };
        self.w.seek(SeekFrom::Start(0))?;
        self.w.write_all(&header.to_bytes())?;
        self.w.flush()?;
        self.w.seek(SeekFrom::Start(self.file_size))?;
        Ok(self.w)
    }

    /// Writes a metadata blob, the way `BLWriteMetadata` does.
    ///
    /// The reference implementation does not have a dedicated metadata object:
    /// it stores the payload as a sequence of **application-text objects**
    /// (type `65`) of at most [`METADATA_CHUNK`] bytes, using fields the normal
    /// app-text writer never touches:
    ///
    /// ```text
    /// +0x20  u32  2                       marker that distinguishes metadata
    /// +0x24  u32  (kind << 24) | remaining bytes including this chunk
    /// +0x28  u32  length of this chunk
    /// +0x2C  u32  0    (the DLL leaves uninitialised stack here)
    /// +0x30  ...  chunk bytes
    /// ```
    ///
    /// `kind` must fit in a byte, because it is packed into the top byte of
    /// `+0x24`.
    ///
    /// # Ordering constraint
    ///
    /// Metadata must be written **before** any other object: `BLEnumMetadata`
    /// stops at the first object that is not application text, and
    /// `BLWriteMetadata` refuses to run once a non-text object exists. This
    /// method enforces the same rule and returns [`Error::MetadataAfterObjects`]
    /// otherwise.
    ///
    /// # Errors
    /// Returns [`Error::InvalidSize`] for an empty payload,
    /// [`Error::MetadataAfterObjects`] when other objects were already written,
    /// and propagates I/O errors.
    pub fn write_metadata(&mut self, kind: u8, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Err(Error::InvalidSize {
                field: "metadata length",
                value: 0,
            });
        }
        if self.app_text_objects < self.objects {
            return Err(Error::MetadataAfterObjects);
        }
        let mut remaining = data.len();
        let mut offset = 0usize;
        while remaining > 0 {
            let n = remaining.min(METADATA_CHUNK);
            let object_size = 0x30 + n;
            let mut rec = Vec::with_capacity(object_size);
            let spec = crate::record::ObjectSpec::new(OBJ_TYPE_APP_TEXT, 0);
            rec.extend_from_slice(&crate::record::header_bytes(spec, object_size));
            rec.extend_from_slice(&2u32.to_le_bytes()); // +0x20 metadata marker
            let word = (u32::from(kind) << 24) | u32::try_from(remaining).unwrap_or(0xFF_FFFF);
            rec.extend_from_slice(&word.to_le_bytes()); // +0x24
            rec.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes()); // +0x28
            rec.extend_from_slice(&0u32.to_le_bytes()); // +0x2C (DLL: stack garbage)
            rec.extend_from_slice(&data[offset..offset + n]);
            // Type 65 is 4-byte padded; write_record takes complete records.
            let pad = n & 3;
            rec.extend_from_slice(&[0u8; 3][..pad]);
            self.write_record(&rec)?;
            offset += n;
            remaining -= n;
        }
        Ok(())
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

    /// Installs a hook invoked whenever a container is flushed.
    ///
    /// `BLSetNotificationEvent` hands a Win32 event handle to the transport
    /// object, which signals it on state changes; a Rust caller has no handle,
    /// so this crate exposes the equivalent as a callback.
    pub fn set_notification_event(&mut self, hook: Box<dyn FnMut() + Send>) {
        self.notification = Some(hook);
    }

    // ------------------------------------------------------------ internals

    /// Appends bytes to the container, flushing exactly when it is full.
    fn write_bytes(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let free = self.opts.container_capacity - self.buf.len();
            if free == 0 {
                self.flush_container()?;
                continue;
            }
            let n = free.min(data.len());
            self.buf.extend_from_slice(&data[..n]);
            data = &data[n..];
        }
        Ok(())
    }

    /// Compresses and writes the current container, then clears it.
    fn flush_container(&mut self) -> Result<()> {
        let level = self.opts.compression;
        let uncompressed_len = self.buf.len();
        let payload: Vec<u8> = if level == 0 {
            std::mem::take(&mut self.buf)
        } else {
            let mut enc = flate2::write::ZlibEncoder::new(
                Vec::new(),
                flate2::Compression::new(u32::from(level)),
            );
            enc.write_all(&self.buf).map_err(Error::Inflate)?;
            let out = enc.finish().map_err(Error::Inflate)?;
            self.buf.clear();
            out
        };

        let method = if level == 0 { 0u32 } else { 2u32 };
        let object_size =
            u32::try_from(CONTAINER_HEADER_EXTRA as usize + payload.len()).unwrap_or(u32::MAX);
        let mut hdr = [0u8; 0x20];
        hdr[0..4].copy_from_slice(&OBJECT_SIGNATURE.to_le_bytes());
        hdr[4..6].copy_from_slice(&(OBJECT_HEADER_BASE_SIZE).to_le_bytes()); // header_size
        hdr[6..8].copy_from_slice(&1u16.to_le_bytes()); // header_version
        hdr[8..12]
            .copy_from_slice(&(object_size + u32::from(OBJECT_HEADER_BASE_SIZE)).to_le_bytes());
        hdr[12..16].copy_from_slice(&OBJ_TYPE_LOG_CONTAINER.to_le_bytes());
        hdr[16..20].copy_from_slice(&method.to_le_bytes());
        // hdr[20..24] reserved
        hdr[24..28].copy_from_slice(
            &u32::try_from(uncompressed_len)
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        // hdr[28..32] reserved

        self.w.write_all(&hdr)?;
        self.w.write_all(&payload)?;
        let pad = payload.len() & 3;
        if pad != 0 {
            self.w.write_all(&[0u8; 3][..pad])?;
        }

        self.file_size += 0x20 + payload.len() as u64 + pad as u64;
        self.uncompressed += 0x20 + uncompressed_len as u64;
        if let Some(hook) = self.notification.as_mut() {
            hook();
        }
        Ok(())
    }

    /// Updates the timestamp high-water mark and the seek index.
    ///
    /// Mirrors the reference DLL's index bookkeeping: a countdown starts at the segment size, and
    /// when it reaches zero an entry is recorded at the current position. If
    /// the index grows beyond 1000 entries the segment size doubles and every
    /// other entry is dropped.
    fn note_object(&mut self, object_type: u32, record: &[u8]) {
        if record.len() >= 0x20 {
            let flags =
                u32::from_le_bytes([record[0x10], record[0x11], record[0x12], record[0x13]]);
            let raw = u64::from_le_bytes([
                record[0x18],
                record[0x19],
                record[0x1A],
                record[0x1B],
                record[0x1C],
                record[0x1D],
                record[0x1E],
                record[0x1F],
            ]);
            let ts = normalise_timestamp(flags, raw);
            if ts >= self.max_timestamp {
                self.max_timestamp = ts;
                self.max_flags = flags;
            }
        }
        if object_type != OBJ_TYPE_INDEX {
            self.objects = self.objects.saturating_add(1);
        }
        if object_type == OBJ_TYPE_APP_TEXT {
            self.app_text_objects = self.app_text_objects.saturating_add(1);
        }

        self.countdown = self.countdown.saturating_sub(1);
        if self.countdown == 0 {
            self.index.push(IndexEntry {
                timestamp: self.max_timestamp,
                container_offset: self.file_size,
                offset_in_container: u32::try_from(self.buf.len()).unwrap_or(u32::MAX),
            });
            self.countdown = self.per_segment;
            if self.index.len() > 1000 {
                self.per_segment = self.per_segment.saturating_mul(2);
                self.countdown = self.per_segment;
                let mut keep = true;
                self.index.retain(|_| {
                    let k = keep;
                    keep = !keep;
                    k
                });
            }
        }
    }

    /// Writes the `0x73` index object(s).
    ///
    /// The reference implementation splits the payload into chunks of at most
    /// 2000 bytes, so large indexes become several objects; that is reproduced
    /// here.
    fn write_index_object(&mut self) -> Result<()> {
        let per_segment = self.per_segment;
        let entries = std::mem::take(&mut self.index);
        let mut i = 0usize;
        loop {
            let mut chunk = Vec::new();
            while i < entries.len() && chunk.len() + IndexEntry::SIZE <= 2000 {
                let e = entries[i];
                chunk.extend_from_slice(&e.timestamp.to_le_bytes());
                chunk.extend_from_slice(&e.container_offset.to_le_bytes());
                chunk.extend_from_slice(&e.offset_in_container.to_le_bytes());
                chunk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                i += 1;
            }
            let object_size = 0x38 + chunk.len();
            let mut obj = Vec::with_capacity(object_size);
            obj.extend_from_slice(&OBJECT_SIGNATURE.to_le_bytes());
            obj.extend_from_slice(&0x20u16.to_le_bytes()); // header_size
            obj.extend_from_slice(&1u16.to_le_bytes()); // header_version
            obj.extend_from_slice(&u32::try_from(object_size).unwrap_or(u32::MAX).to_le_bytes());
            obj.extend_from_slice(&OBJ_TYPE_INDEX.to_le_bytes());
            obj.extend_from_slice(&self.max_flags.to_le_bytes()); // +0x10
            obj.extend_from_slice(&0u32.to_le_bytes()); // +0x14
            obj.extend_from_slice(&self.max_timestamp.to_le_bytes()); // +0x18
            // +0x20..+0x30: zero. The reference implementation leaks 16 bytes
            // of uninitialised stack here; writing zeros keeps files
            // reproducible.
            obj.extend_from_slice(&[0u8; 16]);
            obj.extend_from_slice(&8u16.to_le_bytes()); // +0x30
            obj.extend_from_slice(&u16::try_from(IndexEntry::SIZE).unwrap_or(24).to_le_bytes()); // +0x32
            obj.extend_from_slice(&per_segment.to_le_bytes()); // +0x34
            obj.extend_from_slice(&chunk); // +0x38

            self.write_bytes(&obj)?;
            if i >= entries.len() {
                break;
            }
        }
        self.index = entries;
        Ok(())
    }

    /// Header `last_object_time` = measurement start + highest timestamp.
    fn last_object_time(&self) -> SystemTime {
        if self.max_timestamp == 0 {
            return self.opts.measurement_start;
        }
        // Convert the high-water timestamp to 100 ns units, the resolution of
        // FILETIME.
        let ticks_100ns = if self.max_flags & 1 != 0 {
            // 10 microsecond units
            self.max_timestamp.saturating_mul(100)
        } else if self.max_flags & 2 != 0 {
            // nanoseconds
            self.max_timestamp / 100
        } else {
            0
        };
        add_ticks(self.opts.measurement_start, ticks_100ns)
    }
}

/// Adds `ticks` of 100 ns to a `SYSTEMTIME`, saturating on overflow.
fn add_ticks(base: SystemTime, ticks: u64) -> SystemTime {
    if ticks == 0 {
        return base;
    }
    let secs = ticks / 10_000_000;
    let rem_100ns = ticks % 10_000_000;
    let mut millis = u64::from(base.milliseconds) + rem_100ns / 10_000;
    let mut extra_secs = 0u64;
    if millis >= 1000 {
        millis -= 1000;
        extra_secs = 1;
    }
    let mut total_secs = u64::from(base.second) + secs + extra_secs;
    let mut minute = u64::from(base.minute) + total_secs / 60;
    total_secs %= 60;
    let mut hour = u64::from(base.hour) + minute / 60;
    minute %= 60;
    let day = u64::from(base.day) + hour / 24;
    hour %= 24;

    // Day rollover is approximated by a 31-day clamp: the reference
    // implementation converts through FILETIME, so it handles calendars
    // exactly; callers that need exact calendar arithmetic should supply
    // `last_object_time` themselves.
    SystemTime {
        year: base.year,
        month: base.month,
        day_of_week: base.day_of_week,
        day: u16::try_from(day.min(31)).unwrap_or(31),
        hour: u16::try_from(hour).unwrap_or(0),
        minute: u16::try_from(minute).unwrap_or(0),
        second: u16::try_from(total_secs).unwrap_or(0),
        milliseconds: u16::try_from(millis).unwrap_or(0),
    }
}
