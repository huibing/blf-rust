//! On-disk structures exactly as implemented by `binlog.dll` 4.6.4.0.
//!
//! Every layout here is verified against Vector's `binlog.dll`: the encoder
//! byte for byte (`tools/oracle/probe_types.py`) and the reader frame by frame
//! (`tools/oracle/compare_frames.py`).
//! Where the shipped `binlog_objects.h` disagrees with the binary, the
//! binary wins and the difference is called out in the field docs.

use crate::error::{Error, Result};

/// `LOGG` — file signature.
pub const FILE_SIGNATURE: u32 = 0x4747_4F4C;
/// `LOBJ` — object signature.
pub const OBJECT_SIGNATURE: u32 = 0x4A42_4F4C;

/// Total size of the file header written by this DLL generation.
pub const FILE_HEADER_SIZE: u32 = 144;

/// Size of [`ObjectHeader`] on disk.
pub const OBJECT_HEADER_SIZE: u16 = 32;

/// Size of the `VBLObjectHeaderBase` prefix on disk.
pub const OBJECT_HEADER_BASE_SIZE: u16 = 16;

/// Size of the container-specific part that follows the base header.
pub const CONTAINER_HEADER_EXTRA: u32 = 16;

/// Largest single record this crate accepts.
///
/// A corrupt or hostile `mObjectSize` is otherwise unbounded, and the reader
/// would try to buffer that many bytes. Real records are far smaller: the
/// largest object type here is a CAN FD frame at 136 bytes, and container
/// payloads are 128 KiB.
pub const MAX_RECORD_SIZE: u32 = 64 << 20;

/// Object type: a zlib-compressed (or raw) block of objects.
pub const OBJ_TYPE_LOG_CONTAINER: u32 = 10;

/// Object type: application text. `BLWriteMetadata` also stores its payload in
/// these objects, distinguished by the marker word at `+0x20`.
pub const OBJ_TYPE_APP_TEXT: u32 = 65;

/// Object type: serialized seek index (undocumented, internal).
pub const OBJ_TYPE_INDEX: u32 = 0x73;

/// Files whose [`FileHeader::format_version`] is at least this value may
/// contain an [`OBJ_TYPE_INDEX`] object.
///
/// The reference DLL gates the index rebuild on `header[0x08] >= 0x3D3268`.
pub const FORMAT_VERSION_WITH_INDEX: u32 = 0x3D_3268;

/// Value written by `binlog.dll` itself at `header[0x08]`.
pub const FORMAT_VERSION_BINLOG_DLL: u32 = 0x3D_F4_F0;

/// Object types whose on-disk record is padded to a 4-byte boundary.
///
/// The reference DLL routes exactly these types through its alignment
/// helper; every other type advances by `object_size` alone. Fixed-size
/// objects are 4-byte aligned by construction, so the padding is only ever
/// Object types whose records are padded to a 4-byte boundary.
///
/// This is exactly the set of variable-length types the reference DLL pads;
/// types written verbatim are never padded.
/// Note that 117 and 120 are *not* in the list even though their records are
/// variable-length: their records are not aligned.
pub const PADDED_OBJECT_TYPES: &[u32] = &[
    6, 7, 8, 9, 32, 33, 65, 69, 71, 72, 76, 77, 78, 79, 80, 81, 83, 84, 85, 90, 92, 93, 96, 97, 102,
];

/// Returns `true` when an object of this type is 4-byte padded on disk.
#[inline]
#[must_use]
pub fn is_padded_object_type(object_type: u32) -> bool {
    PADDED_OBJECT_TYPES.binary_search(&object_type).is_ok()
}

/// Byte offset, inside the file header, of the `u64` that points at the
/// container holding the serialized seek index (`0` when there is none).
///
/// This lives in the header's reserved area and is what lets `BLSeekTime`
/// jump straight to the index instead of scanning the file.
pub const HEADER_INDEX_OFFSET_FIELD: usize = 0x48;

/// A resumable position inside a BLF file.
///
/// Both `BLSetRestorePoint` and `BLMoveToRestorePoint` use exactly this pair:
/// the file offset of a container plus the offset inside that container's
/// *decompressed* payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    /// File offset of the container.
    pub container_offset: u64,
    /// Offset inside the decompressed container payload.
    pub offset_in_container: u32,
}

/// One 24-byte entry of the serialized seek index.
///
/// Layout observed in files written by `binlog.dll`
/// (`{u64 timestamp, u64 container_offset, u32 offset_in_container, u32 -1}`)
/// and confirmed by its seek path, which seeks to `container_offset` and then
/// positions at `offset_in_container`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexEntry {
    /// Timestamp of the object at this position, in the same unit as object
    /// timestamps after normalisation (nanoseconds).
    pub timestamp: u64,
    /// File offset of the container.
    pub container_offset: u64,
    /// Offset of the object inside the decompressed container payload.
    pub offset_in_container: u32,
}

impl IndexEntry {
    /// Size of one entry on disk.
    pub const SIZE: usize = 24;

    /// Decodes one entry from its 24-byte form.
    #[must_use]
    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < Self::SIZE {
            return None;
        }
        Some(Self {
            timestamp: u64::from_le_bytes(b[0..8].try_into().ok()?),
            container_offset: u64::from_le_bytes(b[8..16].try_into().ok()?),
            offset_in_container: u32::from_le_bytes(b[16..20].try_into().ok()?),
            // bytes 20..24 are `0xFFFFFFFF` in every observed file; unused.
        })
    }

    /// The position this entry points at.
    #[must_use]
    pub fn position(&self) -> Position {
        Position {
            container_offset: self.container_offset,
            offset_in_container: self.offset_in_container,
        }
    }
}

/// Normalises an object timestamp to nanoseconds.
///
/// `VBLObjectHeader::mObjectFlags` bit 0 means "10 microsecond units"; the
/// library multiplies by 10 000 before comparing (see the tiny helper at
/// `0x14610` in `binlog.dll`). Bit 1 means "1 nanosecond" and needs no
/// scaling.
#[must_use]
pub fn normalise_timestamp(flags: u32, timestamp: u64) -> u64 {
    if flags & 1 != 0 {
        timestamp.wrapping_mul(10_000)
    } else {
        timestamp
    }
}

/// Extracts the normalised timestamp from a raw object record.
///
/// This is the value [`crate::reader::Object::timestamp`] returns and the one
/// `BLSeekTime` semantics compare against: [`object_raw_timestamp`] with
/// [`object_flags`] applied. Returns `None` when the record is too short to
/// contain the object header.
#[must_use]
pub fn object_timestamp(record: &[u8]) -> Option<u64> {
    Some(normalise_timestamp(
        object_flags(record)?,
        object_raw_timestamp(record)?,
    ))
}

/// Extracts the raw `VBLObjectHeader::mObjectTimeStamp` from a record.
///
/// The timestamp lives at offset `0x18` for both header versions (32- and
/// 40-byte headers). It is stored in the unit selected by [`object_flags`], so
/// prefer [`object_timestamp`] unless the on-disk value itself is wanted.
#[must_use]
pub fn object_raw_timestamp(record: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(record.get(0x18..0x20)?.try_into().ok()?))
}

/// Extracts `VBLObjectHeader::mObjectFlags` (offset `0x10`) from a record.
///
/// Bit 0 means the timestamp is in 10 microsecond units, bit 1 means
/// nanoseconds; see [`normalise_timestamp`].
#[must_use]
pub fn object_flags(record: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(record.get(0x10..0x14)?.try_into().ok()?))
}

/// Windows `SYSTEMTIME`, stored verbatim by the file header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemTime {
    /// Full year, e.g. 2026.
    pub year: u16,
    /// 1..=12.
    pub month: u16,
    /// 0 = Sunday.
    pub day_of_week: u16,
    /// 1..=31.
    pub day: u16,
    /// 0..=23.
    pub hour: u16,
    /// 0..=59.
    pub minute: u16,
    /// 0..=59.
    pub second: u16,
    /// 0..=999.
    pub milliseconds: u16,
}

impl SystemTime {
    /// Serialises to the 16-byte little-endian form.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        for (i, v) in [
            self.year,
            self.month,
            self.day_of_week,
            self.day,
            self.hour,
            self.minute,
            self.second,
            self.milliseconds,
        ]
        .into_iter()
        .enumerate()
        {
            b[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// Parses the 16-byte little-endian form.
    #[must_use]
    pub fn parse(b: &[u8]) -> Self {
        let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        Self {
            year: w(0),
            month: w(2),
            day_of_week: w(4),
            day: w(6),
            hour: w(8),
            minute: w(10),
            second: w(12),
            milliseconds: w(14),
        }
    }
}

/// The 144-byte `LOGG` file header.
///
/// Note the two fields that do **not** follow the obvious reading of
/// `binlog_objects.h` / the manual:
///
/// * `header[0x0D]` is the **compression level** the writer used, not part of
///   the application version. `BLSetWriteOptions` stores it at object offset
///   `+0x65`, which aliases this byte.
/// * `header[0x24]` is `application_build` (a single byte), and
///   `mObjectsRead` is **never persisted** — it lives only at object offset
///   `+0x1AC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    /// Declared header size; 144 for every file this generation writes.
    pub header_size: u32,
    /// Format/capability stamp. `5` for CANoe-written files, `0x3DF4F0` for
    /// files written by this DLL. Only used to gate the serialized index.
    pub format_version: u32,
    /// Application id (`BLSetApplication` arg 1).
    pub application_id: u8,
    /// Compression level echoed by the writer (0..=9).
    pub compression_level: u8,
    /// Application major version (`BLSetApplication` arg 2).
    pub application_major: u8,
    /// Application minor version (`BLSetApplication` arg 3).
    pub application_minor: u8,
    /// Total file size in bytes.
    pub file_size: u64,
    /// Size of the file once every container is inflated.
    pub uncompressed_size: u64,
    /// Number of business objects (type `0x73` excluded).
    pub object_count: u32,
    /// Application build (`BLSetApplication` arg 4).
    pub application_build: u8,
    /// Measurement start time.
    pub measurement_start_time: SystemTime,
    /// Timestamp of the last written object.
    pub last_object_time: SystemTime,
    /// File offset of the container holding the serialized seek index, or `0`
    /// when the file has none. See [`HEADER_INDEX_OFFSET_FIELD`].
    pub index_offset: u64,
}

impl FileHeader {
    /// Parses a 144-byte header.
    ///
    /// # Errors
    /// Returns [`Error::BadFileSignature`] when the first four bytes are not
    /// `LOGG`, and [`Error::InvalidSize`] when the declared header size is
    /// smaller than the fixed part.
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < 4 {
            return Err(Error::Truncated {
                what: "file signature",
                expected: 4,
                available: b.len(),
            });
        }
        let sig = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if sig != FILE_SIGNATURE {
            return Err(Error::BadFileSignature {
                found: [b[0], b[1], b[2], b[3]],
            });
        }
        if b.len() < FILE_HEADER_SIZE as usize {
            return Err(Error::Truncated {
                what: "file header",
                expected: FILE_HEADER_SIZE as usize,
                available: b.len(),
            });
        }
        let header_size = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
        if header_size < FILE_HEADER_SIZE {
            return Err(Error::InvalidSize {
                field: "header_size",
                value: u64::from(header_size),
            });
        }
        let u32_at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let u64_at = |i: usize| {
            u64::from_le_bytes([
                b[i],
                b[i + 1],
                b[i + 2],
                b[i + 3],
                b[i + 4],
                b[i + 5],
                b[i + 6],
                b[i + 7],
            ])
        };
        Ok(Self {
            header_size,
            format_version: u32_at(0x08),
            application_id: b[0x0C],
            compression_level: b[0x0D],
            application_major: b[0x0E],
            application_minor: b[0x0F],
            file_size: u64_at(0x10),
            uncompressed_size: u64_at(0x18),
            object_count: u32_at(0x20),
            application_build: b[0x24],
            measurement_start_time: SystemTime::parse(&b[0x28..0x38]),
            last_object_time: SystemTime::parse(&b[0x38..0x48]),
            index_offset: u64_at(HEADER_INDEX_OFFSET_FIELD),
        })
    }

    /// Serialises back to the 144-byte on-disk form.
    ///
    /// Bytes not covered by a named field (the reserved tail, and the three
    /// bytes after `application_build`) are written as zero.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FILE_HEADER_SIZE as usize] {
        let mut b = [0u8; FILE_HEADER_SIZE as usize];
        b[0..4].copy_from_slice(&FILE_SIGNATURE.to_le_bytes());
        b[4..8].copy_from_slice(&self.header_size.to_le_bytes());
        b[8..12].copy_from_slice(&self.format_version.to_le_bytes());
        b[0x0C] = self.application_id;
        b[0x0D] = self.compression_level;
        b[0x0E] = self.application_major;
        b[0x0F] = self.application_minor;
        b[0x10..0x18].copy_from_slice(&self.file_size.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        b[0x20..0x24].copy_from_slice(&self.object_count.to_le_bytes());
        b[0x24] = self.application_build;
        b[0x28..0x38].copy_from_slice(&self.measurement_start_time.to_bytes());
        b[0x38..0x48].copy_from_slice(&self.last_object_time.to_bytes());
        b[HEADER_INDEX_OFFSET_FIELD..HEADER_INDEX_OFFSET_FIELD + 8]
            .copy_from_slice(&self.index_offset.to_le_bytes());
        b
    }

    /// `true` when this file declares a serialized seek index.
    ///
    /// `binlog.dll` additionally requires `format_version >= 0x3D3268`; we
    /// trust the recorded offset, which is what actually matters.
    #[must_use]
    pub fn has_serialized_index(&self) -> bool {
        self.index_offset != 0
    }
}

/// The 16-byte `LOBJ` object header shared by every object type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectHeader {
    /// Always [`OBJECT_SIGNATURE`] when parsed successfully.
    pub signature: u32,
    /// Declared header size: 32 for [`ObjectHeader`], 40 for
    /// `VBLObjectHeader2`.
    pub header_size: u16,
    /// Object header version; 1 in every observed file.
    pub header_version: u16,
    /// Total record length including this header.
    pub object_size: u32,
    /// Object type id, see [`object_type_name`].
    pub object_type: u32,
}

impl ObjectHeader {
    /// Parses a 16-byte base header.
    ///
    /// # Errors
    /// Returns [`Error::Truncated`] when fewer than 16 bytes are available.
    pub fn parse(b: &[u8], file_offset: u64) -> Result<Self> {
        if b.len() < 16 {
            return Err(Error::Truncated {
                what: "object header",
                expected: 16,
                available: b.len(),
            });
        }
        let signature = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if signature != OBJECT_SIGNATURE {
            return Err(Error::BadObjectSignature {
                offset: file_offset,
                found: [b[0], b[1], b[2], b[3]],
            });
        }
        Ok(Self {
            signature,
            header_size: u16::from_le_bytes([b[4], b[5]]),
            header_version: u16::from_le_bytes([b[6], b[7]]),
            object_size: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            object_type: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        })
    }

    /// Bytes that follow the base header, i.e. the type-specific body.
    #[must_use]
    pub fn body_len(&self) -> usize {
        (self.object_size as usize).saturating_sub(OBJECT_HEADER_BASE_SIZE as usize)
    }

    /// Padding that follows this record so the next one is 4-byte aligned.
    ///
    /// Only the variable-length types in [`PADDED_OBJECT_TYPES`] are padded;
    /// the reader in `binlog.dll` uses the same rule.
    #[must_use]
    pub fn padding(&self) -> usize {
        if is_padded_object_type(self.object_type) {
            (self.object_size & 3) as usize
        } else {
            0
        }
    }

    /// Full on-disk length of this record, including trailing padding.
    #[must_use]
    pub fn record_len(&self) -> usize {
        self.object_size as usize + self.padding()
    }
}

/// The 32-byte container header, as written by the reference DLL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerHeader {
    /// `0` = stored raw, `2` = zlib stream.
    pub compression_method: u32,
    /// Size of the payload once decompressed.
    pub uncompressed_size: u32,
    /// Length of the payload on disk (`object_size - 32`).
    pub payload_len: u32,
}

/// Compression methods observed in `LOG_CONTAINER` objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Payload is stored verbatim.
    None,
    /// Payload is a zlib stream (`78 01` / `78 9C` / ...).
    Zlib,
}

impl Compression {
    /// Maps the on-disk method word to a variant.
    ///
    /// # Errors
    /// Any value other than `0` or `2`. Note that `binlog.dll` itself treats
    /// "not 2" as "raw"; we are stricter so corrupt files fail loudly.
    pub fn from_u32(v: u32) -> Result<Self> {
        match v {
            0 => Ok(Compression::None),
            2 => Ok(Compression::Zlib),
            other => Err(Error::UnsupportedCompression(other)),
        }
    }
}

/// `VBLFileStatistics` (32 bytes) as returned by `BLGetFileStatistics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStatistics {
    /// Application id.
    pub application_id: u8,
    /// Application major version.
    pub application_major: u8,
    /// Application minor version.
    pub application_minor: u8,
    /// Application build.
    pub application_build: u8,
    /// File size in bytes.
    pub file_size: u64,
    /// Size once inflated.
    pub uncompressed_size: u64,
    /// Number of business objects.
    pub object_count: u32,
    /// Objects read so far (in-memory only, never persisted).
    pub objects_read: u32,
}

/// `VBLFileStatisticsEx` (136 bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileStatisticsEx {
    /// The base statistics.
    pub base: FileStatistics,
    /// Measurement start time.
    pub measurement_start_time: SystemTime,
    /// Last object time.
    pub last_object_time: SystemTime,
}

/// Looks up the symbolic name of an object type.
///
/// Names follow `binlog_objects.h`; `0x73` is undocumented there and is named
/// here after its recovered purpose.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn object_type_name(t: u32) -> &'static str {
    match t {
        0 => "UNKNOWN",
        1 => "CAN_MESSAGE",
        2 => "CAN_ERROR",
        3 => "CAN_OVERLOAD",
        4 => "CAN_STATISTIC",
        5 => "APP_TRIGGER",
        6 => "ENV_INTEGER",
        7 => "ENV_DOUBLE",
        8 => "ENV_STRING",
        9 => "ENV_DATA",
        10 => "LOG_CONTAINER",
        11 => "LIN_MESSAGE",
        12 => "LIN_CRC_ERROR",
        13 => "LIN_DLC_INFO",
        14 => "LIN_RCV_ERROR",
        15 => "LIN_SND_ERROR",
        16 => "LIN_SLV_TIMEOUT",
        17 => "LIN_SCHED_MODCH",
        18 => "LIN_SYN_ERROR",
        19 => "LIN_BAUDRATE",
        20 => "LIN_SLEEP",
        21 => "LIN_WAKEUP",
        22 => "MOST_SPY",
        23 => "MOST_CTRL",
        24 => "MOST_LIGHTLOCK",
        25 => "MOST_STATISTIC",
        29 => "FLEXRAY_DATA",
        30 => "FLEXRAY_SYNC",
        31 => "CAN_DRIVER_ERROR",
        32 => "MOST_PKT",
        33 => "MOST_PKT2",
        34 => "MOST_HWMODE",
        35 => "MOST_REG",
        36 => "MOST_GENREG",
        37 => "MOST_NETSTATE",
        38 => "MOST_DATALOST",
        39 => "MOST_TRIGGER",
        40 => "FLEXRAY_CYCLE",
        41 => "FLEXRAY_MESSAGE",
        42 => "LIN_CHECKSUM_INFO",
        43 => "LIN_SPIKE_EVENT",
        44 => "CAN_DRIVER_SYNC",
        45 => "FLEXRAY_STATUS",
        46 => "GPS_EVENT",
        47 => "FR_ERROR",
        48 => "FR_STATUS",
        49 => "FR_STARTCYCLE",
        50 => "FR_RCVMESSAGE",
        51 => "REALTIMECLOCK",
        54 => "LIN_STATISTIC",
        55 => "J1708_MESSAGE",
        56 => "J1708_VIRTUAL_MSG",
        57 => "LIN_MESSAGE2",
        58 => "LIN_SND_ERROR2",
        59 => "LIN_SYN_ERROR2",
        60 => "LIN_CRC_ERROR2",
        61 => "LIN_RCV_ERROR2",
        62 => "LIN_WAKEUP2",
        63 => "LIN_SPIKE_EVENT2",
        64 => "LIN_LONG_DOM_SIG",
        65 => "APP_TEXT",
        66 => "FR_RCVMESSAGE_EX",
        67 => "MOST_STATISTICEX",
        68 => "MOST_TXLIGHT",
        69 => "MOST_ALLOCTAB",
        70 => "MOST_STRESS",
        71 => "ETHERNET_FRAME",
        72 => "SYS_VARIABLE",
        73 => "CAN_ERROR_EXT",
        74 => "CAN_DRIVER_ERROR_EXT",
        75 => "LIN_LONG_DOM_SIG2",
        76 => "MOST_150_MESSAGE",
        77 => "MOST_150_PKT",
        78 => "MOST_ETHERNET_PKT",
        79 => "MOST_150_MESSAGE_FRAGMENT",
        80 => "MOST_150_PKT_FRAGMENT",
        81 => "MOST_ETHERNET_PKT_FRAGMENT",
        82 => "MOST_SYSTEM_EVENT",
        83 => "MOST_150_ALLOCTAB",
        84 => "MOST_50_MESSAGE",
        85 => "MOST_50_PKT",
        86 => "CAN_MESSAGE2",
        87 => "LIN_UNEXPECTED_WAKEUP",
        88 => "LIN_SHORT_OR_SLOW_RESPONSE",
        89 => "LIN_DISTURBANCE_EVENT",
        90 => "SERIAL_EVENT",
        91 => "OVERRUN_ERROR",
        92 => "EVENT_COMMENT",
        93 => "WLAN_FRAME",
        94 => "WLAN_STATISTIC",
        95 => "MOST_ECL",
        96 => "GLOBAL_MARKER",
        97 => "AFDX_FRAME",
        98 => "AFDX_STATISTIC",
        99 => "KLINE_STATUSEVENT",
        100 => "CAN_FD_MESSAGE",
        101 => "CAN_FD_MESSAGE_64",
        102 => "ETHERNET_RX_ERROR",
        103 => "ETHERNET_STATUS",
        104 => "CAN_FD_ERROR_64",
        105 => "LIN_SHORT_OR_SLOW_RESPONSE2",
        106 => "AFDX_STATUS",
        107 => "AFDX_BUS_STATISTIC",
        109 => "AFDX_ERROR_EVENT",
        110 => "A429_ERROR",
        111 => "A429_STATUS",
        112 => "A429_BUS_STATISTIC",
        113 => "A429_MESSAGE",
        114 => "ETHERNET_STATISTIC",
        115 => "INDEX", // undocumented; recovered: serialized seek index
        118 => "TEST_STRUCTURE",
        119 => "DIAG_REQUEST_INTERPRETATION",
        120 => "ETHERNET_FRAME_EX",
        121 => "ETHERNET_FRAME_FORWARDED",
        122 => "ETHERNET_ERROR_EX",
        123 => "ETHERNET_ERROR_FORWARDED",
        124 => "FUNCTION_BUS",
        125 => "DATA_LOST_BEGIN",
        126 => "DATA_LOST_END",
        127 => "WATER_MARK_EVENT",
        128 => "TRIGGER_CONDITION",
        _ => "RESERVED",
    }
}
