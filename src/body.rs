//! Typed decoding of object bodies.
//!
//! [`crate::Object::body`] hands back raw bytes, which is enough to inspect a
//! file but tedious to consume. This module mirrors the structures from
//! `binlog_objects.h` and decodes the records the crate knows about.
//!
//! Only the types with a stable, documented layout are covered. Everything
//! else decodes to [`Decoded::Raw`], and callers can still read the bytes
//! themselves.
//!
//! ```
//! use blf::{BlfFile, Decoded};
//!
//! let mut f = BlfFile::open("tests/data/canoe_test.blf")?;
//! while let Some(obj) = f.next_object()? {
//!     if let Decoded::CanMessage(m) = obj.decode()? {
//!         println!("id {:#x} dlc {} data {:02x?}", m.id, m.dlc, m.data);
//!     }
//! }
//! # Ok::<(), blf::Error>(())
//! ```

use crate::error::{Error, Result};
use crate::types::ObjectHeader;

/// Bounds-checked little-endian reader over a record.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn at(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }

    fn need(&self, n: usize, what: &'static str) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated {
            what,
            expected: self.pos,
            available: self.data.len(),
        })?;
        if end > self.data.len() {
            return Err(Error::Truncated {
                what,
                expected: end,
                available: self.data.len(),
            });
        }
        Ok(&self.data[self.pos..end])
    }

    fn skip(&mut self, n: usize, what: &'static str) -> Result<()> {
        self.need(n, what)?;
        self.pos += n;
        Ok(())
    }

    fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.bytes(1, what)?[0])
    }

    fn u16(&mut self, what: &'static str) -> Result<u16> {
        let b = self.bytes(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32> {
        let b = self.bytes(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn bytes(&mut self, n: usize, what: &'static str) -> Result<&'a [u8]> {
        let b = self.need(n, what)?;
        self.pos += n;
        Ok(b)
    }

    fn rest(&self) -> &'a [u8] {
        &self.data[self.pos.min(self.data.len())..]
    }
}

/// Types that can be decoded from a record.
pub trait ObjectBody: Sized {
    /// Object type ids this decoder accepts.
    const TYPES: &'static [u32];

    /// Decodes the record, header included.
    ///
    /// # Errors
    /// Returns [`Error::Truncated`] when the record is shorter than the
    /// structure requires.
    fn decode(record: &[u8]) -> Result<Self>;
}

/// Size of `VBLObjectHeader`, the header every decoded type uses.
const HEADER_LEN: usize = 0x20;

/// Ensures the record is at least `len` bytes and returns a cursor past the
/// object header.
fn after_header<'a>(record: &'a [u8], len: usize, what: &'static str) -> Result<Cursor<'a>> {
    if record.len() < len {
        return Err(Error::Truncated {
            what,
            expected: len,
            available: record.len(),
        });
    }
    Ok(Cursor::at(record, HEADER_LEN))
}

/// A CAN message (type 1), 48 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanMessage {
    /// Application channel.
    pub channel: u16,
    /// Direction and RTR flag (`BL_CAN_...`).
    pub flags: u8,
    /// Data length code.
    pub dlc: u8,
    /// CAN identifier.
    pub id: u32,
    /// Payload; only the first `dlc` bytes are meaningful.
    pub data: [u8; 8],
}

impl ObjectBody for CanMessage {
    const TYPES: &'static [u32] = &[1];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 48, "CAN message")?;
        let channel = c.u16("CAN message")?;
        let flags = c.u8("CAN message")?;
        let dlc = c.u8("CAN message")?;
        let id = c.u32("CAN message")?;
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "CAN message")?);
        Ok(Self {
            channel,
            flags,
            dlc,
            id,
            data,
        })
    }
}

/// A CAN message with timing information (type 86), 56 bytes.
///
/// This is the layout current CANoe versions write by default; type 1 is the
/// older, shorter form. Both carry the same eight payload bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanMessage2 {
    /// Application channel.
    pub channel: u16,
    /// Direction and RTR flag.
    pub flags: u8,
    /// Data length code.
    pub dlc: u8,
    /// CAN identifier.
    pub id: u32,
    /// Payload; only the first `dlc` bytes are meaningful.
    pub data: [u8; 8],
    /// Frame duration in ns, excluding inter-frame space and end-of-frame bits.
    pub frame_length: u32,
    /// Complete frame length in bits.
    pub bit_count: u8,
    /// Reserved byte.
    pub reserved1: u8,
    /// Reserved word.
    pub reserved2: u16,
}

impl ObjectBody for CanMessage2 {
    const TYPES: &'static [u32] = &[86];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 56, "CAN message 2")?;
        let channel = c.u16("CAN message 2")?;
        let flags = c.u8("CAN message 2")?;
        let dlc = c.u8("CAN message 2")?;
        let id = c.u32("CAN message 2")?;
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "CAN message 2")?);
        let frame_length = c.u32("CAN message 2")?;
        let bit_count = c.u8("CAN message 2")?;
        let reserved1 = c.u8("CAN message 2")?;
        let reserved2 = c.u16("CAN message 2")?;
        Ok(Self {
            channel,
            flags,
            dlc,
            id,
            data,
            frame_length,
            bit_count,
            reserved1,
            reserved2,
        })
    }
}

/// A CAN error frame (type 2), 36 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanErrorFrame {
    /// Application channel.
    pub channel: u16,
    /// Error frame length.
    pub length: u16,
}

impl ObjectBody for CanErrorFrame {
    const TYPES: &'static [u32] = &[2];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 36, "CAN error frame")?;
        let channel = c.u16("CAN error frame")?;
        let length = c.u16("CAN error frame")?;
        Ok(Self { channel, length })
    }
}

/// A CAN FD message (types 100/101), a fixed 144-byte record.
///
/// The record always occupies the full structure; `valid_data_bytes` says how
/// much of `data` is meaningful.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFdMessage64 {
    /// Application channel.
    pub channel: u8,
    /// Data length code.
    pub dlc: u8,
    /// Number of valid bytes in [`Self::data`].
    pub valid_data_bytes: u8,
    /// TX required count (high nibble) and TX request count (low nibble).
    pub tx_count: u8,
    /// CAN identifier.
    pub id: u32,
    /// Frame length in ns, excluding inter-frame space and end-of-frame bits.
    pub frame_length: u32,
    /// Frame flags.
    pub flags: u32,
    /// Arbitration phase bit rate.
    pub btr_arb: u32,
    /// Data phase bit rate.
    pub btr_data: u32,
    /// Bit-rate-switch time offset, ns.
    pub time_offset_brs_ns: u32,
    /// CRC delimiter time offset, ns.
    pub time_offset_crc_del_ns: u32,
    /// Complete message length in bits.
    pub bit_count: u16,
    /// Direction (`0` = Rx, `1` = Tx, `2` = TxRq).
    pub dir: u8,
    /// Offset of the extended frame data.
    pub ext_data_offset: u8,
    /// CRC.
    pub crc: u32,
    /// Payload; only the first [`Self::valid_data_bytes`] bytes are meaningful.
    pub data: [u8; 64],
    /// Extended frame data, when present.
    pub ext: Option<CanFdExtFrameData>,
}

/// `VBLCANFDExtFrameData`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFdExtFrameData {
    /// Extended arbitration phase bit rate.
    pub btr_ext_arb: u32,
    /// Extended data phase bit rate.
    pub btr_ext_data: u32,
}

impl ObjectBody for CanFdMessage64 {
    const TYPES: &'static [u32] = &[100, 101];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x48, "CAN FD message")?;
        let channel = c.u8("CAN FD message")?;
        let dlc = c.u8("CAN FD message")?;
        let valid_data_bytes = c.u8("CAN FD message")?;
        let tx_count = c.u8("CAN FD message")?;
        let id = c.u32("CAN FD message")?;
        let frame_length = c.u32("CAN FD message")?;
        let flags = c.u32("CAN FD message")?;
        let btr_arb = c.u32("CAN FD message")?;
        let btr_data = c.u32("CAN FD message")?;
        let time_offset_brs_ns = c.u32("CAN FD message")?;
        let time_offset_crc_del_ns = c.u32("CAN FD message")?;
        let bit_count = c.u16("CAN FD message")?;
        let dir = c.u8("CAN FD message")?;
        let ext_data_offset = c.u8("CAN FD message")?;
        let crc = c.u32("CAN FD message")?;
        let mut data = [0u8; 64];
        data.copy_from_slice(c.bytes(64, "CAN FD message")?);

        let ext = if record.len() >= 0x90 {
            let mut e = Cursor::at(record, 0x88);
            Some(CanFdExtFrameData {
                btr_ext_arb: e.u32("CAN FD ext")?,
                btr_ext_data: e.u32("CAN FD ext")?,
            })
        } else {
            None
        };

        Ok(Self {
            channel,
            dlc,
            valid_data_bytes,
            tx_count,
            id,
            frame_length,
            flags,
            btr_arb,
            btr_data,
            time_offset_brs_ns,
            time_offset_crc_del_ns,
            bit_count,
            dir,
            ext_data_offset,
            crc,
            data,
            ext,
        })
    }
}

impl CanFdMessage64 {
    /// The meaningful prefix of [`Self::data`].
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let n = (self.valid_data_bytes as usize).min(self.data.len());
        &self.data[..n]
    }
}

/// A CAN overload frame (type 3), 36 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanOverloadFrame {
    /// Application channel.
    pub channel: u16,
    /// Padding field, written verbatim.
    pub dummy: u16,
}

impl ObjectBody for CanOverloadFrame {
    const TYPES: &'static [u32] = &[3];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 36, "CAN overload frame")?;
        Ok(Self {
            channel: c.u16("CAN overload frame")?,
            dummy: c.u16("CAN overload frame")?,
        })
    }
}

/// A CAN hardware sync event (type 44), 36 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanDriverHwSync {
    /// Channel where the sync occurred.
    pub channel: u16,
    /// Sync flags.
    pub flags: u8,
    /// Padding field.
    pub dummy: u8,
}

impl ObjectBody for CanDriverHwSync {
    const TYPES: &'static [u32] = &[44];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 36, "CAN hardware sync")?;
        Ok(Self {
            channel: c.u16("CAN hardware sync")?,
            flags: c.u8("CAN hardware sync")?,
            dummy: c.u8("CAN hardware sync")?,
        })
    }
}

/// A CAN error frame with extended information (type 73), 64 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanErrorFrameExt {
    /// Application channel.
    pub channel: u16,
    /// Error frame length.
    pub length: u16,
    /// Extended error flags.
    pub flags: u32,
    /// Error control code.
    pub ecc: u8,
    /// Bit position of the error.
    pub position: u8,
    /// Data length code (low nibble).
    pub dlc: u8,
    /// Frame duration in ns.
    pub frame_length_ns: u32,
    /// Frame identifier.
    pub id: u32,
    /// Further error flags.
    pub flags_ext: u16,
    /// Payload, only present for CAN-core captures.
    pub data: [u8; 8],
}

impl ObjectBody for CanErrorFrameExt {
    const TYPES: &'static [u32] = &[73];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 64, "CAN error frame ext")?;
        let channel = c.u16("CAN error frame ext")?;
        let length = c.u16("CAN error frame ext")?;
        let flags = c.u32("CAN error frame ext")?;
        let ecc = c.u8("CAN error frame ext")?;
        let position = c.u8("CAN error frame ext")?;
        let dlc = c.u8("CAN error frame ext")?;
        c.skip(1, "CAN error frame ext")?; // mReserved1
        let frame_length_ns = c.u32("CAN error frame ext")?;
        let id = c.u32("CAN error frame ext")?;
        let flags_ext = c.u16("CAN error frame ext")?;
        c.skip(2, "CAN error frame ext")?; // mReserved2
        let mut data = [0u8; 8];
        data.copy_from_slice(c.bytes(8, "CAN error frame ext")?);
        Ok(Self {
            channel,
            length,
            flags,
            ecc,
            position,
            dlc,
            frame_length_ns,
            id,
            flags_ext,
            data,
        })
    }
}

/// A CAN driver error with extended information (type 74), 64 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanDriverErrorExt {
    /// Application channel.
    pub channel: u16,
    /// Transmit error counter.
    pub tx_errors: u8,
    /// Receive error counter.
    pub rx_errors: u8,
    /// Driver error code.
    pub error_code: u32,
    /// Flags.
    pub flags: u32,
    /// State register.
    pub state: u8,
}

impl ObjectBody for CanDriverErrorExt {
    const TYPES: &'static [u32] = &[74];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 64, "CAN driver error ext")?;
        Ok(Self {
            channel: c.u16("CAN driver error ext")?,
            tx_errors: c.u8("CAN driver error ext")?,
            rx_errors: c.u8("CAN driver error ext")?,
            error_code: c.u32("CAN driver error ext")?,
            flags: c.u32("CAN driver error ext")?,
            state: c.u8("CAN driver error ext")?,
        })
    }
}

/// A CAN FD error frame (type 104), 148 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanFdErrorFrame64 {
    /// Application channel.
    pub channel: u8,
    /// Data length code.
    pub dlc: u8,
    /// Number of valid bytes in [`Self::data`].
    pub valid_data_bytes: u8,
    /// Error control code.
    pub ecc: u8,
    /// Flags.
    pub flags: u16,
    /// Extended error code.
    pub error_code_ext: u16,
    /// FD specific flags.
    pub ext_flags: u16,
    /// Offset of the extended frame data.
    pub ext_data_offset: u8,
    /// Frame identifier.
    pub id: u32,
    /// Frame duration in ns.
    pub frame_length: u32,
    /// Arbitration phase bit rate.
    pub btr_arb: u32,
    /// Data phase bit rate.
    pub btr_data: u32,
    /// Bit-rate-switch time offset, ns.
    pub time_offset_brs_ns: u32,
    /// CRC delimiter time offset, ns.
    pub time_offset_crc_del_ns: u32,
    /// CRC.
    pub crc: u32,
    /// Error position as a bit offset.
    pub error_position: u16,
    /// Payload; only the first [`Self::valid_data_bytes`] bytes are meaningful.
    pub data: [u8; 64],
}

impl ObjectBody for CanFdErrorFrame64 {
    const TYPES: &'static [u32] = &[104];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x4C, "CAN FD error frame")?;
        let channel = c.u8("CAN FD error frame")?;
        let dlc = c.u8("CAN FD error frame")?;
        let valid_data_bytes = c.u8("CAN FD error frame")?;
        let ecc = c.u8("CAN FD error frame")?;
        let flags = c.u16("CAN FD error frame")?;
        let error_code_ext = c.u16("CAN FD error frame")?;
        let ext_flags = c.u16("CAN FD error frame")?;
        let ext_data_offset = c.u8("CAN FD error frame")?;
        c.skip(1, "CAN FD error frame")?; // reserved1
        let id = c.u32("CAN FD error frame")?;
        let frame_length = c.u32("CAN FD error frame")?;
        let btr_arb = c.u32("CAN FD error frame")?;
        let btr_data = c.u32("CAN FD error frame")?;
        let time_offset_brs_ns = c.u32("CAN FD error frame")?;
        let time_offset_crc_del_ns = c.u32("CAN FD error frame")?;
        let crc = c.u32("CAN FD error frame")?;
        let error_position = c.u16("CAN FD error frame")?;
        c.skip(2, "CAN FD error frame")?; // mReserved2
        let mut data = [0u8; 64];
        data.copy_from_slice(c.bytes(64, "CAN FD error frame")?);
        Ok(Self {
            channel,
            dlc,
            valid_data_bytes,
            ecc,
            flags,
            error_code_ext,
            ext_flags,
            ext_data_offset,
            id,
            frame_length,
            btr_arb,
            btr_data,
            time_offset_brs_ns,
            time_offset_crc_del_ns,
            crc,
            error_position,
            data,
        })
    }
}

impl CanFdErrorFrame64 {
    /// The meaningful prefix of [`Self::data`].
    #[must_use]
    pub fn payload(&self) -> &[u8] {
        let n = (self.valid_data_bytes as usize).min(self.data.len());
        &self.data[..n]
    }
}

/// CAN driver statistics (type 4), 60 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanDriverStatistic {
    /// Application channel.
    pub channel: u16,
    /// Bus load in per mille.
    pub bus_load: u16,
    /// Standard-id data frames.
    pub standard_data_frames: u32,
    /// Extended-id data frames.
    pub extended_data_frames: u32,
    /// Standard-id remote frames.
    pub standard_remote_frames: u32,
    /// Extended-id remote frames.
    pub extended_remote_frames: u32,
    /// Error frames.
    pub error_frames: u32,
    /// Overload frames.
    pub overload_frames: u32,
}

impl ObjectBody for CanDriverStatistic {
    const TYPES: &'static [u32] = &[4];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 60, "CAN driver statistic")?;
        Ok(Self {
            channel: c.u16("CAN driver statistic")?,
            bus_load: c.u16("CAN driver statistic")?,
            standard_data_frames: c.u32("CAN driver statistic")?,
            extended_data_frames: c.u32("CAN driver statistic")?,
            standard_remote_frames: c.u32("CAN driver statistic")?,
            extended_remote_frames: c.u32("CAN driver statistic")?,
            error_frames: c.u32("CAN driver statistic")?,
            overload_frames: c.u32("CAN driver statistic")?,
        })
    }
}

/// A CAN driver error (type 31), 40 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanDriverError {
    /// Application channel.
    pub channel: u16,
    /// Transmit error counter.
    pub tx_errors: u8,
    /// Receive error counter.
    pub rx_errors: u8,
    /// Driver error code.
    pub error_code: u32,
}

impl ObjectBody for CanDriverError {
    const TYPES: &'static [u32] = &[31];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 40, "CAN driver error")?;
        Ok(Self {
            channel: c.u16("CAN driver error")?,
            tx_errors: c.u8("CAN driver error")?,
            rx_errors: c.u8("CAN driver error")?,
            error_code: c.u32("CAN driver error")?,
        })
    }
}

/// An application text (type 65).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppText {
    /// Text source (`BL_...`).
    pub source: u32,
    /// Reserved field, written verbatim.
    pub reserved: u32,
    /// Text bytes; not NUL-terminated on disk.
    pub text: Vec<u8>,
}

impl ObjectBody for AppText {
    const TYPES: &'static [u32] = &[65];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x30, "app text")?;
        let source = c.u32("app text")?;
        let reserved = c.u32("app text")?;
        let text_length = c.u32("app text")? as usize;
        // The pointer slot at +0x28 is not stored; the text follows at +0x30.
        let mut t = Cursor::at(record, 0x30);
        let text = t
            .bytes(text_length, "app text")
            .unwrap_or_else(|_| t.rest());
        Ok(Self {
            source,
            reserved,
            text: text.to_vec(),
        })
    }
}

impl AppText {
    /// The text interpreted as UTF-8, lossily.
    #[must_use]
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.text).into_owned()
    }
}

/// An environment variable (types 6/7/8/9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentVariable {
    /// Variable name; not NUL-terminated on disk.
    pub name: Vec<u8>,
    /// Variable data.
    pub data: Vec<u8>,
}

impl ObjectBody for EnvironmentVariable {
    const TYPES: &'static [u32] = &[6, 7, 8, 9];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x30, "environment variable")?;
        let name_length = c.u32("environment variable")? as usize;
        let data_length = c.u32("environment variable")? as usize;
        let mut t = Cursor::at(record, 0x30);
        let name = t.bytes(name_length, "environment variable")?;
        let data = t.bytes(data_length, "environment variable")?;
        Ok(Self {
            name: name.to_vec(),
            data: data.to_vec(),
        })
    }
}

impl EnvironmentVariable {
    /// The name interpreted as UTF-8, lossily.
    #[must_use]
    pub fn name_lossy(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    /// Interprets the payload according to the object type.
    #[must_use]
    pub fn value(&self, object_type: u32) -> EnvValue {
        match object_type {
            // ENV_INTEGER
            6 if self.data.len() >= 4 => EnvValue::Int(i32::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
            ])),
            // ENV_DOUBLE
            7 if self.data.len() >= 8 => EnvValue::Double(f64::from_le_bytes([
                self.data[0],
                self.data[1],
                self.data[2],
                self.data[3],
                self.data[4],
                self.data[5],
                self.data[6],
                self.data[7],
            ])),
            // ENV_STRING
            8 => EnvValue::String(String::from_utf8_lossy(&self.data).into_owned()),
            _ => EnvValue::Data(self.data.clone()),
        }
    }
}

/// Decoded environment-variable payload.
#[derive(Debug, Clone, PartialEq)]
pub enum EnvValue {
    /// Type 6.
    Int(i32),
    /// Type 7.
    Double(f64),
    /// Type 8.
    String(String),
    /// Type 9, or a payload too short for its declared type.
    Data(Vec<u8>),
}

/// An event comment (type 92).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventComment {
    /// Object type of the commented event.
    pub commented_event_type: u32,
    /// Comment bytes; not NUL-terminated on disk.
    pub text: Vec<u8>,
}

impl ObjectBody for EventComment {
    const TYPES: &'static [u32] = &[92];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x30, "event comment")?;
        let commented_event_type = c.u32("event comment")?;
        let text_length = c.u32("event comment")? as usize;
        let mut t = Cursor::at(record, 0x30);
        let text = t.bytes(text_length, "event comment")?;
        Ok(Self {
            commented_event_type,
            text: text.to_vec(),
        })
    }
}

impl EventComment {
    /// The comment interpreted as UTF-8, lossily.
    #[must_use]
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.text).into_owned()
    }
}

/// An Ethernet frame (type 71).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    /// Source MAC address.
    pub source_address: [u8; 6],
    /// Application channel.
    pub channel: u16,
    /// Destination MAC address.
    pub destination_address: [u8; 6],
    /// Direction (`0` = Rx, `1` = Tx, `2` = TxRq).
    pub dir: u16,
    /// Ether type.
    pub ether_type: u16,
    /// VLAN tag protocol id.
    pub tpid: u16,
    /// VLAN tag control information.
    pub tci: u16,
    /// Payload bytes.
    pub payload: Vec<u8>,
}

impl ObjectBody for EthernetFrame {
    const TYPES: &'static [u32] = &[71];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "ethernet frame")?;
        let mut source_address = [0u8; 6];
        source_address.copy_from_slice(c.bytes(6, "ethernet frame")?);
        let channel = c.u16("ethernet frame")?;
        let mut destination_address = [0u8; 6];
        destination_address.copy_from_slice(c.bytes(6, "ethernet frame")?);
        let dir = c.u16("ethernet frame")?;
        let ether_type = c.u16("ethernet frame")?;
        let tpid = c.u16("ethernet frame")?;
        let tci = c.u16("ethernet frame")?;
        let payload_length = c.u16("ethernet frame")? as usize;
        let mut t = Cursor::at(record, 0x40);
        let payload = t.bytes(payload_length, "ethernet frame")?;
        Ok(Self {
            source_address,
            channel,
            destination_address,
            dir,
            ether_type,
            tpid,
            tci,
            payload: payload.to_vec(),
        })
    }
}

/// A system variable (type 72).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemVariable {
    /// Variable type (`BL_SYSVAR_TYPE_...`).
    pub value_type: u32,
    /// Representation flags.
    pub representation: u32,
    /// Variable name; not NUL-terminated on disk.
    pub name: Vec<u8>,
    /// Variable data.
    pub data: Vec<u8>,
}

impl ObjectBody for SystemVariable {
    const TYPES: &'static [u32] = &[72];

    fn decode(record: &[u8]) -> Result<Self> {
        let mut c = after_header(record, 0x40, "system variable")?;
        let value_type = c.u32("system variable")?;
        let representation = c.u32("system variable")?;
        c.skip(8, "system variable")?; // mReserved[2]
        let name_length = c.u32("system variable")? as usize;
        let data_length = c.u32("system variable")? as usize;
        let mut t = Cursor::at(record, 0x40);
        let name = t.bytes(name_length, "system variable")?;
        let data = t.bytes(data_length, "system variable")?;
        Ok(Self {
            value_type,
            representation,
            name: name.to_vec(),
            data: data.to_vec(),
        })
    }
}

/// A decoded object body.
#[derive(Debug, Clone, PartialEq)]
pub enum Decoded {
    /// Type 1.
    CanMessage(CanMessage),
    /// Type 2.
    CanErrorFrame(CanErrorFrame),
    /// Type 86: the CAN message layout current CANoe versions write.
    CanMessage2(CanMessage2),
    /// Type 3.
    CanOverloadFrame(CanOverloadFrame),
    /// Type 44.
    CanDriverHwSync(CanDriverHwSync),
    /// Type 73.
    CanErrorFrameExt(CanErrorFrameExt),
    /// Type 74.
    CanDriverErrorExt(CanDriverErrorExt),
    /// Type 104.
    CanFdErrorFrame64(CanFdErrorFrame64),
    /// Type 4: CAN driver statistics.
    CanDriverStatistic(CanDriverStatistic),
    /// Type 31: CAN driver error.
    CanDriverError(CanDriverError),
    /// Types 100 and 101.
    CanFdMessage64(CanFdMessage64),
    /// Type 65.
    AppText(AppText),
    /// Types 6, 7, 8 and 9.
    EnvironmentVariable(EnvironmentVariable),
    /// Type 92.
    EventComment(EventComment),
    /// Type 71.
    EthernetFrame(EthernetFrame),
    /// Type 72.
    SystemVariable(SystemVariable),
    /// A type this crate has no typed decoder for.
    Raw,
}

impl Decoded {
    /// The object type this value was decoded from, when known.
    #[must_use]
    pub fn is_raw(&self) -> bool {
        matches!(self, Self::Raw)
    }
}

/// Object types this crate has a typed decoder for.
///
/// Everything else decodes to [`Decoded::Raw`]. `tools/oracle/decoder_gap.py`
/// diffs this list against the object types declared in `binlog_objects.h`.
pub const SUPPORTED_TYPES: &[u32] = &[
    1,   // CAN_MESSAGE
    2,   // CAN_ERROR
    3,   // CAN_OVERLOAD
    4,   // CAN_STATISTIC
    6,   // ENV_INTEGER
    7,   // ENV_DOUBLE
    8,   // ENV_STRING
    9,   // ENV_DATA
    31,  // CAN_DRIVER_ERROR
    44,  // CAN_DRIVER_SYNC
    65,  // APP_TEXT
    71,  // ETHERNET_FRAME
    72,  // SYS_VARIABLE
    73,  // CAN_ERROR_EXT
    74,  // CAN_DRIVER_ERROR_EXT
    86,  // CAN_MESSAGE2
    92,  // EVENT_COMMENT
    100, // CAN_FD_MESSAGE
    101, // CAN_FD_MESSAGE_64
    104, // CAN_FD_ERROR_64
];

/// Decodes a record, dispatching on `header.object_type`.
///
/// # Errors
/// Propagates [`Error::Truncated`] when the record is too short for its type.
pub fn decode(header: &ObjectHeader, record: &[u8]) -> Result<Decoded> {
    let t = header.object_type;
    Ok(match t {
        1 => Decoded::CanMessage(CanMessage::decode(record)?),
        2 => Decoded::CanErrorFrame(CanErrorFrame::decode(record)?),
        3 => Decoded::CanOverloadFrame(CanOverloadFrame::decode(record)?),
        4 => Decoded::CanDriverStatistic(CanDriverStatistic::decode(record)?),
        31 => Decoded::CanDriverError(CanDriverError::decode(record)?),
        44 => Decoded::CanDriverHwSync(CanDriverHwSync::decode(record)?),
        73 => Decoded::CanErrorFrameExt(CanErrorFrameExt::decode(record)?),
        74 => Decoded::CanDriverErrorExt(CanDriverErrorExt::decode(record)?),
        86 => Decoded::CanMessage2(CanMessage2::decode(record)?),
        104 => Decoded::CanFdErrorFrame64(CanFdErrorFrame64::decode(record)?),
        6..=9 => Decoded::EnvironmentVariable(EnvironmentVariable::decode(record)?),
        65 => Decoded::AppText(AppText::decode(record)?),
        71 => Decoded::EthernetFrame(EthernetFrame::decode(record)?),
        72 => Decoded::SystemVariable(SystemVariable::decode(record)?),
        92 => Decoded::EventComment(EventComment::decode(record)?),
        100 | 101 => Decoded::CanFdMessage64(CanFdMessage64::decode(record)?),
        _ => Decoded::Raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zeroed record with a valid header, so decoders reach their size check.
    fn stub(object_type: u32) -> Vec<u8> {
        let mut r = vec![0u8; 0x100];
        r[..4].copy_from_slice(&crate::types::OBJECT_SIGNATURE.to_le_bytes());
        r[4..6].copy_from_slice(&0x20u16.to_le_bytes());
        r[6..8].copy_from_slice(&1u16.to_le_bytes());
        r[8..12].copy_from_slice(&0x100u32.to_le_bytes());
        r[12..16].copy_from_slice(&object_type.to_le_bytes());
        r
    }

    #[test]
    fn supported_types_match_the_decoders() {
        for t in 0u32..=255 {
            let header = ObjectHeader {
                signature: crate::types::OBJECT_SIGNATURE,
                header_size: 0x20,
                header_version: 1,
                object_size: 0x100,
                object_type: t,
            };
            let decoded = decode(&header, &stub(t));
            let handled = !matches!(decoded, Ok(Decoded::Raw));
            assert_eq!(
                handled,
                SUPPORTED_TYPES.contains(&t),
                "type {t}: SUPPORTED_TYPES and decode() disagree"
            );
        }
    }
}
