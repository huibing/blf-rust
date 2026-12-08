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
pub(crate) struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn at(data: &'a [u8], pos: usize) -> Self {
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

    pub(crate) fn skip(&mut self, n: usize, what: &'static str) -> Result<()> {
        self.need(n, what)?;
        self.pos += n;
        Ok(())
    }

    pub(crate) fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.bytes(1, what)?[0])
    }

    pub(crate) fn u16(&mut self, what: &'static str) -> Result<u16> {
        let b = self.bytes(2, what)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub(crate) fn u32(&mut self, what: &'static str) -> Result<u32> {
        let b = self.bytes(4, what)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub(crate) fn u64(&mut self, what: &'static str) -> Result<u64> {
        let b = self.bytes(8, what)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub(crate) fn f64(&mut self, what: &'static str) -> Result<f64> {
        Ok(f64::from_bits(self.u64(what)?))
    }

    pub(crate) fn i32(&mut self, what: &'static str) -> Result<i32> {
        Ok(i32::from_le_bytes(
            self.bytes(4, what)?.try_into().unwrap_or([0; 4]),
        ))
    }

    pub(crate) fn i16(&mut self, what: &'static str) -> Result<i16> {
        Ok(i16::from_le_bytes(
            self.bytes(2, what)?.try_into().unwrap_or([0; 2]),
        ))
    }

    pub(crate) fn bytes(&mut self, n: usize, what: &'static str) -> Result<&'a [u8]> {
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
pub(crate) fn after_header<'a>(
    record: &'a [u8],
    len: usize,
    what: &'static str,
) -> Result<Cursor<'a>> {
    if record.len() < len {
        return Err(Error::Truncated {
            what,
            expected: len,
            available: record.len(),
        });
    }
    Ok(Cursor::at(record, HEADER_LEN))
}

/// Implements [`ObjectBody`] for a structure whose fields are a straight run of
/// scalars after the object header.
macro_rules! body_fields {
    ($name:ident, $types:expr, $min:expr, $what:literal, { $( $field:ident : $kind:ident ),* $(,)? }) => {
        impl ObjectBody for $name {
            const TYPES: &'static [u32] = $types;

            fn decode(record: &[u8]) -> Result<Self> {
                let mut c = after_header(record, $min, $what)?;
                Ok(Self { $( $field: c.$kind($what)? ),* })
            }
        }
    };
}

/// Reads a variable-length payload that follows the fixed part.
pub(crate) fn payload_at(
    record: &[u8],
    offset: usize,
    length: usize,
    what: &'static str,
) -> Result<Vec<u8>> {
    let end = offset.checked_add(length).ok_or(Error::Truncated {
        what,
        expected: offset,
        available: record.len(),
    })?;
    if end > record.len() {
        return Err(Error::Truncated {
            what,
            expected: end,
            available: record.len(),
        });
    }
    Ok(record[offset..end].to_vec())
}

pub(crate) use body_fields;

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

/// The LIN family (types 11–21, 42, 43, 54, 57–64, 75, 87–89, 105).
#[derive(Debug, Clone, PartialEq)]
pub enum Lin {
    /// Type 11.
    Message(crate::body_bus::LinMessage),
    /// Type 12.
    CrcError(crate::body_bus::LinCrcError),
    /// Type 13.
    DlcInfo(crate::body_bus::LinDlcInfo),
    /// Type 14.
    ReceiveError(crate::body_bus::LinReceiveError),
    /// Type 15.
    SendError(crate::body_bus::LinSendError),
    /// Type 16.
    SlaveTimeout(crate::body_bus::LinSlaveTimeout),
    /// Type 17.
    SchedulerModeChange(crate::body_bus::LinSchedulerModeChange),
    /// Type 18.
    SyncError(crate::body_bus::LinSyncError),
    /// Type 19.
    Baudrate(crate::body_bus::LinBaudrateEvent),
    /// Type 20.
    SleepMode(crate::body_bus::LinSleepModeEvent),
    /// Type 21.
    Wakeup(crate::body_bus::LinWakeupEvent),
    /// Type 42.
    ChecksumInfo(crate::body_bus::LinChecksumInfo),
    /// Type 43.
    Spike(crate::body_bus::LinSpikeEvent),
    /// Type 54.
    Statistic(crate::body_bus::LinStatistic),
    /// Type 57.
    Message2(crate::body_bus::LinMessage2),
    /// Type 58.
    SendError2(crate::body_bus::LinSendError2),
    /// Type 59.
    SyncError2(crate::body_bus::LinSyncError2),
    /// Type 60.
    CrcError2(crate::body_bus::LinCrcError2),
    /// Type 61.
    ReceiveError2(crate::body_bus::LinReceiveError2),
    /// Type 62.
    Wakeup2(crate::body_bus::LinWakeupEvent2),
    /// Type 63.
    Spike2(crate::body_bus::LinSpikeEvent2),
    /// Type 64.
    LongDomSignal(crate::body_bus::LinLongDomSignal),
    /// Type 75.
    LongDomSignal2(crate::body_bus::LinLongDomSignal2),
    /// Type 87.
    UnexpectedWakeup(crate::body_bus::LinUnexpectedWakeup),
    /// Type 88.
    ShortOrSlowResponse(crate::body_bus::LinShortOrSlowResponse),
    /// Type 89.
    Disturbance(crate::body_bus::LinDisturbanceEvent),
    /// Type 105.
    ShortOrSlowResponse2(crate::body_bus::LinShortOrSlowResponse2),
}

/// The Ethernet, WLAN and AFDX family (types 93, 94, 97, 98, 102, 103, 106,
/// 107, 109, 114, 120–123).
#[derive(Debug, Clone, PartialEq)]
pub enum Ethernet {
    /// Type 93.
    WlanFrame(crate::body_bus::WlanFrame),
    /// Type 94.
    WlanStatistic(crate::body_bus::WlanStatistic),
    /// Type 97.
    AfdxFrame(crate::body_bus::AfdxFrame),
    /// Type 98.
    AfdxStatistic(crate::body_bus::AfdxStatistic),
    /// Type 102.
    RxError(crate::body_bus::EthernetRxError),
    /// Type 103.
    Status(crate::body_bus::EthernetStatus),
    /// Type 106.
    AfdxStatus(crate::body_bus::AfdxStatus),
    /// Type 107.
    AfdxBusStatistic(crate::body_bus::AfdxBusStatistic),
    /// Type 109.
    AfdxErrorEvent(crate::body_bus::AfdxErrorEvent),
    /// Type 114.
    Statistic(crate::body_bus::EthernetStatistic),
    /// Types 120 and 121.
    FrameEx(crate::body_bus::EthernetFrameEx),
    /// Types 122 and 123.
    ErrorEx(crate::body_bus::EthernetErrorEx),
}

/// The FlexRay family (types 29, 30, 40, 41, 45, 47, 48, 49, 50 and 66).
#[derive(Debug, Clone, PartialEq)]
pub enum FlexRay {
    /// Type 29.
    Data(crate::body_bus::FlexRayData),
    /// Type 30.
    Sync(crate::body_bus::FlexRaySync),
    /// Type 40.
    StartCycle(crate::body_bus::FlexRayStartCycle),
    /// Type 41.
    Message(crate::body_bus::FlexRayMessage),
    /// Type 45.
    Status(crate::body_bus::FlexRayVfrStatus),
    /// Type 47.
    Error(crate::body_bus::FlexRayError),
    /// Type 48.
    StatusEvent(crate::body_bus::FlexRayStatusEvent),
    /// Type 49.
    StartCycleEvent(crate::body_bus::FlexRayStartCycleEvent),
    /// Type 50.
    ReceiveMsg(crate::body_bus::FlexRayReceiveMsg),
    /// Type 66.
    ReceiveMsgEx(crate::body_bus::FlexRayReceiveMsgEx),
}

/// The ARINC 429 family (types 110–113).
#[derive(Debug, Clone, PartialEq)]
pub enum A429 {
    /// Type 113.
    Message(crate::body_bus::A429Message),
    /// Type 110.
    Error(crate::body_bus::A429Error),
    /// Type 111.
    Status(crate::body_bus::A429Status),
    /// Type 112.
    BusStatistic(crate::body_bus::A429BusStatistic),
}

/// Position, clock and queue bookkeeping events.
#[derive(Debug, Clone, PartialEq)]
pub enum SystemEvent {
    /// Type 46.
    Gps(crate::body_bus::GpsEvent),
    /// Type 51.
    RealtimeClock(crate::body_bus::RealtimeClock),
    /// Type 99.
    KLineStatus(crate::body_bus::KLineStatusEvent),
    /// Type 125.
    DataLostBegin(crate::body_bus::DataLostBegin),
    /// Type 126.
    DataLostEnd(crate::body_bus::DataLostEnd),
    /// Type 127.
    WaterMark(crate::body_bus::WaterMarkEvent),
    /// Type 5.
    AppTrigger(crate::body_bus::AppTrigger),
    /// Type 124.
    FunctionBus(crate::body_bus::FunctionBus),
    /// Type 128.
    TriggerCondition(crate::body_bus::TriggerCondition),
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
    /// Types 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 42, 43, 54, 57, 58,
    /// 59, 60, 61, 62, 63, 64, 75, 87, 88, 89 and 105: the LIN family.
    Lin(Lin),
    /// Types 93, 94, 97, 98, 102, 103, 106, 107, 109, 114, 120, 121, 122 and
    /// 123: the Ethernet, WLAN and AFDX family.
    Ethernet(Ethernet),
    /// Types 29, 30, 40, 41, 45, 47, 48, 49, 50 and 66: the FlexRay family.
    FlexRay(FlexRay),
    /// Types 110, 111, 112 and 113: ARINC 429.
    A429(A429),
    /// Types 55 and 56.
    J1708(crate::body_bus::J1708Message),
    /// Types 5, 46, 51, 99, 124, 125, 126, 127 and 128: triggers, position,
    /// clock and queue events.
    System(SystemEvent),
    /// Type 90.
    Serial(crate::body_bus::SerialEvent),
    /// Type 96.
    GlobalMarker(crate::body_bus::GlobalMarker),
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
    11,  // LIN_MESSAGE
    12,  // LIN_CRC_ERROR
    13,  // LIN_DLC_INFO
    14,  // LIN_RCV_ERROR
    15,  // LIN_SND_ERROR
    16,  // LIN_SLV_TIMEOUT
    17,  // LIN_SCHED_MODCH
    18,  // LIN_SYN_ERROR
    19,  // LIN_BAUDRATE
    20,  // LIN_SLEEP
    21,  // LIN_WAKEUP
    42,  // LIN_CHECKSUM_INFO
    43,  // LIN_SPIKE_EVENT
    54,  // LIN_STATISTIC
    57,  // LIN_MESSAGE2
    58,  // LIN_SND_ERROR2
    59,  // LIN_SYN_ERROR2
    60,  // LIN_CRC_ERROR2
    61,  // LIN_RCV_ERROR2
    62,  // LIN_WAKEUP2
    63,  // LIN_SPIKE_EVENT2
    64,  // LIN_LONG_DOM_SIG
    75,  // LIN_LONG_DOM_SIG2
    87,  // LIN_UNEXPECTED_WAKEUP
    88,  // LIN_SHORT_OR_SLOW_RESPONSE
    89,  // LIN_DISTURBANCE_EVENT
    105, // LIN_SHORT_OR_SLOW_RESPONSE2
    93,  // WLAN_FRAME
    94,  // WLAN_STATISTIC
    97,  // AFDX_FRAME
    98,  // AFDX_STATISTIC
    102, // ETHERNET_RX_ERROR
    103, // ETHERNET_STATUS
    106, // AFDX_STATUS
    107, // AFDX_BUS_STATISTIC
    109, // AFDX_ERROR_EVENT
    114, // ETHERNET_STATISTIC
    120, // ETHERNET_FRAME_EX
    121, // ETHERNET_FRAME_FORWARDED
    122, // ETHERNET_ERROR_EX
    123, // ETHERNET_ERROR_FORWARDED
    29,  // FLEXRAY_DATA
    30,  // FLEXRAY_SYNC
    40,  // FLEXRAY_CYCLE
    41,  // FLEXRAY_MESSAGE
    45,  // FLEXRAY_STATUS
    47,  // FR_ERROR
    48,  // FR_STATUS
    49,  // FR_STARTCYCLE
    50,  // FR_RCVMESSAGE
    66,  // FR_RCVMESSAGE_EX
    110, // A429_ERROR
    111, // A429_STATUS
    112, // A429_BUS_STATISTIC
    113, // A429_MESSAGE
    55,  // J1708_MESSAGE
    56,  // J1708_VIRTUAL_MSG
    46,  // GPS_EVENT
    51,  // REALTIMECLOCK
    99,  // KLINE_STATUSEVENT
    125, // DATA_LOST_BEGIN
    126, // DATA_LOST_END
    127, // WATER_MARK_EVENT
    5,   // APP_TRIGGER
    90,  // SERIAL_EVENT
    96,  // GLOBAL_MARKER
    124, // FUNCTION_BUS
    128, // TRIGGER_CONDITION
];

/// Decodes a record, dispatching on `header.object_type`.
///
/// # Errors
/// Propagates [`Error::Truncated`] when the record is too short for its type.
#[allow(clippy::too_many_lines)]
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
        11 => Decoded::Lin(Lin::Message(crate::body_bus::LinMessage::decode(record)?)),
        12 => Decoded::Lin(Lin::CrcError(crate::body_bus::LinCrcError::decode(record)?)),
        13 => Decoded::Lin(Lin::DlcInfo(crate::body_bus::LinDlcInfo::decode(record)?)),
        14 => Decoded::Lin(Lin::ReceiveError(crate::body_bus::LinReceiveError::decode(
            record,
        )?)),
        15 => Decoded::Lin(Lin::SendError(crate::body_bus::LinSendError::decode(
            record,
        )?)),
        16 => Decoded::Lin(Lin::SlaveTimeout(crate::body_bus::LinSlaveTimeout::decode(
            record,
        )?)),
        17 => Decoded::Lin(Lin::SchedulerModeChange(
            crate::body_bus::LinSchedulerModeChange::decode(record)?,
        )),
        18 => Decoded::Lin(Lin::SyncError(crate::body_bus::LinSyncError::decode(
            record,
        )?)),
        19 => Decoded::Lin(Lin::Baudrate(crate::body_bus::LinBaudrateEvent::decode(
            record,
        )?)),
        20 => Decoded::Lin(Lin::SleepMode(crate::body_bus::LinSleepModeEvent::decode(
            record,
        )?)),
        21 => Decoded::Lin(Lin::Wakeup(crate::body_bus::LinWakeupEvent::decode(
            record,
        )?)),
        42 => Decoded::Lin(Lin::ChecksumInfo(crate::body_bus::LinChecksumInfo::decode(
            record,
        )?)),
        43 => Decoded::Lin(Lin::Spike(crate::body_bus::LinSpikeEvent::decode(record)?)),
        54 => Decoded::Lin(Lin::Statistic(crate::body_bus::LinStatistic::decode(
            record,
        )?)),
        57 => Decoded::Lin(Lin::Message2(crate::body_bus::LinMessage2::decode(record)?)),
        58 => Decoded::Lin(Lin::SendError2(crate::body_bus::LinSendError2::decode(
            record,
        )?)),
        59 => Decoded::Lin(Lin::SyncError2(crate::body_bus::LinSyncError2::decode(
            record,
        )?)),
        60 => Decoded::Lin(Lin::CrcError2(crate::body_bus::LinCrcError2::decode(
            record,
        )?)),
        61 => Decoded::Lin(Lin::ReceiveError2(
            crate::body_bus::LinReceiveError2::decode(record)?,
        )),
        62 => Decoded::Lin(Lin::Wakeup2(crate::body_bus::LinWakeupEvent2::decode(
            record,
        )?)),
        63 => Decoded::Lin(Lin::Spike2(crate::body_bus::LinSpikeEvent2::decode(
            record,
        )?)),
        64 => Decoded::Lin(Lin::LongDomSignal(
            crate::body_bus::LinLongDomSignal::decode(record)?,
        )),
        75 => Decoded::Lin(Lin::LongDomSignal2(
            crate::body_bus::LinLongDomSignal2::decode(record)?,
        )),
        87 => Decoded::Lin(Lin::UnexpectedWakeup(
            crate::body_bus::LinUnexpectedWakeup::decode(record)?,
        )),
        88 => Decoded::Lin(Lin::ShortOrSlowResponse(
            crate::body_bus::LinShortOrSlowResponse::decode(record)?,
        )),
        89 => Decoded::Lin(Lin::Disturbance(
            crate::body_bus::LinDisturbanceEvent::decode(record)?,
        )),
        105 => Decoded::Lin(Lin::ShortOrSlowResponse2(
            crate::body_bus::LinShortOrSlowResponse2::decode(record)?,
        )),
        93 => Decoded::Ethernet(Ethernet::WlanFrame(crate::body_bus::WlanFrame::decode(
            record,
        )?)),
        94 => Decoded::Ethernet(Ethernet::WlanStatistic(
            crate::body_bus::WlanStatistic::decode(record)?,
        )),
        97 => Decoded::Ethernet(Ethernet::AfdxFrame(crate::body_bus::AfdxFrame::decode(
            record,
        )?)),
        98 => Decoded::Ethernet(Ethernet::AfdxStatistic(
            crate::body_bus::AfdxStatistic::decode(record)?,
        )),
        102 => Decoded::Ethernet(Ethernet::RxError(crate::body_bus::EthernetRxError::decode(
            record,
        )?)),
        103 => Decoded::Ethernet(Ethernet::Status(crate::body_bus::EthernetStatus::decode(
            record,
        )?)),
        106 => Decoded::Ethernet(Ethernet::AfdxStatus(crate::body_bus::AfdxStatus::decode(
            record,
        )?)),
        107 => Decoded::Ethernet(Ethernet::AfdxBusStatistic(
            crate::body_bus::AfdxBusStatistic::decode(record)?,
        )),
        109 => Decoded::Ethernet(Ethernet::AfdxErrorEvent(
            crate::body_bus::AfdxErrorEvent::decode(record)?,
        )),
        114 => Decoded::Ethernet(Ethernet::Statistic(
            crate::body_bus::EthernetStatistic::decode(record)?,
        )),
        120 | 121 => Decoded::Ethernet(Ethernet::FrameEx(
            crate::body_bus::EthernetFrameEx::decode(record)?,
        )),
        122 | 123 => Decoded::Ethernet(Ethernet::ErrorEx(
            crate::body_bus::EthernetErrorEx::decode(record)?,
        )),
        29 => Decoded::FlexRay(FlexRay::Data(crate::body_bus::FlexRayData::decode(record)?)),
        30 => Decoded::FlexRay(FlexRay::Sync(crate::body_bus::FlexRaySync::decode(record)?)),
        40 => Decoded::FlexRay(FlexRay::StartCycle(
            crate::body_bus::FlexRayStartCycle::decode(record)?,
        )),
        41 => Decoded::FlexRay(FlexRay::Message(crate::body_bus::FlexRayMessage::decode(
            record,
        )?)),
        45 => Decoded::FlexRay(FlexRay::Status(crate::body_bus::FlexRayVfrStatus::decode(
            record,
        )?)),
        47 => Decoded::FlexRay(FlexRay::Error(crate::body_bus::FlexRayError::decode(
            record,
        )?)),
        48 => Decoded::FlexRay(FlexRay::StatusEvent(
            crate::body_bus::FlexRayStatusEvent::decode(record)?,
        )),
        49 => Decoded::FlexRay(FlexRay::StartCycleEvent(
            crate::body_bus::FlexRayStartCycleEvent::decode(record)?,
        )),
        50 => Decoded::FlexRay(FlexRay::ReceiveMsg(
            crate::body_bus::FlexRayReceiveMsg::decode(record)?,
        )),
        66 => Decoded::FlexRay(FlexRay::ReceiveMsgEx(
            crate::body_bus::FlexRayReceiveMsgEx::decode(record)?,
        )),
        110 => Decoded::A429(A429::Error(crate::body_bus::A429Error::decode(record)?)),
        111 => Decoded::A429(A429::Status(crate::body_bus::A429Status::decode(record)?)),
        112 => Decoded::A429(A429::BusStatistic(
            crate::body_bus::A429BusStatistic::decode(record)?,
        )),
        113 => Decoded::A429(A429::Message(crate::body_bus::A429Message::decode(record)?)),
        55 | 56 => Decoded::J1708(crate::body_bus::J1708Message::decode(record)?),
        46 => Decoded::System(SystemEvent::Gps(crate::body_bus::GpsEvent::decode(record)?)),
        51 => Decoded::System(SystemEvent::RealtimeClock(
            crate::body_bus::RealtimeClock::decode(record)?,
        )),
        99 => Decoded::System(SystemEvent::KLineStatus(
            crate::body_bus::KLineStatusEvent::decode(record)?,
        )),
        125 => Decoded::System(SystemEvent::DataLostBegin(
            crate::body_bus::DataLostBegin::decode(record)?,
        )),
        126 => Decoded::System(SystemEvent::DataLostEnd(
            crate::body_bus::DataLostEnd::decode(record)?,
        )),
        127 => Decoded::System(SystemEvent::WaterMark(
            crate::body_bus::WaterMarkEvent::decode(record)?,
        )),
        5 => Decoded::System(SystemEvent::AppTrigger(
            crate::body_bus::AppTrigger::decode(record)?,
        )),
        124 => Decoded::System(SystemEvent::FunctionBus(
            crate::body_bus::FunctionBus::decode(record)?,
        )),
        128 => Decoded::System(SystemEvent::TriggerCondition(
            crate::body_bus::TriggerCondition::decode(record)?,
        )),
        90 => Decoded::Serial(crate::body_bus::SerialEvent::decode(record)?),
        96 => Decoded::GlobalMarker(crate::body_bus::GlobalMarker::decode(record)?),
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
