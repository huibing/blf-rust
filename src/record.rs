//! Record builders and the per-type on-disk layout table.
//!
//! Most object types are written verbatim: the on-disk record *is* the
//! in-memory structure from `binlog_objects.h` (see
//! [`crate::BlfWriter::write_record`]). The types listed in [`blob_layout`] are
//! different — their in-memory form contains pointers, and the writer replaces
//! those with the pointed-to bytes. Every one of those layouts is verified
//! byte-for-byte against Vector's `binlog.dll` by
//! `tools/oracle/probe_types.py`.
//!
//! The layout of a variable-length record is always:
//!
//! ```text
//! [ fixed_len bytes ][ blob 0 ][ blob 1 ] … [ 0..3 bytes padding ]
//! ```
//!
//! where the fixed part contains the object header, the length of each blob,
//! and (zero-filled) pointer slots. [`BlobRecord`] builds exactly that from
//! named fields plus blob slices, patching `mObjectSize` and every length
//! field for you.

use crate::types::{OBJ_TYPE_LOG_CONTAINER, OBJECT_SIGNATURE};

/// Width of a blob-length field inside the fixed part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LenWidth {
    /// 16-bit little-endian length.
    U16,
    /// 32-bit little-endian length.
    U32,
}

/// Where a variable-length object's fixed part ends and its blobs begin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobLayout {
    /// Bytes of the in-memory structure written before the first blob.
    ///
    /// Pointer slots inside this range are zero-filled by the caller.
    pub fixed_len: usize,
    /// `(offset in the fixed part, width)` of each blob length, in blob order.
    pub lengths: &'static [(usize, LenWidth)],
    /// Bytes per stored length unit: `1` normally, `2` for `TEST_STRUCT`,
    /// whose length fields count 16-bit words (so the stored value is
    /// `blob_len / 2`).
    pub len_scale: u32,
    /// `u16` values the reference implementation overwrites in the fixed part,
    /// as `(offset, value)`.
    pub forced: &'static [(usize, u16)],
    /// Whether the record is padded to a 4-byte boundary (padding length is
    /// the total blob length `& 3`).
    pub padded: bool,
    /// Offsets of the pointer slots, in blob order.
    ///
    /// Slots below `fixed_len` are written as zeros; slots at or beyond it are
    /// not part of the on-disk record at all.
    pub ptrs: &'static [usize],
    /// How much larger the in-memory structure is than the on-disk fixed part.
    ///
    /// `BLWriteObject` subtracts this from the caller's `mObjectSize` before
    /// writing, which is how the header ends up with the on-disk length.
    pub size_adjust: usize,
}

impl BlobLayout {
    /// Number of variable blobs this type carries.
    #[must_use]
    pub fn blob_count(&self) -> usize {
        self.lengths.len()
    }
}

/// Returns the blob layout for the object types that are not written verbatim.
///
/// `None` means "the on-disk record equals the in-memory structure".
// The table is deliberately explicit: one arm per type keeps the recovered
// layout next to the type id, even when several types share a shape.
#[must_use]
#[allow(clippy::match_same_arms, clippy::too_many_lines)]
pub fn blob_layout(object_type: u32) -> Option<BlobLayout> {
    // (fixed_len, lengths, scale, forced, padded, ptrs, size_adjust)
    let l = |fixed_len: usize,
             lengths: &'static [(usize, LenWidth)],
             scale: u32,
             forced: &'static [(usize, u16)],
             padded: bool,
             ptrs: &'static [usize],
             size_adjust: usize| {
        Some(BlobLayout {
            fixed_len,
            lengths,
            len_scale: scale,
            forced,
            padded,
            ptrs,
            size_adjust,
        })
    };
    match object_type {
        // Environment variables: name, data. Two pointers, one dropped.
        6..=9 => l(
            0x30,
            &[(0x20, LenWidth::U32), (0x24, LenWidth::U32)],
            1,
            &[],
            true,
            &[0x28, 0x30],
            8,
        ),
        32 => l(0x40, &[(0x38, LenWidth::U32)], 1, &[], true, &[0x40], 8), // MOST_PKT
        33 => l(0x48, &[(0x40, LenWidth::U32)], 1, &[], true, &[0x48], 8), // MOST_PKT2
        65 => l(0x30, &[(0x28, LenWidth::U32)], 1, &[], true, &[0x30], 8), // APP_TEXT
        69 => l(0x30, &[(0x2a, LenWidth::U16)], 1, &[], true, &[0x30], 8), // MOST_ALLOCTAB
        71 => l(0x40, &[(0x36, LenWidth::U16)], 1, &[], true, &[0x38], 0), // ETHERNET_FRAME
        72 => l(
            0x40,
            &[(0x30, LenWidth::U32), (0x34, LenWidth::U32)],
            1,
            &[],
            true,
            &[0x38, 0x40],
            8,
        ), // SYS_VARIABLE
        76 => l(0x48, &[(0x40, LenWidth::U32)], 1, &[], true, &[0x48], 8), // MOST150_MESSAGE
        77 => l(0x48, &[(0x40, LenWidth::U32)], 1, &[], true, &[0x48], 8), // MOST150_PKT
        78 => l(0x58, &[(0x4c, LenWidth::U32)], 1, &[], true, &[0x50], 0), // MOST_ETHERNET_PKT
        79 => l(0x50, &[(0x48, LenWidth::U32)], 1, &[], true, &[0x50], 8), // MOST150_MSG_FRAGMENT
        80 => l(0x50, &[(0x48, LenWidth::U32)], 1, &[], true, &[0x50], 8), // MOST150_PKT_FRAGMENT
        81 => l(0x58, &[(0x50, LenWidth::U32)], 1, &[], true, &[0x58], 8), // MOST_ETH_PKT_FRAGMENT
        83 => l(0x38, &[(0x2e, LenWidth::U16)], 1, &[], true, &[0x30], 0), // MOST150_ALLOCTAB
        84 => l(0x48, &[(0x40, LenWidth::U32)], 1, &[], true, &[0x48], 8), // MOST50_MESSAGE
        85 => l(0x48, &[(0x40, LenWidth::U32)], 1, &[], true, &[0x48], 8), // MOST50_PKT
        90 => l(
            0x40,
            &[(0x30, LenWidth::U32), (0x34, LenWidth::U32)],
            1,
            &[],
            true,
            &[0x38, 0x40],
            8,
        ), // SERIAL
        92 => l(0x30, &[(0x24, LenWidth::U32)], 1, &[], true, &[0x28], 0), // EVENT_COMMENT
        93 => l(0x30, &[(0x2a, LenWidth::U16)], 1, &[], true, &[0x30], 8), // WLAN_FRAME
        96 => l(
            0x48,
            &[
                (0x30, LenWidth::U32),
                (0x34, LenWidth::U32),
                (0x38, LenWidth::U32),
            ],
            1,
            &[],
            true,
            &[0x40, 0x48, 0x50],
            0x10,
        ), // GLOBAL_MARKER: comment, data, extra
        97 => l(0x48, &[(0x40, LenWidth::U16)], 1, &[], true, &[0x48], 8), // AFDX_FRAME
        102 => l(0x38, &[(0x2c, LenWidth::U16)], 1, &[], true, &[0x38], 0), // ETHERNET_RX_ERROR
        117 => l(0x28, &[(0x22, LenWidth::U16)], 1, &[], false, &[0x28], 8), // reserved
        118 => l(
            0x3c,
            &[
                (0x30, LenWidth::U32),
                (0x34, LenWidth::U32),
                (0x38, LenWidth::U32),
            ],
            2,
            &[],
            false,
            &[0x40, 0x48, 0x50],
            0x1c,
        ), // TEST_STRUCT: lengths count 16-bit words
        119 => l(
            0x38,
            &[
                (0x2c, LenWidth::U32),
                (0x30, LenWidth::U32),
                (0x34, LenWidth::U32),
            ],
            1,
            &[],
            false,
            &[0x38, 0x40, 0x48],
            0x18,
        ), // DIAG_REQUEST_INTERPRETATION
        // The reference implementation pins +0x20 to 0x1E for these four.
        120..=121 => l(
            0x40,
            &[(0x36, LenWidth::U16)],
            1,
            &[(0x20, 0x1E)],
            false,
            &[0x40],
            0,
        ),
        122..=123 => l(
            0x40,
            &[(0x36, LenWidth::U16)],
            1,
            &[(0x20, 0x1E)],
            false,
            &[0x40],
            0,
        ),
        124 => l(
            0x30,
            &[(0x28, LenWidth::U32), (0x2c, LenWidth::U32)],
            1,
            &[],
            false,
            &[0x30, 0x38],
            0,
        ), // FUNCTION_BUS
        128 => l(
            0x2c,
            &[(0x24, LenWidth::U32), (0x28, LenWidth::U32)],
            1,
            &[],
            false,
            &[0x30, 0x38],
            0,
        ), // TRIGGER_CONDITION
        _ => None,
    }
}

/// `true` when the type is written verbatim from the in-memory structure.
#[must_use]
pub fn is_verbatim(object_type: u32) -> bool {
    object_type != OBJ_TYPE_LOG_CONTAINER && blob_layout(object_type).is_none()
}

/// Fields shared by every object header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObjectSpec {
    /// Object type id.
    pub object_type: u32,
    /// `mObjectTimeStamp`, in the unit selected by [`Self::flags`].
    pub timestamp: u64,
    /// `mObjectFlags`; bit 0 = 10 µs units, bit 1 = 1 ns units.
    pub flags: u32,
    /// `mClientIndex`.
    pub client_index: u16,
    /// `mObjectVersion`.
    pub object_version: u16,
    /// `mHeaderSize`: 32 for `VBLObjectHeader`, 40 for `VBLObjectHeader2`
    /// (which adds `mOriginalTimeStamp`). Containers use 16.
    pub header_size: u16,
}

impl ObjectSpec {
    /// Builds a spec with only the type and timestamp set.
    #[must_use]
    pub fn new(object_type: u32, timestamp: u64) -> Self {
        Self {
            object_type,
            timestamp,
            header_size: 0x20,
            ..Self::default()
        }
    }
}

/// Serialises the 32-byte object header.
#[must_use]
pub fn header_bytes(spec: ObjectSpec, object_size: usize) -> [u8; 0x20] {
    let mut h = [0u8; 0x20];
    h[0..4].copy_from_slice(&OBJECT_SIGNATURE.to_le_bytes());
    h[4..6].copy_from_slice(&spec.header_size.to_le_bytes());
    h[6..8].copy_from_slice(&1u16.to_le_bytes());
    h[8..12].copy_from_slice(&u32::try_from(object_size).unwrap_or(u32::MAX).to_le_bytes());
    h[12..16].copy_from_slice(&spec.object_type.to_le_bytes());
    h[16..20].copy_from_slice(&spec.flags.to_le_bytes());
    h[20..22].copy_from_slice(&spec.client_index.to_le_bytes());
    h[22..24].copy_from_slice(&spec.object_version.to_le_bytes());
    h[24..32].copy_from_slice(&spec.timestamp.to_le_bytes());
    h
}

/// Builder for a variable-length object record.
///
/// The fixed part is zero-initialised; set whatever non-length fields the type
/// carries with [`Self::set_u16`] / [`Self::set_u32`] / [`Self::set_bytes`],
/// push exactly as many blobs as the layout expects, then [`Self::encode`].
/// `mObjectSize`, the length fields and the trailing padding are computed for
/// you.
///
/// ```
/// use blf::record::{BlobRecord, ObjectSpec};
///
/// let mut r = BlobRecord::new(71, ObjectSpec::new(71, 1000)).unwrap();
/// r.set_u16(0x20, 1).blob(b"payload");
/// let bytes = r.encode();
/// assert_eq!(&bytes[0..4], b"LOBJ");
/// ```
#[derive(Debug, Clone)]
pub struct BlobRecord<'a> {
    spec: ObjectSpec,
    layout: BlobLayout,
    fixed: Vec<u8>,
    blobs: Vec<&'a [u8]>,
}

impl<'a> BlobRecord<'a> {
    /// Creates a builder for `object_type`, or `None` when the type is written
    /// verbatim (use [`crate::BlfWriter::write_record`] for those).
    #[must_use]
    pub fn new(object_type: u32, spec: ObjectSpec) -> Option<Self> {
        let layout = blob_layout(object_type)?;
        let mut spec = spec;
        spec.object_type = object_type;
        Some(Self {
            spec,
            layout,
            fixed: vec![0u8; layout.fixed_len],
            blobs: Vec::with_capacity(layout.blob_count()),
        })
    }

    /// The layout this builder follows.
    #[must_use]
    pub fn layout(&self) -> &BlobLayout {
        &self.layout
    }

    /// Writes a `u16` field at `offset` inside the fixed part.
    pub fn set_u16(&mut self, offset: usize, value: u16) -> &mut Self {
        if offset + 2 <= self.fixed.len() {
            self.fixed[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        self
    }

    /// Writes a `u32` field at `offset` inside the fixed part.
    pub fn set_u32(&mut self, offset: usize, value: u32) -> &mut Self {
        if offset + 4 <= self.fixed.len() {
            self.fixed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        self
    }

    /// Writes a `u64` field at `offset` inside the fixed part.
    pub fn set_u64(&mut self, offset: usize, value: u64) -> &mut Self {
        if offset + 8 <= self.fixed.len() {
            self.fixed[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        }
        self
    }

    /// Copies `data` into the fixed part at `offset` (clipped to its length).
    pub fn set_bytes(&mut self, offset: usize, data: &[u8]) -> &mut Self {
        let end = (offset + data.len()).min(self.fixed.len());
        if offset < end {
            self.fixed[offset..end].copy_from_slice(&data[..end - offset]);
        }
        self
    }

    /// Appends one blob, in layout order.
    pub fn blob(&mut self, data: &'a [u8]) -> &mut Self {
        self.blobs.push(data);
        self
    }

    /// Number of blobs added so far.
    #[must_use]
    pub fn blob_count(&self) -> usize {
        self.blobs.len()
    }

    /// Serialises the record, including the trailing padding.
    ///
    /// # Panics
    /// Panics when the number of blobs does not match the layout. That is a
    /// programming error, not a data error.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        assert_eq!(
            self.blobs.len(),
            self.layout.blob_count(),
            "type {} expects {} blobs, got {}",
            self.spec.object_type,
            self.layout.blob_count(),
            self.blobs.len()
        );
        let blob_total: usize = self.blobs.iter().map(|b| b.len()).sum();
        let object_size = self.layout.fixed_len + blob_total;

        let mut out = self.fixed.clone();
        out[..0x20].copy_from_slice(&header_bytes(self.spec, object_size));

        for (i, (off, width)) in self.layout.lengths.iter().enumerate() {
            let scale = u64::from(self.layout.len_scale.max(1));
            let scaled = ((self.blobs[i].len() as u64) / scale).min(u64::from(u32::MAX));
            match width {
                LenWidth::U16 => {
                    if off + 2 <= out.len() {
                        let v = u16::try_from(scaled).unwrap_or(u16::MAX);
                        out[*off..*off + 2].copy_from_slice(&v.to_le_bytes());
                    }
                }
                LenWidth::U32 => {
                    if off + 4 <= out.len() {
                        out[*off..*off + 4].copy_from_slice(
                            &u32::try_from(scaled).unwrap_or(u32::MAX).to_le_bytes(),
                        );
                    }
                }
            }
        }
        for (off, value) in self.layout.forced {
            if off + 2 <= out.len() {
                out[*off..*off + 2].copy_from_slice(&value.to_le_bytes());
            }
        }
        for b in &self.blobs {
            out.extend_from_slice(b);
        }
        if self.layout.padded {
            let pad = blob_total & 3;
            out.extend_from_slice(&[0u8; 3][..pad]);
        }
        out
    }
}

// ---------------------------------------------------------------- typed API

/// Builds a `VBLCANMessage` record (type 1), 48 bytes.
///
/// `data` is truncated to 8 bytes; `dlc` is written verbatim.
#[must_use]
pub fn can_message(
    spec: ObjectSpec,
    channel: u16,
    flags: u8,
    dlc: u8,
    id: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut r = Vec::with_capacity(48);
    r.extend_from_slice(&header_bytes(spec, 48));
    r.extend_from_slice(&channel.to_le_bytes());
    r.push(flags);
    r.push(dlc);
    r.extend_from_slice(&id.to_le_bytes());
    let mut d = [0u8; 8];
    let n = data.len().min(8);
    d[..n].copy_from_slice(&data[..n]);
    r.extend_from_slice(&d);
    r
}

/// Builds a `VBLCANMessage2` record (type 86), 56 bytes.
///
/// This is the layout current CANoe versions write by default; [`can_message`]
/// produces the older 48-byte form. Both carry the same eight payload bytes, but
/// this one also records the frame duration and bit count.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn can_message2(
    spec: ObjectSpec,
    channel: u16,
    flags: u8,
    dlc: u8,
    id: u32,
    data: &[u8],
    frame_length: u32,
    bit_count: u8,
) -> Vec<u8> {
    let mut r = Vec::with_capacity(56);
    r.extend_from_slice(&header_bytes(spec, 56));
    r.extend_from_slice(&channel.to_le_bytes());
    r.push(flags);
    r.push(dlc);
    r.extend_from_slice(&id.to_le_bytes());
    let mut d = [0u8; 8];
    let n = data.len().min(8);
    d[..n].copy_from_slice(&data[..n]);
    r.extend_from_slice(&d);
    r.extend_from_slice(&frame_length.to_le_bytes());
    r.push(bit_count);
    r.push(0); // mReserved1
    r.extend_from_slice(&0u16.to_le_bytes()); // mReserved2
    r
}

/// Builds a `VBLCANFDMessage64` record (types 100/101).
///
/// The record is the **full 144-byte structure** written verbatim, not a
/// variable-length one: the reference DLL writes these verbatim, so
/// `mData[64]` is always present and `mValidDataBytes` says how much of it is
/// meaningful.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn can_fd_message64(
    spec: ObjectSpec,
    channel: u8,
    dlc: u8,
    id: u32,
    frame_length: u32,
    flags: u32,
    dir: u8,
    data: &[u8],
) -> Vec<u8> {
    let n = data.len().min(64);
    let mut r = vec![0u8; 0x90];
    r[..0x20].copy_from_slice(&header_bytes(spec, 0x90));
    r[0x20] = channel;
    r[0x21] = dlc;
    r[0x22] = u8::try_from(n).unwrap_or(64); // mValidDataBytes
    r[0x23] = 0; // mTxCount
    r[0x24..0x28].copy_from_slice(&id.to_le_bytes());
    r[0x28..0x2C].copy_from_slice(&frame_length.to_le_bytes());
    r[0x2C..0x30].copy_from_slice(&flags.to_le_bytes());
    // mBtrCfgArb / mBtrCfgData / time offsets / bit count / CRC stay zero.
    r[0x42] = dir;
    r[0x48..0x48 + n].copy_from_slice(&data[..n]);
    r
}

/// Builds an environment-variable record (types 6/7/8/9).
///
/// On disk: the 32-byte header, the two length fields, **8 zero bytes** (the
/// in-memory name pointer slot), the name, the data, then 4-byte padding.
/// Neither string is NUL-terminated on disk.
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn env_var(spec: ObjectSpec, name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(spec.object_type, spec).expect("environment type");
    r.blob(name).blob(data);
    r.encode()
}

/// Builds an application-text record (type 65).
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn app_text(spec: ObjectSpec, text: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(65, spec).expect("app text");
    r.blob(text);
    r.encode()
}

/// Builds an event-comment record (type 92).
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn event_comment(spec: ObjectSpec, comment: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(92, spec).expect("event comment");
    r.blob(comment);
    r.encode()
}

/// Builds an `VBLEthernetFrame` record (type 71).
///
/// `header` is the fixed part from offset `0x20` to `0x36` (source/destination
/// MAC, ether type, channel, flags, …); pass zeros if unsure.
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn ethernet_frame(spec: ObjectSpec, fixed_fields: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(71, spec).expect("ethernet frame");
    r.set_bytes(0x20, fixed_fields).blob(payload);
    r.encode()
}

/// Builds a system-variable record (type 72): name plus data.
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn sys_variable(spec: ObjectSpec, name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(72, spec).expect("sys variable");
    r.blob(name).blob(data);
    r.encode()
}

/// Builds a global-marker record (type 96): comment, data, extra.
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn global_marker(spec: ObjectSpec, comment: &[u8], data: &[u8], extra: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(96, spec).expect("global marker");
    r.blob(comment).blob(data).blob(extra);
    r.encode()
}

/// Builds a trigger-condition record (type 128): two blobs.
///
/// # Panics
/// Panics only if the type id is not in the layout table, which cannot
/// happen for the type this function hard-codes.
#[must_use]
pub fn trigger_condition(spec: ObjectSpec, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut r = BlobRecord::new(128, spec).expect("trigger condition");
    r.blob(a).blob(b);
    r.encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padded_types_match_the_layout_table() {
        // The reader derives record length from `is_padded_object_type`, the
        // writer from the layout table; they must agree for every type.
        for t in 0u32..=200 {
            let from_layout = blob_layout(t).is_some_and(|l| l.padded);
            assert_eq!(
                crate::types::is_padded_object_type(t),
                from_layout,
                "type {t}: padding disagrees between the reader and the writer"
            );
        }
    }

    #[test]
    fn blob_count_matches_pointer_count() {
        for t in 0u32..=200 {
            if let Some(l) = blob_layout(t) {
                assert_eq!(l.lengths.len(), l.ptrs.len(), "type {t}");
            }
        }
    }
}
