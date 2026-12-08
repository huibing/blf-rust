//! Dumps every object of a BLF as one canonical line, for frame-by-frame
//! comparison against `binlog.dll`.
//!
//! ```text
//! cargo run --quiet --example frames -- tests/data/canoe_test.blf
//! ```
//!
//! Each line is
//!
//! ```text
//! <index> <type> <timestamp> <flags> <fixed-hex> <blob0-hex> <blob1-hex> ...
//! ```
//!
//! * `fixed-hex` is the fixed part of the record, with the pointer slots the
//!   reference implementation normalises zeroed out.
//! * the blob fields are the variable payloads (name/data/text/payload), in
//!   layout order.
//! * types without a blob layout are written verbatim, so `fixed-hex` is the
//!   whole record and there are no blobs.
//!
//! `tools/oracle/frames.py` builds the same lines from `binlog.dll` (which
//! returns the *in-memory* structure, pointers reconstructed) and
//! `tools/oracle/compare_frames.py` diffs the two.

use std::env;
use std::fmt::Write as _;
use std::process::ExitCode;

use blf::record::{LenWidth, blob_layout};
use blf::{BlfFile, object_timestamp};

fn main() -> ExitCode {
    let Some(path) = env::args().nth(1) else {
        eprintln!("usage: frames <file.blf>");
        return ExitCode::from(2);
    };

    let mut f = match BlfFile::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut index = 0u64;
    loop {
        match f.next_object() {
            Ok(Some(obj)) => {
                let h = &obj.header;
                let flags = if obj.data.len() >= 0x14 {
                    u32::from_le_bytes([
                        obj.data[0x10],
                        obj.data[0x11],
                        obj.data[0x12],
                        obj.data[0x13],
                    ])
                } else {
                    0
                };
                let ts = object_timestamp(obj.data).unwrap_or(0);
                let (fixed, blobs) = split(&obj);
                let mut line = format!("{index} {} {ts} {flags} {}", h.object_type, hex(&fixed));
                for b in blobs {
                    line.push(' ');
                    line.push_str(&hex(b));
                }
                println!("{line}");
                index += 1;
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("read failed after {index} objects: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

/// Splits a record into its fixed part and its variable blobs.
fn split<'a>(obj: &'a blf::Object<'a>) -> (Vec<u8>, Vec<&'a [u8]>) {
    let Some(layout) = blob_layout(obj.header.object_type) else {
        // Written verbatim: the whole record is the payload.
        return (obj.data.to_vec(), Vec::new());
    };

    let mut fixed = obj.data[..layout.fixed_len.min(obj.data.len())].to_vec();
    // The reference implementation reconstructs pointers here, so the on-disk
    // bytes are meaningless; both sides zero them.
    for p in layout.ptrs {
        if *p + 8 <= fixed.len() {
            fixed[*p..*p + 8].fill(0);
        }
    }

    let mut blobs = Vec::with_capacity(layout.lengths.len());
    let mut offset = layout.fixed_len;
    for (off, width) in layout.lengths {
        let stored = match width {
            LenWidth::U16 => {
                if off + 2 <= obj.data.len() {
                    u64::from(u16::from_le_bytes([obj.data[*off], obj.data[*off + 1]]))
                } else {
                    0
                }
            }
            LenWidth::U32 => {
                if off + 4 <= obj.data.len() {
                    u64::from(u32::from_le_bytes([
                        obj.data[*off],
                        obj.data[*off + 1],
                        obj.data[*off + 2],
                        obj.data[*off + 3],
                    ]))
                } else {
                    0
                }
            }
        };
        let len =
            usize::try_from(stored * u64::from(layout.len_scale.max(1))).unwrap_or(usize::MAX);
        let end = (offset + len).min(obj.data.len());
        blobs.push(&obj.data[offset.min(end)..end]);
        offset = end;
    }
    (fixed, blobs)
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
