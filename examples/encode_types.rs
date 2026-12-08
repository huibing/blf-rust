//! Encodes one record per variable-length object type, using the same
//! deterministic field pattern the DLL probe uses.
//!
//! Output format (one line per type): `<type> <hex>`
//!
//! The pattern is:
//!
//! * fixed part byte `i`: `(i * 7 + 3) & 0xFF`
//! * pointer slots: zero
//! * blob `j`, byte `k`: `(k * 11 + j * 5) & 0xFF`
//! * blob `j` length: `6 + j * 4`
//! * header fields: object type, header size 0x20, object size,
//!   timestamp `0x1122334455`, flags 0
//!
//! `tools/oracle/probe_types.py` builds the identical input for `binlog.dll`
//! and compares the two outputs byte for byte.

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::fmt::Write as _;

use blf::record::{ObjectSpec, blob_layout};
use blf::{BlobRecord, header_bytes};

const TIMESTAMP: u64 = 0x11_2233_4455;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect()
}

fn blob(j: usize) -> Vec<u8> {
    // Even lengths so `TEST_STRUCT`'s word-counted fields stay exact.
    let len = 6 + j * 4;
    (0..len).map(|k| ((k * 11 + j * 5) & 0xFF) as u8).collect()
}

fn main() {
    let mut types: Vec<u32> = (0u32..=200).collect();
    types.retain(|t| blob_layout(*t).is_some());
    for t in types {
        let layout = blob_layout(t).expect("layout");
        let n = layout.lengths.len();
        let blobs: Vec<Vec<u8>> = (0..n).map(blob).collect();

        let mut rec = BlobRecord::new(t, ObjectSpec::new(t, TIMESTAMP)).expect("builder");
        rec.set_bytes(0, &pattern(layout.fixed_len));
        // The reference implementation zeroes every pointer slot it writes.
        for p in layout.ptrs {
            if *p + 8 <= layout.fixed_len {
                rec.set_bytes(*p, &[0u8; 8]);
            }
        }
        for b in &blobs {
            rec.blob(b);
        }
        let bytes = rec.encode();

        // Sanity: mObjectSize excludes the trailing padding.
        let expect_size = layout.fixed_len + blobs.iter().map(Vec::len).sum::<usize>();
        let got_size = u32::from_le_bytes(bytes[8..12].try_into().unwrap()) as usize;
        assert_eq!(got_size, expect_size, "type {t} object size");
        let expect = header_bytes(ObjectSpec::new(t, TIMESTAMP), expect_size);
        assert_eq!(&bytes[..0x20], &expect, "type {t} header mismatch");

        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in &bytes {
            let _ = write!(hex, "{b:02x}");
        }
        println!("{t} {hex}");
    }
}
