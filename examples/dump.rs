//! Prints a stable summary of a BLF file, for differential testing against
//! `binlog.dll` (see `tools/oracle/compare.py`).
//!
//! ```text
//! cargo run --quiet --example dump -- tests/data/canoe_test.blf
//! ```

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::collections::BTreeMap;
use std::env;
use std::process::ExitCode;

use blf::BlfFile;

/// FNV-1a over `(object_type, object_size)` pairs, little endian.
fn fnv1a(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100_0000_01b3);
    }
    h
}

fn main() -> ExitCode {
    let path = env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: dump <file.blf>");
        std::process::exit(2);
    });

    let mut f = match BlfFile::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let h = *f.header();
    println!(
        "header app={}.{}.{} build={} format={} file_size={} uncompressed={} objects={} index={}",
        h.application_major,
        h.application_minor,
        h.application_id,
        h.application_build,
        h.format_version,
        h.file_size,
        h.uncompressed_size,
        h.object_count,
        h.index_offset
    );

    let mut hist: BTreeMap<u32, u64> = BTreeMap::new();
    let mut sizes = 0u64;
    let mut records = 0u64;
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut n = 0u64;

    loop {
        match f.next_object() {
            Ok(Some(obj)) => {
                *hist.entry(obj.header.object_type).or_default() += 1;
                sizes += u64::from(obj.header.object_size);
                records += obj.header.record_len() as u64;
                digest = fnv1a(digest, &obj.header.object_type.to_le_bytes());
                digest = fnv1a(digest, &obj.header.object_size.to_le_bytes());
                n += 1;
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("read failed after {n} objects: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    println!("objects={n} sizes={sizes} records={records} digest={digest:016x}");
    for (t, c) in hist {
        println!("hist {t}={c}");
    }
    ExitCode::SUCCESS
}
