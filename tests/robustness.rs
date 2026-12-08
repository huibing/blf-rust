//! Robustness: malformed input must produce an `Error`, never a panic.
//!
//! The corpus is mutated deterministically (no external fuzz crate), covering
//! byte flips, truncation, oversized length fields and random garbage. Every
//! case runs inside `catch_unwind` so a panic fails the test instead of
//! aborting the run.

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::io::Cursor;
use std::panic;

use blf::BlfFile;

/// Small deterministic PRNG (xorshift64*), so the test needs no dependencies
/// and always explores the same corpus.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    [
        "canoe_test.blf",
        "dll_raw.blf",
        "dll_zlib.blf",
        "dll_indexed.blf",
        "dll_metadata.blf",
    ]
    .into_iter()
    .map(|name| {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name);
        (name, std::fs::read(path).expect("fixture"))
    })
    .collect()
}

/// Runs the full read pipeline over `data`, ignoring the outcome.
fn exercise(data: &[u8]) {
    let mut f = match BlfFile::new(Cursor::new(data.to_vec())) {
        Ok(f) => f,
        Err(_) => return,
    };
    let _ = f.statistics();
    let mut guard = 0u32;
    while let Ok(Some(obj)) = f.next_object() {
        let _ = obj.body();
        let _ = obj.position();
        guard += 1;
        if guard > 20_000 {
            break;
        }
    }
    let _ = f.read_metadata();
    let _ = f.seek_time(1_000_000);
    let _ = f.index_entries().map(|e| e.len());
    let _ = f.rewind();
}

#[test]
fn mutated_corpus_never_panics() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut cases = 0u32;

    for (name, original) in fixtures() {
        for round in 0..120u32 {
            let mut data = original.clone();
            match round % 4 {
                // Flip a handful of bytes anywhere.
                0 => {
                    for _ in 0..1 + rng.below(8) {
                        let i = rng.below(data.len());
                        data[i] ^= 1 << rng.below(8);
                    }
                }
                // Truncate at a random point.
                1 => {
                    let keep = rng.below(data.len());
                    data.truncate(keep);
                }
                // Corrupt a 32-bit word in the header or first container.
                2 => {
                    let at = rng.below(data.len().saturating_sub(4).max(1));
                    let v = rng.next() as u32;
                    data[at..at + 4].copy_from_slice(&v.to_le_bytes());
                }
                // Replace a run of bytes with a constant.
                _ => {
                    let at = rng.below(data.len());
                    let len = 1 + rng.below(16.min(data.len() - at));
                    let fill = rng.next() as u8;
                    data[at..at + len].fill(fill);
                }
            }
            let label = format!("{name} round {round}");
            let result = panic::catch_unwind(|| exercise(&data));
            assert!(result.is_ok(), "panicked on mutated input: {label}");
            cases += 1;
        }
    }
    assert!(cases > 0);
}

#[test]
fn random_garbage_never_panics() {
    let mut rng = Rng(0xDEAD_BEEF_CAFE_1234);
    for len in [0usize, 1, 4, 15, 16, 143, 144, 145, 4096] {
        for _ in 0..20 {
            let mut data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            // Half the cases start with a valid signature so the parser gets
            // past the first check.
            if len >= 4 && rng.next() & 1 == 0 {
                data[..4].copy_from_slice(b"LOGG");
            }
            let result = panic::catch_unwind(|| exercise(&data));
            assert!(result.is_ok(), "panicked on random input of length {len}");
        }
    }
}

#[test]
fn oversized_lengths_are_rejected() {
    // A record that claims 4 GiB must fail fast instead of being buffered.
    let mut data = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/dll_raw.blf"),
    )
    .expect("fixture");
    // First object inside the first container: header starts at 0x90 + 0x20.
    let obj = 0x90 + 0x20;
    data[obj + 8..obj + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mut f = BlfFile::new(Cursor::new(data)).expect("open");
    let err = f.next_object().unwrap_err();
    assert!(
        matches!(err, blf::Error::InvalidSize { field, .. } if field == "object_size"),
        "got {err}"
    );
}

#[test]
fn container_claiming_huge_payload_is_rejected() {
    let mut data = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/dll_raw.blf"),
    )
    .expect("fixture");
    // Container object_size at 0x90 + 8.
    data[0x98..0x9C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

    let mut f = BlfFile::new(Cursor::new(data)).expect("open");
    let err = f.next_object().unwrap_err();
    assert!(
        matches!(
            err,
            blf::Error::InvalidSize { .. } | blf::Error::Truncated { .. }
        ),
        "got {err}"
    );
}
