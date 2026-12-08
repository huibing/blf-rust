//! Writes a BLF containing `count` CAN messages with deterministic content.
//!
//! ```text
//! cargo run --quiet --example write_frames -- out.blf [count]
//! ```
//!
//! Frame `i` (0-based) is:
//!
//! ```text
//! timestamp = (i + 1) * 1000   (10 microsecond units, object flags = 0)
//! channel   = 1 + i % 2
//! flags     = i % 2
//! dlc       = 8
//! id        = 0x100 + i
//! data[k]   = (i * 7 + k * 13) & 0xFF
//! ```
//!
//! `tools/oracle/roundtrip_can.py` and `tests/roundtrip_can.rs` regenerate the
//! same sequence, so both can verify the file independently.

use std::env;
use std::process::ExitCode;

use blf::record::{ObjectSpec, can_message};
use blf::{BlfWriter, SystemTime, WriteOptions};

/// Number of frames written when the caller does not say otherwise.
pub const DEFAULT_COUNT: usize = 100;

/// Content of frame `i`, shared with the test harnesses.
#[must_use]
pub fn frame(i: usize) -> (u64, u16, u8, u8, u32, [u8; 8]) {
    let mut data = [0u8; 8];
    for (k, b) in data.iter_mut().enumerate() {
        *b = u8::try_from((i * 7 + k * 13) & 0xFF).unwrap_or(0);
    }
    (
        (i as u64 + 1) * 1000,
        1 + u16::try_from(i % 2).unwrap_or(0),
        u8::try_from(i % 2).unwrap_or(0),
        8,
        0x100 + u32::try_from(i).unwrap_or(0),
        data,
    )
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let path = args.next().unwrap_or_else(|| "roundtrip.blf".into());
    let count: usize = args
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_COUNT);

    let opts = WriteOptions {
        compression: 6,
        application_id: 2,
        application_major: 7,
        application_minor: 5,
        application_build: 158,
        measurement_start: SystemTime {
            year: 2026,
            month: 12,
            day_of_week: 2,
            day: 8,
            hour: 9,
            minute: 0,
            second: 0,
            milliseconds: 0,
        },
        ..WriteOptions::default()
    };

    let mut w = match BlfWriter::create(&path, opts) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("create failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    for i in 0..count {
        let (ts, channel, flags, dlc, id, data) = frame(i);
        if let Err(e) = w.write_record(&can_message(
            ObjectSpec::new(1, ts),
            channel,
            flags,
            dlc,
            id,
            &data,
        )) {
            eprintln!("write failed at frame {i}: {e}");
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = w.finish() {
        eprintln!("finish failed: {e}");
        return ExitCode::FAILURE;
    }
    println!("wrote {count} frames to {path}");
    ExitCode::SUCCESS
}
