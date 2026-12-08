//! Writes a small BLF with the same content the oracle probe writes, so the
//! result can be compared byte-for-byte against `binlog.dll` output.
//!
//! ```text
//! cargo run --quiet --example write_demo -- <out.blf> <level>
//! ```

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::env;

use blf::record::{ObjectSpec, can_message};
use blf::{BlfWriter, SystemTime, WriteOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let out = args
        .next()
        .unwrap_or_else(|| "tools/oracle/rust_w0.blf".into());
    let level: u8 = args.next().unwrap_or_else(|| "0".into()).parse()?;

    let opts = WriteOptions {
        compression: level,
        application_id: 2,
        application_major: 7,
        application_minor: 5,
        application_build: 158,
        measurement_start: SystemTime {
            year: 2026,
            month: 12,
            day_of_week: 1,
            day: 7,
            hour: 16,
            minute: 30,
            second: 0,
            milliseconds: 0,
        },
        ..WriteOptions::default()
    };

    let mut w = BlfWriter::create(&out, opts)?;
    for i in 0..4u64 {
        let spec = ObjectSpec::new(1, 1000 * (i + 1));
        let data: Vec<u8> = (0..8u8).map(|k| 0x10 * (i as u8) + k).collect();
        w.write_record(&can_message(spec, 1, 1, 8, 0x100 + i as u32, &data))?;
    }
    w.finish()?;
    println!("wrote {out} (level {level})");
    Ok(())
}
