//! Writes a file whose metadata the reference DLL can enumerate.
//!
//! ```text
//! cargo run --quiet --example write_meta
//! ```

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]

use blf::record::can_message;
use blf::{BlfWriter, ObjectSpec, WriteOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut w = BlfWriter::create(
        "tools/oracle/rust_meta.blf",
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )?;
    // Metadata first: the reference implementation only enumerates the leading
    // application-text objects.
    w.write_metadata(7, b"hello metadata payload")?;
    w.write_metadata(3, &vec![0xA5u8; 3000])?;
    let spec = ObjectSpec::new(1, 1000);
    w.write_record(&can_message(
        spec,
        1,
        1,
        8,
        0x100,
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ))?;
    w.finish()?;
    println!("written");
    Ok(())
}
