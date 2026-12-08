//! Decodes the CAN messages of a BLF and prints one line per frame.
//!
//! ```text
//! cargo run --quiet --example can_frames -- file.blf
//! ```
//!
//! Output: `<index> <timestamp> <channel> <flags> <dlc> <id> <data-hex>`
//!
//! `tools/oracle/roundtrip_can.py` compares these lines with what `binlog.dll`
//! reports for the same file.

use std::env;
use std::fmt::Write as _;
use std::process::ExitCode;

use blf::{BlfFile, Decoded};

fn main() -> ExitCode {
    let Some(path) = env::args().nth(1) else {
        eprintln!("usage: can_frames <file.blf>");
        return ExitCode::from(2);
    };

    let mut f = match BlfFile::open(&path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut index = 0usize;
    loop {
        match f.next_object() {
            Ok(Some(obj)) => {
                if let Decoded::CanMessage(m) = match obj.decode() {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("decode failed at frame {index}: {e}");
                        return ExitCode::FAILURE;
                    }
                } {
                    let mut data = String::with_capacity(16);
                    for b in m.data {
                        let _ = write!(data, "{b:02x}");
                    }
                    println!(
                        "{index} {} {} {} {} {:#x} {}",
                        u64::from_le_bytes(obj.data[0x18..0x20].try_into().unwrap_or([0u8; 8])),
                        m.channel,
                        m.flags,
                        m.dlc,
                        m.id,
                        data
                    );
                    index += 1;
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("read failed after {index} frames: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}
