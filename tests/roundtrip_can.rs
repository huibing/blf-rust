// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]

//! Round-trip of 100 CAN messages through this crate.
//!
//! The DLL half of the same test lives in `tools/oracle/roundtrip_can.py`; this
//! file covers the part that runs in CI without the proprietary library.

use std::io::Cursor;

use blf::record::{ObjectSpec, can_message};
use blf::{BlfFile, BlfWriter, Decoded, WriteOptions};

const COUNT: usize = 100;

/// Frame `i`, identical to `examples/write_frames.rs`.
fn frame(i: usize) -> (u64, u16, u8, u8, u32, [u8; 8]) {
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

fn write_file(level: u8) -> Vec<u8> {
    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: level,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    for i in 0..COUNT {
        let (ts, channel, flags, dlc, id, data) = frame(i);
        w.write_record(&can_message(
            ObjectSpec::new(1, ts),
            channel,
            flags,
            dlc,
            id,
            &data,
        ))
        .expect("write");
    }
    w.finish().expect("finish").into_inner()
}

fn check(bytes: Vec<u8>) {
    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let mut seen = 0usize;
    while let Some(obj) = f.next_object().expect("object") {
        let Decoded::CanMessage(m) = obj.decode().expect("decode") else {
            continue;
        };
        let (ts, channel, flags, dlc, id, data) = frame(seen);
        let raw_ts = u64::from_le_bytes(obj.data[0x18..0x20].try_into().unwrap());
        assert_eq!(raw_ts, ts, "frame {seen}: timestamp");
        assert_eq!(m.channel, channel, "frame {seen}: channel");
        assert_eq!(m.flags, flags, "frame {seen}: flags");
        assert_eq!(m.dlc, dlc, "frame {seen}: dlc");
        assert_eq!(m.id, id, "frame {seen}: id");
        assert_eq!(m.data, data, "frame {seen}: data");
        seen += 1;
    }
    assert_eq!(seen, COUNT, "frame count");
}

#[test]
fn hundred_can_frames_round_trip_stored() {
    check(write_file(0));
}

#[test]
fn hundred_can_frames_round_trip_compressed() {
    check(write_file(6));
}
