// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]

//! Typed body decoding (`Object::decode`).

use std::io::Cursor;

use blf::body::{CanFdMessage64, ObjectBody};
use blf::record::{
    can_fd_message64, can_message, can_message2, env_var, ethernet_frame, event_comment,
};
use blf::{BlfFile, BlfWriter, Decoded, EnvValue, ObjectSpec, WriteOptions};

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .expect("fixture")
}

#[test]
fn decodes_can_messages_from_a_canoe_file() {
    let mut f = BlfFile::new(Cursor::new(fixture("canoe_test.blf"))).expect("open");
    let mut n = 0;
    while let Some(obj) = f.next_object().expect("object") {
        if let Decoded::CanMessage(m) = obj.decode().expect("decode") {
            assert_eq!(m.channel, 1);
            assert_eq!(m.flags, 0);
            assert_eq!(m.dlc, 8);
            assert_eq!(m.id, 0x100);
            // The first record carries "01234567" reversed, the next one does
            // not: the fixture alternates two payloads.
            assert!(
                m.data == *b"01234567" || m.data == *b"76543210",
                "unexpected payload {:02x?}",
                m.data
            );
            n += 1;
        }
    }
    assert_eq!(n, 1000, "the fixture has 1000 CAN messages");
}

#[test]
fn decodes_environment_variables() {
    let mut f = BlfFile::new(Cursor::new(fixture("canoe_test.blf"))).expect("open");
    let mut strings = 0;
    let mut ints = 0;
    while let Some(obj) = f.next_object().expect("object") {
        let t = obj.header.object_type;
        if let Decoded::EnvironmentVariable(ev) = obj.decode().expect("decode") {
            let name = ev.name_lossy();
            if t == 8 {
                assert!(name.starts_with("EnvString"), "name {name}");
                match ev.value(8) {
                    EnvValue::String(s) => assert_eq!(s.len(), 8),
                    other => panic!("expected a string, got {other:?}"),
                }
                strings += 1;
            } else if t == 6 {
                assert!(name.starts_with("EnvInt"), "name {name}");
                match ev.value(6) {
                    EnvValue::Int(v) => assert!((0..=1000).contains(&v), "value {v}"),
                    other => panic!("expected an int, got {other:?}"),
                }
                ints += 1;
            }
        }
    }
    assert_eq!(strings, 334);
    assert_eq!(ints, 334);
}

#[test]
fn round_trips_every_typed_encoder() {
    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 6,
            ..WriteOptions::default()
        },
    )
    .expect("writer");

    w.write_record(&can_message(
        ObjectSpec::new(1, 10),
        2,
        3,
        8,
        0x1AB,
        b"abcdefgh",
    ))
    .expect("can");
    w.write_record(&can_fd_message64(
        ObjectSpec::new(101, 20),
        1,
        15,
        0x18D_A5F0,
        5000,
        0x11,
        1,
        &[0xAA; 12],
    ))
    .expect("can fd");
    w.write_record(&env_var(
        ObjectSpec::new(6, 30),
        b"Counter",
        &7i32.to_le_bytes(),
    ))
    .expect("env int");
    w.write_record(&env_var(ObjectSpec::new(8, 40), b"Label", b"hello"))
        .expect("env string");
    w.write_record(&ethernet_frame(
        ObjectSpec::new(71, 50),
        &[0x11; 0x16],
        b"payload-bytes",
    ))
    .expect("ethernet");
    w.write_record(&event_comment(ObjectSpec::new(92, 60), b"note"))
        .expect("comment");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanMessage(m) => {
            assert_eq!((m.channel, m.flags, m.dlc, m.id), (2, 3, 8, 0x1AB));
            assert_eq!(&m.data, b"abcdefgh");
        }
        other => panic!("expected CAN message, got {other:?}"),
    }

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanFdMessage64(m) => {
            assert_eq!(m.channel, 1);
            assert_eq!(m.dlc, 15);
            assert_eq!(m.id, 0x18D_A5F0);
            assert_eq!(m.frame_length, 5000);
            assert_eq!(m.flags, 0x11);
            assert_eq!(m.dir, 1);
            assert_eq!(m.valid_data_bytes, 12);
            assert_eq!(m.payload(), &[0xAA; 12]);
        }
        other => panic!("expected CAN FD message, got {other:?}"),
    }

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::EnvironmentVariable(ev) => {
            assert_eq!(ev.name_lossy(), "Counter");
            assert_eq!(ev.value(6), EnvValue::Int(7));
        }
        other => panic!("expected environment variable, got {other:?}"),
    }

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::EnvironmentVariable(ev) => {
            assert_eq!(ev.name_lossy(), "Label");
            assert_eq!(ev.value(8), EnvValue::String("hello".into()));
        }
        other => panic!("expected environment variable, got {other:?}"),
    }

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::EthernetFrame(e) => {
            assert_eq!(e.source_address, [0x11; 6]);
            assert_eq!(e.payload, b"payload-bytes");
        }
        other => panic!("expected ethernet frame, got {other:?}"),
    }

    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::EventComment(c) => assert_eq!(c.text_lossy(), "note"),
        other => panic!("expected event comment, got {other:?}"),
    }
}

#[test]
fn unknown_types_decode_to_raw() {
    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    // Type 11 (LIN message) has no typed decoder in this crate.
    let mut rec = vec![0u8; 40];
    rec[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(11, 1), 40));
    w.write_record(&rec).expect("write");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let obj = f.next_object().expect("o").expect("some");
    assert!(obj.decode().expect("decode").is_raw());
}

#[test]
fn truncated_body_is_an_error_not_a_panic() {
    // A type-1 record that claims 48 bytes but only carries 40 must fail.
    let mut rec = vec![0u8; 40];
    rec[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(1, 1), 40));
    let err = blf::body::decode(
        &blf::ObjectHeader {
            signature: blf::OBJECT_SIGNATURE,
            header_size: 0x20,
            header_version: 1,
            object_size: 40,
            object_type: 1,
        },
        &rec,
    )
    .unwrap_err();
    assert!(matches!(err, blf::Error::Truncated { .. }), "got {err}");
}

#[test]
fn can_fd_record_is_the_full_structure() {
    let rec = can_fd_message64(ObjectSpec::new(101, 1), 1, 8, 0x123, 1000, 0, 0, &[1, 2, 3]);
    assert_eq!(rec.len(), 0x90, "the record is the whole 144-byte struct");
    assert_eq!(u32::from_le_bytes(rec[8..12].try_into().unwrap()), 0x90);
    let m = CanFdMessage64::decode(&rec).expect("decode");
    assert_eq!(m.valid_data_bytes, 3);
    assert_eq!(m.payload(), &[1, 2, 3]);
    assert_eq!(
        m.ext,
        Some(blf::CanFdExtFrameData {
            btr_ext_arb: 0,
            btr_ext_data: 0
        })
    );
}

#[test]
fn header2_exposes_the_original_timestamp() {
    let mut spec = ObjectSpec::new(1, 0x1122_3344);
    spec.header_size = 0x28; // VBLObjectHeader2
    let total = 0x28 + 16;
    let mut rec = vec![0u8; total];
    rec[..0x20].copy_from_slice(&blf::header_bytes(spec, total));
    rec[0x20..0x28].copy_from_slice(&0x5566_7788u64.to_le_bytes());

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    // write_record expects the type-specific body after the 32-byte header, so
    // pass the record through the raw path.
    w.write_record(&rec).expect("write");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let obj = f.next_object().expect("o").expect("some");
    assert_eq!(obj.original_timestamp(), Some(0x5566_7788));
}

#[test]
fn decodes_can_message2() {
    // Type 86 is what current CANoe versions write; the payload fields are the
    // same as type 1 plus frame timing.
    let rec = can_message2(
        ObjectSpec::new(86, 4242),
        3,
        1,
        6,
        0x18D_A5F0,
        b"ABCDEF",
        2000,
        111,
    );
    assert_eq!(rec.len(), 56);

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 6,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    w.write_record(&rec).expect("write");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanMessage2(m) => {
            assert_eq!(m.channel, 3);
            assert_eq!(m.flags, 1);
            assert_eq!(m.dlc, 6);
            assert_eq!(m.id, 0x18D_A5F0);
            assert_eq!(&m.data[..6], b"ABCDEF");
            assert_eq!(m.frame_length, 2000);
            assert_eq!(m.bit_count, 111);
        }
        other => panic!("expected CAN message 2, got {other:?}"),
    }
}

#[test]
fn decodes_can_driver_statistic_and_error() {
    // Both are fixed-size records with no variable part.
    let mut stat = vec![0u8; 60];
    stat[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(4, 1), 60));
    stat[0x20..0x22].copy_from_slice(&2u16.to_le_bytes()); // channel
    stat[0x22..0x24].copy_from_slice(&420u16.to_le_bytes()); // bus load
    stat[0x24..0x28].copy_from_slice(&11u32.to_le_bytes());
    stat[0x28..0x2c].copy_from_slice(&22u32.to_le_bytes());
    stat[0x2c..0x30].copy_from_slice(&33u32.to_le_bytes());
    stat[0x30..0x34].copy_from_slice(&44u32.to_le_bytes());
    stat[0x34..0x38].copy_from_slice(&55u32.to_le_bytes());
    stat[0x38..0x3c].copy_from_slice(&66u32.to_le_bytes());

    let mut err = vec![0u8; 40];
    err[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(31, 2), 40));
    err[0x20..0x22].copy_from_slice(&1u16.to_le_bytes());
    err[0x22] = 7;
    err[0x23] = 9;
    err[0x24..0x28].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    w.write_record(&stat).expect("stat");
    w.write_record(&err).expect("err");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanDriverStatistic(s) => {
            assert_eq!((s.channel, s.bus_load), (2, 420));
            assert_eq!(s.standard_data_frames, 11);
            assert_eq!(s.extended_data_frames, 22);
            assert_eq!(s.standard_remote_frames, 33);
            assert_eq!(s.extended_remote_frames, 44);
            assert_eq!(s.error_frames, 55);
            assert_eq!(s.overload_frames, 66);
        }
        other => panic!("expected CAN driver statistic, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanDriverError(e) => {
            assert_eq!((e.channel, e.tx_errors, e.rx_errors), (1, 7, 9));
            assert_eq!(e.error_code, 0xDEAD_BEEF);
        }
        other => panic!("expected CAN driver error, got {other:?}"),
    }
}
