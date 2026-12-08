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
    // Type 22 (MOST spy) has no typed decoder in this crate.
    let mut rec = vec![0u8; 40];
    rec[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(22, 1), 40));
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

#[test]
fn decodes_the_remaining_can_family() {
    // Overload frame (3), hardware sync (44), error frame ext (73), driver error
    // ext (74) and CAN FD error (104) all use explicit field offsets.
    let mut overload = vec![0u8; 36];
    overload[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(3, 1), 36));
    overload[0x20..0x22].copy_from_slice(&5u16.to_le_bytes());

    let mut sync = vec![0u8; 36];
    sync[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(44, 2), 36));
    sync[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
    sync[0x22] = 0xA5;

    let mut err = vec![0u8; 64];
    err[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(73, 3), 64));
    err[0x20..0x22].copy_from_slice(&1u16.to_le_bytes());
    err[0x22..0x24].copy_from_slice(&33u16.to_le_bytes());
    err[0x24..0x28].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    err[0x28] = 0xEE; // ecc
    err[0x29] = 7; // position
    err[0x2a] = 8; // dlc
    err[0x2c..0x30].copy_from_slice(&9000u32.to_le_bytes());
    err[0x30..0x34].copy_from_slice(&0x123u32.to_le_bytes());
    err[0x38..0x40].copy_from_slice(b"ERRORFRA");

    let mut derr = vec![0u8; 64];
    derr[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(74, 4), 64));
    derr[0x20..0x22].copy_from_slice(&3u16.to_le_bytes());
    derr[0x22] = 4;
    derr[0x23] = 6;
    derr[0x24..0x28].copy_from_slice(&0xCAFEu32.to_le_bytes());
    derr[0x2c] = 9; // state

    let mut fd = vec![0u8; 148];
    fd[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(104, 5), 148));
    fd[0x20] = 1; // channel
    fd[0x21] = 15; // dlc
    fd[0x22] = 12; // valid data bytes
    fd[0x23] = 0x55; // ecc
    fd[0x2c..0x30].copy_from_slice(&0x18D_A5F0u32.to_le_bytes());
    fd[0x4c..0x4c + 12].copy_from_slice(&[0xAB; 12]);

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    for rec in [&overload, &sync, &err, &derr, &fd] {
        w.write_record(rec).expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanOverloadFrame(m) => assert_eq!(m.channel, 5),
        other => panic!("expected overload frame, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanDriverHwSync(m) => {
            assert_eq!(m.channel, 2);
            assert_eq!(m.flags, 0xA5);
        }
        other => panic!("expected hardware sync, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanErrorFrameExt(m) => {
            assert_eq!((m.channel, m.length), (1, 33));
            assert_eq!(m.flags, 0x1122_3344);
            assert_eq!((m.ecc, m.position, m.dlc), (0xEE, 7, 8));
            assert_eq!(m.frame_length_ns, 9000);
            assert_eq!(m.id, 0x123);
            assert_eq!(&m.data, b"ERRORFRA");
        }
        other => panic!("expected error frame ext, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanDriverErrorExt(m) => {
            assert_eq!((m.channel, m.tx_errors, m.rx_errors), (3, 4, 6));
            assert_eq!(m.error_code, 0xCAFE);
            assert_eq!(m.state, 9);
        }
        other => panic!("expected driver error ext, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::CanFdErrorFrame64(m) => {
            assert_eq!((m.channel, m.dlc, m.valid_data_bytes), (1, 15, 12));
            assert_eq!(m.ecc, 0x55);
            assert_eq!(m.id, 0x18D_A5F0);
            assert_eq!(m.payload(), &[0xAB; 12]);
        }
        other => panic!("expected CAN FD error frame, got {other:?}"),
    }
}

#[test]
fn decodes_lin_message() {
    let mut rec = vec![0u8; 52];
    rec[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(11, 7), 52));
    rec[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
    rec[0x22] = 0x15; // id
    rec[0x23] = 8; // dlc
    rec[0x24..0x2c].copy_from_slice(b"LIN12345");
    rec[0x30..0x32].copy_from_slice(&0xBEEFu16.to_le_bytes());
    rec[0x32] = 1; // dir

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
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
        Decoded::Lin(blf::Lin::Message(m)) => {
            assert_eq!(m.channel, 2);
            assert_eq!(m.id, 0x15);
            assert_eq!(m.dlc, 8);
            assert_eq!(&m.data, b"LIN12345");
            assert_eq!(m.crc, 0xBEEF);
            assert_eq!(m.dir, 1);
        }
        other => panic!("expected LIN message, got {other:?}"),
    }
}

#[test]
fn decodes_ethernet_and_wlan_frames() {
    // Type 120: fixed part 0x40, payload follows.
    let payload = b"ETHERNET-PAYLOAD-0123";
    let mut ex = vec![0u8; 0x40 + payload.len()];
    let ex_len = ex.len();
    ex[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(120, 8), ex_len));
    ex[0x20..0x22].copy_from_slice(&0x1Eu16.to_le_bytes()); // struct length
    ex[0x24..0x26].copy_from_slice(&3u16.to_le_bytes()); // channel
    ex[0x26..0x28].copy_from_slice(&9u16.to_le_bytes()); // hardware channel
    ex[0x34..0x36].copy_from_slice(&1u16.to_le_bytes()); // dir
    ex[0x36..0x38].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    ex[0x40..].copy_from_slice(payload);

    // Type 93: fixed part 0x30, length at 0x2a.
    let wlan_payload = b"WLAN-FRAME-BYTES";
    let mut wlan = vec![0u8; 0x30 + wlan_payload.len()];
    let wlan_len = wlan.len();
    wlan[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(93, 9), wlan_len));
    wlan[0x20..0x22].copy_from_slice(&4u16.to_le_bytes());
    wlan[0x26..0x28].copy_from_slice(&(-42i16).to_le_bytes());
    wlan[0x2a..0x2c].copy_from_slice(&(wlan_payload.len() as u16).to_le_bytes());
    wlan[0x30..].copy_from_slice(wlan_payload);

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    w.write_record(&ex).expect("ex");
    w.write_record(&wlan).expect("wlan");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::Ethernet(blf::Ethernet::FrameEx(m)) => {
            assert_eq!(m.channel, 3);
            assert_eq!(m.hardware_channel, 9);
            assert_eq!(m.dir, 1);
            assert_eq!(m.frame_length as usize, payload.len());
            assert_eq!(m.frame, payload);
        }
        other => panic!("expected Ethernet frame ex, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::Ethernet(blf::Ethernet::WlanFrame(m)) => {
            assert_eq!(m.channel, 4);
            assert_eq!(m.signal_strength, -42);
            assert_eq!(m.frame, wlan_payload);
        }
        other => panic!("expected WLAN frame, got {other:?}"),
    }
}

#[test]
fn decodes_flexray_frames() {
    // Type 41 (V6 frame): 64-byte payload, length from mLength.
    let mut msg = vec![0u8; 0x40 + 64];
    let msg_len = msg.len();
    msg[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(41, 10), msg_len));
    msg[0x20..0x22].copy_from_slice(&1u16.to_le_bytes()); // channel
    msg[0x22] = 1; // dir
    msg[0x24..0x28].copy_from_slice(&0x1234_5678u32.to_le_bytes()); // fpga tick
    msg[0x34..0x36].copy_from_slice(&0x2Au16.to_le_bytes()); // frame id
    msg[0x3a] = 16; // length
    msg[0x3b] = 7; // cycle
    msg[0x40..0x50].copy_from_slice(&[0x5A; 16]);

    // Type 29 (data frame): 12-byte payload, length from mLen.
    let mut data = vec![0u8; 0x38];
    data[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(29, 11), 0x38));
    data[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
    data[0x22] = 3; // mux
    data[0x23] = 4; // len
    data[0x24..0x26].copy_from_slice(&0x11u16.to_le_bytes()); // message id
    data[0x2c..0x30].copy_from_slice(b"FRD1");

    // Type 50 (receive message): payload length from mDataCount.
    let mut rx = vec![0u8; 0x4c + 254];
    let rx_len = rx.len();
    rx[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(50, 12), rx_len));
    rx[0x20..0x22].copy_from_slice(&1u16.to_le_bytes());
    rx[0x30..0x32].copy_from_slice(&0x99u16.to_le_bytes()); // frame id
    rx[0x38..0x3a].copy_from_slice(&6u16.to_le_bytes()); // data count
    rx[0x3a] = 12; // cycle
    rx[0x4c..0x52].copy_from_slice(b"FRDATA");

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    for rec in [&msg, &data, &rx] {
        w.write_record(rec).expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::FlexRay(blf::FlexRay::Message(m)) => {
            assert_eq!(m.channel, 1);
            assert_eq!(m.dir, 1);
            assert_eq!(m.fpga_tick, 0x1234_5678);
            assert_eq!(m.frame_id, 0x2A);
            assert_eq!(m.length, 16);
            assert_eq!(m.cycle, 7);
            assert_eq!(m.data, vec![0x5A; 16]);
        }
        other => panic!("expected FlexRay message, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::FlexRay(blf::FlexRay::Data(m)) => {
            assert_eq!(m.channel, 2);
            assert_eq!(m.mux, 3);
            assert_eq!(m.len, 4);
            assert_eq!(m.message_id, 0x11);
            assert_eq!(m.data, b"FRD1");
        }
        other => panic!("expected FlexRay data, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::FlexRay(blf::FlexRay::ReceiveMsg(m)) => {
            assert_eq!(m.frame_id, 0x99);
            assert_eq!(m.data_count, 6);
            assert_eq!(m.cycle, 12);
            assert_eq!(m.data, b"FRDATA");
        }
        other => panic!("expected FlexRay receive message, got {other:?}"),
    }
}

#[test]
fn decodes_a429_and_j1708() {
    // Type 113: the four word bytes come first, then the timing fields.
    let mut a429 = vec![0u8; 0x54];
    a429[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(113, 20), 0x54));
    a429[0x20..0x24].copy_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    a429[0x24..0x26].copy_from_slice(&1u16.to_le_bytes());
    a429[0x26] = 1; // dir
    a429[0x28..0x2c].copy_from_slice(&100_000u32.to_le_bytes()); // bitrate
    a429[0x38..0x40].copy_from_slice(&500u64.to_le_bytes()); // frame gap
    a429[0x50..0x54].copy_from_slice(&32u32.to_le_bytes()); // last bit length

    // Type 55: payload length from mSize, data starts at 0x27.
    let mut j1708 = vec![0u8; 0x27 + 255];
    let j_len = j1708.len();
    j1708[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(55, 21), j_len));
    j1708[0x20..0x22].copy_from_slice(&2u16.to_le_bytes());
    j1708[0x22] = 1;
    j1708[0x24..0x26].copy_from_slice(&0u16.to_le_bytes());
    j1708[0x26] = 5; // size
    j1708[0x27..0x2c].copy_from_slice(b"J1708");

    // Type 126: data-loss end, u64 field realigned to 0x28.
    let mut lost = vec![0u8; 0x34];
    lost[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(126, 22), 0x34));
    lost[0x20..0x24].copy_from_slice(&7u32.to_le_bytes());
    lost[0x28..0x30].copy_from_slice(&1234u64.to_le_bytes());
    lost[0x30..0x34].copy_from_slice(&42u32.to_le_bytes());

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    for rec in [&a429, &j1708, &lost] {
        w.write_record(rec).expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::A429(blf::A429::Message(m)) => {
            assert_eq!(m.a429_data, [0x12, 0x34, 0x56, 0x78]);
            assert_eq!(m.channel, 1);
            assert_eq!(m.dir, 1);
            assert_eq!(m.bitrate, 100_000);
            assert_eq!(m.frame_gap, 500);
            assert_eq!(m.bit_len_of_last_bit, 32);
        }
        other => panic!("expected A429 message, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::J1708(m) => {
            assert_eq!(m.channel, 2);
            assert_eq!(m.size, 5);
            assert_eq!(m.data, b"J1708");
        }
        other => panic!("expected J1708 message, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::System(blf::SystemEvent::DataLostEnd(m)) => {
            assert_eq!(m.queue_identifier, 7);
            assert_eq!(m.first_object_lost_timestamp, 1234);
            assert_eq!(m.number_of_lost_events, 42);
        }
        other => panic!("expected data lost end, got {other:?}"),
    }
}

/// Appends the padding the format expects for a padded object type: the record
/// is `object_size` bytes followed by `object_size & 3` filler bytes.
fn pad_record(mut rec: Vec<u8>) -> Vec<u8> {
    let n = rec.len() & 3;
    rec.extend_from_slice(&vec![0u8; n]);
    rec
}

#[test]
fn decodes_serial_marker_and_trigger_condition() {
    // Type 90: two length-prefixed blobs, data then per-byte timestamps.
    let payload = b"\x01\x02\x03";
    let stamps = [0u8; 24];
    let mut serial = vec![0u8; 0x40 + payload.len() + stamps.len()];
    let serial_len = serial.len();
    serial[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(90, 30), serial_len));
    serial[0x24..0x28].copy_from_slice(&3u32.to_le_bytes()); // port
    serial[0x28..0x2c].copy_from_slice(&115_200u32.to_le_bytes()); // baudrate
    serial[0x30..0x34].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    serial[0x34..0x38].copy_from_slice(&(stamps.len() as u32).to_le_bytes());
    serial[0x40..0x43].copy_from_slice(payload);
    serial[0x43..0x43 + stamps.len()].copy_from_slice(&stamps);

    // Type 96: three length-prefixed strings.
    let group = b"Group";
    let name = b"Marker";
    let desc = b"Description";
    let mut marker = vec![0u8; 0x48 + group.len() + name.len() + desc.len()];
    let marker_len = marker.len();
    marker[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(96, 31), marker_len));
    marker[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // commented event type
    marker[0x24..0x28].copy_from_slice(&0x00FF_0000u32.to_le_bytes()); // foreground
    marker[0x2c] = 1; // relocatable
    marker[0x30..0x34].copy_from_slice(&(group.len() as u32).to_le_bytes());
    marker[0x34..0x38].copy_from_slice(&(name.len() as u32).to_le_bytes());
    marker[0x38..0x3c].copy_from_slice(&(desc.len() as u32).to_le_bytes());
    let mut at = 0x48;
    for part in [group.as_slice(), name.as_slice(), desc.as_slice()] {
        marker[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }

    // Type 128: a name and a condition expression.
    let block = b"Block";
    let cond = b"speed > 100";
    let mut trigger = vec![0u8; 0x2c + block.len() + cond.len()];
    let trigger_len = trigger.len();
    trigger[..0x20].copy_from_slice(&blf::header_bytes(ObjectSpec::new(128, 32), trigger_len));
    trigger[0x20..0x24].copy_from_slice(&2u32.to_le_bytes()); // state
    trigger[0x24..0x28].copy_from_slice(&(block.len() as u32).to_le_bytes());
    trigger[0x28..0x2c].copy_from_slice(&(cond.len() as u32).to_le_bytes());
    trigger[0x2c..0x2c + block.len()].copy_from_slice(block);
    trigger[0x2c + block.len()..].copy_from_slice(cond);

    let mut w = BlfWriter::new(
        Cursor::new(Vec::new()),
        WriteOptions {
            compression: 0,
            ..WriteOptions::default()
        },
    )
    .expect("writer");
    for rec in [pad_record(serial), pad_record(marker), pad_record(trigger)] {
        w.write_record(&rec).expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::Serial(m) => {
            assert_eq!(m.port, 3);
            assert_eq!(m.baudrate, 115_200);
            assert_eq!(m.data, payload);
            assert_eq!(m.timestamps.len(), 24);
        }
        other => panic!("expected serial event, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::GlobalMarker(m) => {
            assert_eq!(m.commented_event_type, 1);
            assert_eq!(m.foreground_color, 0x00FF_0000);
            assert_eq!(m.is_relocatable, 1);
            assert_eq!(m.group_name, group);
            assert_eq!(m.marker_name, name);
            assert_eq!(m.description, desc);
        }
        other => panic!("expected global marker, got {other:?}"),
    }
    match f
        .next_object()
        .expect("o")
        .expect("some")
        .decode()
        .expect("d")
    {
        Decoded::System(blf::SystemEvent::TriggerCondition(m)) => {
            assert_eq!(m.state, 2);
            assert_eq!(m.block_name, block);
            assert_eq!(m.condition, cond);
        }
        other => panic!("expected trigger condition, got {other:?}"),
    }
}
