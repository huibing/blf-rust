//! Writer tests: byte compatibility with `binlog.dll` output and round-trips.

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::io::Cursor;

use blf::record::{ObjectSpec, app_text, can_message, env_var, event_comment};
use blf::{BlfFile, BlfWriter, SystemTime, WriteOptions};

fn opts(level: u8) -> WriteOptions {
    WriteOptions {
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
    }
}

/// Writes the same four CAN messages the oracle probe writes.
fn write_four_can(level: u8) -> Vec<u8> {
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts(level)).expect("writer");
    for i in 0..4u64 {
        let spec = ObjectSpec::new(1, 1000 * (i + 1));
        let data: Vec<u8> = (0..8u8).map(|k| 0x10 * (i as u8) + k).collect();
        w.write_record(&can_message(spec, 1, 1, 8, 0x100 + i as u32, &data))
            .expect("write");
    }
    w.finish().expect("finish").into_inner()
}

/// Zeroes the two regions `binlog.dll` fills with uninitialised stack bytes so
/// its output can be compared with a deterministic writer:
///
/// * container header `+0x1C` (4 bytes per container),
/// * index object `+0x20..0x30` (16 bytes).
fn mask_uninitialised(d: &[u8]) -> Vec<u8> {
    let mut b = d.to_vec();
    let mut o = 0x90usize;
    while o + 32 <= b.len() {
        let sig = u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let osz = u32::from_le_bytes(b[o + 8..o + 12].try_into().unwrap()) as usize;
        let ot = u32::from_le_bytes(b[o + 12..o + 16].try_into().unwrap());
        if sig != 0x4A42_4F4C || ot != 10 || osz < 0x20 {
            break;
        }
        b[o + 0x1C..o + 0x20].fill(0);
        let end = (o + osz).min(b.len());
        let mut p = o + 0x20;
        while p + 16 <= end {
            let s2 = u32::from_le_bytes(b[p..p + 4].try_into().unwrap());
            let o2 = u32::from_le_bytes(b[p + 8..p + 12].try_into().unwrap()) as usize;
            let t2 = u32::from_le_bytes(b[p + 12..p + 16].try_into().unwrap());
            if s2 != 0x4A42_4F4C || o2 < 16 {
                break;
            }
            if t2 == 0x73 && p + 0x30 <= b.len() {
                b[p + 0x20..p + 0x30].fill(0);
            }
            p += o2;
        }
        o += osz + ((osz - 0x20) & 3);
    }
    b
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/data")
            .join(name),
    )
    .expect("fixture")
}

#[test]
fn stored_containers_are_byte_identical_to_the_dll() {
    // tests/data/dll_raw.blf was written by binlog.dll with level 0 and the
    // same four messages.
    let ours = write_four_can(0);
    let theirs = fixture("dll_raw.blf");
    assert_eq!(ours.len(), theirs.len(), "file size must match");
    assert_eq!(
        mask_uninitialised(&ours),
        mask_uninitialised(&theirs),
        "level 0 output must be byte identical (modulo the DLL's uninitialised bytes)"
    );
}

#[test]
fn compressed_output_round_trips_through_our_reader() {
    let bytes = write_four_can(6);
    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    assert_eq!(f.header().compression_level, 6);
    assert_eq!(f.header().object_count, 4);
    assert!(f.header().index_offset > 0);

    let mut n = 0;
    while let Some(o) = f.next_object().expect("object") {
        if o.header.object_type == 1 {
            assert_eq!(o.header.object_size, 48);
            n += 1;
        }
    }
    assert_eq!(n, 4);
}

#[test]
fn header_fields_round_trip() {
    let bytes = write_four_can(0);
    let f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let h = f.header();
    assert_eq!(h.header_size, 144);
    assert_eq!(h.format_version, blf::types::FORMAT_VERSION_BINLOG_DLL);
    assert_eq!(h.application_id, 2);
    assert_eq!(h.application_major, 7);
    assert_eq!(h.application_minor, 5);
    assert_eq!(h.application_build, 158);
    assert_eq!(h.compression_level, 0);
    assert_eq!(h.measurement_start_time.day, 7);
    assert_eq!(h.object_count, 4);
    assert!(h.index_offset > 0, "index container must be recorded");
}

#[test]
fn records_straddling_a_container_boundary_are_read_back() {
    // A small capacity forces the writer to split records across containers.
    let mut o = opts(0);
    o.container_capacity = 100; // 48-byte records: split mid-record
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), o).expect("writer");
    for i in 0..20u64 {
        let spec = ObjectSpec::new(1, 1000 * (i + 1));
        let data: Vec<u8> = (0..8u8).map(|k| k.wrapping_add(i as u8)).collect();
        w.write_record(&can_message(spec, 1, 1, 8, 0x100 + i as u32, &data))
            .expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let mut ids = Vec::new();
    while let Some(obj) = f.next_object().expect("object") {
        if obj.header.object_type == 1 {
            let id = u32::from_le_bytes(obj.body()[20..24].try_into().unwrap());
            ids.push(id);
        }
    }
    assert_eq!(ids.len(), 20);
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(*id, 0x100 + i as u32);
    }
}

#[test]
fn environment_variable_layout() {
    let spec = ObjectSpec::new(8, 42);
    let rec = env_var(spec, b"EnvString", b"76543210");
    // 48 fixed + 9 + 8 = 65, pad (9+8)&3 = 1 -> 66
    assert_eq!(rec.len(), 66);
    assert_eq!(&rec[0..4], b"LOBJ");
    assert_eq!(u16::from_le_bytes([rec[4], rec[5]]), 32);
    assert_eq!(u32::from_le_bytes(rec[8..12].try_into().unwrap()), 65);
    assert_eq!(u32::from_le_bytes(rec[12..16].try_into().unwrap()), 8);
    assert_eq!(u32::from_le_bytes(rec[0x20..0x24].try_into().unwrap()), 9);
    assert_eq!(u32::from_le_bytes(rec[0x24..0x28].try_into().unwrap()), 8);
    assert_eq!(&rec[0x28..0x30], &[0u8; 8], "pointer slot is zeroed");
    assert_eq!(&rec[0x30..0x39], b"EnvString");
    assert_eq!(&rec[0x39..0x41], b"76543210");
    assert_eq!(&rec[0x41..], &[0u8; 1], "padding");
}

#[test]
fn application_text_layout() {
    let spec = ObjectSpec::new(65, 7);
    let rec = app_text(spec, b"hello");
    // 48 fixed + 5 = 53, pad 5&3 = 1 -> 54
    assert_eq!(rec.len(), 54);
    assert_eq!(u32::from_le_bytes(rec[8..12].try_into().unwrap()), 53);
    assert_eq!(u32::from_le_bytes(rec[0x28..0x2c].try_into().unwrap()), 5);
    assert_eq!(
        &rec[0x2c..0x30],
        &[0u8; 4],
        "padding up to the pointer slot"
    );
    assert_eq!(&rec[0x30..0x35], b"hello");
    assert_eq!(&rec[0x35..], &[0u8; 1], "padding");
}

#[test]
fn event_comment_layout() {
    let spec = ObjectSpec::new(92, 9);
    let rec = event_comment(spec, b"abc");
    assert_eq!(rec.len(), 0x30 + 3 + 3); // 51 -> padded to 54
    assert_eq!(u32::from_le_bytes(rec[0x24..0x28].try_into().unwrap()), 3);
    assert_eq!(&rec[0x28..0x30], &[0u8; 8], "pointer slot is zeroed");
    assert_eq!(&rec[0x30..0x33], b"abc");
    assert_eq!(&rec[0x33..], &[0u8; 3], "padding");
}

#[test]
fn env_var_record_reads_back() {
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts(6)).expect("writer");
    w.write_record(&env_var(ObjectSpec::new(8, 100), b"VarName", b"payload"))
        .expect("write");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let obj = f.next_object().expect("object").expect("one object");
    assert_eq!(obj.header.object_type, 8);
    let name_len = u32::from_le_bytes(obj.data[0x20..0x24].try_into().unwrap()) as usize;
    let data_len = u32::from_le_bytes(obj.data[0x24..0x28].try_into().unwrap()) as usize;
    assert_eq!(&obj.data[0x30..0x30 + name_len], b"VarName");
    assert_eq!(
        &obj.data[0x30 + name_len..0x30 + name_len + data_len],
        b"payload"
    );
}

#[test]
fn rejects_bad_compression_level() {
    let mut o = opts(0);
    o.compression = 10;
    let err = BlfWriter::new(Cursor::new(Vec::new()), o).unwrap_err();
    assert!(matches!(err, blf::Error::InvalidSize { .. }), "got {err}");
}

// ------------------------------------------------- every variable-length type

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect()
}

fn blob(j: usize) -> Vec<u8> {
    // Even lengths so TEST_STRUCT's word-counted fields stay exact.
    let len = 6 + j * 4;
    (0..len).map(|k| ((k * 11 + j * 5) & 0xFF) as u8).collect()
}

/// Builds the same record `tools/oracle/probe_types.py` feeds to `binlog.dll`.
fn encoded(t: u32) -> Vec<u8> {
    let layout = blf::blob_layout(t).expect("variable-length type");
    let blobs: Vec<Vec<u8>> = (0..layout.lengths.len()).map(blob).collect();
    let mut rec =
        blf::BlobRecord::new(t, blf::ObjectSpec::new(t, 0x11_2233_4455)).expect("builder");
    rec.set_bytes(0, &pattern(layout.fixed_len));
    for p in layout.ptrs {
        if *p + 8 <= layout.fixed_len {
            rec.set_bytes(*p, &[0u8; 8]);
        }
    }
    // The DLL writes whatever client index / object version the caller set.
    rec.set_bytes(0x14, &[0u8; 4]);
    for b in &blobs {
        rec.blob(b);
    }
    rec.encode()
}

#[test]
fn every_variable_length_type_matches_the_dll() {
    // Golden records produced by binlog.dll through
    // `tools/oracle/probe_types.py`, which reports 34/34 byte-identical.
    let cases: [(u32, &str); 5] = [
        (
            6,
            "4c4f424a20000100400000000600000000000000000000005544332211000000060000000a0000000000000000000000000b16212c3705101b26313c47525d68",
        ),
        (
            71,
            "4c4f424a20000100460000004700000000000000000000005544332211000000e3eaf1f8ff060d141b222930373e454c535a61686f7606000000000000000000000b16212c370000",
        ),
        (
            118,
            "4c4f424a200001005a0000007600000000000000000000005544332211000000e3eaf1f8ff060d141b222930373e454c030000000500000007000000000b16212c3705101b26313c47525d680a15202b36414c57626d78838e99",
        ),
        (
            119,
            "4c4f424a20000100560000007700000000000000000000005544332211000000e3eaf1f8ff060d141b222930060000000a0000000e000000000b16212c3705101b26313c47525d680a15202b36414c57626d78838e99",
        ),
        (
            128,
            "4c4f424a200001003c0000008000000000000000000000005544332211000000e3eaf1f8060000000a000000000b16212c3705101b26313c47525d68",
        ),
    ];
    for (t, hex) in cases {
        let want: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert_eq!(encoded(t), want, "type {t} must match the DLL record");
    }
}

#[test]
fn layout_table_is_self_consistent() {
    let mut types = Vec::new();
    for t in 0u32..=200 {
        if let Some(l) = blf::blob_layout(t) {
            types.push(t);
            assert!(l.fixed_len >= 0x20, "type {t}: fixed_len below the header");
            assert!(!l.lengths.is_empty(), "type {t}: no blobs");
            assert_eq!(
                l.lengths.len(),
                l.ptrs.len(),
                "type {t}: one pointer per blob"
            );
            for (off, w) in l.lengths {
                let width = match w {
                    blf::LenWidth::U16 => 2,
                    blf::LenWidth::U32 => 4,
                };
                assert!(
                    off + width <= l.fixed_len,
                    "type {t}: length field at {off:#x} outside the fixed part"
                );
            }
            for (off, _) in l.forced {
                assert!(
                    off + 2 <= l.fixed_len,
                    "type {t}: forced field at {off:#x} outside the fixed part"
                );
            }
        }
    }
    assert_eq!(types.len(), 34, "the reference DLL special-cases 34 types");
}

#[test]
fn every_variable_length_type_round_trips() {
    for t in 0u32..=200 {
        if blf::blob_layout(t).is_none() {
            continue;
        }
        let rec = encoded(t);
        let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts(6)).expect("writer");
        w.write_record(&rec).expect("write");
        let bytes = w.finish().expect("finish").into_inner();

        let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
        let obj = f.next_object().expect("object").expect("record");
        assert_eq!(obj.header.object_type, t, "type {t}");
        assert_eq!(
            obj.data.len(),
            u32::from_le_bytes(rec[8..12].try_into().unwrap()) as usize,
            "type {t}: declared size"
        );
        assert_eq!(obj.data, &rec[..obj.data.len()], "type {t}: payload");
    }
}
