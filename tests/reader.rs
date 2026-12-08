//! Golden tests against files produced by the reference implementation
//! (`binlog.dll` 4.6.4.0) and by CANoe itself.
//!
//! The expected numbers were obtained by driving the DLL through its public C
//! API (`BLGetFileStatistics`, `BLPeekObject`/`BLSkipObject`) and by inflating
//! the container payloads with zlib; see `docs/TEST-PLAN.md`.

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::collections::BTreeMap;
use std::path::PathBuf;

use blf::{BlfFile, OBJ_TYPE_INDEX, OBJ_TYPE_LOG_CONTAINER, object_type_name};

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

/// Walks a file and returns (type histogram, sum of object sizes, total count).
fn walk(name: &str) -> (BTreeMap<u32, u32>, u64, u32) {
    let mut f = BlfFile::open(data(name)).expect("open");
    let mut hist = BTreeMap::new();
    let mut bytes = 0u64;
    let mut padded = 0u64;
    let mut n = 0u32;
    while let Some(obj) = f.next_object().expect("object") {
        assert_ne!(
            obj.header.object_type, OBJ_TYPE_LOG_CONTAINER,
            "containers must never surface to the caller"
        );
        *hist.entry(obj.header.object_type).or_insert(0) += 1;
        bytes += u64::from(obj.header.object_size);
        padded += obj.header.record_len() as u64;
        n += 1;
        assert_eq!(
            obj.data.len(),
            obj.header.object_size as usize,
            "data length must equal object_size"
        );
    }
    let _ = padded;
    (hist, bytes, n)
}

#[test]
fn canoe_file_header() {
    let f = BlfFile::open(data("canoe_test.blf")).expect("open");
    let h = f.header();
    assert_eq!(h.header_size, 144);
    assert_eq!(h.format_version, 5, "CANoe writes header[0x08] = 5");
    assert!(!h.has_serialized_index(), "v5 files carry no index object");
    assert_eq!(h.application_id, 2);
    assert_eq!(
        h.compression_level, 1,
        "header[0x0d] is the compression level"
    );
    assert_eq!(h.application_major, 7);
    assert_eq!(h.application_minor, 5);
    assert_eq!(h.application_build, 158);
    assert_eq!(h.file_size, 15_184);
    assert_eq!(h.uncompressed_size, 90_260);
    assert_eq!(h.object_count, 1668);
    assert_eq!(h.measurement_start_time.year, 2010);
    assert_eq!(h.measurement_start_time.month, 9);
    assert_eq!(h.measurement_start_time.hour, 8);
    assert_eq!(h.last_object_time.milliseconds, 248);
}

#[test]
fn canoe_file_objects() {
    let (hist, bytes, n) = walk("canoe_test.blf");
    assert_eq!(n, 1668, "object count must match BLGetFileStatistics");
    assert_eq!(
        bytes, 89_082,
        "sum of declared object sizes (padding excluded)"
    );
    assert_eq!(hist.get(&1).copied(), Some(1000), "CAN messages");
    assert_eq!(hist.get(&6).copied(), Some(334), "environment integers");
    assert_eq!(hist.get(&8).copied(), Some(334), "environment strings");
    assert_eq!(hist.len(), 3);
}

#[test]
fn padding_is_accounted_separately() {
    // 334 env-integers pad 2 bytes and 334 env-strings pad 1 byte:
    // 668 + 334 = 1002 padding bytes, which is why the declared sizes sum to
    // 89082 while the container payload is 90084.
    let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
    let mut sizes = 0u64;
    let mut records = 0u64;
    while let Some(obj) = f.next_object().expect("object") {
        sizes += u64::from(obj.header.object_size);
        records += obj.header.record_len() as u64;
    }
    assert_eq!(sizes, 89_082);
    assert_eq!(records, 90_084, "record length includes the 4-byte padding");
    assert_eq!(records - sizes, 1002);
}

#[test]
fn canoe_statistics_track_progress() {
    let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
    assert_eq!(f.statistics().objects_read, 0);
    while f.next_object().expect("object").is_some() {}
    assert_eq!(f.statistics().objects_read, 1668);
    assert_eq!(f.statistics().object_count, 1668);
}

#[test]
fn stored_container() {
    // Written by the DLL with BLSetWriteOptions(0): compression_method == 0.
    let f = BlfFile::open(data("dll_raw.blf")).expect("open");
    assert_eq!(f.header().compression_level, 0);
    assert_eq!(f.header().format_version, 0x3D_F4_F0);
    assert!(f.header().has_serialized_index());

    let (hist, _, n) = walk("dll_raw.blf");
    assert_eq!(n, 5, "4 CAN messages + 1 index object");
    assert_eq!(hist.get(&1).copied(), Some(4));
    assert_eq!(hist.get(&OBJ_TYPE_INDEX).copied(), Some(1));
}

#[test]
fn zlib_container() {
    // Written by the DLL with BLSetWriteOptions(6): compression_method == 2.
    let f = BlfFile::open(data("dll_zlib.blf")).expect("open");
    assert_eq!(f.header().compression_level, 6);
    let (hist, _, n) = walk("dll_zlib.blf");
    assert_eq!(n, 5);
    assert_eq!(hist.get(&1).copied(), Some(4));
    assert_eq!(hist.get(&OBJ_TYPE_INDEX).copied(), Some(1));
}

#[test]
fn index_object_is_not_counted() {
    // binlog.dll increments mObjectCount only for type != 0x73.
    let mut f = BlfFile::open(data("dll_raw.blf")).expect("open");
    let mut saw_index = false;
    while let Some(obj) = f.next_object().expect("object") {
        if obj.header.object_type == OBJ_TYPE_INDEX {
            saw_index = true;
        }
    }
    assert!(saw_index, "index object must be surfaced");
    assert_eq!(
        f.statistics().objects_read,
        4,
        "index object is not counted"
    );
}

#[test]
fn object_type_names() {
    assert_eq!(object_type_name(1), "CAN_MESSAGE");
    assert_eq!(object_type_name(OBJ_TYPE_LOG_CONTAINER), "LOG_CONTAINER");
    assert_eq!(object_type_name(OBJ_TYPE_INDEX), "INDEX");
    assert_eq!(object_type_name(100), "CAN_FD_MESSAGE");
}

#[test]
fn rejects_non_blf() {
    let mut cur = std::io::Cursor::new(b"NOT A BLF FILE".to_vec());
    let err = BlfFile::new(&mut cur).unwrap_err();
    assert!(
        matches!(err, blf::Error::BadFileSignature { .. }),
        "got {err}"
    );
}

// ---------------------------------------------------------------- seeking

/// Oracle: `BLSeekTime` + `BLReadObjectSecure` on the same files.
#[test]
fn seek_with_serialized_index() {
    // dll_indexed.blf carries a 3-entry index at header[0x48].
    let cases: [(u64, Option<u64>); 6] = [
        (1, Some(1_000)),
        (500_000, Some(500_000)),
        (1_000_000, Some(1_000_000)),
        (2_000_000, Some(2_000_000)),
        (3_999_000, Some(3_999_000)),
        (5_000_000, None),
    ];
    for (target, want) in cases {
        let mut f = BlfFile::open(data("dll_indexed.blf")).expect("open");
        let hit = f.seek_time(target).expect("seek");
        match want {
            Some(ts) => {
                let h = hit.expect("must find an object");
                assert_eq!(h.object_type, 1, "target {target}");
                let obj = f.next_object().expect("next").expect("staged object");
                assert_eq!(
                    blf::object_timestamp(obj.data),
                    Some(ts),
                    "target {target} must land on ts {ts}"
                );
            }
            None => assert!(hit.is_none(), "target {target} must miss"),
        }
    }
}

#[test]
fn seek_without_index_scans_sequentially() {
    // canoe_test.blf has header[0x48] == 0, so this exercises the scan path.
    let cases: [(u64, Option<u64>); 4] = [
        (1, Some(10_000_000)),
        (100_000, Some(10_000_000)),
        (1_000_000_000, Some(1_000_000_000)),
        (1_000_000_000_000, None),
    ];
    for (target, want) in cases {
        let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
        let hit = f.seek_time(target).expect("seek");
        match want {
            Some(ts) => {
                hit.expect("must find an object");
                let obj = f.next_object().expect("next").expect("staged object");
                assert_eq!(blf::object_timestamp(obj.data), Some(ts), "target {target}");
            }
            None => assert!(hit.is_none()),
        }
    }
}

#[test]
fn index_entries_match_the_dll_layout() {
    let mut f = BlfFile::open(data("dll_indexed.blf")).expect("open");
    assert_eq!(f.header().index_offset, 19_432);
    assert!(f.header().has_serialized_index());
    let idx = f.index_entries().expect("index").to_vec();
    assert_eq!(idx.len(), 3);
    assert_eq!(idx[0].timestamp, 1_001_000);
    assert_eq!(idx[0].container_offset, 144);
    assert_eq!(idx[0].offset_in_container, 48_000);
    assert_eq!(idx[1].timestamp, 2_002_000);
    assert_eq!(idx[1].offset_in_container, 96_048);
    assert_eq!(idx[2].timestamp, 3_003_000);
    assert_eq!(idx[2].container_offset, 13_028);
    assert_eq!(idx[2].offset_in_container, 13_024);
}

#[test]
fn position_round_trip() {
    let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
    for _ in 0..7 {
        f.next_object().expect("object").expect("some");
    }
    let p = f.position();
    let mut expected = Vec::new();
    for _ in 0..5 {
        let o = f.next_object().expect("object").expect("some");
        expected.push((o.header.object_type, o.header.object_size));
    }
    f.seek_to_position(p).expect("seek back");
    for want in expected {
        let o = f.next_object().expect("object").expect("some");
        assert_eq!((o.header.object_type, o.header.object_size), want);
    }
}

#[test]
fn restore_points() {
    let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
    for _ in 0..3 {
        f.next_object().expect("object").expect("some");
    }
    assert_eq!(f.set_restore_point(), 0);

    let fourth = {
        let o = f.next_object().expect("object").expect("some");
        (o.header.object_type, o.header.object_size)
    };
    for _ in 0..5 {
        f.next_object().expect("object").expect("some");
    }
    assert_eq!(f.set_restore_point(), 1);
    assert_eq!(f.restore_point_count(), 2);

    assert!(f.move_to_restore_point(0).expect("move"));
    let o = f.next_object().expect("object").expect("some");
    assert_eq!((o.header.object_type, o.header.object_size), fourth);

    assert!(f.move_to_restore_point(1).expect("move"));
    assert!(!f.move_to_restore_point(99).expect("out of range"));

    f.clear_restore_points();
    assert_eq!(f.restore_point_count(), 0);
    assert!(!f.move_to_restore_point(0).expect("cleared"));
}

#[test]
fn seek_progress_can_abort() {
    let mut f = BlfFile::open(data("canoe_test.blf")).expect("open");
    let mut calls = 0u32;
    let hit = f
        .seek_time_with_progress(1_000_000_000, 0, |_p| {
            calls += 1;
            true
        })
        .expect("seek");
    assert!(hit.is_some());
    // rate_ms == 0 disables the callback
    assert_eq!(calls, 0);
}

#[test]
fn object_can_straddle_two_containers() {
    // dll_indexed.blf: the writer fills each container to exactly 131072
    // decompressed bytes regardless of object boundaries, so the object that
    // starts at payload offset 131040 continues in the next container.
    // binlog.dll returns the real continuation bytes, not the next container
    // header; this test pins that behaviour.
    let mut f = BlfFile::open(data("dll_indexed.blf")).expect("open");
    let mut body = Vec::new();
    let mut header = None;
    for i in 0..=2730 {
        let o = f.next_object().expect("object").expect("some");
        if i == 2730 {
            body = o.body().to_vec();
            header = Some(o.header);
        }
    }
    let h = header.expect("object 2730");
    assert_eq!(h.object_type, 1);
    assert_eq!(h.object_size, 48);
    // body = flags(4) client(2) version(2) timestamp(8) | chan flags dlc id data
    assert_eq!(
        &body[16..32],
        &[
            0x01, 0x00, 0x01, 0x08, 0x00, 0x01, 0x00, 0x00, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
            0xb0, 0xb1
        ],
        "body must continue into the next container"
    );
}

#[test]
fn whole_indexed_file_matches_dll_summary() {
    // Digest of (type, size) pairs over the object stream; the same value is
    // produced by binlog.dll in tools/oracle/compare.py.
    let mut f = BlfFile::open(data("dll_indexed.blf")).expect("open");
    let mut digest = 0xcbf2_9ce4_8422_2325u64;
    let mut n = 0u64;
    while let Some(o) = f.next_object().expect("object") {
        for b in o
            .header
            .object_type
            .to_le_bytes()
            .iter()
            .chain(o.header.object_size.to_le_bytes().iter())
        {
            digest ^= u64::from(*b);
            digest = digest.wrapping_mul(0x100_0000_01b3);
        }
        n += 1;
    }
    assert_eq!(n, 4001, "4000 CAN messages + 1 index object");
    assert_eq!(digest, 0xddda_8bb6_ce3b_5196);
}

#[test]
fn all_types_fixture_walks_every_layout() {
    // tests/data/dll_all_types.blf holds one object per variable-length type,
    // written by binlog.dll. Walking it proves the reader's record lengths
    // (including which types are 4-byte padded) match what the DLL wrote.
    let mut f = BlfFile::open(data("dll_all_types.blf")).expect("open");
    let mut types = Vec::new();
    while let Some(obj) = f.next_object().expect("object") {
        types.push(obj.header.object_type);
    }
    let expected: Vec<u32> = vec![
        6, 7, 8, 9, 32, 33, 65, 69, 71, 72, 76, 77, 78, 79, 80, 81, 83, 84, 85, 90, 92, 93, 96, 97,
        118, 119, 121, 122, 123, 124, 128, 115,
    ];
    assert_eq!(types, expected, "frame sequence");
}
