//! Metadata (`BLWriteMetadata` / `BLEnumMetadata`) and provider-option tests.

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use std::io::Cursor;

use blf::options::METADATA_CHUNK;
use blf::{BlfFile, BlfWriter, ProviderOptions, WriteOptions};

fn opts() -> WriteOptions {
    WriteOptions {
        compression: 0,
        ..WriteOptions::default()
    }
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
fn metadata_object_matches_the_dll() {
    // tests/data/dll_metadata.blf was written by binlog.dll with
    // BLWriteMetadata(h, "hello metadata payload", 22, 7).
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
    w.write_metadata(7, b"hello metadata payload")
        .expect("metadata");
    let ours = w.finish().expect("finish").into_inner();

    // Locate the first object in both files (stored container at 0x90).
    let dll = fixture("dll_metadata.blf");
    let theirs = &dll[0x90 + 0x20..];
    let mine = &ours[0x90 + 0x20..];
    let size = 0x30 + 22;
    // +0x2C is uninitialised stack in the DLL; we write 0.
    assert_eq!(&mine[0x2C..0x30], &[0u8; 4]);
    assert_ne!(
        &theirs[0x2C..0x30],
        &[0u8; 4],
        "the DLL leaks stack bytes here"
    );
    // Everything except that one field must be identical.
    let mut a = mine[..size].to_vec();
    let mut b = theirs[..size].to_vec();
    a[0x2C..0x30].fill(0);
    b[0x2C..0x30].fill(0);
    assert_eq!(a, b);
}

#[test]
fn metadata_chunking() {
    // 2 x METADATA_CHUNK + 100 bytes -> three objects.
    let payload: Vec<u8> = (0..METADATA_CHUNK * 2 + 100)
        .map(|i| (i & 0xFF) as u8)
        .collect();
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
    w.write_metadata(3, &payload).expect("metadata");
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    let mut chunks = Vec::new();
    while let Some(o) = f.next_object().expect("object") {
        if o.header.object_type == 65 {
            let word = u32::from_le_bytes(o.data[0x24..0x28].try_into().unwrap());
            let n = u32::from_le_bytes(o.data[0x28..0x2C].try_into().unwrap()) as usize;
            chunks.push(((word >> 24) as u8, (word & 0xFF_FFFF) as usize, n));
        }
    }
    assert_eq!(
        chunks,
        vec![
            (3, payload.len(), METADATA_CHUNK),
            (3, METADATA_CHUNK + 100, METADATA_CHUNK),
            (3, 100, 100),
        ]
    );
}

#[test]
fn metadata_round_trips_through_the_reader() {
    for (kind, len) in [(7u8, 22usize), (1, 1), (255, 5000)] {
        let payload: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
        let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
        w.write_metadata(kind, &payload).expect("metadata");
        let bytes = w.finish().expect("finish").into_inner();

        let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
        let found = f.read_metadata().expect("read metadata");
        assert_eq!(found.len(), 1, "kind {kind} len {len}");
        assert_eq!(found[0].kind, kind);
        assert_eq!(found[0].data, payload);
    }
}

#[test]
fn reads_metadata_written_by_the_dll() {
    let mut f = BlfFile::new(Cursor::new(fixture("dll_metadata.blf"))).expect("open");
    let found = f.read_metadata().expect("read metadata");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].kind, 7);
    assert_eq!(found[0].data, b"hello metadata payload");
}

#[test]
fn metadata_read_restores_the_position() {
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
    // Metadata has to come first, so it is the leading application-text object.
    w.write_metadata(9, b"head").expect("metadata");
    for i in 0..5u64 {
        let spec = blf::ObjectSpec::new(1, 1000 * (i + 1));
        w.write_record(&blf::can_message(spec, 1, 1, 8, 0x100, &[i as u8; 8]))
            .expect("write");
    }
    let bytes = w.finish().expect("finish").into_inner();

    let mut f = BlfFile::new(Cursor::new(bytes)).expect("open");
    // Consume the metadata object and the first CAN message, then enumerate;
    // the cursor must come back to where it was.
    f.next_object().expect("o").expect("some");
    f.next_object().expect("o").expect("some");
    let before = f.position();
    let found = f.read_metadata().expect("metadata");
    assert_eq!(found.len(), 1);
    assert_eq!(f.position(), before, "position must be restored");
    let next = f.next_object().expect("o").expect("some");
    assert_eq!(next.header.object_type, 1);
}

#[test]
fn metadata_after_objects_is_rejected() {
    // binlog.dll refuses this too: BLEnumMetadata only reads leading
    // application-text objects, so metadata written later would be invisible.
    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
    let spec = blf::ObjectSpec::new(1, 1);
    w.write_record(&blf::can_message(spec, 1, 1, 8, 1, &[0; 8]))
        .expect("write");
    let err = w.write_metadata(1, b"late").unwrap_err();
    assert!(matches!(err, blf::Error::MetadataAfterObjects), "got {err}");
}

#[test]
fn provider_options_registry() {
    let mut o = ProviderOptions::new();
    assert!(o.is_empty());
    o.set_int("CANoe", "Timeout", 42);
    o.set_str("CANoe", "Mode", "fast");
    o.set_var("", "Blob", &[1, 2, 3]);

    assert_eq!(o.get_int("CANoe", "Timeout"), Some(42));
    assert_eq!(o.get_str("CANoe", "Mode"), Some("fast"));
    assert_eq!(o.get_var("", "Blob"), Some(&[1u8, 2, 3][..]));
    assert_eq!(o.len(), 3);

    // Type mismatches return None rather than coercing.
    assert_eq!(o.get_int("CANoe", "Mode"), None);
    assert_eq!(o.get_str("CANoe", "Timeout"), None);
    assert_eq!(o.get_var("CANoe", "Missing"), None);

    o.remove("CANoe", "Timeout");
    assert_eq!(o.get_int("CANoe", "Timeout"), None);
    o.clear();
    assert!(o.is_empty());
}

#[test]
fn writer_exposes_provider_options_and_notification() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut w = BlfWriter::new(Cursor::new(Vec::new()), opts()).expect("writer");
    w.provider_options_mut().set_int("p", "n", 7);
    assert_eq!(w.provider_options().get_int("p", "n"), Some(7));

    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    w.set_notification_event(Box::new(move || {
        counter.fetch_add(1, Ordering::Relaxed);
    }));
    // A single record plus close flushes at least once.
    let spec = blf::ObjectSpec::new(1, 1);
    w.write_record(&blf::can_message(spec, 1, 1, 8, 1, &[0; 8]))
        .expect("write");
    w.finish().expect("finish");
    assert!(hits.load(Ordering::Relaxed) >= 1, "hook must fire on flush");
}
