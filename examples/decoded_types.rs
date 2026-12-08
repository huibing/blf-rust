//! Prints the object types this crate decodes, one per line.
//!
//! ```text
//! cargo run --quiet --example decoded_types
//! ```
//!
//! `tools/oracle/decoder_gap.py` diffs this list against the object types that
//! `binlog_objects.h` declares.

fn main() {
    for t in blf::SUPPORTED_TYPES {
        println!("{t}");
    }
}
