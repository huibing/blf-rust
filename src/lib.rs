//! # `blf` — Vector BLF (Binary Logging Format)
//!
//! A pure-Rust implementation of the file format used by Vector CANoe /
//! CANalyzer, reverse-engineered from `binlog.dll` 4.6.4.0.
//!
//! ## Status
//!
//! | Area | State |
//! |---|---|
//! | file header, containers, object framing, 4-byte padding | implemented |
//! | zlib / stored containers | implemented |
//! | statistics | implemented |
//! | seek index (`0x73`) | parsed as opaque, not yet used for seeking |
//! | writer | not implemented yet |
//! | per-type body decode | not implemented yet (raw bytes are exposed) |
//!
//! ## Example
//!
//! ```no_run
//! use blf::BlfFile;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut file = BlfFile::open("demo.blf")?;
//! println!("{} objects", file.header().object_count);
//! while let Some(obj) = file.next_object()? {
//!     println!(
//!         "type {} ({}) size {}",
//!         obj.header.object_type,
//!         blf::object_type_name(obj.header.object_type),
//!         obj.header.object_size
//!     );
//! }
//! # Ok(())
//! # }
//! ```
//!
//! ## Deliberate differences from `binlog.dll`
//!
//! * Corrupt input fails loudly instead of silently resynchronizing; the DLL
//!   treats any compression method other than `2` as "stored", we reject it.
//! * No global mutable state, no `unsafe`, no COM/ATL layer.
//! * `0x73` index objects are surfaced as ordinary objects instead of being
//!   silently swallowed, so callers can inspect them.

#![deny(unsafe_code)]
#![allow(clippy::missing_errors_doc)]

pub mod body;
pub mod error;
pub mod options;
pub mod reader;
pub mod record;
pub mod types;
pub mod writer;

pub use body::{
    AppText, CanErrorFrame, CanFdExtFrameData, CanFdMessage64, CanMessage, Decoded, EnvValue,
    EnvironmentVariable, EthernetFrame, EventComment, ObjectBody, SystemVariable,
};
pub use error::{Error, Result};
pub use options::{METADATA_CHUNK, Metadata, OptionValue, ProviderOptions};
pub use reader::{BlfFile, Object};
pub use record::{
    BlobLayout, BlobRecord, LenWidth, ObjectSpec, app_text, blob_layout, can_fd_message64,
    can_message, env_var, ethernet_frame, event_comment, global_marker, header_bytes, is_verbatim,
    sys_variable, trigger_condition,
};
pub use types::{
    Compression, ContainerHeader, FILE_HEADER_SIZE, FILE_SIGNATURE, FileHeader, FileStatistics,
    FileStatisticsEx, HEADER_INDEX_OFFSET_FIELD, IndexEntry, MAX_RECORD_SIZE, OBJ_TYPE_INDEX,
    OBJ_TYPE_LOG_CONTAINER, OBJECT_HEADER_BASE_SIZE, OBJECT_HEADER_SIZE, OBJECT_SIGNATURE,
    ObjectHeader, PADDED_OBJECT_TYPES, Position, SystemTime, is_padded_object_type,
    normalise_timestamp, object_timestamp, object_type_name,
};
pub use writer::{BlfWriter, DEFAULT_CONTAINER_CAPACITY, WriteOptions};
