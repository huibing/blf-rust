//! Errors for BLF parsing and writing.
//!
//! Hand-rolled (no external error crate) so the library keeps a minimal
//! dependency surface: only `flate2` is required.

use std::fmt;
use std::io;

/// Result alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Everything that can go wrong while reading or writing a BLF file.
#[derive(Debug)]
pub enum Error {
    /// Underlying I/O failure.
    Io(io::Error),
    /// The file does not start with the `LOGG` signature.
    BadFileSignature {
        /// First four bytes that were read.
        found: [u8; 4],
    },
    /// An object does not start with the `LOBJ` signature.
    BadObjectSignature {
        /// Byte offset inside the file where the object was expected.
        offset: u64,
        /// First four bytes that were read.
        found: [u8; 4],
    },
    /// A declared size is impossible (too small, or larger than the file).
    InvalidSize {
        /// What the size describes, e.g. `"header_size"`.
        field: &'static str,
        /// Value found in the file.
        value: u64,
    },
    /// The file header version is not one this crate understands.
    UnsupportedHeaderVersion(u32),
    /// A container declares a compression method we cannot decode.
    UnsupportedCompression(u32),
    /// Metadata was written after non-metadata objects.
    ///
    /// `binlog.dll` only stores metadata as the leading application-text
    /// objects of the stream, and `BLEnumMetadata` stops at the first object of
    /// another type.
    MetadataAfterObjects,
    /// A container or object payload ended before the declared length.
    Truncated {
        /// What was being read.
        what: &'static str,
        /// Bytes the file promised.
        expected: usize,
        /// Bytes actually available.
        available: usize,
    },
    /// zlib stream inside a `LOG_CONTAINER` could not be inflated.
    Inflate(io::Error),
    /// The decompressed container size differs from the declared one.
    ContainerSizeMismatch {
        /// `uncompressed_size` from the container header.
        declared: u32,
        /// Bytes actually produced by the decompressor.
        actual: usize,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::BadFileSignature { found } => {
                write!(
                    f,
                    "not a BLF file: expected \"LOGG\", found {:?}",
                    bytes_as_str(*found)
                )
            }
            Error::BadObjectSignature { offset, found } => write!(
                f,
                "object at offset {offset} does not start with \"LOBJ\" (found {:?})",
                bytes_as_str(*found)
            ),
            Error::InvalidSize { field, value } => {
                write!(f, "invalid {field}: {value}")
            }
            Error::UnsupportedHeaderVersion(v) => {
                write!(f, "unsupported BLF header version {v}")
            }
            Error::UnsupportedCompression(m) => {
                write!(f, "unsupported container compression method {m}")
            }
            Error::MetadataAfterObjects => write!(
                f,
                "metadata must be written before any other object: \
                 the reference implementation only enumerates leading \
                 application-text objects"
            ),
            Error::Truncated {
                what,
                expected,
                available,
            } => write!(
                f,
                "truncated {what}: expected {expected} bytes, only {available} available"
            ),
            Error::Inflate(e) => write!(f, "zlib inflate failed: {e}"),
            Error::ContainerSizeMismatch { declared, actual } => write!(
                f,
                "container declares {declared} uncompressed bytes but produced {actual}"
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) | Error::Inflate(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

fn bytes_as_str(b: [u8; 4]) -> String {
    b.iter()
        .map(|&c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '.'
            }
        })
        .collect()
}
