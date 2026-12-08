//! Provider options, mirroring `BLGet/SetProviderOptionInt|Str|Var`.
//!
//! These six exports are **not** part of the BLF file format and are not
//! declared in `binlog.h`; they were recovered from the binary. They maintain a
//! two-level string-keyed registry `(provider, name) -> value`, which
//! `binlog.dll` then applies to its transport object. Nothing they do changes
//! the bytes written to disk, so this crate models them as a plain registry
//! with the same typed accessors.
//!
//! The provider key may be empty: the reference implementation treats a null
//! provider name as `""`.

use std::collections::BTreeMap;

/// Largest metadata chunk the reference implementation writes.
///
/// `BLWriteMetadata` splits its payload into application-text objects of at
/// most this many bytes.
pub const METADATA_CHUNK: usize = 0x800;

/// A stored provider option value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OptionValue {
    /// `BLGet/SetProviderOptionInt`
    Int(i32),
    /// `BLGet/SetProviderOptionStr`
    Str(String),
    /// `BLGet/SetProviderOptionVar`
    Var(Vec<u8>),
}

impl OptionValue {
    /// Returns the integer payload, if this is an [`OptionValue::Int`].
    #[must_use]
    pub fn as_int(&self) -> Option<i32> {
        match self {
            Self::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the string payload, if this is an [`OptionValue::Str`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(v) => Some(v),
            _ => None,
        }
    }

    /// Returns the binary payload, if this is an [`OptionValue::Var`].
    #[must_use]
    pub fn as_var(&self) -> Option<&[u8]> {
        match self {
            Self::Var(v) => Some(v),
            _ => None,
        }
    }
}

/// Two-level `(provider, option)` registry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderOptions {
    map: BTreeMap<(String, String), OptionValue>,
}

impl ProviderOptions {
    /// Creates an empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored options.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// `true` when no option is stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Looks up any value, regardless of type.
    #[must_use]
    pub fn get(&self, provider: &str, name: &str) -> Option<&OptionValue> {
        self.map.get(&(provider.to_string(), name.to_string()))
    }

    /// Stores a value, returning the previous one.
    pub fn set(&mut self, provider: &str, name: &str, value: OptionValue) -> Option<OptionValue> {
        self.map
            .insert((provider.to_string(), name.to_string()), value)
    }

    /// Removes a value.
    pub fn remove(&mut self, provider: &str, name: &str) -> Option<OptionValue> {
        self.map.remove(&(provider.to_string(), name.to_string()))
    }

    /// Removes every value.
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// Iterates over `((provider, name), value)`.
    pub fn iter(&self) -> impl Iterator<Item = (&(String, String), &OptionValue)> {
        self.map.iter()
    }

    /// `BLGetProviderOptionInt`: returns the stored integer, if present and of
    /// integer type.
    #[must_use]
    pub fn get_int(&self, provider: &str, name: &str) -> Option<i32> {
        self.get(provider, name).and_then(OptionValue::as_int)
    }

    /// `BLSetProviderOptionInt`.
    pub fn set_int(&mut self, provider: &str, name: &str, value: i32) {
        self.set(provider, name, OptionValue::Int(value));
    }

    /// `BLGetProviderOptionStr`.
    #[must_use]
    pub fn get_str(&self, provider: &str, name: &str) -> Option<&str> {
        self.get(provider, name).and_then(OptionValue::as_str)
    }

    /// `BLSetProviderOptionStr`.
    pub fn set_str(&mut self, provider: &str, name: &str, value: &str) {
        self.set(provider, name, OptionValue::Str(value.to_string()));
    }

    /// `BLGetProviderOptionVar`.
    #[must_use]
    pub fn get_var(&self, provider: &str, name: &str) -> Option<&[u8]> {
        self.get(provider, name).and_then(OptionValue::as_var)
    }

    /// `BLSetProviderOptionVar`.
    pub fn set_var(&mut self, provider: &str, name: &str, value: &[u8]) {
        self.set(provider, name, OptionValue::Var(value.to_vec()));
    }
}

/// One reassembled metadata blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// Metadata kind, the top byte of the chunk header word.
    pub kind: u8,
    /// Reassembled payload.
    pub data: Vec<u8>,
}
