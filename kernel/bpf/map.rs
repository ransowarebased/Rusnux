//! `BPF_MAP_TYPE_HASH` and `BPF_MAP_TYPE_ARRAY`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::BpfError;

/// Create or overwrite.
pub const BPF_ANY: u64 = 0;
/// Create only.
pub const BPF_NOEXIST: u64 = 1;
/// Overwrite only.
pub const BPF_EXIST: u64 = 2;

const MAX_KEY: u32 = 512;
const MAX_VALUE: u32 = 4096;
const MAX_ENTRIES: u32 = 4096;
const MAX_MAP_BYTES: u64 = 1 << 20;

/// Map flavour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapType {
    /// Keys chosen by the program.
    Hash,
    /// Dense `u32` indices, always present.
    Array,
}

/// One map. Elements are allocated on first use.
#[derive(Debug)]
pub struct Map {
    kind: MapType,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
}

/// Map access used by the interpreter and by `bpf(2)`.
pub trait MapStore {
    /// `(key_size, value_size)` of map `id`.
    fn sizes(&self, id: u32) -> Option<(usize, usize)>;
    /// Mutable element value, if present.
    fn value_mut(&mut self, id: u32, key: &[u8]) -> Option<&mut Vec<u8>>;
    /// Inserts or replaces an element.
    fn update(&mut self, id: u32, key: &[u8], value: &[u8], flags: u64) -> Result<(), BpfError>;
    /// Removes an element.
    fn delete(&mut self, id: u32, key: &[u8]) -> Result<(), BpfError>;
}

impl Map {
    /// Validates the attributes and creates an empty map.
    pub fn new(
        raw_type: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
    ) -> Result<Self, BpfError> {
        let kind = match raw_type {
            1 => MapType::Hash,
            2 => MapType::Array,
            _ => return Err(BpfError::Invalid),
        };
        if key_size == 0 || value_size == 0 || max_entries == 0 {
            return Err(BpfError::Invalid);
        }
        if kind == MapType::Array && key_size != 4 {
            return Err(BpfError::Invalid);
        }
        let total = u64::from(max_entries) * u64::from(key_size.saturating_add(value_size));
        if key_size > MAX_KEY
            || value_size > MAX_VALUE
            || max_entries > MAX_ENTRIES
            || total > MAX_MAP_BYTES
        {
            return Err(BpfError::TooBig);
        }
        Ok(Self {
            kind,
            key_size,
            value_size,
            max_entries,
            entries: BTreeMap::new(),
        })
    }

    /// Key size in bytes.
    pub fn key_size(&self) -> usize {
        self.key_size as usize
    }

    /// Value size in bytes.
    pub fn value_size(&self) -> usize {
        self.value_size as usize
    }

    fn index(&self, key: &[u8]) -> Option<u32> {
        let index = u32::from_le_bytes(key.try_into().ok()?);
        (index < self.max_entries).then_some(index)
    }

    /// Element value. Array elements materialise as zeroes on first access.
    pub fn value_mut(&mut self, key: &[u8]) -> Option<&mut Vec<u8>> {
        if key.len() != self.key_size() {
            return None;
        }
        if self.kind == MapType::Array {
            self.index(key)?;
            let size = self.value_size();
            return Some(
                self.entries
                    .entry(key.to_vec())
                    .or_insert_with(|| vec![0; size]),
            );
        }
        self.entries.get_mut(key)
    }

    /// `BPF_MAP_UPDATE_ELEM`.
    pub fn update(&mut self, key: &[u8], value: &[u8], flags: u64) -> Result<(), BpfError> {
        if key.len() != self.key_size() || value.len() != self.value_size() || flags > BPF_EXIST {
            return Err(BpfError::Invalid);
        }
        let exists = match self.kind {
            MapType::Array => {
                if self.index(key).is_none() {
                    return Err(BpfError::TooBig);
                }
                true
            }
            MapType::Hash => self.entries.contains_key(key),
        };
        if flags == BPF_NOEXIST && exists {
            return Err(BpfError::Exists);
        }
        if flags == BPF_EXIST && !exists {
            return Err(BpfError::NotFound);
        }
        if !exists && self.entries.len() >= self.max_entries as usize {
            return Err(BpfError::TooBig);
        }
        self.entries.insert(key.to_vec(), value.to_vec());
        Ok(())
    }

    /// `BPF_MAP_DELETE_ELEM`.
    pub fn delete(&mut self, key: &[u8]) -> Result<(), BpfError> {
        if self.kind == MapType::Array || key.len() != self.key_size() {
            return Err(BpfError::Invalid);
        }
        self.entries.remove(key).map(|_| ()).ok_or(BpfError::NotFound)
    }

    /// `BPF_MAP_GET_NEXT_KEY`: `None` or an unknown key starts over.
    pub fn next_key(&self, key: Option<&[u8]>) -> Result<Vec<u8>, BpfError> {
        if self.kind == MapType::Array {
            let next = match key.and_then(|k| self.index(k)) {
                Some(i) => i + 1,
                None => 0,
            };
            return if next < self.max_entries {
                Ok(next.to_le_bytes().to_vec())
            } else {
                Err(BpfError::NotFound)
            };
        }
        let next = match key.filter(|k| self.entries.contains_key(*k)) {
            Some(k) => {
                use core::ops::Bound::{Excluded, Unbounded};
                self.entries
                    .range::<[u8], _>((Excluded(k), Unbounded))
                    .next()
            }
            None => self.entries.iter().next(),
        };
        next.map(|(k, _)| k.clone()).ok_or(BpfError::NotFound)
    }
}
