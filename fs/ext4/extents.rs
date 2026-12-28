use super::*;

/// Parsed 12-byte `ext4_extent_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4ExtentHeader {
    /// Extent header magic value (must equal [`EXT4_EXTENT_MAGIC`]).
    pub magic: u16,
    /// Number of valid entries following this header.
    pub entries: u16,
    /// Maximum capacity of entries in this node.
    pub max: u16,
    /// Tree depth (`0` for leaf extent nodes, `> 0` for internal index nodes).
    pub depth: u16,
    /// Extent tree generation counter.
    pub generation: u32,
}

impl Ext4ExtentHeader {
    /// Parses and validates an `ext4_extent_header` from the start of `raw`.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < EXT4_EXTENT_HEADER_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        let magic = le_u16(raw, 0x00);
        if magic != EXT4_EXTENT_MAGIC {
            return Err(StorageError::InvalidMagic);
        }
        let entries = le_u16(raw, 0x02);
        let max = le_u16(raw, 0x04);
        let depth = le_u16(raw, 0x06);
        let generation = le_u32(raw, 0x08);
        if entries > max || depth > EXT4_MAX_EXTENT_DEPTH {
            return Err(StorageError::CorruptMetadata);
        }
        let needed = EXT4_EXTENT_HEADER_SIZE
            .checked_add((entries as usize).saturating_mul(EXT4_EXTENT_ENTRY_SIZE))
            .ok_or(StorageError::CorruptMetadata)?;
        if needed > raw.len() {
            return Err(StorageError::CorruptMetadata);
        }
        Ok(Self {
            magic,
            entries,
            max,
            depth,
            generation,
        })
    }
}

/// Parsed 12-byte leaf `ext4_extent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4Extent {
    /// First logical block number covered by this extent.
    pub logical_block: u32,
    /// Number of contiguous blocks covered (with uninitialized flag decoded).
    pub len: u16,
    /// `true` if initialized (written); `false` if unwritten (must read as zeroes).
    pub initialized: bool,
    /// Starting 48-bit physical filesystem block number.
    pub phys_start: u64,
}

impl Ext4Extent {
    /// Parses a 12-byte leaf `ext4_extent` entry from `raw`.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < EXT4_EXTENT_ENTRY_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        let logical_block = le_u32(raw, 0x00);
        let raw_len = le_u16(raw, 0x04);
        let start_hi = u64::from(le_u16(raw, 0x06));
        let start_lo = u64::from(le_u32(raw, 0x08));
        let (len, initialized) = if raw_len <= EXT4_INIT_MAX_LEN {
            (raw_len, true)
        } else {
            (raw_len - EXT4_INIT_MAX_LEN, false)
        };
        Ok(Self {
            logical_block,
            len,
            initialized,
            phys_start: (start_hi << 32) | start_lo,
        })
    }
}

/// Parsed 12-byte internal `ext4_extent_idx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4ExtentIdx {
    /// First logical block number indexed by the child node.
    pub logical_block: u32,
    /// 48-bit physical filesystem block address of the child extent node.
    pub leaf_block: u64,
}

impl Ext4ExtentIdx {
    /// Parses a 12-byte internal `ext4_extent_idx` entry from `raw`.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < EXT4_EXTENT_ENTRY_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        let logical_block = le_u32(raw, 0x00);
        let leaf_lo = u64::from(le_u32(raw, 0x04));
        let leaf_hi = u64::from(le_u16(raw, 0x08));
        Ok(Self {
            logical_block,
            leaf_block: (leaf_hi << 32) | leaf_lo,
        })
    }
}

/// Mapping result for a logical block inside an inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockMapping {
    /// Mapped to physical filesystem blocks starting at `phys_block` for `count` contiguous blocks.
    Data {
        /// First physical filesystem block number backing this run.
        phys_block: u64,
        /// Number of contiguous logical/physical blocks remaining in this run.
        count: u32,
    },
    /// Sparse hole or uninitialized extent: read as zeroes for `count` blocks.
    Zero {
        /// Number of consecutive logical blocks that must read as zeroes.
        count: u32,
    },
}
