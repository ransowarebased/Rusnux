use super::*;

/// Parsed ext4 superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4Superblock {
    /// Total number of inodes in the filesystem.
    pub inodes_count: u32,
    /// Total number of filesystem blocks (64-bit when `64BIT` incompat flag is set).
    pub blocks_count: u64,
    /// Number of unallocated filesystem blocks.
    pub free_blocks_count: u64,
    /// Number of unallocated inodes.
    pub free_inodes_count: u32,
    /// Block index of the superblock (`1` for 1 KiB blocks, `0` for larger blocks).
    pub first_data_block: u32,
    /// Logical filesystem block size in bytes.
    pub block_size: u32,
    /// Number of blocks per block group.
    pub blocks_per_group: u32,
    /// Number of inodes per block group.
    pub inodes_per_group: u32,
    /// Filesystem magic signature (must equal [`EXT4_SUPER_MAGIC`]).
    pub magic: u16,
    /// Filesystem state bitfield (e.g. clean vs. errors).
    pub state: u16,
    /// Superblock revision level (`0` = original, `>= 1` = dynamic).
    pub rev_level: u32,
    /// On-disk size of each inode structure in bytes.
    pub inode_size: u16,
    /// On-disk size of each block group descriptor in bytes (`32` or `>= 64`).
    pub desc_size: u16,
    /// Compatible feature flags bitmask (`s_feature_compat`).
    pub feature_compat: u32,
    /// Incompatible feature flags bitmask (`s_feature_incompat`).
    pub feature_incompat: u32,
    /// Read-only compatible feature flags bitmask (`s_feature_ro_compat`).
    pub feature_ro_compat: u32,
    /// 16-byte filesystem UUID.
    pub uuid: [u8; 16],
    /// NUL-padded UTF-8 volume label (up to 16 bytes).
    pub volume_name: [u8; 16],
}

impl Ext4Superblock {
    /// Parses and validates an ext4 superblock slice (at least 256 bytes).
    pub fn parse(sb: &[u8]) -> Result<Self, StorageError> {
        if sb.len() < 256 {
            return Err(StorageError::BufferTooSmall);
        }
        let magic = le_u16(sb, 0x38);
        if magic != EXT4_SUPER_MAGIC {
            return Err(StorageError::InvalidMagic);
        }
        let log_block_size = le_u32(sb, 0x18);
        if log_block_size > 16 {
            return Err(StorageError::UnsupportedVersion);
        }
        let block_size = 1024u32 << log_block_size;

        let feature_compat = le_u32(sb, 0x5C);
        let feature_incompat = le_u32(sb, 0x60);
        let feature_ro_compat = le_u32(sb, 0x64);
        let is_64bit = (feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0;

        let blocks_lo = u64::from(le_u32(sb, 0x04));
        let blocks_hi = if is_64bit && sb.len() >= 0x154 {
            u64::from(le_u32(sb, 0x150))
        } else {
            0
        };
        let free_lo = u64::from(le_u32(sb, 0x0C));
        let free_hi = if is_64bit && sb.len() >= 0x15C {
            u64::from(le_u32(sb, 0x158))
        } else {
            0
        };

        let rev_level = le_u32(sb, 0x4C);
        let inode_size = if rev_level >= 1 {
            le_u16(sb, 0x58)
        } else {
            128
        };

        let desc_size = if is_64bit {
            let ds = le_u16(sb, 0xFE);
            if ds >= 32 {
                ds
            } else {
                32
            }
        } else {
            32
        };

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x68..0x78]);
        let mut volume_name = [0u8; 16];
        volume_name.copy_from_slice(&sb[0x78..0x88]);

        Ok(Self {
            inodes_count: le_u32(sb, 0x00),
            blocks_count: (blocks_hi << 32) | blocks_lo,
            free_blocks_count: (free_hi << 32) | free_lo,
            free_inodes_count: le_u32(sb, 0x10),
            first_data_block: le_u32(sb, 0x14),
            block_size,
            blocks_per_group: le_u32(sb, 0x20),
            inodes_per_group: le_u32(sb, 0x28),
            magic,
            state: le_u16(sb, 0x3A),
            rev_level,
            inode_size,
            desc_size,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            volume_name,
        })
    }

    /// Returns `true` if `EXT4_FEATURE_INCOMPAT_64BIT` is enabled.
    pub fn is_64bit(&self) -> bool {
        (self.feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0
    }

    /// Returns `true` if `EXT4_FEATURE_INCOMPAT_EXTENTS` is enabled.
    pub fn has_extents(&self) -> bool {
        (self.feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) != 0
    }

    /// Returns `true` if `EXT4_FEATURE_INCOMPAT_ENCRYPT` (FBE) is enabled.
    pub fn has_encrypt(&self) -> bool {
        (self.feature_incompat & EXT4_FEATURE_INCOMPAT_ENCRYPT) != 0
    }

    /// Returns `true` if `EXT4_FEATURE_RO_COMPAT_METADATA_CSUM` is enabled.
    pub fn has_metadata_csum(&self) -> bool {
        (self.feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) != 0
    }

    /// Computes the total number of block groups described by this superblock.
    pub fn groups_count(&self) -> u32 {
        if self.blocks_per_group == 0 {
            return 0;
        }
        let data_blocks = self.blocks_count.saturating_sub(u64::from(self.first_data_block));
        let bpg = u64::from(self.blocks_per_group);
        data_blocks.div_ceil(bpg) as u32
    }

    /// Returns the volume label with trailing NUL bytes stripped.
    pub fn volume_name_str(&self) -> &str {
        let len = self
            .volume_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.volume_name.len());
        core::str::from_utf8(&self.volume_name[..len]).unwrap_or("")
    }
}
