//! Pure-Rust F2FS superblock prober/validator (detects Android FBE / inlinecrypt).

use crate::{BlockDevice, StorageError};

/// Byte offset of the primary F2FS superblock within the partition.
pub const F2FS_SUPER_OFFSET: usize = 1024;
/// Little-endian F2FS superblock magic signature (`0xF2F5_2010`).
pub const F2FS_SUPER_MAGIC: u32 = 0xF2F5_2010;

// F2FS feature flags (superblock offset 0x7C).
/// File-based encryption (FBE / inlinecrypt) enabled.
pub const F2FS_FEATURE_ENCRYPT: u32 = 0x0001;
/// Zoned block device support enabled.
pub const F2FS_FEATURE_BLKZONED: u32 = 0x0002;
/// Atomic write support enabled.
pub const F2FS_FEATURE_ATOMIC_WRITE: u32 = 0x0004;
/// Extra inode attributes enabled.
pub const F2FS_FEATURE_EXTRA_ATTR: u32 = 0x0008;
/// Project quota support enabled.
pub const F2FS_FEATURE_PRJQUOTA: u32 = 0x0010;
/// Per-inode metadata checksums enabled.
pub const F2FS_FEATURE_INODE_CHKSUM: u32 = 0x0020;
/// Flexible inline extended attributes enabled.
pub const F2FS_FEATURE_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
/// Quota inode support enabled.
pub const F2FS_FEATURE_QUOTA_INO: u32 = 0x0080;
/// Inode creation timestamp attribute enabled.
pub const F2FS_FEATURE_INODE_CRTIME: u32 = 0x0100;
/// Dedicated `lost+found` directory enabled.
pub const F2FS_FEATURE_LOST_FOUND: u32 = 0x0200;
/// Per-file `fs-verity` support enabled.
pub const F2FS_FEATURE_VERITY: u32 = 0x0400;
/// Superblock CRC checksum enabled.
pub const F2FS_FEATURE_SB_CHKSUM: u32 = 0x0800;
/// Case-insensitive filename folding enabled.
pub const F2FS_FEATURE_CASEFOLD: u32 = 0x1000;

/// Parsed fields of an on-disk F2FS superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F2fsSuperblock {
    /// Filesystem magic signature (must equal [`F2FS_SUPER_MAGIC`]).
    pub magic: u32,
    /// On-disk format major version.
    pub major_ver: u16,
    /// On-disk format minor version.
    pub minor_ver: u16,
    /// Filesystem block size in bytes (`1 << log_blocksize`).
    pub block_size: u32,
    /// Total number of blocks in the F2FS volume.
    pub block_count: u64,
    /// Total number of sections.
    pub section_count: u32,
    /// Total number of segments.
    pub segment_count: u32,
    /// Starting block address of the checkpoint (CP) area.
    pub cp_blkaddr: u32,
    /// Starting block address of the segment information table (SIT).
    pub sit_blkaddr: u32,
    /// Starting block address of the node address table (NAT).
    pub nat_blkaddr: u32,
    /// Starting block address of the segment summary area (SSA).
    pub ssa_blkaddr: u32,
    /// Starting block address of the main data/node area.
    pub main_blkaddr: u32,
    /// Root directory inode number.
    pub root_ino: u32,
    /// Node inode number.
    pub node_ino: u32,
    /// Metadata inode number.
    pub meta_ino: u32,
    /// 16-byte filesystem UUID.
    pub uuid: [u8; 16],
    /// Feature flags bitmask (`F2FS_FEATURE_*`).
    pub feature: u32,
}

impl F2fsSuperblock {
    /// Parses and validates an F2FS superblock from at least `0x80` bytes.
    pub fn parse(sb: &[u8]) -> Result<Self, StorageError> {
        if sb.len() < 0x80 {
            return Err(StorageError::BufferTooSmall);
        }
        let magic = le_u32(sb, 0x00);
        if magic != F2FS_SUPER_MAGIC {
            return Err(StorageError::InvalidMagic);
        }
        let log_blocksize = le_u32(sb, 0x0C);
        if log_blocksize > 16 {
            return Err(StorageError::UnsupportedVersion);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb[0x6C..0x7C]);

        Ok(Self {
            magic,
            major_ver: le_u16(sb, 0x04),
            minor_ver: le_u16(sb, 0x06),
            block_size: 1u32 << log_blocksize,
            block_count: le_u64(sb, 0x24),
            section_count: le_u32(sb, 0x2C),
            segment_count: le_u32(sb, 0x30),
            cp_blkaddr: le_u32(sb, 0x4C),
            sit_blkaddr: le_u32(sb, 0x50),
            nat_blkaddr: le_u32(sb, 0x54),
            ssa_blkaddr: le_u32(sb, 0x58),
            main_blkaddr: le_u32(sb, 0x5C),
            root_ino: le_u32(sb, 0x60),
            node_ino: le_u32(sb, 0x64),
            meta_ino: le_u32(sb, 0x68),
            uuid,
            feature: le_u32(sb, 0x7C),
        })
    }

    /// True if F2FS file-based encryption (FBE / inlinecrypt) is enabled on this volume.
    pub fn has_fbe_encrypt(&self) -> bool {
        (self.feature & F2FS_FEATURE_ENCRYPT) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_VERITY` is enabled.
    pub fn has_verity(&self) -> bool {
        (self.feature & F2FS_FEATURE_VERITY) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_SB_CHKSUM` is enabled.
    pub fn has_sb_checksum(&self) -> bool {
        (self.feature & F2FS_FEATURE_SB_CHKSUM) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_CASEFOLD` is enabled.
    pub fn has_casefold(&self) -> bool {
        (self.feature & F2FS_FEATURE_CASEFOLD) != 0
    }
}

/// Stateless helper for probing F2FS superblocks over a [`BlockDevice`].
pub struct F2fsProbe;

impl F2fsProbe {
    /// Read and validate an F2FS superblock at `start_lba`.
    pub fn probe<D: BlockDevice + ?Sized>(
        dev: &mut D,
        start_lba: u64,
    ) -> Result<F2fsSuperblock, StorageError> {
        let bs = dev.block_size();
        let need = F2FS_SUPER_OFFSET + 0x100;
        let mut buf = [0u8; 4096];
        if bs == 0 {
            return Err(StorageError::UnsupportedVersion);
        }
        let blocks = need.div_ceil(bs);
        if blocks * bs > buf.len() {
            return Err(StorageError::BufferTooSmall);
        }
        dev.read_blocks(start_lba, &mut buf[..blocks * bs])?;
        F2fsSuperblock::parse(&buf[F2FS_SUPER_OFFSET..F2FS_SUPER_OFFSET + 0x100])
    }
}

#[inline]
fn le_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn le_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn le_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
