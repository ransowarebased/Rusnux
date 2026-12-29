//! Clean-room, `#![no_std]`, zero-external-dep read-only `ext4` filesystem reader.
//!
//! Works over any [`BlockDevice`] (eMMC, SD, virtio-blk, or [`crate::RamBlockDevice`]).
//! Zero Linux code dependencies and zero SoC-specific constants.

use crate::{BlockDevice, StorageError};

/// Byte offset of the primary ext4 superblock from the start of the partition.
pub const EXT4_SUPER_OFFSET: usize = 1024;
/// Size in bytes of the ext4 superblock structure.
pub const EXT4_SUPER_SIZE: usize = 1024;
/// Little-endian ext4/ext3/ext2 superblock magic number (`0xEF53`).
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;

/// Maximum ext4 block size supported by stack-buffered no-alloc operations.
pub const EXT4_MAX_BLOCK_SIZE: usize = 4096;

/// Well-known root directory inode number.
pub const EXT4_ROOT_INO: u32 = 2;

// Feature flags.
/// Directory entries store the file type byte (`ext4_dir_entry_2`).
pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
/// Files use extent trees instead of legacy indirect block maps.
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
/// Filesystem supports 64-bit block counts and 64-byte group descriptors.
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;
/// Filesystem uses ext4 file-based encryption (FBE).
pub const EXT4_FEATURE_INCOMPAT_ENCRYPT: u32 = 0x10000;
/// Metadata structures carry CRC32C checksums.
pub const EXT4_FEATURE_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;

// Inode mode masks / file types.
/// Bitmask extracting the POSIX file type field from `i_mode`.
pub const S_IFMT: u16 = 0xF000;
/// Named pipe (FIFO) file type bit pattern.
pub const S_IFIFO: u16 = 0x1000;
/// Character device file type bit pattern.
pub const S_IFCHR: u16 = 0x2000;
/// Directory file type bit pattern.
pub const S_IFDIR: u16 = 0x4000;
/// Block device file type bit pattern.
pub const S_IFBLK: u16 = 0x6000;
/// Regular file type bit pattern.
pub const S_IFREG: u16 = 0x8000;
/// Symbolic link file type bit pattern.
pub const S_IFLNK: u16 = 0xA000;
/// UNIX domain socket file type bit pattern.
pub const S_IFSOCK: u16 = 0xC000;

// Inode flags.
/// Inode stores block mappings as an extent tree inside `i_block`.
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
/// Inode stores small file or directory payload inline inside the inode.
pub const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

// Extent tree constants.
/// Magic number at offset 0 of every `ext4_extent_header` (`0xF30A`).
pub const EXT4_EXTENT_MAGIC: u16 = 0xF30A;
/// Size in bytes of an `ext4_extent_header`.
pub const EXT4_EXTENT_HEADER_SIZE: usize = 12;
/// Size in bytes of an `ext4_extent` or `ext4_extent_idx` entry.
pub const EXT4_EXTENT_ENTRY_SIZE: usize = 12;
/// Maximum length of an initialized extent; values above this mark unwritten extents.
pub const EXT4_INIT_MAX_LEN: u16 = 32768;
/// Maximum permitted extent tree depth enforced during traversal.
pub const EXT4_MAX_EXTENT_DEPTH: u16 = 8;

// Legacy direct block pointers count.
/// Number of direct block pointers in a legacy ext2/ext3/ext4 inode.
pub const EXT4_NDIR_BLOCKS: usize = 12;
/// Index of the single-indirect block pointer in `i_block`.
pub const EXT4_IND_BLOCK: usize = 12;

// Directory entry file types (`ext4_dir_entry_2.file_type`).
/// Unknown directory entry file type.
pub const EXT4_FT_UNKNOWN: u8 = 0;
/// Regular file directory entry.
pub const EXT4_FT_REG_FILE: u8 = 1;
/// Directory entry referencing a subdirectory.
pub const EXT4_FT_DIR: u8 = 2;
/// Character device directory entry.
pub const EXT4_FT_CHRDEV: u8 = 3;
/// Block device directory entry.
pub const EXT4_FT_BLKDEV: u8 = 4;
/// Named pipe (FIFO) directory entry.
pub const EXT4_FT_FIFO: u8 = 5;
/// Socket directory entry.
pub const EXT4_FT_SOCK: u8 = 6;
/// Symbolic link directory entry.
pub const EXT4_FT_SYMLINK: u8 = 7;

// Maximum inline (fast) symlink length stored directly inside `i_block[60]`.
/// Maximum byte length of a fast inline symlink stored inside `i_block[0..60]`.
pub const EXT4_FAST_SYMLINK_MAX: usize = 60;
/// Maximum path length supported by stack-buffered no-alloc symlink resolution.
pub const EXT4_MAX_PATH_LEN: usize = 512;

mod extents;
#[path = "super.rs"]
mod superblock;

pub use extents::*;
pub use superblock::Ext4Superblock;

/// Parsed Block Group Descriptor (32-byte or 64-byte on-disk layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4GroupDesc {
    /// Physical block address of the block allocation bitmap.
    pub block_bitmap: u64,
    /// Physical block address of the inode allocation bitmap.
    pub inode_bitmap: u64,
    /// Starting physical block address of the inode table.
    pub inode_table: u64,
    /// Number of free blocks in this group.
    pub free_blocks_count: u32,
    /// Number of free inodes in this group.
    pub free_inodes_count: u32,
    /// Number of directories allocated in this group.
    pub used_dirs_count: u32,
}

impl Ext4GroupDesc {
    /// Parses a 32-byte (or 64-byte when `is_64bit` is true) block group descriptor.
    pub fn parse(raw: &[u8], is_64bit: bool) -> Result<Self, StorageError> {
        if raw.len() < 32 {
            return Err(StorageError::BufferTooSmall);
        }
        let has_hi = is_64bit && raw.len() >= 64;

        let block_bitmap_lo = u64::from(le_u32(raw, 0x00));
        let inode_bitmap_lo = u64::from(le_u32(raw, 0x04));
        let inode_table_lo = u64::from(le_u32(raw, 0x08));
        let free_blocks_lo = u32::from(le_u16(raw, 0x0C));
        let free_inodes_lo = u32::from(le_u16(raw, 0x0E));
        let used_dirs_lo = u32::from(le_u16(raw, 0x10));

        let (block_bitmap_hi, inode_bitmap_hi, inode_table_hi, free_blocks_hi, free_inodes_hi, used_dirs_hi) =
            if has_hi {
                (
                    u64::from(le_u32(raw, 0x20)),
                    u64::from(le_u32(raw, 0x24)),
                    u64::from(le_u32(raw, 0x28)),
                    u32::from(le_u16(raw, 0x2C)),
                    u32::from(le_u16(raw, 0x2E)),
                    u32::from(le_u16(raw, 0x30)),
                )
            } else {
                (0, 0, 0, 0, 0, 0)
            };

        Ok(Self {
            block_bitmap: (block_bitmap_hi << 32) | block_bitmap_lo,
            inode_bitmap: (inode_bitmap_hi << 32) | inode_bitmap_lo,
            inode_table: (inode_table_hi << 32) | inode_table_lo,
            free_blocks_count: (free_blocks_hi << 16) | free_blocks_lo,
            free_inodes_count: (free_inodes_hi << 16) | free_inodes_lo,
            used_dirs_count: (used_dirs_hi << 16) | used_dirs_lo,
        })
    }
}

/// Parsed ext4 inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4Inode {
    /// File type and permission bits (`S_IF* | mode`).
    pub mode: u16,
    /// Owning user ID (32-bit combined `uid_lo | uid_hi << 16`).
    pub uid: u32,
    /// Owning group ID (32-bit combined `gid_lo | gid_hi << 16`).
    pub gid: u32,
    /// Logical file size in bytes (64-bit for regular files).
    pub size: u64,
    /// Hard link count.
    pub links_count: u16,
    /// Lower 32 bits of the allocated 512-byte sector count.
    pub blocks_lo: u32,
    /// Inode flags (`EXT4_*_FL`).
    pub flags: u32,
    /// Physical block address of the extended attribute (ACL) block, if any.
    pub file_acl: u64,
    /// Raw 60-byte `i_block` payload (extent tree root, legacy pointers, or fast symlink).
    pub block: [u8; 60],
}

impl Ext4Inode {
    /// Parses an on-disk ext4 inode from at least 128 bytes.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < 128 {
            return Err(StorageError::BufferTooSmall);
        }
        let mode = le_u16(raw, 0x00);
        let uid_lo = u32::from(le_u16(raw, 0x02));
        let size_lo = u64::from(le_u32(raw, 0x04));
        let gid_lo = u32::from(le_u16(raw, 0x18));
        let links_count = le_u16(raw, 0x1A);
        let blocks_lo = le_u32(raw, 0x1C);
        let flags = le_u32(raw, 0x20);
        let mut block = [0u8; 60];
        block.copy_from_slice(&raw[0x28..0x64]);
        let file_acl_lo = u64::from(le_u32(raw, 0x68));
        let size_high = u64::from(le_u32(raw, 0x6C));
        let file_acl_hi = u64::from(le_u16(raw, 0x76));
        let uid_hi = u32::from(le_u16(raw, 0x78));
        let gid_hi = u32::from(le_u16(raw, 0x7A));

        // `i_size_high` (0x6C) is only defined for regular files; for other
        // types (notably directories) it holds legacy `i_dir_acl`.
        let size = if (mode & S_IFMT) == S_IFREG {
            (size_high << 32) | size_lo
        } else {
            size_lo
        };

        Ok(Self {
            mode,
            uid: (uid_hi << 16) | uid_lo,
            gid: (gid_hi << 16) | gid_lo,
            size,
            links_count,
            blocks_lo,
            flags,
            file_acl: (file_acl_hi << 32) | file_acl_lo,
            block,
        })
    }

    /// Returns `true` if the inode represents a directory.
    pub fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    /// Returns `true` if the inode represents a regular file.
    pub fn is_file(&self) -> bool {
        (self.mode & S_IFMT) == S_IFREG
    }

    /// Returns `true` if the inode represents a symbolic link.
    pub fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    /// Returns `true` if the inode maps blocks using an extent tree.
    pub fn uses_extents(&self) -> bool {
        (self.flags & EXT4_EXTENTS_FL) != 0
    }

    /// Return legacy direct block pointer `i_block[idx]` (`idx < 15`).
    pub fn direct_block(&self, idx: usize) -> u32 {
        le_u32(&self.block, idx * 4)
    }
}

/// Borrowed directory entry yielded from `ext4_dir_entry_2` scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4DirEntry<'a> {
    /// Target inode number referenced by this entry.
    pub inode: u32,
    /// Directory entry file type byte (`EXT4_FT_*`).
    pub file_type: u8,
    /// Raw entry filename bytes (not NUL-terminated).
    pub name: &'a [u8],
}

impl<'a> Ext4DirEntry<'a> {
    /// Returns the entry filename decoded as UTF-8, or `""` if invalid UTF-8.
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(self.name).unwrap_or("")
    }

    /// Returns `true` if `file_type` is [`EXT4_FT_DIR`].
    pub fn is_dir(&self) -> bool {
        self.file_type == EXT4_FT_DIR
    }

    /// Returns `true` if `file_type` is [`EXT4_FT_REG_FILE`].
    pub fn is_file(&self) -> bool {
        self.file_type == EXT4_FT_REG_FILE
    }

    /// Returns `true` if `file_type` is [`EXT4_FT_SYMLINK`].
    pub fn is_symlink(&self) -> bool {
        self.file_type == EXT4_FT_SYMLINK
    }
}

/// Backward-compatible static ext4 helper/prober.
pub struct Ext4Reader;

impl Ext4Reader {
    /// Read and validate an ext4 superblock starting at partition `start_lba`.
    pub fn probe<D: BlockDevice + ?Sized>(
        dev: &mut D,
        start_lba: u64,
    ) -> Result<Ext4Superblock, StorageError> {
        let bs = dev.block_size();
        let need = EXT4_SUPER_OFFSET + EXT4_SUPER_SIZE;
        if bs == 0 || need > EXT4_MAX_BLOCK_SIZE {
            return Err(StorageError::UnsupportedVersion);
        }
        let blocks = need.div_ceil(bs);
        let mut buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        let total = blocks
            .checked_mul(bs)
            .ok_or(StorageError::UnsupportedVersion)?;
        if total > buf.len() {
            return Err(StorageError::BufferTooSmall);
        }
        dev.read_blocks(start_lba, &mut buf[..total])?;
        Ext4Superblock::parse(&buf[EXT4_SUPER_OFFSET..EXT4_SUPER_OFFSET + EXT4_SUPER_SIZE])
    }

    /// Mount a read-only ext4 volume starting at partition `start_lba`.
    pub fn mount<'a, D: BlockDevice + ?Sized>(
        dev: &'a mut D,
        start_lba: u64,
    ) -> Result<Ext4Volume<'a, D>, StorageError> {
        Ext4Volume::mount(dev, start_lba)
    }
}

/// Mounted read-only ext4 filesystem over any [`BlockDevice`].
pub struct Ext4Volume<'a, D: BlockDevice + ?Sized> {
    dev: &'a mut D,
    start_lba: u64,
    sb: Ext4Superblock,
}

impl<'a, D: BlockDevice + ?Sized> Ext4Volume<'a, D> {
    /// Probe, validate, and mount an ext4 volume starting at `start_lba`.
    pub fn mount(dev: &'a mut D, start_lba: u64) -> Result<Self, StorageError> {
        let sb = Ext4Reader::probe(dev, start_lba)?;
        let fs_bs = sb.block_size as usize;
        if !fs_bs.is_power_of_two() || !(1024..=EXT4_MAX_BLOCK_SIZE).contains(&fs_bs) {
            return Err(StorageError::UnsupportedVersion);
        }
        let dev_bs = dev.block_size();
        if dev_bs == 0 || dev_bs > EXT4_MAX_BLOCK_SIZE {
            return Err(StorageError::UnsupportedVersion);
        }
        if !((fs_bs >= dev_bs && fs_bs % dev_bs == 0) || (fs_bs < dev_bs && dev_bs % fs_bs == 0)) {
            return Err(StorageError::UnsupportedVersion);
        }
        if sb.blocks_per_group == 0
            || sb.inodes_per_group == 0
            || (sb.inode_size as usize) < 128
            || (sb.inode_size as usize) > fs_bs
            || (sb.desc_size as usize) < 32
            || (sb.desc_size as usize) > fs_bs
        {
            return Err(StorageError::CorruptMetadata);
        }
        Ok(Self { dev, start_lba, sb })
    }

    /// Returns a reference to the parsed volume superblock.
    pub fn superblock(&self) -> &Ext4Superblock {
        &self.sb
    }

    /// Returns the filesystem logical block size in bytes.
    pub fn block_size(&self) -> usize {
        self.sb.block_size as usize
    }

    /// Returns the starting device LBA where this ext4 volume begins.
    pub fn start_lba(&self) -> u64 {
        self.start_lba
    }

    /// Read a single physical filesystem block into `out[..block_size]`.
    pub fn read_block(&mut self, fs_block: u64, out: &mut [u8]) -> Result<(), StorageError> {
        let fs_bs = self.sb.block_size as usize;
        if out.len() < fs_bs {
            return Err(StorageError::BufferTooSmall);
        }
        if fs_block >= self.sb.blocks_count {
            return Err(StorageError::OutOfBounds);
        }
        read_fs_block(
            self.dev,
            self.start_lba,
            fs_bs,
            fs_block,
            &mut out[..fs_bs],
        )
    }

    /// Read and parse block group descriptor `group_idx`.
    pub fn read_group_desc(&mut self, group_idx: u32) -> Result<Ext4GroupDesc, StorageError> {
        if group_idx >= self.sb.groups_count() {
            return Err(StorageError::OutOfBounds);
        }
        let fs_bs = self.sb.block_size as usize;
        let desc_size = self.sb.desc_size as usize;
        let bgdt_start_block = u64::from(self.sb.first_data_block) + 1;
        let byte_off = u64::from(group_idx)
            .checked_mul(desc_size as u64)
            .ok_or(StorageError::OutOfBounds)?;
        let blk = bgdt_start_block
            .checked_add(byte_off / fs_bs as u64)
            .ok_or(StorageError::OutOfBounds)?;
        let off = (byte_off % fs_bs as u64) as usize;
        if off + desc_size > fs_bs {
            return Err(StorageError::CorruptMetadata);
        }
        let mut buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        self.read_block(blk, &mut buf)?;
        Ext4GroupDesc::parse(&buf[off..off + desc_size], self.sb.is_64bit())
    }

    /// Read and parse inode `inode_num` (1-indexed).
    pub fn read_inode(&mut self, inode_num: u32) -> Result<Ext4Inode, StorageError> {
        if inode_num == 0 || inode_num > self.sb.inodes_count {
            return Err(StorageError::OutOfBounds);
        }
        let ipg = self.sb.inodes_per_group;
        let group = (inode_num - 1) / ipg;
        let index = (inode_num - 1) % ipg;
        let gd = self.read_group_desc(group)?;

        let fs_bs = self.sb.block_size as usize;
        let inode_size = self.sb.inode_size as usize;
        let byte_off = u64::from(index)
            .checked_mul(inode_size as u64)
            .ok_or(StorageError::OutOfBounds)?;
        let blk = gd
            .inode_table
            .checked_add(byte_off / fs_bs as u64)
            .ok_or(StorageError::OutOfBounds)?;
        let off = (byte_off % fs_bs as u64) as usize;
        if off + inode_size > fs_bs {
            return Err(StorageError::CorruptMetadata);
        }
        let mut buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        self.read_block(blk, &mut buf)?;
        Ext4Inode::parse(&buf[off..off + inode_size])
    }

    /// Map a logical block index of `inode` to physical block(s) or a zero/sparse run.
    pub fn map_logical_block(
        &mut self,
        inode: &Ext4Inode,
        logical_block: u32,
    ) -> Result<BlockMapping, StorageError> {
        if inode.uses_extents() {
            self.walk_extents(inode, logical_block)
        } else {
            self.map_legacy_block(inode, logical_block)
        }
    }

    fn walk_extents(
        &mut self,
        inode: &Ext4Inode,
        target: u32,
    ) -> Result<BlockMapping, StorageError> {
        let mut node_buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        let fs_bs = self.sb.block_size as usize;
        let mut node_slice_len = inode.block.len();
        node_buf[..node_slice_len].copy_from_slice(&inode.block);
        let mut prev_depth: Option<u16> = None;

        loop {
            let hdr = Ext4ExtentHeader::parse(&node_buf[..node_slice_len])?;
            if let Some(pd) = prev_depth {
                if hdr.depth >= pd {
                    return Err(StorageError::CorruptMetadata);
                }
            }
            prev_depth = Some(hdr.depth);

            if hdr.entries == 0 {
                return Ok(BlockMapping::Zero { count: 1 });
            }

            if hdr.depth == 0 {
                let mut prev_end: Option<u32> = None;
                for i in 0..hdr.entries as usize {
                    let off = EXT4_EXTENT_HEADER_SIZE + i * EXT4_EXTENT_ENTRY_SIZE;
                    let ext = Ext4Extent::parse(&node_buf[off..off + EXT4_EXTENT_ENTRY_SIZE])?;
                    if ext.len == 0 {
                        continue;
                    }
                    let ext_start = ext.logical_block;
                    let ext_end = ext_start.saturating_add(u32::from(ext.len));
                    if target < ext_start {
                        // Target falls in a sparse hole before this extent.
                        let _ = prev_end;
                        return Ok(BlockMapping::Zero {
                            count: ext_start - target,
                        });
                    }
                    if target >= ext_start && target < ext_end {
                        let delta = target - ext_start;
                        let remain = ext_end - target;
                        return if ext.initialized {
                            Ok(BlockMapping::Data {
                                phys_block: ext
                                    .phys_start
                                    .checked_add(u64::from(delta))
                                    .ok_or(StorageError::CorruptMetadata)?,
                                count: remain,
                            })
                        } else {
                            // Uninitialized / unwritten extents MUST read as zeroes.
                            Ok(BlockMapping::Zero { count: remain })
                        };
                    }
                    prev_end = Some(ext_end);
                }
                return Ok(BlockMapping::Zero { count: 1 });
            }

            // Internal node (`hdr.depth >= 1`): choose the last index entry with `ei_block <= target`.
            let mut chosen: Option<Ext4ExtentIdx> = None;
            for i in 0..hdr.entries as usize {
                let off = EXT4_EXTENT_HEADER_SIZE + i * EXT4_EXTENT_ENTRY_SIZE;
                let idx = Ext4ExtentIdx::parse(&node_buf[off..off + EXT4_EXTENT_ENTRY_SIZE])?;
                if idx.logical_block <= target {
                    chosen = Some(idx);
                } else {
                    break;
                }
            }
            let Some(next) = chosen else {
                // Target precedes the first index entry -> sparse hole.
                return Ok(BlockMapping::Zero { count: 1 });
            };
            self.read_block(next.leaf_block, &mut node_buf)?;
            node_slice_len = fs_bs;
        }
    }

    fn map_legacy_block(
        &mut self,
        inode: &Ext4Inode,
        logical_block: u32,
    ) -> Result<BlockMapping, StorageError> {
        let idx = logical_block as usize;
        if idx < EXT4_NDIR_BLOCKS {
            let phys = inode.direct_block(idx);
            return if phys == 0 {
                Ok(BlockMapping::Zero { count: 1 })
            } else {
                Ok(BlockMapping::Data {
                    phys_block: u64::from(phys),
                    count: 1,
                })
            };
        }

        // Single-indirect block support (`i_block[12]`).
        let fs_bs = self.sb.block_size as usize;
        let ptrs_per_block = fs_bs / 4;
        let ind_idx = idx - EXT4_NDIR_BLOCKS;
        if ind_idx < ptrs_per_block {
            let ind_block = inode.direct_block(EXT4_IND_BLOCK);
            if ind_block == 0 {
                return Ok(BlockMapping::Zero { count: 1 });
            }
            let mut buf = [0u8; EXT4_MAX_BLOCK_SIZE];
            self.read_block(u64::from(ind_block), &mut buf)?;
            let phys = le_u32(&buf, ind_idx * 4);
            return if phys == 0 {
                Ok(BlockMapping::Zero { count: 1 })
            } else {
                Ok(BlockMapping::Data {
                    phys_block: u64::from(phys),
                    count: 1,
                })
            };
        }

        Err(StorageError::UnsupportedVersion)
    }

    /// Read bytes from `inode_num` starting at byte `offset` into `out_buf`.
    /// Returns the number of bytes actually read (clamped at EOF).
    pub fn read_inode_data(
        &mut self,
        inode_num: u32,
        offset: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        let inode = self.read_inode(inode_num)?;
        self.read_inode_range(&inode, offset, out_buf)
    }

    /// Read up to `out.len()` bytes from an already-parsed `inode` starting at
    /// `offset` directly via extent/block mapping (no reads from offset 0).
    ///
    /// Returns `Ok(0)` when `out` is empty or `offset >= inode.size`. Sparse
    /// holes and uninitialized extents are zero-filled, and reads spanning
    /// block boundaries are handled seamlessly.
    pub fn read_inode_range(
        &mut self,
        inode: &Ext4Inode,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, StorageError> {
        if out.is_empty() || offset >= inode.size {
            return Ok(0);
        }
        let fs_bs = self.sb.block_size as usize;
        let fs_bs_u64 = fs_bs as u64;
        let remain_file = inode.size - offset;
        let to_read = if remain_file < out.len() as u64 {
            remain_file as usize
        } else {
            out.len()
        };

        let mut block_buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        let mut cached: Option<(u32, BlockMapping)> = None;
        let mut copied = 0usize;

        while copied < to_read {
            let cur_off = offset + copied as u64;
            let lblock_u64 = cur_off / fs_bs_u64;
            if lblock_u64 > u64::from(u32::MAX) {
                return Err(StorageError::OutOfBounds);
            }
            let lblock = lblock_u64 as u32;
            let in_block = (cur_off % fs_bs_u64) as usize;
            let chunk = core::cmp::min(fs_bs - in_block, to_read - copied);

            let mapping = if let Some((start, map)) = cached {
                let len = match map {
                    BlockMapping::Data { count, .. } | BlockMapping::Zero { count } => count,
                };
                if lblock >= start && lblock < start.saturating_add(len) {
                    let delta = lblock - start;
                    match map {
                        BlockMapping::Data { phys_block, count } => BlockMapping::Data {
                            phys_block: phys_block + u64::from(delta),
                            count: count - delta,
                        },
                        BlockMapping::Zero { count } => BlockMapping::Zero {
                            count: count - delta,
                        },
                    }
                } else {
                    let m = self.map_logical_block(inode, lblock)?;
                    cached = Some((lblock, m));
                    m
                }
            } else {
                let m = self.map_logical_block(inode, lblock)?;
                cached = Some((lblock, m));
                m
            };

            match mapping {
                BlockMapping::Zero { .. } => {
                    out[copied..copied + chunk].fill(0);
                }
                BlockMapping::Data { phys_block, .. } => {
                    if in_block == 0 && chunk == fs_bs {
                        // Zero-copy direct read into caller buffer for full aligned blocks.
                        self.read_block(phys_block, &mut out[copied..copied + fs_bs])?;
                    } else {
                        self.read_block(phys_block, &mut block_buf)?;
                        out[copied..copied + chunk]
                            .copy_from_slice(&block_buf[in_block..in_block + chunk]);
                    }
                }
            }
            copied += chunk;
        }

        Ok(copied)
    }

    /// Scan all directory entries in `dir_inode_num`, invoking `cb` for each live entry
    /// (skipping deleted slots with `inode == 0`). Returns the number of live entries visited.
    pub fn list_dir<F>(&mut self, dir_inode_num: u32, mut cb: F) -> Result<usize, StorageError>
    where
        F: FnMut(&Ext4DirEntry<'_>),
    {
        let inode = self.read_inode(dir_inode_num)?;
        if !inode.is_dir() {
            return Err(StorageError::NotADirectory);
        }
        let fs_bs = self.sb.block_size as usize;
        let fs_bs_u64 = fs_bs as u64;
        let num_blocks = inode.size.div_ceil(fs_bs_u64);
        let mut block_buf = [0u8; EXT4_MAX_BLOCK_SIZE];
        let mut count = 0usize;

        for lb in 0..num_blocks {
            if lb > u64::from(u32::MAX) {
                return Err(StorageError::OutOfBounds);
            }
            let mapping = self.map_logical_block(&inode, lb as u32)?;
            match mapping {
                BlockMapping::Zero { .. } => continue,
                BlockMapping::Data { phys_block, .. } => {
                    self.read_block(phys_block, &mut block_buf)?;
                }
            }

            let mut off = 0usize;
            while off + 8 <= fs_bs {
                let entry_ino = le_u32(&block_buf, off);
                let rec_len = le_u16(&block_buf, off + 4) as usize;
                let name_len = block_buf[off + 6] as usize;
                let file_type = block_buf[off + 7];

                if rec_len < 8 || (rec_len & 3) != 0 || off + rec_len > fs_bs {
                    return Err(StorageError::CorruptMetadata);
                }
                if entry_ino != 0 {
                    if 8 + name_len > rec_len {
                        return Err(StorageError::CorruptMetadata);
                    }
                    let entry = Ext4DirEntry {
                        inode: entry_ino,
                        file_type,
                        name: &block_buf[off + 8..off + 8 + name_len],
                    };
                    cb(&entry);
                    count += 1;
                }
                off += rec_len;
            }
        }
        Ok(count)
    }

    /// Lookup a single entry `name` inside directory `dir_inode_num`.
    pub fn lookup_in_dir(
        &mut self,
        dir_inode_num: u32,
        name: &str,
    ) -> Result<u32, StorageError> {
        let target = name.as_bytes();
        if target.is_empty() || target.len() > 255 {
            return Err(StorageError::InvalidPath);
        }
        let mut found: Option<u32> = None;
        self.list_dir(dir_inode_num, |entry| {
            if found.is_none() && entry.name == target {
                found = Some(entry.inode);
            }
        })?;
        found.ok_or(StorageError::NotFound)
    }

    /// Resolve a path (e.g. `"/system/build.prop"`) starting from root inode `2`.
    /// Handles leading and repeated slashes.
    pub fn lookup_path(&mut self, path: &str) -> Result<u32, StorageError> {
        let mut current = EXT4_ROOT_INO;
        for component in path.split('/') {
            if component.is_empty() {
                continue;
            }
            current = self.lookup_in_dir(current, component)?;
        }
        Ok(current)
    }

    /// Resolve `path` following intermediate and final symbolic links (up to
    /// `max_hops` expansions), returning `(resolved_path_len, final_inode)`
    /// with the normalized absolute UTF-8 path written to `out_path`.
    ///
    /// Zero heap allocation (`no_std`, fixed stack buffers of
    /// [`EXT4_MAX_PATH_LEN`] bytes). Handles both absolute (`/system/bin`) and
    /// relative symlink targets as well as `.` and `..` components. Returns
    /// [`StorageError::InvalidPath`] if symlink expansion exceeds `max_hops`
    /// (preventing loops), if a symlink target is empty, or if a component is
    /// invalid UTF-8; returns [`StorageError::BufferTooSmall`] if `out_path` or
    /// the internal path buffer is too small.
    pub fn resolve_path_follow(
        &mut self,
        path: &str,
        max_hops: usize,
        out_path: &mut [u8],
    ) -> Result<(usize, Ext4Inode), StorageError> {
        let path_bytes = path.as_bytes();
        if path_bytes.len() > EXT4_MAX_PATH_LEN {
            return Err(StorageError::BufferTooSmall);
        }

        let mut cur_buf = [0u8; EXT4_MAX_PATH_LEN];
        let mut cur_len = 0usize;
        let mut cur_ino = EXT4_ROOT_INO;

        let mut pending = [0u8; EXT4_MAX_PATH_LEN];
        let mut pending_pos = 0usize;
        let mut pending_len = path_bytes.len();
        pending[..pending_len].copy_from_slice(path_bytes);

        let mut link_buf = [0u8; EXT4_MAX_PATH_LEN];
        let mut hops = 0usize;

        loop {
            while pending_pos < pending_len && pending[pending_pos] == b'/' {
                pending_pos += 1;
            }
            if pending_pos == pending_len {
                if cur_len == 0 {
                    cur_buf[0] = b'/';
                    cur_len = 1;
                }
                if out_path.len() < cur_len {
                    return Err(StorageError::BufferTooSmall);
                }
                out_path[..cur_len].copy_from_slice(&cur_buf[..cur_len]);
                let inode = self.read_inode(cur_ino)?;
                return Ok((cur_len, inode));
            }

            let start = pending_pos;
            while pending_pos < pending_len && pending[pending_pos] != b'/' {
                pending_pos += 1;
            }
            let comp = &pending[start..pending_pos];

            if comp == b"." {
                continue;
            }
            if comp == b".." {
                if cur_len > 0 {
                    let parent_ino = self.lookup_in_dir(cur_ino, "..")?;
                    while cur_len > 0 && cur_buf[cur_len - 1] != b'/' {
                        cur_len -= 1;
                    }
                    if cur_len > 0 && cur_buf[cur_len - 1] == b'/' {
                        cur_len -= 1;
                    }
                    cur_ino = parent_ino;
                }
                continue;
            }

            let comp_str = core::str::from_utf8(comp).map_err(|_| StorageError::InvalidPath)?;
            let next_ino = self.lookup_in_dir(cur_ino, comp_str)?;
            let next_inode = self.read_inode(next_ino)?;

            if next_inode.is_symlink() {
                if hops >= max_hops {
                    return Err(StorageError::InvalidPath);
                }
                hops += 1;
                let link_len = self.read_symlink_inner(&next_inode, &mut link_buf)?;
                if link_len == 0 {
                    return Err(StorageError::InvalidPath);
                }
                let rem_len = pending_len - pending_pos;
                let sep_len = usize::from(rem_len > 0);
                let new_len = link_len
                    .checked_add(sep_len)
                    .and_then(|v| v.checked_add(rem_len))
                    .ok_or(StorageError::BufferTooSmall)?;
                if new_len > pending.len() {
                    return Err(StorageError::BufferTooSmall);
                }
                if rem_len > 0 {
                    pending.copy_within(pending_pos..pending_len, link_len + sep_len);
                    pending[link_len] = b'/';
                }
                pending[..link_len].copy_from_slice(&link_buf[..link_len]);
                pending_pos = 0;
                pending_len = new_len;

                if link_buf[0] == b'/' {
                    cur_len = 0;
                    cur_ino = EXT4_ROOT_INO;
                }
            } else {
                let needed = cur_len
                    .checked_add(1)
                    .and_then(|v| v.checked_add(comp.len()))
                    .ok_or(StorageError::BufferTooSmall)?;
                if needed > cur_buf.len() {
                    return Err(StorageError::BufferTooSmall);
                }
                cur_buf[cur_len] = b'/';
                cur_buf[cur_len + 1..needed].copy_from_slice(comp);
                cur_len = needed;
                cur_ino = next_ino;
            }
        }
    }

    /// Resolve `path` and return its parsed [`Ext4Inode`] metadata without reading file data.
    ///
    /// Note: [`Self::lookup_path`] does not follow symlinks; if the final component is a
    /// symlink, the symlink inode itself is returned (check [`Ext4Inode::is_symlink`] /
    /// [`Ext4Inode::is_file`]).
    pub fn stat_path(&mut self, path: &str) -> Result<Ext4Inode, StorageError> {
        let ino = self.lookup_path(path)?;
        self.read_inode(ino)
    }

    /// Read bytes from the file resolved by `path` starting at `offset` into `out_buf`.
    pub fn read_file_by_path(
        &mut self,
        path: &str,
        offset: u64,
        out_buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        let ino = self.lookup_path(path)?;
        let inode = self.read_inode(ino)?;
        if inode.is_dir() {
            return Err(StorageError::IsADirectory);
        }
        self.read_inode_range(&inode, offset, out_buf)
    }

    /// Read up to `out.len()` bytes from the beginning of the file at `path`.
    ///
    /// Succeeds even when the file is larger than `out.len()`, returning
    /// `(bytes_read, total_file_size)`. Callers on constrained early heaps can
    /// inspect headers (e.g., ELF or `precompiled_sepolicy`) or pass `&mut []`
    /// to query the size before deciding whether to allocate.
    ///
    /// Note: [`Self::lookup_path`] does not follow symlinks.
    pub fn read_file_prefix_by_path(
        &mut self,
        path: &str,
        out: &mut [u8],
    ) -> Result<(usize, u64), StorageError> {
        let inode = self.stat_path(path)?;
        if inode.is_dir() {
            return Err(StorageError::IsADirectory);
        }
        let read = self.read_inode_range(&inode, 0, out)?;
        Ok((read, inode.size))
    }

    /// Read a symlink target into `out_buf`.
    /// Supports both fast inline symlinks (`<= 60` bytes inside `i_block`) and block-backed symlinks.
    pub fn read_symlink(
        &mut self,
        inode_num: u32,
        out_buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        let inode = self.read_inode(inode_num)?;
        self.read_symlink_inner(&inode, out_buf)
    }

    fn read_symlink_inner(
        &mut self,
        inode: &Ext4Inode,
        out_buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        if !inode.is_symlink() {
            return Err(StorageError::NotASymlink);
        }
        let len = usize::try_from(inode.size).map_err(|_| StorageError::BufferTooSmall)?;
        if out_buf.len() < len {
            return Err(StorageError::BufferTooSmall);
        }
        let ea_sectors = if inode.file_acl != 0 {
            self.sb.block_size / 512
        } else {
            0
        };
        let is_fast = len <= EXT4_FAST_SYMLINK_MAX
            && !inode.uses_extents()
            && inode.blocks_lo <= ea_sectors;

        if is_fast {
            out_buf[..len].copy_from_slice(&inode.block[..len]);
            Ok(len)
        } else {
            self.read_inode_range(inode, 0, &mut out_buf[..len])
        }
    }
}

/// Summary returned by [`probe_ext4_paths`] after mounting and inspecting root inode `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ext4PathsSummary {
    /// Filesystem logical block size in bytes.
    pub block_size: u32,
    /// Total number of inodes declared in the superblock.
    pub inode_count: u32,
    /// Total number of blocks declared in the superblock.
    pub block_count: u64,
    /// Number of live directory entries found in `/`.
    pub dir_entry_count: usize,
    /// Number of requested probe paths that resolved successfully.
    pub matched_count: usize,
}

/// Strictly read-only ext4 root inspection helper over any [`BlockDevice`].
///
/// Validates the superblock, reads BGDT + root inode `2`, calls `log_entry(name, inode, file_type)`
/// for every live directory entry in `/`, and invokes `on_match(path, found)` for each entry in
/// `check_paths`.
pub fn probe_ext4_paths(
    dev: &mut dyn BlockDevice,
    check_paths: &[&str],
    mut log_entry: impl FnMut(&str, u32, u8),
    mut on_match: impl FnMut(&str, bool),
) -> Result<Ext4PathsSummary, StorageError> {
    let mut vol = Ext4Volume::mount(dev, 0)?;
    let sb = *vol.superblock();
    let dir_entry_count = vol.list_dir(EXT4_ROOT_INO, |entry| {
        log_entry(entry.name_str(), entry.inode, entry.file_type);
    })?;
    let mut matched_count = 0usize;
    for &path in check_paths {
        let found = vol.lookup_path(path).is_ok();
        if found {
            matched_count += 1;
        }
        on_match(path, found);
    }

    Ok(Ext4PathsSummary {
        block_size: sb.block_size,
        inode_count: sb.inodes_count,
        block_count: sb.blocks_count,
        dir_entry_count,
        matched_count,
    })
}

/// Summary returned by [`probe_ext4_root`] after mounting and inspecting root inode `2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ext4RootSummary {
    /// Filesystem logical block size in bytes.
    pub block_size: u32,
    /// Total number of inodes declared in the superblock.
    pub inode_count: u32,
    /// Total number of blocks declared in the superblock.
    pub block_count: u64,
    /// Number of live directory entries found in `/`.
    pub dir_entry_count: usize,
    /// `true` if `/system/bin/init` resolved successfully.
    pub has_system_bin_init: bool,
    /// `true` if `/system/build.prop` or `/build.prop` resolved successfully.
    pub has_build_prop: bool,
}

/// Compatibility wrapper around [`probe_ext4_paths`] checking Android root paths.
///
/// Prefer [`probe_ext4_paths`] for new callers so generic filesystem code stays
/// independent of userspace layout conventions.
pub fn probe_ext4_root(
    dev: &mut dyn BlockDevice,
    log_entry: impl FnMut(&str, u32, u8),
) -> Result<Ext4RootSummary, StorageError> {
    let mut has_system_bin_init = false;
    let mut has_build_prop = false;
    let summary = probe_ext4_paths(
        dev,
        &["/system/bin/init", "/system/build.prop", "/build.prop"],
        log_entry,
        |path, found| {
            if !found {
                return;
            }
            match path {
                "/system/bin/init" => has_system_bin_init = true,
                "/system/build.prop" | "/build.prop" => has_build_prop = true,
                _ => {}
            }
        },
    )?;

    Ok(Ext4RootSummary {
        block_size: summary.block_size,
        inode_count: summary.inode_count,
        block_count: summary.block_count,
        dir_entry_count: summary.dir_entry_count,
        has_system_bin_init,
        has_build_prop,
    })
}

fn read_fs_block<D: BlockDevice + ?Sized>(
    dev: &mut D,
    start_lba: u64,
    fs_bs: usize,
    fs_block: u64,
    out: &mut [u8],
) -> Result<(), StorageError> {
    let dev_bs = dev.block_size();
    if fs_bs >= dev_bs && fs_bs % dev_bs == 0 {
        let spb = (fs_bs / dev_bs) as u64;
        let lba = fs_block
            .checked_mul(spb)
            .and_then(|v| v.checked_add(start_lba))
            .ok_or(StorageError::OutOfBounds)?;
        dev.read_blocks(lba, &mut out[..fs_bs])
    } else if fs_bs < dev_bs && dev_bs % fs_bs == 0 {
        let ratio = (dev_bs / fs_bs) as u64;
        let dev_lba = start_lba
            .checked_add(fs_block / ratio)
            .ok_or(StorageError::OutOfBounds)?;
        let sub_off = ((fs_block % ratio) as usize) * fs_bs;
        let mut scratch = [0u8; EXT4_MAX_BLOCK_SIZE];
        if dev_bs > scratch.len() {
            return Err(StorageError::UnsupportedVersion);
        }
        dev.read_blocks(dev_lba, &mut scratch[..dev_bs])?;
        out[..fs_bs].copy_from_slice(&scratch[sub_off..sub_off + fs_bs]);
        Ok(())
    } else {
        Err(StorageError::UnsupportedVersion)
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
