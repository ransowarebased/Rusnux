//! Clean-room, `#![no_std]`, zero-external-dep read-only `dm-verity` block verifier.
//!
//! Verifies salted SHA-256 or SHA-1 Merkle tree blocks on every
//! [`BlockDevice::read_blocks`] call. Parameters come from the on-disk
//! superblock or, as on Android (AVB), from a device-mapper table line.
//! Rejects even a 1-bit tamper in any data block or hash block with
//! [`StorageError::BadChecksum`] and zeroes unverified output buffers on failure.

use crate::ramdisk::RamBlockDevice;
use crate::sha1::{sha1_pair, SHA1_DIGEST_SIZE};
use crate::sha256::{digest_eq, sha256_pair, Sha256, SHA256_DIGEST_SIZE};
use crate::{BlockDevice, StorageError};

/// Standard dm-verity superblock signature (`"verity\0\0"`).
pub const VERITY_SIGNATURE: &[u8; 8] = b"verity\0\0";

/// Supported dm-verity superblock format version.
pub const VERITY_VERSION: u32 = 1;

/// On-disk dm-verity superblock size in bytes.
pub const VERITY_SUPERBLOCK_SIZE: usize = 512;

/// Maximum salt size stored in the dm-verity superblock.
pub const VERITY_MAX_SALT_SIZE: usize = 256;

/// Maximum block size supported by stack-buffered no-alloc verification.
pub const VERITY_MAX_BLOCK_SIZE: usize = 4096;

/// Maximum Merkle tree depth supported (16 levels handles far beyond 2^64 blocks).
pub const VERITY_MAX_LEVELS: usize = 16;

/// Legacy dm-verity hash format (`SHA256(block || salt)`).
pub const VERITY_HASH_TYPE_LEGACY: u32 = 0;

/// ChromeOS / Android salted dm-verity hash format (`SHA256(salt || block)`).
pub const VERITY_HASH_TYPE_SALTED: u32 = 1;

/// Parsed 512-byte on-disk dm-verity superblock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VeritySuperblock {
    /// On-disk format version (must equal [`VERITY_VERSION`]).
    pub version: u32,
    /// Hash format selector ([`VERITY_HASH_TYPE_LEGACY`] or [`VERITY_HASH_TYPE_SALTED`]).
    pub hash_type: u32,
    /// 16-byte volume UUID stored in the superblock.
    pub uuid: [u8; 16],
    /// NUL-padded hash algorithm name (e.g. `"sha256"`).
    pub algorithm: [u8; 32],
    /// Data block size in bytes (power of two).
    pub data_block_size: u32,
    /// Hash tree block size in bytes (power of two).
    pub hash_block_size: u32,
    /// Total number of protected data blocks.
    pub data_blocks: u64,
    /// Active length of [`Self::salt`] in bytes.
    pub salt_size: u16,
    /// Fixed-size buffer holding the per-volume hash salt.
    pub salt: [u8; VERITY_MAX_SALT_SIZE],
}

impl VeritySuperblock {
    /// Parse and validate a 512-byte dm-verity superblock.
    pub fn parse(raw: &[u8]) -> Result<Self, StorageError> {
        if raw.len() < VERITY_SUPERBLOCK_SIZE {
            return Err(StorageError::BufferTooSmall);
        }
        if &raw[0..8] != VERITY_SIGNATURE {
            return Err(StorageError::InvalidMagic);
        }
        let version = le_u32(raw, 0x08);
        if version != VERITY_VERSION {
            return Err(StorageError::UnsupportedVersion);
        }
        let hash_type = le_u32(raw, 0x0C);
        if hash_type != VERITY_HASH_TYPE_LEGACY && hash_type != VERITY_HASH_TYPE_SALTED {
            return Err(StorageError::UnsupportedVersion);
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[0x10..0x20]);

        let mut algorithm = [0u8; 32];
        algorithm.copy_from_slice(&raw[0x20..0x40]);

        let data_block_size = le_u32(raw, 0x40);
        let hash_block_size = le_u32(raw, 0x44);
        let data_blocks = le_u64(raw, 0x48);
        let salt_size = le_u16(raw, 0x50);

        if salt_size as usize > VERITY_MAX_SALT_SIZE {
            return Err(StorageError::CorruptMetadata);
        }
        if !valid_block_size(data_block_size) || !valid_block_size(hash_block_size) {
            return Err(StorageError::UnsupportedVersion);
        }
        if (hash_block_size as usize) < SHA256_DIGEST_SIZE * 2 {
            return Err(StorageError::UnsupportedVersion);
        }

        let mut salt = [0u8; VERITY_MAX_SALT_SIZE];
        salt.copy_from_slice(&raw[0x58..0x58 + VERITY_MAX_SALT_SIZE]);

        Ok(Self {
            version,
            hash_type,
            uuid,
            algorithm,
            data_block_size,
            hash_block_size,
            data_blocks,
            salt_size,
            salt,
        })
    }

    /// Return the algorithm name (e.g. `"sha256"`) with trailing NULs stripped.
    pub fn algorithm_str(&self) -> &str {
        let len = self
            .algorithm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.algorithm.len());
        core::str::from_utf8(&self.algorithm[..len]).unwrap_or("")
    }

    /// Return `true` when the superblock specifies SHA-256.
    pub fn is_sha256(&self) -> bool {
        self.algorithm_str() == "sha256"
    }

    /// Digest length of the hash algorithm, or `None` if it is not supported.
    pub fn digest_size(&self) -> Option<usize> {
        match self.algorithm_str() {
            "sha256" => Some(SHA256_DIGEST_SIZE),
            "sha1" => Some(SHA1_DIGEST_SIZE),
            _ => None,
        }
    }

    /// Return the active salt bytes (`salt[..salt_size]`).
    pub fn salt_bytes(&self) -> &[u8] {
        &self.salt[..self.salt_size as usize]
    }

    /// Number of digests stored per hash block: always a power of two, so a
    /// 4096 byte block holds 128 digests for SHA-1 too.
    pub fn hashes_per_block(&self) -> usize {
        match self.digest_size() {
            Some(size) if self.hash_block_size as usize >= size => {
                1 << (self.hash_block_size as usize / size).ilog2()
            }
            _ => 0,
        }
    }

    /// Byte distance between consecutive digests in a hash block. Format 1
    /// pads each digest to fill the block; format 0 packs them.
    fn digest_stride(&self) -> usize {
        if self.hash_type == VERITY_HASH_TYPE_LEGACY {
            self.digest_size().unwrap_or(0)
        } else {
            self.hash_block_size as usize / self.hashes_per_block().max(1)
        }
    }

    /// Compute the top-down on-disk Merkle tree layout for this superblock.
    pub fn compute_layout(&self) -> Result<VerityTreeLayout, StorageError> {
        if self.digest_size().is_none() {
            return Err(StorageError::UnsupportedVersion);
        }
        let hpb = self.hashes_per_block() as u64;
        if hpb < 2 {
            return Err(StorageError::UnsupportedVersion);
        }

        let mut level_blocks = [0u64; VERITY_MAX_LEVELS];
        let mut levels = 0usize;
        let mut cur = self.data_blocks;

        // Level 0 holds hashes of data blocks; level k holds hashes of level k-1 blocks.
        while cur > 1 {
            if levels >= VERITY_MAX_LEVELS {
                return Err(StorageError::UnsupportedVersion);
            }
            let next = cur.div_ceil(hpb);
            level_blocks[levels] = next;
            levels += 1;
            cur = next;
        }

        // Standard dm-verity stores the tree top-down: root level at offset 0.
        let mut level_offsets = [0u64; VERITY_MAX_LEVELS];
        let mut offset = 0u64;
        for lvl in (0..levels).rev() {
            level_offsets[lvl] = offset;
            offset = offset
                .checked_add(level_blocks[lvl])
                .ok_or(StorageError::OutOfBounds)?;
        }

        Ok(VerityTreeLayout {
            levels,
            hashes_per_block: hpb as usize,
            level_blocks,
            level_offsets,
            total_hash_blocks: offset,
        })
    }

    /// Compute the salted hash of a data or hash block per `hash_type`.
    /// SHA-1 digests are zero-padded to 32 bytes.
    pub fn hash_block(&self, block: &[u8]) -> [u8; SHA256_DIGEST_SIZE] {
        let salt = self.salt_bytes();
        let (first, second) = if self.hash_type == VERITY_HASH_TYPE_SALTED {
            (salt, block)
        } else {
            (block, salt)
        };
        if self.digest_size() == Some(SHA1_DIGEST_SIZE) {
            let mut out = [0u8; SHA256_DIGEST_SIZE];
            out[..SHA1_DIGEST_SIZE].copy_from_slice(&sha1_pair(first, second));
            out
        } else {
            sha256_pair(first, second)
        }
    }
}

/// Parameters parsed from a `verity` device-mapper table line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerityTable {
    /// Hash parameters in superblock form (the UUID is zero).
    pub sb: VeritySuperblock,
    /// Expected root digest, zero-padded to 32 bytes.
    pub root_digest: [u8; SHA256_DIGEST_SIZE],
    /// First block of the hash tree on the hash device, in hash blocks.
    pub hash_start_block: u64,
    /// Blocks whose expected digest is that of an all-zero block read as zeros.
    pub ignore_zero_blocks: bool,
}

impl VerityTable {
    /// Parses `<version> <data_dev> <hash_dev> <data_bs> <hash_bs>
    /// <data_blocks> <hash_start> <algorithm> <root> <salt> [<n> <opts>...]`.
    ///
    /// The device fields are ignored; the caller supplies the devices. Forward
    /// error correction options are accepted but no correction is attempted.
    /// Unknown options, including `ignore_corruption`, are refused.
    pub fn parse(line: &str) -> Result<Self, StorageError> {
        const BAD: StorageError = StorageError::CorruptMetadata;
        let mut args = line.split_ascii_whitespace();
        let mut next = || args.next().ok_or(BAD);

        let hash_type: u32 = next()?.parse().map_err(|_| BAD)?;
        let _data_dev = next()?;
        let _hash_dev = next()?;
        let data_block_size: u32 = next()?.parse().map_err(|_| BAD)?;
        let hash_block_size: u32 = next()?.parse().map_err(|_| BAD)?;
        let data_blocks: u64 = next()?.parse().map_err(|_| BAD)?;
        let hash_start_block: u64 = next()?.parse().map_err(|_| BAD)?;
        let name = next()?.as_bytes();
        let root_hex = next()?;
        let salt_hex = next()?;

        if hash_type != VERITY_HASH_TYPE_LEGACY && hash_type != VERITY_HASH_TYPE_SALTED {
            return Err(StorageError::UnsupportedVersion);
        }
        if !valid_block_size(data_block_size)
            || !valid_block_size(hash_block_size)
            || (hash_block_size as usize) < SHA256_DIGEST_SIZE * 2
        {
            return Err(StorageError::UnsupportedVersion);
        }
        let mut algorithm = [0u8; 32];
        algorithm
            .get_mut(..name.len())
            .ok_or(StorageError::UnsupportedVersion)?
            .copy_from_slice(name);

        let mut salt = [0u8; VERITY_MAX_SALT_SIZE];
        let salt_size = if salt_hex == "-" {
            0
        } else {
            decode_hex(salt_hex, &mut salt)?
        };
        let sb = VeritySuperblock {
            version: VERITY_VERSION,
            hash_type,
            uuid: [0; 16],
            algorithm,
            data_block_size,
            hash_block_size,
            data_blocks,
            salt_size: salt_size as u16,
            salt,
        };

        let mut root_digest = [0u8; SHA256_DIGEST_SIZE];
        let digest_size = sb.digest_size().ok_or(StorageError::UnsupportedVersion)?;
        if decode_hex(root_hex, &mut root_digest)? != digest_size {
            return Err(BAD);
        }

        let mut ignore_zero_blocks = false;
        if let Some(count) = args.next() {
            let mut left: usize = count.parse().map_err(|_| BAD)?;
            while left > 0 {
                let option = args.next().ok_or(BAD)?;
                let values = match option {
                    "ignore_zero_blocks" => {
                        ignore_zero_blocks = true;
                        0
                    }
                    "restart_on_corruption" | "panic_on_corruption" | "check_at_most_once" => 0,
                    "use_fec_from_device" | "fec_blocks" | "fec_start" | "fec_roots" => 1,
                    _ => return Err(StorageError::UnsupportedVersion),
                };
                for _ in 0..values {
                    args.next().ok_or(BAD)?;
                }
                left = left.checked_sub(1 + values).ok_or(BAD)?;
            }
        }
        if args.next().is_some() {
            return Err(BAD);
        }

        Ok(Self {
            sb,
            root_digest,
            hash_start_block,
            ignore_zero_blocks,
        })
    }
}

fn decode_hex(text: &str, out: &mut [u8]) -> Result<usize, StorageError> {
    let text = text.as_bytes();
    if text.len() % 2 != 0 || text.len() / 2 > out.len() {
        return Err(StorageError::CorruptMetadata);
    }
    let nibble = |c: u8| {
        char::from(c)
            .to_digit(16)
            .ok_or(StorageError::CorruptMetadata)
    };
    for (byte, pair) in out.iter_mut().zip(text.chunks_exact(2)) {
        *byte = (nibble(pair[0])? << 4 | nibble(pair[1])?) as u8;
    }
    Ok(text.len() / 2)
}

/// Computed Merkle tree geometry (offsets are in units of `hash_block_size` from tree start).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerityTreeLayout {
    /// Number of active Merkle tree levels (`0` when `data_blocks <= 1`).
    pub levels: usize,
    /// Number of digests in each hash block.
    pub hashes_per_block: usize,
    /// Number of hash blocks allocated at each tree level (level 0 = leaf hashes).
    pub level_blocks: [u64; VERITY_MAX_LEVELS],
    /// Starting block offset of each level relative to the top-down hash tree start.
    pub level_offsets: [u64; VERITY_MAX_LEVELS],
    /// Total number of hash blocks occupied by the complete Merkle tree.
    pub total_hash_blocks: u64,
}

/// Read and parse a 512-byte [`VeritySuperblock`] starting at `sb_lba`.
pub fn read_verity_superblock<D: BlockDevice + ?Sized>(
    dev: &mut D,
    sb_lba: u64,
) -> Result<VeritySuperblock, StorageError> {
    let dev_bs = dev.block_size();
    if dev_bs == 0 || dev_bs > VERITY_MAX_BLOCK_SIZE {
        return Err(StorageError::UnsupportedVersion);
    }
    let blocks = VERITY_SUPERBLOCK_SIZE.div_ceil(dev_bs);
    let total = blocks
        .checked_mul(dev_bs)
        .ok_or(StorageError::UnsupportedVersion)?;
    let mut buf = [0u8; VERITY_MAX_BLOCK_SIZE];
    if total > buf.len() {
        return Err(StorageError::BufferTooSmall);
    }
    dev.read_blocks(sb_lba, &mut buf[..total])?;
    VeritySuperblock::parse(&buf[..VERITY_SUPERBLOCK_SIZE])
}

/// Read-only `dm-verity` verifying [`BlockDevice`] wrapper.
///
/// Works either with separate data & hash devices ([`VerityDevice::new`]) or a
/// single combined device where the hash tree begins at `hash_tree_start_lba`
/// ([`VerityDevice::new_single`]).
pub struct VerityDevice<'a, D: BlockDevice + ?Sized, H: BlockDevice + ?Sized = D> {
    data_dev: &'a mut D,
    data_start_lba: u64,
    hash_dev: Option<&'a mut H>,
    hash_tree_start_lba: u64,
    sb: VeritySuperblock,
    layout: VerityTreeLayout,
    root_digest: [u8; SHA256_DIGEST_SIZE],
    ignore_zero_blocks: bool,
}

impl<'a, D: BlockDevice + ?Sized, H: BlockDevice + ?Sized> VerityDevice<'a, D, H> {
    /// Wrap separate data and hash devices.
    pub fn new(
        data_dev: &'a mut D,
        data_start_lba: u64,
        hash_dev: &'a mut H,
        hash_tree_start_lba: u64,
        sb: VeritySuperblock,
        root_digest: [u8; SHA256_DIGEST_SIZE],
    ) -> Result<Self, StorageError> {
        let layout = sb.compute_layout()?;
        validate_dev_alignment(data_dev.block_size(), sb.data_block_size as usize)?;
        validate_dev_alignment(hash_dev.block_size(), sb.hash_block_size as usize)?;
        Ok(Self {
            data_dev,
            data_start_lba,
            hash_dev: Some(hash_dev),
            hash_tree_start_lba,
            sb,
            layout,
            root_digest,
            ignore_zero_blocks: false,
        })
    }

    /// Enables the `ignore_zero_blocks` table option.
    pub fn set_ignore_zero_blocks(&mut self, on: bool) {
        self.ignore_zero_blocks = on;
    }

    /// Returns a reference to the parsed dm-verity superblock.
    pub fn superblock(&self) -> &VeritySuperblock {
        &self.sb
    }

    /// Returns a reference to the precomputed Merkle tree geometry.
    pub fn layout(&self) -> &VerityTreeLayout {
        &self.layout
    }

    /// Returns the expected root digest, zero-padded to 32 bytes.
    pub fn root_digest(&self) -> &[u8; SHA256_DIGEST_SIZE] {
        &self.root_digest
    }

    fn verify_and_read_data_block(
        &mut self,
        data_block_idx: u64,
        out: &mut [u8],
    ) -> Result<(), StorageError> {
        if data_block_idx >= self.sb.data_blocks {
            return Err(StorageError::OutOfBounds);
        }
        let data_bs = self.sb.data_block_size as usize;
        let hash_bs = self.sb.hash_block_size as usize;
        if out.len() < data_bs {
            return Err(StorageError::BufferTooSmall);
        }

        let mut expected = self.root_digest;
        let mut hash_buf = [0u8; VERITY_MAX_BLOCK_SIZE];
        let hpb = self.layout.hashes_per_block as u64;

        // Walk Merkle tree from root level (levels - 1) down to leaf hash level (0).
        for lvl in (0..self.layout.levels).rev() {
            let mut idx_at_level = data_block_idx;
            for _ in 0..lvl {
                idx_at_level /= hpb;
            }
            let tree_blk_in_level = idx_at_level / hpb;
            let slot = (idx_at_level % hpb) as usize;
            if tree_blk_in_level >= self.layout.level_blocks[lvl] {
                return Err(StorageError::CorruptMetadata);
            }
            let hash_blk_idx = self.layout.level_offsets[lvl]
                .checked_add(tree_blk_in_level)
                .ok_or(StorageError::OutOfBounds)?;

            if let Some(ref mut hdev) = self.hash_dev {
                read_sized_block(
                    *hdev,
                    self.hash_tree_start_lba,
                    hash_bs,
                    hash_blk_idx,
                    &mut hash_buf[..hash_bs],
                )?;
            } else {
                read_sized_block(
                    self.data_dev,
                    self.hash_tree_start_lba,
                    hash_bs,
                    hash_blk_idx,
                    &mut hash_buf[..hash_bs],
                )?;
            }

            let actual = self.sb.hash_block(&hash_buf[..hash_bs]);
            if !digest_eq(&actual, &expected) {
                out[..data_bs].fill(0);
                return Err(StorageError::BadChecksum);
            }

            let off = slot * self.sb.digest_stride();
            let size = self.sb.digest_size().ok_or(StorageError::UnsupportedVersion)?;
            expected = [0; SHA256_DIGEST_SIZE];
            expected[..size].copy_from_slice(&hash_buf[off..off + size]);
        }

        if self.ignore_zero_blocks {
            out[..data_bs].fill(0);
            if digest_eq(&self.sb.hash_block(&out[..data_bs]), &expected) {
                return Ok(());
            }
        }

        // Read and verify the target data block against the leaf expected digest.
        read_sized_block(
            self.data_dev,
            self.data_start_lba,
            data_bs,
            data_block_idx,
            &mut out[..data_bs],
        )?;
        let actual_data = self.sb.hash_block(&out[..data_bs]);
        if !digest_eq(&actual_data, &expected) {
            out[..data_bs].fill(0);
            return Err(StorageError::BadChecksum);
        }
        Ok(())
    }
}

impl<'a, D: BlockDevice + ?Sized> VerityDevice<'a, D, D> {
    /// Wrap a single device containing both data (at `data_start_lba`) and the
    /// Merkle hash tree (at `hash_tree_start_lba`).
    pub fn new_single(
        dev: &'a mut D,
        data_start_lba: u64,
        hash_tree_start_lba: u64,
        sb: VeritySuperblock,
        root_digest: [u8; SHA256_DIGEST_SIZE],
    ) -> Result<Self, StorageError> {
        let layout = sb.compute_layout()?;
        validate_dev_alignment(dev.block_size(), sb.data_block_size as usize)?;
        validate_dev_alignment(dev.block_size(), sb.hash_block_size as usize)?;
        Ok(Self {
            data_dev: dev,
            data_start_lba,
            hash_dev: None,
            hash_tree_start_lba,
            sb,
            layout,
            root_digest,
            ignore_zero_blocks: false,
        })
    }
}

impl<D: BlockDevice + ?Sized, H: BlockDevice + ?Sized> BlockDevice for VerityDevice<'_, D, H> {
    fn block_size(&self) -> usize {
        self.sb.data_block_size as usize
    }

    fn block_count(&self) -> u64 {
        self.sb.data_blocks
    }

    fn read_blocks(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let data_bs = self.sb.data_block_size as usize;
        if buf.len() % data_bs != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let n = buf.len() / data_bs;
        for i in 0..n {
            let blk = lba.checked_add(i as u64).ok_or(StorageError::OutOfBounds)?;
            let slice = &mut buf[i * data_bs..(i + 1) * data_bs];
            if let Err(err) = self.verify_and_read_data_block(blk, slice) {
                // Never expose partially verified data on failure.
                buf.fill(0);
                return Err(err);
            }
        }
        Ok(())
    }

    fn write_blocks(&mut self, _lba: u64, _buf: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn valid_block_size(bs: u32) -> bool {
    bs != 0 && bs.is_power_of_two() && (bs as usize) <= VERITY_MAX_BLOCK_SIZE
}

fn validate_dev_alignment(dev_bs: usize, fs_bs: usize) -> Result<(), StorageError> {
    if dev_bs == 0 || dev_bs > VERITY_MAX_BLOCK_SIZE {
        return Err(StorageError::UnsupportedVersion);
    }
    if (fs_bs >= dev_bs && fs_bs % dev_bs == 0) || (fs_bs < dev_bs && dev_bs % fs_bs == 0) {
        Ok(())
    } else {
        Err(StorageError::UnsupportedVersion)
    }
}

fn read_sized_block<D: BlockDevice + ?Sized>(
    dev: &mut D,
    start_lba: u64,
    blk_bs: usize,
    blk_idx: u64,
    out: &mut [u8],
) -> Result<(), StorageError> {
    let dev_bs = dev.block_size();
    if blk_bs >= dev_bs && blk_bs % dev_bs == 0 {
        let spb = (blk_bs / dev_bs) as u64;
        let lba = blk_idx
            .checked_mul(spb)
            .and_then(|v| v.checked_add(start_lba))
            .ok_or(StorageError::OutOfBounds)?;
        dev.read_blocks(lba, &mut out[..blk_bs])
    } else if blk_bs < dev_bs && dev_bs % blk_bs == 0 {
        let ratio = (dev_bs / blk_bs) as u64;
        let dev_lba = start_lba
            .checked_add(blk_idx / ratio)
            .ok_or(StorageError::OutOfBounds)?;
        let sub_off = ((blk_idx % ratio) as usize) * blk_bs;
        let mut scratch = [0u8; VERITY_MAX_BLOCK_SIZE];
        dev.read_blocks(dev_lba, &mut scratch[..dev_bs])?;
        out[..blk_bs].copy_from_slice(&scratch[sub_off..sub_off + blk_bs]);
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

fn verify_sha256_vectors() -> bool {
    const EXPECT_EMPTY: [u8; 32] = [
        0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9,
        0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52,
        0xb8, 0x55,
    ];
    const EXPECT_ABC: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    const EXPECT_MULTI: [u8; 32] = [
        0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60,
        0x39, 0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb,
        0x06, 0xc1,
    ];

    if Sha256::digest(b"") != EXPECT_EMPTY || Sha256::digest(b"abc") != EXPECT_ABC {
        return false;
    }
    let multi = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    if Sha256::digest(multi) != EXPECT_MULTI {
        return false;
    }
    let mut streaming = Sha256::new();
    streaming.update(&multi[..17]);
    streaming.update(&multi[17..49]);
    streaming.update(&multi[49..]);
    streaming.finalize() == EXPECT_MULTI
}

/// Self-test verifying FIPS 180-4 SHA-256 NIST vectors, `VeritySuperblock` parsing,
/// 2-level salted Merkle tree verification (separate & single-device modes),
/// 1-bit data/hash tamper rejection, and read-only `write_blocks` rejection.
pub fn selftest_verity() -> bool {
    // 1. Standard NIST FIPS 180-4 SHA-256 vectors.
    if !verify_sha256_vectors() {
        return false;
    }

    // 2. Construct & parse a valid 512-byte dm-verity superblock (hash_type = 1, salted).
    //    Use 128-byte data/hash blocks -> 4 digests per hash block.
    //    With 6 data blocks: level 0 = 2 blocks, level 1 (root) = 1 block => 2-level tree!
    const BS: usize = 128;
    const DATA_BLOCKS: usize = 6;
    const HASH_BLOCKS: usize = 3; // 1 root (lvl 1) + 2 leaf (lvl 0)
    let salt: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0xAA, 0xBB, 0xCC, 0xDD];

    let mut sb_raw = [0u8; VERITY_SUPERBLOCK_SIZE];
    sb_raw[0..8].copy_from_slice(VERITY_SIGNATURE);
    sb_raw[0x08..0x0C].copy_from_slice(&VERITY_VERSION.to_le_bytes());
    sb_raw[0x0C..0x10].copy_from_slice(&VERITY_HASH_TYPE_SALTED.to_le_bytes());
    sb_raw[0x20..0x26].copy_from_slice(b"sha256");
    sb_raw[0x40..0x44].copy_from_slice(&(BS as u32).to_le_bytes());
    sb_raw[0x44..0x48].copy_from_slice(&(BS as u32).to_le_bytes());
    sb_raw[0x48..0x50].copy_from_slice(&(DATA_BLOCKS as u64).to_le_bytes());
    sb_raw[0x50..0x52].copy_from_slice(&(salt.len() as u16).to_le_bytes());
    sb_raw[0x58..0x58 + salt.len()].copy_from_slice(&salt);

    let Ok(sb) = VeritySuperblock::parse(&sb_raw) else {
        return false;
    };
    if !sb.is_sha256() || sb.salt_bytes() != salt || sb.hashes_per_block() != 4 {
        return false;
    }

    // Invalid magic and version must be rejected.
    let mut bad_sb = sb_raw;
    bad_sb[0] = b'X';
    if VeritySuperblock::parse(&bad_sb).is_ok() {
        return false;
    }
    let mut bad_ver = sb_raw;
    bad_ver[0x08..0x0C].copy_from_slice(&2u32.to_le_bytes());
    if VeritySuperblock::parse(&bad_ver).is_ok() {
        return false;
    }

    let Ok(layout) = sb.compute_layout() else {
        return false;
    };
    if layout.levels != 2 || layout.total_hash_blocks != HASH_BLOCKS as u64 {
        return false;
    }

    // 3. Build deterministic data image and top-down 2-level Merkle tree.
    let mut data_img = [0u8; DATA_BLOCKS * BS];
    for blk in 0..DATA_BLOCKS {
        for i in 0..BS {
            data_img[blk * BS + i] = ((blk * 37 + i) & 0xFF) as u8;
        }
    }
    let mut hash_img = [0u8; HASH_BLOCKS * BS];
    // Level 0 (at block offsets 1 and 2).
    for blk in 0..DATA_BLOCKS {
        let d = sb.hash_block(&data_img[blk * BS..(blk + 1) * BS]);
        let tree_blk = 1 + (blk / 4);
        let slot = blk % 4;
        let off = tree_blk * BS + slot * SHA256_DIGEST_SIZE;
        hash_img[off..off + SHA256_DIGEST_SIZE].copy_from_slice(&d);
    }
    // Level 1 (root hash block at offset 0).
    for l0_blk in 0..2 {
        let d = sb.hash_block(&hash_img[(1 + l0_blk) * BS..(2 + l0_blk) * BS]);
        let off = l0_blk * SHA256_DIGEST_SIZE;
        hash_img[off..off + SHA256_DIGEST_SIZE].copy_from_slice(&d);
    }
    let root_digest = sb.hash_block(&hash_img[0..BS]);

    // 4. Separate-device verification: valid reads across all blocks + read-only write check.
    {
        let mut expected_data = data_img;
        let Ok(mut ddev) = RamBlockDevice::new(&mut data_img, BS) else {
            return false;
        };
        let Ok(mut hdev) = RamBlockDevice::new(&mut hash_img, BS) else {
            return false;
        };
        let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, root_digest) else {
            return false;
        };

        let mut out = [0u8; 2 * BS];
        if vdev.read_blocks(0, &mut out).is_err() || out != expected_data[0..2 * BS] {
            return false;
        }
        let mut last = [0u8; BS];
        if vdev.read_blocks(5, &mut last).is_err() || last != expected_data[5 * BS..6 * BS] {
            return false;
        }
        if vdev.write_blocks(0, &last) != Err(StorageError::ReadOnly) {
            return false;
        }
        let _ = &mut expected_data;
    }

    // 5. 1-bit tamper in data block 5 MUST return BadChecksum and zero output buffer.
    data_img[5 * BS + 17] ^= 0x01;
    {
        let Ok(mut ddev) = RamBlockDevice::new(&mut data_img, BS) else {
            return false;
        };
        let Ok(mut hdev) = RamBlockDevice::new(&mut hash_img, BS) else {
            return false;
        };
        let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, root_digest) else {
            return false;
        };
        let mut out = [0xAAu8; BS];
        if vdev.read_blocks(5, &mut out) != Err(StorageError::BadChecksum) {
            return false;
        }
        if out.iter().any(|&b| b != 0) {
            return false;
        }
    }
    data_img[5 * BS + 17] ^= 0x01; // restore

    // 6. 1-bit tamper in level-0 hash block MUST return BadChecksum.
    hash_img[BS + 5] ^= 0x80;
    {
        let Ok(mut ddev) = RamBlockDevice::new(&mut data_img, BS) else {
            return false;
        };
        let Ok(mut hdev) = RamBlockDevice::new(&mut hash_img, BS) else {
            return false;
        };
        let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, root_digest) else {
            return false;
        };
        let mut out = [0xAAu8; BS];
        if vdev.read_blocks(0, &mut out) != Err(StorageError::BadChecksum) {
            return false;
        }
    }
    hash_img[BS + 5] ^= 0x80; // restore

    // 7. 1-bit tamper in root (level-1) hash block MUST return BadChecksum.
    hash_img[BS - 1] ^= 0x01;
    {
        let Ok(mut ddev) = RamBlockDevice::new(&mut data_img, BS) else {
            return false;
        };
        let Ok(mut hdev) = RamBlockDevice::new(&mut hash_img, BS) else {
            return false;
        };
        let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, root_digest) else {
            return false;
        };
        let mut out = [0xAAu8; BS];
        if vdev.read_blocks(0, &mut out) != Err(StorageError::BadChecksum) {
            return false;
        }
    }
    hash_img[BS - 1] ^= 0x01; // restore

    // 8. Single-device mode (data + hash tree concatenated on one BlockDevice).
    let mut combined = [0u8; (DATA_BLOCKS + HASH_BLOCKS) * BS];
    combined[..DATA_BLOCKS * BS].copy_from_slice(&data_img);
    combined[DATA_BLOCKS * BS..].copy_from_slice(&hash_img);
    {
        let Ok(mut dev) = RamBlockDevice::new(&mut combined, BS) else {
            return false;
        };
        let Ok(mut vdev) =
            VerityDevice::new_single(&mut dev, 0, DATA_BLOCKS as u64, sb, root_digest)
        else {
            return false;
        };
        let mut out = [0u8; BS];
        if vdev.read_blocks(3, &mut out).is_err() || out != data_img[3 * BS..4 * BS] {
            return false;
        }
    }

    // 9. Legacy hash_type = 0 (SHA256(block || salt)) round-trip.
    let mut sb0 = sb;
    sb0.hash_type = VERITY_HASH_TYPE_LEGACY;
    let mut hash0 = [0u8; HASH_BLOCKS * BS];
    for blk in 0..DATA_BLOCKS {
        let d = sb0.hash_block(&data_img[blk * BS..(blk + 1) * BS]);
        let off = (1 + (blk / 4)) * BS + (blk % 4) * SHA256_DIGEST_SIZE;
        hash0[off..off + SHA256_DIGEST_SIZE].copy_from_slice(&d);
    }
    for l0_blk in 0..2 {
        let d = sb0.hash_block(&hash0[(1 + l0_blk) * BS..(2 + l0_blk) * BS]);
        let off = l0_blk * SHA256_DIGEST_SIZE;
        hash0[off..off + SHA256_DIGEST_SIZE].copy_from_slice(&d);
    }
    let root0 = sb0.hash_block(&hash0[0..BS]);
    {
        let Ok(mut ddev) = RamBlockDevice::new(&mut data_img, BS) else {
            return false;
        };
        let Ok(mut hdev) = RamBlockDevice::new(&mut hash0, BS) else {
            return false;
        };
        let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb0, root0) else {
            return false;
        };
        let mut out = [0u8; BS];
        if vdev.read_blocks(2, &mut out).is_err() {
            return false;
        }
    }

    selftest_verity_sha1_table()
}

/// Two-level SHA-1 tree described by an Android style table line. The root
/// digest was computed independently with Python.
fn selftest_verity_sha1_table() -> bool {
    const BS: usize = 128;
    const DATA_BLOCKS: usize = 6;
    const SLOT: usize = 32;
    let line = "1 253:0 253:0 128 128 6 6 sha1 \
                a3adcbcad78a4b9410bf4c24c5351b765c4ef0c5 \
                00112233445566778899aabbccddeeff01020304 \
                2 restart_on_corruption ignore_zero_blocks";
    let Ok(table) = VerityTable::parse(line) else {
        return false;
    };
    let sb = table.sb;
    if sb.hashes_per_block() != 4 || !table.ignore_zero_blocks {
        return false;
    }

    let mut data = [0u8; DATA_BLOCKS * BS];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i / BS * 7 + i % BS) as u8;
    }
    // Root block, then the two leaf blocks.
    let mut tree = [0u8; 3 * BS];
    for (i, block) in data.chunks_exact(BS).enumerate() {
        let off = BS + i * SLOT;
        tree[off..off + SLOT].copy_from_slice(&sb.hash_block(block));
    }
    for i in 0..2 {
        let digest = sb.hash_block(&tree[(1 + i) * BS..(2 + i) * BS]);
        tree[i * SLOT..(i + 1) * SLOT].copy_from_slice(&digest);
    }

    // Damage the last block: it lives under the second leaf.
    data[DATA_BLOCKS * BS - 1] ^= 1;
    let (Ok(mut ddev), Ok(mut hdev)) = (
        RamBlockDevice::new(&mut data, BS),
        RamBlockDevice::new(&mut tree, BS),
    ) else {
        return false;
    };
    let Ok(mut vdev) = VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, table.root_digest) else {
        return false;
    };
    let mut out = [0u8; BS];
    vdev.read_blocks(4, &mut out).is_ok()
        && out[1] == 4 * 7 + 1
        && vdev.read_blocks(5, &mut out) == Err(StorageError::BadChecksum)
        && out.iter().all(|&b| b == 0)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::{format, vec};

    const ROOT: &str = "89636640616d2e912a4a7ecae6083f52a95825c8";

    #[test]
    fn selftest_passes() {
        assert!(selftest_verity());
    }

    #[test]
    fn table_rejects_bad_input() {
        let line = |algorithm: &str, root: &str, tail: &str| {
            format!("1 a b 4096 4096 8 8 {algorithm} {root} - {tail}")
        };
        assert!(VerityTable::parse(&line("sha1", ROOT, "")).is_ok());
        assert!(VerityTable::parse(&line("sha1", ROOT, "8 use_fec_from_device a fec_blocks 9 fec_start 9 fec_roots 2")).is_ok());
        for bad in [
            line("md5", ROOT, ""),
            line("sha256", ROOT, ""),
            line("sha1", "zz", ""),
            line("sha1", ROOT, "1 ignore_corruption"),
            line("sha1", ROOT, "1 fec_roots 2"),
            line("sha1", ROOT, "0 extra"),
        ] {
            assert!(VerityTable::parse(&bad).is_err(), "{bad}");
        }
    }

    /// The geometry `avbtool` uses: 4096 byte blocks and 128 SHA-1 digests per
    /// block. The root was computed independently with Python.
    #[test]
    fn sha1_tree_with_android_geometry() {
        const BS: usize = 4096;
        const DATA_BLOCKS: usize = 130;
        let table = VerityTable::parse(&format!(
            "1 a b 4096 4096 130 130 sha1 {ROOT} 00112233445566778899aabbccddeeff01020304"
        ))
        .unwrap();
        let sb = table.sb;
        assert_eq!(sb.hashes_per_block(), 128);

        let mut data = vec![0u8; DATA_BLOCKS * BS];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i / BS * 7 + i % BS) as u8;
        }
        let mut tree = vec![0u8; 3 * BS];
        for (i, block) in data.chunks_exact(BS).enumerate() {
            tree[BS + i * 32..][..32].copy_from_slice(&sb.hash_block(block));
        }
        for i in 0..2 {
            let digest = sb.hash_block(&tree[(1 + i) * BS..][..BS]);
            tree[i * 32..][..32].copy_from_slice(&digest);
        }

        let mut ddev = RamBlockDevice::new(&mut data, BS).unwrap();
        let mut hdev = RamBlockDevice::new(&mut tree, BS).unwrap();
        let mut vdev =
            VerityDevice::new(&mut ddev, 0, &mut hdev, 0, sb, table.root_digest).unwrap();
        let mut out = vec![0u8; BS];
        for lba in [0, 127, 128, 129] {
            vdev.read_blocks(lba, &mut out).unwrap();
            assert_eq!(out[1], (lba * 7 + 1) as u8);
        }
    }
}
