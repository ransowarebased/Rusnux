#![no_std]
//! Pure-software storage, partition, and filesystem layer (`rusnux-fs`).
//!
//! Zero hardware register code — hardware block drivers (e.g. `drivers/mmc/host` SDHCI,
//! future NVMe/UFS/virtio-blk) implement [`BlockDevice`].

pub mod ext4;
#[path = "ext4/selftest.rs"]
pub mod ext4_selftest;
#[path = "f2fs/super.rs"]
pub mod f2fs;
pub mod gpt;
#[path = "pstore/ramoops.rs"]
pub mod ramoops;
pub use rusnux_block::{ramdisk, BlockDevice, StorageError};
#[path = "../lib/crypto/sha256.rs"]
pub mod sha256;
#[path = "../drivers/md/dm-verity.rs"]
pub mod verity;

pub use ext4::{
    probe_ext4_paths, probe_ext4_root, BlockMapping, Ext4DirEntry, Ext4Extent, Ext4ExtentHeader,
    Ext4ExtentIdx, Ext4GroupDesc, Ext4Inode, Ext4PathsSummary, Ext4Reader, Ext4RootSummary,
    Ext4Superblock, Ext4Volume, EXT4_EXTENTS_FL, EXT4_EXTENT_MAGIC, EXT4_ROOT_INO,
    EXT4_SUPER_MAGIC,
};
pub use ext4_selftest::selftest_ext4;
pub use f2fs::{F2fsProbe, F2fsSuperblock, F2FS_FEATURE_ENCRYPT, F2FS_SUPER_MAGIC};
pub use gpt::{
    crc32_ieee, scan_gpt_partitions, scan_gpt_partitions_summary, selftest_partition_view,
    GptEntry, GptHeader, GptSummary, GptTable, PartitionView, GPT_SIGNATURE,
};
pub use ramdisk::{RamBlockDevice, RomBlockDevice};
pub use ramoops::{RamoopsConsole, RamoopsHeader, RAMOOPS_CONSOLE_SIG};
pub use sha256::{digest_eq, sha256_pair, Sha256, SHA256_BLOCK_SIZE, SHA256_DIGEST_SIZE};
pub use verity::{
    read_verity_superblock, selftest_verity, VerityDevice, VeritySuperblock, VerityTreeLayout,
    VERITY_HASH_TYPE_LEGACY, VERITY_HASH_TYPE_SALTED, VERITY_SIGNATURE, VERITY_SUPERBLOCK_SIZE,
    VERITY_VERSION,
};
