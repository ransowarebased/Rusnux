#![no_std]
//! Pure-software storage, partition, and filesystem layer (`rusnux-fs`).
//!
//! Zero hardware register code — hardware block drivers (e.g. `drivers/mmc/host` SDHCI,
//! future NVMe/UFS/virtio-blk) implement [`BlockDevice`].

extern crate alloc;

// Each filesystem source keeps its reusable operations and task bindings
// together. Only the latter need the crate that owns KernelSyscallRuntime.
macro_rules! shared_operations {
    ($($item:item)*) => { $($item)* };
}
macro_rules! task_operations {
    ($($tokens:tt)*) => {};
}

pub mod binfmt_elf;
pub mod binfmt_script;
pub use rusnux_lib::crypto::{aes, modes, sha1, sha256};
pub mod d_path;
pub mod elf_load;
pub mod eventfd;
pub mod eventpoll;
pub mod exec;
pub mod ext4;
#[path = "ext4/file.rs"]
pub mod ext4_file;
#[path = "ext4/selftest.rs"]
pub mod ext4_selftest;
#[path = "f2fs/super.rs"]
pub mod f2fs;
pub mod fcntl;
pub mod file;
pub mod file_table;
#[path = "crypto/crypto.rs"]
pub mod fscrypt;
pub mod ioctl;
pub mod namei;
pub mod namespace;
pub mod open;
pub mod pipe;
pub mod read_write;
pub mod readdir;
pub mod select;
pub mod stat;
pub mod statfs;
pub mod utimes;
pub mod vfs_file;
pub mod xattr;
pub use rusnux_block::gpt;
pub mod locks;
#[path = "proc/attr.rs"]
pub mod proc_attr;
#[path = "proc/base.rs"]
pub mod procfs;
#[path = "proc/namespaces.rs"]
pub mod procns;
#[path = "pstore/ram.rs"]
pub mod ramoops;
pub mod sync;
#[path = "vfs.rs"]
pub mod vfs;
pub use rusnux_block::{BlockDevice, StorageError};
pub use rusnux_dm::verity;
pub use rusnux_drv_brd as ramdisk;

pub use ext4::{
    probe_ext4_paths, BlockMapping, Ext4DirEntry, Ext4Extent, Ext4ExtentHeader, Ext4ExtentIdx,
    Ext4GroupDesc, Ext4Inode, Ext4PathsSummary, Ext4Reader, Ext4Superblock, Ext4Volume,
    EXT4_EXTENTS_FL, EXT4_EXTENT_MAGIC, EXT4_ROOT_INO, EXT4_SUPER_MAGIC,
};
pub use ext4_selftest::selftest_ext4;
pub use f2fs::{F2fsProbe, F2fsSuperblock, F2FS_FEATURE_ENCRYPT, F2FS_SUPER_MAGIC};
pub use fscrypt::selftest_fscrypt;
pub use gpt::{
    crc32_ieee, scan_gpt_partitions, scan_gpt_partitions_summary, GptEntry, GptHeader, GptSummary,
    GptTable, PartitionView, GPT_SIGNATURE,
};
pub use ramdisk::{RamBlockDevice, RomBlockDevice};
pub use ramoops::{RamoopsConsole, RamoopsHeader, RAMOOPS_CONSOLE_SIG};
pub use sha256::{digest_eq, sha256_pair, Sha256, SHA256_BLOCK_SIZE, SHA256_DIGEST_SIZE};
pub use verity::{
    read_verity_superblock, selftest_verity, VerityDevice, VeritySuperblock, VerityTable,
    VerityTreeLayout, VERITY_HASH_TYPE_LEGACY, VERITY_HASH_TYPE_SALTED, VERITY_SIGNATURE,
    VERITY_SUPERBLOCK_SIZE, VERITY_VERSION,
};
