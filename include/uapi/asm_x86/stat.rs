//! x86-64 `struct stat`. Field order and widths differ from `asm-generic`; the
//! kernel keeps [`crate::types::Stat`] internally and converts on copy-out.

use crate::types::Stat as GenericStat;
use core::mem::{offset_of, size_of};

/// Linux x86-64 `struct stat` (144 bytes, no implicit padding).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    /// ID of the device containing the file.
    pub st_dev: u64,
    /// Inode number.
    pub st_ino: u64,
    /// Number of hard links.
    pub st_nlink: u64,
    /// File type and permission mode bits.
    pub st_mode: u32,
    /// Owning user ID.
    pub st_uid: u32,
    /// Owning group ID.
    pub st_gid: u32,
    /// ABI padding field.
    pub __pad0: u32,
    /// Device ID (if character or block special file).
    pub st_rdev: u64,
    /// Total file size in bytes.
    pub st_size: i64,
    /// Preferred block size for filesystem I/O in bytes.
    pub st_blksize: i64,
    /// Number of 512-byte blocks allocated.
    pub st_blocks: i64,
    /// Last access time (seconds since Unix epoch).
    pub st_atime: i64,
    /// Last access time fractional nanoseconds.
    pub st_atime_nsec: i64,
    /// Last modification time (seconds since Unix epoch).
    pub st_mtime: i64,
    /// Last modification time fractional nanoseconds.
    pub st_mtime_nsec: i64,
    /// Last status change time (seconds since Unix epoch).
    pub st_ctime: i64,
    /// Last status change time fractional nanoseconds.
    pub st_ctime_nsec: i64,
    /// Reserved unused fields for ABI layout compatibility.
    pub __unused: [i64; 3],
}

// Compile-time ABI layout assertions.
const _: () = {
    assert!(size_of::<Stat>() == 144);
    assert!(offset_of!(Stat, st_nlink) == 16);
    assert!(offset_of!(Stat, st_mode) == 24);
    assert!(offset_of!(Stat, st_rdev) == 40);
    assert!(offset_of!(Stat, st_size) == 48);
    assert!(offset_of!(Stat, st_blocks) == 64);
    assert!(offset_of!(Stat, st_atime) == 72);
    assert!(offset_of!(Stat, st_ctime_nsec) == 112);
    assert!(offset_of!(Stat, __unused) == 120);
};

impl From<GenericStat> for Stat {
    fn from(st: GenericStat) -> Self {
        Self {
            st_dev: st.st_dev,
            st_ino: st.st_ino,
            st_nlink: u64::from(st.st_nlink),
            st_mode: st.st_mode,
            st_uid: st.st_uid,
            st_gid: st.st_gid,
            __pad0: 0,
            st_rdev: st.st_rdev,
            st_size: st.st_size,
            st_blksize: i64::from(st.st_blksize),
            st_blocks: st.st_blocks,
            st_atime: st.st_atime,
            st_atime_nsec: st.st_atime_nsec,
            st_mtime: st.st_mtime,
            st_mtime_nsec: st.st_mtime_nsec,
            st_ctime: st.st_ctime,
            st_ctime_nsec: st.st_ctime_nsec,
            __unused: [0; 3],
        }
    }
}
