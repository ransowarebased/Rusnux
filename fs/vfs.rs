//! Virtual File System (VFS) core traits, mount table, and built-in
//! virtual filesystems (`devfs`, `procfs`, `sysfs`).

pub mod devfs;
#[path = "proc/base.rs"]
pub mod procfs;
#[path = "sysfs/dir.rs"]
pub mod sysfs;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

pub use devfs::DevFs;
pub use procfs::ProcFs;
pub use sysfs::SysFs;

/// Error returned by VFS lookup, mount, and I/O operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    /// Target path or mount point does not exist.
    NotFound,
    /// A mount point or entry already exists at the given path.
    AlreadyExists,
    /// A directory operation was requested on a non-directory node.
    NotADirectory,
    /// A non-directory operation was requested on a directory node.
    IsADirectory,
    /// Caller lacks permission to perform the operation.
    PermissionDenied,
    /// One or more arguments were invalid.
    InvalidArg,
    /// Operation is not implemented by the target filesystem or device.
    NotSupported,
    /// Write attempted against a read-only filesystem or node.
    ReadOnly,
    /// Underlying device or storage I/O failure.
    IoError,
    /// Filesystem has no free space to satisfy the request.
    NoSpace,
}

/// Classification of a VFS node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// Regular file.
    Regular,
    /// Directory containing child entries.
    Directory,
    /// Character special device (e.g. `/dev/null`, UART).
    CharDevice,
    /// Block special device (e.g. eMMC partition).
    BlockDevice,
    /// Symbolic link.
    Symlink,
    /// Named pipe (FIFO).
    Fifo,
    /// Unix-domain socket node.
    Socket,
}

/// Bitmask wrapper for POSIX file-open flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenFlags(pub u32);

impl OpenFlags {
    /// Open for reading only (`O_RDONLY`).
    pub const O_RDONLY: Self = Self(0);
    /// Open for writing only (`O_WRONLY`).
    pub const O_WRONLY: Self = Self(1);
    /// Open for reading and writing (`O_RDWR`).
    pub const O_RDWR: Self = Self(2);
    /// Create the file if it does not exist (`O_CREAT`).
    pub const O_CREAT: Self = Self(0o100);
    /// Truncate existing regular file to zero length (`O_TRUNC`).
    pub const O_TRUNC: Self = Self(0o1000);
    /// Append writes to the end of the file (`O_APPEND`).
    pub const O_APPEND: Self = Self(0o2000);
    /// Use non-blocking I/O (`O_NONBLOCK`).
    pub const O_NONBLOCK: Self = Self(0o4000);
    /// Fail if the path is not a directory (`O_DIRECTORY`).
    pub const O_DIRECTORY: Self = Self(0o200000);
}

/// Minimal inode metadata returned by [`Filesystem::lookup`] and [`FileOps::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Filesystem-local inode number.
    pub ino: u64,
    /// Node type classification.
    pub kind: NodeKind,
    /// POSIX permission mode bits (without file-type bits).
    pub mode: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Encoded device number for character/block nodes.
    pub rdev: u64,
    /// Logical size in bytes (0 for virtual/streaming nodes).
    pub size: u64,
}

impl Stat {
    /// Constructs a [`Stat`] owned by `uid = 0`, `gid = 0`.
    pub const fn new(ino: u64, kind: NodeKind, mode: u32, rdev: u64, size: u64) -> Self {
        Self {
            ino,
            kind,
            mode,
            uid: 0,
            gid: 0,
            rdev,
            size,
        }
    }
}

/// Single directory entry returned by `readdir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Inode number of the child entry.
    pub ino: u64,
    /// Type classification of the child entry.
    pub kind: NodeKind,
    /// Entry basename relative to its parent directory.
    pub name: String,
}

/// File operations implemented by virtual nodes and character/block drivers.
pub trait FileOps: Send + Sync {
    /// Handles an open request with the supplied flags.
    fn open(&self, _flags: OpenFlags) -> Result<(), VfsError> {
        Ok(())
    }

    /// Handles final close/release for the open node.
    fn close(&self) -> Result<(), VfsError> {
        Ok(())
    }

    /// Reads bytes starting at `offset` into `_buf`.
    fn read(&self, _offset: u64, _buf: &mut [u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotSupported)
    }

    /// Writes `_buf` starting at `offset`.
    fn write(&self, _offset: u64, _buf: &[u8]) -> Result<usize, VfsError> {
        Err(VfsError::NotSupported)
    }

    /// Executes a device- or file-specific `ioctl` command.
    fn ioctl(&self, _cmd: u32, _arg: usize) -> Result<isize, VfsError> {
        Err(VfsError::NotSupported)
    }

    /// Returns metadata for this node.
    fn stat(&self) -> Result<Stat, VfsError>;

    /// Enumerates child entries if this node represents a directory.
    fn readdir(&self) -> Result<Vec<DirEntry>, VfsError> {
        Err(VfsError::NotADirectory)
    }
}

/// Lightweight handle to a resolved VFS inode.
pub struct Inode {
    /// Cached metadata for the inode.
    pub stat: Stat,
    /// Static file-operations vtable backing the inode.
    pub ops: &'static dyn FileOps,
}

/// Filesystem instance mounted into [`Vfs`].
pub trait Filesystem: Send + Sync {
    /// Returns the filesystem type name reported in `/proc/mounts` (e.g. `"proc"`, `"devtmpfs"`).
    fn fs_type(&self) -> &'static str;
    /// Looks up metadata for a mount-relative path.
    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError>;
    /// Reads data from `rel_path` at `offset` into `buf`.
    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    /// Writes `buf` to `rel_path` at `offset`.
    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError>;
    /// Dispatches an `ioctl` call to the node at `rel_path`.
    fn ioctl(&self, rel_path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError>;
    /// Lists directory entries under `rel_path`.
    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError>;
}

/// Entry binding an absolute mount path to a mounted [`Filesystem`].
pub struct MountPoint {
    /// Normalized absolute mount path (no trailing slash except for `"/"`).
    pub path: String,
    /// Mounted filesystem implementation.
    pub fs: Box<dyn Filesystem>,
}

/// Minimal mount-table VFS dispatching absolute paths by longest mount prefix.
pub struct Vfs {
    mounts: Vec<MountPoint>,
}

impl Vfs {
    /// Creates an empty VFS with no mounted filesystems.
    pub const fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    /// Mounts `fs` at absolute path `mount_path` (e.g. `"/dev"`, `"/proc"`, `"/sys"`).
    pub fn mount(&mut self, mount_path: &str, fs: Box<dyn Filesystem>) -> Result<(), VfsError> {
        let normalized = normalize_mount_path(mount_path);
        if self.mounts.iter().any(|m| m.path == normalized) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.push(MountPoint {
            path: normalized,
            fs,
        });
        Ok(())
    }

    fn resolve<'a>(&'a self, abs_path: &'a str) -> Result<(&'a MountPoint, &'a str), VfsError> {
        let mut best: Option<(&MountPoint, &str)> = None;
        for mp in &self.mounts {
            if mp.path == "/" {
                let rel = abs_path.trim_start_matches('/');
                if best.is_none() {
                    best = Some((mp, rel));
                }
            } else if abs_path == mp.path {
                if best.map(|(b, _)| mp.path.len() > b.path.len()).unwrap_or(true) {
                    best = Some((mp, ""));
                }
            } else if let Some(rest) = abs_path.strip_prefix(mp.path.as_str()) {
                if let Some(rel) = rest.strip_prefix('/') {
                    if best.map(|(b, _)| mp.path.len() > b.path.len()).unwrap_or(true) {
                        best = Some((mp, rel));
                    }
                }
            }
        }
        best.ok_or(VfsError::NotFound)
    }

    /// Looks up metadata for absolute `path` via the longest matching mount.
    pub fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve(path)?;
        mp.fs.lookup(rel)
    }

    /// Reads bytes from absolute `path` at `offset` into `buf`.
    pub fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let (mp, rel) = self.resolve(path)?;
        mp.fs.read(rel, offset, buf)
    }

    /// Reads up to 4096 bytes from the beginning of `path` into an owned buffer.
    pub fn read_all(&self, path: &str) -> Result<Vec<u8>, VfsError> {
        let mut out = vec![0u8; 4096];
        let n = self.read(path, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    /// Writes `buf` to absolute `path` at `offset`.
    pub fn write(&self, path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        let (mp, rel) = self.resolve(path)?;
        mp.fs.write(rel, offset, buf)
    }

    /// Dispatches an `ioctl` command to absolute `path`.
    pub fn ioctl(&self, path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        let (mp, rel) = self.resolve(path)?;
        mp.fs.ioctl(rel, cmd, arg)
    }

    /// Lists entries in the directory at absolute `path`.
    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let (mp, rel) = self.resolve(path)?;
        mp.fs.readdir(rel)
    }

    /// Formats active mounts in `/proc/mounts` format.
    pub fn format_mounts(&self) -> String {
        let mut out = String::new();
        for mp in &self.mounts {
            out.push_str(mp.fs.fs_type());
            out.push(' ');
            out.push_str(&mp.path);
            out.push(' ');
            out.push_str(mp.fs.fs_type());
            out.push_str(" rw,nosuid,nodev 0 0\n");
        }
        out
    }

    /// Returns the number of mounted filesystems.
    pub fn mount_count(&self) -> usize {
        self.mounts.len()
    }
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_mount_path(path: &str) -> String {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Helper copying a slice starting at `offset` into `dst`.
pub(crate) fn read_slice_at(src: &[u8], offset: u64, dst: &mut [u8]) -> usize {
    let off = offset as usize;
    if off >= src.len() {
        return 0;
    }
    let avail = src.len() - off;
    let n = avail.min(dst.len());
    dst[..n].copy_from_slice(&src[off..off + n]);
    n
}
