//! Shared VFS core types, error codes, and filesystem/file operation traits
//! (`include/linux/vfs.rs`) so `mm/shmem.rs` and `fs/` share them without cycles.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use rusnux_arch::abi::fcntl;

/// Maximum number of symlink expansions performed during path resolution.
pub const MAX_SYMLINK_DEPTH: usize = 16;

/// Error returned by VFS lookup, mount, mutation, and I/O operations.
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
    /// Directory is not empty and cannot be removed or replaced.
    NotEmpty,
    /// Caller lacks permission to perform the operation.
    PermissionDenied,
    /// One or more arguments were invalid.
    InvalidArg,
    /// Operation is not implemented by the target filesystem or device.
    NotSupported,
    /// Write or mutation attempted against a read-only filesystem or node.
    ReadOnly,
    /// Underlying device or storage I/O failure.
    IoError,
    /// Filesystem has no free space or inodes to satisfy the request.
    NoSpace,
    /// Operation would span two different mounted filesystems (`EXDEV`).
    CrossDevice,
    /// Too many levels of symbolic links (`ELOOP`).
    Loop,
    /// Device node without a driver (`ENXIO`).
    NoDevice,
    /// Object is in use (`EBUSY`).
    Busy,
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
    /// Fail if creating a file that already exists (`O_EXCL`).
    pub const O_EXCL: Self = Self(0o200);
    /// Truncate existing regular file to zero length (`O_TRUNC`).
    pub const O_TRUNC: Self = Self(0o1000);
    /// Append writes to the end of the file (`O_APPEND`).
    pub const O_APPEND: Self = Self(0o2000);
    /// Use non-blocking I/O (`O_NONBLOCK`).
    pub const O_NONBLOCK: Self = Self(0o4000);
    /// Fail if the path is not a directory (`O_DIRECTORY`).
    pub const O_DIRECTORY: Self = Self(fcntl::O_DIRECTORY as u32);
    /// Do not follow a trailing symbolic link (`O_NOFOLLOW`).
    pub const O_NOFOLLOW: Self = Self(fcntl::O_NOFOLLOW as u32);
}

/// Inode metadata returned by [`Filesystem::lookup`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    /// Filesystem-local inode number.
    pub ino: u64,
    /// Node type classification.
    pub kind: NodeKind,
    /// POSIX permission mode bits (without file-type bits).
    pub mode: u32,
    /// Hard-link count.
    pub nlink: u32,
    /// Owner user ID.
    pub uid: u32,
    /// Owner group ID.
    pub gid: u32,
    /// Encoded device number for character/block nodes.
    pub rdev: u64,
    /// Logical size in bytes (0 for virtual/streaming nodes).
    pub size: u64,
    /// Last access time (seconds component).
    pub atime_sec: u64,
    /// Last access time (nanoseconds component).
    pub atime_nsec: u64,
    /// Last modification time (seconds component).
    pub mtime_sec: u64,
    /// Last modification time (nanoseconds component).
    pub mtime_nsec: u64,
    /// Last status-change time (seconds component).
    pub ctime_sec: u64,
    /// Last status-change time (nanoseconds component).
    pub ctime_nsec: u64,
}

impl Stat {
    /// Constructs a [`Stat`] owned by `uid = 0`, `gid = 0` with default link count and zero timestamps.
    pub const fn new(ino: u64, kind: NodeKind, mode: u32, rdev: u64, size: u64) -> Self {
        let nlink = match kind {
            NodeKind::Directory => 2,
            _ => 1,
        };
        Self {
            ino,
            kind,
            mode,
            nlink,
            uid: 0,
            gid: 0,
            rdev,
            size,
            atime_sec: 0,
            atime_nsec: 0,
            mtime_sec: 0,
            mtime_nsec: 0,
            ctime_sec: 0,
            ctime_nsec: 0,
        }
    }
}

/// Filesystem-level statistics returned by [`Filesystem::statfs`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VfsStatFs {
    /// Filesystem type magic constant (e.g. `0x0102_1994` for `tmpfs`).
    pub fs_type: i64,
    /// Optimal transfer block size in bytes.
    pub block_size: i64,
    /// Total data blocks in filesystem.
    pub blocks: u64,
    /// Free blocks in filesystem.
    pub bfree: u64,
    /// Free blocks available to unprivileged users.
    pub bavail: u64,
    /// Total file nodes (inodes) in filesystem.
    pub files: u64,
    /// Free file nodes (inodes) in filesystem.
    pub ffree: u64,
    /// Maximum length of filenames in bytes.
    pub namelen: i64,
    /// Mount flags (`ST_*`).
    pub flags: i64,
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
}

/// Filesystem instance mounted into the VFS.
///
/// Mutating and metadata methods provide default `ReadOnly` / `NotSupported`
/// implementations so read-only filesystems only need to implement core methods.
pub trait Filesystem: Send + Sync {
    /// Borrow an executable directly when its backing store lives for the whole boot.
    /// Other filesystems use the normal stat and read path.
    fn static_executable(&self, _path: &str) -> Option<&'static [u8]> {
        None
    }

    /// Returns the filesystem type name reported in `/proc/mounts` (e.g. `"proc"`, `"devtmpfs"`).
    fn fs_type(&self) -> &'static str;
    /// Looks up metadata for a mount-relative path, following a trailing symlink when supported.
    fn lookup(&self, rel_path: &str) -> Result<Stat, VfsError>;
    /// Looks up metadata for a mount-relative path without following a trailing symlink.
    fn llookup(&self, rel_path: &str) -> Result<Stat, VfsError> {
        self.lookup(rel_path)
    }
    /// Security label belonging to an inode on this mount.
    fn security_label(&self, _ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        Ok(None)
    }
    /// Replace an inode label after authorization by the security hooks.
    fn set_security_label(&self, _ino: u64, _label: Vec<u8>) -> Result<(), VfsError> {
        Err(VfsError::NotSupported)
    }
    /// Reads data from a mount-relative path.
    fn read(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError>;
    /// Writes `buf` to `rel_path` at `offset`.
    fn write(&self, rel_path: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError>;
    /// Dispatches an `ioctl` call to the node at `rel_path`.
    fn ioctl(&self, rel_path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError>;
    /// Lists directory entries under `rel_path`.
    fn readdir(&self, rel_path: &str) -> Result<Vec<DirEntry>, VfsError>;

    /// Creates a regular file at `rel_path` with permission `mode` (and `O_EXCL` semantics if `exclusive`).
    fn create(&self, _rel_path: &str, _mode: u32, _exclusive: bool) -> Result<Stat, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Creates a directory at `rel_path` with permission `mode`.
    fn mkdir(&self, _rel_path: &str, _mode: u32) -> Result<Stat, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Removes a non-directory entry at `rel_path`.
    fn unlink(&self, _rel_path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Removes an empty directory at `rel_path`.
    fn rmdir(&self, _rel_path: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Renames or moves `old_rel` to `new_rel` within this filesystem.
    fn rename(&self, _old_rel: &str, _new_rel: &str) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Creates a symbolic link at `link_rel` pointing to `target`.
    fn symlink(&self, _target: &str, _link_rel: &str) -> Result<Stat, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Creates a hard link at `new_rel` referring to `old_rel` within this filesystem.
    fn link(&self, _old_rel: &str, _new_rel: &str) -> Result<Stat, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Reads the target string of a symbolic link at `rel_path`.
    fn readlink(&self, _rel_path: &str) -> Result<String, VfsError> {
        Err(VfsError::NotSupported)
    }
    /// Resizes a regular file at `rel_path` to `size` bytes (zero-filling when growing).
    fn truncate(&self, _rel_path: &str, _size: u64) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Updates POSIX permission bits (`mode & 0o7777`) on `rel_path`.
    fn chmod(&self, _rel_path: &str, _mode: u32) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Updates owner user/group IDs on `rel_path` (`None` leaves the field unchanged).
    fn chown(
        &self,
        _rel_path: &str,
        _uid: Option<u32>,
        _gid: Option<u32>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Updates access/modification timestamps (`(sec, nsec)`) on `rel_path`.
    fn utimes(
        &self,
        _rel_path: &str,
        _atime: Option<(u64, u64)>,
        _mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Creates a special or regular node at `rel_path`.
    fn mknod(
        &self,
        _rel_path: &str,
        _kind: NodeKind,
        _mode: u32,
        _rdev: u64,
    ) -> Result<Stat, VfsError> {
        Err(VfsError::ReadOnly)
    }
    /// Returns filesystem-level statistics for `statfs` / `fstatfs`.
    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        Err(VfsError::NotSupported)
    }
    /// Returns `true` when this filesystem is read-only.
    fn is_read_only(&self) -> bool {
        false
    }
    /// Returns mount options text emitted in `/proc/mounts`.
    fn mount_opts(&self) -> &'static str {
        if self.is_read_only() {
            "ro"
        } else {
            "rw,nosuid,nodev"
        }
    }
}

/// Normalizes a path by collapsing `.`, `..`, and repeated `/` separators,
/// returning a relative path without leading or trailing slashes (`""` for root).
pub fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Normalizes an absolute path, returning `"/"` for root or `"/a/b/c"`.
pub fn normalize_abs(path: &str) -> String {
    let rel = normalize_path(path);
    if rel.is_empty() {
        "/".to_string()
    } else {
        let mut out = String::with_capacity(rel.len() + 1);
        out.push('/');
        out.push_str(&rel);
        out
    }
}

/// Helper copying a slice starting at `offset` into `dst`.
pub fn read_slice_at(src: &[u8], offset: u64, dst: &mut [u8]) -> usize {
    let off = offset as usize;
    if off >= src.len() {
        return 0;
    }
    let avail = src.len() - off;
    let n = avail.min(dst.len());
    dst[..n].copy_from_slice(&src[off..off + n]);
    n
}
