//! Virtual File System (VFS) core traits, mount table, and built-in
//! virtual filesystems (`devtmpfs`, `procfs`, `sysfs`, `tmpfs`).

pub mod char_dev;
#[path = "../drivers/base/devtmpfs.rs"]
pub mod devtmpfs;
#[path = "proc/base.rs"]
pub mod procfs;
#[path = "sysfs/dir.rs"]
pub mod sysfs;
#[path = "../mm/shmem.rs"]
pub mod tmpfs;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

pub use devtmpfs::DevTmpFs;
pub use procfs::ProcFs;
pub use sysfs::SysFs;
pub use tmpfs::TmpFs;

/// Character device number of `/dev/ashmem` (misc major 10, minor 4).
pub const ASHMEM_CHAR_RDEV: u64 = char_dev::mkdev(10, 4);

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
    pub const O_DIRECTORY: Self = Self(0o40000);
    /// Do not follow a trailing symbolic link (`O_NOFOLLOW`).
    pub const O_NOFOLLOW: Self = Self(0o100000);
}

/// Inode metadata returned by [`Filesystem::lookup`] and [`FileOps::stat`].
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

/// Filesystem-level statistics returned by [`Filesystem::statfs`] and [`Vfs::statfs`].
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

/// Driver for the node at `rel` when it is a device special file.
fn device_ops(fs: &dyn Filesystem, rel: &str) -> Result<Option<Arc<dyn FileOps>>, VfsError> {
    // A failing lookup is reported by the filesystem's own operation.
    let Ok(st) = fs.lookup(rel) else {
        return Ok(None);
    };
    match st.kind {
        NodeKind::CharDevice => char_dev::chrdev(st.rdev)
            .map(Some)
            .ok_or(VfsError::NoDevice),
        NodeKind::BlockDevice => Err(VfsError::NoDevice),
        _ => Ok(None),
    }
}

/// Filesystem instance mounted into [`Vfs`].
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
    /// Returns mount options text emitted by [`Vfs::format_mounts`].
    fn mount_opts(&self) -> &'static str {
        if self.is_read_only() {
            "ro"
        } else {
            "rw,nosuid,nodev"
        }
    }
}

/// Entry binding an absolute mount path to a mounted [`Filesystem`].
pub struct MountPoint {
    /// Normalized absolute mount path (no trailing slash except for `"/"`).
    pub path: String,
    /// Mounted filesystem, shared between mount namespaces and bind mounts.
    pub fs: Arc<dyn Filesystem>,
}

/// Mount-table VFS dispatching absolute paths by longest mount prefix with
/// path normalization and cross-mount symlink resolution.
pub struct Vfs {
    mounts: Vec<MountPoint>,
}

impl Vfs {
    /// Creates an empty VFS with no mounted filesystems.
    pub const fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    /// Mounts `fs` at absolute path `mount_path` (e.g. `"/dev"`, `"/proc"`, `"/sys"`, `"/tmp"`).
    pub fn mount(&mut self, mount_path: &str, fs: Box<dyn Filesystem>) -> Result<(), VfsError> {
        let normalized = normalize_mount_path(mount_path);
        if self.mounts.iter().any(|m| m.path == normalized) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.push(MountPoint {
            path: normalized,
            fs: Arc::from(fs),
        });
        Ok(())
    }

    /// Mounts `fs` on top of whatever is at `mount_path`, as `mount(2)` does.
    /// `sysfs` and `devtmpfs` have a single instance each, so mounting one
    /// twice on the same point is `AlreadyExists`.
    pub(crate) fn mount_over(
        &mut self,
        mount_path: &str,
        fs: Box<dyn Filesystem>,
    ) -> Result<(), VfsError> {
        let path = normalize_mount_path(mount_path);
        let top = self.mounts.iter().rev().find(|m| m.path == path);
        let single = matches!(fs.fs_type(), "sysfs" | "devtmpfs");
        if single && top.is_some_and(|m| m.fs.fs_type() == fs.fs_type()) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.push(MountPoint {
            path,
            fs: Arc::from(fs),
        });
        Ok(())
    }

    /// Stacks a bind mount at `mount_path`, whatever is already there.
    pub(crate) fn mount_bind(&mut self, mount_path: &str, fs: Box<dyn Filesystem>) {
        self.mounts.push(MountPoint {
            path: normalize_mount_path(mount_path),
            fs: Arc::from(fs),
        });
    }

    /// Copies the mount table for a new mount namespace.
    pub fn clone_table(&self) -> Self {
        Self {
            mounts: self
                .mounts
                .iter()
                .map(|m| MountPoint {
                    path: m.path.clone(),
                    fs: Arc::clone(&m.fs),
                })
                .collect(),
        }
    }

    /// The filesystem and mount-relative path behind absolute `path`.
    pub fn backing(&self, path: &str) -> Result<(Arc<dyn Filesystem>, String), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        Ok((Arc::clone(&mp.fs), rel))
    }

    /// Unmounts the topmost mount at exactly `path`. `detach` also drops the
    /// mounts below it.
    pub fn unmount(&mut self, path: &str, detach: bool) -> Result<(), VfsError> {
        let target = normalize_mount_path(path);
        if target == "/" {
            return Err(VfsError::Busy);
        }
        let index = self
            .mounts
            .iter()
            .rposition(|m| m.path == target)
            .ok_or(VfsError::InvalidArg)?;
        let below = |m: &MountPoint| {
            m.path
                .strip_prefix(target.as_str())
                .is_some_and(|r| r.starts_with('/'))
        };
        if !detach && self.mounts.iter().any(below) {
            return Err(VfsError::Busy);
        }
        self.mounts.remove(index);
        self.mounts.retain(|m| !below(m));
        Ok(())
    }

    pub(crate) fn static_executable(&self, path: &str) -> Option<&'static [u8]> {
        let (mount, rel) = self.resolve_mount(path).ok()?;
        mount.fs.static_executable(rel)
    }

    fn resolve_mount<'a, 'b>(
        &'a self,
        abs_norm: &'b str,
    ) -> Result<(&'a MountPoint, &'b str), VfsError> {
        let mut best: Option<(&MountPoint, &str)> = None;
        for mp in &self.mounts {
            if mp.path == "/" {
                let rel = abs_norm.trim_start_matches('/');
                if best.is_none() {
                    best = Some((mp, rel));
                }
            } else if abs_norm == mp.path {
                if best.map(|(b, _)| mp.path.len() >= b.path.len()).unwrap_or(true) {
                    best = Some((mp, ""));
                }
            } else if let Some(rest) = abs_norm.strip_prefix(mp.path.as_str()) {
                if let Some(rel) = rest.strip_prefix('/') {
                    if best.map(|(b, _)| mp.path.len() >= b.path.len()).unwrap_or(true) {
                        best = Some((mp, rel));
                    }
                }
            }
        }
        best.ok_or(VfsError::NotFound)
    }

    fn expand_symlink(&self, link_abs: &str, rest: &str) -> Result<String, VfsError> {
        let (mp, rel) = self.resolve_mount(link_abs)?;
        let target = mp.fs.readlink(rel)?;
        let base = if target.starts_with('/') {
            target
        } else {
            let parent = parent_abs(link_abs);
            join_abs(parent, &target)
        };
        if rest.is_empty() {
            Ok(normalize_abs(&base))
        } else {
            Ok(normalize_abs(&join_abs(&base, rest)))
        }
    }

    fn find_intermediate_symlink(&self, abs_norm: &str, include_last: bool) -> Result<Option<(String, String)>, VfsError> {
        let trimmed = abs_norm.trim_start_matches('/');
        if trimmed.is_empty() {
            return Ok(None);
        }
        let mut prefix = String::new();
        let mut parts = trimmed.split('/').peekable();
        while let Some(part) = parts.next() {
            let is_last = parts.peek().is_none();
            if is_last && !include_last {
                break;
            }
            prefix.push('/');
            prefix.push_str(part);
            let Ok((mp, rel)) = self.resolve_mount(&prefix) else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }
            match mp.fs.llookup(rel) {
                Ok(st) if st.kind == NodeKind::Symlink => {
                    let rest = if is_last {
                        String::new()
                    } else {
                        let tail_start = prefix.len().saturating_add(1);
                        abs_norm.get(tail_start..).unwrap_or("").to_string()
                    };
                    return Ok(Some((prefix, rest)));
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        Ok(None)
    }

    fn resolve_follow(
        &self,
        abs_path: &str,
        follow_last: bool,
    ) -> Result<(&MountPoint, String), VfsError> {
        let mut current = normalize_abs(abs_path);
        for _ in 0..=MAX_SYMLINK_DEPTH {
            let (mp, rel) = self.resolve_mount(&current)?;
            // Exact mount root never expands as a symlink.
            if rel.is_empty() {
                return Ok((mp, String::new()));
            }
            if follow_last {
                match mp.fs.llookup(rel) {
                    Ok(st) if st.kind == NodeKind::Symlink => {
                        current = self.expand_symlink(&current, "")?;
                        continue;
                    }
                    Ok(_) => return Ok((mp, rel.to_string())),
                    Err(VfsError::NotFound | VfsError::NotADirectory) => {
                        if let Some((link_abs, rest)) =
                            self.find_intermediate_symlink(&current, false)?
                        {
                            current = self.expand_symlink(&link_abs, &rest)?;
                            continue;
                        }
                        return Ok((mp, rel.to_string()));
                    }
                    Err(_) => return Ok((mp, rel.to_string())),
                }
            } else {
                if let Some((link_abs, rest)) = self.find_intermediate_symlink(&current, false)? {
                    current = self.expand_symlink(&link_abs, &rest)?;
                    continue;
                }
                return Ok((mp, rel.to_string()));
            }
        }
        Err(VfsError::Loop)
    }

    /// Resolve the same mount and inode as stat or lstat, including cross-mount links.
    pub(crate) fn security_inode(
        &self,
        path: &str,
        follow: bool,
    ) -> Result<(&dyn Filesystem, Stat, String), VfsError> {
        let (mp, rel) = self.resolve_follow(path, follow)?;
        let stat = if follow { mp.fs.lookup(&rel)? } else { mp.fs.llookup(&rel)? };
        Ok((mp.fs.as_ref(), stat, rel))
    }

    /// Looks up metadata for absolute `path`, following symbolic links.
    pub fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.lookup(&rel)
    }

    /// Looks up metadata for absolute `path` without following a trailing symlink.
    pub fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.llookup(&rel)
    }

    /// Reads bytes from absolute `path` at `offset` into `buf`.
    pub fn read(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.read(offset, buf),
            None => mp.fs.read(&rel, offset, buf),
        }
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
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.write(offset, buf),
            None => mp.fs.write(&rel, offset, buf),
        }
    }

    /// Dispatches an `ioctl` command to absolute `path`.
    pub fn ioctl(&self, path: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        match device_ops(mp.fs.as_ref(), &rel)? {
            Some(ops) => ops.ioctl(cmd, arg),
            None => mp.fs.ioctl(&rel, cmd, arg),
        }
    }

    /// Lists entries in the directory at absolute `path`, synthesizing direct
    /// child mount points when they are absent from the underlying directory.
    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let dir_abs = {
            let mut current = normalize_abs(path);
            let mut resolved = None;
            for _ in 0..=MAX_SYMLINK_DEPTH {
                let (mp, rel) = self.resolve_mount(&current)?;
                if !rel.is_empty() {
                    if let Ok(st) = mp.fs.llookup(rel) {
                        if st.kind == NodeKind::Symlink {
                            current = self.expand_symlink(&current, "")?;
                            continue;
                        }
                    } else if let Some((link_abs, rest)) =
                        self.find_intermediate_symlink(&current, false)?
                    {
                        current = self.expand_symlink(&link_abs, &rest)?;
                        continue;
                    }
                }
                resolved = Some(current);
                break;
            }
            resolved.ok_or(VfsError::Loop)?
        };
        let (mp, rel) = self.resolve_mount(&dir_abs)?;
        let mut entries = mp.fs.readdir(rel)?;
        for child_mp in &self.mounts {
            if child_mp.path == "/" || child_mp.path == dir_abs {
                continue;
            }
            if parent_abs(&child_mp.path) == dir_abs {
                let name = child_mp
                    .path
                    .rsplit('/')
                    .next()
                    .unwrap_or("");
                if !name.is_empty() && !entries.iter().any(|e| e.name == name) {
                    let ino = child_mp.fs.lookup("").map(|s| s.ino).unwrap_or(1);
                    entries.push(DirEntry {
                        ino,
                        kind: NodeKind::Directory,
                        name: name.to_string(),
                    });
                }
            }
        }
        Ok(entries)
    }

    /// Creates a regular file at absolute `path`.
    pub fn create(&self, path: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(if exclusive {
                VfsError::AlreadyExists
            } else {
                VfsError::IsADirectory
            });
        }
        mp.fs.create(&rel, mode, exclusive)
    }

    /// Creates a directory at absolute `path`.
    pub fn mkdir(&self, path: &str, mode: u32) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.mkdir(&rel, mode)
    }

    /// Removes a non-directory entry at absolute `path` (does not follow trailing symlink).
    pub fn unlink(&self, path: &str) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::IsADirectory);
        }
        mp.fs.unlink(&rel)
    }

    /// Removes an empty directory at absolute `path`.
    pub fn rmdir(&self, path: &str) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        mp.fs.rmdir(&rel)
    }

    /// Renames or moves `old_path` to `new_path` within the same mounted filesystem.
    pub fn rename(&self, old_path: &str, new_path: &str) -> Result<(), VfsError> {
        let (old_mp, old_rel) = self.resolve_follow(old_path, false)?;
        let (new_mp, new_rel) = self.resolve_follow(new_path, false)?;
        if old_mp.path != new_mp.path {
            return Err(VfsError::CrossDevice);
        }
        old_mp.fs.rename(&old_rel, &new_rel)
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(&self, target: &str, link_path: &str) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(link_path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.symlink(target, &rel)
    }

    /// Creates a hard link at `new_path` referring to `old_path` within the same mount.
    pub fn link(&self, old_path: &str, new_path: &str) -> Result<Stat, VfsError> {
        let (old_mp, old_rel) = self.resolve_follow(old_path, false)?;
        let (new_mp, new_rel) = self.resolve_follow(new_path, false)?;
        if old_mp.path != new_mp.path {
            return Err(VfsError::CrossDevice);
        }
        if new_rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        old_mp.fs.link(&old_rel, &new_rel)
    }

    /// Reads the target string of a symbolic link at `path` (does not follow trailing symlink).
    pub fn readlink(&self, path: &str) -> Result<String, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.readlink(&rel)
    }

    /// Resizes a regular file at `path` to `size` bytes.
    pub fn truncate(&self, path: &str, size: u64) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.truncate(&rel, size)
    }

    /// Updates permission bits on `path`.
    pub fn chmod(&self, path: &str, mode: u32) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.chmod(&rel, mode)
    }

    /// Updates owner `uid`/`gid` on `path` (`None` leaves the field unchanged).
    pub fn chown(
        &self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.chown(&rel, uid, gid)
    }

    /// Updates owner `uid`/`gid` on `path` without following a trailing symlink.
    pub fn lchown(
        &self,
        path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        mp.fs.chown(&rel, uid, gid)
    }

    /// Updates access/modification timestamps (`(sec, nsec)`) on `path`.
    pub fn utimes(
        &self,
        path: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        let (mp, rel) = self.resolve_follow(path, true)?;
        mp.fs.utimes(&rel, atime, mtime)
    }

    /// Creates a special or regular node at `path`.
    pub fn mknod(
        &self,
        path: &str,
        kind: NodeKind,
        mode: u32,
        rdev: u64,
    ) -> Result<Stat, VfsError> {
        let (mp, rel) = self.resolve_follow(path, false)?;
        if rel.is_empty() {
            return Err(VfsError::AlreadyExists);
        }
        mp.fs.mknod(&rel, kind, mode, rdev)
    }

    /// Returns filesystem-level statistics for the mount owning `path`.
    pub fn statfs(&self, path: &str) -> Result<VfsStatFs, VfsError> {
        let (mp, _) = self.resolve_follow(path, true)?;
        mp.fs.statfs()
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
            out.push(' ');
            out.push_str(mp.fs.mount_opts());
            out.push_str(" 0 0\n");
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

fn normalize_mount_path(path: &str) -> String {
    normalize_abs(path)
}

fn parent_abs(abs_norm: &str) -> &str {
    if abs_norm == "/" {
        return "/";
    }
    match abs_norm.rsplit_once('/') {
        Some(("", _)) | None => "/",
        Some((p, _)) => p,
    }
}

fn join_abs(base: &str, rel: &str) -> String {
    let mut out = String::with_capacity(base.len() + 1 + rel.len());
    out.push_str(base);
    if !base.ends_with('/') {
        out.push('/');
    }
    out.push_str(rel);
    out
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
