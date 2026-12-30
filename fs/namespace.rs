//! The default mount tree, bind mounts, `mount(2)` and `umount2(2)`.
//!
//! Mounts are private to a mount namespace and never propagate, so the
//! propagation flags are accepted without effect (also `MS_SHARED`, which
//! Android's init sets on `/mnt`).

use crate::vfs::{DirEntry, Filesystem, NodeKind, Stat, VfsError, VfsStatFs};
use alloc::{string::String, sync::Arc, vec::Vec};
use rusnux_uapi::errno::Errno;

/// A directory of another filesystem, optionally read only. Implements both
/// bind mounts and `MS_RDONLY`.
pub struct SubtreeFs {
    pub inner: Arc<dyn Filesystem>,
    pub prefix: String,
    pub read_only: bool,
}

impl SubtreeFs {
    fn path(&self, rel: &str) -> String {
        let rel = rel.trim_matches('/');
        match (self.prefix.is_empty(), rel.is_empty()) {
            (true, _) => String::from(rel),
            (_, true) => self.prefix.clone(),
            _ => alloc::format!("{}/{rel}", self.prefix),
        }
    }

    fn writable(&self) -> Result<(), VfsError> {
        if self.read_only {
            Err(VfsError::ReadOnly)
        } else {
            Ok(())
        }
    }
}

impl Filesystem for SubtreeFs {
    fn fs_type(&self) -> &'static str {
        self.inner.fs_type()
    }
    fn lookup(&self, rel: &str) -> Result<Stat, VfsError> {
        self.inner.lookup(&self.path(rel))
    }
    fn llookup(&self, rel: &str) -> Result<Stat, VfsError> {
        self.inner.llookup(&self.path(rel))
    }
    fn security_label(&self, ino: u64) -> Result<Option<Vec<u8>>, VfsError> {
        self.inner.security_label(ino)
    }
    fn set_security_label(&self, ino: u64, label: Vec<u8>) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.set_security_label(ino, label)
    }
    fn read(&self, rel: &str, offset: u64, buf: &mut [u8]) -> Result<usize, VfsError> {
        self.inner.read(&self.path(rel), offset, buf)
    }
    fn write(&self, rel: &str, offset: u64, buf: &[u8]) -> Result<usize, VfsError> {
        self.writable()?;
        self.inner.write(&self.path(rel), offset, buf)
    }
    fn ioctl(&self, rel: &str, cmd: u32, arg: usize) -> Result<isize, VfsError> {
        self.inner.ioctl(&self.path(rel), cmd, arg)
    }
    fn readdir(&self, rel: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.inner.readdir(&self.path(rel))
    }
    fn create(&self, rel: &str, mode: u32, exclusive: bool) -> Result<Stat, VfsError> {
        self.writable()?;
        self.inner.create(&self.path(rel), mode, exclusive)
    }
    fn mkdir(&self, rel: &str, mode: u32) -> Result<Stat, VfsError> {
        self.writable()?;
        self.inner.mkdir(&self.path(rel), mode)
    }
    fn unlink(&self, rel: &str) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.unlink(&self.path(rel))
    }
    fn rmdir(&self, rel: &str) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.rmdir(&self.path(rel))
    }
    fn rename(&self, old: &str, new: &str) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.rename(&self.path(old), &self.path(new))
    }
    fn symlink(&self, target: &str, link: &str) -> Result<Stat, VfsError> {
        self.writable()?;
        self.inner.symlink(target, &self.path(link))
    }
    fn link(&self, old: &str, new: &str) -> Result<Stat, VfsError> {
        self.writable()?;
        self.inner.link(&self.path(old), &self.path(new))
    }
    fn readlink(&self, rel: &str) -> Result<String, VfsError> {
        self.inner.readlink(&self.path(rel))
    }
    fn truncate(&self, rel: &str, size: u64) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.truncate(&self.path(rel), size)
    }
    fn chmod(&self, rel: &str, mode: u32) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.chmod(&self.path(rel), mode)
    }
    fn chown(&self, rel: &str, uid: Option<u32>, gid: Option<u32>) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.chown(&self.path(rel), uid, gid)
    }
    fn utimes(
        &self,
        rel: &str,
        atime: Option<(u64, u64)>,
        mtime: Option<(u64, u64)>,
    ) -> Result<(), VfsError> {
        self.writable()?;
        self.inner.utimes(&self.path(rel), atime, mtime)
    }
    fn mknod(&self, rel: &str, kind: NodeKind, mode: u32, rdev: u64) -> Result<Stat, VfsError> {
        self.writable()?;
        self.inner.mknod(&self.path(rel), kind, mode, rdev)
    }
    fn statfs(&self) -> Result<VfsStatFs, VfsError> {
        self.inner.statfs()
    }
    fn is_read_only(&self) -> bool {
        self.read_only || self.inner.is_read_only()
    }
}

pub fn vfs_to_errno(err: VfsError) -> Errno {
    match err {
        VfsError::NotFound => Errno::ENOENT,
        VfsError::AlreadyExists => Errno::EEXIST,
        VfsError::NotADirectory => Errno::ENOTDIR,
        VfsError::IsADirectory => Errno::EISDIR,
        VfsError::PermissionDenied => Errno::EACCES,
        VfsError::InvalidArg => Errno::EINVAL,
        VfsError::NotSupported => Errno::ENOSYS,
        VfsError::ReadOnly => Errno::EROFS,
        VfsError::IoError => Errno::EIO,
        VfsError::NoSpace => Errno::ENOSPC,
        VfsError::NotEmpty => Errno::ENOTEMPTY,
        VfsError::CrossDevice => Errno::EXDEV,
        VfsError::Loop => Errno::ELOOP,
        VfsError::NoDevice => Errno::ENXIO,
        VfsError::Busy => Errno::EBUSY,
    }
}
