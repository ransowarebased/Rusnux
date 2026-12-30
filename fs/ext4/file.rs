use super::file_table::File;
use super::read_write::{generic_file_llseek, read_to_user};
use super::vfs_file::path;
use super::KernelSyscallRuntime;
use crate::fs::{FileOperations, MmapRequest};
use crate::mm::vmm::VmArea;
use rusnux_fs::ext4::EXT4_MAX_PATH_LEN;
use rusnux_fs::{BlockDevice, Ext4Volume, StorageError};
use crate::global::Global;
use alloc::boxed::Box;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

/// Optional read-only filesystem backend shared by all tasks.
pub(crate) static RO_FS: Global<Option<Box<dyn ReadOnlyFsBackend + Send>>> = Global::new(|| None);

/// Pluggable read-only filesystem backend for paths not owned by `/dev`, `/proc`,
/// `/sys`, or `/sys/fs/selinux` (for example `ext4` over `RomBlockDevice` or
/// `PartitionView` on SDHCI).
pub trait ReadOnlyFsBackend {
    /// Returns the regular file size in bytes if `path` exists in the backend.
    fn stat_size(&mut self, path: &str) -> Option<u64>;

    /// Read security.selinux without assuming all backends support xattrs.
    fn security_label(&mut self, path: &str, _follow: bool) -> Result<Option<alloc::vec::Vec<u8>>, Errno> {
        self.stat_size(path).map(|_| None).ok_or(Errno::ENOENT)
    }

    /// Reads bytes from `path` starting at `offset` into `out`, returning bytes read (`0` at EOF).
    fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno>;
}

/// Read-only [`ReadOnlyFsBackend`] adapter owning a [`BlockDevice`] formatted as `ext4`.
///
/// Works identically over `RomBlockDevice` (QEMU/selftests) and `PartitionView`
/// backed by a hardware block driver (e.g. SDHCI). Checks `inode.is_file()` before
/// reading so symlinks are never misread as inline data blocks.
pub struct Ext4RoBackend<D: BlockDevice> {
    dev: D,
    start_lba: u64,
}

impl<D: BlockDevice> Ext4RoBackend<D> {
    /// Wraps a read-only `ext4` [`BlockDevice`] starting at `start_lba`.
    pub const fn new(dev: D, start_lba: u64) -> Self {
        Self { dev, start_lba }
    }

    /// Consumes this adapter and returns the inner [`BlockDevice`].
    pub fn into_inner(self) -> D {
        self.dev
    }
}

impl<D: BlockDevice> ReadOnlyFsBackend for Ext4RoBackend<D> {
    fn security_label(&mut self, path: &str, follow: bool) -> Result<Option<alloc::vec::Vec<u8>>, Errno> {
        let mut vol = Ext4Volume::mount(&mut self.dev, self.start_lba).map_err(storage_to_errno)?;
        let mut buf = alloc::vec![0; rusnux_security::selinux::SELINUX_MAX_CONTEXT_LEN];
        match vol.read_security_label(path, follow, &mut buf).map_err(storage_to_errno)? {
            Some(n) => { buf.truncate(n); Ok(Some(buf)) }
            None => Ok(None),
        }
    }

    fn stat_size(&mut self, path: &str) -> Option<u64> {
        let mut vol = Ext4Volume::mount(&mut self.dev, self.start_lba).ok()?;
        let mut resolved = [0u8; EXT4_MAX_PATH_LEN];
        let (_len, inode) = vol.resolve_path_follow(path, 8, &mut resolved).ok()?;
        if inode.is_file() {
            Some(inode.size)
        } else {
            None
        }
    }

    fn read_at(&mut self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Errno> {
        let mut vol = Ext4Volume::mount(&mut self.dev, self.start_lba).map_err(storage_to_errno)?;
        let mut resolved = [0u8; EXT4_MAX_PATH_LEN];
        let (_len, inode) = vol
            .resolve_path_follow(path, 8, &mut resolved)
            .map_err(storage_to_errno)?;
        if inode.is_dir() {
            return Err(Errno::EISDIR);
        }
        if !inode.is_file() {
            return Err(Errno::EINVAL);
        }
        vol.read_inode_range(&inode, offset, out)
            .map_err(storage_to_errno)
    }
}

/// `file_operations` of a file on the read-only backend; its name is the
/// file's `f_path`.
pub(super) struct Ext4File;

fn size(_rt: &mut KernelSyscallRuntime, file: &File) -> Result<u64, Errno> {
    let mut ro = RO_FS.lock();
    ro.as_deref_mut()
        .ok_or(Errno::ENOENT)?
        .stat_size(path(file))
        .ok_or(Errno::ENOENT)
}

impl FileOperations<KernelSyscallRuntime> for Ext4File {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        read_to_user(buf, count, false, |chunk| self.read_iter(file, rt, chunk))
    }

    fn write(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _buf: usize, _count: usize) -> Result<usize, Errno> {
        Err(Errno::EROFS)
    }

    fn read_iter(&self, file: &File, _rt: &mut KernelSyscallRuntime, out: &mut [u8]) -> Result<usize, Errno> {
        let mut ro = RO_FS.lock();
        let n = ro
            .as_deref_mut()
            .ok_or(Errno::ENOENT)?
            .read_at(path(file), file.pos(), out)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EROFS)
    }

    fn pread(&self, file: &File, _rt: &mut KernelSyscallRuntime, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        RO_FS
            .lock()
            .as_deref_mut()
            .ok_or(Errno::ENOENT)?
            .read_at(path(file), pos, out)
    }

    fn pwrite(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _pos: u64, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EROFS)
    }

    fn llseek(&self, file: &File, rt: &mut KernelSyscallRuntime, offset: isize, whence: i32) -> Result<usize, Errno> {
        generic_file_llseek(file, offset, whence, || Ok(size(rt, file)? as isize))
    }

    fn bytes_available(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        Ok(size(rt, file).map_or(0, |size| size.saturating_sub(file.pos()) as usize))
    }

    fn mmap(&self, file: &File, rt: &mut KernelSyscallRuntime, request: &MmapRequest, vma: &mut VmArea) -> Result<(), Errno> {
        rt.generic_file_mmap(file, request, vma)
    }

    fn getattr(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        let size = size(rt, file)?;
        stat.st_ino = 8000 + fd as u64;
        stat.st_mode = 0o100_644; // S_IFREG | 0644
        stat.st_size = size as i64;
        Ok(())
    }

    fn setsize(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, _length: usize) -> Result<(), Errno> {
        Err(Errno::EROFS)
    }

    fn fallocate(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, _mode: i32, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(Errno::EROFS)
    }

    fn security(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<Option<(u32, &'static str)>, Errno> {
        rt.path_security(path(file), true)
    }
}

fn storage_to_errno(err: StorageError) -> Errno {
    match err {
        StorageError::NotFound => Errno::ENOENT,
        StorageError::NotADirectory => Errno::ENOTDIR,
        StorageError::IsADirectory => Errno::EISDIR,
        StorageError::NotASymlink
        | StorageError::InvalidPath
        | StorageError::InvalidMagic
        | StorageError::UnsupportedVersion
        | StorageError::UnalignedBuffer
        | StorageError::OutOfBounds => Errno::EINVAL,
        StorageError::ReadOnly => Errno::EROFS,
        StorageError::BufferTooSmall => Errno::ENOSPC,
        StorageError::TableFull => Errno::ENOMEM,
        StorageError::Timeout => Errno::ETIMEDOUT,
        StorageError::CardAbsent => Errno::ENODEV,
        StorageError::NotInitialized => Errno::ENXIO,
        StorageError::CommandError
        | StorageError::DataError
        | StorageError::BadChecksum
        | StorageError::CorruptMetadata => Errno::EIO,
    }
}
