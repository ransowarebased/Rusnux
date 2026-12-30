use crate::global::Global;
use alloc::boxed::Box;
use rusnux_fs::ext4::EXT4_MAX_PATH_LEN;
use rusnux_fs::{BlockDevice, Ext4Volume, StorageError};
use rusnux_linux_compat::errno::Errno;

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
