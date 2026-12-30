//! Read-only filesystem backend trait, `ext4` adapter, and `FileOperations`.

shared_operations! {
    use crate::ext4::{Ext4Volume, EXT4_MAX_PATH_LEN};
    use crate::{BlockDevice, StorageError};
    use alloc::boxed::Box;
    use rusnux_lib::global::Global;
    use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest};
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::types::Stat;

    /// Kernel operations required by [`Ext4File`]'s [`FileOperations`] implementation.
    pub trait Ext4FileHost: FileContext {
        /// Copies bytes produced by `fill` to userspace memory at `buf`.
        fn read_to_user(
            &mut self,
            buf: usize,
            count: usize,
            fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno>;

        /// Generic `llseek(2)` implementation using `size` for `SEEK_END`.
        fn generic_file_llseek(
            &mut self,
            file: &File<Self>,
            offset: isize,
            whence: i32,
            size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
        ) -> Result<usize, Errno>;

        /// Maps a file-backed range into the calling process address space.
        fn generic_file_mmap(
            &mut self,
            file: &File<Self>,
            request: &MmapRequest<Self::PageFlags>,
            vma: &mut Self::VmArea,
        ) -> Result<(), Errno>;

        /// Returns the SELinux `(sid, class)` for `path`, if MAC is active.
        fn path_security(
            &mut self,
            path: &str,
            follow: bool,
        ) -> Result<Option<(u32, &'static str)>, Errno>;
    }

    /// Optional read-only filesystem backend shared by all tasks.
    pub static RO_FS: Global<Option<Box<dyn ReadOnlyFsBackend + Send>>> = Global::new(|| None);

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
    pub struct Ext4File;

    fn file_path<C: FileContext>(file: &File<C>) -> &str {
        file.f_path.as_ref().map_or("", |p| p.name.as_str())
    }

    fn size<C: FileContext>(file: &File<C>) -> Result<u64, Errno> {
        let mut ro = RO_FS.lock();
        ro.as_deref_mut()
            .ok_or(Errno::ENOENT)?
            .stat_size(file_path(file))
            .ok_or(Errno::ENOENT)
    }

    impl<C: Ext4FileHost> FileOperations<C> for Ext4File {
        fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
            cx.read_to_user(buf, count, |cx, chunk| self.read_iter(file, cx, chunk))
        }

        fn write(&self, _file: &File<C>, _cx: &mut C, _buf: usize, _count: usize) -> Result<usize, Errno> {
            Err(Errno::EROFS)
        }

        fn read_iter(&self, file: &File<C>, _cx: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
            let mut ro = RO_FS.lock();
            let n = ro
                .as_deref_mut()
                .ok_or(Errno::ENOENT)?
                .read_at(file_path(file), file.pos(), out)?;
            file.advance(n);
            Ok(n)
        }

        fn write_iter(&self, _file: &File<C>, _cx: &mut C, _data: &[u8]) -> Result<usize, Errno> {
            Err(Errno::EROFS)
        }

        fn pread(&self, file: &File<C>, _cx: &mut C, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
            RO_FS
                .lock()
                .as_deref_mut()
                .ok_or(Errno::ENOENT)?
                .read_at(file_path(file), pos, out)
        }

        fn pwrite(&self, _file: &File<C>, _cx: &mut C, _pos: u64, _data: &[u8]) -> Result<usize, Errno> {
            Err(Errno::EROFS)
        }

        fn llseek(&self, file: &File<C>, cx: &mut C, offset: isize, whence: i32) -> Result<usize, Errno> {
            cx.generic_file_llseek(file, offset, whence, |_cx| Ok(size(file)? as isize))
        }

        fn bytes_available(&self, file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
            Ok(size(file).map_or(0, |size| size.saturating_sub(file.pos()) as usize))
        }

        fn mmap(
            &self,
            file: &File<C>,
            cx: &mut C,
            request: &MmapRequest<C::PageFlags>,
            vma: &mut C::VmArea,
        ) -> Result<(), Errno> {
            cx.generic_file_mmap(file, request, vma)
        }

        fn getattr(&self, file: &File<C>, _cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno> {
            let size = size(file)?;
            stat.st_ino = 8000 + fd as u64;
            stat.st_mode = 0o100_644; // S_IFREG | 0644
            stat.st_size = size as i64;
            Ok(())
        }

        fn setsize(&self, _file: &File<C>, _cx: &mut C, _fd: i32, _length: usize) -> Result<(), Errno> {
            Err(Errno::EROFS)
        }

        fn fallocate(
            &self,
            _file: &File<C>,
            _cx: &mut C,
            _fd: i32,
            _mode: i32,
            _offset: u64,
            _len: u64,
        ) -> Result<(), Errno> {
            Err(Errno::EROFS)
        }

        fn security(&self, file: &File<C>, cx: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
            cx.path_security(file_path(file), true)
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
}

task_operations! {
    use crate::KernelSyscallRuntime;
    use rusnux_linux_compat::errno::Errno;

    impl rusnux_fs::ext4_file::Ext4FileHost for KernelSyscallRuntime {
        fn read_to_user(
            &mut self,
            buf: usize,
            count: usize,
            mut fill: impl FnMut(&mut Self, &mut [u8]) -> Result<usize, Errno>,
        ) -> Result<usize, Errno> {
            super::read_write::read_to_user(buf, count, false, |chunk| fill(self, chunk))
        }

        fn generic_file_llseek(
            &mut self,
            file: &super::file_table::File,
            offset: isize,
            whence: i32,
            size: impl FnOnce(&mut Self) -> Result<isize, Errno>,
        ) -> Result<usize, Errno> {
            super::read_write::generic_file_llseek(file, offset, whence, || size(self))
        }

        fn generic_file_mmap(
            &mut self,
            file: &super::file_table::File,
            request: &crate::fs::MmapRequest,
            vma: &mut crate::mm::vmm::VmArea,
        ) -> Result<(), Errno> {
            KernelSyscallRuntime::generic_file_mmap(self, file, request, vma)
        }

        fn path_security(
            &mut self,
            path: &str,
            follow: bool,
        ) -> Result<Option<(u32, &'static str)>, Errno> {
            KernelSyscallRuntime::path_security(self, path, follow)
        }
    }
}
