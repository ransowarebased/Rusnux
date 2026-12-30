//! `struct file` and `struct file_operations`, as in Linux `include/linux/fs.h`.
//!
//! The value implementing [`FileOperations`] is both the operations table and
//! the private data of one open file. Generic syscall code only calls through
//! it and never asks which type it is. `C` is what an operation may reach (the
//! calling process, Linux's `current`, and the subsystems); nothing here
//! depends on what `C` is.

use super::net::ProtoOps;
use super::vfs::DirEntry;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::linux::fs::{SEEK_CUR, SEEK_END, SEEK_SET};
use rusnux_uapi::types::{Stat, StatFs};

/// Associated platform types carried by a [`FileOperations`] context `C`.
pub trait FileContext: Sized + 'static {
    /// Virtual memory area descriptor passed to [`FileOperations::mmap`].
    type VmArea;
    /// Architecture page-table permission/attribute flags inside [`MmapRequest`].
    type PageFlags;
}

/// `poll(2)` events a file without its own `poll` is always ready for.
pub const POLLIN: i16 = 0x0001;
/// Writable counterpart of [`POLLIN`].
pub const POLLOUT: i16 = 0x0004;

/// The name a file was opened by (`f_path`), for files that have one.
pub struct Path {
    /// Absolute path.
    pub name: String,
    /// Whether it names a file of the read-only root backend.
    pub ext4: bool,
}

/// The part of a `mmap(2)` request that the generic code resolved.
pub struct MmapRequest<P> {
    /// Chosen user address.
    pub va: u64,
    /// Page-aligned length.
    pub len: u64,
    /// Page-aligned byte offset into the file.
    pub offset: usize,
    /// `PROT_*` bits of the request.
    pub prot: u32,
    /// Page table attributes matching `prot`.
    pub flags: P,
}

/// Operations of an open file. A missing operation keeps the default, which
/// fails the way Linux fails a file without it.
pub trait FileOperations<C: FileContext>: Any + Send + Sync {
    /// `read(2)` into user memory at the file position.
    fn read(&self, _file: &File<C>, _cx: &mut C, _buf: usize, _count: usize) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// `write(2)` from user memory at the file position.
    fn write(&self, _file: &File<C>, _cx: &mut C, _buf: usize, _count: usize) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Read into kernel memory at the file position (`sendfile` source).
    fn read_iter(&self, _file: &File<C>, _cx: &mut C, _out: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Write from kernel memory at the file position (`sendfile` sink).
    fn write_iter(&self, _file: &File<C>, _cx: &mut C, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Positional read; the file position does not move.
    fn pread(&self, _file: &File<C>, _cx: &mut C, _pos: u64, _out: &mut [u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Positional write; the file position does not move.
    fn pwrite(&self, _file: &File<C>, _cx: &mut C, _pos: u64, _data: &[u8]) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Sleep until a [`Self::read_iter`] that returned `EAGAIN` may progress.
    /// Returns the error to hand to userspace.
    fn wait_readable(&self, _file: &File<C>, _cx: &mut C) -> Errno {
        Errno::EAGAIN
    }

    /// `lseek(2)`.
    fn llseek(&self, _file: &File<C>, _cx: &mut C, _offset: isize, _whence: i32) -> Result<usize, Errno> {
        Err(Errno::EINVAL)
    }

    /// Directory entries, for `getdents64(2)`.
    fn iterate_shared(&self, _file: &File<C>, _cx: &mut C) -> Result<Vec<DirEntry>, Errno> {
        Err(Errno::ENOTDIR)
    }

    /// Whether `epoll` can watch the file. Linux refuses files without a poll
    /// operation, such as regular files and directories.
    fn can_poll(&self, _file: &File<C>, _cx: &mut C) -> bool {
        true
    }

    /// Ready events among `requested`, plus `POLLHUP` and `POLLERR`.
    fn poll(&self, _file: &File<C>, _cx: &mut C, requested: i16) -> i16 {
        requested & (POLLIN | POLLOUT)
    }

    /// Commands `fs/ioctl.c` does not handle itself.
    fn unlocked_ioctl(&self, _file: &File<C>, _cx: &mut C, _cmd: u32, _arg: usize) -> Result<usize, Errno> {
        Err(Errno::ENOTTY)
    }

    /// Bytes `FIONREAD` reports, or the error it fails with.
    fn bytes_available(&self, _file: &File<C>, _cx: &mut C) -> Result<usize, Errno> {
        Ok(0)
    }

    /// `FIONBIO` changed `O_NONBLOCK`.
    fn fionbio(&self, _file: &File<C>, _cx: &mut C, _nonblock: bool) {}

    /// Map the pages of `request` and describe the mapping in `vma`.
    fn mmap(
        &self,
        _file: &File<C>,
        _cx: &mut C,
        _request: &MmapRequest<C::PageFlags>,
        _vma: &mut C::VmArea,
    ) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// `fstat(2)`. `stat` arrives with `st_nlink` and `st_blksize` set.
    fn getattr(&self, file: &File<C>, cx: &mut C, fd: i32, stat: &mut Stat) -> Result<(), Errno>;

    /// `ftruncate(2)`.
    fn setsize(&self, _file: &File<C>, _cx: &mut C, _fd: i32, _length: usize) -> Result<(), Errno> {
        Err(Errno::EINVAL)
    }

    /// `fallocate(2)`.
    fn fallocate(&self, _file: &File<C>, _cx: &mut C, _fd: i32, _mode: i32, _offset: u64, _len: u64) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    /// SELinux SID and class of the object behind the file, if it has one.
    fn security(&self, _file: &File<C>, _cx: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
        Ok(None)
    }

    /// `fstatfs(2)` of a file that is not on the filesystem of its path.
    fn super_statfs(&self) -> Option<StatFs> {
        None
    }

    /// Whether `poll` of this file waits for console input.
    fn is_tty_input(&self, _file: &File<C>) -> bool {
        false
    }

    /// The socket behind the file.
    fn socket(&self) -> Option<&dyn ProtoOps<C>> {
        None
    }

    /// The last reference is gone. References this file held are pushed to
    /// `put` for the caller to drop.
    fn release(&self, _file: &File<C>, _cx: &mut C, _put: &mut Vec<Arc<File<C>>>) {}
}

/// An open file, shared by the descriptors that `dup` and `fork` make from it.
pub struct File<C: FileContext> {
    /// Operations and private data.
    pub f_op: Box<dyn FileOperations<C>>,
    /// Path it was opened by, when it has one.
    pub f_path: Option<Path>,
    f_flags: AtomicI32,
    f_pos: AtomicU64,
}

impl<C: FileContext> File<C> {
    /// A new open file at position 0.
    pub fn new(f_op: Box<dyn FileOperations<C>>, f_path: Option<Path>, f_flags: i32) -> Self {
        Self {
            f_op,
            f_path,
            f_flags: AtomicI32::new(f_flags),
            f_pos: AtomicU64::new(0),
        }
    }

    /// Path of a file on the mounted VFS, usable as a directory or a lookup
    /// base; files of the read-only backend have none.
    pub fn vfs_path(&self) -> Option<&str> {
        self.f_path
            .as_ref()
            .filter(|path| !path.ext4)
            .map(|path| path.name.as_str())
    }

    /// File status flags (`O_NONBLOCK`, `O_APPEND`).
    pub fn flags(&self) -> i32 {
        self.f_flags.load(Ordering::Relaxed)
    }

    /// Replaces the file status flags.
    pub fn set_flags(&self, flags: i32) {
        self.f_flags.store(flags, Ordering::Relaxed);
    }

    /// Current file position.
    pub fn pos(&self) -> u64 {
        self.f_pos.load(Ordering::Relaxed)
    }

    /// Moves the file position.
    pub fn set_pos(&self, pos: u64) {
        self.f_pos.store(pos, Ordering::Relaxed);
    }

    /// Moves the file position forward by a transfer of `n` bytes.
    pub fn advance(&self, n: usize) {
        self.set_pos(self.pos().saturating_add(n as u64));
    }

    /// The private data, if this file is a `T`: how a subsystem recognizes its
    /// own files (Linux compares `f_op`).
    pub fn private<T: FileOperations<C>>(&self) -> Option<&T> {
        let any: &dyn Any = &*self.f_op;
        any.downcast_ref()
    }
}

/// `lseek(2)` of a seekable file; `end` is only asked for with `SEEK_END`.
pub fn generic_file_llseek<C: FileContext>(
    file: &File<C>,
    offset: isize,
    whence: i32,
    end: impl FnOnce() -> Result<isize, Errno>,
) -> Result<usize, Errno> {
    let base = match whence {
        SEEK_SET => 0,
        SEEK_CUR => file.pos() as isize,
        SEEK_END => end()?,
        _ => return Err(Errno::EINVAL),
    };
    let next = base.checked_add(offset).ok_or(Errno::EINVAL)?;
    if next < 0 {
        return Err(Errno::EINVAL);
    }
    file.set_pos(next as u64);
    Ok(next as usize)
}
