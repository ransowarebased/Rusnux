//! `file_operations` of a file opened by path on the mounted VFS.
use super::file_table::File;
use super::namespace::vfs_to_errno;
use super::read_write::{generic_file_llseek, read_to_user, write_from_user};
use super::stat::fill_vfs_stat;
use super::{KernelSyscallRuntime, O_APPEND};
use crate::fs::{FileOperations, MmapRequest};
use crate::mm::vmm::VmArea;
use crate::vfs::{DirEntry, Vfs};
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;

/// The operations of a VFS file; its name is the file's `f_path`.
#[derive(Clone, Copy)]
pub(super) struct VfsFile;

pub(super) fn path(file: &File) -> &str {
    file.f_path.as_ref().map_or("", |p| p.name.as_str())
}

fn vfs(rt: &KernelSyscallRuntime, missing: Errno) -> Result<&Vfs, Errno> {
    rt.vfs.as_ref().ok_or(missing)
}

fn read_at(rt: &KernelSyscallRuntime, file: &File, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
    vfs(rt, Errno::ENOSYS)?
        .read(path(file), pos, out)
        .map_err(vfs_to_errno)
}

fn write_at(rt: &KernelSyscallRuntime, file: &File, pos: u64, data: &[u8]) -> Result<usize, Errno> {
    vfs(rt, Errno::ENOSYS)?
        .write(path(file), pos, data)
        .map_err(vfs_to_errno)
}

impl FileOperations<KernelSyscallRuntime> for VfsFile {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        read_to_user(buf, count, false, |chunk| self.read_iter(file, rt, chunk))
    }

    fn write(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        write_from_user(buf, count, |chunk| {
            let mut pos = file.pos();
            let vfs = vfs(rt, Errno::ENOSYS)?;
            if (file.flags() & O_APPEND) != 0 {
                if let Ok(st) = vfs.stat(path(file)) {
                    pos = st.size;
                }
            }
            let n = vfs.write(path(file), pos, chunk).map_err(vfs_to_errno)?;
            file.set_pos(pos.saturating_add(n as u64));
            Ok(n)
        })
    }

    fn read_iter(&self, file: &File, rt: &mut KernelSyscallRuntime, out: &mut [u8]) -> Result<usize, Errno> {
        let n = read_at(rt, file, file.pos(), out)?;
        file.advance(n);
        Ok(n)
    }

    fn write_iter(&self, file: &File, rt: &mut KernelSyscallRuntime, data: &[u8]) -> Result<usize, Errno> {
        let n = write_at(rt, file, file.pos(), data)?;
        file.advance(n);
        Ok(n)
    }

    fn pread(&self, file: &File, rt: &mut KernelSyscallRuntime, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        read_at(rt, file, pos, out)
    }

    fn pwrite(&self, file: &File, rt: &mut KernelSyscallRuntime, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        write_at(rt, file, pos, data)
    }

    fn llseek(&self, file: &File, rt: &mut KernelSyscallRuntime, offset: isize, whence: i32) -> Result<usize, Errno> {
        generic_file_llseek(file, offset, whence, || {
            let st = vfs(rt, Errno::ENOENT)?
                .stat(path(file))
                .map_err(vfs_to_errno)?;
            Ok(st.size as isize)
        })
    }

    fn iterate_shared(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<Vec<DirEntry>, Errno> {
        vfs(rt, Errno::ENOENT)?
            .readdir(path(file))
            .map_err(vfs_to_errno)
    }

    fn unlocked_ioctl(&self, file: &File, rt: &mut KernelSyscallRuntime, cmd: u32, arg: usize) -> Result<usize, Errno> {
        vfs(rt, Errno::ENOTTY)?
            .ioctl(path(file), cmd, arg)
            .map(|v| v as usize)
            .map_err(vfs_to_errno)
    }

    fn bytes_available(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<usize, Errno> {
        let size = rt.vfs.as_ref().and_then(|v| v.stat(path(file)).ok());
        Ok(size.map_or(0, |st| st.size.saturating_sub(file.pos()) as usize))
    }

    fn mmap(&self, file: &File, rt: &mut KernelSyscallRuntime, request: &MmapRequest, vma: &mut VmArea) -> Result<(), Errno> {
        rt.generic_file_mmap(file, request, vma)
    }

    fn getattr(&self, file: &File, rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        let st = vfs(rt, Errno::ENOENT)?
            .stat(path(file))
            .map_err(vfs_to_errno)?;
        fill_vfs_stat(stat, &st);
        Ok(())
    }

    fn setsize(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, length: usize) -> Result<(), Errno> {
        rt.mac_fd(fd, &["write"])?;
        vfs(rt, Errno::ENOSYS)?
            .truncate(path(file), length as u64)
            .map_err(vfs_to_errno)
    }

    fn fallocate(&self, file: &File, rt: &mut KernelSyscallRuntime, fd: i32, mode: i32, offset: u64, len: u64) -> Result<(), Errno> {
        rt.mac_fd(fd, &["write"])?;
        if mode != 0 && mode != 1 {
            return Err(Errno::EOPNOTSUPP);
        }
        let end = offset.checked_add(len).ok_or(Errno::EFBIG)?;
        let vfs = vfs(rt, Errno::EROFS)?;
        let cur = vfs.stat(path(file)).map_err(vfs_to_errno)?.size;
        // mode == 0 grows the file; mode == 1 (FALLOC_FL_KEEP_SIZE) keeps logical size.
        if mode == 0 && end > cur {
            vfs.truncate(path(file), end).map_err(vfs_to_errno)?;
        }
        Ok(())
    }

    fn security(&self, file: &File, rt: &mut KernelSyscallRuntime) -> Result<Option<(u32, &'static str)>, Errno> {
        rt.path_security(path(file), false)
    }

    fn is_tty_input(&self, file: &File) -> bool {
        matches!(path(file), "/dev/tty" | "/dev/console")
    }
}
