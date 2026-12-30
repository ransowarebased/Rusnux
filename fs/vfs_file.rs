//! `file_operations` of a file opened by path on the mounted VFS.
//!
//! Runtime interface for open files backed by the VFS.

shared_operations! {
    use crate::read_write::UserIo;
    use rusnux_linux::fs::{File, FileContext, FileOperations, MmapRequest};
    use rusnux_uapi::fcntl::O_APPEND;
    pub trait VfsHost: FileContext + UserIo {
        fn mounted_vfs(&self) -> Option<&Vfs>;
        fn generic_file_mmap(
            &mut self,
            file: &File<Self>,
            request: &MmapRequest<Self::PageFlags>,
            vma: &mut Self::VmArea,
        ) -> Result<(), Errno>;
        fn check_write(&mut self, fd: i32) -> Result<(), Errno>;
        fn path_security(&mut self, path: &str) -> Result<Option<(u32, &'static str)>, Errno>;
    }

    use super::namespace::vfs_to_errno;
    use super::read_write::{generic_file_llseek, read_to_user, write_from_user};
    use super::stat::fill_vfs_stat;

    use crate::vfs::{DirEntry, Vfs};
    use alloc::vec::Vec;
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::types::Stat;

    /// The operations of a VFS file; its name is the file's `f_path`.
    #[derive(Clone, Copy)]
    pub struct VfsFile;

    pub fn path<C: VfsHost>(file: &File<C>) -> &str {
        file.f_path.as_ref().map_or("", |p| p.name.as_str())
    }

    fn vfs<C: VfsHost>(rt: &C, missing: Errno) -> Result<&Vfs, Errno> {
        rt.mounted_vfs().ok_or(missing)
    }

    fn read_at<C: VfsHost>(rt: &C, file: &File<C>, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
        vfs(rt, Errno::ENOSYS)?
            .read(path(file), pos, out)
            .map_err(vfs_to_errno)
    }

    fn write_at<C: VfsHost>(rt: &C, file: &File<C>, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        vfs(rt, Errno::ENOSYS)?
            .write(path(file), pos, data)
            .map_err(vfs_to_errno)
    }

    impl<C: VfsHost> FileOperations<C> for VfsFile {
        fn read(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
            read_to_user::<C>(buf, count, false, |chunk| self.read_iter(file, rt, chunk))
        }

        fn write(&self, file: &File<C>, rt: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
            write_from_user::<C>(buf, count, |chunk| {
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

        fn read_iter(&self, file: &File<C>, rt: &mut C, out: &mut [u8]) -> Result<usize, Errno> {
            let n = read_at(rt, file, file.pos(), out)?;
            file.advance(n);
            Ok(n)
        }

        fn write_iter(&self, file: &File<C>, rt: &mut C, data: &[u8]) -> Result<usize, Errno> {
            let n = write_at(rt, file, file.pos(), data)?;
            file.advance(n);
            Ok(n)
        }

        fn pread(&self, file: &File<C>, rt: &mut C, pos: u64, out: &mut [u8]) -> Result<usize, Errno> {
            read_at(rt, file, pos, out)
        }

        fn pwrite(&self, file: &File<C>, rt: &mut C, pos: u64, data: &[u8]) -> Result<usize, Errno> {
            write_at(rt, file, pos, data)
        }

        fn llseek(
            &self,
            file: &File<C>,
            rt: &mut C,
            offset: isize,
            whence: i32,
        ) -> Result<usize, Errno> {
            generic_file_llseek(file, offset, whence, || {
                let st = vfs(rt, Errno::ENOENT)?
                    .stat(path(file))
                    .map_err(vfs_to_errno)?;
                Ok(st.size as isize)
            })
        }

        fn iterate_shared(&self, file: &File<C>, rt: &mut C) -> Result<Vec<DirEntry>, Errno> {
            vfs(rt, Errno::ENOENT)?
                .readdir(path(file))
                .map_err(vfs_to_errno)
        }

        fn unlocked_ioctl(
            &self,
            file: &File<C>,
            rt: &mut C,
            cmd: u32,
            arg: usize,
        ) -> Result<usize, Errno> {
            vfs(rt, Errno::ENOTTY)?
                .ioctl(path(file), cmd, arg)
                .map(|v| v as usize)
                .map_err(vfs_to_errno)
        }

        fn bytes_available(&self, file: &File<C>, rt: &mut C) -> Result<usize, Errno> {
            let size = rt.mounted_vfs().and_then(|v| v.stat(path(file)).ok());
            Ok(size.map_or(0, |st| st.size.saturating_sub(file.pos()) as usize))
        }

        fn mmap(
            &self,
            file: &File<C>,
            rt: &mut C,
            request: &MmapRequest<C::PageFlags>,
            vma: &mut C::VmArea,
        ) -> Result<(), Errno> {
            rt.generic_file_mmap(file, request, vma)
        }

        fn getattr(&self, file: &File<C>, rt: &mut C, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
            let st = vfs(rt, Errno::ENOENT)?
                .stat(path(file))
                .map_err(vfs_to_errno)?;
            fill_vfs_stat(stat, &st);
            Ok(())
        }

        fn setsize(&self, file: &File<C>, rt: &mut C, fd: i32, length: usize) -> Result<(), Errno> {
            rt.check_write(fd)?;
            vfs(rt, Errno::ENOSYS)?
                .truncate(path(file), length as u64)
                .map_err(vfs_to_errno)
        }

        fn fallocate(
            &self,
            file: &File<C>,
            rt: &mut C,
            fd: i32,
            mode: i32,
            offset: u64,
            len: u64,
        ) -> Result<(), Errno> {
            rt.check_write(fd)?;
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

        fn security(&self, file: &File<C>, rt: &mut C) -> Result<Option<(u32, &'static str)>, Errno> {
            rt.path_security(path(file))
        }

        fn is_tty_input(&self, file: &File<C>) -> bool {
            matches!(path(file), "/dev/tty" | "/dev/console")
        }
    }
}

task_operations! {
    use crate::file_table::File;
    use crate::KernelSyscallRuntime;
    use rusnux_fs::vfs_file::VfsHost;
    use rusnux_linux_compat::errno::Errno;

    pub(crate) use rusnux_fs::vfs_file::VfsFile;

    impl VfsHost for KernelSyscallRuntime {
        fn mounted_vfs(&self) -> Option<&crate::vfs::Vfs> {
            self.vfs.as_ref()
        }
        fn generic_file_mmap(
            &mut self,
            file: &File,
            request: &crate::fs::MmapRequest,
            vma: &mut rusnux_mm::vmm::VmArea,
        ) -> Result<(), Errno> {
            KernelSyscallRuntime::generic_file_mmap(self, file, request, vma)
        }
        fn check_write(&mut self, fd: i32) -> Result<(), Errno> {
            self.mac_fd(fd, &["write"])
        }
        fn path_security(&mut self, path: &str) -> Result<Option<(u32, &'static str)>, Errno> {
            KernelSyscallRuntime::path_security(self, path, false)
        }
    }
}
