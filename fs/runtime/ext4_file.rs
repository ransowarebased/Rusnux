//! Task-binding runtime adapters for [`rusnux_fs::ext4_file`].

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
