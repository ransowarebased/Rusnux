//! Task-binding runtime adapters for [`rusnux_fs::vfs_file`].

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
