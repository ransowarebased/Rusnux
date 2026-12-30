//! Task-binding runtime adapters for [`rusnux_fs::file_table`].

use crate::KernelSyscallRuntime;
use alloc::sync::Arc;

/// `struct file` as this kernel instantiates it.
pub(crate) type File = crate::fs::File<KernelSyscallRuntime>;
/// A counted reference to an open file. Drop it with [`KernelSyscallRuntime::fput`].
pub(crate) type FileRef = Arc<File>;

pub(crate) use rusnux_fs::file_table::alloc_file;

impl KernelSyscallRuntime {
    /// Drops a reference; the last one releases the file.
    pub(crate) fn fput(&mut self, file: FileRef) {
        rusnux_fs::file_table::fput(self, file);
    }
}
