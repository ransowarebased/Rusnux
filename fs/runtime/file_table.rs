//! Open file references for the syscall runtime.

use crate::fs::{FileOperations, Path};
use crate::KernelSyscallRuntime;
use alloc::sync::Arc;

/// `struct file` as this kernel instantiates it.
pub(crate) type File = crate::fs::File<KernelSyscallRuntime>;
/// A counted reference to an open file. Drop it with [`KernelSyscallRuntime::fput`].
pub(crate) type FileRef = Arc<File>;

/// A new open file with one reference.
pub(crate) fn alloc_file(
    f_op: impl FileOperations<KernelSyscallRuntime>,
    f_path: Option<Path>,
    f_flags: i32,
) -> FileRef {
    rusnux_fs::file_table::alloc_file(f_op, f_path, f_flags)
}

impl KernelSyscallRuntime {
    /// Drops a reference; the last one releases the file.
    pub(crate) fn fput(&mut self, file: FileRef) {
        rusnux_fs::file_table::fput(self, file);
    }
}
