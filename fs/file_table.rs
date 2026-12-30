//! Allocation and release of open files, as in Linux `fs/file_table.c`.
use super::KernelSyscallRuntime;
use crate::fs::{FileOperations, Path};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// `struct file` as this kernel instantiates it.
pub(crate) type File = crate::fs::File<KernelSyscallRuntime>;
/// A counted reference to an open file. Drop it with
/// [`KernelSyscallRuntime::fput`] so that the last one releases the file.
pub(crate) type FileRef = Arc<File>;

/// A new open file with one reference.
pub(crate) fn alloc_file(
    f_op: impl FileOperations<KernelSyscallRuntime>,
    f_path: Option<Path>,
    f_flags: i32,
) -> FileRef {
    Arc::new(File::new(Box::new(f_op), f_path, f_flags))
}

impl KernelSyscallRuntime {
    /// Drops a reference; the last one releases the file.
    pub(crate) fn fput(&mut self, file: FileRef) {
        // Releasing a socket can drop files queued on it, without recursion.
        let mut pending = Vec::new();
        let mut next = Some(file);
        while let Some(file) = next {
            if let Some(file) = Arc::into_inner(file) {
                file.f_op.release(&file, self, &mut pending);
            }
            next = pending.pop();
        }
    }
}
