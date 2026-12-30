//! Allocation and release of open files, as in Linux `fs/file_table.c`.
//!
//! Open file references for the syscall runtime.

shared_operations! {
    use alloc::boxed::Box;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use rusnux_linux::fs::{File, FileContext, FileOperations, Path};

    /// Allocates a new open file with one reference.
    pub fn alloc_file<C: FileContext>(
        f_op: impl FileOperations<C>,
        f_path: Option<Path>,
        f_flags: i32,
    ) -> Arc<File<C>> {
        Arc::new(File::new(Box::new(f_op), f_path, f_flags))
    }

    /// Drops a reference; the last one releases the file (iteratively to avoid recursion).
    pub fn fput<C: FileContext>(cx: &mut C, file: Arc<File<C>>) {
        let mut pending = Vec::new();
        let mut next = Some(file);
        while let Some(file) = next {
            if let Some(file) = Arc::into_inner(file) {
                file.f_op.release(&file, cx, &mut pending);
            }
            next = pending.pop();
        }
    }
}

task_operations! {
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
}
