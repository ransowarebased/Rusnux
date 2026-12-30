//! The file system context of a task (Linux `fs_struct`), shared on `CLONE_FS`.

use alloc::string::String;

/// Root directory, working directory and file creation mask.
#[derive(Clone, Debug)]
pub struct FsStruct {
    /// Root directory set by `chroot`.
    pub root_dir: String,
    /// Current working directory.
    pub cwd: String,
    /// Permission bits cleared from new files.
    pub umask: u32,
}
