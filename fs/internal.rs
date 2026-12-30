//! What the file system calls need from the calling task (Linux `current`).
//! The kernel core implements [`Current`] once.

use crate::fs_struct::FsStruct;
use crate::proc_attr::ProcAttrHost;
use crate::vfs::{Filesystem, Vfs};
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use rusnux_arch::IrqSafeSpinLock;
use rusnux_linux::char_dev::CharDriver;
use rusnux_linux::fdtable::FdTable;
use rusnux_linux::fs::{File, FileOperations};
use rusnux_linux::sched::{WaitReason, WaitRequest};
use rusnux_mm::mmap::MmapHost;
use rusnux_security::selinux::selinuxfs_vfs::SelinuxFsHost;
use rusnux_security::selinux::TaskSecurity;
use rusnux_uapi::errno::Errno;

/// The calling task.
pub trait Current: FdTable + MmapHost + SelinuxFsHost + ProcAttrHost {
    /// Thread id.
    fn tid(&self) -> u64;
    /// Root directory, working directory and umask.
    fn fs(&self) -> &Arc<IrqSafeSpinLock<FsStruct>>;
    /// The mounts of the task's namespace.
    fn vfs(&self) -> Option<&Vfs>;
    /// Mutable form of [`Self::vfs`].
    fn vfs_mut(&mut self) -> Option<&mut Vfs>;
    /// Path of the running executable.
    fn exec_path(&self) -> &str;
    /// The address space in the format of `/proc/<pid>/maps`.
    fn proc_maps(&self) -> String;
    /// Security attributes, for the exec transition.
    fn security_mut(&mut self) -> &mut TaskSecurity;
    /// Gives the task its own descriptor table if it shares one.
    fn unshare_files(&mut self);

    /// Whether a signal that is not blocked is pending.
    fn signal_pending(&self) -> bool;
    /// Installs the temporary signal mask of `ppoll` and its relatives.
    fn set_user_sigmask(&mut self, mask: usize, size: usize) -> Result<(), Errno>;
    /// Ends [`Self::set_user_sigmask`]. An `interrupted` call keeps the mask.
    fn restore_saved_sigmask_unless(&mut self, interrupted: bool);
    /// Deadline of the `poll` or `select` being restarted.
    fn poll_end_ns(&mut self) -> &mut Option<u64>;
    /// Whether a system call can give up the CPU and restart later.
    fn may_block(&self) -> bool;
    /// Whether the userspace runner has another task to switch to.
    fn other_task_runnable(&self) -> bool;
    /// Whether the scheduler has another task ready.
    fn other_task_queued(&self) -> bool;
    /// Puts the task to sleep when the system call returns.
    fn request_block(&self, request: WaitRequest);
    /// Marks the task blocked in the scheduler at once.
    fn block_now(&self, reason: WaitReason);
    /// Wakes the tasks sleeping on one end of pipe `id`, and with `userspace`
    /// also those of the userspace runner.
    fn wake_pipe(&self, id: usize, write: bool, userspace: bool);
    /// Reads ahead from the console so that pollers see its input.
    fn poll_console(&self);

    /// The character driver above the VFS that owns `path`, and its instance.
    fn cdev_lookup(path: &str) -> Option<(&'static CharDriver<Self>, u32)>;
    /// Opens device `rdev` if its driver is above the file system.
    fn open_misc(
        &mut self,
        rdev: u64,
        fd_flags: i32,
        status_flags: i32,
    ) -> Option<Result<usize, Errno>>;
    /// The terminal's operations, if `path` is a console node.
    fn console_file_ops(&self, path: &str) -> Option<Box<dyn FileOperations<Self>>>;
    /// Opens `/proc/<pid>/ns/<kind>` if `path` names one.
    fn open_ns_file(&mut self, path: &str) -> Option<Result<Arc<File<Self>>, Errno>>;
    /// The namespace id behind `/proc/<pid>/ns/<kind>`, if `path` names one.
    fn ns_file_id(&self, path: &str) -> Option<Result<u32, Errno>>;
    /// Instantiates a filesystem type implemented above the VFS.
    fn get_tree(&mut self, fstype: &str, options: &str) -> Result<Box<dyn Filesystem>, Errno>;
}
