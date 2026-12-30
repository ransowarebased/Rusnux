//! Runtime interface for process security attributes in procfs.

use crate::file_table::File;
use crate::{uaccess, KernelSyscallRuntime};
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_fs::proc_attr::{self as raw_proc_attr, ProcAttrHost};
use rusnux_linux_compat::errno::Errno;
use rusnux_security::selinux::TaskSecurity;

pub(crate) use raw_proc_attr::proc_attr_path;

impl ProcAttrHost for KernelSyscallRuntime {
    fn current_pid(&self) -> u64 {
        self.pid
    }

    fn current_security(&self) -> TaskSecurity {
        self.cred.security
    }

    fn set_task_security(&mut self, security: TaskSecurity) {
        self.cred_mut().security = security;
        if let Some(task) = crate::task::SCHEDULER.lock().current_mut() {
            task.creds.security.sid = security.sid;
        }
        crate::vfs::procfs::set_task_security(self.pid, security);
    }

    fn fd_install(&mut self, file: Arc<File>, fd_flags: i32) -> Result<i32, Errno> {
        KernelSyscallRuntime::fd_install(self, file, fd_flags)
    }

    fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno> {
        uaccess::validate_user_range(addr, len, write)
    }

    fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno> {
        uaccess::copy_from_user(src, dst)
    }

    fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno> {
        uaccess::copy_to_user(dst, src)
    }

    fn mac_active(&self) -> bool {
        KernelSyscallRuntime::mac_active(self)
    }

    fn mac_open(&mut self, path: &str, read: bool, write: bool) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_open(self, path, true, read, write, false)
    }

    fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_self(self, perm)
    }

    fn mac_task(&mut self, target_sid: u32, perm: &str) -> Result<(), Errno> {
        KernelSyscallRuntime::mac_task(self, target_sid, perm)
    }

    fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno> {
        crate::selinux_hooks::SELINUX
            .lock()
            .sid_to_context(sid)
            .map_err(crate::selinuxfs::selinux_to_errno)
    }

    fn context_to_sid(&self, ctx: &[u8]) -> Result<u32, Errno> {
        crate::selinux_hooks::SELINUX
            .lock()
            .context_to_sid(ctx)
            .map_err(|_| Errno::EINVAL)
    }
}

impl KernelSyscallRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_proc_attr(
        &mut self,
        path: &str,
        dir: &str,
        attr: usize,
        read: bool,
        write: bool,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        raw_proc_attr::open_proc_attr(self, path, dir, attr, read, write, fd_flags, status_flags)
    }
}
