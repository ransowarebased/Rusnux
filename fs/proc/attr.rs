//! `/proc/<pid>/attr/*`: the SELinux contexts of a task, as
//! `selinux_getprocattr` and `selinux_setprocattr` in Linux.
//!
//! Runtime interface for process security attributes in procfs.

shared_operations! {
    use crate::file_table::alloc_file;
    use crate::procfs::{self, ATTRS};
    use alloc::vec::Vec;
    use rusnux_linux::fs::{File, FileContext, FileOperations};
    use rusnux_security::selinux::{TaskSecurity, SELINUX_MAX_CONTEXT_LEN};
    use rusnux_uapi::errno::Errno;
    use rusnux_uapi::types::Stat;

    /// Kernel operations required by `/proc/<pid>/attr/*`.
    pub trait ProcAttrHost: FileContext {
        /// Calling task's PID.
        fn current_pid(&self) -> u64;
        /// Calling task's SELinux security attributes.
        fn current_security(&self) -> TaskSecurity;
        /// Commits updated SELinux security attributes for the calling task.
        fn set_task_security(&mut self, security: TaskSecurity);
        /// Installs `file` into the calling process descriptor table.
        fn fd_install(
            &mut self,
            file: alloc::sync::Arc<File<Self>>,
            fd_flags: i32,
        ) -> Result<i32, Errno>;
        /// Validates a user address range for reading or writing.
        fn validate_user_range(&self, addr: usize, len: usize, write: bool) -> Result<(), Errno>;
        /// Copies raw bytes from user memory into `dst`.
        fn copy_from_user(&self, src: usize, dst: &mut [u8]) -> Result<(), Errno>;
        /// Copies raw bytes from `src` into user memory.
        fn copy_to_user(&self, dst: usize, src: &[u8]) -> Result<(), Errno>;
        /// Returns `true` when MAC policy enforcement is active.
        fn mac_active(&self) -> bool;
        /// Checks `open(2)` MAC permissions for `path`.
        fn mac_open(&mut self, path: &str, read: bool, write: bool) -> Result<(), Errno>;
        /// Checks a `process` permission on the calling domain.
        fn mac_self(&mut self, perm: &str) -> Result<(), Errno>;
        /// Checks a `process` permission on another task's SID.
        fn mac_task(&mut self, target_sid: u32, perm: &str) -> Result<(), Errno>;
        /// Converts a SID to its NUL-terminated context bytes.
        fn sid_to_context(&self, sid: u32) -> Result<Vec<u8>, Errno>;
        /// Converts context bytes to a SID.
        fn context_to_sid(&self, ctx: &[u8]) -> Result<u32, Errno>;
    }

    /// Split `/proc/<dir>/attr/<name>` into the task directory and attribute index.
    pub fn proc_attr_path(path: &str) -> Option<(&str, usize)> {
        let (dir, rest) = path.strip_prefix("/proc/")?.split_once('/')?;
        let name = rest.strip_prefix("attr/")?;
        ATTRS
            .iter()
            .position(|&a| a == name)
            .map(|attr| (dir, attr))
    }

    /// Opens `/proc/<dir>/attr/<name>` and installs its descriptor.
    #[allow(clippy::too_many_arguments)]
    pub fn open_proc_attr<C: ProcAttrHost>(
        cx: &mut C,
        path: &str,
        dir: &str,
        attr: usize,
        read: bool,
        write: bool,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        let pid = if matches!(dir, "self" | "thread-self") {
            cx.current_pid()
        } else {
            let pid = dir.parse::<u64>().map_err(|_| Errno::ENOENT)?;
            if pid != cx.current_pid() && procfs::task_security(dir).is_none() {
                return Err(Errno::ENOENT);
            }
            pid
        };
        cx.mac_open(path, read, write)?;
        let file = alloc_file(ProcAttr { pid, attr }, None, status_flags);
        cx.fd_install(file, fd_flags).map(|fd| fd as usize)
    }

    fn proc_attr_value<C: ProcAttrHost>(cx: &mut C, pid: u64, attr: usize) -> Result<Vec<u8>, Errno> {
        let security = if pid == cx.current_pid() {
            cx.current_security()
        } else {
            let target = procfs::task_security(&alloc::format!("{pid}")).ok_or(Errno::ESRCH)?;
            cx.mac_task(target.sid, "getattr")?;
            target
        };
        let sid = match ATTRS[attr] {
            "current" => security.sid,
            "prev" => security.osid,
            "exec" => security.exec_sid,
            "fscreate" => security.create_sid,
            "sockcreate" => security.sockcreate_sid,
            _ => 0,
        };
        // Without a policy there is no context to name.
        if sid == 0 || !cx.mac_active() {
            return Ok(Vec::new());
        }
        cx.sid_to_context(sid)
    }

    fn read_proc_attr<C: ProcAttrHost>(
        cx: &mut C,
        pid: u64,
        attr: usize,
        offset: usize,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        cx.validate_user_range(buf, count, true)?;
        let value = proc_attr_value(cx, pid, attr)?;
        if offset >= value.len() {
            return Ok(0);
        }
        let n = count.min(value.len() - offset);
        cx.copy_to_user(buf, &value[offset..offset + n])?;
        Ok(n)
    }

    fn write_proc_attr<C: ProcAttrHost>(
        cx: &mut C,
        pid: u64,
        attr: usize,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        // A task may only write its own attributes.
        if pid != cx.current_pid() {
            return Err(Errno::EACCES);
        }
        let perm = match ATTRS[attr] {
            "current" => "setcurrent",
            "exec" => "setexec",
            "fscreate" => "setfscreate",
            "keycreate" => "setkeycreate",
            "sockcreate" => "setsockcreate",
            _ => return Err(Errno::EINVAL),
        };
        cx.mac_self(perm)?;
        if count > SELINUX_MAX_CONTEXT_LEN {
            return Err(Errno::EINVAL);
        }
        let mut data = alloc::vec![0u8; count];
        if count > 0 {
            cx.copy_from_user(buf, &mut data)?;
        }
        while matches!(data.last(), Some(0 | b'\n')) {
            data.pop();
        }
        let sid = if data.is_empty() {
            0
        } else {
            if !cx.mac_active() {
                return Err(Errno::EINVAL);
            }
            cx.context_to_sid(&data).map_err(|_| Errno::EINVAL)?
        };
        let mut next = cx.current_security();
        match ATTRS[attr] {
            "current" => {
                if sid == 0 {
                    return Err(Errno::EINVAL);
                }
                if sid != next.sid {
                    cx.mac_task(sid, "dyntransition")?;
                    next.sid = sid;
                }
            }
            "exec" => next.exec_sid = sid,
            "fscreate" => next.create_sid = sid,
            "sockcreate" => next.sockcreate_sid = sid,
            // Kernel keyrings do not exist, so the request is only validated.
            _ => (),
        }
        cx.set_task_security(next);
        Ok(count)
    }

    /// An open `/proc/<pid>/attr/<name>`.
    struct ProcAttr {
        pid: u64,
        attr: usize,
    }

    impl<C: ProcAttrHost> FileOperations<C> for ProcAttr {
        fn read(&self, file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
            let n = read_proc_attr(cx, self.pid, self.attr, file.pos() as usize, buf, count)?;
            file.advance(n);
            Ok(n)
        }

        fn write(&self, _file: &File<C>, cx: &mut C, buf: usize, count: usize) -> Result<usize, Errno> {
            write_proc_attr(cx, self.pid, self.attr, buf, count)
        }

        fn getattr(
            &self,
            _file: &File<C>,
            _cx: &mut C,
            _fd: i32,
            stat: &mut Stat,
        ) -> Result<(), Errno> {
            stat.st_ino = 0x10_0000 + self.pid * 16 + self.attr as u64;
            stat.st_mode = 0o100_666;
            Ok(())
        }
    }
}

task_operations! {
    use crate::file_table::File;
    use crate::{uaccess, KernelSyscallRuntime};
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use rusnux_fs::proc_attr::ProcAttrHost;
    use rusnux_linux_compat::errno::Errno;
    use rusnux_security::selinux::TaskSecurity;

    pub(crate) use rusnux_fs::proc_attr::{open_proc_attr, proc_attr_path};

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
}
