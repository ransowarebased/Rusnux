//! `/proc/<pid>/attr/*`: the SELinux contexts of a task, as
//! `selinux_getprocattr` and `selinux_setprocattr` in Linux.
use super::file_table::{alloc_file, File};
use super::{uaccess, KernelSyscallRuntime};
use crate::fs::FileOperations;
use crate::vfs::procfs::{self, ATTRS};
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::Stat;
use rusnux_security::selinux::{TaskSecurity, SELINUX_MAX_CONTEXT_LEN};

/// Split `/proc/<dir>/attr/<name>` into the task directory and attribute index.
pub(super) fn proc_attr_path(path: &str) -> Option<(&str, usize)> {
    let (dir, rest) = path.strip_prefix("/proc/")?.split_once('/')?;
    let name = rest.strip_prefix("attr/")?;
    ATTRS.iter().position(|&a| a == name).map(|attr| (dir, attr))
}

impl KernelSyscallRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_proc_attr(
        &mut self,
        path: &str,
        dir: &str,
        attr: usize,
        read: bool,
        write: bool,
        fd_flags: i32,
        status_flags: i32,
    ) -> Result<usize, Errno> {
        let pid = if matches!(dir, "self" | "thread-self") {
            self.pid
        } else {
            let pid = dir.parse::<u64>().map_err(|_| Errno::ENOENT)?;
            if pid != self.pid && procfs::task_security(dir).is_none() {
                return Err(Errno::ENOENT);
            }
            pid
        };
        self.mac_open(path, true, read, write, false)?;
        let file = alloc_file(ProcAttr { pid, attr }, None, status_flags);
        self.fd_install(file, fd_flags).map(|fd| fd as usize)
    }

    fn proc_attr_value(&mut self, pid: u64, attr: usize) -> Result<Vec<u8>, Errno> {
        let security = if pid == self.pid {
            self.cred.security
        } else {
            let target = procfs::task_security(&alloc::format!("{pid}")).ok_or(Errno::ESRCH)?;
            self.mac_task(target.sid, "getattr")?;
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
        if sid == 0 || !self.mac_active() {
            return Ok(Vec::new());
        }
        crate::selinux_hooks::SELINUX
            .lock()
            .sid_to_context(sid)
            .map_err(super::selinuxfs::selinux_to_errno)
    }

    fn read_proc_attr(
        &mut self,
        pid: u64,
        attr: usize,
        offset: usize,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        if count == 0 {
            return Ok(0);
        }
        uaccess::validate_user_range(buf, count, true)?;
        let value = self.proc_attr_value(pid, attr)?;
        if offset >= value.len() {
            return Ok(0);
        }
        let n = count.min(value.len() - offset);
        uaccess::copy_to_user(buf, &value[offset..offset + n])?;
        Ok(n)
    }

    fn write_proc_attr(
        &mut self,
        pid: u64,
        attr: usize,
        buf: usize,
        count: usize,
    ) -> Result<usize, Errno> {
        // A task may only write its own attributes.
        if pid != self.pid {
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
        self.mac_self(perm)?;
        if count > SELINUX_MAX_CONTEXT_LEN {
            return Err(Errno::EINVAL);
        }
        let mut data = alloc::vec![0u8; count];
        if count > 0 {
            uaccess::copy_from_user(buf, &mut data)?;
        }
        while matches!(data.last(), Some(0 | b'\n')) {
            data.pop();
        }
        let sid = if data.is_empty() {
            0
        } else {
            if !self.mac_active() {
                return Err(Errno::EINVAL);
            }
            crate::selinux_hooks::SELINUX
                .lock()
                .context_to_sid(&data)
                .map_err(|_| Errno::EINVAL)?
        };
        let mut next = self.cred.security;
        match ATTRS[attr] {
            "current" => {
                if sid == 0 {
                    return Err(Errno::EINVAL);
                }
                if sid != next.sid {
                    self.mac_task(sid, "dyntransition")?;
                    next.sid = sid;
                }
            }
            "exec" => next.exec_sid = sid,
            "fscreate" => next.create_sid = sid,
            "sockcreate" => next.sockcreate_sid = sid,
            // Kernel keyrings do not exist, so the request is only validated.
            _ => (),
        }
        self.set_task_security(next);
        Ok(count)
    }

    /// Commit new SIDs for the running task.
    pub(super) fn set_task_security(&mut self, security: TaskSecurity) {
        self.cred_mut().security = security;
        if let Some(task) = crate::task::SCHEDULER.lock().current_mut() {
            task.creds.security.sid = security.sid;
        }
        procfs::set_task_security(self.pid, security);
    }
}

/// An open `/proc/<pid>/attr/<name>`.
struct ProcAttr {
    pid: u64,
    attr: usize,
}

impl FileOperations<KernelSyscallRuntime> for ProcAttr {
    fn read(&self, file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        let n = rt.read_proc_attr(self.pid, self.attr, file.pos() as usize, buf, count)?;
        file.advance(n);
        Ok(n)
    }

    fn write(&self, _file: &File, rt: &mut KernelSyscallRuntime, buf: usize, count: usize) -> Result<usize, Errno> {
        rt.write_proc_attr(self.pid, self.attr, buf, count)
    }

    fn getattr(&self, _file: &File, _rt: &mut KernelSyscallRuntime, _fd: i32, stat: &mut Stat) -> Result<(), Errno> {
        stat.st_ino = 0x10_0000 + self.pid * 16 + self.attr as u64;
        stat.st_mode = 0o100_666;
        Ok(())
    }
}
