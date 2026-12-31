//! `/proc/<pid>/attr/*`: the SELinux contexts of a task, as
//! `selinux_getprocattr` and `selinux_setprocattr` in Linux.
//!
//! Runtime interface for process security attributes in procfs.

use rusnux_linux::file::alloc_file;
use crate::procfs::{self, ATTRS};
use alloc::vec::Vec;
use rusnux_linux::fdtable::FdTable;
use rusnux_linux::fs::{File, FileOperations};
use rusnux_linux::uaccess;
use rusnux_security::selinux::hooks::{MacHooks, MacHost, SELINUX};
use rusnux_security::selinux::selinuxfs_vfs::selinux_to_errno;
use rusnux_security::selinux::{TaskSecurity, SELINUX_MAX_CONTEXT_LEN};
use rusnux_uapi::errno::Errno;
use rusnux_uapi::types::Stat;

/// Kernel operations required by `/proc/<pid>/attr/*`.
pub trait ProcAttrHost: MacHost + FdTable {
    /// Commits updated SELinux security attributes for the calling task.
    fn set_task_security(&mut self, security: TaskSecurity);
}

fn sid_to_context(sid: u32) -> Result<Vec<u8>, Errno> {
    SELINUX
        .lock()
        .sid_to_context(sid)
        .map_err(selinux_to_errno)
}

fn context_to_sid(ctx: &[u8]) -> Result<u32, Errno> {
    SELINUX
        .lock()
        .context_to_sid(ctx)
        .map_err(|_| Errno::EINVAL)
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

/// Parameters for opening a `/proc/<dir>/attr/<name>` descriptor.
pub struct ProcAttrOpen<'a> {
    /// Full path passed to open, used for MAC permission checks.
    pub path: &'a str,
    /// Task directory component (`"self"`, `"thread-self"`, or numeric PID).
    pub dir: &'a str,
    /// Index into `procfs::ATTRS`.
    pub attr: usize,
    /// Whether read access was requested.
    pub read: bool,
    /// Whether write access was requested.
    pub write: bool,
    /// Descriptor flags such as `FD_CLOEXEC`.
    pub fd_flags: i32,
    /// File status flags such as `O_RDONLY`, `O_WRONLY`, or `O_RDWR`.
    pub status_flags: i32,
}

/// Opens `/proc/<dir>/attr/<name>` and installs its descriptor.
pub fn open_proc_attr<C: ProcAttrHost>(
    cx: &mut C,
    open: ProcAttrOpen<'_>,
) -> Result<usize, Errno> {
    let pid = if matches!(open.dir, "self" | "thread-self") {
        cx.current_pid()
    } else {
        let pid = open.dir.parse::<u64>().map_err(|_| Errno::ENOENT)?;
        if pid != cx.current_pid() && procfs::task_security(open.dir).is_none() {
            return Err(Errno::ENOENT);
        }
        pid
    };
    cx.mac_open(open.path, true, open.read, open.write, false)?;
    let file = alloc_file(ProcAttr { pid, attr: open.attr }, None, open.status_flags);
    cx.fd_install(file, open.fd_flags)
        .and_then(|fd| usize::try_from(fd).map_err(|_| Errno::EBADF))
}

fn proc_attr_value<C: ProcAttrHost>(cx: &mut C, pid: u64, attr: usize) -> Result<Vec<u8>, Errno> {
    let security = if pid == cx.current_pid() {
        *cx.current_security()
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
    sid_to_context(sid)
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
    uaccess::validate_user_range(buf, count, true)?;
    let value = proc_attr_value(cx, pid, attr)?;
    if offset >= value.len() {
        return Ok(0);
    }
    let n = count.min(value.len() - offset);
    uaccess::copy_to_user(buf, &value[offset..offset + n])?;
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
        uaccess::copy_from_user(buf, &mut data)?;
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
        context_to_sid(&data)?
    };
    let mut next = *cx.current_security();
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

    fn can_poll(&self, _file: &File<C>, _cx: &mut C) -> bool {
        false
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
