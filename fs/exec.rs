use super::namespace::vfs_to_errno;
use super::{uaccess, KernelSyscallRuntime, FD_CLOEXEC};
use crate::vfs::NodeKind;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;

/// Owned arguments copied before switching away from the calling address space.
pub struct ExecArgs {
    /// Normalized executable name.
    pub path: String,
    /// Argument vector, including `argv[0]`.
    pub argv: Vec<String>,
    /// Environment inherited by the new program.
    pub env: Vec<String>,
}

fn strings(ptr: usize) -> Result<Vec<String>, Errno> {
    let mut result = Vec::new();
    if ptr == 0 {
        return Ok(result);
    }
    let mut remaining = 65536;
    for i in 0..1024 {
        let p: usize = uaccess::read_user_val(ptr.checked_add(i * 8).ok_or(Errno::EFAULT)?)?;
        if p == 0 {
            return Ok(result);
        }
        let s = uaccess::copy_cstr_from_user(p, remaining)?;
        remaining = remaining.checked_sub(s.len() + 1).ok_or(Errno::E2BIG)?;
        result.push(s);
    }
    Err(Errno::E2BIG)
}

pub(super) fn sys_execve(
    rt: &mut KernelSyscallRuntime,
    filename: usize,
    _argv: usize,
    _envp: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let path = rt.read_cstr(filename, 256)?;
    if let Some(hook) = rt.execve_hook {
        let code = hook(&path)?;
        return Ok(code as usize);
    }
    Err(Errno::ENOENT)
}

impl KernelSyscallRuntime {
    /// Copy the three arguments of execve using the caller's page tables.
    pub fn exec_args(&self, args: [usize; 6]) -> Result<ExecArgs, Errno> {
        let path = self.absolute(&self.read_cstr(args[0], 1024)?);
        Ok(ExecArgs {
            path,
            argv: strings(args[1])?,
            env: strings(args[2])?,
        })
    }

    /// Reads an executable regular file from the mounted VFS (fallback for writable tmpfs).
    pub fn vfs_read_executable(&self, path: &str) -> Result<Vec<u8>, Errno> {
        const MAX_EXEC_BYTES: u64 = 4 * 1024 * 1024;
        let vfs = self.vfs.as_ref().ok_or(Errno::ENOENT)?;
        let stat = vfs.stat(path).map_err(vfs_to_errno)?;
        if stat.kind != NodeKind::Regular || (stat.mode & 0o111) == 0 {
            return Err(Errno::EACCES);
        }
        if stat.size == 0 || stat.size > MAX_EXEC_BYTES {
            return Err(Errno::ENOEXEC);
        }
        let total = stat.size as usize;
        let mut buf = alloc::vec![0u8; total];
        let mut off = 0usize;
        while off < total {
            let n = vfs
                .read(path, off as u64, &mut buf[off..])
                .map_err(vfs_to_errno)?;
            if n == 0 {
                break;
            }
            off += n;
        }
        buf.truncate(off);
        Ok(buf)
    }

    /// Install a new image and honor close-on-exec.
    pub fn commit_exec(&mut self, path: &str, brk: u64) {
        for i in 0..self.fds.len() {
            if self.fds[i]
                .as_ref()
                .is_some_and(|fd| fd.fd_flags & FD_CLOEXEC != 0)
            {
                if let Some(entry) = self.fds[i].take() {
                    self.drop_fd_kind(entry.kind);
                }
            }
        }
        self.serial_shell = true;
        self.set_exec_path(path);
        self.comm.fill(0);
        let name = path.rsplit('/').next().unwrap_or("").as_bytes();
        let n = name.len().min(15);
        self.comm[..n].copy_from_slice(&name[..n]);
        self.clear_child_tid = 0;
        self.robust_list_head = 0;
        self.robust_list_len = 0;
        self.reset_for_process(brk, 0x0200_0000);
    }

    /// Configures the executable path reported by `readlinkat("/proc/self/exe", ...)`.
    pub fn set_exec_path(&mut self, path: &str) {
        self.exec_path.clear();
        self.exec_path.push_str(path);
    }

    /// Registers an optional `execve` handler for launching follow-up binaries.
    pub fn set_execve_hook(&mut self, hook: fn(path: &str) -> Result<i32, Errno>) {
        self.execve_hook = Some(hook);
    }
}
