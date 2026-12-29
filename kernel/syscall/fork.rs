//! Child-first process switching. Open pipes stay in the shared kernel table.
use super::*;
use alloc::string::ToString;

/// Saved syscall-visible state of a suspended parent.
pub struct ParentState {
    pid: u64,
    ppid: u64,
    fds: Vec<Option<FdEntry>>,
    vmm: AddressSpace,
    brk_base: u64,
    brk_cur: u64,
    mmap_cursor: u64,
    pool: UserPagePool,
    cwd: String,
    path: String,
    comm: [u8; 16],
    clear_tid: usize,
    robust: (usize, usize),
    zombies: Vec<(u64, i32)>,
    umask: u32,
}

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
    let mut remaining = 16384;
    for i in 0..128 {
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

impl KernelSyscallRuntime {
    pub(super) fn absolute(&self, path: &str) -> String {
        if path.is_empty() {
            return String::new();
        }
        let mut out = if path.starts_with('/') {
            String::new()
        } else {
            self.cwd.clone()
        };
        for component in path.split('/') {
            match component {
                "" | "." => (),
                ".." => out.truncate(out.rfind('/').unwrap_or(0)),
                name => {
                    if out != "/" {
                        out.push('/');
                    }
                    out.push_str(name);
                }
            }
        }
        if out.is_empty() {
            "/".to_string()
        } else {
            out
        }
    }

    /// Resolve relative *at paths against the caller's open directory.
    pub(super) fn resolve_at(&self, dirfd: i32, pathname: usize) -> Result<String, Errno> {
        let name = self.read_cstr(pathname, 256)?;
        if name.is_empty() {
            return Err(Errno::ENOENT);
        }
        if dirfd == AT_FDCWD || name.starts_with('/') {
            return Ok(self.absolute(&name));
        }
        let entry = self
            .fds
            .get(dirfd as usize)
            .and_then(Option::as_ref)
            .ok_or(Errno::EBADF)?;
        let FdKind::VfsFile { path, .. } = &entry.kind else {
            return Err(Errno::ENOTDIR);
        };
        let stat = self
            .vfs
            .as_ref()
            .ok_or(Errno::ENOENT)?
            .stat(path)
            .map_err(vfs_to_errno)?;
        if stat.kind != NodeKind::Directory {
            return Err(Errno::ENOTDIR);
        }
        Ok(self.absolute(&alloc::format!("{path}/{name}")))
    }

    /// Apply normal syscall entry policy before replacing the exception frame.
    pub fn check_process_call(&mut self, nr: usize, args: [usize; 6]) -> Result<(), Errno> {
        self.on_syscall_enter(rusnux_linux_compat::dispatch::SyscallTraceEvent {
            nr,
            name: rusnux_linux_compat::syscall_nr::syscall_name(nr),
            args,
            ret: None,
        });
        self.seccomp_guard()
    }

    /// Copy the three arguments of execve using the caller's page tables.
    pub fn exec_args(&self, args: [usize; 6]) -> Result<ExecArgs, Errno> {
        let path = self.absolute(&self.read_cstr(args[0], 256)?);
        Ok(ExecArgs {
            path,
            argv: strings(args[1])?,
            env: strings(args[2])?,
        })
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

    /// Save parent state and move the child's allocator into the copied address space.
    ///
    /// # Safety
    /// Both bases identify equal-sized, private identity-mapped arenas. The entire
    /// current user pool must be contained in the first and copied to the second.
    pub unsafe fn fork_process(&mut self, src: usize, dst: usize) -> ParentState {
        let fds = self.fds.clone();
        for fd in fds.iter().flatten() {
            self.clone_fd_ref(&fd.kind);
        }
        let child_pool = UserPagePool {
            next_pa: dst + (self.fallback_pool.next_pa - src),
            end_pa: dst + (self.fallback_pool.end_pa - src),
        };
        let state = ParentState {
            pid: self.pid,
            ppid: self.ppid,
            fds,
            vmm: self.vmm.clone(),
            brk_base: self.brk_base,
            brk_cur: self.brk_cur,
            mmap_cursor: self.mmap_cursor,
            pool: core::mem::replace(&mut self.fallback_pool, child_pool),
            cwd: self.cwd.clone(),
            path: self.exec_path.clone(),
            comm: self.comm,
            clear_tid: self.clear_child_tid,
            robust: (self.robust_list_head, self.robust_list_len),
            zombies: core::mem::take(&mut self.zombies),
            umask: self.umask,
        };
        self.ppid = self.pid;
        self.pid = self.next_child_pid;
        self.tid = self.pid;
        self.next_child_pid += 1;
        self.clear_child_tid = 0;
        state
    }

    /// Close the child's descriptors, restore the parent and enqueue a wait status.
    pub fn reap_child(&mut self, state: ParentState, status: i32) -> u64 {
        let child = self.pid;
        for fd in core::mem::replace(&mut self.fds, state.fds)
            .into_iter()
            .flatten()
        {
            self.drop_fd_kind(fd.kind);
        }
        self.pid = state.pid;
        self.tid = state.pid;
        self.ppid = state.ppid;
        self.vmm = state.vmm;
        self.brk_base = state.brk_base;
        self.brk_cur = state.brk_cur;
        self.mmap_cursor = state.mmap_cursor;
        self.fallback_pool = state.pool;
        self.cwd = state.cwd;
        self.exec_path = state.path;
        self.comm = state.comm;
        self.clear_child_tid = state.clear_tid;
        (self.robust_list_head, self.robust_list_len) = state.robust;
        self.umask = state.umask;
        self.zombies = state.zombies;
        self.zombies.push((child, status));
        self.exit_status = None;
        child
    }
}
