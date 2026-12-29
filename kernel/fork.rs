//! Child-first process switching. Open pipes stay in the shared kernel table.
use super::file::FdEntry;
use super::{uaccess, KernelSyscallRuntime, UserPagePool};
use crate::mm::vmm::AddressSpace;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;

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

impl ParentState {
    /// Returns the saved parent PID.
    pub fn pid_value(&self) -> u64 {
        self.pid
    }
}

pub(super) fn sys_set_tid_address(
    rt: &mut KernelSyscallRuntime,
    tidptr: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    rt.clear_child_tid = tidptr;
    Ok(rt.tid as usize)
}

pub(super) fn sys_clone(
    rt: &mut KernelSyscallRuntime,
    _flags: usize,
    stack: usize,
    ptid: usize,
    _tls: usize,
    ctid: usize,
) -> Result<usize, Errno> {
    rt.seccomp_guard()?;
    let child_pid = rt.next_child_pid;
    rt.next_child_pid += 1;
    let _ = rt.scheduler.spawn("clone-child", 0, stack);
    if ptid != 0 {
        uaccess::write_user_val(ptid, child_pid as u32)?;
    }
    if ctid != 0 {
        uaccess::write_user_val(ctid, child_pid as u32)?;
    }
    Ok(child_pid as usize)
}

impl KernelSyscallRuntime {
    /// Records the `CLONE_CHILD_CLEARTID` address on the active process.
    pub fn set_clear_child_tid(&mut self, addr: usize) {
        self.clear_child_tid = addr;
    }

    /// Writes a 32-bit PID value to user memory (`CLONE_PARENT_SETTID` / `CLONE_CHILD_SETTID`).
    pub fn write_user_pid(&self, addr: usize, pid: u64) -> Result<(), Errno> {
        uaccess::write_user_val(addr, pid as u32)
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
