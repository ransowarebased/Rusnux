//! Child-first process switching. Open pipes stay in the shared kernel table.
use super::file::FdEntry;
use super::{uaccess, KernelSyscallRuntime, UserPagePool};
use crate::mm::vmm::AddressSpace;
use alloc::string::String;
use alloc::vec::Vec;
use rusnux_linux_compat::errno::Errno;
use crate::itimer::ItimerVal;
use rusnux_linux_compat::types::SigAltStack;

/// Saved syscall-visible state of a suspended or backgrounded process.
pub struct ParentState {
    pid: u64,
    tid: u64,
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
    exit_status: Option<i32>,
    sig_mask: u64,
    sig_pending: u64,
    sig_altstack: SigAltStack,
    itimers: [ItimerVal; 3],
}

impl ParentState {
    /// Returns the saved process PID.
    pub fn pid_value(&self) -> u64 {
        self.pid
    }

    /// Returns the saved parent PID.
    pub fn ppid_value(&self) -> u64 {
        self.ppid
    }

    /// Returns `true` if `pid` matches an unreaped zombie recorded on this process.
    pub fn has_zombie(&self, pid: u64) -> bool {
        self.zombies.iter().any(|(p, _)| *p == pid)
    }

    /// Returns `true` if any zombie matches `target_pid` (`<= 0` matches any child).
    pub fn has_matching_zombie(&self, target_pid: i32) -> bool {
        self.zombies
            .iter()
            .any(|(p, _)| target_pid <= 0 || *p == target_pid as u64)
    }

    /// Appends a zombie `(child_pid, status)` entry to this suspended process.
    pub fn push_zombie(&mut self, child_pid: u64, status: i32) {
        self.zombies.push((child_pid, status));
    }

    /// Marks signal `sig` (1..=64) pending on this suspended process.
    pub fn set_pending_signal(&mut self, sig: u32) {
        if (1..=64).contains(&sig) {
            self.sig_pending |= 1u64 << (sig - 1);
        }
    }

    /// Returns `true` if this suspended process has an unmasked pending signal.
    pub fn has_unmasked_pending_signal(&self) -> bool {
        (self.sig_pending & !self.sig_mask) != 0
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
            tid: self.tid,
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
            exit_status: self.exit_status,
            sig_mask: self.posix.sig_mask,
            sig_pending: self.posix.sig_pending,
            sig_altstack: self.posix.sig_altstack,
            itimers: self.posix.itimers,
        };
        self.ppid = self.pid;
        self.pid = self.next_child_pid;
        self.tid = self.pid;
        self.next_child_pid += 1;
        self.clear_child_tid = 0;
        self.exit_status = None;
        // Pending signals are not inherited across fork(2).
        self.posix.sig_pending = 0;
        self.posix.itimers = [ItimerVal::default(); 3];
        state
    }

    /// Swaps the active process-local state in `self` with `other` without cloning
    /// or dropping file descriptors.
    pub fn swap_process_state(&mut self, other: &mut ParentState) {
        core::mem::swap(&mut self.pid, &mut other.pid);
        core::mem::swap(&mut self.tid, &mut other.tid);
        core::mem::swap(&mut self.ppid, &mut other.ppid);
        core::mem::swap(&mut self.fds, &mut other.fds);
        core::mem::swap(&mut self.vmm, &mut other.vmm);
        core::mem::swap(&mut self.brk_base, &mut other.brk_base);
        core::mem::swap(&mut self.brk_cur, &mut other.brk_cur);
        core::mem::swap(&mut self.mmap_cursor, &mut other.mmap_cursor);
        core::mem::swap(&mut self.fallback_pool, &mut other.pool);
        core::mem::swap(&mut self.cwd, &mut other.cwd);
        core::mem::swap(&mut self.exec_path, &mut other.path);
        core::mem::swap(&mut self.comm, &mut other.comm);
        core::mem::swap(&mut self.clear_child_tid, &mut other.clear_tid);
        core::mem::swap(&mut self.robust_list_head, &mut other.robust.0);
        core::mem::swap(&mut self.robust_list_len, &mut other.robust.1);
        core::mem::swap(&mut self.zombies, &mut other.zombies);
        core::mem::swap(&mut self.umask, &mut other.umask);
        core::mem::swap(&mut self.exit_status, &mut other.exit_status);
        core::mem::swap(&mut self.posix.sig_mask, &mut other.sig_mask);
        core::mem::swap(&mut self.posix.sig_pending, &mut other.sig_pending);
        core::mem::swap(&mut self.posix.sig_altstack, &mut other.sig_altstack);
        core::mem::swap(&mut self.posix.itimers, &mut other.itimers);
    }

    /// Closes all open file descriptors belonging to the active process.
    pub fn close_process_fds(&mut self) {
        let fds = core::mem::take(&mut self.fds);
        for fd in fds.into_iter().flatten() {
            self.drop_fd_kind(fd.kind);
        }
    }

    /// Restores `state` as the active process after the outgoing process closed its FDs.
    pub fn restore_process_state(&mut self, state: ParentState) {
        self.pid = state.pid;
        self.tid = state.tid;
        self.ppid = state.ppid;
        self.fds = state.fds;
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
        self.zombies = state.zombies;
        self.umask = state.umask;
        self.exit_status = state.exit_status;
        self.posix.sig_mask = state.sig_mask;
        self.posix.sig_pending = state.sig_pending;
        self.posix.sig_altstack = state.sig_altstack;
        self.posix.itimers = state.itimers;
    }

    /// Appends a zombie `(child_pid, status)` entry to the active process.
    pub fn push_zombie(&mut self, child_pid: u64, status: i32) {
        self.zombies.push((child_pid, status));
    }

    /// Records a zombie `(child_pid, status)` entry on `state` (helper for task exit).
    pub fn push_zombie_to(state: &mut ParentState, child_pid: u64, status: i32) {
        state.push_zombie(child_pid, status);
    }

    /// Returns the active process's blocked signal mask.
    pub fn sig_mask(&self) -> u64 {
        self.posix.sig_mask
    }

    /// Replaces the active process's blocked signal mask (preserving unblockable signals).
    pub fn set_sig_mask(&mut self, mask: u64) {
        let unblockable = (1u64 << 8) | (1u64 << 18);
        self.posix.sig_mask = mask & !unblockable;
    }

    /// Marks signal `sig` (1..=64) pending on the active process.
    pub fn add_sig_pending(&mut self, sig: u32) {
        if (1..=64).contains(&sig) {
            self.posix.sig_pending |= 1u64 << (sig - 1);
        }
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
        self.tid = state.tid;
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
        self.posix.sig_mask = state.sig_mask;
        self.posix.sig_pending = state.sig_pending;
        self.posix.sig_altstack = state.sig_altstack;
        self.posix.itimers = state.itimers;
        child
    }
}
