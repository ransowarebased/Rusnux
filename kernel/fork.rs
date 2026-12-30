//! Process creation and saved per-task state. Open pipes stay in the shared kernel table.
use super::{nsproxy, uaccess, KernelSyscallRuntime, UserPagePool};
use crate::global::Global;
use crate::itimer::ItimerVal;
use crate::runtime::{
    FilesStruct, FsStruct, MmStruct, Seccomp, SighandStruct, SignalStruct, UtsState,
};
use crate::task::{RunQueue, TaskState, UserTask, WaitReason, MAX_TASKS};
use crate::vfs::procfs;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::{
    exceptions::{CloneArgs, TrapFrame},
    processor, IrqSafeSpinLock,
};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::SigAltStack;

/// Next process id to hand out; 1 is the initial process.
pub(crate) static NEXT_PID: Global<u64> = Global::new(|| 2);

fn alloc_pid() -> u64 {
    let mut next = NEXT_PID.lock();
    let pid = *next;
    *next += 1;
    pid
}

/// Saved syscall-visible state of a suspended or backgrounded process.
pub struct ParentState {
    pid: u64,
    tid: u64,
    ppid: u64,
    cred: Arc<crate::cred::Cred>,
    mm: Arc<IrqSafeSpinLock<MmStruct>>,
    files: Arc<IrqSafeSpinLock<FilesStruct>>,
    fs: Arc<IrqSafeSpinLock<FsStruct>>,
    path: String,
    comm: [u8; 16],
    clear_tid: usize,
    robust: (usize, usize),
    zombies: Vec<(u64, i32)>,
    exit_status: Option<i32>,
    nice: i32,
    sig_mask: u64,
    sig_pending: u64,
    sig_suspend_saved: Option<u64>,
    poll_end_ns: Option<u64>,
    sig_altstack: SigAltStack,
    signal: Arc<IrqSafeSpinLock<SignalStruct>>,
    sighand: Arc<IrqSafeSpinLock<SighandStruct>>,
    uts: UtsState,
    ns: crate::nsproxy::NsProxy,
    no_new_privs: bool,
    seccomp: Seccomp,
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

    /// Returns `false` if the pending signals let a blocked `read` or `wait4`
    /// restart after their handler (`SIGCHLD` with `SA_RESTART`).
    pub(crate) fn pending_signal_interrupts(&self) -> bool {
        !crate::signal::restarts_syscall(&self.sighand, self.sig_pending & !self.sig_mask)
    }

    pub(crate) fn sig_mask(&self) -> u64 {
        self.sig_mask
    }

    pub(crate) fn sighand(&self) -> &Arc<IrqSafeSpinLock<SighandStruct>> {
        &self.sighand
    }
}

pub(super) fn sys_set_tid_address(
    rt: &mut KernelSyscallRuntime,
    tidptr: usize,
) -> Result<usize, Errno> {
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
    rt.mac_self("fork")?;
    let child_pid = alloc_pid();
    let _child_sid = {
        let mut sched = crate::task::SCHEDULER.lock();
        let child_sid = sched.spawn("clone-child", 0, stack);
        if let Some(task) = sched.get_mut(child_sid) {
            task.creds.security.sid = rt.cred.security.sid;
        }
        child_sid
    };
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

    /// Save parent state and move the child into a copied address space (plain `fork`).
    ///
    /// # Safety
    /// Both bases identify equal-sized, private identity-mapped arenas. The entire
    /// current user pool must be contained in the first and copied to the second.
    pub unsafe fn fork_process(&mut self, src: usize, dst: usize) -> ParentState {
        // SAFETY: Caller guarantees the arena contract for `(src, dst)`.
        unsafe { self.fork_process_with_flags(src, dst, 0) }
    }

    /// Save parent state and share or copy `mm`, `fs`, `files`, `signal`, and
    /// `sighand` according to Linux `clone(2)` flags.
    ///
    /// # Safety
    /// When `CLONE_VM` is clear, both bases identify equal-sized, private
    /// identity-mapped arenas with the current pool copied to the second.
    pub unsafe fn fork_process_with_flags(
        &mut self,
        src: usize,
        dst: usize,
        flags: usize,
    ) -> ParentState {
        let state = ParentState {
            pid: self.pid,
            tid: self.tid,
            ppid: self.ppid,
            cred: Arc::clone(&self.cred),
            mm: Arc::clone(&self.mm),
            files: Arc::clone(&self.files),
            fs: Arc::clone(&self.fs),
            path: self.exec_path.clone(),
            comm: self.comm,
            clear_tid: self.clear_child_tid,
            robust: (self.robust_list_head, self.robust_list_len),
            zombies: core::mem::take(&mut self.zombies),
            exit_status: self.exit_status,
            nice: self.nice,
            sig_mask: self.sig_mask,
            sig_pending: self.sig_pending,
            sig_suspend_saved: self.sig_suspend_saved.take(),
            poll_end_ns: self.poll_end_ns.take(),
            sig_altstack: self.sig_altstack,
            signal: Arc::clone(&self.signal),
            sighand: Arc::clone(&self.sighand),
            uts: self.uts.clone(),
            ns: self.ns,
            no_new_privs: self.no_new_privs,
            seccomp: self.seccomp.clone_for_fork(),
        };

        if (flags & CLONE_FILES) == 0 {
            self.copy_files();
        }
        if (flags & CLONE_FS) == 0 {
            self.copy_fs();
        }
        if (flags & CLONE_VM) == 0 {
            let mut child_mm = self.mm.lock().clone();
            let pool = &child_mm.fallback_pool;
            child_mm.fallback_pool = UserPagePool {
                start_pa: dst + (pool.start_pa - src),
                next_pa: dst + (pool.next_pa - src),
                end_pa: dst + (pool.end_pa - src),
                free: if src == dst {
                    Vec::new()
                } else {
                    pool.free.iter().map(|&pa| dst + (pa - src)).collect()
                },
            };
            self.mm = Arc::new(IrqSafeSpinLock::new(child_mm));
        }
        if (flags & CLONE_THREAD) == 0 {
            let mut child_sig = self.signal.lock().clone();
            child_sig.itimers = [ItimerVal::default(); 3];
            self.signal = Arc::new(IrqSafeSpinLock::new(child_sig));
        }
        if (flags & CLONE_SIGHAND) == 0 {
            let child_sh = self.sighand.lock().clone();
            self.sighand = Arc::new(IrqSafeSpinLock::new(child_sh));
        }
        nsproxy::NS_TABLES.lock().get_proxy(self.ns);
        self.ppid = self.pid;
        self.pid = alloc_pid();
        self.tid = self.pid;
        self.clear_child_tid = 0;
        self.exit_status = None;
        // Pending signals are not inherited across fork(2).
        self.sig_pending = 0;
        state
    }

    /// Gives the process its own descriptor table if it shares one.
    pub(crate) fn unshare_files(&mut self) {
        if Arc::strong_count(&self.files) > 1 {
            self.copy_files();
        }
    }

    /// Gives the process its own root, working directory and umask if it
    /// shares them.
    pub(crate) fn unshare_fs(&mut self) {
        if Arc::strong_count(&self.fs) > 1 {
            self.copy_fs();
        }
    }

    fn copy_files(&mut self) {
        let fds = self.files.lock().fds.clone();
        self.files = Arc::new(IrqSafeSpinLock::new(FilesStruct { fds }));
    }

    fn copy_fs(&mut self) {
        let fs = self.fs.lock().clone();
        self.fs = Arc::new(IrqSafeSpinLock::new(fs));
    }

    /// Swaps the active process-local state in `self` with `other` without cloning
    /// or dropping file descriptors.
    pub fn swap_process_state(&mut self, other: &mut ParentState) {
        core::mem::swap(&mut self.pid, &mut other.pid);
        core::mem::swap(&mut self.tid, &mut other.tid);
        core::mem::swap(&mut self.ppid, &mut other.ppid);
        core::mem::swap(&mut self.cred, &mut other.cred);
        core::mem::swap(&mut self.mm, &mut other.mm);
        core::mem::swap(&mut self.files, &mut other.files);
        core::mem::swap(&mut self.fs, &mut other.fs);
        core::mem::swap(&mut self.exec_path, &mut other.path);
        core::mem::swap(&mut self.comm, &mut other.comm);
        core::mem::swap(&mut self.clear_child_tid, &mut other.clear_tid);
        core::mem::swap(&mut self.robust_list_head, &mut other.robust.0);
        core::mem::swap(&mut self.robust_list_len, &mut other.robust.1);
        core::mem::swap(&mut self.zombies, &mut other.zombies);
        core::mem::swap(&mut self.exit_status, &mut other.exit_status);
        core::mem::swap(&mut self.nice, &mut other.nice);
        core::mem::swap(&mut self.sig_mask, &mut other.sig_mask);
        core::mem::swap(&mut self.sig_pending, &mut other.sig_pending);
        core::mem::swap(&mut self.sig_suspend_saved, &mut other.sig_suspend_saved);
        core::mem::swap(&mut self.poll_end_ns, &mut other.poll_end_ns);
        core::mem::swap(&mut self.sig_altstack, &mut other.sig_altstack);
        core::mem::swap(&mut self.signal, &mut other.signal);
        core::mem::swap(&mut self.sighand, &mut other.sighand);
        core::mem::swap(&mut self.uts, &mut other.uts);
        core::mem::swap(&mut self.ns, &mut other.ns);
        core::mem::swap(&mut self.no_new_privs, &mut other.no_new_privs);
        core::mem::swap(&mut self.seccomp, &mut other.seccomp);
        self.switch_ns_data(other.ns, self.ns);
    }

    /// Closes all open file descriptors belonging to the active process if this
    /// is the last task referencing its `files_struct`.
    pub fn close_process_fds(&mut self) {
        if Arc::strong_count(&self.files) > 1 {
            return;
        }
        let fds = core::mem::take(&mut self.files.lock().fds);
        for fd in fds.into_iter().flatten() {
            self.fput(fd.file);
        }
    }

    /// Restores `state` as the active process after the outgoing process closed its FDs.
    pub fn restore_process_state(&mut self, state: ParentState) {
        self.pid = state.pid;
        self.tid = state.tid;
        self.ppid = state.ppid;
        self.cred = state.cred;
        self.mm = state.mm;
        self.files = state.files;
        self.fs = state.fs;
        self.exec_path = state.path;
        self.comm = state.comm;
        self.clear_child_tid = state.clear_tid;
        (self.robust_list_head, self.robust_list_len) = state.robust;
        self.zombies = state.zombies;
        self.exit_status = state.exit_status;
        self.nice = state.nice;
        self.sig_mask = state.sig_mask;
        self.sig_pending = state.sig_pending;
        self.sig_suspend_saved = state.sig_suspend_saved;
        self.poll_end_ns = state.poll_end_ns;
        self.sig_altstack = state.sig_altstack;
        self.signal = state.signal;
        self.sighand = state.sighand;
        self.uts = state.uts;
        self.no_new_privs = state.no_new_privs;
        self.seccomp = state.seccomp;
        let old = core::mem::replace(&mut self.ns, state.ns);
        self.switch_ns_data(old, state.ns);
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
        self.sig_mask
    }

    /// Replaces the active process's blocked signal mask (preserving unblockable signals).
    pub fn set_sig_mask(&mut self, mask: u64) {
        let unblockable = (1u64 << 8) | (1u64 << 18);
        self.sig_mask = mask & !unblockable;
    }

    /// Marks signal `sig` (1..=64) pending on the active process.
    pub fn add_sig_pending(&mut self, sig: u32) {
        if (1..=64).contains(&sig) {
            self.sig_pending |= 1u64 << (sig - 1);
        }
    }

    /// Close the child's descriptors, restore the parent and enqueue a wait status.
    pub fn reap_child(&mut self, state: ParentState, status: i32) -> u64 {
        let child = self.pid;
        let outgoing_files = core::mem::replace(&mut self.files, state.files);
        if Arc::strong_count(&outgoing_files) == 1 {
            let fds = core::mem::take(&mut outgoing_files.lock().fds);
            for fd in fds.into_iter().flatten() {
                self.fput(fd.file);
            }
        }
        self.pid = state.pid;
        self.tid = state.tid;
        self.ppid = state.ppid;
        self.cred = state.cred;
        self.mm = state.mm;
        self.fs = state.fs;
        self.exec_path = state.path;
        self.comm = state.comm;
        self.clear_child_tid = state.clear_tid;
        (self.robust_list_head, self.robust_list_len) = state.robust;
        self.zombies = state.zombies;
        self.zombies.push((child, status));
        self.exit_status = None;
        self.nice = state.nice;
        self.sig_mask = state.sig_mask;
        self.sig_pending = state.sig_pending;
        self.sig_suspend_saved = state.sig_suspend_saved;
        self.poll_end_ns = state.poll_end_ns;
        self.sig_altstack = state.sig_altstack;
        self.signal = state.signal;
        self.sighand = state.sighand;
        self.uts = state.uts;
        self.no_new_privs = state.no_new_privs;
        self.seccomp = state.seccomp;
        let old = core::mem::replace(&mut self.ns, state.ns);
        nsproxy::NS_TABLES.lock().put_proxy(old);
        self.switch_ns_data(old, state.ns);
        child
    }
}

// Linux clone(2) flags.
const CSIGNAL_MASK: usize = 0xff;
const CLONE_VM: usize = 0x0000_0100;
const CLONE_FS: usize = 0x0000_0200;
const CLONE_FILES: usize = 0x0000_0400;
const CLONE_SIGHAND: usize = 0x0000_0800;
const CLONE_VFORK: usize = 0x0000_4000;
const CLONE_THREAD: usize = 0x0001_0000;
const CLONE_SETTLS: usize = 0x0008_0000;
const CLONE_PARENT_SETTID: usize = 0x0010_0000;
const CLONE_CHILD_CLEARTID: usize = 0x0020_0000;
const CLONE_CHILD_SETTID: usize = 0x0100_0000;

impl RunQueue {
    pub(crate) fn clone_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        args: CloneArgs,
    ) -> Result<isize, Errno> {
        rt.mac_self("fork")?;
        if self.tasks.len() >= MAX_TASKS {
            return Err(Errno::EAGAIN);
        }
        let CloneArgs {
            flags,
            stack,
            parent_tid: ptid,
            child_tid: ctid,
            tls,
        } = args;
        if (flags & CLONE_THREAD) != 0 {
            return Err(Errno::EAGAIN);
        }
        let known_flags = CSIGNAL_MASK
            | CLONE_VM
            | CLONE_FS
            | CLONE_FILES
            | CLONE_SIGHAND
            | CLONE_VFORK
            | CLONE_SETTLS
            | CLONE_PARENT_SETTID
            | CLONE_CHILD_CLEARTID
            | CLONE_CHILD_SETTID
            | nsproxy::CLONE_NS_MASK;
        if (flags & !known_flags) != 0 {
            return Err(Errno::EINVAL);
        }
        let is_vfork = (flags & CLONE_VFORK) != 0 && (flags & CLONE_VM) != 0;
        if !is_vfork && (flags & CLONE_VM) != 0 {
            return Err(Errno::EINVAL);
        }
        if (flags & CLONE_SETTLS) != 0 && !rusnux_arch::abi::user_tls_ok(tls) {
            return Err(Errno::EPERM);
        }
        rt.check_new_process(flags)?;

        if is_vfork {
            let parent_idx = self.active_idx;
            let mut parent_frame = *frame;
            let parent_tls = processor::get_user_tls();
            let base = self.active_mem.base;
            // SAFETY: vfork shares the active Space and MmStruct with the parent until execve or _exit.
            let parent_state = unsafe { rt.fork_process_with_flags(base, base, flags) };
            let child_pid = rt.pid;
            let parent_pid = rt.ppid;
            parent_frame.set_return_val(child_pid as isize);
            let parent_ns = rt.ns.pid;
            procfs::fork_process(child_pid, parent_pid);
            // Cannot fail: check_new_process() already validated the flags.
            rt.enter_child(parent_pid, flags)?;
            if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
                let _ = rt.write_user_pid(ptid, nsproxy::vpid(parent_ns, child_pid));
            }
            if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
                let _ = rt.write_user_pid(ctid, nsproxy::vpid(rt.ns.pid, child_pid));
            }
            if (flags & CLONE_CHILD_CLEARTID) != 0 && ctid != 0 {
                rt.set_clear_child_tid(ctid);
            }
            if (flags & CLONE_SETTLS) != 0 {
                // SAFETY: Child explicitly requested a new TLS base.
                unsafe { processor::set_user_tls(tls as u64) };
            }
            if stack != 0 {
                frame.set_user_stack_pointer(stack);
            }

            // Park parent waiting for child execve/_exit.
            let parent_sid = self.tasks[parent_idx].sched_id;
            self.tasks[parent_idx].frame = parent_frame;
            self.tasks[parent_idx].tls = parent_tls;
            self.tasks[parent_idx].memory = None;
            self.tasks[parent_idx].runtime = Some(parent_state);
            self.tasks[parent_idx].vfork_waiting = true;
            self.tasks[parent_idx].state = TaskState::Blocked;
            self.tasks[parent_idx].wait_reason = WaitReason::WaitChild {
                target_pid: child_pid as i32,
            };
            let child_sid = {
                let mut sched = crate::task::SCHEDULER.lock();
                let _ = sched.block_task_with(
                    parent_sid,
                    WaitReason::WaitChild {
                        target_pid: child_pid as i32,
                    },
                    None,
                );

                let child_sid = sched.spawn("vfork-child", 0, frame.user_stack_pointer());
                if let Some(task) = sched.get_mut(child_sid) {
                    task.creds.security.sid = rt.cred.security.sid;
                }
                for _ in 0..self.tasks.len().saturating_add(2) {
                    match sched.pick_next() {
                        Some(id) if id == child_sid => break,
                        Some(_) => continue,
                        None => break,
                    }
                }
                child_sid
            };

            self.tasks.push(UserTask {
                vfork_parent_pid: Some(parent_pid),
                ..UserTask::new(
                    child_pid,
                    parent_pid,
                    child_sid,
                    *frame,
                    processor::get_user_tls(),
                    TaskState::Running,
                )
            });
            self.active_idx = self.tasks.len() - 1;
            self.update_ready_count();
            return Ok(0);
        }

        // Private-address-space fork: copy pages, enqueue child as Ready, return child_pid to parent.
        let mut child_space = self.spare()?;
        let pool_next = rt.pool_next_pa();
        self.active_mem.copy_to(&mut child_space, pool_next);
        let parent_base = self.active_mem.base;
        let child_base = child_space.base;
        child_space.activate()?;

        // SAFETY: copy_to duplicated the active prefix including the current pool.
        let mut other_state = unsafe { rt.fork_process_with_flags(parent_base, child_base, flags) };
        let child_pid = rt.pid;
        let parent_pid = rt.ppid;
        procfs::fork_process(child_pid, parent_pid);
        // Cannot fail: check_new_process() already validated the flags.
        rt.enter_child(parent_pid, flags)?;
        if (flags & CLONE_CHILD_SETTID) != 0 && ctid != 0 {
            let _ = rt.write_user_pid(ctid, nsproxy::vpid(rt.ns.pid, child_pid));
        }
        if (flags & CLONE_CHILD_CLEARTID) != 0 && ctid != 0 {
            rt.set_clear_child_tid(ctid);
        }
        let child_tls = if (flags & CLONE_SETTLS) != 0 {
            tls as u64
        } else {
            processor::get_user_tls()
        };
        let mut child_frame = *frame;
        if stack != 0 {
            child_frame.set_user_stack_pointer(stack);
        }
        child_frame.set_return_val(0);

        // Swap parent back into the active runtime and reactivate the parent's address space.
        rt.swap_process_state(&mut other_state);
        self.active_mem.activate()?;
        if (flags & CLONE_PARENT_SETTID) != 0 && ptid != 0 {
            let _ = rt.write_user_pid(ptid, nsproxy::vpid(rt.ns.pid, child_pid));
        }

        let child_sid = {
            let mut sched = crate::task::SCHEDULER.lock();
            let child_sid = sched.spawn("fork-child", 0, child_frame.user_stack_pointer());
            if let Some(task) = sched.get_mut(child_sid) {
                task.creds.security.sid = rt.cred.security.sid;
            }
            child_sid
        };

        self.tasks.push(UserTask {
            memory: Some(child_space),
            runtime: Some(other_state),
            ..UserTask::new(
                child_pid,
                parent_pid,
                child_sid,
                child_frame,
                child_tls,
                TaskState::Ready,
            )
        });
        self.update_ready_count();
        Ok(child_pid as isize)
    }
}
