//! Process creation and saved per-task state. Open pipes stay in the shared kernel table.
use super::{nsproxy, KernelSyscallRuntime};
use crate::global::Global;
use crate::itimer::ItimerVal;
use crate::runtime::{FsStruct, Seccomp, SighandStruct, SignalStruct, UtsState, RUNTIME};
use crate::task::{
    InitImage, RunQueue, TaskState, UserTask, WaitReason, MAX_TASKS, USER_TIMESLICE_TICKS,
};
use crate::vfs::{procfs, Vfs};
use alloc::borrow::Cow;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use rusnux_arch::{
    exceptions::{CloneArgs, TrapFrame},
    processor, smp, IrqSafeSpinLock,
};
use rusnux_fs::elf_load::{load_dynamic_elf_user_image_with_backing, LoadedDynamicUserImage};
use rusnux_fs::exec::{prepare_binprm, Executable, LinuxBinprm};
use rusnux_fs::file::do_close_on_exec;
use rusnux_linux::fdtable::{FdTable, FilesStruct};
use rusnux_linux::uaccess;
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::SigAltStack;
use rusnux_mm::memfd::MemfdHost;
use rusnux_mm::memory::{Space, UserLayout};
use rusnux_mm::mmap::{
    self, MapPageFn, MmStruct, MmapHost, ProtectPageFn, UnmapPageFn, UserPagePool,
};
use rusnux_mm::mprotect::MprotectHost;
use rusnux_mm::vmm::AddressSpace;
use rusnux_security::selinux::hooks::{self, MEMFD_OBJECT};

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
    files: Arc<IrqSafeSpinLock<FilesStruct<KernelSyscallRuntime>>>,
    fs: Arc<IrqSafeSpinLock<FsStruct>>,
    path: String,
    comm: [u8; 16],
    clear_tid: usize,
    robust: (usize, usize),
    rseq: (usize, u32),
    cpu_mask: u64,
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
        has_matching_zombie(&self.zombies, target_pid)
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

    pub(crate) fn set_cpu_mask(&mut self, mask: u64) {
        self.cpu_mask = mask;
    }
}

/// Whether `zombies` holds a child `wait4(target_pid)` can reap.
pub(crate) fn has_matching_zombie(zombies: &[(u64, i32)], target_pid: i32) -> bool {
    zombies
        .iter()
        .any(|&(pid, _)| target_pid <= 0 || u64::try_from(target_pid) == Ok(pid))
}

pub(super) fn sys_set_tid_address(rt: &mut KernelSyscallRuntime, tidptr: usize) -> usize {
    rt.clear_child_tid = tidptr;
    rt.tid as usize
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
            rseq: (self.rseq_addr, self.rseq_sig),
            cpu_mask: self.cpu_mask,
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
        self.rseq_addr = 0;
        self.rseq_sig = 0;
        self.exit_status = None;
        // Pending signals are not inherited across fork(2).
        self.sig_pending = 0;
        state
    }

    /// Gives the process its own root, working directory and umask if it
    /// shares them.
    pub(crate) fn unshare_fs(&mut self) {
        if Arc::strong_count(&self.fs) > 1 {
            self.copy_fs();
        }
    }

    pub(crate) fn copy_files(&mut self) {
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
        core::mem::swap(&mut self.rseq_addr, &mut other.rseq.0);
        core::mem::swap(&mut self.rseq_sig, &mut other.rseq.1);
        core::mem::swap(&mut self.cpu_mask, &mut other.cpu_mask);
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
        (self.rseq_addr, self.rseq_sig) = state.rseq;
        self.cpu_mask = state.cpu_mask;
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
        (self.rseq_addr, self.rseq_sig) = state.rseq;
        self.cpu_mask = state.cpu_mask;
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
    /// Creates a child task for the caller running on `cpu`.
    /// Returns `(syscall_return_value, ipi_wake_mask)`.
    pub(crate) fn clone_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        args: CloneArgs,
    ) -> Result<(isize, u64), Errno> {
        rt.mac_self("fork")?;
        if self.tasks.len() >= MAX_TASKS {
            return Err(Errno::EAGAIN);
        }
        let CloneArgs {
            flags,
            tls,
            ..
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
        let parent_idx = self.cpu_active[cpu].ok_or(Errno::ESRCH)?;

        if is_vfork {
            return self.clone_vfork_task(rt, frame, cpu, parent_idx, args);
        }
        self.clone_private_task(rt, frame, parent_idx, args)
    }

    fn clone_vfork_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        parent_idx: usize,
        args: CloneArgs,
    ) -> Result<(isize, u64), Errno> {
        let CloneArgs {
            flags,
            stack,
            parent_tid: ptid,
            child_tid: ctid,
            tls,
        } = args;
        let mut parent_frame = *frame;
        let parent_tls = processor::get_user_tls();
        let parent_mask = self.tasks[parent_idx].cpu_mask;
        let shared_mem = self.tasks[parent_idx].memory.take().ok_or(Errno::EIO)?;
        let base = shared_mem.base();
        // SAFETY: vfork shares the active Space and MmStruct with the parent until execve or _exit.
        let parent_state = unsafe { rt.fork_process_with_flags(base, base, flags) };
        let child_pid = rt.pid;
        let parent_pid = rt.ppid;
        parent_frame.set_return_val(
            isize::try_from(child_pid).unwrap_or(Errno::EOVERFLOW.as_isize()),
        );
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
        self.tasks[parent_idx].running_on = None;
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

        let mut child = UserTask::new(
            child_pid,
            parent_pid,
            child_sid,
            *frame,
            processor::get_user_tls(),
            TaskState::Running,
        );
        child.memory = Some(shared_mem);
        child.running_on = Some(cpu);
        child.cpu_mask = parent_mask;
        child.vfork_parent_pid = Some(parent_pid);
        self.tasks.push(child);
        let child_idx = self.tasks.len() - 1;
        self.cpu_active[cpu] = Some(child_idx);
        self.rt_owner = Some(child_idx);
        smp::set_current_task_id(child_pid);
        Ok((0, 0))
    }

    fn clone_private_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        parent_idx: usize,
        args: CloneArgs,
    ) -> Result<(isize, u64), Errno> {
        let CloneArgs {
            flags,
            stack,
            parent_tid: ptid,
            child_tid: ctid,
            tls,
        } = args;
        let parent_mask = self.tasks[parent_idx].cpu_mask;
        let mut child_space = self.spare()?;
        let pool_next = rt.pool_next_pa();
        let parent_base = {
            let parent_mem = self.tasks[parent_idx].memory.as_mut().ok_or(Errno::EIO)?;
            parent_mem.copy_to(&mut child_space, pool_next);
            parent_mem.base()
        };
        let child_base = child_space.base();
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
        self.tasks[parent_idx]
            .memory
            .as_ref()
            .ok_or(Errno::EIO)?
            .activate()?;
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

        let mut child = UserTask::new(
            child_pid,
            parent_pid,
            child_sid,
            child_frame,
            child_tls,
            TaskState::Ready,
        );
        child.memory = Some(child_space);
        child.runtime = Some(other_state);
        child.cpu_mask = parent_mask;
        self.tasks.push(child);
        let ret = isize::try_from(child_pid).map_err(|_| Errno::EOVERFLOW)?;
        Ok((ret, parent_mask))
    }
}

impl MmapHost for KernelSyscallRuntime {
    fn mm(&self) -> &Arc<IrqSafeSpinLock<MmStruct>> {
        &self.mm
    }

    fn is_serial_shell(&self) -> bool {
        crate::tty_io::TTY.lock().serial_shell
    }

    fn fd_security(&mut self, fd: i32) -> Result<Option<(u32, &'static str)>, Errno> {
        hooks::fd_security(self, fd)
    }

    fn mac_allow(&mut self, sid: u32, class: &str, perms: &[&str]) -> Result<(), Errno> {
        hooks::mac_allow(self, sid, class, perms)
    }

    fn mac_map(
        &mut self,
        file: Option<(u32, &'static str)>,
        shared: bool,
        write: bool,
        execute: bool,
    ) -> Result<(), Errno> {
        hooks::mac_map(self, file, shared, write, execute)
    }

    fn dec_ashmem_map(&self, id: usize) {
        if let Some(entry) = crate::ashmem_file::ASHMEM.lock().get_mut(id) {
            entry.dec_map();
        }
    }

    fn unmap_device(&self, key: rusnux_linux::sched::DeviceKey) {
        crate::runtime::unmap_device(key, self.pid as i32);
    }
}

impl MprotectHost for KernelSyscallRuntime {
    fn mac_active(&self) -> bool {
        hooks::mac_active()
    }

    fn mac_self(&mut self, perm: &str) -> Result<(), Errno> {
        hooks::mac_self(self, perm)
    }
}

impl MemfdHost for KernelSyscallRuntime {
    fn label_memfd(&mut self, id: usize) {
        hooks::label_memfd(self, id);
    }

    fn memfd_security(&self, id: usize) -> (u32, &'static str) {
        let object = hooks::object_security((MEMFD_OBJECT, id));
        (object.sid, object.class)
    }
}

impl KernelSyscallRuntime {
    /// Returns the high-water physical address of the active user page pool.
    pub fn pool_next_pa(&self) -> usize {
        self.mm.lock().fallback_pool.next_pa
    }

    /// Registers a callback that maps newly allocated 4 KiB pages into the active page table.
    pub fn set_map_page_cb(&mut self, cb: MapPageFn) {
        mmap::set_map_page_cb(cb);
    }

    /// Registers a callback that unmaps a 4 KiB L3 user page from the active page table.
    pub fn set_unmap_page_cb(&mut self, cb: UnmapPageFn) {
        mmap::set_unmap_page_cb(cb);
    }

    /// Registers a callback that updates permissions on a 4 KiB L3 user page.
    pub fn set_protect_page_cb(&mut self, cb: ProtectPageFn) {
        mmap::set_protect_page_cb(cb);
    }

    /// Configures a contiguous physical pool used to back `brk` and `mmap` pages
    /// when `PMM` has no mapped frames or isn't initialized yet.
    ///
    /// # Safety
    /// Same requirements as [`UserPagePool::new`]: `[base_pa, base_pa + size)`
    /// must be valid, writable, directly addressable backing RAM that outlives
    /// `self` (and any page mappings installed from it) and is not aliased by
    /// active Rust references while managed by `self`.
    pub unsafe fn set_user_page_pool(&mut self, base_pa: usize, size: usize) {
        // SAFETY: Caller upholds `UserPagePool::new`'s contract for `[base_pa, base_pa + size)`.
        self.mm.lock().fallback_pool = unsafe { UserPagePool::new(base_pa, size) };
    }

    /// Resets heap/mmap cursors and exit status for launching a fresh EL0 process.
    /// Detaches from any shared `MmStruct` (e.g. after `vfork`).
    pub fn reset_for_process(&mut self, brk_base: u64, mmap_base: u64) {
        if Arc::strong_count(&self.mm) > 1 {
            self.mm = Arc::new(IrqSafeSpinLock::new(MmStruct::new(brk_base, mmap_base)));
        } else {
            let mut mm = self.mm.lock();
            mm.brk_base = brk_base;
            mm.brk_cur = brk_base;
            mm.mmap_cursor = mmap_base;
            mm.vmm = AddressSpace::new(rusnux_arch::mmu::USER_VA_LIMIT as u64);
        }
        self.exit_status = None;
        self.current_user_sp = 0;
        self.rseq_addr = 0;
        self.rseq_sig = 0;
    }

    /// Replaces the address space with the image loaded into `space`.
    fn exec_mmap(&mut self, space: &Space, path: &str, image: &LoadedDynamicUserImage) {
        self.commit_exec(path, image.image.brk_base);
        space.install(&mut self.mm.lock(), &image.mappings);
    }
}

fn exec_random() -> [u8; 16] {
    let mut bytes = [0; 16];
    crate::rng::fill_random(&mut bytes);
    bytes
}

impl KernelSyscallRuntime {
    /// Install a new image and honor close-on-exec.
    pub fn commit_exec(&mut self, path: &str, brk: u64) {
        do_close_on_exec(self);
        crate::tty_io::TTY.lock().serial_shell = true;
        self.set_exec_path(path);
        self.comm.fill(0);
        let name = path.rsplit('/').next().unwrap_or("").as_bytes();
        let n = name.len().min(15);
        self.comm[..n].copy_from_slice(&name[..n]);
        self.clear_child_tid = 0;
        self.robust_list_head = 0;
        self.robust_list_len = 0;
        self.sig_altstack = crate::signal::NO_ALTSTACK;
        let default_mmap_base =
            (rusnux_arch::mmu::USER_WINDOW_BASE as u64).saturating_add(0x0200_0000);
        let mmap_base = brk.saturating_add(0x0010_0000).max(default_mmap_base);
        self.reset_for_process(brk, mmap_base);
    }
}

/// Install the initial executable and reserve PID 1 before enabling preemption.
///
/// # Safety
/// Only the boot CPU may call this once, using validated RAM and device
/// windows that keep the kernel mapped across the address space switch.
pub unsafe fn prepare_init(
    layout: UserLayout,
    vfs: Vfs,
    bytes: &[u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<InitImage, Errno> {
    let path = *argv.first().ok_or(Errno::EINVAL)?;
    let exe = Executable::resolve(
        &vfs,
        crate::vfs::normalize_abs,
        path,
        argv.iter().map(|s| String::from(*s)).collect(),
        Cow::Borrowed(bytes),
    )?;
    let exec_argv_refs: Vec<_> = exe.argv.iter().map(String::as_str).collect();
    let exec_path = &exe.path;
    let mut memory = Space::allocate(&layout)?;
    let plan = exe.plan(exec_random(), path, &exec_argv_refs, envp);
    // SAFETY: `Space::load` hands out distinct writable frames.
    let loaded = memory.load(&layout, |pt, page| unsafe {
        load_dynamic_elf_user_image_with_backing(&plan, pt, page)
    })?;
    let sched_id = {
        let mut lock = RUNTIME.lock();
        let rt = lock.as_mut().ok_or(Errno::EIO)?;
        rt.attach_vfs(vfs);
        rt.unwind_on_exit = true;
        memory.activate()?;
        rt.exec_mmap(&memory, exec_path, &loaded);
        let id = {
            let mut sched = crate::task::SCHEDULER.lock();
            sched.set_timeslice(USER_TIMESLICE_TICKS);
            let id = sched.spawn(
                exec_path,
                loaded.image.entry as usize,
                loaded.image.stack_top as usize,
            );
            let _ = sched.pick_next();
            id
        };
        id
    };

    procfs::publish_process(1, 0, &exec_argv_refs, exec_path, &loaded);
    Ok(InitImage {
        layout,
        memory,
        sched_id,
        entry: loaded.image.entry,
        stack_top: loaded.image.stack_top,
    })
}

impl RunQueue {
    /// Replaces the image of the task running on `cpu`.
    /// Returns `(0, wake_ipi_mask)` where `wake_ipi_mask` is non-zero if a `vfork` parent woke.
    pub(crate) fn execve(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
    ) -> Result<(isize, u64), Errno> {
        let cur = self.cpu_active[cpu].ok_or(Errno::ESRCH)?;
        let LinuxBinprm {
            filename,
            env,
            exe,
            sid: next_sid,
        } = prepare_binprm(rt, frame.syscall_args())?;
        let env: Vec<_> = env.iter().map(String::as_str).collect();
        let argv: Vec<_> = exe.argv.iter().map(String::as_str).collect();
        let mut plan = exe.plan(exec_random(), &filename, &argv, &env);
        plan.uid = rt.cred.uid;
        plan.gid = rt.cred.gid;
        plan.effective_ids = (rt.cred.euid, rt.cred.egid);
        let mut fresh = self.spare()?;
        // SAFETY: `Space::load` hands out distinct writable frames.
        let loaded = fresh.load(&self.layout, |pt, page| unsafe {
            load_dynamic_elf_user_image_with_backing(&plan, pt, page)
        });
        let image = match loaded {
            Ok(img) => img,
            Err(e) => {
                self.spare.push(fresh);
                return Err(e);
            }
        };
        if let Some(mem) = self.tasks[cur].memory.as_mut() {
            mem.sync_tables();
        }
        fresh.activate()?;
        rt.exec_mmap(&fresh, &exe.path, &image);
        rt.cred_mut().security.exec(next_sid);
        if let Some(task) = crate::task::SCHEDULER
            .lock()
            .get_mut(self.tasks[cur].sched_id)
        {
            task.creds.security.sid = next_sid;
        }
        rt.reset_sigactions_on_exec(rt.pid);
        procfs::publish_process(rt.pid, rt.ppid, &argv, &exe.path, &image);
        procfs::set_task_security(rt.pid, rt.cred.security);
        let old_mem = self.tasks[cur].memory.replace(fresh);
        let mut wake_mask = 0u64;
        if let Some(vparent_pid) = self.tasks[cur].vfork_parent_pid.take() {
            if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == vparent_pid) {
                parent.memory = old_mem;
                parent.vfork_waiting = false;
                parent.state = TaskState::Ready;
                parent.wait_reason = WaitReason::None;
                parent.wakeup_deadline_ns = None;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                wake_mask = parent.cpu_mask;
            } else if let Some(mem) = old_mem {
                self.spare.push(mem);
            }
        } else if let Some(mem) = old_mem {
            self.spare.push(mem);
        }
        // The userspace runtime owns PT_TLS allocation and TP initialization.
        self.tasks[cur].tls = 0;
        // SAFETY: A successful exec starts without the old image's TLS.
        unsafe { processor::set_user_tls(0) };
        frame.reset_for_exec(
            image.image.entry,
            image.image.stack_top,
            self.preempt_enabled,
        );
        Ok((0, wake_mask))
    }
}
