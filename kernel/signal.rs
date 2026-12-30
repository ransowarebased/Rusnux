use super::{task, uaccess, KernelSyscallRuntime};
use crate::signal_frame::setup_rt_frame;
use crate::task::{RunQueue, TaskState};
use alloc::boxed::Box;
use alloc::vec::Vec;
use rusnux_arch_aarch64::exceptions::TrapFrame;
use rusnux_arch_aarch64::{usermode, IrqSafeSpinLock};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, SigAltStack, Timespec};

// `sigprocmask` how values.
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SA_RESTART: usize = 0x1000_0000;
const MAX_SIG: u32 = 64;

const SIGKILL: u32 = 9;
pub(crate) const SIGSEGV: i32 = 11;
const SIGCHLD: u32 = 17;
const SIGCONT: u32 = 18;
const SIGSTOP: u32 = 19;
const SIGTSTP: u32 = 20;
const SIGTTIN: u32 = 21;
const SIGTTOU: u32 = 22;
const SIGURG: u32 = 23;
const SIGWINCH: u32 = 28;
const SIGSYS: u32 = 31;
const UNBLOCKABLE_MASK: u64 = (1u64 << (SIGKILL - 1)) | (1u64 << (SIGSTOP - 1));

/// Decoded delivery disposition for a pending signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignalDisposition {
    /// Ignore the signal without stopping or terminating the process.
    Ignore,
    /// Terminate the process due to `sig`.
    Terminate(u32),
    /// Stop the process due to `sig`.
    Stop(u32),
    /// Invoke a userspace signal handler via an AArch64 `sigframe`.
    Handle {
        /// Handler entry virtual address.
        handler: usize,
        /// Restorer trampoline virtual address (`SA_RESTORER`).
        restorer: usize,
        /// Signal action flags (`SA_*`).
        flags: usize,
        /// Additional signals blocked while executing the handler.
        mask: u64,
    },
}

static SIG_ACTIONS: IrqSafeSpinLock<Vec<(u64, Box<[KernelSigAction; 64]>)>> =
    IrqSafeSpinLock::new(Vec::new());

fn get_sigaction(pid: u64, sig: u32) -> KernelSigAction {
    if !(1..=MAX_SIG).contains(&sig) {
        return KernelSigAction::default();
    }
    let table = SIG_ACTIONS.lock();
    table
        .iter()
        .find(|(p, _)| *p == pid)
        .map(|(_, acts)| acts[(sig - 1) as usize])
        .unwrap_or_default()
}

fn set_sigaction(pid: u64, sig: u32, act: KernelSigAction) {
    if !(1..=MAX_SIG).contains(&sig) {
        return;
    }
    let mut table = SIG_ACTIONS.lock();
    if let Some((_, acts)) = table.iter_mut().find(|(p, _)| *p == pid) {
        acts[(sig - 1) as usize] = act;
    } else {
        let mut acts = Box::new([KernelSigAction::default(); 64]);
        acts[(sig - 1) as usize] = act;
        table.push((pid, acts));
    }
}

/// Returns `true` if `pid` installed a handler for `SIGCHLD`.
pub(crate) fn catches_sigchld(pid: u64) -> bool {
    !matches!(get_sigaction(pid, SIGCHLD).sa_handler, SIG_DFL | SIG_IGN)
}

/// Returns `true` if `deliverable` holds only a `SIGCHLD` with `SA_RESTART`.
pub(crate) fn restarts_syscall(pid: u64, deliverable: u64) -> bool {
    deliverable == 1u64 << (SIGCHLD - 1)
        && get_sigaction(pid, SIGCHLD).sa_flags & SA_RESTART != 0
}

/// Copies installed signal actions from `parent_pid` to `child_pid` on `fork`/`clone`.
pub(crate) fn copy_sigactions_on_fork(parent_pid: u64, child_pid: u64) {
    if parent_pid == child_pid {
        return;
    }
    let mut table = SIG_ACTIONS.lock();
    let cloned = table
        .iter()
        .find(|(p, _)| *p == parent_pid)
        .map(|(_, acts)| acts.clone());
    if let Some(acts) = cloned {
        if let Some((_, dst)) = table.iter_mut().find(|(p, _)| *p == child_pid) {
            *dst = acts;
        } else {
            table.push((child_pid, acts));
        }
    }
}

/// Resets caught signal handlers to `SIG_DFL` on `execve`, preserving `SIG_IGN`.
pub(crate) fn reset_sigactions_on_exec(pid: u64) {
    let mut table = SIG_ACTIONS.lock();
    if let Some((_, acts)) = table.iter_mut().find(|(p, _)| *p == pid) {
        for act in acts.iter_mut() {
            if act.sa_handler != SIG_DFL && act.sa_handler != SIG_IGN {
                *act = KernelSigAction::default();
            }
        }
    }
}

/// Clears installed signal actions for exiting `pid`.
pub(crate) fn clear_sigactions_on_exit(pid: u64) {
    SIG_ACTIONS.lock().retain(|(p, _)| *p != pid);
}

/// Returns `true` if `rt` has any pending signal not blocked by `sig_mask`.
pub(crate) fn has_unmasked_pending(rt: &KernelSyscallRuntime) -> bool {
    (rt.posix.sig_pending & !rt.posix.sig_mask) != 0
}

/// Dequeues and returns the lowest-numbered unmasked pending signal (`1..=64`).
pub(crate) fn take_next_pending_sig(rt: &mut KernelSyscallRuntime) -> Option<u32> {
    let deliverable = rt.posix.sig_pending & !rt.posix.sig_mask;
    if deliverable == 0 {
        return None;
    }
    // Like Linux, a seccomp trap is delivered before asynchronous signals.
    let bit = if deliverable & (1u64 << (SIGSYS - 1)) != 0 {
        SIGSYS - 1
    } else {
        deliverable.trailing_zeros()
    };
    rt.posix.sig_pending &= !(1u64 << bit);
    Some(bit + 1)
}

/// Resolves the action for signal `sig` according to installed `rt_sigaction` and POSIX defaults.
pub(crate) fn build_signal_frame_info(rt: &KernelSyscallRuntime, sig: u32) -> SignalDisposition {
    if !(1..=MAX_SIG).contains(&sig) {
        return SignalDisposition::Ignore;
    }
    if sig == SIGKILL {
        return SignalDisposition::Terminate(sig);
    }
    if sig == SIGSTOP {
        return SignalDisposition::Stop(sig);
    }
    let act = get_sigaction(rt.pid, sig);
    match act.sa_handler {
        SIG_IGN => SignalDisposition::Ignore,
        SIG_DFL => match sig {
            SIGCHLD | SIGCONT | SIGURG | SIGWINCH => SignalDisposition::Ignore,
            SIGTSTP | SIGTTIN | SIGTTOU => SignalDisposition::Stop(sig),
            _ => SignalDisposition::Terminate(sig),
        },
        handler => SignalDisposition::Handle {
            handler,
            restorer: act.sa_restorer,
            flags: act.sa_flags,
            mask: act.sa_mask & !UNBLOCKABLE_MASK,
        },
    }
}

pub(super) fn sys_rt_sigaction(
    rt: &mut KernelSyscallRuntime,
    sig: i32,
    act: usize,
    oldact: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 && sigsetsize != 0 {
        return Err(Errno::EINVAL);
    }
    if !(1..=MAX_SIG as i32).contains(&sig) {
        return Err(Errno::EINVAL);
    }
    let signum = sig as u32;
    if act != 0 && (signum == SIGKILL || signum == SIGSTOP) {
        return Err(Errno::EINVAL);
    }
    if oldact != 0 {
        uaccess::write_user_val(oldact, get_sigaction(rt.pid, signum))?;
    }
    if act != 0 {
        let mut next: KernelSigAction = uaccess::read_user_val(act)?;
        next.sa_mask &= !UNBLOCKABLE_MASK;
        set_sigaction(rt.pid, signum, next);
    }
    Ok(0)
}

pub(super) fn sys_rt_sigprocmask(
    rt: &mut KernelSyscallRuntime,
    how: i32,
    set: usize,
    oldset: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 && sigsetsize != 0 {
        return Err(Errno::EINVAL);
    }
    let prev = rt.posix.sig_mask;
    if set != 0 && sigsetsize == 8 {
        let val: u64 = uaccess::read_user_val(set)?;
        match how {
            SIG_BLOCK => rt.posix.sig_mask = (prev | val) & !UNBLOCKABLE_MASK,
            SIG_UNBLOCK => rt.posix.sig_mask = prev & !val,
            SIG_SETMASK => rt.posix.sig_mask = val & !UNBLOCKABLE_MASK,
            _ => return Err(Errno::EINVAL),
        }
    }
    if oldset != 0 && sigsetsize == 8 {
        uaccess::write_user_val(oldset, prev)?;
    }
    Ok(0)
}

pub(super) fn sys_sigaltstack(
    rt: &mut KernelSyscallRuntime,
    ss: usize,
    old_ss: usize,
) -> Result<usize, Errno> {
    if old_ss != 0 {
        uaccess::write_user_val(old_ss, rt.posix.sig_altstack)?;
    }
    if ss != 0 {
        let next: SigAltStack = uaccess::read_user_val(ss)?;
        rt.posix.sig_altstack = next;
    }
    Ok(0)
}

pub(super) fn sys_rt_sigpending(
    rt: &mut KernelSyscallRuntime,
    set: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    if set == 0 {
        return Err(Errno::EFAULT);
    }
    uaccess::write_user_val(set, rt.posix.sig_pending & rt.posix.sig_mask)?;
    Ok(0)
}

pub(super) fn sys_rt_sigsuspend(
    rt: &mut KernelSyscallRuntime,
    mask: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let new_mask: u64 = uaccess::read_user_val::<u64>(mask)? & !UNBLOCKABLE_MASK;
    // Not `unwind_on_exit`: the SVC entry clears it for the whole dispatch.
    let el0 = usermode::is_user_mode_active();
    if el0 {
        // The temporary mask stays until the signal is delivered on the way out.
        rt.posix.sig_suspend_saved = Some(rt.posix.sig_mask);
        rt.posix.sig_mask = new_mask;
    }
    let deliverable = rt.posix.sig_pending & !new_mask;
    if deliverable == 0
        && el0
        && (rt.scheduler.has_runnable_other(rt.tid) || task::has_other_runnable_task(rt.tid))
    {
        task::request_block(task::WaitRequest {
            reason: task::WaitReason::Sleep,
            deadline_ns: None,
        });
    }
    Err(Errno::EINTR)
}

pub(super) fn sys_rt_sigtimedwait(
    rt: &mut KernelSyscallRuntime,
    set: usize,
    info: usize,
    timeout: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let wait_set: u64 = uaccess::read_user_val(set)?;
    if timeout != 0 {
        let ts: Timespec = uaccess::read_user_val(timeout)?;
        if ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1_000_000_000 {
            return Err(Errno::EINVAL);
        }
    }
    let matched = rt.posix.sig_pending & wait_set;
    if matched != 0 {
        let bit = matched.trailing_zeros();
        rt.posix.sig_pending &= !(1u64 << bit);
        let sig = bit + 1;
        if info != 0 {
            let mut siginfo = [0u8; 128];
            siginfo[0..4].copy_from_slice(&(sig as i32).to_le_bytes());
            uaccess::copy_to_user(info, &siginfo)?;
        }
        return Ok(sig as usize);
    }
    Err(Errno::EAGAIN)
}

pub(super) fn sys_tkill(rt: &mut KernelSyscallRuntime, tid: i32, sig: i32) -> Result<usize, Errno> {
    if !(0..=MAX_SIG as i32).contains(&sig) {
        return Err(Errno::EINVAL);
    }
    if tid != 0 && tid as u64 != rt.tid {
        return Err(Errno::ESRCH);
    }
    rt.mac_signal(rt.security.sid, sig as u32)?;
    if sig > 0 {
        rt.posix.sig_pending |= 1u64 << ((sig - 1) as u32);
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Takes the mask `rt_sigsuspend` replaced, if one is waiting to be restored.
    pub(crate) fn take_suspend_mask(&mut self) -> Option<u64> {
        self.posix.sig_suspend_saved.take()
    }

    fn restore_suspend_mask(&mut self) {
        if let Some(mask) = self.take_suspend_mask() {
            self.posix.sig_mask = mask;
        }
    }

    /// Raises a signal that cannot be blocked or ignored (Linux `force_sig`):
    /// either way the action falls back to the default.
    pub(crate) fn force_signal(&mut self, sig: u32) {
        let bit = 1u64 << (sig - 1);
        if self.posix.sig_mask & bit != 0 || get_sigaction(self.pid, sig).sa_handler == SIG_IGN {
            set_sigaction(self.pid, sig, KernelSigAction::default());
        }
        self.posix.sig_mask &= !bit;
        self.posix.sig_pending |= bit;
    }

    /// Returns `true` if any pending signal is not masked.
    pub fn has_unmasked_pending_signal(&self) -> bool {
        has_unmasked_pending(self)
    }

    /// Dequeues and returns the lowest-numbered unmasked pending signal (`1..=64`).
    pub fn take_next_pending_signal(&mut self) -> Option<u32> {
        take_next_pending_sig(self)
    }

    /// Returns `(kind, handler, restorer, flags, mask)` for `sig`, where `kind` is:
    /// `0 = Ignore`, `1 = Terminate`, `2 = Stop`, `3 = Handle`.
    pub fn signal_disposition(&self, sig: u32) -> (u8, usize, usize, usize, u64) {
        match build_signal_frame_info(self, sig) {
            SignalDisposition::Ignore => (0, 0, 0, 0, 0),
            SignalDisposition::Terminate(_) => (1, 0, 0, 0, 0),
            SignalDisposition::Stop(_) => (2, 0, 0, 0, 0),
            SignalDisposition::Handle {
                handler,
                restorer,
                flags,
                mask,
            } => (3, handler, restorer, flags, mask),
        }
    }

    /// Copies signal actions from `parent_pid` to `child_pid` across `fork`/`clone`.
    pub fn copy_sigactions_on_fork(&self, parent_pid: u64, child_pid: u64) {
        copy_sigactions_on_fork(parent_pid, child_pid);
    }

    /// Resets caught signal handlers to `SIG_DFL` on `execve`, preserving `SIG_IGN`.
    pub fn reset_sigactions_on_exec(&self, pid: u64) {
        reset_sigactions_on_exec(pid);
    }

    /// Clears installed signal actions for exiting `pid`.
    pub fn clear_sigactions_on_exit(&self, pid: u64) {
        clear_sigactions_on_exit(pid);
    }
}

fn is_ignored_default_signal(sig: i32) -> bool {
    // Include stop signals (19..=22) since our runner has no job-control stop state
    // (otherwise `killall5` calling `kill(-1, SIGSTOP)` would exit 128+19 = 147).
    matches!(sig, 17 | 18 | 19 | 20 | 21 | 22 | 23 | 28)
}

impl RunQueue {
    /// Delivers pending unmasked signals to the active task before returning to EL0.
    /// Returns `Some(exit_code)` only if PID 1 itself is terminated by a fatal signal.
    pub(crate) fn maybe_deliver_signal(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
    ) -> Option<i32> {
        if self.tasks[self.active_idx].pending_kill {
            self.tasks[self.active_idx].pending_kill = false;
            return self.finish_current_task(rt, frame, SIGKILL as i32, Some(128 + SIGKILL as i32));
        }
        if !rt.has_unmasked_pending_signal() {
            rt.restore_suspend_mask();
            return None;
        }
        while let Some(sig) = rt.take_next_pending_signal() {
            let (kind, handler, restorer, _flags, mask) = rt.signal_disposition(sig);
            match kind {
                0 | 2 => continue, // Ignore / Stop (no job control stop state)
                1 => {
                    // Terminate default action
                    return self.finish_current_task(
                        rt,
                        frame,
                        (sig as i32) & 0x7f,
                        Some(128 + sig as i32),
                    );
                }
                3 => {
                    if handler == 0 {
                        return self.finish_current_task(
                            rt,
                            frame,
                            (sig as i32) & 0x7f,
                            Some(128 + sig as i32),
                        );
                    }

                    if !setup_rt_frame(rt, frame, sig, handler, restorer, mask) {
                        return self.finish_current_task(rt, frame, SIGSEGV, Some(128 + SIGSEGV));
                    }
                    return None;
                }
                _ => continue,
            }
        }
        rt.restore_suspend_mask();
        None
    }

    pub(crate) fn kill_call(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        target: i32,
        sig: i32,
    ) -> Result<isize, Errno> {
        if !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        let target_pid = target as u64;
        // Per POSIX kill(2), kill(-1, sig) never signals the calling process or PID 1.
        let is_broadcast = target == -1;
        let is_self = target == 0 || (target > 0 && target_pid == rt.pid);
        let is_zombie = target > 0 && rt.has_zombie(target_pid);
        let target_idx = if target > 0 && !is_self {
            self.tasks.iter().position(|t| t.pid == target_pid)
        } else {
            None
        };
        if !is_broadcast && !is_self && !is_zombie && target_idx.is_none() {
            return Err(Errno::ESRCH);
        }
        if !is_broadcast && !is_zombie {
            let security = if is_self {
                Some(rt.security)
            } else {
                crate::vfs::procfs::task_security(&alloc::format!("{target_pid}"))
            };
            let sid = security.map_or_else(|| rt.or_kernel(0), |s| s.sid);
            rt.mac_signal(sid, sig as u32)?;
        }
        if sig == 0 || is_ignored_default_signal(sig) || is_broadcast {
            return Ok(0);
        }
        if is_self {
            if sig == SIGKILL as i32 {
                if self
                    .finish_current_task(rt, frame, SIGKILL as i32, Some(128 + SIGKILL as i32))
                    .is_some()
                {
                    return Ok(0);
                }
                return Ok(frame.x[0] as isize);
            }
            rt.add_sig_pending(sig as u32);
            return Ok(0);
        }
        if let Some(idx) = target_idx {
            if sig == SIGKILL as i32 {
                self.tasks[idx].pending_kill = true;
            } else if let Some(t_rt) = self.tasks[idx].runtime.as_mut() {
                t_rt.set_pending_signal(sig as u32);
            }
            if !self.tasks[idx].vfork_waiting
                && matches!(
                    self.tasks[idx].state,
                    TaskState::Blocked | TaskState::Sleeping
                )
            {
                self.tasks[idx].woke_by_signal = true;
                self.tasks[idx].state = TaskState::Ready;
                let sid = self.tasks[idx].sched_id;
                let _ = rt.scheduler.wake_by_id(sid);
                self.update_ready_count();
            }
        }
        Ok(0)
    }
}
