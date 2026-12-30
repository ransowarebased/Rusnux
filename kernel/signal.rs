use super::{task, uaccess, KernelSyscallRuntime};
use crate::runtime::SighandStruct;
use crate::arch_signal::setup_rt_frame;
use crate::task::{RunQueue, TaskState};
use alloc::sync::Arc;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_arch::{usermode, IrqSafeSpinLock};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, SigAltStack, Timespec};

// `sigprocmask` how values.
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
pub(crate) const SA_ONSTACK: usize = 0x0800_0000;
const SA_RESTART: usize = 0x1000_0000;
pub(crate) const SS_ONSTACK: i32 = 1;
pub(crate) const SS_DISABLE: i32 = 2;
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

/// Result of choosing where to place a signal frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignalStackChoice {
    /// Stay on the current user stack pointer.
    Current(u64),
    /// Switch to the alternate signal stack `[base, top)`.
    AltStack { base: u64, top: u64 },
}

/// Returns `true` if `sp` lies inside the enabled alternate stack `[ss_sp, ss_sp + ss_size)`.
#[inline]
pub(crate) fn on_sig_stack(alt: &SigAltStack, sp: usize) -> bool {
    if (alt.ss_flags & SS_DISABLE) != 0 || alt.ss_size == 0 {
        return false;
    }
    let Some(end) = alt.ss_sp.checked_add(alt.ss_size) else {
        return false;
    };
    sp >= alt.ss_sp && sp < end
}

/// Returns the `uc_stack` snapshot for interrupted stack pointer `sp`.
#[inline]
pub(crate) fn current_uc_stack(alt: &SigAltStack, sp: usize) -> SigAltStack {
    if (alt.ss_flags & SS_DISABLE) != 0 {
        *alt
    } else if on_sig_stack(alt, sp) {
        SigAltStack {
            ss_sp: alt.ss_sp,
            ss_flags: (alt.ss_flags & !SS_DISABLE) | SS_ONSTACK,
            _pad: 0,
            ss_size: alt.ss_size,
        }
    } else {
        SigAltStack {
            ss_sp: alt.ss_sp,
            ss_flags: alt.ss_flags & !SS_ONSTACK,
            _pad: 0,
            ss_size: alt.ss_size,
        }
    }
}

/// Selects the stack for delivering a signal frame of at least `min_size` bytes.
///
/// Returns `None` if `SA_ONSTACK` selects an enabled alternate stack that is
/// missing a base, overflows, or is smaller than `min_size`.
pub(crate) fn select_signal_stack(
    alt: &SigAltStack,
    current_sp: u64,
    sa_flags: usize,
    min_size: usize,
) -> Option<SignalStackChoice> {
    if (sa_flags & SA_ONSTACK) == 0 || (alt.ss_flags & SS_DISABLE) != 0 {
        return Some(SignalStackChoice::Current(current_sp));
    }
    if on_sig_stack(alt, current_sp as usize) {
        return Some(SignalStackChoice::Current(current_sp));
    }
    if alt.ss_sp == 0 || alt.ss_size < min_size {
        return None;
    }
    let top = alt.ss_sp.checked_add(alt.ss_size)?;
    Some(SignalStackChoice::AltStack {
        base: alt.ss_sp as u64,
        top: top as u64,
    })
}

/// Decoded delivery disposition for a pending signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignalDisposition {
    /// Ignore the signal without stopping or terminating the process.
    Ignore,
    /// Terminate the process due to `sig`.
    Terminate(u32),
    /// Stop the process due to `sig`.
    Stop(u32),
    /// Invoke a userspace signal handler via a signal frame.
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

fn get_sigaction(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>, sig: u32) -> KernelSigAction {
    if !(1..=MAX_SIG).contains(&sig) {
        return KernelSigAction::default();
    }
    sighand.lock().actions[(sig - 1) as usize]
}

fn set_sigaction(
    sighand: &Arc<IrqSafeSpinLock<SighandStruct>>,
    sig: u32,
    act: KernelSigAction,
) {
    if !(1..=MAX_SIG).contains(&sig) {
        return;
    }
    sighand.lock().actions[(sig - 1) as usize] = act;
}

/// Returns `true` if `sighand` has a handler installed for `SIGCHLD`.
pub(crate) fn catches_sigchld(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>) -> bool {
    !matches!(get_sigaction(sighand, SIGCHLD).sa_handler, SIG_DFL | SIG_IGN)
}

/// Returns `true` if `deliverable` holds only a `SIGCHLD` with `SA_RESTART`.
pub(crate) fn restarts_syscall(
    sighand: &Arc<IrqSafeSpinLock<SighandStruct>>,
    deliverable: u64,
) -> bool {
    deliverable == 1u64 << (SIGCHLD - 1)
        && get_sigaction(sighand, SIGCHLD).sa_flags & SA_RESTART != 0
}

/// Returns `true` if `rt` has any pending signal not blocked by `sig_mask`.
pub(crate) fn has_unmasked_pending(rt: &KernelSyscallRuntime) -> bool {
    (rt.sig_pending & !rt.sig_mask) != 0
}

/// Dequeues and returns the lowest-numbered unmasked pending signal (`1..=64`).
pub(crate) fn take_next_pending_sig(rt: &mut KernelSyscallRuntime) -> Option<u32> {
    let deliverable = rt.sig_pending & !rt.sig_mask;
    if deliverable == 0 {
        return None;
    }
    // Like Linux, a seccomp trap is delivered before asynchronous signals.
    let bit = if deliverable & (1u64 << (SIGSYS - 1)) != 0 {
        SIGSYS - 1
    } else {
        deliverable.trailing_zeros()
    };
    rt.sig_pending &= !(1u64 << bit);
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
    let act = get_sigaction(&rt.sighand, sig);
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
        uaccess::write_user_val(oldact, get_sigaction(&rt.sighand, signum))?;
    }
    if act != 0 {
        let mut next: KernelSigAction = uaccess::read_user_val(act)?;
        next.sa_mask &= !UNBLOCKABLE_MASK;
        set_sigaction(&rt.sighand, signum, next);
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
    let prev = rt.sig_mask;
    if set != 0 && sigsetsize == 8 {
        let val: u64 = uaccess::read_user_val(set)?;
        match how {
            SIG_BLOCK => rt.sig_mask = (prev | val) & !UNBLOCKABLE_MASK,
            SIG_UNBLOCK => rt.sig_mask = prev & !val,
            SIG_SETMASK => rt.sig_mask = val & !UNBLOCKABLE_MASK,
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
        uaccess::write_user_val(old_ss, rt.sig_altstack)?;
    }
    if ss != 0 {
        let next: SigAltStack = uaccess::read_user_val(ss)?;
        rt.sig_altstack = next;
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
    uaccess::write_user_val(set, rt.sig_pending & rt.sig_mask)?;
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
    // Syscall entry temporarily clears `unwind_on_exit` during dispatch.
    let in_user_mode = usermode::is_user_mode_active();
    if in_user_mode {
        // The temporary mask stays until the signal is delivered on the way out.
        rt.sig_suspend_saved = Some(rt.sig_mask);
        rt.sig_mask = new_mask;
    }
    let deliverable = rt.sig_pending & !new_mask;
    if deliverable == 0
        && in_user_mode
        && (crate::task::SCHEDULER.lock().has_runnable_other(rt.tid) || task::has_other_runnable_task(rt.tid))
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
    let matched = rt.sig_pending & wait_set;
    if matched != 0 {
        let bit = matched.trailing_zeros();
        rt.sig_pending &= !(1u64 << bit);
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
    rt.mac_signal(rt.cred.security.sid, sig as u32)?;
    if sig > 0 {
        rt.sig_pending |= 1u64 << ((sig - 1) as u32);
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Takes the mask `rt_sigsuspend` replaced, if one is waiting to be restored.
    pub(crate) fn take_suspend_mask(&mut self) -> Option<u64> {
        self.sig_suspend_saved.take()
    }

    fn restore_suspend_mask(&mut self) {
        if let Some(mask) = self.take_suspend_mask() {
            self.sig_mask = mask;
        }
    }

    /// Raises a signal that cannot be blocked or ignored (Linux `force_sig`):
    /// either way the action falls back to the default.
    pub(crate) fn force_signal(&mut self, sig: u32) {
        let bit = 1u64 << (sig - 1);
        if self.sig_mask & bit != 0 || get_sigaction(&self.sighand, sig).sa_handler == SIG_IGN {
            set_sigaction(&self.sighand, sig, KernelSigAction::default());
        }
        self.sig_mask &= !bit;
        self.sig_pending |= bit;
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

    /// Unshares `sighand` if needed and resets caught signal handlers to `SIG_DFL` on `execve`,
    /// preserving `SIG_IGN`.
    pub fn reset_sigactions_on_exec(&mut self, _pid: u64) {
        if Arc::strong_count(&self.sighand) > 1 {
            let cloned = self.sighand.lock().clone();
            self.sighand = Arc::new(IrqSafeSpinLock::new(cloned));
        }
        let mut sh = self.sighand.lock();
        for act in sh.actions.iter_mut() {
            if act.sa_handler != SIG_DFL && act.sa_handler != SIG_IGN {
                *act = KernelSigAction::default();
            }
        }
    }
}

fn is_ignored_default_signal(sig: i32) -> bool {
    // Include stop signals (19..=22) since our runner has no job-control stop state
    // (otherwise `killall5` calling `kill(-1, SIGSTOP)` would exit 128+19 = 147).
    matches!(sig, 17 | 18 | 19 | 20 | 21 | 22 | 23 | 28)
}

impl RunQueue {
    /// Delivers pending unmasked signals to the active task before returning to userspace.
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
            let (kind, handler, restorer, flags, mask) = rt.signal_disposition(sig);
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

                    if !setup_rt_frame(rt, frame, sig, handler, restorer, mask, flags) {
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
                Some(rt.cred.security)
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
                return Ok(frame.return_val());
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
                let _ = crate::task::SCHEDULER.lock().wake_by_id(sid);
                self.update_ready_count();
            }
        }
        Ok(0)
    }
}
