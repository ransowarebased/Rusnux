use rusnux_security::selinux::hooks::MacHooks;
use rusnux_linux::uaccess;
use super::{task, KernelSyscallRuntime};
use crate::runtime::SighandStruct;
use crate::kernel::hrtimer::read_duration;
use crate::task::RunQueue;
use alloc::sync::Arc;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_arch::signal::{self as arch_signal, KSignal, MINSIGSTKSZ};
use rusnux_arch::{timer, usermode, IrqSafeSpinLock};
use rusnux_linux_compat::errno::Errno;
use rusnux_linux_compat::types::{KernelSigAction, SigAltStack};

// `sigprocmask` how values.
const SIG_BLOCK: i32 = 0;
const SIG_UNBLOCK: i32 = 1;
const SIG_SETMASK: i32 = 2;

const SIG_DFL: usize = 0;
const SIG_IGN: usize = 1;
const SA_ONSTACK: usize = 0x0800_0000;
const SA_RESTART: usize = 0x1000_0000;
const SA_NODEFER: usize = 0x4000_0000;
const SA_RESETHAND: usize = 0x8000_0000;
const SS_ONSTACK: i32 = 1;
const SS_DISABLE: i32 = 2;
const SS_AUTODISARM: i32 = i32::MIN;
const SS_FLAG_BITS: i32 = SS_AUTODISARM;
const MAX_SIG: u32 = 64;

const SIGKILL: u32 = 9;
const SIGKILL_I32: i32 = 9;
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

/// A task without an alternate signal stack (Linux `sas_ss_reset`).
pub(crate) const NO_ALTSTACK: SigAltStack = SigAltStack {
    ss_sp: 0,
    ss_flags: SS_DISABLE,
    _pad: 0,
    ss_size: 0,
};

/// Whether `sp` is on `alt`. The stack grows down, so its top counts and its
/// base does not. An `SS_AUTODISARM` stack is disarmed while it is in use, so a
/// task is never on it.
fn on_sig_stack(alt: &SigAltStack, sp: usize) -> bool {
    alt.ss_flags & SS_AUTODISARM == 0 && sp > alt.ss_sp && sp - alt.ss_sp <= alt.ss_size
}

/// `ss_flags` that `sigaltstack` reports for a task running on `sp`.
fn sas_ss_flags(alt: &SigAltStack, sp: usize) -> i32 {
    if alt.ss_size == 0 {
        SS_DISABLE
    } else if on_sig_stack(alt, sp) {
        SS_ONSTACK
    } else {
        0
    }
}

/// Stack for a handler that interrupts `sp`, and the lowest address its frame
/// may use: the base of the alternate stack, or 0 on the ordinary one.
fn sigsp(alt: &SigAltStack, sp: u64, sa_flags: usize) -> (u64, u64) {
    let floor = alt.ss_sp as u64;
    if sa_flags & SA_ONSTACK != 0 && sas_ss_flags(alt, sp as usize) == 0 {
        (floor.wrapping_add(alt.ss_size as u64), floor)
    } else if on_sig_stack(alt, sp as usize) {
        (sp, floor)
    } else {
        (sp, 0)
    }
}

/// What a pending signal does to the task.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SignalDisposition {
    /// Nothing.
    Ignore,
    /// Terminates the process.
    Terminate,
    /// Stops the process.
    Stop,
    /// Runs a userspace handler.
    Handle(KernelSigAction),
}

fn get_sigaction(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>, sig: u32) -> KernelSigAction {
    if !(1..=MAX_SIG).contains(&sig) {
        return KernelSigAction::default();
    }
    sighand.lock().actions[(sig - 1) as usize]
}

fn set_sigaction(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>, sig: u32, act: KernelSigAction) {
    if !(1..=MAX_SIG).contains(&sig) {
        return;
    }
    sighand.lock().actions[(sig - 1) as usize] = act;
}

/// Returns `true` if `sighand` has a handler installed for `SIGCHLD`.
pub(crate) fn catches_sigchld(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>) -> bool {
    !matches!(
        get_sigaction(sighand, SIGCHLD).sa_handler,
        SIG_DFL | SIG_IGN
    )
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

/// Resolves what `sig` does, from its installed action or its default.
fn signal_disposition(
    sighand: &Arc<IrqSafeSpinLock<SighandStruct>>,
    sig: u32,
) -> SignalDisposition {
    match sig {
        SIGKILL => return SignalDisposition::Terminate,
        SIGSTOP => return SignalDisposition::Stop,
        _ => {}
    }
    let act = get_sigaction(sighand, sig);
    match act.sa_handler {
        SIG_IGN => SignalDisposition::Ignore,
        SIG_DFL => match sig {
            SIGCHLD | SIGCONT | SIGURG | SIGWINCH => SignalDisposition::Ignore,
            SIGTSTP | SIGTTIN | SIGTTOU => SignalDisposition::Stop,
            _ => SignalDisposition::Terminate,
        },
        _ => SignalDisposition::Handle(act),
    }
}

/// Whether sending `sig` has no effect (Linux `sig_ignored`). A blocked signal
/// stays pending because its action can change before it is unblocked.
fn sig_ignored(sighand: &Arc<IrqSafeSpinLock<SighandStruct>>, blocked: u64, sig: u32) -> bool {
    blocked & (1u64 << (sig - 1)) == 0
        && matches!(
            signal_disposition(sighand, sig),
            // There is no job control stop state yet.
            SignalDisposition::Ignore | SignalDisposition::Stop
        )
}

pub(super) fn sys_rt_sigaction(
    rt: &mut KernelSyscallRuntime,
    sig: i32,
    act: usize,
    oldact: usize,
    sigsetsize: usize,
) -> Result<usize, Errno> {
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let signum = u32::try_from(sig).map_err(|_| Errno::EINVAL)?;
    if !(1..=MAX_SIG).contains(&signum) {
        return Err(Errno::EINVAL);
    }
    if act != 0 && (signum == SIGKILL || signum == SIGSTOP) {
        return Err(Errno::EINVAL);
    }
    // `act` and `oldact` may be the same buffer.
    let prev = get_sigaction(&rt.sighand, signum);
    if act != 0 {
        let mut next: KernelSigAction = uaccess::read_user_val(act)?;
        next.sa_mask &= !UNBLOCKABLE_MASK;
        set_sigaction(&rt.sighand, signum, next);
    }
    if oldact != 0 {
        uaccess::write_user_val(oldact, prev)?;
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
    if sigsetsize != 8 {
        return Err(Errno::EINVAL);
    }
    let prev = rt.sig_mask;
    if set != 0 {
        let val: u64 = uaccess::read_user_val(set)?;
        match how {
            SIG_BLOCK => rt.sig_mask = (prev | val) & !UNBLOCKABLE_MASK,
            SIG_UNBLOCK => rt.sig_mask = prev & !val,
            SIG_SETMASK => rt.sig_mask = val & !UNBLOCKABLE_MASK,
            _ => return Err(Errno::EINVAL),
        }
    }
    if oldset != 0 {
        uaccess::write_user_val(oldset, prev)?;
    }
    Ok(0)
}

/// Installs `next` as the alternate stack of a task running on `sp`.
fn do_sigaltstack(
    rt: &mut KernelSyscallRuntime,
    next: SigAltStack,
    sp: usize,
) -> Result<(), Errno> {
    if on_sig_stack(&rt.sig_altstack, sp) {
        return Err(Errno::EPERM);
    }
    let mode = next.ss_flags & !SS_FLAG_BITS;
    if !matches!(mode, 0 | SS_ONSTACK | SS_DISABLE) {
        return Err(Errno::EINVAL);
    }
    rt.sig_altstack = if mode == SS_DISABLE {
        SigAltStack {
            ss_flags: next.ss_flags,
            ..NO_ALTSTACK
        }
    } else {
        if next.ss_size < MINSIGSTKSZ {
            return Err(Errno::ENOMEM);
        }
        SigAltStack { _pad: 0, ..next }
    };
    Ok(())
}

pub(crate) fn sys_sigaltstack(
    rt: &mut KernelSyscallRuntime,
    ss: usize,
    old_ss: usize,
    sp: usize,
) -> Result<usize, Errno> {
    let alt = rt.sig_altstack;
    let old = SigAltStack {
        ss_flags: sas_ss_flags(&alt, sp) | (alt.ss_flags & SS_FLAG_BITS),
        ..alt
    };
    if ss != 0 {
        let next = uaccess::read_user_val(ss)?;
        do_sigaltstack(rt, next, sp)?;
    }
    if old_ss != 0 {
        uaccess::write_user_val(old_ss, old)?;
    }
    Ok(0)
}

/// Delivers `sig` to the handler of `act`: pushes the frame and blocks signals
/// while the handler runs.
fn handle_signal(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    sig: u32,
    act: KernelSigAction,
) -> Result<(), Errno> {
    let (sp, stack_floor) = sigsp(
        &rt.sig_altstack,
        frame.user_stack_pointer() as u64,
        act.sa_flags,
    );
    let vdso = rt
        .mm
        .lock()
        .vmm
        .areas()
        .iter()
        .find(|a| a.label() == "[vdso]")
        .map(|a| a.start);
    let ksig = KSignal {
        sig,
        handler: act.sa_handler,
        restorer: act.sa_restorer,
        flags: act.sa_flags,
        sp,
        stack_floor,
        uc_stack: rt.sig_altstack,
        vdso,
    };
    // After `rt_sigsuspend`, `rt_sigreturn` restores the caller's mask.
    let blocked = rt.sig_mask;
    let set = rt.take_suspend_mask().unwrap_or(blocked);
    arch_signal::setup_rt_frame(&ksig, set, frame)?;
    // A `poll` the handler interrupts or starts gets its own deadline.
    rt.poll_end_ns = None;

    let own = if act.sa_flags & SA_NODEFER == 0 {
        1 << (sig - 1)
    } else {
        0
    };
    rt.sig_mask = (blocked | act.sa_mask | own) & !UNBLOCKABLE_MASK;
    if rt.sig_altstack.ss_flags & SS_AUTODISARM != 0 {
        rt.sig_altstack = NO_ALTSTACK;
    }
    Ok(())
}

/// Returns from a handler. A bad frame raises `SIGSEGV`.
pub(crate) fn sys_rt_sigreturn(
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
) -> Result<isize, Errno> {
    match arch_signal::rt_sigreturn(frame) {
        Ok(ret) => {
            rt.sig_mask = ret.mask & !UNBLOCKABLE_MASK;
            // Like Linux `restore_altstack`, a bad `uc_stack` changes nothing.
            let _ = do_sigaltstack(rt, ret.uc_stack, frame.user_stack_pointer());
            Ok(frame.return_val())
        }
        Err(e) => {
            rt.force_signal(SIGSEGV as u32);
            Err(e)
        }
    }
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
    if !rt.may_block {
        return Err(Errno::EINTR);
    }
    // The temporary mask stays until the signal is delivered on the way out.
    rt.sig_suspend_saved = Some(rt.sig_mask);
    rt.sig_mask = new_mask;
    task::request_block(task::WaitRequest {
        reason: task::WaitReason::Sleep { rmtp: 0 },
        deadline_ns: None,
    });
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
    let restarted = rt.poll_end_ns.take();
    let end = match restarted {
        None if timeout != 0 => {
            Some(timer::uptime_ns().saturating_add(read_duration(timeout)?))
        }
        end => end,
    };
    let matched = rt.sig_pending & wait_set;
    if matched != 0 {
        let bit = matched.trailing_zeros();
        rt.sig_pending &= !(1u64 << bit);
        let sig = bit + 1;
        if info != 0 {
            let mut siginfo = [0u8; 128];
            siginfo[0..4].copy_from_slice(&sig.to_le_bytes());
            uaccess::copy_to_user(info, &siginfo)?;
        }
        return Ok(sig as usize);
    }
    if !rt.may_block || end.is_some_and(|end| timer::uptime_ns() >= end) {
        return Err(Errno::EAGAIN);
    }
    // Restarts and looks again, like `poll`.
    rt.poll_end_ns = end;
    task::request_block(task::WaitRequest {
        reason: task::WaitReason::Poll,
        deadline_ns: end,
    });
    Ok(0)
}

pub(super) fn sys_tkill(rt: &mut KernelSyscallRuntime, tid: i32, sig: i32) -> Result<usize, Errno> {
    let signum = u32::try_from(sig).map_err(|_| Errno::EINVAL)?;
    if signum > MAX_SIG {
        return Err(Errno::EINVAL);
    }
    if tid != 0 && u64::try_from(tid).ok() != Some(rt.tid) {
        return Err(Errno::ESRCH);
    }
    rt.mac_signal(rt.cred.security.sid, signum)?;
    if signum > 0 {
        rt.sig_pending |= 1u64 << (signum - 1);
    }
    Ok(0)
}

impl KernelSyscallRuntime {
    /// Takes the mask `rt_sigsuspend` replaced, if one is waiting to be restored.
    pub(crate) fn take_suspend_mask(&mut self) -> Option<u64> {
        self.sig_suspend_saved.take()
    }

    /// Installs the temporary mask of `ppoll`, `pselect6` or `epoll_pwait`.
    pub(crate) fn set_temporary_sigmask(&mut self, mask: usize, size: usize) -> Result<(), Errno> {
        if mask == 0 {
            return Ok(());
        }
        if size != 8 {
            return Err(Errno::EINVAL);
        }
        let next: u64 = uaccess::read_user_val(mask)?;
        // A restarted call may still hold the caller's mask.
        self.sig_suspend_saved.get_or_insert(self.sig_mask);
        self.sig_mask = next & !UNBLOCKABLE_MASK;
        Ok(())
    }

    /// Ends [`Self::set_temporary_sigmask`]. An `interrupted` call keeps the
    /// temporary mask until its signal is delivered on the way out.
    pub(crate) fn restore_temporary_sigmask_unless(&mut self, interrupted: bool) {
        if !(interrupted && usermode::is_user_mode_active()) {
            self.restore_suspend_mask();
        }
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

impl RunQueue {
    /// Delivers pending unmasked signals to the task running on `cpu`.
    pub(crate) fn maybe_deliver_signal_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
    ) -> (task::CpuYieldAction, u64) {
        let Some(cur) = self.cpu_active[cpu] else {
            return (task::CpuYieldAction::NoReadyTask { wait_us: 200 }, 0);
        };
        if self.tasks[cur].pending_kill {
            self.tasks[cur].pending_kill = false;
            return self.finish_current_task_on_cpu(
                rt,
                frame,
                cpu,
                SIGKILL_I32,
                Some(128 + SIGKILL_I32),
            );
        }
        if !rt.has_unmasked_pending_signal() {
            rt.restore_suspend_mask();
            return (task::CpuYieldAction::Continue, 0);
        }
        while let Some(sig) = rt.take_next_pending_signal() {
            match signal_disposition(&rt.sighand, sig) {
                // There is no job control stop state yet.
                SignalDisposition::Ignore | SignalDisposition::Stop => {}
                SignalDisposition::Terminate => {
                    let sig = i32::try_from(sig).unwrap_or(SIGKILL_I32);
                    return self.finish_current_task_on_cpu(rt, frame, cpu, sig, Some(128 + sig));
                }
                SignalDisposition::Handle(act) => {
                    if act.sa_flags & SA_RESETHAND != 0 {
                        let reset = KernelSigAction {
                            sa_handler: SIG_DFL,
                            ..act
                        };
                        set_sigaction(&rt.sighand, sig, reset);
                    }
                    if handle_signal(rt, frame, sig, act).is_err() {
                        return self.finish_current_task_on_cpu(
                            rt,
                            frame,
                            cpu,
                            SIGSEGV,
                            Some(128 + SIGSEGV),
                        );
                    }
                    return (task::CpuYieldAction::Continue, 0);
                }
            }
        }
        rt.restore_suspend_mask();
        (task::CpuYieldAction::Continue, 0)
    }

    /// Delivers `kill` / `tkill` / `tgkill` from the task running on `cpu`.
    /// Returns `(syscall_result, yield_action, ipi_mask)`.
    pub(crate) fn kill_call(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        target: i32,
        sig: i32,
    ) -> Result<(isize, task::CpuYieldAction, u64), Errno> {
        let signum = u32::try_from(sig).map_err(|_| Errno::EINVAL)?;
        if signum > 64 {
            return Err(Errno::EINVAL);
        }
        let target_pid = u64::try_from(target).ok();
        // Per POSIX kill(2), kill(-1, sig) never signals the calling process or PID 1.
        let is_broadcast = target == -1;
        let is_self = target == 0 || target_pid == Some(rt.pid);
        let is_zombie = target_pid.is_some_and(|p| p > 0 && rt.has_zombie(p));
        let target_idx = if !is_self {
            target_pid
                .filter(|&p| p > 0)
                .and_then(|p| self.tasks.iter().position(|t| t.pid == p))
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
                let pid = target_pid.unwrap_or(0);
                crate::vfs::procfs::task_security(&alloc::format!("{pid}"))
            };
            let sid = security.map_or_else(|| crate::selinux_hooks::or_kernel(0), |s| s.sid);
            rt.mac_signal(sid, signum)?;
        }
        if signum == 0 || is_broadcast {
            return Ok((0, task::CpuYieldAction::Continue, 0));
        }
        if is_self {
            if signum == SIGKILL {
                let (action, ipi_mask) = self.finish_current_task_on_cpu(
                    rt,
                    frame,
                    cpu,
                    SIGKILL_I32,
                    Some(128 + SIGKILL_I32),
                );
                let ret = if matches!(action, task::CpuYieldAction::Continue) {
                    frame.return_val()
                } else {
                    0
                };
                return Ok((ret, action, ipi_mask));
            }
            if !sig_ignored(&rt.sighand, rt.sig_mask, signum) {
                rt.add_sig_pending(signum);
            }
            return Ok((0, task::CpuYieldAction::Continue, 0));
        }
        let mut ipi_mask = 0u64;
        if let Some(idx) = target_idx {
            let delivered = if signum == SIGKILL {
                self.tasks[idx].pending_kill = true;
                true
            } else if let Some(t_rt) = self.tasks[idx].runtime.as_mut() {
                if sig_ignored(t_rt.sighand(), t_rt.sig_mask(), signum) {
                    false
                } else {
                    t_rt.set_pending_signal(signum);
                    true
                }
            } else {
                false
            };
            if delivered {
                if let Some(other_cpu) = self.tasks[idx].running_on {
                    ipi_mask |= 1u64 << other_cpu;
                } else {
                    ipi_mask |= self.tasks[idx].cpu_mask;
                }
            }
        }
        Ok((0, task::CpuYieldAction::Continue, ipi_mask))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NORMAL_SP: usize = 0x7f_ffff_8000;
    const BASE: usize = 0x7f_0010_0000;
    const SIZE: usize = 16384;

    const ALT: SigAltStack = SigAltStack {
        ss_sp: BASE,
        ss_flags: 0,
        _pad: 0,
        ss_size: SIZE,
    };

    fn set(rt: &mut KernelSyscallRuntime, next: SigAltStack, sp: usize) -> Result<usize, Errno> {
        sys_sigaltstack(rt, core::ptr::from_ref(&next) as usize, 0, sp)
    }

    fn get(rt: &mut KernelSyscallRuntime, sp: usize) -> SigAltStack {
        let mut old = SigAltStack::default();
        assert_eq!(
            sys_sigaltstack(rt, 0, core::ptr::from_mut(&mut old) as usize, sp),
            Ok(0)
        );
        old
    }

    #[test]
    fn altstack_range_includes_its_top_but_not_its_base() {
        assert!(on_sig_stack(&ALT, BASE + SIZE));
        assert!(on_sig_stack(&ALT, BASE + 1));
        assert!(!on_sig_stack(&ALT, BASE));
        assert!(!on_sig_stack(&ALT, BASE + SIZE + 1));
        assert!(!on_sig_stack(&NO_ALTSTACK, BASE));
    }

    #[test]
    fn sigaltstack_reports_ss_onstack() {
        let mut rt = KernelSyscallRuntime::new();
        assert_eq!(get(&mut rt, NORMAL_SP), NO_ALTSTACK);
        assert_eq!(set(&mut rt, ALT, NORMAL_SP), Ok(0));
        assert_eq!(get(&mut rt, NORMAL_SP), ALT);
        assert_eq!(get(&mut rt, BASE + 64).ss_flags, SS_ONSTACK);
    }

    #[test]
    fn sigaltstack_validates_like_linux() {
        let mut rt = KernelSyscallRuntime::new();
        assert_eq!(set(&mut rt, ALT, NORMAL_SP), Ok(0));
        let next = |ss_flags, ss_size| SigAltStack {
            ss_sp: BASE + 0x1_0000,
            ss_flags,
            _pad: 0,
            ss_size,
        };
        for flags in [4, 0x100, SS_DISABLE | 4, SS_ONSTACK | SS_DISABLE] {
            assert_eq!(
                set(&mut rt, next(flags, SIZE), NORMAL_SP),
                Err(Errno::EINVAL)
            );
        }
        for size in [0, MINSIGSTKSZ - 1] {
            assert_eq!(set(&mut rt, next(0, size), NORMAL_SP), Err(Errno::ENOMEM));
        }
        // Not even `SS_DISABLE` may change the stack in use.
        for flags in [0, SS_DISABLE] {
            assert_eq!(
                set(&mut rt, next(flags, SIZE), BASE + 64),
                Err(Errno::EPERM)
            );
        }
        assert_eq!(rt.sig_altstack, ALT);
        assert_eq!(set(&mut rt, next(SS_ONSTACK, SIZE), NORMAL_SP), Ok(0));
        assert_eq!(set(&mut rt, next(SS_DISABLE, 7), NORMAL_SP), Ok(0));
        assert_eq!(rt.sig_altstack, NO_ALTSTACK);
    }

    #[test]
    fn sigsp_selects_the_alternate_stack() {
        let sp = NORMAL_SP as u64;
        let (base, top) = (BASE as u64, (BASE + SIZE) as u64);
        assert_eq!(sigsp(&ALT, sp, SA_ONSTACK), (top, base));
        assert_eq!(sigsp(&ALT, sp, 0), (sp, 0));
        assert_eq!(sigsp(&NO_ALTSTACK, sp, SA_ONSTACK), (sp, 0));
        // A nested signal stays on the stack it interrupts.
        assert_eq!(sigsp(&ALT, base + 64, SA_ONSTACK), (base + 64, base));
    }

    #[test]
    fn autodisarm_stack_is_never_in_use() {
        let mut rt = KernelSyscallRuntime::new();
        let alt = SigAltStack {
            ss_flags: SS_AUTODISARM,
            ..ALT
        };
        assert_eq!(set(&mut rt, alt, NORMAL_SP), Ok(0));
        assert_eq!(get(&mut rt, BASE + 64), alt);
        assert_eq!(set(&mut rt, ALT, BASE + 64), Ok(0));
    }

    #[test]
    fn sigaction_accepts_one_buffer_for_both_actions() {
        let mut rt = KernelSyscallRuntime::new();
        let mut act = KernelSigAction {
            sa_handler: 0x1000,
            sa_mask: u64::MAX,
            ..KernelSigAction::default()
        };
        let p = core::ptr::from_mut(&mut act) as usize;
        assert_eq!(sys_rt_sigaction(&mut rt, 10, p, p, 8), Ok(0));
        assert_eq!(act.sa_handler, SIG_DFL);
        let now = get_sigaction(&rt.sighand, 10);
        assert_eq!((now.sa_handler, now.sa_mask), (0x1000, !UNBLOCKABLE_MASK));
    }

    #[test]
    fn dispatch_sigaltstack_uses_current_user_sp() {
        use rusnux_linux_compat::dispatch::invoke_syscall;
        use rusnux_linux_compat::syscall_nr::SYS_SIGALTSTACK;

        let mut rt = KernelSyscallRuntime::new();
        assert_eq!(rt.current_user_sp, 0);
        rt.current_user_sp = NORMAL_SP as u64;
        assert_eq!(
            invoke_syscall(
                &mut rt,
                SYS_SIGALTSTACK,
                [core::ptr::from_ref(&ALT) as usize, 0, 0, 0, 0, 0],
            ),
            0
        );

        rt.current_user_sp = (BASE + 64) as u64;
        let mut old = SigAltStack::default();
        assert_eq!(
            invoke_syscall(
                &mut rt,
                SYS_SIGALTSTACK,
                [0, core::ptr::from_mut(&mut old) as usize, 0, 0, 0, 0],
            ),
            0
        );
        assert_eq!(old.ss_flags, SS_ONSTACK);

        let disable = SigAltStack {
            ss_sp: 0,
            ss_flags: SS_DISABLE,
            _pad: 0,
            ss_size: 0,
        };
        assert_eq!(
            invoke_syscall(
                &mut rt,
                SYS_SIGALTSTACK,
                [core::ptr::from_ref(&disable) as usize, 0, 0, 0, 0, 0],
            ),
            Errno::EPERM.as_isize()
        );
        let replacement = SigAltStack {
            ss_sp: BASE + 0x1_0000,
            ss_flags: 0,
            _pad: 0,
            ss_size: SIZE,
        };
        assert_eq!(
            invoke_syscall(
                &mut rt,
                SYS_SIGALTSTACK,
                [core::ptr::from_ref(&replacement) as usize, 0, 0, 0, 0, 0],
            ),
            Errno::EPERM.as_isize()
        );
        assert_eq!(rt.sig_altstack, ALT);
    }
}
