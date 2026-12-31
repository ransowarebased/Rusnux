//! Syscall dispatch and work pending on return to userspace.
use crate::entry::SyscallEntry;
use crate::log_info;
use crate::nsproxy;
use crate::runtime::{KernelSyscallRuntime, RUNTIME};
use crate::signal;
use crate::task::{self, RunQueue, WaitReason, WaitRequest, RUN_QUEUE};
use rusnux_arch::{abi, exceptions::TrapFrame, timer, usermode};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

/// Runs the syscall in `frame` on the active runtime and stores its result there
/// (Linux `do_syscall_64` and `do_el0_svc`). Does not return if the call ended
/// the first process: it unwinds to the caller of `enter_user_mode`.
///
/// `sole_owner` says that only this CPU takes the runtime lock. Finding it held
/// is then a recursive syscall, which panics instead of spinning forever with
/// interrupts masked.
pub fn do_syscall(frame: &mut TrapFrame, sole_owner: bool) -> isize {
    let nr = frame.syscall_number();
    let args = frame.syscall_args();
    let mut guard = if sole_owner {
        RUNTIME.try_lock().expect("recursive syscall runtime lock")
    } else {
        RUNTIME.lock()
    };
    let Some(ref mut rt) = *guard else {
        let ret = Errno::ENOSYS.as_isize();
        frame.set_return_val(ret);
        return ret;
    };
    // Defer the assembly unwind until both spinlocks have been released.
    let unwind = core::mem::replace(&mut rt.unwind_on_exit, false);
    rt.current_user_sp = frame.user_stack_pointer() as u64;
    let ret = user_syscall(frame, rt).unwrap_or_else(|| {
        let ret = rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args);
        frame.set_return_val(ret);
        ret
    });
    rt.current_user_sp = 0;
    rt.unwind_on_exit = unwind;
    if let Some(status) = rt.exit_status {
        drop(guard);
        // SAFETY: The active user process requested exit and all runtime locks are released.
        unsafe { usermode::exit_user_mode(status) };
    }
    if rt.trace_enabled() {
        rt.record_syscall_trace(nr, args, ret);
    }
    ret
}

/// Handle a syscall that may replace the active trap frame. Return None when
/// there is no userspace run queue, so the normal ABI dispatcher can service the call.
fn user_syscall(frame: &mut TrapFrame, rt: &mut KernelSyscallRuntime) -> Option<isize> {
    let prev_sp = core::mem::replace(&mut rt.current_user_sp, frame.user_stack_pointer() as u64);
    let ret = user_syscall_inner(frame, rt);
    rt.current_user_sp = prev_sp;
    ret
}

fn user_syscall_inner(frame: &mut TrapFrame, rt: &mut KernelSyscallRuntime) -> Option<isize> {
    let mut lock = RUN_QUEUE.lock();
    let runner = lock.as_mut()?;
    let syscall = frame.syscall_restart();
    let nr = frame.syscall_number();
    let mut args = frame.syscall_args();
    let pid = rt.pid;
    let pidns = rt.ns.pid;
    crate::vfs::procfs::set_caller(pid);
    rusnux_cgroup::set_caller(pid, rt.cred.euid);
    // The one `seccomp` check, on the raw registers, ahead of every handler.
    let entry = rt.enter_syscall(nr, args);
    if entry != SyscallEntry::Run {
        return Some(refuse_syscall(runner, rt, frame, nr, entry));
    }
    if pidns != nsproxy::INIT_PID_NS {
        if let Err(e) = translate_pid_args(pidns, nr, &mut args) {
            frame.set_return_val(e.as_isize());
            return Some(e.as_isize());
        }
    }

    if nr == SYS_RT_SIGRETURN {
        let result = signal::sys_rt_sigreturn(rt, frame).unwrap_or_else(Errno::as_isize);
        if runner.trace {
            log_info!("svc", "pid={} rt_sigreturn() -> {}", pid, result);
        }
        frame.set_return_val(result);
        // The restored mask may unblock a signal.
        let _ = runner.maybe_deliver_signal(rt, frame);
        return Some(frame.return_val());
    }

    let clone_args = abi::clone_args(nr, frame);
    let is_clone = clone_args.is_some();
    let mut wait_child_block: Option<i32> = None;
    let result = match nr {
        _ if is_clone => clone_args
            .map_or(Err(Errno::ENOSYS), |args| {
                runner.clone_task(rt, frame, args)
            })
            .unwrap_or_else(Errno::as_isize),
        SYS_EXECVE => runner.execve(rt, frame).unwrap_or_else(Errno::as_isize),
        SYS_WAIT4 => runner.wait4(rt, args, &mut wait_child_block),
        SYS_KILL | SYS_TKILL => runner
            .kill_call(
                rt,
                frame,
                (args[0] as u32).cast_signed(),
                (args[1] as u32).cast_signed(),
            )
            .unwrap_or_else(Errno::as_isize),
        SYS_TGKILL => {
            let tgid = (args[0] as u32).cast_signed();
            let tid = (args[1] as u32).cast_signed();
            let target = if tid > 0 { tid } else { tgid };
            runner
                .kill_call(rt, frame, target, (args[2] as u32).cast_signed())
                .unwrap_or_else(Errno::as_isize)
        }
        _ => {
            rt.may_block = true;
            let result = rusnux_linux_compat::dispatch::invoke_syscall(rt, nr, args);
            rt.may_block = false;
            result
        }
    };
    // A reaped child keeps its namespace ids only until here.
    let reaped = (nr == SYS_WAIT4 && result > 0)
        .then(|| u64::try_from(result).ok())
        .flatten();
    // Return values that are pids, in the caller's namespace. `rt` may already
    // hold another process after clone or exit, so use the saved namespace.
    let translate_vpid = |r: isize| {
        u64::try_from(r)
            .ok()
            .and_then(|p| isize::try_from(nsproxy::vpid(pidns, p)).ok())
            .unwrap_or(r)
    };
    let result = match nr {
        _ if result <= 0 || pidns == nsproxy::INIT_PID_NS => result,
        _ if is_clone => translate_vpid(result),
        SYS_GETPID | SYS_GETTID | SYS_SET_TID_ADDRESS | SYS_GETPPID | SYS_WAIT4 => {
            translate_vpid(result)
        }
        _ => result,
    };
    if let Some(child) = reaped {
        nsproxy::reap_process(child);
    }

    let pending_block = task::take_pending_block().or_else(|| {
        wait_child_block.map(|target_pid| WaitRequest {
            reason: WaitReason::WaitChild { target_pid },
            deadline_ns: None,
        })
    });

    if let Some(status) = rt.exit_status {
        if runner.trace {
            log_info!(
                "svc",
                "pid={} {}({:x},{:x},{:x}) -> {}",
                pid,
                syscall_name(nr),
                args[0],
                args[1],
                args[2],
                result
            );
        }
        if runner
            .finish_current_task(rt, frame, (status & 255) << 8, Some(status))
            .is_some()
        {
            return Some(result);
        }
        let _ = runner.maybe_deliver_signal(rt, frame);
        return Some(frame.return_val());
    }

    if let Some(req) = pending_block {
        if rt.has_unmasked_pending_signal() {
            rt.poll_end_ns = None;
            let err = Errno::EINTR.as_isize();
            frame.set_return_val(err);
            let _ = runner.maybe_deliver_signal(rt, frame);
            return Some(frame.return_val());
        }
        runner.wait_and_switch(rt, frame, req, syscall, result);
        let _ = runner.maybe_deliver_signal(rt, frame);
        runner.enforce_cgroup(rt, frame);
        return Some(frame.return_val());
    }

    // Normal syscall completion: update return value only if kill_call/execve didn't already switch.
    if runner.trace {
        log_info!(
            "svc",
            "pid={} {}({:x},{:x},{:x}) -> {}",
            pid,
            syscall_name(nr),
            args[0],
            args[1],
            args[2],
            result
        );
    }
    if nr != SYS_EXECVE || result < 0 {
        frame.set_return_val(result);
    }
    runner.pump_wakeups(rt, timer::uptime_ns());
    if nr == SYS_SCHED_YIELD {
        let _ = runner.switch_next(rt, frame);
    }
    let _ = runner.maybe_deliver_signal(rt, frame);
    runner.enforce_cgroup(rt, frame);
    Some(frame.return_val())
}

// Finishes a call that `seccomp` kept from its handler.
fn refuse_syscall(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    nr: usize,
    entry: SyscallEntry,
) -> isize {
    if runner.trace {
        log_info!(
            "svc",
            "pid={} {} refused: {:?}",
            rt.pid,
            syscall_name(nr),
            entry
        );
    }
    match entry {
        SyscallEntry::Kill(sig) => {
            // `Kill` only carries a signal number (`SIGKILL` / `SIGSYS`).
            let sig = i32::try_from(sig).unwrap_or(31);
            // `Some` means PID 1 died; the caller unwinds on `exit_status`.
            if runner
                .finish_current_task(rt, frame, sig, Some(128 + sig))
                .is_some()
            {
                return frame.return_val();
            }
        }
        SyscallEntry::Skip(ret) => {
            frame.set_return_val(ret);
            runner.pump_wakeups(rt, timer::uptime_ns());
        }
        SyscallEntry::Run => {}
    }
    // Delivers the SIGSYS of `SECCOMP_RET_TRAP`.
    let _ = runner.maybe_deliver_signal(rt, frame);
    runner.enforce_cgroup(rt, frame);
    frame.return_val()
}

// Rewrites pid arguments given in a child pid namespace into global ids.
// Zero and negative values (self, any child, process groups) pass through.
fn translate_pid_args(pidns: u32, nr: usize, args: &mut [usize; 6]) -> Result<(), Errno> {
    let which: &[usize] = match nr {
        SYS_KILL | SYS_TKILL | SYS_WAIT4 => &[0],
        SYS_TGKILL => &[0, 1],
        _ => return Ok(()),
    };
    let err = if nr == SYS_WAIT4 {
        Errno::ECHILD
    } else {
        Errno::ESRCH
    };
    for &i in which {
        let value = (args[i] as u32).cast_signed();
        if let Ok(vpid) = u64::try_from(value) {
            if vpid > 0 {
                let global = nsproxy::global_pid(pidns, vpid).ok_or(err)?;
                args[i] = usize::try_from(global).map_err(|_| err)?;
            }
        }
    }
    Ok(())
}
