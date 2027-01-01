//! Syscall dispatch and work pending on return to userspace.
use crate::entry::SyscallEntry;
use crate::log_info;
use crate::nsproxy;
use crate::runtime::{KernelSyscallRuntime, RUNTIME};
use crate::signal;
use crate::task::{
    self, CpuYieldAction, RunQueue, TaskState, WaitReason, WaitRequest, RUN_QUEUE,
};
use rusnux_arch::{abi, exceptions::TrapFrame, irq, smp, timer, usermode};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

enum SyscallAction {
    Return {
        ret: isize,
        ipi_mask: u64,
    },
    NoRunQueue,
    ExitUser {
        code: i32,
        ipi_mask: u64,
        stop_all: bool,
        is_secondary_park: bool,
    },
    IdleCpu0 {
        wait_us: u64,
        ipi_mask: u64,
    },
}

/// Runs the syscall in `frame` on the active runtime and stores its result there
/// (Linux `do_syscall_64` and `do_el0_svc`). Does not return if the call ended
/// the first process: it unwinds to the caller of `enter_user_mode`.
///
/// `sole_owner` says that only this CPU takes the runtime lock when running
/// single-CPU. On SMP (`online_cpu_count() > 1`), contention is expected so we
/// always spin-lock `RUNTIME` instead of panicking on `try_lock`.
pub fn do_syscall(frame: &mut TrapFrame, sole_owner: bool) -> isize {
    let cpu = task::current_cpu_slot();
    let nr = frame.syscall_number();
    let args = frame.syscall_args();
    let single_cpu_sole = sole_owner && smp::online_cpu_count() <= 1;

    let action = {
        let mut guard = if single_cpu_sole {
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
        let action = user_syscall(frame, rt, cpu);
        let action = match action {
            SyscallAction::NoRunQueue => {
                let ret = rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args);
                frame.set_return_val(ret);
                if let Some(status) = rt.exit_status {
                    rt.current_user_sp = 0;
                    rt.unwind_on_exit = unwind;
                    SyscallAction::ExitUser {
                        code: status,
                        ipi_mask: 0,
                        stop_all: false,
                        is_secondary_park: false,
                    }
                } else {
                    if rt.trace_enabled() {
                        rt.record_syscall_trace(nr, args, ret);
                    }
                    SyscallAction::Return { ret, ipi_mask: 0 }
                }
            }
            SyscallAction::Return { ret, ipi_mask } => {
                if rt.trace_enabled() {
                    rt.record_syscall_trace(nr, args, ret);
                }
                SyscallAction::Return { ret, ipi_mask }
            }
            other => other,
        };
        rt.current_user_sp = 0;
        rt.unwind_on_exit = unwind;
        action
    };

    match action {
        SyscallAction::Return { ret, ipi_mask } => {
            if ipi_mask != 0 {
                task::notify_resched_mask(ipi_mask, cpu);
            }
            ret
        }
        SyscallAction::NoRunQueue => frame.return_val(),
        SyscallAction::ExitUser {
            code,
            ipi_mask,
            stop_all,
            is_secondary_park,
        } => {
            if stop_all {
                task::notify_stop_others(cpu);
            } else if ipi_mask != 0 {
                task::notify_resched_mask(ipi_mask, cpu);
            }
            if is_secondary_park {
                irq::stop_timer();
                let _ = rusnux_mm::memory::switch_to_kernel_root();
                // SAFETY: All locks are released; unwind secondary CPU back to scheduler loop.
                unsafe { usermode::exit_user_mode(0) };
            }
            // SAFETY: All locks are released and the process requested exit.
            unsafe { usermode::exit_user_mode(code) };
        }
        SyscallAction::IdleCpu0 { wait_us, ipi_mask } => {
            if let Some(code) = task::idle_cpu0_until_ready(frame, wait_us, ipi_mask) {
                // SAFETY: All locks are released and PID 1 terminated.
                unsafe { usermode::exit_user_mode(code) };
            }
            frame.return_val()
        }
    }
}

/// Handle a syscall that may replace the active trap frame.
fn user_syscall(
    frame: &mut TrapFrame,
    rt: &mut KernelSyscallRuntime,
    cpu: usize,
) -> SyscallAction {
    let prev_sp = core::mem::replace(&mut rt.current_user_sp, frame.user_stack_pointer() as u64);
    let action = user_syscall_inner(frame, rt, cpu);
    rt.current_user_sp = prev_sp;
    action
}

fn action_from_yield(
    yield_action: CpuYieldAction,
    frame: &TrapFrame,
    cpu: usize,
    ipi_mask: u64,
) -> SyscallAction {
    match yield_action {
        CpuYieldAction::Continue => SyscallAction::Return {
            ret: frame.return_val(),
            ipi_mask,
        },
        CpuYieldAction::ExitInit(code) => SyscallAction::ExitUser {
            code,
            ipi_mask,
            stop_all: true,
            is_secondary_park: cpu != 0,
        },
        CpuYieldAction::NoReadyTask { wait_us } => {
            if cpu != 0 {
                SyscallAction::ExitUser {
                    code: 0,
                    ipi_mask,
                    stop_all: false,
                    is_secondary_park: true,
                }
            } else {
                SyscallAction::IdleCpu0 { wait_us, ipi_mask }
            }
        }
    }
}

fn finish_return_checks(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    cpu: usize,
    mut ipi_mask: u64,
) -> SyscallAction {
    let (sig_action, sig_ipi) = runner.maybe_deliver_signal_on_cpu(rt, frame, cpu);
    ipi_mask |= sig_ipi;
    if !matches!(sig_action, CpuYieldAction::Continue) {
        return action_from_yield(sig_action, frame, cpu, ipi_mask);
    }
    let (cg_action, cg_ipi) = runner.check_cgroup_on_cpu(rt, frame, cpu);
    ipi_mask |= cg_ipi | runner.nudge_idle_cpus_for_ready_tasks(cpu);
    action_from_yield(cg_action, frame, cpu, ipi_mask)
}

fn migrate_self_off_cpu(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    cpu: usize,
    ipi_mask: u64,
) -> SyscallAction {
    frame.set_return_val(0);
    runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
    if runner.pick_and_attach_on_cpu(rt, frame, cpu) {
        return finish_return_checks(runner, rt, frame, cpu, ipi_mask);
    }
    action_from_yield(CpuYieldAction::NoReadyTask { wait_us: 200 }, frame, cpu, ipi_mask)
}

struct DispatchResult {
    ret: isize,
    wait_child_block: Option<i32>,
    ipi_mask: u64,
    migrate_self: bool,
    direct_yield: CpuYieldAction,
}

fn dispatch_run_queue_syscall(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    cpu: usize,
    nr: usize,
    args: [usize; 6],
) -> DispatchResult {
    let mut out = DispatchResult {
        ret: 0,
        wait_child_block: None,
        ipi_mask: 0,
        migrate_self: false,
        direct_yield: CpuYieldAction::Continue,
    };
    let clone_args = abi::clone_args(nr, frame);
    out.ret = match nr {
        _ if clone_args.is_some() => match clone_args
            .map_or(Err(Errno::ENOSYS), |a| runner.clone_task(rt, frame, cpu, a))
        {
            Ok((ret, mask)) => {
                out.ipi_mask |= mask;
                ret
            }
            Err(e) => e.as_isize(),
        },
        SYS_EXECVE => match runner.execve(rt, frame, cpu) {
            Ok((ret, mask)) => {
                out.ipi_mask |= mask;
                ret
            }
            Err(e) => e.as_isize(),
        },
        SYS_WAIT4 => runner.wait4(rt, args, &mut out.wait_child_block),
        SYS_KILL | SYS_TKILL => dispatch_kill(
            runner,
            rt,
            frame,
            cpu,
            (args[0] as u32).cast_signed(),
            (args[1] as u32).cast_signed(),
            &mut out,
        ),
        SYS_TGKILL => {
            let tgid = (args[0] as u32).cast_signed();
            let tid = (args[1] as u32).cast_signed();
            let target = if tid > 0 { tid } else { tgid };
            dispatch_kill(
                runner,
                rt,
                frame,
                cpu,
                target,
                (args[2] as u32).cast_signed(),
                &mut out,
            )
        }
        SYS_SCHED_GETAFFINITY => runner
            .sched_getaffinity_call(rt, (args[0] as u32).cast_signed(), args[1], args[2])
            .map_or_else(Errno::as_isize, usize::cast_signed),
        SYS_SCHED_SETAFFINITY => match runner.sched_setaffinity_call(
            rt,
            cpu,
            (args[0] as u32).cast_signed(),
            args[1],
            args[2],
        ) {
            Ok((migrate, mask)) => {
                out.migrate_self = migrate;
                out.ipi_mask |= mask;
                0
            }
            Err(e) => e.as_isize(),
        },
        _ => {
            rt.may_block = true;
            let result = rusnux_linux_compat::dispatch::invoke_syscall(rt, nr, args);
            rt.may_block = false;
            result
        }
    };
    out
}

fn dispatch_kill(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    cpu: usize,
    target: i32,
    sig: i32,
    out: &mut DispatchResult,
) -> isize {
    match runner.kill_call(rt, frame, cpu, target, sig) {
        Ok((ret, action, mask)) => {
            out.direct_yield = action;
            out.ipi_mask |= mask;
            ret
        }
        Err(e) => e.as_isize(),
    }
}

fn translate_return_pid(pidns: u32, nr: usize, is_clone: bool, result: isize) -> isize {
    if result <= 0 || pidns == nsproxy::INIT_PID_NS {
        return result;
    }
    let needs_vpid = is_clone
        || matches!(
            nr,
            SYS_GETPID | SYS_GETTID | SYS_SET_TID_ADDRESS | SYS_GETPPID | SYS_WAIT4
        );
    if !needs_vpid {
        return result;
    }
    u64::try_from(result)
        .ok()
        .and_then(|p| isize::try_from(nsproxy::vpid(pidns, p)).ok())
        .unwrap_or(result)
}

struct SyscallMeta {
    cpu: usize,
    pid: u64,
    nr: usize,
    args: [usize; 6],
    syscall: rusnux_arch::exceptions::SyscallRestart,
}

fn complete_run_queue_syscall(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    meta: SyscallMeta,
    mut dispatched: DispatchResult,
    result: isize,
) -> SyscallAction {
    let SyscallMeta {
        cpu,
        pid,
        nr,
        args,
        syscall,
    } = meta;
    let pending_block = task::take_pending_block().or_else(|| {
        dispatched.wait_child_block.map(|target_pid| WaitRequest {
            reason: WaitReason::WaitChild { target_pid },
            deadline_ns: None,
        })
    });

    if let Some(status) = rt.exit_status {
        log_svc_trace(runner, pid, nr, args, result);
        let (action, mask) =
            runner.finish_current_task_on_cpu(rt, frame, cpu, (status & 255) << 8, Some(status));
        dispatched.ipi_mask |= mask;
        if !matches!(action, CpuYieldAction::Continue) {
            return action_from_yield(action, frame, cpu, dispatched.ipi_mask);
        }
        return finish_return_checks(runner, rt, frame, cpu, dispatched.ipi_mask);
    }

    if let Some(req) = pending_block {
        if rt.has_unmasked_pending_signal() {
            rt.poll_end_ns = None;
            frame.set_return_val(Errno::EINTR.as_isize());
            return finish_return_checks(runner, rt, frame, cpu, dispatched.ipi_mask);
        }
        let (action, mask) = runner.block_current_on_cpu(rt, frame, cpu, req, syscall, result);
        dispatched.ipi_mask |= mask;
        if !matches!(action, CpuYieldAction::Continue) {
            return action_from_yield(action, frame, cpu, dispatched.ipi_mask);
        }
        return finish_return_checks(runner, rt, frame, cpu, dispatched.ipi_mask);
    }

    if dispatched.migrate_self {
        return migrate_self_off_cpu(runner, rt, frame, cpu, dispatched.ipi_mask);
    }

    log_svc_trace(runner, pid, nr, args, result);
    if nr != SYS_EXECVE || result < 0 {
        frame.set_return_val(result);
    }
    dispatched.ipi_mask |= runner.pump_wakeups(rt, timer::uptime_ns());
    if nr == SYS_SCHED_YIELD {
        let _ = runner.switch_next_on_cpu(rt, frame, cpu);
    }
    finish_return_checks(runner, rt, frame, cpu, dispatched.ipi_mask)
}

fn log_svc_trace(runner: &RunQueue, pid: u64, nr: usize, args: [usize; 6], result: isize) {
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
}

fn user_syscall_inner(
    frame: &mut TrapFrame,
    rt: &mut KernelSyscallRuntime,
    cpu: usize,
) -> SyscallAction {
    let mut lock = RUN_QUEUE.lock();
    let Some(runner) = lock.as_mut() else {
        return SyscallAction::NoRunQueue;
    };
    if let Some(code) = runner.init_exit_code {
        let _ = runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        return SyscallAction::ExitUser {
            code,
            ipi_mask: 0,
            stop_all: false,
            is_secondary_park: cpu != 0,
        };
    }
    if runner.shutting_down && cpu != 0 {
        let _ = runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        return SyscallAction::ExitUser {
            code: 0,
            ipi_mask: 0,
            stop_all: false,
            is_secondary_park: true,
        };
    }
    let Some(cur_idx) = runner.cpu_active[cpu] else {
        return SyscallAction::NoRunQueue;
    };
    if !runner.ensure_rt_for_task(rt, cur_idx) {
        return SyscallAction::NoRunQueue;
    }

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
        return refuse_syscall(runner, rt, frame, cpu, nr, entry);
    }
    if pidns != nsproxy::INIT_PID_NS {
        if let Err(e) = translate_pid_args(pidns, nr, &mut args) {
            let ret = e.as_isize();
            frame.set_return_val(ret);
            return SyscallAction::Return { ret, ipi_mask: 0 };
        }
    }

    if nr == SYS_RT_SIGRETURN {
        let result = signal::sys_rt_sigreturn(rt, frame).unwrap_or_else(Errno::as_isize);
        if runner.trace {
            log_info!("svc", "pid={} rt_sigreturn() -> {}", pid, result);
        }
        frame.set_return_val(result);
        return finish_return_checks(runner, rt, frame, cpu, 0);
    }

    let is_clone = abi::clone_args(nr, frame).is_some();
    let dispatched = dispatch_run_queue_syscall(runner, rt, frame, cpu, nr, args);
    if !matches!(dispatched.direct_yield, CpuYieldAction::Continue) {
        return action_from_yield(dispatched.direct_yield, frame, cpu, dispatched.ipi_mask);
    }

    let reaped = (nr == SYS_WAIT4 && dispatched.ret > 0)
        .then(|| u64::try_from(dispatched.ret).ok())
        .flatten();
    let result = translate_return_pid(pidns, nr, is_clone, dispatched.ret);
    if let Some(child) = reaped {
        nsproxy::reap_process(child);
    }

    complete_run_queue_syscall(
        runner,
        rt,
        frame,
        SyscallMeta {
            cpu,
            pid,
            nr,
            args,
            syscall,
        },
        dispatched,
        result,
    )
}

// Finishes a call that `seccomp` kept from its handler.
fn refuse_syscall(
    runner: &mut RunQueue,
    rt: &mut KernelSyscallRuntime,
    frame: &mut TrapFrame,
    cpu: usize,
    nr: usize,
    entry: SyscallEntry,
) -> SyscallAction {
    if runner.trace {
        log_info!(
            "svc",
            "pid={} {} refused: {:?}",
            rt.pid,
            syscall_name(nr),
            entry
        );
    }
    let mut ipi_mask = 0u64;
    match entry {
        SyscallEntry::Kill(sig) => {
            let sig = i32::try_from(sig).unwrap_or(31);
            let (action, mask) =
                runner.finish_current_task_on_cpu(rt, frame, cpu, sig, Some(128 + sig));
            ipi_mask |= mask;
            if !matches!(action, CpuYieldAction::Continue) {
                return action_from_yield(action, frame, cpu, ipi_mask);
            }
        }
        SyscallEntry::Skip(ret) => {
            frame.set_return_val(ret);
            ipi_mask |= runner.pump_wakeups(rt, timer::uptime_ns());
        }
        SyscallEntry::Run => {}
    }
    finish_return_checks(runner, rt, frame, cpu, ipi_mask)
}

// Rewrites pid arguments given in a child pid namespace into global ids.
// Zero and negative values (self, any child, process groups) pass through.
fn translate_pid_args(pidns: u32, nr: usize, args: &mut [usize; 6]) -> Result<(), Errno> {
    let which: &[usize] = match nr {
        SYS_KILL | SYS_TKILL | SYS_WAIT4 | SYS_SCHED_GETAFFINITY | SYS_SCHED_SETAFFINITY => &[0],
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
