//! SVC dispatch and work pending on return to an EL0 process.
use crate::log_info;
use crate::runtime::KernelSyscallRuntime;
use crate::signal_frame;
use crate::task::{self, WaitReason, WaitRequest, RUN_QUEUE};
use rusnux_arch_aarch64::{exceptions::TrapFrame, timer};
use rusnux_linux_compat::{errno::Errno, syscall_nr::*};

/// Handle a syscall that may replace the active trap frame. Return None when
/// there is no EL0 queue, so the normal ABI dispatcher can service the call.
pub fn el0_syscall(frame: &mut TrapFrame, rt: &mut KernelSyscallRuntime) -> Option<isize> {
    let mut lock = RUN_QUEUE.lock();
    let runner = lock.as_mut()?;
    let orig_x0 = frame.x[0];
    let orig_elr = frame.elr;
    let nr = frame.svc_nr();
    let args = frame.svc_args();
    let pid = rt.pid;
    crate::vfs::procfs::set_caller(pid);

    if nr == SYS_RT_SIGRETURN {
        return Some(match signal_frame::rt_sigreturn(rt, frame) {
            Ok(result) => {
                if runner.trace {
                    log_info!("svc", "pid={} rt_sigreturn() -> {}", pid, result);
                }
                result
            }
            Err(e) => {
                frame.set_return_val(e.as_isize());
                e.as_isize()
            }
        });
    }

    let mut wait_child_block: Option<i32> = None;
    let result = match nr {
        SYS_CLONE => rt
            .check_process_call(nr, args)
            .and_then(|()| runner.clone_task(rt, frame))
            .unwrap_or_else(Errno::as_isize),
        SYS_EXECVE => rt
            .check_process_call(nr, args)
            .and_then(|()| runner.execve(rt, frame))
            .unwrap_or_else(Errno::as_isize),
        SYS_WAIT4 => runner.wait4(rt, args, &mut wait_child_block),
        SYS_KILL | SYS_TKILL => rt
            .check_process_call(nr, args)
            .and_then(|()| runner.kill_call(rt, frame, args[0] as i32, args[1] as i32))
            .unwrap_or_else(Errno::as_isize),
        SYS_TGKILL => {
            let target = if args[1] as i32 > 0 {
                args[1] as i32
            } else {
                args[0] as i32
            };
            rt.check_process_call(nr, args)
                .and_then(|()| runner.kill_call(rt, frame, target, args[2] as i32))
                .unwrap_or_else(Errno::as_isize)
        }
        _ => rusnux_linux_compat::dispatch::dispatch_syscall(rt, nr, args),
    };

    runner.sync_states_from_scheduler(rt);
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
        return Some(frame.x[0] as isize);
    }

    if let Some(req) = pending_block {
        if rt.has_unmasked_pending_signal() {
            let err = Errno::EINTR.as_isize();
            frame.set_return_val(err);
            let _ = runner.maybe_deliver_signal(rt, frame);
            return Some(frame.x[0] as isize);
        }
        runner.wait_and_switch(rt, frame, req, orig_x0, orig_elr, result);
        let _ = runner.maybe_deliver_signal(rt, frame);
        return Some(frame.x[0] as isize);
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
    let _ = runner.maybe_deliver_signal(rt, frame);
    Some(frame.x[0] as isize)
}
