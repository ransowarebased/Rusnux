//! Blocking, timeout and wakeup handling for the boot CPU's userspace tasks.
use crate::runtime::{KernelSyscallRuntime, ParentState};
use crate::fork::has_matching_zombie;
use crate::signal::restarts_syscall;
use crate::task::{RunQueue, TaskState, UserTask, WaitReason, SCHEDULER};
use crate::kernel::hrtimer::write_time_left;
use rusnux_arch::exceptions::TrapFrame;
use rusnux_linux_compat::errno::Errno;
/// Sets the result of the call `task` blocked in. `rt` holds the state of `task`.
pub(crate) fn apply_wakeup_result(
    rt: &mut KernelSyscallRuntime,
    task: &mut UserTask,
    frame: &mut TrapFrame,
) {
    let reason = task.wait_reason;
    let timed_out = task.woke_by_timeout;
    let signaled = task.woke_by_signal;
    task.wait_reason = WaitReason::None;
    let deadline_ns = task.wakeup_deadline_ns.take();
    task.woke_by_timeout = false;
    task.woke_by_signal = false;

    match reason {
        WaitReason::None => {}
        WaitReason::Sleep { rmtp } => {
            if signaled {
                let left = write_time_left(deadline_ns.unwrap_or(0), rmtp);
                let error = left.err().unwrap_or(Errno::EINTR);
                frame.set_return_val(error.as_isize());
            } else {
                frame.set_return_val(0);
            }
        }
        WaitReason::Futex { .. } => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else if timed_out {
                frame.set_return_val(Errno::ETIMEDOUT.as_isize());
            } else {
                frame.set_return_val(0);
            }
        }
        WaitReason::Epoll { .. } | WaitReason::Poll => {
            // A signal may also have come between the wakeup and now.
            if signaled || rt.has_unmasked_pending_signal() {
                rt.poll_end_ns = None;
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                // Also on timeout: the call looks once more and ends itself.
                task.blocked_syscall.restore(frame);
            }
        }
        WaitReason::WaitChild { .. }
        | WaitReason::Pipe { .. }
        | WaitReason::EventFd { .. }
        | WaitReason::Device { .. } => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                task.blocked_syscall.restore(frame);
            }
        }
    }
}

impl RunQueue {
    /// Wakes the tasks whose wait is over and returns the union of `cpu_mask`s
    /// for all newly woken tasks (so callers can send `IPI_RESCHEDULE`).
    pub(crate) fn pump_wakeups(&mut self, rt: &mut KernelSyscallRuntime, now_ns: u64) -> u64 {
        self.pump_wakeups_inner(rt, now_ns, self.rt_owner)
    }

    /// [`Self::pump_wakeups`] where `rt` holds task `live`, or none of them.
    pub(crate) fn pump_wakeups_inner(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        now_ns: u64,
        live: Option<usize>,
    ) -> u64 {
        let _ = rt.check_expired_itimers(now_ns);
        let mut woken_mask = 0u64;
        for (idx, task) in self.tasks.iter_mut().enumerate() {
            if task.vfork_waiting
                || task.running_on.is_some()
                || !matches!(task.state, TaskState::Blocked | TaskState::Sleeping)
            {
                continue;
            }
            let events = if live == Some(idx) {
                Events::of_active(rt, task.wait_reason)
            } else if let Some(saved) = &task.runtime {
                Events::of_saved(saved, task.wait_reason)
            } else {
                continue;
            };
            let mut wake = wait_is_over(task, &events, now_ns);
            if let (false, WaitReason::Epoll { epfd }) = (wake, task.wait_reason) {
                // The files are polled as the sleeping task.
                let mut saved = task.runtime.take();
                if let Some(saved) = &mut saved {
                    rt.swap_process_state(saved);
                }
                wake = rusnux_fs::eventpoll::epoll_has_ready(rt, epfd);
                if let Some(saved) = &mut saved {
                    rt.swap_process_state(saved);
                }
                task.runtime = saved;
            }
            if wake {
                task.state = TaskState::Ready;
                let _ = SCHEDULER.lock().wake_by_id(task.sched_id);
                woken_mask |= task.cpu_mask;
            }
        }
        woken_mask
    }

    /// How long the idle loop may wait before it looks at the tasks again.
    pub(crate) fn idle_us(&self, now_ns: u64) -> u64 {
        self.tasks
            .iter()
            .filter(|t| {
                !t.vfork_waiting && matches!(t.state, TaskState::Blocked | TaskState::Sleeping)
            })
            .filter_map(|t| t.wakeup_deadline_ns)
            .min()
            .map_or(1_000, |end| {
                end.saturating_sub(now_ns).div_ceil(1_000).clamp(1, 1_000)
            })
    }
}

/// What happened to a sleeping process.
struct Events {
    signal: bool,
    /// The signal does not let a `read` or `wait4` restart.
    interrupts: bool,
    child_exited: bool,
}

impl Events {
    fn of_active(rt: &KernelSyscallRuntime, reason: WaitReason) -> Self {
        Self {
            signal: rt.has_unmasked_pending_signal(),
            interrupts: !restarts_syscall(&rt.sighand, rt.sig_pending & !rt.sig_mask),
            child_exited: matches!(reason, WaitReason::WaitChild { target_pid }
                if has_matching_zombie(&rt.zombies, target_pid)),
        }
    }

    fn of_saved(state: &ParentState, reason: WaitReason) -> Self {
        Self {
            signal: state.has_unmasked_pending_signal(),
            interrupts: state.pending_signal_interrupts(),
            child_exited: matches!(reason, WaitReason::WaitChild { target_pid }
                if state.has_matching_zombie(target_pid)),
        }
    }
}

/// Whether sleeping `task` has to run again.
fn wait_is_over(task: &mut UserTask, events: &Events, now_ns: u64) -> bool {
    let woken = SCHEDULER
        .lock()
        .get(task.sched_id)
        .is_some_and(|t| t.state == TaskState::Ready);
    if woken {
        return true;
    }
    if task.wakeup_deadline_ns.is_some_and(|end| now_ns >= end) {
        task.woke_by_timeout = true;
        return true;
    }
    if task.pending_kill || events.signal {
        let restartable = matches!(
            task.wait_reason,
            WaitReason::WaitChild { .. } | WaitReason::Pipe { .. } | WaitReason::EventFd { .. }
        );
        task.woke_by_signal = task.pending_kill || !restartable || events.interrupts;
        return true;
    }
    // `poll` has no wait queue: it looks again itself.
    events.child_exited || task.wait_reason == WaitReason::Poll
}
