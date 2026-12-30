//! Blocking, timeout and wakeup handling for the boot CPU's userspace tasks.
use crate::runtime::{KernelSyscallRuntime, ParentState};
use crate::task::{RunQueue, TaskState, UserTask, WaitReason, RUN_QUEUE};
use rusnux_arch::exceptions::TrapFrame;
use rusnux_linux_compat::errno::Errno;
fn wake_reason_matches(waiter: WaitReason, target: WaitReason) -> bool {
    match (waiter, target) {
        (
            WaitReason::Futex {
                key: wk,
                bitset: wb,
            },
            WaitReason::Futex {
                key: tk,
                bitset: tb,
            },
        ) => wk == tk && (wb & tb) != 0,
        (WaitReason::Device(a), WaitReason::Device(b)) => a == b,
        (
            WaitReason::Pipe {
                id: wid,
                write: wwrite,
            },
            WaitReason::Pipe {
                id: tid,
                write: twrite,
            },
        )
        | (
            WaitReason::EventFd {
                id: wid,
                write: wwrite,
            },
            WaitReason::EventFd {
                id: tid,
                write: twrite,
            },
        ) => wid == tid && wwrite == twrite,
        (WaitReason::WaitChild { target_pid: wt }, WaitReason::WaitChild { target_pid: child }) => {
            wt <= 0 || wt == child
        }
        (WaitReason::Epoll { epfd: we }, WaitReason::Epoll { epfd: te }) => we == te,
        (WaitReason::Poll, WaitReason::Poll) | (WaitReason::Sleep, WaitReason::Sleep) => true,
        _ => false,
    }
}

pub(crate) fn wake_hook(reason: WaitReason, limit: usize) -> usize {
    let Some(mut lock) = RUN_QUEUE.try_lock() else {
        return 0;
    };
    let Some(runner) = lock.as_mut() else {
        return 0;
    };
    let max = if limit == 0 { usize::MAX } else { limit };
    let mut woken = 0usize;
    let active = runner.active_idx;
    for (idx, t) in runner.tasks.iter_mut().enumerate() {
        if woken >= max {
            break;
        }
        if idx == active || t.vfork_waiting {
            continue;
        }
        if matches!(t.state, TaskState::Blocked | TaskState::Sleeping)
            && wake_reason_matches(t.wait_reason, reason)
        {
            t.state = TaskState::Ready;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            woken += 1;
        }
    }
    if woken > 0 {
        runner.update_ready_count();
    }
    woken
}

pub(crate) fn wake_tid_hook(tid: u64) -> bool {
    let Some(mut lock) = RUN_QUEUE.try_lock() else {
        return false;
    };
    let Some(runner) = lock.as_mut() else {
        return false;
    };
    let active = runner.active_idx;
    for (idx, t) in runner.tasks.iter_mut().enumerate() {
        if idx == active || t.vfork_waiting {
            continue;
        }
        if t.tid == tid && matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
            t.state = TaskState::Ready;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            runner.update_ready_count();
            return true;
        }
    }
    false
}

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
    task.wakeup_deadline_ns = None;
    task.woke_by_timeout = false;
    task.woke_by_signal = false;

    match reason {
        WaitReason::None => {}
        WaitReason::Sleep => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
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
        WaitReason::Epoll { .. } => {
            if signaled {
                rt.poll_end_ns = None;
                frame.set_return_val(Errno::EINTR.as_isize());
            } else if timed_out {
                rt.poll_end_ns = None;
                frame.set_return_val(0);
            } else {
                task.blocked_syscall.restore(frame);
            }
        }
        // A timed out `poll` restarts too: it writes its empty result itself.
        WaitReason::WaitChild { .. }
        | WaitReason::Pipe { .. }
        | WaitReason::EventFd { .. }
        | WaitReason::Poll => {
            if signaled {
                rt.poll_end_ns = None;
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                task.blocked_syscall.restore(frame);
            }
        }
        WaitReason::Device(_) => {
            if signaled {
                frame.set_return_val(Errno::EINTR.as_isize());
            } else {
                frame.set_return_val(task.blocked_initial_ret);
            }
        }
    }
}

impl RunQueue {
    pub(crate) fn pump_wakeups(&mut self, rt: &mut KernelSyscallRuntime, now_ns: u64) {
        self.pump_wakeups_inner(rt, now_ns, Some(self.active_idx));
    }

    pub(crate) fn pump_wakeups_inner(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        now_ns: u64,
        skip_idx: Option<usize>,
    ) {
        let mut changed = false;
        let _ = rt.check_expired_itimers(now_ns);
        let _ = crate::task::SCHEDULER.lock().wake_expired(now_ns);

        for (idx, task) in self.tasks.iter_mut().enumerate() {
            if skip_idx == Some(idx) || task.vfork_waiting {
                continue;
            }
            if !matches!(task.state, TaskState::Blocked | TaskState::Sleeping) {
                continue;
            }
            let mut wake = false;
            if let Some(st) = crate::task::SCHEDULER.lock().get(task.sched_id) {
                if st.state == TaskState::Ready {
                    wake = true;
                }
            }
            if !wake {
                if let Some(dl) = task.wakeup_deadline_ns {
                    if now_ns >= dl {
                        task.woke_by_timeout = true;
                        wake = true;
                    }
                }
            }
            if !wake
                && (task.pending_kill
                    || task
                        .runtime
                        .as_ref()
                        .is_some_and(ParentState::has_unmasked_pending_signal))
            {
                task.woke_by_signal = task.pending_kill
                    || !matches!(
                        task.wait_reason,
                        WaitReason::WaitChild { .. }
                            | WaitReason::Pipe { .. }
                            | WaitReason::EventFd { .. }
                    )
                    || task
                        .runtime
                        .as_ref()
                        .is_some_and(ParentState::pending_signal_interrupts);
                wake = true;
            }
            if !wake {
                match task.wait_reason {
                    WaitReason::WaitChild { target_pid } => {
                        if task
                            .runtime
                            .as_ref()
                            .is_some_and(|p| p.has_matching_zombie(target_pid))
                        {
                            wake = true;
                        }
                    }
                    WaitReason::Epoll { epfd } => {
                        if let Some(mut saved) = task.runtime.take() {
                            rt.swap_process_state(&mut saved);
                            let ready = rusnux_fs::eventpoll::epoll_has_ready(rt, epfd);
                            rt.swap_process_state(&mut saved);
                            task.runtime = Some(saved);
                            if ready {
                                wake = true;
                            }
                        }
                    }
                    WaitReason::Poll => {
                        // Re-check poll fds periodically on scheduler ticks until deadline.
                        wake = true;
                    }
                    _ => {}
                }
            }
            if wake {
                task.state = TaskState::Ready;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(task.sched_id);
                changed = true;
            }
        }
        if changed {
            self.update_ready_count();
        }
    }

    pub(crate) fn earliest_deadline_ns(&self) -> Option<u64> {
        let mut best: Option<u64> = None;
        for t in &self.tasks {
            if t.vfork_waiting {
                continue;
            }
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                if let Some(dl) = t.wakeup_deadline_ns {
                    best = Some(best.map_or(dl, |cur| cur.min(dl)));
                }
            }
        }
        best
    }
}
