use rusnux_linux::uaccess;
use super::{itimer, KernelSyscallRuntime};
use rusnux_cgroup::CGROUPS;
use crate::log_warn;
use crate::nsproxy;
use crate::runtime::{exit_devices, ParentState, RUNTIME};
use crate::signal::SIGSEGV;
use crate::task::{RunQueue, TaskState, WaitReason, RUN_QUEUE};
use crate::vfs::procfs;
use crate::wait::apply_wakeup_result;
use rusnux_arch::usermode;
use rusnux_arch::{exceptions::TrapFrame, irq, processor, timer};
use rusnux_linux_compat::errno::Errno;
use rusnux_mm::memory::Space;

fn on_process_exit(rt: &mut KernelSyscallRuntime, status: i32) {
    rt.exit_status = Some(status);
    exit_devices(rt.pid as i32);
    let _ = rt.pid;
    itimer::clear_itimers_on_exit(rt.pid);
}

fn release_exiting_resources(rt: &mut KernelSyscallRuntime, exiting_pid: u64) {
    rt.close_process_fds();
    exit_devices(exiting_pid as i32);
    rt.clear_itimers_on_exit(exiting_pid);
    procfs::remove_process(exiting_pid);
}

pub(super) fn sys_wait4(
    rt: &mut KernelSyscallRuntime,
    pid: i32,
    wstatus: usize,
    _options: i32,
    _rusage: usize,
) -> Result<usize, Errno> {
    let i = rt
        .zombies
        .iter()
        .position(|(p, _)| pid == -1 || pid == 0 || u64::try_from(pid) == Ok(*p))
        .ok_or(Errno::ECHILD)?;
    let (child, status) = rt.zombies[i];
    if wstatus != 0 {
        uaccess::write_user_val(wstatus, status)?;
    }
    rt.zombies.remove(i);
    Ok(child as usize)
}

pub(super) fn sys_exit(rt: &mut KernelSyscallRuntime, status: i32) -> usize {
    on_process_exit(rt, status);
    if rt.unwind_on_exit && usermode::is_user_mode_active() {
        // SAFETY: `is_user_mode_active()` is true, indicating an active
        // `enter_user_mode` frame on this CPU to unwind back into kernel mode.
        unsafe { usermode::exit_user_mode(status) };
    }
    0
}

pub(super) fn sys_exit_group(rt: &mut KernelSyscallRuntime, status: i32) -> usize {
    on_process_exit(rt, status);
    if rt.unwind_on_exit && usermode::is_user_mode_active() {
        // SAFETY: `is_user_mode_active()` is true, indicating an active
        // `enter_user_mode` frame on this CPU to unwind back into kernel mode.
        unsafe { usermode::exit_user_mode(status) };
    }
    0
}

const SIGCHLD: u32 = 17;

impl KernelSyscallRuntime {
    /// Handles `wait4(pid, wstatus, options, rusage)` for a completed child.
    pub fn copy_out_wait_status(
        &mut self,
        pid: i32,
        wstatus: usize,
        options: i32,
        rusage: usize,
    ) -> Result<usize, Errno> {
        const WNOHANG: i32 = 1;
        const RUSAGE_SIZE: usize = 144;
        if self.zombies.is_empty() {
            return Err(Errno::ECHILD);
        }
        let idx = self
            .zombies
            .iter()
            .position(|(p, _)| pid <= 0 || u64::try_from(pid) == Ok(*p));
        let Some(i) = idx else {
            return if (options & WNOHANG) != 0 {
                Ok(0)
            } else {
                Err(Errno::ECHILD)
            };
        };
        let (child, status) = self.zombies[i];
        if wstatus != 0 {
            uaccess::write_user_val(wstatus, status)?;
        }
        if rusage != 0 {
            let zeros = [0u8; RUSAGE_SIZE];
            uaccess::copy_to_user(rusage, &zeros)?;
        }
        self.zombies.remove(i);
        Ok(child as usize)
    }

    /// Returns `true` if `pid` matches a zombie awaiting reaping.
    pub fn has_zombie(&self, pid: u64) -> bool {
        self.zombies.iter().any(|(p, _)| *p == pid)
    }
}

impl RunQueue {
    fn has_live_child(&self, ppid: u64, target_pid: i32) -> bool {
        self.tasks.iter().any(|t| {
            t.ppid == ppid
                && t.state != TaskState::Zombie
                && (target_pid <= 0 || u64::try_from(target_pid) == Ok(t.pid))
        })
    }

    pub(crate) fn wait4(
        &self,
        rt: &mut KernelSyscallRuntime,
        args: [usize; 6],
        wait_child_block: &mut Option<i32>,
    ) -> isize {
        const WNOHANG: i32 = 1;
        let target_pid = (args[0] as u32).cast_signed();
        let options = (args[2] as u32).cast_signed();
        match rt.copy_out_wait_status(target_pid, args[1], options, args[3]) {
            Ok(v) => isize::try_from(v).unwrap_or(Errno::EOVERFLOW.as_isize()),
            Err(Errno::ECHILD) if self.has_live_child(rt.pid, target_pid) => {
                if (options & WNOHANG) != 0 {
                    0
                } else {
                    *wait_child_block = Some(target_pid);
                    0
                }
            }
            Err(e) => e.as_isize(),
        }
    }

    fn notify_exit_dependents(
        &mut self,
        exiting_pid: u64,
        exiting_ppid: u64,
        doomed: &[u64],
        vfork_parent_pid: Option<u64>,
        wait_status: i32,
    ) -> Option<usize> {
        for task in self.tasks.iter_mut().filter(|t| doomed.contains(&t.pid)) {
            task.pending_kill = true;
            if !task.vfork_waiting && matches!(task.state, TaskState::Blocked | TaskState::Sleeping)
            {
                task.woke_by_signal = true;
                task.state = TaskState::Ready;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(task.sched_id);
            }
        }

        // If this was a vfork child that exited before execve, return the shared Space to its parent.
        let mut vfork_parent_idx: Option<usize> = None;
        if let Some(vparent_pid) = vfork_parent_pid {
            if let Some(pidx) = self.tasks.iter().position(|t| t.pid == vparent_pid) {
                let parent = &mut self.tasks[pidx];
                parent.vfork_waiting = false;
                parent.state = TaskState::Ready;
                parent.wait_reason = WaitReason::None;
                parent.wakeup_deadline_ns = None;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                vfork_parent_idx = Some(pidx);
            }
        }

        // Record zombie status on parent and wake it if waiting on WaitChild.
        if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == exiting_ppid) {
            if let Some(parent_rt) = parent.runtime.as_mut() {
                KernelSyscallRuntime::push_zombie_to(parent_rt, exiting_pid, wait_status);
                if crate::signal::catches_sigchld(parent_rt.sighand()) {
                    parent_rt.set_pending_signal(SIGCHLD);
                }
            }
            if !parent.vfork_waiting
                && matches!(parent.state, TaskState::Blocked | TaskState::Sleeping)
            {
                if let WaitReason::WaitChild { target_pid } = parent.wait_reason {
                    if target_pid <= 0 || u64::try_from(target_pid) == Ok(exiting_pid) {
                        parent.state = TaskState::Ready;
                        let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                    }
                }
            }
        }

        vfork_parent_idx
    }

    fn adjust_vfork_idx(vfork_parent_idx: &mut Option<usize>, removed_idx: usize) {
        if let Some(vp) = vfork_parent_idx.as_mut() {
            if removed_idx < *vp {
                *vp -= 1;
            }
        }
    }

    fn pick_next_after_exit(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        vfork_parent_idx: &mut Option<usize>,
        wait_status: i32,
        exiting_pid: u64,
    ) -> Result<(usize, Option<Space>, ParentState), i32> {
        loop {
            let candidate = self.tasks.iter().enumerate().position(|(i, t)| {
                t.state == TaskState::Ready
                    && (t.memory.is_some() || *vfork_parent_idx == Some(i))
                    && CGROUPS.lock().runnable(t.pid, timer::uptime_ns())
            });
            if let Some(idx) = candidate {
                let Some(next_rt) = self.tasks[idx].runtime.take() else {
                    if *vfork_parent_idx == Some(idx) {
                        log_warn!(
                            "exit",
                            "vfork parent pid={} missing saved runtime; unwinding to EL1",
                            self.tasks[idx].pid
                        );
                        return Err(wait_status);
                    }
                    self.quarantine_task(rt, false, idx, "missing saved runtime state");
                    Self::adjust_vfork_idx(vfork_parent_idx, idx);
                    continue;
                };
                if *vfork_parent_idx == Some(idx) {
                    if let Err(err) = self.active_mem.activate() {
                        self.tasks[idx].runtime = Some(next_rt);
                        log_warn!(
                            "exit",
                            "TTBR0 activate failed for vfork parent pid={} (err={:?}); unwinding to EL1",
                            self.tasks[idx].pid,
                            err
                        );
                        return Err(wait_status);
                    }
                    return Ok((idx, None, next_rt));
                }
                let Some(next_mem) = self.tasks[idx].memory.take() else {
                    self.tasks[idx].runtime = Some(next_rt);
                    self.quarantine_task(rt, false, idx, "missing address space");
                    Self::adjust_vfork_idx(vfork_parent_idx, idx);
                    continue;
                };
                self.active_mem.sync_tables();
                if let Err(err) = next_mem.activate() {
                    let next_pid = self.tasks[idx].pid;
                    self.tasks[idx].memory = Some(next_mem);
                    self.tasks[idx].runtime = Some(next_rt);
                    self.quarantine_task(rt, false, idx, "failed to activate address space");
                    Self::adjust_vfork_idx(vfork_parent_idx, idx);
                    log_warn!(
                        "exit",
                        "TTBR0 activate failed for pid={} (err={:?})",
                        next_pid,
                        err
                    );
                    continue;
                }
                return Ok((idx, Some(next_mem), next_rt));
            }
            if !self.tasks.iter().any(|t| t.state != TaskState::Zombie) {
                log_warn!(
                    "exit",
                    "no non-zombie task remains after pid={} exit; unwinding to EL1",
                    exiting_pid
                );
                return Err(wait_status);
            }
            self.pump_wakeups_inner(rt, timer::uptime_ns(), None);
            if self.tasks.iter().enumerate().any(|(i, t)| {
                t.state == TaskState::Ready
                    && (t.memory.is_some() || *vfork_parent_idx == Some(i))
                    && CGROUPS.lock().runnable(t.pid, timer::uptime_ns())
            }) {
                continue;
            }
            irq::idle_us(self.idle_us(timer::uptime_ns()));
        }
    }

    /// Terminates the active task. Returns `Some(exit_code)` only when PID 1 itself exits.
    pub(crate) fn finish_current_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        wait_status: i32,
        root_exit_code: Option<i32>,
    ) -> Option<i32> {
        let cur = self.active_idx;
        let exiting_pid = rt.pid;
        let exiting_ppid = rt.ppid;

        if self.tasks.len() <= 1 || exiting_pid == 1 {
            let code = root_exit_code.unwrap_or((wait_status >> 8) & 0xff);
            release_exiting_resources(rt, exiting_pid);
            rt.exit_status = Some(code);
            return Some(code);
        }

        release_exiting_resources(rt, exiting_pid);
        crate::task::SCHEDULER.lock().exit_current(wait_status);

        let dead = self.tasks.remove(cur);
        CGROUPS.lock().exit(exiting_pid);
        nsproxy::NS_TABLES.lock().put_proxy(rt.ns);
        // The init of a pid namespace takes its whole namespace with it.
        let doomed = nsproxy::exit_process(exiting_pid);
        let mut vfork_parent_idx = self.notify_exit_dependents(
            exiting_pid,
            exiting_ppid,
            &doomed,
            dead.vfork_parent_pid,
            wait_status,
        );

        let (next_idx, next_mem_opt, next_rt) =
            match self.pick_next_after_exit(rt, &mut vfork_parent_idx, wait_status, exiting_pid) {
                Ok(next) => next,
                Err(code) => return Some(code),
            };

        if let Some(next_mem) = next_mem_opt {
            let old_active = core::mem::replace(&mut self.active_mem, next_mem);
            if let Some(vp_idx) = vfork_parent_idx {
                self.tasks[vp_idx].memory = Some(old_active);
            } else {
                self.spare.push(old_active);
            }
        }

        rt.restore_process_state(next_rt);
        rt.exit_status = None;
        // SAFETY: Restore the next task's saved TLS pointer.
        unsafe { processor::set_user_tls(self.tasks[next_idx].tls) };
        *frame = self.tasks[next_idx].frame;
        self.tasks[next_idx].state = TaskState::Running;
        self.active_idx = next_idx;
        let target_sid = self.tasks[next_idx].sched_id;
        for _ in 0..self.tasks.len().saturating_add(2) {
            match crate::task::SCHEDULER.lock().pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }
        if self.tasks[next_idx].wait_reason != WaitReason::None {
            apply_wakeup_result(rt, &mut self.tasks[next_idx], frame);
        }
        None
    }
}

/// Terminate a faulting child and resume a ready task if possible.
pub fn child_fault(frame: &mut TrapFrame) -> bool {
    let mut lock = RUNTIME.lock();
    if let (Some(rt), Some(runner)) = (lock.as_mut(), RUN_QUEUE.lock().as_mut()) {
        let faulting_pid = rt.pid;
        if runner.tasks.len() > 1 && faulting_pid != 1 {
            let _ = runner.finish_current_task(rt, frame, SIGSEGV, None);
            log_warn!("init", "child {} faulted", faulting_pid);
            return true;
        }
    }
    false
}
