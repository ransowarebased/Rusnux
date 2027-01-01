use super::{itimer, KernelSyscallRuntime};
use crate::log_warn;
use crate::nsproxy;
use crate::runtime::{exit_devices, RUNTIME};
use crate::signal::SIGSEGV;
use crate::task::{
    self, CpuYieldAction, RunQueue, TaskState, WaitReason, RUN_QUEUE,
};
use crate::vfs::procfs;
use rusnux_arch::usermode;
use rusnux_arch::{exceptions::TrapFrame, irq, smp, timer};
use rusnux_cgroup::CGROUPS;
use rusnux_linux::uaccess;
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
        mut dead_mem: Option<Space>,
        wait_status: i32,
    ) -> u64 {
        let mut ipi_mask = 0u64;
        for task in self.tasks.iter_mut().filter(|t| doomed.contains(&t.pid)) {
            task.pending_kill = true;
            if let Some(other_cpu) = task.running_on {
                ipi_mask |= 1u64 << other_cpu;
            } else if !task.vfork_waiting
                && matches!(task.state, TaskState::Blocked | TaskState::Sleeping)
            {
                task.woke_by_signal = true;
                task.state = TaskState::Ready;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(task.sched_id);
                ipi_mask |= task.cpu_mask;
            }
        }

        // If this was a vfork child that exited before execve, return the shared Space to its parent.
        if let Some(vparent_pid) = vfork_parent_pid {
            if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == vparent_pid) {
                if parent.memory.is_none() {
                    parent.memory = dead_mem.take();
                }
                parent.vfork_waiting = false;
                parent.state = TaskState::Ready;
                parent.wait_reason = WaitReason::None;
                parent.wakeup_deadline_ns = None;
                let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                ipi_mask |= parent.cpu_mask;
            }
        }
        if let Some(mem) = dead_mem {
            self.spare.push(mem);
        }

        // Record zombie status on parent and wake it if waiting on WaitChild.
        if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == exiting_ppid) {
            if let Some(parent_rt) = parent.runtime.as_mut() {
                KernelSyscallRuntime::push_zombie_to(parent_rt, exiting_pid, wait_status);
                if crate::signal::catches_sigchld(parent_rt.sighand()) {
                    parent_rt.set_pending_signal(SIGCHLD);
                    if let Some(other_cpu) = parent.running_on {
                        ipi_mask |= 1u64 << other_cpu;
                    }
                }
            }
            if !parent.vfork_waiting
                && matches!(parent.state, TaskState::Blocked | TaskState::Sleeping)
            {
                if let WaitReason::WaitChild { target_pid } = parent.wait_reason {
                    if target_pid <= 0 || u64::try_from(target_pid) == Ok(exiting_pid) {
                        parent.state = TaskState::Ready;
                        let _ = crate::task::SCHEDULER.lock().wake_by_id(parent.sched_id);
                        ipi_mask |= parent.cpu_mask;
                    }
                }
            }
        } else {
            nsproxy::reap_process(exiting_pid);
        }

        ipi_mask
    }

    /// Terminates the task currently running on `cpu`.
    ///
    /// Never holds locks across idle waits: if no peer task is immediately ready
    /// on `cpu`, returns [`CpuYieldAction::NoReadyTask`] so the caller drops locks
    /// before idling (CPU 0) or unwinding to `secondary_sched_loop` (secondary CPUs).
    pub(crate) fn finish_current_task_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        wait_status: i32,
        root_exit_code: Option<i32>,
    ) -> (CpuYieldAction, u64) {
        let Some(cur) = self.cpu_active[cpu] else {
            return (CpuYieldAction::NoReadyTask { wait_us: 200 }, 0);
        };
        let exiting_pid = rt.pid;
        let exiting_ppid = rt.ppid;

        if self.tasks.len() <= 1 || exiting_pid == 1 {
            let code = root_exit_code.unwrap_or((wait_status >> 8) & 0xff);
            release_exiting_resources(rt, exiting_pid);
            rt.exit_status = Some(code);
            self.init_exit_code = Some(code);
            self.shutting_down = true;
            self.cpu_active[cpu] = None;
            self.tasks[cur].running_on = None;
            smp::set_current_task_id(0);
            task::mark_run_queue_inactive();
            return (CpuYieldAction::ExitInit(code), 0);
        }

        release_exiting_resources(rt, exiting_pid);
        let dead_sid = self.tasks[cur].sched_id;
        crate::task::SCHEDULER.lock().fail_task(dead_sid, wait_status);

        // Switch off the exiting task's page table BEFORE pooling or returning its Space.
        let _ = rusnux_mm::memory::switch_to_kernel_root();
        let dead = self.remove_task_adjust_indices(cur);
        smp::set_current_task_id(0);
        CGROUPS.lock().exit(exiting_pid);
        nsproxy::NS_TABLES.lock().put_proxy(rt.ns);
        // The init of a pid namespace takes its whole namespace with it.
        let doomed = nsproxy::exit_process(exiting_pid);
        let mut ipi_mask = self.notify_exit_dependents(
            exiting_pid,
            exiting_ppid,
            &doomed,
            dead.vfork_parent_pid,
            dead.memory,
            wait_status,
        );

        let now = timer::uptime_ns();
        ipi_mask |= self.pump_wakeups_inner(rt, now, self.rt_owner);
        if self.pick_and_attach_on_cpu(rt, frame, cpu) {
            rt.exit_status = None;
            return (CpuYieldAction::Continue, ipi_mask);
        }
        if !self.tasks.iter().any(|t| t.state != TaskState::Zombie) {
            log_warn!(
                "exit",
                "no non-zombie task remains after pid={} exit; unwinding to EL1",
                exiting_pid
            );
            self.init_exit_code = Some(wait_status);
            self.shutting_down = true;
            task::mark_run_queue_inactive();
            return (CpuYieldAction::ExitInit(wait_status), ipi_mask);
        }
        (
            CpuYieldAction::NoReadyTask {
                wait_us: self.idle_us(now),
            },
            ipi_mask,
        )
    }
}

/// Terminate a faulting child and resume a ready task if possible.
pub fn child_fault(frame: &mut TrapFrame) -> bool {
    let cpu = task::current_cpu_slot();
    let outcome = {
        let mut lock = RUNTIME.lock();
        let mut rq_lock = RUN_QUEUE.lock();
        let (Some(rt), Some(runner)) = (lock.as_mut(), rq_lock.as_mut()) else {
            return false;
        };
        let Some(cur) = runner.cpu_active[cpu] else {
            return false;
        };
        if !runner.ensure_rt_for_task(rt, cur) {
            return false;
        }
        let faulting_pid = rt.pid;
        if runner.tasks.len() <= 1 || faulting_pid == 1 {
            return false;
        }
        let (action, ipi_mask) =
            runner.finish_current_task_on_cpu(rt, frame, cpu, SIGSEGV, None);
        log_warn!("init", "child {} faulted", faulting_pid);
        (action, ipi_mask)
    };

    let (action, ipi_mask) = outcome;
    match action {
        CpuYieldAction::Continue => {
            if ipi_mask != 0 {
                task::notify_resched_mask(ipi_mask, cpu);
            }
            true
        }
        CpuYieldAction::ExitInit(code) => {
            task::notify_stop_others(cpu);
            if cpu != 0 {
                irq::stop_timer();
                let _ = rusnux_mm::memory::switch_to_kernel_root();
                // SAFETY: All kernel locks are released; unwinds secondary CPU to scheduler loop.
                unsafe { usermode::exit_user_mode(0) };
            }
            // SAFETY: All kernel locks are released; unwinds boot CPU out of userspace.
            unsafe { usermode::exit_user_mode(code) };
        }
        CpuYieldAction::NoReadyTask { wait_us } => {
            if cpu != 0 {
                if ipi_mask != 0 {
                    task::notify_resched_mask(ipi_mask, cpu);
                }
                irq::stop_timer();
                let _ = rusnux_mm::memory::switch_to_kernel_root();
                // SAFETY: All kernel locks are released; unwinds secondary CPU to scheduler loop.
                unsafe { usermode::exit_user_mode(0) };
            }
            if let Some(code) = task::idle_cpu0_until_ready(frame, wait_us, ipi_mask) {
                // SAFETY: All kernel locks are released and PID 1 terminated.
                unsafe { usermode::exit_user_mode(code) };
            }
            true
        }
    }
}
