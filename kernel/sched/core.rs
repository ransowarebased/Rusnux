//! Task representation, POSIX credentials, and round-robin scheduler.

use crate::itimer;
use crate::runtime::{exit_devices, KernelSyscallRuntime, ParentState, RUNTIME};
use crate::vfs::procfs;
use crate::wait::apply_wakeup_result;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rusnux_arch::{
    barrier,
    exceptions::{SyscallRestart, TrapFrame},
    irq, irqflags, processor, smp, timer, usermode, IrqSafeSpinLock, SpinLock, TaskContext,
};
use rusnux_cgroup::CGROUPS;
use rusnux_linux_compat::errno::Errno;
use rusnux_mm::memory::{Space, UserLayout};

use crate::global::Global;
use crate::log_error;
use crate::mm::vmm::AddressSpace;
use crate::nsproxy;
pub use crate::runtime::{Creds, Task, TaskId, TaskState};

pub use rusnux_linux::sched::{WaitReason, WaitRequest};

/// Per-CPU sleep request recorded by a syscall until it returns to the run queue.
static PENDING_BLOCK: [IrqSafeSpinLock<Option<WaitRequest>>; smp::MAX_CPUS] =
    [const { IrqSafeSpinLock::new(None) }; smp::MAX_CPUS];

/// Lock-free indicator that an init `RunQueue` is currently live and accepting work.
static RUN_QUEUE_ACTIVE: AtomicBool = AtomicBool::new(false);
/// Monotonic counter bumped whenever any task becomes runnable or shutdown starts.
static RESCHED_SEQ: AtomicU64 = AtomicU64::new(0);
/// Per-CPU flag set while a secondary CPU is inside `usermode::enter_user_frame`.
static SECONDARY_ACTIVE_USER: [AtomicBool; smp::MAX_CPUS] =
    [const { AtomicBool::new(false) }; smp::MAX_CPUS];

/// Returns the calling logical CPU index clamped to `0..MAX_CPUS`.
#[inline]
pub(crate) fn current_cpu_slot() -> usize {
    let cpu = smp::cpu_id();
    if cpu < smp::MAX_CPUS {
        cpu
    } else {
        0
    }
}

/// Returns the online CPU bitmask (falling back to CPU 0 when `online_cpu_mask()` is 0).
#[inline]
pub(crate) fn effective_online_mask() -> u64 {
    let mask = smp::online_cpu_mask();
    if mask == 0 {
        1
    } else {
        mask
    }
}

/// Returns the bitmask of online CPUs participating in the userspace scheduler
/// (excluding any secondary CPU reserved for uncached watchdog/button supervision).
pub(crate) fn sched_online_mask() -> u64 {
    let mut mask = effective_online_mask();
    for cpu in 1..smp::MAX_CPUS {
        if crate::watchdog::is_reserved_cpu(cpu) {
            mask &= !(1u64 << cpu);
        }
    }
    if mask == 0 {
        1
    } else {
        mask
    }
}

/// Marks the run queue inactive for lock-free secondary idle checks.
#[inline]
pub(crate) fn mark_run_queue_inactive() {
    RUN_QUEUE_ACTIVE.store(false, Ordering::Release);
}

/// Wakes all other online scheduler CPUs with `IPI_RESCHEDULE`.
pub(crate) fn notify_resched_all() {
    RESCHED_SEQ.fetch_add(1, Ordering::Release);
    barrier::sev();
    if smp::online_cpu_count() > 1 {
        smp::broadcast_ipi_others(smp::IPI_RESCHEDULE);
    }
}

/// Sends `IPI_RESCHEDULE` to online scheduler CPUs matching `mask` (excluding `exclude_cpu`).
pub(crate) fn notify_resched_mask(mask: u64, exclude_cpu: usize) {
    RESCHED_SEQ.fetch_add(1, Ordering::Release);
    barrier::sev();
    let targets = sched_online_mask() & mask & !(1u64 << exclude_cpu);
    for cpu in 0..smp::MAX_CPUS {
        if (targets & (1u64 << cpu)) != 0 {
            let _ = smp::send_ipi(cpu, smp::IPI_RESCHEDULE);
        }
    }
}

/// Notifies all other CPUs that PID 1 has terminated.
///
/// If a secondary CPU observed PID 1 exiting, CPU 0 receives `IPI_RESCHEDULE` so
/// it exits with `init_exit_code`, while all other secondary CPUs receive `IPI_STOP`.
pub(crate) fn notify_stop_others(sender_cpu: usize) {
    RESCHED_SEQ.fetch_add(1, Ordering::Release);
    barrier::sev();
    if smp::online_cpu_count() <= 1 {
        return;
    }
    if sender_cpu == 0 {
        smp::broadcast_ipi_others(smp::IPI_STOP);
        return;
    }
    let online = sched_online_mask();
    let _ = smp::send_ipi(0, smp::IPI_RESCHEDULE);
    for cpu in 1..smp::MAX_CPUS {
        if cpu != sender_cpu && (online & (1u64 << cpu)) != 0 {
            let _ = smp::send_ipi(cpu, smp::IPI_STOP);
        }
    }
}

/// Puts the current task to sleep when its system call returns.
pub fn request_block(req: WaitRequest) {
    *PENDING_BLOCK[current_cpu_slot()].lock() = Some(req);
}

/// Takes the request of [`request_block`], if there is one.
pub fn take_pending_block() -> Option<WaitRequest> {
    PENDING_BLOCK[current_cpu_slot()].lock().take()
}

/// Wakes up to `limit` tasks sleeping on `reason` and returns their number.
pub(crate) fn wake_up(reason: WaitReason, limit: usize) -> usize {
    let woken = SCHEDULER.lock().wake_up(reason, limit);
    if woken > 0 {
        notify_resched_all();
    }
    woken
}

/// Outcome of an operation that may detach or terminate the task running on a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CpuYieldAction {
    /// A task is attached and ready to resume on this CPU.
    Continue,
    /// PID 1 terminated with exit code `i32`.
    ExitInit(i32),
    /// This CPU has detached its task and found no ready replacement; caller must
    /// release all locks before idling (CPU 0) or unwinding (secondary CPUs).
    NoReadyTask { wait_us: u64 },
}

/// Whether an event `target` concerns a task sleeping on `waiter`.
fn wake_reason_matches(waiter: WaitReason, target: WaitReason) -> bool {
    match (waiter, target) {
        (
            WaitReason::Futex { key, bitset },
            WaitReason::Futex {
                key: woken,
                bitset: mask,
            },
        ) => key == woken && bitset & mask != 0,
        _ => waiter == target,
    }
}

impl Task {
    /// Constructs a new `Ready` task with root credentials and an empty user address space.
    pub fn new(
        id: TaskId,
        name: &str,
        entry_addr: usize,
        kernel_stack_top: usize,
        is_kernel_thread: bool,
    ) -> Self {
        let mut buf = [0u8; 32];
        let b = name.as_bytes();
        let n = b.len().min(buf.len());
        buf[..n].copy_from_slice(&b[..n]);
        Self {
            id,
            parent_id: 0,
            name: buf,
            name_len: n,
            state: TaskState::Ready,
            priority: 120,
            creds: Creds::root(),
            ctx: TaskContext::new(entry_addr, kernel_stack_top),
            vmm: AddressSpace::new(rusnux_arch::mmu::USER_VA_LIMIT as u64),
            ticks_used: 0,
            timeslice_left: DEFAULT_TIMESLICE_TICKS,
            exit_code: 0,
            kernel_stack_top,
            user_stack_top: 0,
            is_kernel_thread,
            wait_reason: WaitReason::None,
            wakeup_deadline_ns: None,
            need_resched: false,
        }
    }

    /// Returns the task name as a UTF-8 string slice (empty if invalid UTF-8).
    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("")
    }
}

/// Default preemptive timeslice in scheduler timer ticks.
pub const DEFAULT_TIMESLICE_TICKS: u32 = 10;

/// Simple round-robin scheduler ready for timer-tick preemption and
/// `rusnux_arch::context::switch_context`.
pub struct Scheduler {
    tasks: Vec<Task>,
    run_queue: VecDeque<TaskId>,
    current_id: Option<TaskId>,
    next_id: TaskId,
    default_slice: u32,
    need_resched: bool,
}

impl Scheduler {
    /// Creates an empty scheduler configured with [`DEFAULT_TIMESLICE_TICKS`].
    pub const fn new() -> Self {
        Self {
            tasks: Vec::new(),
            run_queue: VecDeque::new(),
            current_id: None,
            next_id: 1,
            default_slice: DEFAULT_TIMESLICE_TICKS,
            need_resched: false,
        }
    }

    /// Sets the default timeslice in timer ticks (clamped to a minimum of `1`).
    pub fn set_timeslice(&mut self, ticks: u32) {
        self.default_slice = ticks.max(1);
    }

    /// Allocates a task ID, registers the task, and enqueues it as `Ready`.
    pub fn spawn(&mut self, name: &str, entry_addr: usize, kernel_stack_top: usize) -> TaskId {
        let id = self.next_id;
        self.next_id += 1;
        let mut task = Task::new(id, name, entry_addr, kernel_stack_top, true);
        task.timeslice_left = self.default_slice;
        self.tasks.push(task);
        self.run_queue.push_back(id);
        id
    }

    /// Inserts a pre-built task and returns its assigned [`TaskId`].
    pub fn insert_task(&mut self, mut task: Task) -> TaskId {
        let id = self.next_id;
        self.next_id += 1;
        task.id = id;
        task.state = TaskState::Ready;
        task.timeslice_left = self.default_slice;
        self.tasks.push(task);
        self.run_queue.push_back(id);
        id
    }

    /// Returns the total number of registered tasks (including blocked/zombie tasks).
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Returns the number of task IDs currently queued in the run queue.
    pub fn ready_count(&self) -> usize {
        self.run_queue.len()
    }

    /// Returns `true` if a reschedule has been requested due to timeslice expiry, block, or exit.
    pub fn need_resched(&self) -> bool {
        self.need_resched
    }

    /// Returns the ID of the currently running task, if any.
    pub fn current_id(&self) -> Option<TaskId> {
        self.current_id
    }

    /// Looks up an immutable task descriptor by `id`.
    pub fn get(&self, id: TaskId) -> Option<&Task> {
        self.tasks.iter().find(|t| t.id == id)
    }

    /// Looks up a mutable task descriptor by `id`.
    pub fn get_mut(&mut self, id: TaskId) -> Option<&mut Task> {
        self.tasks.iter_mut().find(|t| t.id == id)
    }

    /// Returns an immutable reference to the currently running task.
    pub fn current(&self) -> Option<&Task> {
        let id = self.current_id?;
        self.get(id)
    }

    /// Returns a mutable reference to the currently running task.
    pub fn current_mut(&mut self) -> Option<&mut Task> {
        let id = self.current_id?;
        self.get_mut(id)
    }

    /// Accounts a timer tick to task `id` and returns `true` when its timeslice expires.
    pub fn on_timer_tick_for(&mut self, id: TaskId) -> bool {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            t.ticks_used = t.ticks_used.saturating_add(1);
            if t.timeslice_left > 0 {
                t.timeslice_left -= 1;
            }
            if t.timeslice_left == 0 {
                t.timeslice_left = self.default_slice;
                t.need_resched = true;
                if self.current_id == Some(id) {
                    self.need_resched = true;
                }
                return true;
            }
        }
        false
    }

    /// Accounts a timer tick to the current task and returns `true` when the
    /// timeslice has expired and a reschedule should occur.
    pub fn on_timer_tick(&mut self) -> bool {
        let Some(id) = self.current_id else {
            return false;
        };
        self.on_timer_tick_for(id)
    }

    /// Performs a round-robin pick, rotating the previously running task (if
    /// still `Running`) to the back of the queue.
    pub fn pick_next(&mut self) -> Option<TaskId> {
        let prev = self.current_id;
        if let Some(pid) = prev {
            if let Some(t) = self.tasks.iter_mut().find(|t| t.id == pid) {
                if t.state == TaskState::Running {
                    t.state = TaskState::Ready;
                    t.timeslice_left = self.default_slice;
                    t.need_resched = false;
                    self.run_queue.push_back(pid);
                }
            }
        }

        while let Some(next_id) = self.run_queue.pop_front() {
            if let Some(t) = self.tasks.iter_mut().find(|t| t.id == next_id) {
                if t.state == TaskState::Ready {
                    t.state = TaskState::Running;
                    t.timeslice_left = self.default_slice;
                    t.need_resched = false;
                    self.current_id = Some(next_id);
                    self.need_resched = false;
                    return Some(next_id);
                }
            }
        }

        self.current_id = None;
        self.need_resched = false;
        None
    }

    /// Marks the current task as `Blocked` until woken with [`Self::wake`].
    pub fn block_current(&mut self) {
        if let Some(t) = self.current_mut() {
            t.state = TaskState::Blocked;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            t.need_resched = true;
            self.need_resched = true;
        }
    }

    /// Marks task `id` as `Blocked` (or `Sleeping` for [`WaitReason::Sleep`]) with
    /// an explicit [`WaitReason`] and optional monotonic deadline.
    pub fn block_task_with(
        &mut self,
        id: TaskId,
        reason: WaitReason,
        deadline_ns: Option<u64>,
    ) -> bool {
        let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) else {
            return false;
        };
        if t.state == TaskState::Zombie {
            return false;
        }
        t.state = if matches!(reason, WaitReason::Sleep { .. }) {
            TaskState::Sleeping
        } else {
            TaskState::Blocked
        };
        t.wait_reason = reason;
        t.wakeup_deadline_ns = deadline_ns;
        t.need_resched = true;
        self.run_queue.retain(|&q| q != id);
        if self.current_id == Some(id) {
            self.need_resched = true;
        }
        true
    }

    /// Moves a `Blocked` or `Sleeping` task back to the run queue.
    pub fn wake(&mut self, id: TaskId) -> bool {
        self.wake_by_id(id)
    }

    /// Moves a `Blocked` or `Sleeping` task back to the run queue, clearing wait metadata.
    pub fn wake_by_id(&mut self, id: TaskId) -> bool {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                t.state = TaskState::Ready;
                t.wait_reason = WaitReason::None;
                t.wakeup_deadline_ns = None;
                if !self.run_queue.contains(&id) {
                    self.run_queue.push_back(id);
                }
                return true;
            }
        }
        false
    }

    /// Wakes every `Blocked` or `Sleeping` task matching `pred` and returns the count woken.
    pub fn wake_matching<F: FnMut(&Task) -> bool>(&mut self, mut pred: F) -> usize {
        let mut woken = 0usize;
        for t in &mut self.tasks {
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) && pred(t) {
                t.state = TaskState::Ready;
                t.wait_reason = WaitReason::None;
                t.wakeup_deadline_ns = None;
                if !self.run_queue.contains(&t.id) {
                    self.run_queue.push_back(t.id);
                }
                woken += 1;
            }
        }
        woken
    }

    /// Wakes up to `limit` tasks sleeping on `reason` and returns their number.
    pub fn wake_up(&mut self, reason: WaitReason, limit: usize) -> usize {
        let mut left = limit;
        self.wake_matching(|t| {
            let wake = left > 0 && wake_reason_matches(t.wait_reason, reason);
            left -= usize::from(wake);
            wake
        })
    }

    /// Clears and returns task `id`'s `need_resched` flag.
    pub fn take_need_resched(&mut self, id: TaskId) -> bool {
        let was_set = if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            core::mem::replace(&mut t.need_resched, false)
        } else {
            false
        };
        if self.current_id == Some(id) {
            let global = core::mem::replace(&mut self.need_resched, false);
            return was_set || global;
        }
        was_set
    }

    /// Returns the number of tasks currently in `Ready` or `Running` state.
    pub fn running_count(&self) -> usize {
        self.tasks
            .iter()
            .filter(|t| matches!(t.state, TaskState::Ready | TaskState::Running))
            .count()
    }

    /// Marks the current task as `Zombie` with `exit_code`.
    pub fn exit_current(&mut self, exit_code: i32) {
        if let Some(t) = self.current_mut() {
            t.exit_code = exit_code;
            t.state = TaskState::Zombie;
            self.need_resched = true;
        }
    }

    /// Marks task `id` as `Zombie` with `exit_code` and removes it from the run queue.
    pub fn fail_task(&mut self, id: TaskId, exit_code: i32) {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            t.exit_code = exit_code;
            t.state = TaskState::Zombie;
            t.wait_reason = WaitReason::None;
            t.wakeup_deadline_ns = None;
            t.need_resched = false;
        }
        self.run_queue.retain(|&q| q != id);
        if self.current_id == Some(id) {
            self.current_id = None;
            self.need_resched = true;
        }
    }

    /// Selects the next task and returns raw `(old_ctx, new_ctx)` pointers
    /// suitable for [`rusnux_arch::context::switch_context`].
    /// Returns `None` if no switch is needed or possible.
    pub fn prepare_switch(&mut self) -> Option<(*mut TaskContext, *const TaskContext)> {
        let old_id = self.current_id;
        let new_id = self.pick_next()?;
        if old_id == Some(new_id) {
            return None;
        }
        let old_id = old_id?;
        let old_idx = self.tasks.iter().position(|t| t.id == old_id)?;
        let new_idx = self.tasks.iter().position(|t| t.id == new_id)?;
        let old_ptr = core::ptr::addr_of_mut!(self.tasks[old_idx].ctx);
        let new_ptr = core::ptr::addr_of!(self.tasks[new_idx].ctx);
        Some((old_ptr, new_ptr))
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

// Each userspace task owns its address space (`memory`) and saved trap frame.
// Multiple CPUs may concurrently execute distinct userspace tasks in EL0/Ring 3.
pub(crate) const MAX_TASKS: usize = 16;
pub(crate) const USER_TIMESLICE_TICKS: u32 = 2;

pub(crate) struct UserTask {
    pub(crate) pid: u64,
    pub(crate) ppid: u64,
    pub(crate) sched_id: u64,
    pub(crate) frame: TrapFrame,
    pub(crate) tls: u64,
    /// Private user address space. Kept `Some(Space)` even while running so each
    /// CPU tracks its own active root; `None` only for a `vfork` parent whose
    /// `Space` is temporarily lent to its child. Never taken/freed while `running_on.is_some()`.
    pub(crate) memory: Option<Space>,
    /// `None` only for the single task currently loaded in `KernelSyscallRuntime` (`rt_owner`).
    pub(crate) runtime: Option<ParentState>,
    /// Logical CPU currently executing this task, if any.
    pub(crate) running_on: Option<usize>,
    /// Allowed logical CPU bitmask (default `u64::MAX`).
    pub(crate) cpu_mask: u64,
    /// Parent PID awaiting this `vfork()` child's `execve`/`_exit`.
    pub(crate) vfork_parent_pid: Option<u64>,
    pub(crate) state: TaskState,
    pub(crate) wait_reason: WaitReason,
    pub(crate) wakeup_deadline_ns: Option<u64>,
    pub(crate) blocked_syscall: SyscallRestart,
    pub(crate) blocked_initial_ret: isize,
    pub(crate) pending_kill: bool,
    pub(crate) vfork_waiting: bool,
    pub(crate) woke_by_timeout: bool,
    pub(crate) woke_by_signal: bool,
}

pub(crate) struct RunQueue {
    pub(crate) layout: UserLayout,
    pub(crate) tasks: Vec<UserTask>,
    /// Index into `tasks` currently running on each logical CPU.
    pub(crate) cpu_active: [Option<usize>; smp::MAX_CPUS],
    /// Index into `tasks` whose `ParentState` is currently loaded in `RUNTIME`.
    pub(crate) rt_owner: Option<usize>,
    pub(crate) spare: Vec<Space>,
    pub(crate) trace: bool,
    pub(crate) preempt_enabled: bool,
    pub(crate) shutting_down: bool,
    pub(crate) init_exit_code: Option<i32>,
    /// Uptime up to which CPU time has been charged to cgroups.
    pub(crate) charged_until_ns: u64,
}

/// Global scheduler tracking task descriptors and run queue state.
pub(crate) static SCHEDULER: Global<Scheduler> = Global::new(Scheduler::new);

pub(crate) static RUN_QUEUE: SpinLock<Option<RunQueue>> = SpinLock::new(None);

impl UserTask {
    pub(crate) fn new(
        pid: u64,
        ppid: u64,
        sched_id: u64,
        frame: TrapFrame,
        tls: u64,
        state: TaskState,
    ) -> Self {
        Self {
            pid,
            ppid,
            sched_id,
            frame,
            tls,
            memory: None,
            runtime: None,
            running_on: None,
            cpu_mask: u64::MAX,
            vfork_parent_pid: None,
            state,
            wait_reason: WaitReason::None,
            wakeup_deadline_ns: None,
            blocked_syscall: SyscallRestart::default(),
            blocked_initial_ret: 0,
            pending_kill: false,
            vfork_waiting: false,
            woke_by_timeout: false,
            woke_by_signal: false,
        }
    }
}

/// Initial process image with its address space active, before enabling timer IRQs.
pub struct InitImage {
    pub(crate) layout: UserLayout,
    pub(crate) memory: Space,
    pub(crate) sched_id: TaskId,
    pub(crate) entry: u64,
    pub(crate) stack_top: u64,
}

impl InitImage {
    /// Publish PID 1 and return the initial userspace program counter and stack pointer.
    pub fn start(self, trace: bool, preempt_enabled: bool) -> (u64, u64) {
        let cpu = current_cpu_slot();
        let mut init_task = UserTask::new(
            1,
            0,
            self.sched_id,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        init_task.memory = Some(self.memory);
        init_task.running_on = Some(cpu);
        let mut tasks = Vec::with_capacity(MAX_TASKS);
        tasks.push(init_task);
        let mut cpu_active = [None; smp::MAX_CPUS];
        cpu_active[cpu] = Some(0);
        *RUN_QUEUE.lock() = Some(RunQueue {
            layout: self.layout,
            tasks,
            cpu_active,
            rt_owner: Some(0),
            spare: Vec::new(),
            trace,
            preempt_enabled,
            shutting_down: false,
            init_exit_code: None,
            charged_until_ns: timer::uptime_ns(),
        });
        smp::set_current_task_id(1);
        RUN_QUEUE_ACTIVE.store(true, Ordering::Release);
        CGROUPS.lock().fork(0, 1);
        nsproxy::register_process(1, nsproxy::NsProxy::INIT);
        notify_resched_all();

        (self.entry, self.stack_top)
    }
}

/// Signals all secondary scheduler CPUs to leave userspace and waits until
/// every non-calling CPU has detached from `RUN_QUEUE` and switched back to
/// `KERNEL_ROOT_PT_PA`.
pub fn stop_secondary_sched() {
    RUN_QUEUE_ACTIVE.store(false, Ordering::Release);
    if let Some(rq) = RUN_QUEUE.lock().as_mut() {
        rq.shutting_down = true;
    }
    RESCHED_SEQ.fetch_add(1, Ordering::Release);
    barrier::sev();
    if smp::online_cpu_count() > 1 {
        smp::broadcast_ipi_others(smp::IPI_STOP);
    }
    let self_cpu = current_cpu_slot();
    for spin in 0..2_000_000usize {
        let any_in_user = (0..smp::MAX_CPUS)
            .any(|c| c != self_cpu && SECONDARY_ACTIVE_USER[c].load(Ordering::Acquire));
        let any_active_slot = RUN_QUEUE.lock().as_ref().is_some_and(|rq| {
            (0..smp::MAX_CPUS).any(|c| c != self_cpu && rq.cpu_active[c].is_some())
        });
        if !any_in_user && !any_active_slot {
            break;
        }
        if spin != 0 && (spin & 0xfff) == 0 && smp::online_cpu_count() > 1 {
            smp::broadcast_ipi_others(smp::IPI_STOP);
        }
        barrier::cpu_relax();
    }
}

/// Drop the run queue once PID 1 has returned to the kernel.
pub fn end_init() {
    stop_secondary_sched();
    procfs::remove_process(1);
    *RUN_QUEUE.lock() = None;
    smp::set_current_task_id(0);
}

/// Tear down PID 1 and all remaining run-queue tasks after switching back to
/// `safe_root_pa`, recycling every inactive user arena for subsequent
/// [`crate::prepare_init`] runs.
///
/// # Safety
/// `safe_root_pa` must be a valid, active-kernel-mapping page-table root that
/// remains mapped when switching off the exiting task's address space.
pub unsafe fn end_init_with_root(safe_root_pa: usize) {
    stop_secondary_sched();

    // SAFETY: Caller guarantees `safe_root_pa` maps the running kernel.
    unsafe { usermode::set_user_ttbr0(safe_root_pa as u64, 0) };
    rusnux_mm::memory::set_current_root_pt(safe_root_pa);
    smp::set_current_task_id(0);

    let mut rt_guard = RUNTIME.lock();
    let rq = RUN_QUEUE.lock().take();
    if let Some(rq) = rq {
        let mut cgroups = CGROUPS.lock();
        for task in rq.tasks {
            procfs::remove_process(task.pid);
            cgroups.exit(task.pid);
            exit_devices(task.pid as i32);
            if task.pid != 1 {
                nsproxy::reap_process(task.pid);
            }
            if let Some(mem) = task.memory {
                mem.release_to_pmm();
            }
        }
        drop(cgroups);
        for spare in rq.spare {
            spare.release_to_pmm();
        }
    } else {
        procfs::remove_process(1);
    }

    if let Some(rt) = rt_guard.as_mut() {
        rt.close_process_fds();
        let fresh = KernelSyscallRuntime::new();
        rt.files = fresh.files;
        rt.fs = fresh.fs;
        rt.signal = fresh.signal;
        rt.sighand = fresh.sighand;
        rt.cred = fresh.cred;
        rt.seccomp = fresh.seccomp;
        rt.no_new_privs = false;
        rt.exit_status = None;
        rt.rseq_addr = 0;
        rt.rseq_sig = 0;
        rt.cpu_mask = u64::MAX;
        rt.current_user_sp = 0;
        rt.clear_child_tid = 0;
        rt.robust_list_head = 0;
        rt.robust_list_len = 0;
        rt.sig_mask = 0;
        rt.sig_pending = 0;
        rt.sig_suspend_saved = None;
        rt.poll_end_ns = None;
        rt.sig_altstack = crate::signal::NO_ALTSTACK;
        rt.zombies.clear();
        rt.pid = 1;
        rt.tid = 1;
        rt.ppid = 0;
    }

    let mut sched = SCHEDULER.lock();
    sched.tasks.clear();
    sched.run_queue.clear();
    sched.current_id = None;
    sched.next_id = 1;
    sched.need_resched = false;
}

fn wake_wait_child(parent: &mut UserTask, child_pid: u64) -> u64 {
    if parent.vfork_waiting || !matches!(parent.state, TaskState::Blocked | TaskState::Sleeping) {
        return 0;
    }
    if let WaitReason::WaitChild { target_pid } = parent.wait_reason {
        if target_pid <= 0 || u64::try_from(target_pid) == Ok(child_pid) {
            parent.state = TaskState::Ready;
            // Preserve wait_reason so apply_wakeup_result restarts wait4().
            let _ = SCHEDULER.lock().wake_by_id(parent.sched_id);
            return parent.cpu_mask;
        }
    }
    0
}

impl RunQueue {
    pub(crate) fn spare(&mut self) -> Result<Space, Errno> {
        self.spare
            .pop()
            .map_or_else(|| Space::allocate(&self.layout), Ok)
    }

    /// Removes `self.tasks[idx]` and adjusts all `cpu_active` slots and `rt_owner`.
    pub(crate) fn remove_task_adjust_indices(&mut self, idx: usize) -> UserTask {
        let removed = self.tasks.remove(idx);
        for slot in &mut self.cpu_active {
            if let Some(active) = slot {
                if *active == idx {
                    *slot = None;
                } else if *active > idx {
                    *active -= 1;
                }
            }
        }
        if let Some(owner) = &mut self.rt_owner {
            if *owner == idx {
                self.rt_owner = None;
            } else if *owner > idx {
                *owner -= 1;
            }
        }
        removed
    }

    /// Ensures `rt` holds the `ParentState` of `self.tasks[target_idx]`,
    /// swapping out the previous `rt_owner` if another task was loaded.
    pub(crate) fn ensure_rt_for_task(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        target_idx: usize,
    ) -> bool {
        if target_idx >= self.tasks.len() {
            return false;
        }
        if self.rt_owner == Some(target_idx) {
            return true;
        }
        let Some(mut target_state) = self.tasks[target_idx].runtime.take() else {
            return false;
        };
        if let Some(prev_idx) = self.rt_owner {
            rt.swap_process_state(&mut target_state);
            self.tasks[prev_idx].runtime = Some(target_state);
        } else {
            rt.restore_process_state(target_state);
        }
        self.rt_owner = Some(target_idx);
        true
    }

    /// Selects the next `Ready`, unattached task runnable on logical CPU `cpu`.
    pub(crate) fn pick_next_ready_idx_for_cpu(&self, cpu: usize) -> Option<usize> {
        let n = self.tasks.len();
        if n == 0 || cpu >= smp::MAX_CPUS {
            return None;
        }
        let cpu_bit = 1u64 << cpu;
        let start = self.cpu_active[cpu].map_or(0, |idx| (idx + 1) % n);
        for offset in 0..n {
            let idx = (start + offset) % n;
            let t = &self.tasks[idx];
            if t.state == TaskState::Ready
                && t.running_on.is_none()
                && t.memory.is_some()
                && (t.cpu_mask & cpu_bit) != 0
                && self.cgroup_runnable(idx)
            {
                return Some(idx);
            }
        }
        None
    }

    /// Returns the union of allowed CPU bits (excluding `exclude_cpu`) for any
    /// `Ready`, unattached tasks waiting to be picked up by another CPU.
    pub(crate) fn nudge_idle_cpus_for_ready_tasks(&self, exclude_cpu: usize) -> u64 {
        let online = sched_online_mask();
        let mut mask = 0u64;
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.state == TaskState::Ready
                && t.running_on.is_none()
                && t.memory.is_some()
                && self.cgroup_runnable(idx)
            {
                mask |= t.cpu_mask & online;
            }
        }
        mask & !(1u64 << exclude_cpu)
    }

    pub(crate) fn cgroup_runnable(&self, idx: usize) -> bool {
        CGROUPS
            .lock()
            .runnable(self.tasks[idx].pid, timer::uptime_ns())
    }

    /// Charges elapsed CPU time since the last update to `self.tasks[idx]`'s cgroups.
    pub(crate) fn charge_task(&mut self, idx: usize) {
        if idx >= self.tasks.len() {
            return;
        }
        let now = timer::uptime_ns();
        let delta = now.saturating_sub(self.charged_until_ns);
        self.charged_until_ns = now;
        CGROUPS.lock().charge(self.tasks[idx].pid, delta, now);
    }

    /// Detaches the task currently running on `cpu`, saving its frame, TLS, and
    /// page-table allocation count, and transitioning it to `next_state`.
    pub(crate) fn detach_current_on_cpu(
        &mut self,
        cpu: usize,
        frame: &TrapFrame,
        next_state: TaskState,
    ) -> Option<usize> {
        let cur = self.cpu_active[cpu].take()?;
        self.charge_task(cur);
        self.tasks[cur].frame = *frame;
        self.tasks[cur].tls = processor::get_user_tls();
        if let Some(mem) = self.tasks[cur].memory.as_mut() {
            mem.sync_tables();
        }
        self.tasks[cur].running_on = None;
        if self.tasks[cur].state == TaskState::Running {
            self.tasks[cur].state = next_state;
        }
        smp::set_current_task_id(0);
        Some(cur)
    }

    fn align_scheduler_to(&self, target_sid: TaskId) {
        let mut sched = SCHEDULER.lock();
        for _ in 0..self.tasks.len().saturating_add(2) {
            match sched.pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }
    }

    /// Commits attaching `self.tasks[next]` to `cpu` after its `Space` is active.
    pub(crate) fn commit_attach_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        next: usize,
    ) -> bool {
        if !self.ensure_rt_for_task(rt, next) {
            return false;
        }
        // SAFETY: Restore the incoming task's saved TLS pointer alongside its address space.
        unsafe { processor::set_user_tls(self.tasks[next].tls) };
        *frame = self.tasks[next].frame;
        self.tasks[next].state = TaskState::Running;
        self.tasks[next].running_on = Some(cpu);
        self.cpu_active[cpu] = Some(next);
        let pid = self.tasks[next].pid;
        smp::set_current_task_id(pid);
        procfs::set_caller(pid);
        rusnux_cgroup::set_caller(pid, rt.cred.euid);
        crate::rseq::rseq_update_cpu(rt, cpu);
        self.align_scheduler_to(self.tasks[next].sched_id);
        if self.tasks[next].wait_reason != WaitReason::None {
            apply_wakeup_result(rt, &mut self.tasks[next], frame);
        }
        true
    }

    /// Activates `self.tasks[next]` on `cpu` (when `cpu_active[cpu]` is `None`).
    pub(crate) fn attach_task_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        next: usize,
    ) -> bool {
        if next >= self.tasks.len() || self.tasks[next].running_on.is_some() {
            return false;
        }
        if self.rt_owner != Some(next) && self.tasks[next].runtime.is_none() {
            self.quarantine_task(rt, next, "missing saved runtime state");
            return false;
        }
        let Some(mem) = self.tasks[next].memory.as_ref() else {
            self.quarantine_task(rt, next, "missing address space");
            return false;
        };
        if let Err(err) = mem.activate() {
            let pid = self.tasks[next].pid;
            self.quarantine_task(rt, next, "failed to activate address space");
            log_error!("sched", "TTBR0/CR3 activate failed for pid={} (err={:?})", pid, err);
            return false;
        }
        self.commit_attach_on_cpu(rt, frame, cpu, next)
    }

    /// Picks a ready runnable task for `cpu` (when `cpu_active[cpu]` is `None`) and attaches it.
    pub(crate) fn pick_and_attach_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
    ) -> bool {
        while let Some(next) = self.pick_next_ready_idx_for_cpu(cpu) {
            if self.attach_task_on_cpu(rt, frame, cpu, next) {
                return true;
            }
        }
        false
    }

    /// Switches `cpu` from its current running task to `self.tasks[next]`.
    pub(crate) fn switch_to_idx_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        next: usize,
    ) -> bool {
        let Some(prev) = self.cpu_active[cpu] else {
            return self.attach_task_on_cpu(rt, frame, cpu, next);
        };
        if next == prev {
            return true;
        }
        if next >= self.tasks.len() || self.tasks[next].running_on.is_some() {
            return false;
        }
        if self.rt_owner != Some(next) && self.tasks[next].runtime.is_none() {
            self.quarantine_task(rt, next, "missing saved runtime state");
            return false;
        }
        if self.tasks[next].memory.is_none() {
            self.quarantine_task(rt, next, "missing address space");
            return false;
        }

        // Sync outgoing page-table count and activate incoming Space BEFORE mutating `prev`.
        if let Some(prev_mem) = self.tasks[prev].memory.as_mut() {
            prev_mem.sync_tables();
        }
        if let Some(next_mem) = self.tasks[next].memory.as_ref() {
            if let Err(err) = next_mem.activate() {
                let next_pid = self.tasks[next].pid;
                let cur_pid = self.tasks[prev].pid;
                self.quarantine_task(rt, next, "failed to activate address space");
                log_error!(
                    "sched",
                    "TTBR0/CR3 activate failed for pid={} (err={:?}); staying on pid={}",
                    next_pid,
                    err,
                    cur_pid
                );
                return false;
            }
        }

        self.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        self.commit_attach_on_cpu(rt, frame, cpu, next)
    }

    pub(crate) fn switch_next_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
    ) -> bool {
        while let Some(next) = self.pick_next_ready_idx_for_cpu(cpu) {
            if self.switch_to_idx_on_cpu(rt, frame, cpu, next) {
                return true;
            }
        }
        false
    }

    /// Enforces cgroup freeze/quota on `cpu` WITHOUT holding locks across idle waits.
    pub(crate) fn check_cgroup_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
    ) -> (CpuYieldAction, u64) {
        let Some(cur) = self.cpu_active[cpu] else {
            return (CpuYieldAction::NoReadyTask { wait_us: 500 }, 0);
        };
        self.charge_task(cur);
        if self.cgroup_runnable(cur) {
            return (CpuYieldAction::Continue, 0);
        }
        let woken = self.pump_wakeups(rt, timer::uptime_ns());
        if self.switch_next_on_cpu(rt, frame, cpu) {
            return (CpuYieldAction::Continue, woken);
        }
        self.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        (CpuYieldAction::NoReadyTask { wait_us: 500 }, woken)
    }

    /// Blocks the task currently running on `cpu` and switches to a ready peer if
    /// available; otherwise detaches and returns [`CpuYieldAction::NoReadyTask`]
    /// so the caller drops locks before idling or unwinding.
    pub(crate) fn block_current_on_cpu(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        cpu: usize,
        req: WaitRequest,
        syscall: SyscallRestart,
        initial_ret: isize,
    ) -> (CpuYieldAction, u64) {
        let Some(cur) = self.cpu_active[cpu] else {
            return (CpuYieldAction::NoReadyTask { wait_us: 200 }, 0);
        };
        let cur_sid = self.tasks[cur].sched_id;
        let next_state = if matches!(req.reason, WaitReason::Sleep { .. }) {
            TaskState::Sleeping
        } else {
            TaskState::Blocked
        };
        self.tasks[cur].wait_reason = req.reason;
        self.tasks[cur].wakeup_deadline_ns = req.deadline_ns;
        self.tasks[cur].blocked_syscall = syscall;
        self.tasks[cur].blocked_initial_ret = initial_ret;
        self.tasks[cur].woke_by_timeout = false;
        self.tasks[cur].woke_by_signal = false;
        self.tasks[cur].state = next_state;
        let _ = SCHEDULER
            .lock()
            .block_task_with(cur_sid, req.reason, req.deadline_ns);
        self.detach_current_on_cpu(cpu, frame, next_state);

        let now = timer::uptime_ns();
        let mut ipi_mask = 0u64;
        if req.reason != WaitReason::Poll {
            ipi_mask |= self.pump_wakeups(rt, now);
        }
        if self.pick_and_attach_on_cpu(rt, frame, cpu) {
            return (CpuYieldAction::Continue, ipi_mask);
        }
        (
            CpuYieldAction::NoReadyTask {
                wait_us: self.idle_us(now),
            },
            ipi_mask,
        )
    }

    /// Reads the CPU affinity mask for `pid` (`0` = caller) from the run queue.
    pub(crate) fn sched_getaffinity_call(
        &self,
        rt: &KernelSyscallRuntime,
        pid: i32,
        len: usize,
        mask: usize,
    ) -> Result<usize, Errno> {
        let target_pid = if pid == 0 {
            rt.pid
        } else {
            u64::try_from(pid).map_err(|_| Errno::ESRCH)?
        };
        let task = self
            .tasks
            .iter()
            .find(|t| t.pid == target_pid)
            .ok_or(Errno::ESRCH)?;
        let online = sched_online_mask();
        let effective = online & task.cpu_mask;
        super::syscalls::write_affinity_mask(len, mask, if effective == 0 { online } else { effective })
    }

    /// Updates the CPU affinity mask for `pid` (`0` = caller).
    /// Returns `(must_migrate_calling_cpu, ipi_mask)`.
    pub(crate) fn sched_setaffinity_call(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        cpu: usize,
        pid: i32,
        len: usize,
        mask: usize,
    ) -> Result<(bool, u64), Errno> {
        let effective = super::syscalls::read_and_validate_affinity_mask(len, mask)?;
        let target_pid = if pid == 0 {
            rt.pid
        } else {
            u64::try_from(pid).map_err(|_| Errno::ESRCH)?
        };
        let idx = self
            .tasks
            .iter()
            .position(|t| t.pid == target_pid)
            .ok_or(Errno::ESRCH)?;
        self.tasks[idx].cpu_mask = effective;
        if self.rt_owner == Some(idx) {
            rt.cpu_mask = effective;
        } else if let Some(saved) = self.tasks[idx].runtime.as_mut() {
            saved.set_cpu_mask(effective);
        }
        let Some(running_cpu) = self.tasks[idx].running_on else {
            let ipi = if self.tasks[idx].state == TaskState::Ready {
                effective
            } else {
                0
            };
            return Ok((false, ipi));
        };
        if (effective & (1u64 << running_cpu)) != 0 {
            return Ok((false, 0));
        }
        if running_cpu == cpu {
            Ok((true, effective))
        } else {
            Ok((false, (1u64 << running_cpu) | effective))
        }
    }

    /// Tears down an unswitchable inactive task, reclaims its owned `Space` and
    /// `ParentState`, notifies its parent with `SIGKILL`, and removes the slot.
    pub(crate) fn quarantine_task(
        &mut self,
        fd_rt: &mut KernelSyscallRuntime,
        idx: usize,
        reason: &str,
    ) {
        const SIGKILL: i32 = 9;
        const SIGCHLD: u32 = 17;

        if idx >= self.tasks.len()
            || self.tasks[idx].running_on.is_some()
            || self.rt_owner == Some(idx)
        {
            log_error!(
                "sched",
                "refusing to quarantine invalid/active idx={} (len={}): {}",
                idx,
                self.tasks.len(),
                reason
            );
            return;
        }

        let dead = self.remove_task_adjust_indices(idx);
        let wait_status = SIGKILL;

        if let Some(mut saved) = dead.runtime {
            fd_rt.swap_process_state(&mut saved);
            let dead_ns = fd_rt.ns;
            fd_rt.close_process_fds();
            fd_rt.swap_process_state(&mut saved);
            nsproxy::NS_TABLES.lock().put_proxy(dead_ns);
        }

        exit_devices(dead.pid as i32);
        itimer::clear_itimers_on_exit(dead.pid);
        procfs::remove_process(dead.pid);
        SCHEDULER.lock().fail_task(dead.sched_id, wait_status);
        CGROUPS.lock().exit(dead.pid);

        // The init of a pid namespace takes its whole namespace with it.
        let doomed = nsproxy::exit_process(dead.pid);
        for task in self.tasks.iter_mut().filter(|t| doomed.contains(&t.pid)) {
            task.pending_kill = true;
            if !task.vfork_waiting
                && task.running_on.is_none()
                && matches!(task.state, TaskState::Blocked | TaskState::Sleeping)
            {
                task.woke_by_signal = true;
                task.state = TaskState::Ready;
                let _ = SCHEDULER.lock().wake_by_id(task.sched_id);
            }
        }

        // Return a shared vfork Space to its waiting parent, otherwise pool it.
        let mut dead_mem = dead.memory;
        if let Some(vparent_pid) = dead.vfork_parent_pid {
            if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == vparent_pid) {
                if parent.vfork_waiting {
                    if parent.memory.is_none() {
                        parent.memory = dead_mem.take();
                    }
                    parent.vfork_waiting = false;
                    parent.state = TaskState::Ready;
                    parent.wait_reason = WaitReason::None;
                    parent.wakeup_deadline_ns = None;
                    let _ = SCHEDULER.lock().wake_by_id(parent.sched_id);
                }
            }
        }
        if let Some(mem) = dead_mem {
            self.spare.push(mem);
        }

        // Record WIFSIGNALED(SIGKILL) status on parent and wake it if waiting in wait4.
        let mut parent_found = false;
        if let Some(owner) = self.rt_owner {
            if self.tasks[owner].pid == dead.ppid {
                parent_found = true;
                fd_rt.push_zombie(dead.pid, wait_status);
                if crate::signal::catches_sigchld(&fd_rt.sighand) {
                    fd_rt.add_sig_pending(SIGCHLD);
                }
                let _ = wake_wait_child(&mut self.tasks[owner], dead.pid);
            }
        }
        if !parent_found {
            if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == dead.ppid) {
                parent_found = true;
                if let Some(parent_rt) = parent.runtime.as_mut() {
                    KernelSyscallRuntime::push_zombie_to(parent_rt, dead.pid, wait_status);
                    if crate::signal::catches_sigchld(parent_rt.sighand()) {
                        parent_rt.set_pending_signal(SIGCHLD);
                    }
                }
                let _ = wake_wait_child(parent, dead.pid);
            }
        }
        if !parent_found {
            nsproxy::reap_process(dead.pid);
        }

        log_error!(
            "sched",
            "quarantined pid={} (sched_id={}, status={}): {}",
            dead.pid,
            dead.sched_id,
            wait_status,
            reason
        );
    }
}

/// Idles CPU 0 with ALL kernel locks released until a runnable task is attached
/// to CPU 0 (returns `None`) or PID 1 exits (returns `Some(exit_code)`).
pub(crate) fn idle_cpu0_until_ready(
    frame: &mut TrapFrame,
    mut wait_us: u64,
    mut ipi_mask: u64,
) -> Option<i32> {
    let _ = rusnux_mm::memory::switch_to_kernel_root();
    loop {
        if ipi_mask != 0 {
            notify_resched_mask(ipi_mask, 0);
        }
        irq::idle_us(wait_us);

        let step = {
            let mut rt_guard = RUNTIME.lock();
            let mut rq_guard = RUN_QUEUE.lock();
            let (Some(rt), Some(runner)) = (rt_guard.as_mut(), rq_guard.as_mut()) else {
                return Some(0);
            };
            if let Some(code) = runner.init_exit_code {
                return Some(code);
            }
            let now = timer::uptime_ns();
            let mut mask = runner.pump_wakeups(rt, now);
            if runner.pick_and_attach_on_cpu(rt, frame, 0) {
                let (sig_action, sig_ipi) = runner.maybe_deliver_signal_on_cpu(rt, frame, 0);
                mask |= sig_ipi;
                match sig_action {
                    CpuYieldAction::Continue => {
                        let (cg_action, cg_ipi) = runner.check_cgroup_on_cpu(rt, frame, 0);
                        mask |= cg_ipi;
                        (cg_action, mask)
                    }
                    other => (other, mask),
                }
            } else if !runner.tasks.iter().any(|t| t.state != TaskState::Zombie) {
                (CpuYieldAction::ExitInit(0), mask)
            } else {
                mask |= runner.nudge_idle_cpus_for_ready_tasks(0);
                (
                    CpuYieldAction::NoReadyTask {
                        wait_us: runner.idle_us(now),
                    },
                    mask,
                )
            }
        };

        match step {
            (CpuYieldAction::Continue, mask) => {
                if mask != 0 {
                    notify_resched_mask(mask, 0);
                }
                return None;
            }
            (CpuYieldAction::ExitInit(code), _) => {
                notify_stop_others(0);
                return Some(code);
            }
            (CpuYieldAction::NoReadyTask { wait_us: next_wait }, mask) => {
                let _ = rusnux_mm::memory::switch_to_kernel_root();
                wait_us = next_wait;
                ipi_mask = mask;
            }
        }
    }
}

fn try_dispatch_on_secondary(cpu: usize) -> (Option<TrapFrame>, u64, bool) {
    if !RUN_QUEUE_ACTIVE.load(Ordering::Acquire) || cpu == 0 || cpu >= smp::MAX_CPUS {
        return (None, 0, false);
    }
    let mut rt_guard = RUNTIME.lock();
    let mut rq_guard = RUN_QUEUE.lock();
    let (Some(rt), Some(runner)) = (rt_guard.as_mut(), rq_guard.as_mut()) else {
        return (None, 0, false);
    };
    if runner.shutting_down || runner.init_exit_code.is_some() {
        return (None, 0, false);
    }
    let mut ipi_mask = runner.pump_wakeups(rt, timer::uptime_ns());
    let mut frame = TrapFrame::empty_user();
    if !runner.pick_and_attach_on_cpu(rt, &mut frame, cpu) {
        return (None, ipi_mask, false);
    }
    let (sig_action, sig_ipi) = runner.maybe_deliver_signal_on_cpu(rt, &mut frame, cpu);
    ipi_mask |= sig_ipi;
    match sig_action {
        CpuYieldAction::Continue => {
            ipi_mask |= runner.nudge_idle_cpus_for_ready_tasks(cpu);
            // Publish active-user state BEFORE releasing `RUN_QUEUE` so `stop_secondary_sched`
            // cannot observe an empty slot while this CPU is entering `enter_user_frame`.
            SECONDARY_ACTIVE_USER[cpu].store(true, Ordering::Release);
            if runner.preempt_enabled {
                if let Some(ms) = crate::tick::interval_ms() {
                    let _ = irq::start_periodic(ms);
                }
            }
            (Some(frame), ipi_mask, false)
        }
        CpuYieldAction::ExitInit(_) => {
            detach_secondary_slot(runner, cpu);
            (None, ipi_mask, true)
        }
        CpuYieldAction::NoReadyTask { .. } => {
            detach_secondary_slot(runner, cpu);
            (None, ipi_mask, false)
        }
    }
}

fn detach_secondary_slot(runner: &mut RunQueue, cpu: usize) {
    if let Some(cur) = runner.cpu_active[cpu].take() {
        if cur < runner.tasks.len() && runner.tasks[cur].running_on == Some(cpu) {
            runner.tasks[cur].running_on = None;
            if runner.tasks[cur].state == TaskState::Running {
                runner.tasks[cur].state = TaskState::Ready;
            }
        }
    }
    let _ = rusnux_mm::memory::switch_to_kernel_root();
    smp::set_current_task_id(0);
}

fn cleanup_secondary_after_user(cpu: usize) {
    let _ = irqflags::disable_irq();
    irq::stop_timer();
    let _ = rusnux_mm::memory::switch_to_kernel_root();
    smp::set_current_task_id(0);
    if let Some(rq) = RUN_QUEUE.lock().as_mut() {
        if let Some(idx) = rq.cpu_active[cpu].take() {
            if idx < rq.tasks.len() && rq.tasks[idx].running_on == Some(cpu) {
                rq.tasks[idx].running_on = None;
                if rq.tasks[idx].state == TaskState::Running {
                    rq.tasks[idx].state = TaskState::Ready;
                }
            }
        }
    }
    SECONDARY_ACTIVE_USER[cpu].store(false, Ordering::Release);
}

fn secondary_idle_wait(last_seq: u64) {
    let _ = irqflags::disable_irq();
    if RESCHED_SEQ.load(Ordering::Acquire) != last_seq {
        return;
    }
    let wait_us = if RUN_QUEUE_ACTIVE.load(Ordering::Acquire) {
        200
    } else {
        500
    };
    // Both ARM64 and x86-64 `irq::idle_us` execute atomic IRQ-safe WFI/safe_halt
    // with bounded oneshot wakeup and restore masked IRQs on return.
    irq::idle_us(wait_us);
}

/// Secondary CPU scheduler loop entered by every online non-boot scheduler CPU.
///
/// Keeps local IRQs masked across `RUNTIME`/`RUN_QUEUE` lock acquisition and
/// into `usermode::enter_user_frame` (`eret`/`iretq` atomically unmasks IRQs
/// on user entry), and sleeps via `irq::idle_us` with zero lost-wakeup window.
pub fn secondary_sched_loop(cpu: usize) -> ! {
    let _ = irqflags::disable_irq();
    loop {
        let seq = RESCHED_SEQ.load(Ordering::Acquire);
        let (frame_opt, ipi_mask, stop_others) = try_dispatch_on_secondary(cpu);
        if stop_others {
            notify_stop_others(cpu);
        } else if ipi_mask != 0 {
            notify_resched_mask(ipi_mask, cpu);
        }
        if let Some(frame) = frame_opt {
            // SAFETY: IRQs stay masked until `eret`/`iretq` enters userspace;
            // `try_dispatch_on_secondary` published `SECONDARY_ACTIVE_USER[cpu]`,
            // activated the task's address space and TLS, armed the local timer,
            // and dropped all locks.
            let _ = unsafe { usermode::enter_user_frame(&frame) };
            cleanup_secondary_after_user(cpu);
            continue;
        }
        secondary_idle_wait(seq);
    }
}

enum TickOutcome {
    Continue(u64),
    ExitInit(i32),
    ParkSecondary(u64),
    IdleCpu0 { wait_us: u64, ipi_mask: u64 },
}

fn handle_timer_tick_locked(
    rt: &mut KernelSyscallRuntime,
    runner: &mut RunQueue,
    frame: &mut TrapFrame,
    cpu: usize,
) -> TickOutcome {
    if let Some(code) = runner.init_exit_code {
        let _ = runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        return if cpu == 0 {
            TickOutcome::ExitInit(code)
        } else {
            TickOutcome::ParkSecondary(0)
        };
    }
    if runner.shutting_down {
        let _ = runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
        return if cpu == 0 {
            TickOutcome::Continue(0)
        } else {
            TickOutcome::ParkSecondary(0)
        };
    }
    let Some(cur) = runner.cpu_active[cpu] else {
        return TickOutcome::Continue(0);
    };
    if !runner.ensure_rt_for_task(rt, cur) {
        return TickOutcome::Continue(0);
    }
    procfs::set_caller(rt.pid);
    rusnux_cgroup::set_caller(rt.pid, rt.cred.euid);

    let now = timer::uptime_ns();
    let mut ipi_mask = runner.pump_wakeups(rt, now);

    if !crate::rseq::rseq_preempt(rt, frame) {
        let (action, mask) = runner.finish_current_task_on_cpu(
            rt,
            frame,
            cpu,
            crate::signal::SIGSEGV,
            Some(128 + crate::signal::SIGSEGV),
        );
        return tick_action_to_outcome(action, cpu, ipi_mask | mask);
    }

    let allowed_here = (runner.tasks[cur].cpu_mask & (1u64 << cpu)) != 0;
    runner.charge_task(cur);
    let cgroup_ok = runner.cgroup_runnable(cur);
    let cur_sid = runner.tasks[cur].sched_id;
    let expired = SCHEDULER.lock().on_timer_tick_for(cur_sid);

    if !allowed_here || !cgroup_ok || expired {
        let displaced_mask = runner.tasks[cur].cpu_mask;
        if !runner.switch_next_on_cpu(rt, frame, cpu) && !allowed_here {
            runner.detach_current_on_cpu(cpu, frame, TaskState::Ready);
            ipi_mask |= displaced_mask;
            return if cpu != 0 {
                TickOutcome::ParkSecondary(ipi_mask)
            } else {
                TickOutcome::IdleCpu0 {
                    wait_us: 200,
                    ipi_mask,
                }
            };
        } else if !allowed_here {
            ipi_mask |= displaced_mask;
        }
    }

    let (sig_action, sig_ipi) = runner.maybe_deliver_signal_on_cpu(rt, frame, cpu);
    ipi_mask |= sig_ipi | runner.nudge_idle_cpus_for_ready_tasks(cpu);
    tick_action_to_outcome(sig_action, cpu, ipi_mask)
}

fn tick_action_to_outcome(action: CpuYieldAction, cpu: usize, ipi_mask: u64) -> TickOutcome {
    match action {
        CpuYieldAction::Continue => TickOutcome::Continue(ipi_mask),
        CpuYieldAction::ExitInit(code) => TickOutcome::ExitInit(code),
        CpuYieldAction::NoReadyTask { wait_us } => {
            if cpu != 0 {
                TickOutcome::ParkSecondary(ipi_mask)
            } else {
                TickOutcome::IdleCpu0 { wait_us, ipi_mask }
            }
        }
    }
}

/// Called on a timer tick or `IPI_RESCHEDULE` that interrupts userspace.
///
/// Uses `try_lock()` so an IRQ can never deadlock if a lock is contended.
pub fn on_timer_tick(frame: &mut TrapFrame) {
    let cpu = current_cpu_slot();
    let outcome = {
        let Some(mut rt_guard) = RUNTIME.try_lock() else {
            return;
        };
        let Some(mut runner_guard) = RUN_QUEUE.try_lock() else {
            return;
        };
        let (Some(rt), Some(runner)) = (rt_guard.as_mut(), runner_guard.as_mut()) else {
            return;
        };
        handle_timer_tick_locked(rt, runner, frame, cpu)
    };
    match outcome {
        TickOutcome::Continue(ipi_mask) => {
            if ipi_mask != 0 {
                notify_resched_mask(ipi_mask, cpu);
            }
        }
        TickOutcome::ExitInit(code) => {
            notify_stop_others(cpu);
            if cpu != 0 {
                irq::stop_timer();
                let _ = rusnux_mm::memory::switch_to_kernel_root();
                // SAFETY: All locks released; unwind secondary CPU to scheduler loop.
                unsafe { usermode::exit_user_mode(0) };
            }
            // SAFETY: Both runtime and runner locks were released above, and PID 1 terminated.
            unsafe { usermode::exit_user_mode(code) };
        }
        TickOutcome::ParkSecondary(ipi_mask) => {
            if ipi_mask != 0 {
                notify_resched_mask(ipi_mask, cpu);
            }
            irq::stop_timer();
            let _ = rusnux_mm::memory::switch_to_kernel_root();
            // SAFETY: All locks released; unwind secondary CPU back to `secondary_sched_loop`.
            unsafe { usermode::exit_user_mode(0) };
        }
        TickOutcome::IdleCpu0 { wait_us, ipi_mask } => {
            if let Some(code) = idle_cpu0_until_ready(frame, wait_us, ipi_mask) {
                // SAFETY: All locks released and PID 1 terminated.
                unsafe { usermode::exit_user_mode(code) };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

    const SIGKILL: i32 = 9;
    const SIGCHLD: u32 = 17;
    const SIGCHLD_BIT: u64 = 1u64 << (SIGCHLD - 1);
    const TEST_RAM_BASE: usize = 0x4000_0000;
    const TEST_RAM_LEN: usize = 0x8000_0000; // 2 GiB synthetic range (never dereferenced)

    static TEST_LOCK: IrqSafeSpinLock<()> = IrqSafeSpinLock::new(());
    static TEST_PMM_INIT: IrqSafeSpinLock<bool> = IrqSafeSpinLock::new(false);

    struct SpyFd {
        releases: Arc<AtomicUsize>,
        released_pid: Arc<AtomicU64>,
    }

    impl crate::fs::FileOperations<KernelSyscallRuntime> for SpyFd {
        fn getattr(
            &self,
            _file: &crate::fs::File<KernelSyscallRuntime>,
            _cx: &mut KernelSyscallRuntime,
            _request_mask: i32,
            _stat: &mut rusnux_linux_compat::types::Stat,
        ) -> Result<(), Errno> {
            Err(Errno::EBADF)
        }

        fn release(
            &self,
            _file: &crate::fs::File<KernelSyscallRuntime>,
            cx: &mut KernelSyscallRuntime,
            _put: &mut Vec<crate::runtime::FileRef>,
        ) {
            self.releases.fetch_add(1, Ordering::SeqCst);
            self.released_pid.store(cx.pid, Ordering::SeqCst);
        }
    }

    fn ensure_test_pmm() {
        let mut init = TEST_PMM_INIT.lock();
        if !*init {
            let ok = crate::mm::pmm::PMM
                .lock()
                .add_ram_region(TEST_RAM_BASE as u64, TEST_RAM_LEN as u64);
            assert!(ok, "failed to register synthetic test RAM region");
            *init = true;
        }
    }

    fn test_layout() -> UserLayout {
        UserLayout::new((TEST_RAM_BASE, TEST_RAM_LEN), Vec::new(), None, Vec::new())
    }

    fn alloc_space(layout: &UserLayout) -> Space {
        Space::allocate(layout).expect("allocate synthetic Space")
    }

    fn spawn_sched_task(name: &str) -> TaskId {
        SCHEDULER.lock().spawn(name, 0, 0)
    }

    fn install_sigchld_handler(rt: &mut KernelSyscallRuntime) {
        rt.sighand.lock().actions[(SIGCHLD - 1) as usize].sa_handler = 0x1000;
    }

    /// Forks a saved child `ParentState` off `parent_rt` while keeping `parent_rt`
    /// representing the parent process.
    fn fork_child_state(
        parent_rt: &mut KernelSyscallRuntime,
        flags: usize,
        spy: Option<(Arc<AtomicUsize>, Arc<AtomicU64>)>,
    ) -> (ParentState, u64) {
        // SAFETY: `src == dst == 0` with an empty `fallback_pool` never dereferences memory.
        let mut child_state = unsafe { parent_rt.fork_process_with_flags(0, 0, flags) };
        let child_pid = parent_rt.pid;
        let parent_pid = child_state.pid_value();
        if let Some((releases, released_pid)) = spy {
            let file = rusnux_linux::file::alloc_file(
                SpyFd {
                    releases,
                    released_pid,
                },
                None,
                0,
            );
            parent_rt.files.lock().fds[3] = Some(rusnux_linux::fdtable::FdEntry { file, fd_flags: 0 });
        }
        nsproxy::register_process(child_pid, parent_rt.ns);
        CGROUPS.lock().fork(parent_pid, child_pid);
        // Swap so `parent_rt` is the parent again and `child_state` holds the child.
        parent_rt.swap_process_state(&mut child_state);
        (child_state, child_pid)
    }

    fn make_run_queue(
        layout: UserLayout,
        mut tasks: Vec<UserTask>,
        active_idx: usize,
        active_mem: Space,
    ) -> RunQueue {
        tasks[active_idx].memory = Some(active_mem);
        tasks[active_idx].running_on = Some(0);
        let mut cpu_active = [None; smp::MAX_CPUS];
        cpu_active[0] = Some(active_idx);
        RunQueue {
            layout,
            tasks,
            cpu_active,
            rt_owner: Some(active_idx),
            spare: Vec::new(),
            trace: false,
            preempt_enabled: false,
            shutting_down: false,
            init_exit_code: None,
            charged_until_ns: 0,
        }
    }

    fn assert_sigkill_status(status: i32) {
        assert_eq!(status, SIGKILL);
        assert_eq!(status & 0x7f, SIGKILL); // WIFSIGNALED / WTERMSIG == SIGKILL
        assert_ne!(status & 0xff, 0x7f); // not WIFSTOPPED (-1 bug)
    }

    #[test]
    fn fail_task_records_signaled_status_and_clears_wait_state() {
        let _guard = TEST_LOCK.lock();
        let mut sched = Scheduler::new();
        let id = sched.spawn("victim", 0, 0);
        assert!(sched.block_task_with(id, WaitReason::Sleep { rmtp: 0 }, Some(1234)));
        sched.fail_task(id, SIGKILL);

        let task = sched.get(id).expect("task descriptor retained");
        assert_eq!(task.state, TaskState::Zombie);
        assert_sigkill_status(task.exit_code);
        assert_eq!(task.wait_reason, WaitReason::None);
        assert_eq!(task.wakeup_deadline_ns, None);
        assert!(!task.need_resched);
        assert_eq!(sched.ready_count(), 0);
    }

    #[test]
    fn wake_up_honours_key_bitset_and_limit() {
        let mut sched = Scheduler::new();
        let futex = |key, bitset| WaitReason::Futex { key, bitset };
        let ids = [futex(1, 1), futex(1, 2), futex(1, 2), futex(2, 2)].map(|reason| {
            let id = sched.spawn("waiter", 0, 0);
            assert!(sched.block_task_with(id, reason, None));
            id
        });
        assert_eq!(sched.wake_up(futex(1, 2), 1), 1);
        assert_eq!(sched.get(ids[1]).map(|t| t.state), Some(TaskState::Ready));
        assert_eq!(sched.wake_up(futex(1, u32::MAX), usize::MAX), 2);
        assert_eq!(sched.wake_up(futex(1, u32::MAX), usize::MAX), 0);
        assert_eq!(sched.get(ids[3]).map(|t| t.state), Some(TaskState::Blocked));
    }

    #[test]
    fn wake_wait_child_wakes_matching_waiter_and_preserves_reason() {
        let mut matching =
            UserTask::new(10, 1, 999, TrapFrame::empty_user(), 0, TaskState::Blocked);
        matching.wait_reason = WaitReason::WaitChild { target_pid: 42 };
        wake_wait_child(&mut matching, 42);
        assert_eq!(matching.state, TaskState::Ready);
        assert_eq!(
            matching.wait_reason,
            WaitReason::WaitChild { target_pid: 42 }
        );

        let mut any = UserTask::new(11, 1, 998, TrapFrame::empty_user(), 0, TaskState::Blocked);
        any.wait_reason = WaitReason::WaitChild { target_pid: -1 };
        wake_wait_child(&mut any, 42);
        assert_eq!(any.state, TaskState::Ready);
        assert_eq!(any.wait_reason, WaitReason::WaitChild { target_pid: -1 });

        let mut other = UserTask::new(12, 1, 997, TrapFrame::empty_user(), 0, TaskState::Blocked);
        other.wait_reason = WaitReason::WaitChild { target_pid: 7 };
        wake_wait_child(&mut other, 42);
        assert_eq!(other.state, TaskState::Blocked);

        let mut vfork = UserTask::new(13, 1, 996, TrapFrame::empty_user(), 0, TaskState::Blocked);
        vfork.wait_reason = WaitReason::WaitChild { target_pid: 42 };
        vfork.vfork_waiting = true;
        wake_wait_child(&mut vfork, 42);
        assert_eq!(vfork.state, TaskState::Blocked);
    }

    #[test]
    fn quarantine_task_active_parent_adjusts_active_idx_and_reclaims_child() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        for child_before_active in [true, false] {
            let mut parent_rt = KernelSyscallRuntime::new();
            let parent_pid = parent_rt.pid;
            install_sigchld_handler(&mut parent_rt);
            // Install a spy FD on parent to ensure quarantining child never closes parent's FDs.
            let parent_releases = Arc::new(AtomicUsize::new(0));
            let parent_released_pid = Arc::new(AtomicU64::new(0));
            parent_rt.files.lock().fds[3] = Some(rusnux_linux::fdtable::FdEntry {
                file: rusnux_linux::file::alloc_file(
                    SpyFd {
                        releases: Arc::clone(&parent_releases),
                        released_pid: Arc::clone(&parent_released_pid),
                    },
                    None,
                    0,
                ),
                fd_flags: 0,
            });

            let child_releases = Arc::new(AtomicUsize::new(0));
            let child_released_pid = Arc::new(AtomicU64::new(0));
            let (child_state, child_pid) = fork_child_state(
                &mut parent_rt,
                0,
                Some((Arc::clone(&child_releases), Arc::clone(&child_released_pid))),
            );

            let parent_sid = spawn_sched_task("parent");
            let child_sid = spawn_sched_task("child");
            let parent_mem = alloc_space(&layout);
            let child_mem = alloc_space(&layout);
            let child_mem_base = child_mem.base();

            let parent_task = UserTask::new(
                parent_pid,
                0,
                parent_sid,
                TrapFrame::empty_user(),
                0,
                TaskState::Running,
            );
            let mut child_task = UserTask::new(
                child_pid,
                parent_pid,
                child_sid,
                TrapFrame::empty_user(),
                0,
                TaskState::Ready,
            );
            child_task.memory = Some(child_mem);
            child_task.runtime = Some(child_state);

            let (tasks, active_idx, victim_idx) = if child_before_active {
                (alloc::vec![child_task, parent_task], 1, 0)
            } else {
                (alloc::vec![parent_task, child_task], 0, 1)
            };
        let mut rq = make_run_queue(layout_clone(&layout), tasks, active_idx, parent_mem);

            rq.quarantine_task(&mut parent_rt, victim_idx, "unit test");

            assert_eq!(rq.tasks.len(), 1);
            assert_eq!(rq.cpu_active[0], Some(0));
            assert_eq!(rq.rt_owner, Some(0));
            assert_eq!(rq.tasks[0].pid, parent_pid);
            assert_eq!(parent_rt.pid, parent_pid);

            assert_eq!(rq.spare.len(), 1);
            assert_eq!(rq.spare[0].base(), child_mem_base);

            assert_eq!(parent_rt.zombies.len(), 1);
            assert_eq!(parent_rt.zombies[0].0, child_pid);
            assert_sigkill_status(parent_rt.zombies[0].1);
            assert_ne!(parent_rt.sig_pending & SIGCHLD_BIT, 0);

            assert_eq!(child_releases.load(Ordering::SeqCst), 1);
            assert_eq!(child_released_pid.load(Ordering::SeqCst), child_pid);
            assert_eq!(parent_releases.load(Ordering::SeqCst), 0);
            assert!(parent_rt.files.lock().fds[0].is_some());
            assert!(parent_rt.files.lock().fds[3].is_some());

            let sched = SCHEDULER.lock();
            let victim = sched.get(child_sid).expect("victim descriptor retained");
            assert_eq!(victim.state, TaskState::Zombie);
            assert_sigkill_status(victim.exit_code);
        }
    }

    fn layout_clone(layout: &UserLayout) -> UserLayout {
        UserLayout::new(
            layout.ram,
            layout.mmio.clone(),
            layout.text,
            layout.rodata.clone(),
        )
    }

    #[test]
    fn quarantine_task_wakes_inactive_parent_blocked_in_wait_child() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let mut active_rt = KernelSyscallRuntime::new();
        let active_pid = active_rt.pid;

        let (mut parent_state, parent_pid) = fork_child_state(&mut active_rt, 0, None);
        // Install SIGCHLD handler on the inactive parent.
        parent_state.sighand().lock().actions[(SIGCHLD - 1) as usize].sa_handler = 0x2000;

        // Fork grandchild from parent_state by swapping into active_rt briefly.
        let child_releases = Arc::new(AtomicUsize::new(0));
        let child_released_pid = Arc::new(AtomicU64::new(0));
        active_rt.swap_process_state(&mut parent_state);
        let (child_state, child_pid) = fork_child_state(
            &mut active_rt,
            0,
            Some((Arc::clone(&child_releases), Arc::clone(&child_released_pid))),
        );
        active_rt.swap_process_state(&mut parent_state);

        let active_sid = spawn_sched_task("init");
        let parent_sid = spawn_sched_task("waiter-parent");
        let child_sid = spawn_sched_task("bad-child");
        assert!(SCHEDULER.lock().block_task_with(
            parent_sid,
            WaitReason::WaitChild {
                target_pid: child_pid as i32
            },
            None,
        ));

        let active_task = UserTask::new(
            active_pid,
            0,
            active_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        let mut parent_task = UserTask::new(
            parent_pid,
            active_pid,
            parent_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Blocked,
        );
        parent_task.wait_reason = WaitReason::WaitChild {
            target_pid: child_pid as i32,
        };
        parent_task.memory = Some(alloc_space(&layout));
        parent_task.runtime = Some(parent_state);

        let mut child_task = UserTask::new(
            child_pid,
            parent_pid,
            child_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Ready,
        );
        let child_mem = alloc_space(&layout);
        let child_mem_base = child_mem.base();
        child_task.memory = Some(child_mem);
        child_task.runtime = Some(child_state);

        let mut rq = make_run_queue(
            layout,
            alloc::vec![active_task, parent_task, child_task],
            0,
            alloc_space(&test_layout()),
        );

        rq.quarantine_task(&mut active_rt, 2, "inactive parent wait4");

        assert_eq!(rq.tasks.len(), 2);
        assert_eq!(rq.cpu_active[0], Some(0));
        assert_eq!(rq.spare.len(), 1);
        assert_eq!(rq.spare[0].base(), child_mem_base);
        assert_eq!(child_releases.load(Ordering::SeqCst), 1);
        assert_eq!(child_released_pid.load(Ordering::SeqCst), child_pid);
        assert!(active_rt.zombies.is_empty());

        let parent = &mut rq.tasks[1];
        assert_eq!(parent.pid, parent_pid);
        assert_eq!(parent.state, TaskState::Ready);
        assert_eq!(
            parent.wait_reason,
            WaitReason::WaitChild {
                target_pid: child_pid as i32
            }
        );

        let mut saved_parent = parent.runtime.take().expect("parent runtime retained");
        assert!(saved_parent.has_zombie(child_pid));
        assert!(saved_parent.has_unmasked_pending_signal());
        active_rt.swap_process_state(&mut saved_parent);
        assert_eq!(active_rt.zombies.len(), 1);
        assert_eq!(active_rt.zombies[0].0, child_pid);
        assert_sigkill_status(active_rt.zombies[0].1);
        assert_ne!(active_rt.sig_pending & SIGCHLD_BIT, 0);
        active_rt.swap_process_state(&mut saved_parent);

        let sched = SCHEDULER.lock();
        assert_eq!(
            sched.get(parent_sid).expect("parent sched").state,
            TaskState::Ready
        );
        let victim = sched.get(child_sid).expect("child sched");
        assert_eq!(victim.state, TaskState::Zombie);
        assert_sigkill_status(victim.exit_code);
    }

    #[test]
    fn quarantine_task_returns_vfork_memory_and_wakes_parent() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let mut active_rt = KernelSyscallRuntime::new();
        let active_pid = active_rt.pid;

        let (mut parent_state, parent_pid) = fork_child_state(&mut active_rt, 0, None);
        parent_state.sighand().lock().actions[(SIGCHLD - 1) as usize].sa_handler = 0x3000;

        active_rt.swap_process_state(&mut parent_state);
        // Simulate vfork child sharing files (CLONE_FILES).
        let (child_state, child_pid) = fork_child_state(&mut active_rt, nsproxy::CLONE_FILES, None);
        active_rt.swap_process_state(&mut parent_state);

        let active_sid = spawn_sched_task("init");
        let parent_sid = spawn_sched_task("vfork-parent");
        let child_sid = spawn_sched_task("vfork-child");
        assert!(SCHEDULER
            .lock()
            .block_task_with(parent_sid, WaitReason::None, Some(99_999)));

        let active_task = UserTask::new(
            active_pid,
            0,
            active_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        let mut parent_task = UserTask::new(
            parent_pid,
            active_pid,
            parent_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Blocked,
        );
        parent_task.vfork_waiting = true;
        parent_task.wakeup_deadline_ns = Some(99_999);
        parent_task.memory = None; // lent to vfork child
        parent_task.runtime = Some(parent_state);

        let mut child_task = UserTask::new(
            child_pid,
            parent_pid,
            child_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Ready,
        );
        let shared_mem = alloc_space(&layout);
        let shared_mem_base = shared_mem.base();
        child_task.memory = Some(shared_mem);
        child_task.runtime = Some(child_state);
        child_task.vfork_parent_pid = Some(parent_pid);

        let mut rq = make_run_queue(
            layout,
            alloc::vec![active_task, parent_task, child_task],
            0,
            alloc_space(&test_layout()),
        );

        rq.quarantine_task(&mut active_rt, 2, "vfork child failure");

        assert_eq!(rq.tasks.len(), 2);
        assert!(
            rq.spare.is_empty(),
            "vfork Space must return to parent, not spare"
        );

        let parent = &mut rq.tasks[1];
        assert_eq!(parent.pid, parent_pid);
        assert!(!parent.vfork_waiting);
        assert_eq!(parent.state, TaskState::Ready);
        assert_eq!(parent.wait_reason, WaitReason::None);
        assert_eq!(parent.wakeup_deadline_ns, None);
        assert_eq!(
            parent.memory.as_ref().expect("vfork Space restored").base(),
            shared_mem_base
        );

        let mut saved_parent = parent.runtime.take().expect("parent runtime retained");
        // Shared CLONE_FILES table must not have been wiped when vfork child was quarantined.
        active_rt.swap_process_state(&mut saved_parent);
        assert!(active_rt.files.lock().fds[0].is_some());
        assert_eq!(active_rt.zombies.len(), 1);
        assert_eq!(active_rt.zombies[0].0, child_pid);
        assert_sigkill_status(active_rt.zombies[0].1);
        assert_ne!(active_rt.sig_pending & SIGCHLD_BIT, 0);
        active_rt.swap_process_state(&mut saved_parent);

        let sched = SCHEDULER.lock();
        assert_eq!(
            sched.get(parent_sid).expect("parent sched").state,
            TaskState::Ready
        );
        let victim = sched.get(child_sid).expect("child sched");
        assert_eq!(victim.state, TaskState::Zombie);
        assert_sigkill_status(victim.exit_code);
    }

    #[test]
    fn quarantine_task_orphaned_child_reclaims_memory_and_fds() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let mut active_rt = KernelSyscallRuntime::new();
        let active_pid = active_rt.pid;

        let child_releases = Arc::new(AtomicUsize::new(0));
        let child_released_pid = Arc::new(AtomicU64::new(0));
        let (child_state, child_pid) = fork_child_state(
            &mut active_rt,
            0,
            Some((Arc::clone(&child_releases), Arc::clone(&child_released_pid))),
        );

        let active_sid = spawn_sched_task("init");
        let child_sid = spawn_sched_task("orphan");
        let dead_ppid = 999_999;

        let active_task = UserTask::new(
            active_pid,
            0,
            active_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        let mut orphan_task = UserTask::new(
            child_pid,
            dead_ppid,
            child_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Ready,
        );
        let orphan_mem = alloc_space(&layout);
        let orphan_mem_base = orphan_mem.base();
        orphan_task.memory = Some(orphan_mem);
        orphan_task.runtime = Some(child_state);

        let mut rq = make_run_queue(
            layout,
            alloc::vec![active_task, orphan_task],
            0,
            alloc_space(&test_layout()),
        );

        rq.quarantine_task(&mut active_rt, 1, "orphaned task");

        assert_eq!(rq.tasks.len(), 1);
        assert_eq!(rq.cpu_active[0], Some(0));
        assert_eq!(rq.spare.len(), 1);
        assert_eq!(rq.spare[0].base(), orphan_mem_base);
        assert_eq!(child_releases.load(Ordering::SeqCst), 1);
        assert_eq!(child_released_pid.load(Ordering::SeqCst), child_pid);
        assert!(active_rt.zombies.is_empty());

        let sched = SCHEDULER.lock();
        let victim = sched
            .get(child_sid)
            .expect("orphan sched descriptor retained");
        assert_eq!(victim.state, TaskState::Zombie);
        assert_sigkill_status(victim.exit_code);
    }

    #[test]
    fn quarantine_task_rejects_invalid_and_active_indices() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let mut active_rt = KernelSyscallRuntime::new();
        let active_pid = active_rt.pid;
        let active_sid = spawn_sched_task("active");
        let peer_sid = spawn_sched_task("peer");

        let active_task = UserTask::new(
            active_pid,
            0,
            active_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        let mut peer_task = UserTask::new(
            active_pid + 100,
            active_pid,
            peer_sid,
            TrapFrame::empty_user(),
            0,
            TaskState::Ready,
        );
        peer_task.memory = Some(alloc_space(&layout));

        let mut rq = make_run_queue(
            layout,
            alloc::vec![active_task, peer_task],
            0,
            alloc_space(&test_layout()),
        );

        // Out-of-bounds index.
        rq.quarantine_task(&mut active_rt, 2, "oob");
        rq.quarantine_task(&mut active_rt, 99, "oob-far");
        // Live active index.
        rq.quarantine_task(&mut active_rt, 0, "live-active");

        assert_eq!(rq.tasks.len(), 2);
        assert_eq!(rq.cpu_active[0], Some(0));
        assert!(rq.spare.is_empty());
        assert!(active_rt.zombies.is_empty());
        assert_eq!(
            SCHEDULER
                .lock()
                .get(active_sid)
                .expect("active sched")
                .state,
            TaskState::Ready
        );
    }

    #[test]
    fn smp_two_cpus_concurrent_dispatch_and_rt_owner_swap() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let prev_mask = smp::ONLINE_CPU_MASK.swap(0b11, Ordering::AcqRel);
        let prev_cnt = smp::ONLINE_CPU_COUNT.swap(2, Ordering::AcqRel);

        let mut rt = KernelSyscallRuntime::new();
        let pid0 = rt.pid;
        let (child_state, pid1) = fork_child_state(&mut rt, 0, None);
        let sid0 = spawn_sched_task("cpu0-task");
        let sid1 = spawn_sched_task("cpu1-task");

        let t0 = UserTask::new(pid0, 0, sid0, TrapFrame::empty_user(), 0x1000, TaskState::Running);
        let mut t1 = UserTask::new(pid1, pid0, sid1, TrapFrame::empty_user(), 0x2000, TaskState::Ready);
        t1.memory = Some(alloc_space(&layout));
        t1.runtime = Some(child_state);

        let mut rq = make_run_queue(layout, alloc::vec![t0, t1], 0, alloc_space(&test_layout()));

        // CPU 1 picks task 1 while CPU 0 continues owning task 0.
        assert_eq!(rq.pick_next_ready_idx_for_cpu(1), Some(1));
        let mut frame1 = TrapFrame::empty_user();
        assert!(rq.commit_attach_on_cpu(&mut rt, &mut frame1, 1, 1));
        assert_eq!(rq.cpu_active[0], Some(0));
        assert_eq!(rq.cpu_active[1], Some(1));
        assert_eq!(rq.tasks[0].running_on, Some(0));
        assert_eq!(rq.tasks[1].running_on, Some(1));
        assert_eq!(rq.rt_owner, Some(1));
        assert_eq!(rt.pid, pid1);
        assert!(rq.tasks[0].runtime.is_some());
        assert!(rq.tasks[1].runtime.is_none());

        // CPU 0 traps into the kernel and swaps `rt` back to task 0 without disturbing CPU 1.
        assert!(rq.ensure_rt_for_task(&mut rt, 0));
        assert_eq!(rq.rt_owner, Some(0));
        assert_eq!(rt.pid, pid0);
        assert_eq!(rq.cpu_active[1], Some(1));
        assert_eq!(rq.tasks[1].running_on, Some(1));
        assert!(rq.tasks[1].runtime.is_some());

        // Neither running task can be picked by another CPU or quarantined.
        assert_eq!(rq.pick_next_ready_idx_for_cpu(2), None);
        rq.quarantine_task(&mut rt, 1, "must refuse running task");
        assert_eq!(rq.tasks.len(), 2);

        smp::ONLINE_CPU_MASK.store(prev_mask, Ordering::Release);
        smp::ONLINE_CPU_COUNT.store(prev_cnt, Ordering::Release);
    }

    #[test]
    fn smp_affinity_mask_enforced_and_setaffinity_triggers_migration() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let prev_mask = smp::ONLINE_CPU_MASK.swap(0b1111, Ordering::AcqRel);
        let prev_cnt = smp::ONLINE_CPU_COUNT.swap(4, Ordering::AcqRel);

        let mut rt = KernelSyscallRuntime::new();
        let pid0 = rt.pid;
        let (child_state, pid1) = fork_child_state(&mut rt, 0, None);
        let sid0 = spawn_sched_task("p0");
        let sid1 = spawn_sched_task("p1");

        let t0 = UserTask::new(pid0, 0, sid0, TrapFrame::empty_user(), 0, TaskState::Running);
        let mut t1 = UserTask::new(pid1, pid0, sid1, TrapFrame::empty_user(), 0, TaskState::Ready);
        t1.memory = Some(alloc_space(&layout));
        t1.runtime = Some(child_state);
        t1.cpu_mask = 1u64 << 2; // Pinned to CPU 2 only.

        let mut rq = make_run_queue(layout, alloc::vec![t0, t1], 0, alloc_space(&test_layout()));

        // Task 1 cannot be picked by CPU 0 or CPU 1, only by CPU 2.
        assert_eq!(rq.pick_next_ready_idx_for_cpu(0), None);
        assert_eq!(rq.pick_next_ready_idx_for_cpu(1), None);
        assert_eq!(rq.pick_next_ready_idx_for_cpu(2), Some(1));
        assert_eq!(rq.nudge_idle_cpus_for_ready_tasks(0), 1u64 << 2);

        // sched_getaffinity reflects real online mask & task cpu_mask.
        let mut out_mask = 0u64;
        assert_eq!(
            rq.sched_getaffinity_call(&rt, 0, 8, core::ptr::from_mut(&mut out_mask) as usize),
            Ok(8)
        );
        assert_eq!(out_mask, 0b1111);
        assert_eq!(
            rq.sched_getaffinity_call(
                &rt,
                pid1 as i32,
                8,
                core::ptr::from_mut(&mut out_mask) as usize,
            ),
            Ok(8)
        );
        assert_eq!(out_mask, 1u64 << 2);

        // Offline-only mask is rejected with EINVAL.
        let bad_mask = 1u64 << 6;
        assert_eq!(
            rq.sched_setaffinity_call(&mut rt, 0, 0, 8, core::ptr::from_ref(&bad_mask) as usize),
            Err(Errno::EINVAL)
        );

        // Pinning self (currently on CPU 0) to CPU 1 requests immediate migration + IPI to CPU 1.
        let cpu1_mask = 1u64 << 1;
        assert_eq!(
            rq.sched_setaffinity_call(&mut rt, 0, 0, 8, core::ptr::from_ref(&cpu1_mask) as usize),
            Ok((true, 1u64 << 1))
        );
        assert_eq!(rq.tasks[0].cpu_mask, 1u64 << 1);
        assert_eq!(rt.cpu_mask, 1u64 << 1);

        smp::ONLINE_CPU_MASK.store(prev_mask, Ordering::Release);
        smp::ONLINE_CPU_COUNT.store(prev_cnt, Ordering::Release);
    }

    #[test]
    fn smp_shutting_down_blocks_secondary_dispatch_and_clears_active() {
        let _guard = TEST_LOCK.lock();
        ensure_test_pmm();
        let layout = test_layout();

        let prev_mask = smp::ONLINE_CPU_MASK.swap(0b11, Ordering::AcqRel);
        let prev_cnt = smp::ONLINE_CPU_COUNT.swap(2, Ordering::AcqRel);

        let rt = KernelSyscallRuntime::new();
        let sid0 = spawn_sched_task("init");
        let t0 = UserTask::new(rt.pid, 0, sid0, TrapFrame::empty_user(), 0, TaskState::Running);
        let rq = make_run_queue(layout, alloc::vec![t0], 0, alloc_space(&test_layout()));

        *RUNTIME.lock() = Some(rt);
        *RUN_QUEUE.lock() = Some(rq);
        RUN_QUEUE_ACTIVE.store(true, Ordering::Release);
        SECONDARY_ACTIVE_USER[1].store(false, Ordering::Release);

        stop_secondary_sched();
        assert!(!RUN_QUEUE_ACTIVE.load(Ordering::Acquire));
        assert!(RUN_QUEUE.lock().as_ref().is_some_and(|q| q.shutting_down));
        assert!(try_dispatch_on_secondary(1).0.is_none());

        *RUN_QUEUE.lock() = None;
        *RUNTIME.lock() = None;
        smp::ONLINE_CPU_MASK.store(prev_mask, Ordering::Release);
        smp::ONLINE_CPU_COUNT.store(prev_cnt, Ordering::Release);
    }

    #[test]
    fn smp_getcpu_reports_current_cpu_and_node_zero() {
        use rusnux_linux_compat::dispatch::SyscallHandler;

        let mut rt = KernelSyscallRuntime::new();
        let mut cpu = 99u32;
        let mut node = 99u32;
        assert_eq!(
            rt.sys_getcpu(
                core::ptr::from_mut(&mut cpu) as usize,
                core::ptr::from_mut(&mut node) as usize,
                0,
            ),
            Ok(0)
        );
        assert_eq!(cpu as usize, smp::cpu_id());
        assert_eq!(node, 0);
    }
}
