//! Task representation, POSIX credentials, and round-robin scheduler.

use crate::runtime::{exit_devices, KernelSyscallRuntime, ParentState, RUNTIME};
use crate::itimer;
use crate::memory::{Space, UserLayout};
use crate::vfs::procfs;
use crate::wait::{apply_wakeup_result, wake_hook, wake_tid_hook};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch::{
    exceptions::{SyscallRestart, TrapFrame},
    processor, timer, usermode, IrqSafeSpinLock, TaskContext,
};
use rusnux_linux_compat::errno::Errno;

use crate::cgroupfs::CGROUPS;
use crate::global::Global;
use crate::log_error;
use crate::mm::vmm::AddressSpace;
use crate::nsproxy;
pub use crate::runtime::{Creds, Task, TaskId, TaskState};

pub use rusnux_linux::sched::{WaitReason, WaitRequest};

/// Hook invoked to wake up to `limit` tasks blocked on a matching [`WaitReason`].
pub type WakeHookFn = fn(reason: WaitReason, limit: usize) -> usize;
/// Hook invoked to wake a specific task/thread by [`TaskId`].
pub type WakeTidHookFn = fn(tid: TaskId) -> bool;
/// Hook queried to check whether another runnable task exists besides `current`.
pub type RunnableHookFn = fn(current: TaskId) -> bool;

struct WaitMailbox {
    pending_block: Option<WaitRequest>,
    wake_hook: Option<WakeHookFn>,
    wake_tid_hook: Option<WakeTidHookFn>,
    runnable_hook: Option<RunnableHookFn>,
}

static WAIT_MAILBOX: IrqSafeSpinLock<WaitMailbox> = IrqSafeSpinLock::new(WaitMailbox {
    pending_block: None,
    wake_hook: None,
    wake_tid_hook: None,
    runnable_hook: None,
});

/// Records a pending block request for the userspace trap boundary to honor.
pub fn request_block(req: WaitRequest) {
    WAIT_MAILBOX.lock().pending_block = Some(req);
}

/// Takes and clears the pending block request, if one was posted by a syscall.
pub fn take_pending_block() -> Option<WaitRequest> {
    WAIT_MAILBOX.lock().pending_block.take()
}

/// Clears any stale pending block request.
pub fn clear_pending_block() {
    WAIT_MAILBOX.lock().pending_block = None;
}

/// Registers the hook used to wake tasks blocked on a [`WaitReason`].
pub fn register_wake_hook(hook: WakeHookFn) {
    WAIT_MAILBOX.lock().wake_hook = Some(hook);
}

/// Registers the hook used to wake a specific task/thread by [`TaskId`].
pub fn register_wake_tid_hook(hook: WakeTidHookFn) {
    WAIT_MAILBOX.lock().wake_tid_hook = Some(hook);
}

/// Registers the hook queried to test whether another runnable task exists.
pub fn register_runnable_hook(hook: RunnableHookFn) {
    WAIT_MAILBOX.lock().runnable_hook = Some(hook);
}

/// Returns `true` if the registered userspace runner hook reports another runnable task.
pub fn has_other_runnable_task(current: TaskId) -> bool {
    let hook = WAIT_MAILBOX.lock().runnable_hook;
    hook.is_some_and(|f| f(current))
}

/// Invokes the registered wake hook outside `WAIT_MAILBOX`'s lock.
pub fn wake_by_hook(reason: WaitReason, limit: usize) -> usize {
    if limit == 0 {
        return 0;
    }
    let hook = WAIT_MAILBOX.lock().wake_hook;
    hook.map_or(0, |f| f(reason, limit))
}

/// Invokes the registered TID wake hook outside `WAIT_MAILBOX`'s lock.
pub fn wake_tid(tid: TaskId) -> bool {
    if tid == 0 {
        return false;
    }
    let hook = WAIT_MAILBOX.lock().wake_tid_hook;
    hook.is_some_and(|f| f(tid))
}

/// Wakes up to `limit` tasks blocked on a futex matching `(key, bitset)`.
pub fn wake_futex_waiters(key: u64, bitset: u32, limit: usize) -> usize {
    if limit == 0 || bitset == 0 {
        return 0;
    }
    wake_by_hook(WaitReason::Futex { key, bitset }, limit)
}

/// Wakes any parent task blocked in `wait4` waiting on `child_pid` (or any child).
pub fn wake_child_exit(ppid: u64, child_pid: u64) -> usize {
    let mut woken = 0usize;
    if ppid != 0 && wake_tid(ppid) {
        woken += 1;
    }
    if child_pid != 0 {
        woken += wake_by_hook(
            WaitReason::WaitChild {
                target_pid: child_pid as i32,
            },
            usize::MAX,
        );
    }
    woken += wake_by_hook(WaitReason::WaitChild { target_pid: -1 }, usize::MAX);
    woken
}

/// Wakes tasks blocked on pipe `id` for readability (`write = false`) or writability (`write = true`).
pub fn wake_pipe_waiters(id: usize, write: bool) -> usize {
    wake_by_hook(WaitReason::Pipe { id, write }, usize::MAX)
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

    /// Accounts a timer tick to the current task and returns `true` when the
    /// timeslice has expired and a reschedule should occur.
    pub fn on_timer_tick(&mut self) -> bool {
        if let Some(id) = self.current_id {
            if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
                t.ticks_used = t.ticks_used.saturating_add(1);
                if t.timeslice_left > 0 {
                    t.timeslice_left -= 1;
                }
                if t.timeslice_left == 0 {
                    self.need_resched = true;
                    return true;
                }
            }
        }
        false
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
        t.state = if matches!(reason, WaitReason::Sleep) {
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

    /// Wakes every `Blocked` or `Sleeping` task whose `wakeup_deadline_ns <= now_ns`.
    pub fn wake_expired(&mut self, now_ns: u64) -> usize {
        self.wake_matching(|t| t.wakeup_deadline_ns.is_some_and(|dl| now_ns >= dl))
    }

    /// Returns `true` if any task other than `current` is `Ready` or `Running`.
    pub fn has_runnable_other(&self, current: TaskId) -> bool {
        self.tasks
            .iter()
            .any(|t| t.id != current && matches!(t.state, TaskState::Ready | TaskState::Running))
    }

    /// Marks task `id` as needing reschedule on its next trap boundary.
    pub fn set_need_resched(&mut self, id: TaskId) {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            t.need_resched = true;
        }
        if self.current_id == Some(id) {
            self.need_resched = true;
        }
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

// Each userspace task owns a saved frame. The running task lends its runtime
// and address space to the boot CPU until the next context switch.
pub(crate) const MAX_TASKS: usize = 16;
pub(crate) const USER_TIMESLICE_TICKS: u32 = 2;

pub(crate) struct UserTask {
    pub(crate) pid: u64,
    pub(crate) tid: u64,
    pub(crate) ppid: u64,
    pub(crate) sched_id: u64,
    pub(crate) frame: TrapFrame,
    pub(crate) tls: u64,
    /// `None` for the active task (owned by `RunQueue::active_mem`) or a `vfork` parent
    /// whose `Space` is temporarily lent to its child.
    pub(crate) memory: Option<Space>,
    /// `None` for the active task (owned by `KernelSyscallRuntime`).
    pub(crate) runtime: Option<ParentState>,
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
    pub(crate) active_idx: usize,
    pub(crate) active_mem: Space,
    pub(crate) spare: Vec<Space>,
    pub(crate) trace: bool,
    pub(crate) preempt_enabled: bool,
    /// Uptime up to which CPU time has been charged to cgroups.
    pub(crate) charged_until_ns: u64,
}

/// Global scheduler tracking task descriptors and run queue state.
pub(crate) static SCHEDULER: Global<Scheduler> = Global::new(Scheduler::new);

pub(crate) static RUN_QUEUE: IrqSafeSpinLock<Option<RunQueue>> = IrqSafeSpinLock::new(None);
/// Lock-free count of `Ready` tasks other than the currently executing task.
static READY_OTHER_COUNT: AtomicUsize = AtomicUsize::new(0);

fn runnable_hook(_current: u64) -> bool {
    READY_OTHER_COUNT.load(Ordering::Acquire) > 0
}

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
            tid: pid,
            ppid,
            sched_id,
            frame,
            tls,
            memory: None,
            runtime: None,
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
        register_wake_hook(wake_hook);
        register_wake_tid_hook(wake_tid_hook);
        register_runnable_hook(runnable_hook);
        let init_task = UserTask::new(
            1,
            0,
            self.sched_id,
            TrapFrame::empty_user(),
            0,
            TaskState::Running,
        );
        READY_OTHER_COUNT.store(0, Ordering::Release);
        let mut tasks = Vec::with_capacity(MAX_TASKS);
        tasks.push(init_task);
        *RUN_QUEUE.lock() = Some(RunQueue {
            layout: self.layout,
            tasks,
            active_idx: 0,
            active_mem: self.memory,
            spare: Vec::new(),
            trace,
            preempt_enabled,
            charged_until_ns: timer::uptime_ns(),
        });
        CGROUPS.lock().fork(0, 1);
        nsproxy::register_process(1, nsproxy::NsProxy::INIT);

        (self.entry, self.stack_top)
    }
}

/// Drop the boot CPU's queue once PID 1 has returned to the kernel.
pub fn end_init() {
    procfs::remove_process(1);
    *RUN_QUEUE.lock() = None;
    READY_OTHER_COUNT.store(0, Ordering::Release);
}

fn wake_wait_child(parent: &mut UserTask, child_pid: u64) {
    if parent.vfork_waiting || !matches!(parent.state, TaskState::Blocked | TaskState::Sleeping) {
        return;
    }
    if let WaitReason::WaitChild { target_pid } = parent.wait_reason {
        if target_pid <= 0 || target_pid as u64 == child_pid {
            parent.state = TaskState::Ready;
            // Preserve wait_reason so apply_wakeup_result restarts wait4().
            let _ = SCHEDULER.lock().wake_by_id(parent.sched_id);
        }
    }
}

impl RunQueue {
    pub(crate) fn spare(&mut self) -> Result<Space, Errno> {
        self.spare
            .pop()
            .map_or_else(|| Space::allocate(&self.layout), Ok)
    }

    pub(crate) fn update_ready_count(&self) {
        let mut count = 0usize;
        for (idx, t) in self.tasks.iter().enumerate() {
            if idx != self.active_idx && t.state == TaskState::Ready {
                count += 1;
            }
        }
        READY_OTHER_COUNT.store(count, Ordering::Release);
    }

    pub(crate) fn sync_states_from_scheduler(&mut self, _rt: &KernelSyscallRuntime) {
        let mut changed = false;
        let sched = SCHEDULER.lock();
        for (idx, t) in self.tasks.iter_mut().enumerate() {
            if idx == self.active_idx || t.vfork_waiting {
                continue;
            }
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                if let Some(st) = sched.get(t.sched_id) {
                    if st.state == TaskState::Ready {
                        t.state = TaskState::Ready;
                        changed = true;
                    }
                }
            }
        }
        drop(sched);
        if changed {
            self.update_ready_count();
        }
    }

    fn pick_next_ready_idx(&self) -> Option<usize> {
        let n = self.tasks.len();
        if n <= 1 {
            return None;
        }
        for offset in 1..n {
            let idx = (self.active_idx + offset) % n;
            if self.tasks[idx].state == TaskState::Ready
                && self.tasks[idx].memory.is_some()
                && self.cgroup_runnable(idx)
            {
                return Some(idx);
            }
        }
        None
    }

    pub(crate) fn cgroup_runnable(&self, idx: usize) -> bool {
        CGROUPS
            .lock()
            .runnable(self.tasks[idx].pid, timer::uptime_ns())
    }

    // Charges the time since the last call to the running task's cgroups.
    fn charge_current(&mut self) {
        let now = timer::uptime_ns();
        let delta = now.saturating_sub(self.charged_until_ns);
        self.charged_until_ns = now;
        CGROUPS
            .lock()
            .charge(self.tasks[self.active_idx].pid, delta, now);
    }

    /// Keeps a frozen or out-of-quota task off the CPU: runs something else,
    /// or idles until it may run again.
    pub(crate) fn enforce_cgroup(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame) {
        self.charge_current();
        while !self.cgroup_runnable(self.active_idx) {
            self.pump_wakeups(rt, timer::uptime_ns());
            if self.switch_next(rt, frame) {
                return;
            }
            timer::delay_us(500);
            self.charged_until_ns = timer::uptime_ns();
        }
    }

    /// Tears down an unswitchable inactive task, reclaims its owned `Space` and
    /// `ParentState` (closing FDs and releasing namespace/device/cgroup state),
    /// notifies its parent with a `SIGKILL` wait status, wakes waiters, and
    /// removes the task slot so `MAX_TASKS` is not leaked.
    ///
    /// Pass `active_is_live = true` when `self.active_idx` refers to the running
    /// task whose state is held in `fd_rt` (as in `switch_to_idx`), and `false`
    /// when the active task is already exiting (as in `finish_current_task`).
    pub(crate) fn quarantine_task(
        &mut self,
        fd_rt: &mut KernelSyscallRuntime,
        active_is_live: bool,
        idx: usize,
        reason: &str,
    ) {
        const SIGKILL: i32 = 9;
        const SIGCHLD: u32 = 17;

        if idx >= self.tasks.len() || (active_is_live && idx == self.active_idx) {
            log_error!(
                "sched",
                "refusing to quarantine invalid/active idx={} (active={}, len={}): {}",
                idx,
                self.active_idx,
                self.tasks.len(),
                reason
            );
            return;
        }

        let dead = self.tasks.remove(idx);
        if active_is_live && idx < self.active_idx {
            self.active_idx -= 1;
        }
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
        let _ = wake_child_exit(dead.ppid, dead.pid);
        let mut parent_found = false;
        if active_is_live && fd_rt.pid == dead.ppid {
            parent_found = true;
            fd_rt.push_zombie(dead.pid, wait_status);
            if crate::signal::catches_sigchld(&fd_rt.sighand) {
                fd_rt.add_sig_pending(SIGCHLD);
            }
            wake_wait_child(&mut self.tasks[self.active_idx], dead.pid);
        } else if let Some(parent) = self.tasks.iter_mut().find(|t| t.pid == dead.ppid) {
            parent_found = true;
            if let Some(parent_rt) = parent.runtime.as_mut() {
                KernelSyscallRuntime::push_zombie_to(parent_rt, dead.pid, wait_status);
                if crate::signal::catches_sigchld(parent_rt.sighand()) {
                    parent_rt.set_pending_signal(SIGCHLD);
                }
            }
            wake_wait_child(parent, dead.pid);
        }
        if !parent_found {
            // No live parent will call wait4() for this child; release its namespace IDs now.
            nsproxy::reap_process(dead.pid);
        }

        self.update_ready_count();
        log_error!(
            "sched",
            "quarantined pid={} (sched_id={}, status={}): {}",
            dead.pid,
            dead.sched_id,
            wait_status,
            reason
        );
    }

    fn switch_to_idx(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        next: usize,
    ) -> bool {
        if next == self.active_idx {
            return true;
        }
        let Some(next_mem) = self.tasks[next].memory.take() else {
            self.quarantine_task(rt, true, next, "missing address space");
            return false;
        };
        let Some(mut next_rt) = self.tasks[next].runtime.take() else {
            self.tasks[next].memory = Some(next_mem);
            self.quarantine_task(rt, true, next, "missing saved runtime state");
            return false;
        };

        // Sync outgoing task's page-table count and activate the incoming root
        // before mutating outgoing state so an activation failure leaves `prev`
        // (active_mem, rt, TLS, TrapFrame, and SCHEDULER current_id) intact.
        self.active_mem.sync_tables();
        if let Err(err) = next_mem.activate() {
            let next_pid = self.tasks[next].pid;
            let cur_pid = self.tasks[self.active_idx].pid;
            self.tasks[next].memory = Some(next_mem);
            self.tasks[next].runtime = Some(next_rt);
            self.quarantine_task(rt, true, next, "failed to activate address space");
            log_error!(
                "sched",
                "TTBR0 activate failed for pid={} (err={:?}); staying on pid={}",
                next_pid,
                err,
                cur_pid
            );
            return false;
        }

        // Address space switch succeeded; save outgoing task and commit transition.
        self.charge_current();
        let prev = self.active_idx;
        if self.tasks[prev].state == TaskState::Running {
            self.tasks[prev].state = TaskState::Ready;
        }
        self.tasks[prev].frame = *frame;
        self.tasks[prev].tls = processor::get_user_tls();
        let prev_mem = core::mem::replace(&mut self.active_mem, next_mem);
        if !self.tasks[prev].vfork_waiting {
            self.tasks[prev].memory = Some(prev_mem);
        } else {
            // Unexpected case: vfork parent should only switch while its child takes active_mem.
            self.spare.push(prev_mem);
        }
        rt.swap_process_state(&mut next_rt);
        self.tasks[prev].runtime = Some(next_rt);

        // SAFETY: Restore the incoming task's saved TLS pointer alongside its address space.
        unsafe { processor::set_user_tls(self.tasks[next].tls) };
        *frame = self.tasks[next].frame;
        self.tasks[next].state = TaskState::Running;
        self.active_idx = next;

        // Keep scheduler current_id aligned with the chosen task.
        let target_sid = self.tasks[next].sched_id;
        for _ in 0..self.tasks.len().saturating_add(2) {
            match SCHEDULER.lock().pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }

        if self.tasks[next].wait_reason != WaitReason::None {
            apply_wakeup_result(&mut self.tasks[next], frame);
        }
        self.update_ready_count();
        true
    }

    fn switch_next(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame) -> bool {
        while let Some(next) = self.pick_next_ready_idx() {
            if self.switch_to_idx(rt, frame, next) {
                return true;
            }
        }
        false
    }

    pub(crate) fn wait_and_switch(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        req: WaitRequest,
        syscall: SyscallRestart,
        initial_ret: isize,
    ) {
        let cur = self.active_idx;
        let cur_sid = self.tasks[cur].sched_id;
        self.tasks[cur].wait_reason = req.reason;
        self.tasks[cur].wakeup_deadline_ns = req.deadline_ns;
        self.tasks[cur].blocked_syscall = syscall;
        self.tasks[cur].blocked_initial_ret = initial_ret;
        self.tasks[cur].woke_by_timeout = false;
        self.tasks[cur].woke_by_signal = false;
        self.tasks[cur].state = if matches!(req.reason, WaitReason::Sleep) {
            TaskState::Sleeping
        } else {
            TaskState::Blocked
        };
        let _ = SCHEDULER
            .lock()
            .block_task_with(cur_sid, req.reason, req.deadline_ns);
        self.update_ready_count();

        loop {
            let now = timer::uptime_ns();
            self.pump_wakeups(rt, now);
            if let Some(next) = self.pick_next_ready_idx() {
                if self.switch_to_idx(rt, frame, next) {
                    return;
                }
                continue;
            }
            if self.tasks[self.active_idx].state == TaskState::Ready
                && self.cgroup_runnable(self.active_idx)
            {
                // Current task itself woke up while no peers were ready.
                let idx = self.active_idx;
                self.tasks[idx].state = TaskState::Running;
                let _ = SCHEDULER.lock().pick_next();
                apply_wakeup_result(&mut self.tasks[idx], frame);
                self.update_ready_count();
                return;
            }
            let wait_us = match self.earliest_deadline_ns() {
                Some(dl) => dl.saturating_sub(now).div_ceil(1_000).clamp(1, 1_000),
                None => 1_000,
            };
            timer::delay_us(wait_us);
        }
    }
}

/// Called on a timer tick that can preempt userspace.
///
/// Uses `try_lock()` so an IRQ can never deadlock if a lock is contended.
pub fn on_timer_tick(frame: &mut TrapFrame) {
    let exit_root = {
        let Some(mut rt_guard) = RUNTIME.try_lock() else {
            return;
        };
        let Some(mut runner_guard) = RUN_QUEUE.try_lock() else {
            return;
        };
        let (Some(rt), Some(runner)) = (rt_guard.as_mut(), runner_guard.as_mut()) else {
            return;
        };
        let now = timer::uptime_ns();
        runner.pump_wakeups(rt, now);
        let (expired, need_resched) = {
            let mut sched = SCHEDULER.lock();
            let expired = sched.on_timer_tick();
            (expired, sched.need_resched())
        };
        if (expired || need_resched) && runner.pick_next_ready_idx().is_some() {
            let _ = runner.switch_next(rt, frame);
        }
        runner.enforce_cgroup(rt, frame);
        runner.maybe_deliver_signal(rt, frame)
    };
    if let Some(code) = exit_root {
        // SAFETY: Both runtime and runner locks were released above, and PID 1 terminated.
        unsafe { usermode::exit_user_mode(code) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_task_records_signaled_status_and_clears_wait_state() {
        const SIGKILL: i32 = 9;
        let mut sched = Scheduler::new();
        let id = sched.spawn("victim", 0, 0);
        assert!(sched.block_task_with(id, WaitReason::Sleep, Some(1234)));
        sched.fail_task(id, SIGKILL);

        let task = sched.get(id).expect("task descriptor retained");
        assert_eq!(task.state, TaskState::Zombie);
        assert_eq!(task.exit_code, SIGKILL);
        assert_eq!(task.exit_code & 0x7f, SIGKILL); // WIFSIGNALED / WTERMSIG == SIGKILL
        assert_ne!(task.exit_code & 0xff, 0x7f); // not WIFSTOPPED (old -1 bug)
        assert_eq!(task.wait_reason, WaitReason::None);
        assert_eq!(task.wakeup_deadline_ns, None);
        assert!(!task.need_resched);
        assert_eq!(sched.ready_count(), 0);
    }

    #[test]
    fn wake_wait_child_wakes_matching_waiter_and_preserves_reason() {
        let mut matching = UserTask::new(10, 1, 999, TrapFrame::empty_user(), 0, TaskState::Blocked);
        matching.wait_reason = WaitReason::WaitChild { target_pid: 42 };
        wake_wait_child(&mut matching, 42);
        assert_eq!(matching.state, TaskState::Ready);
        assert_eq!(matching.wait_reason, WaitReason::WaitChild { target_pid: 42 });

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
}
