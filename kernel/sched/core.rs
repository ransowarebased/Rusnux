//! Task representation, POSIX credentials, and round-robin scheduler.

use crate::runtime::{KernelSyscallRuntime, ParentState, RUNTIME};
use crate::user_mm::{Space, UserLayout};
use crate::vfs::procfs;
use crate::wait::{apply_wakeup_result, wake_hook, wake_tid_hook};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rusnux_arch_aarch64::{exceptions::TrapFrame, sysreg, timer, usermode};
use rusnux_linux_compat::errno::Errno;

use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_arch_aarch64::TaskContext;

use crate::cgroupfs::CGROUPS;
use crate::global::Global;
use crate::mm::vmm::AddressSpace;
use crate::nsproxy;
pub use crate::runtime::{Creds, Task, TaskId, TaskState};

/// Reason a task is blocked or sleeping on a kernel wait condition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WaitReason {
    /// Not waiting on any event.
    #[default]
    None,
    /// Waiting on a futex word matching `(key, bitset)`.
    Futex {
        /// Private `(pid << 48 | uaddr)` or shared physical-address futex key.
        key: u64,
        /// Bitset mask requested by `FUTEX_WAIT_BITSET`.
        bitset: u32,
    },
    /// Waiting for readiness on an epoll instance descriptor.
    Epoll {
        /// File descriptor number of the epoll instance.
        epfd: i32,
    },
    /// Waiting for readiness in `ppoll`/`pselect6`.
    Poll,
    /// Waiting for a child process to exit (`wait4`).
    WaitChild {
        /// Target PID (`-1` for any child, `>0` for specific child, `0` for same pgrp).
        target_pid: i32,
    },
    /// Sleeping until a monotonic timer deadline (`nanosleep`).
    Sleep,
    /// Waiting for an incoming Binder transaction/reply/death notification.
    Binder {
        /// Binder instance ID (`0=binder`, `1=hwbinder`, `2=vndbinder`, `3..=15` dynamic).
        instance_id: u32,
    },
    /// Waiting for pipe readability or writability.
    Pipe {
        /// Pipe table slot ID.
        id: usize,
        /// `true` when waiting for write space, `false` for read data.
        write: bool,
    },
}

/// Request posted by a syscall when the current EL0 task should block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitRequest {
    /// Kernel event the task is waiting for.
    pub reason: WaitReason,
    /// Optional monotonic wakeup deadline in nanoseconds.
    pub deadline_ns: Option<u64>,
}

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

/// Records a pending block request for the EL0 trap boundary to honor.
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

/// Returns `true` if the registered EL0 runner hook reports another runnable task.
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

/// Wakes a Binder waiter by exact `tid` when known, falling back to `instance_id`.
pub fn wake_binder_waiters(instance_id: u32, tid: TaskId) -> usize {
    if tid != 0 && wake_tid(tid) {
        return 1;
    }
    wake_by_hook(WaitReason::Binder { instance_id }, 1)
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
    /// Constructs a new `Ready` task with root credentials and an empty VA39 address space.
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
            vmm: AddressSpace::new_va39(),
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
/// `rusnux_arch_aarch64::context::switch_context`.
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

    /// Selects the next task and returns raw `(old_ctx, new_ctx)` pointers
    /// suitable for [`rusnux_arch_aarch64::context::switch_context`].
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

// Each EL0 task owns a saved frame. The running task lends its runtime
// and address space to the boot CPU until the next context switch.
pub(crate) const MAX_TASKS: usize = 16;
pub(crate) const EL0_TIMESLICE_TICKS: u32 = 2;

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
    pub(crate) blocked_orig_x0: u64,
    pub(crate) blocked_orig_elr: u64,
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

fn empty_trap_frame() -> TrapFrame {
    TrapFrame {
        x: [0; 31],
        sp_el0: 0,
        elr: 0,
        spsr: usermode::SPSR_EL0T_MASKED,
        esr: 0,
        far: 0,
        q: [0; 32],
        fpcr: 0,
        fpsr: 0,
    }
}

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
            blocked_orig_x0: 0,
            blocked_orig_elr: 0,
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
    /// Publish PID 1 and return the initial EL0 program counter and stack pointer.
    pub fn start(self, trace: bool, preempt_enabled: bool) -> (u64, u64) {
        register_wake_hook(wake_hook);
        register_wake_tid_hook(wake_tid_hook);
        register_runnable_hook(runnable_hook);
        let init_task = UserTask::new(
            1,
            0,
            self.sched_id,
            empty_trap_frame(),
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

    fn switch_to_idx(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame, next: usize) {
        if next == self.active_idx {
            return;
        }
        self.charge_current();
        let prev = self.active_idx;
        let next_mem = self.tasks[next]
            .memory
            .take()
            .expect("runnable task must own a Space");
        let mut next_rt = self.tasks[next]
            .runtime
            .take()
            .expect("inactive task must own a ParentState");

        // Save outgoing task's TrapFrame, TLS, Space, and runtime state.
        self.active_mem.sync_tables();
        self.tasks[prev].frame = *frame;
        self.tasks[prev].tls = sysreg::read_tpidr_el0();
        let prev_mem = core::mem::replace(&mut self.active_mem, next_mem);
        if !self.tasks[prev].vfork_waiting {
            self.tasks[prev].memory = Some(prev_mem);
        } else {
            // Unexpected case: vfork parent should only switch while its child takes active_mem.
            self.spare.push(prev_mem);
        }
        rt.swap_process_state(&mut next_rt);
        self.tasks[prev].runtime = Some(next_rt);

        // Activate incoming task's Space, TLS, and TrapFrame.
        self.active_mem
            .activate()
            .expect("activate incoming task TTBR0");
        // SAFETY: Restore the incoming task's saved TLS pointer alongside its address space.
        unsafe { sysreg::write_tpidr_el0(self.tasks[next].tls) };
        *frame = self.tasks[next].frame;
        self.tasks[next].state = TaskState::Running;
        self.active_idx = next;

        if self.tasks[next].wait_reason != WaitReason::None {
            apply_wakeup_result(&mut self.tasks[next], frame);
        }
        self.update_ready_count();
    }

    fn switch_next(&mut self, rt: &mut KernelSyscallRuntime, frame: &mut TrapFrame) -> bool {
        let Some(next) = self.pick_next_ready_idx() else {
            return false;
        };
        let prev = self.active_idx;
        if self.tasks[prev].state == TaskState::Running {
            self.tasks[prev].state = TaskState::Ready;
        }
        // Keep scheduler current_id aligned with the chosen task.
        let target_sid = self.tasks[next].sched_id;
        for _ in 0..self.tasks.len().saturating_add(2) {
            match SCHEDULER.lock().pick_next() {
                Some(id) if id == target_sid => break,
                Some(_) => continue,
                None => break,
            }
        }
        self.switch_to_idx(rt, frame, next);
        true
    }

    pub(crate) fn wait_and_switch(
        &mut self,
        rt: &mut KernelSyscallRuntime,
        frame: &mut TrapFrame,
        req: WaitRequest,
        orig_x0: u64,
        orig_elr: u64,
        initial_ret: isize,
    ) {
        let cur = self.active_idx;
        let cur_sid = self.tasks[cur].sched_id;
        self.tasks[cur].wait_reason = req.reason;
        self.tasks[cur].wakeup_deadline_ns = req.deadline_ns;
        self.tasks[cur].blocked_orig_x0 = orig_x0;
        self.tasks[cur].blocked_orig_elr = orig_elr;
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
                let target_sid = self.tasks[next].sched_id;
                for _ in 0..self.tasks.len().saturating_add(2) {
                    match SCHEDULER.lock().pick_next() {
                        Some(id) if id == target_sid => break,
                        Some(_) => continue,
                        None => break,
                    }
                }
                self.switch_to_idx(rt, frame, next);
                return;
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

/// Called from `traps::on_irq` on a preemptive EL0 virtual timer tick.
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
