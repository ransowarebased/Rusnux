//! Task representation, Android/Linux credentials, and round-robin scheduler.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use rusnux_arch_aarch64::TaskContext;

use crate::mm::vmm::AddressSpace;

/// Unique task/thread identifier.
pub type TaskId = u64;

/// Scheduling lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskState {
    /// Runnable and waiting in the scheduler run queue.
    Ready,
    /// Currently executing on the CPU.
    Running,
    /// Waiting on a kernel event or synchronization primitive.
    Blocked,
    /// Waiting for a timer or timeout expiry.
    Sleeping,
    /// Exited and awaiting parent reap/status collection.
    Zombie,
}
pub use crate::cred::Creds;

/// Kernel/userspace schedulable task descriptor.
#[derive(Clone, Debug)]
pub struct Task {
    /// Unique task/thread identifier.
    pub id: TaskId,
    /// Parent task ID (`0` for bootstrap/kernel root tasks).
    pub parent_id: TaskId,
    /// NUL-padded UTF-8 task name buffer (`comm`).
    pub name: [u8; 32],
    /// Number of valid bytes stored in `name`.
    pub name_len: usize,
    /// Current scheduling state.
    pub state: TaskState,
    /// Scheduling priority (Linux-style default `120`).
    pub priority: u8,
    /// POSIX/Android credentials, capabilities, and SELinux SID.
    pub creds: Creds,
    /// Saved callee-saved AArch64 context used during context switches.
    pub ctx: TaskContext,
    /// Task virtual address space descriptor.
    pub vmm: AddressSpace,
    /// Total scheduler timer ticks accumulated by this task.
    pub ticks_used: u64,
    /// Remaining ticks in the task's current preemptive timeslice.
    pub timeslice_left: u32,
    /// Exit status recorded when transitioning to [`TaskState::Zombie`].
    pub exit_code: i32,
    /// Top virtual address of the task's EL1 kernel stack.
    pub kernel_stack_top: usize,
    /// Top virtual address of the task's EL0 user stack (`0` for kernel threads).
    pub user_stack_top: usize,
    /// `true` if the task runs exclusively in EL1 without a userspace context.
    pub is_kernel_thread: bool,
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
                    self.run_queue.push_back(pid);
                }
            }
        }

        while let Some(next_id) = self.run_queue.pop_front() {
            if let Some(t) = self.tasks.iter_mut().find(|t| t.id == next_id) {
                if t.state == TaskState::Ready {
                    t.state = TaskState::Running;
                    t.timeslice_left = self.default_slice;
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
            self.need_resched = true;
        }
    }

    /// Moves a `Blocked` or `Sleeping` task back to the run queue.
    pub fn wake(&mut self, id: TaskId) -> bool {
        if let Some(t) = self.tasks.iter_mut().find(|t| t.id == id) {
            if matches!(t.state, TaskState::Blocked | TaskState::Sleeping) {
                t.state = TaskState::Ready;
                self.run_queue.push_back(id);
                return true;
            }
        }
        false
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
