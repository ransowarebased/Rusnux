//! Shared task identities, run states and scheduler wait requests.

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

/// Driver-local queue or mapping identity, scoped by character major.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceKey {
    /// Driver major number.
    pub major: u32,
    /// Driver-defined instance index.
    pub instance: u32,
}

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
    /// Sleeping until a deadline (`nanosleep`) or a signal (`rt_sigsuspend`).
    Sleep {
        /// Where to store the time left if a signal ends the sleep, or zero.
        rmtp: usize,
    },
    /// Interruptible device wait that preserves the syscall result on wake.
    Device {
        /// Device queue.
        key: DeviceKey,
        /// Waiting thread.
        tid: u64,
    },
    /// Waiting for an eventfd counter to change.
    EventFd {
        /// Eventfd table slot ID.
        id: usize,
        /// `true` when waiting for room to add, `false` for a nonzero value.
        write: bool,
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
