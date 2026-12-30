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
