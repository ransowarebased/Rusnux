//! Lazily built, IRQ-safe kernel globals.
//!
//! Each subsystem keeps its state in one of these statics. The value is built
//! on first use, and a boot self-test can park it and start from a fresh one.
//!
//! # Lock order
//!
//! Acquire locks strictly in this order. Never take an earlier lock while
//! holding a later one, and copy data out or drop a subsystem guard before
//! calling into another subsystem:
//!
//! 1. `RUNTIME` (`include/linux/sched.rs`) — active task context during SVC/boot.
//! 2. `RUN_QUEUE` (`kernel/sched/core.rs`) — EL0 task list and address spaces.
//! 3. Per-task shared structures (`Arc<IrqSafeSpinLock<...>>`):
//!    `mm` -> `files` -> `fs` -> `signal` -> `sighand`.
//! 4. Subsystem globals (leaf locks unless noted):
//!    - `SCHEDULER` (`kernel/sched/core.rs`)
//!    - `NS_TABLES` / `PIDS` (`kernel/nsproxy.rs`)
//!    - `CGROUPS` (`kernel/cgroup/cgroup.rs`)
//!    - `BPF` (`kernel/bpf/syscall.rs`) / `INET_META` (`net/core/filter.rs`)
//!    - `SELINUX` / `OBJECT_LABELS` (`security/selinux/hooks.rs`)
//!    - `RO_FS` (`fs/ext4/file.rs`)
//!    - `PIPES` (`fs/pipe.rs`) — drop before waking waiters
//!    - `MEMFDS` (`mm/memfd.rs`)
//!    - `ASHMEM` (`drivers/android/ashmem.rs`)
//!    - `EVENTFDS` (`fs/eventfd.rs`)
//!    - `UNIX_SOCKS` (`net/unix/af_unix.rs`) — drop before dropping drained FDs
//!    - `NETLINK_SOCKS` (`net/socket.rs`)
//!    - `INET_SOCKS` (`net/socket.rs`) — `INET_META` -> `INET_SOCKS` -> `CGROUPS`/`BPF` during `sk_send`
//!    - `TTY` (`drivers/tty/tty_io.rs`)
//!    - `FUTEX_QUEUE` (`kernel/futex/core.rs`) — drop before waking tasks
//!    - `TRACE` (`kernel/trace/trace_syscalls.rs`)
//!    - `NEXT_PID` (`kernel/fork.rs`)
//!    - `EXECVE_HOOK` (`fs/exec.rs`)
//!    - `MAP_PAGE_CB` / `UNMAP_PAGE_CB` / `PROTECT_PAGE_CB` (`mm/mmap.rs`)
//!    - `WAIT_MAILBOX` (`kernel/sched/core.rs`)

use core::ops::{Deref, DerefMut};
use rusnux_locking::{IrqSafeSpinLock, IrqSafeSpinLockGuard};

/// Lazily initialized, IRQ-safe kernel global.
pub struct Global<T> {
    slot: IrqSafeSpinLock<Option<T>>,
    init: fn() -> T,
}

impl<T> Global<T> {
    /// Creates a new lazily initialized global backed by `init`.
    pub const fn new(init: fn() -> T) -> Self {
        Self {
            slot: IrqSafeSpinLock::new(None),
            init,
        }
    }

    /// Locks the value. The lock is not recursive: a second `lock` of the same
    /// global while a guard is alive never returns. Note that a guard created
    /// in an `if let` or `match` scrutinee lives until the end of the block.
    pub fn lock(&self) -> GlobalGuard<'_, T> {
        let mut slot = self.slot.lock();
        slot.get_or_insert_with(self.init);
        GlobalGuard(slot)
    }

    /// Sets the live value aside until the returned guard is dropped; in the
    /// meantime the global starts over from a fresh value.
    pub fn park(&'static self) -> Parked<T> {
        let saved = self.slot.lock().take();
        Parked {
            global: self,
            saved,
        }
    }
}

/// Guard restoring a parked [`Global`] value on drop.
pub struct Parked<T: 'static> {
    global: &'static Global<T>,
    saved: Option<T>,
}

impl<T> Drop for Parked<T> {
    fn drop(&mut self) {
        // The replaced value is dropped with `self`, after the lock is gone.
        core::mem::swap(&mut *self.global.slot.lock(), &mut self.saved);
    }
}

/// Exclusive lock guard for a [`Global`].
pub struct GlobalGuard<'a, T>(IrqSafeSpinLockGuard<'a, Option<T>>);

impl<T> Deref for GlobalGuard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("global built by lock()")
    }
}

impl<T> DerefMut for GlobalGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("global built by lock()")
    }
}
