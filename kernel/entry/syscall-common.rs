//! Shared entry and exit hooks for ordinary calls and EL0 frame replacement.
//!
//! `seccomp` is applied here, once, before any handler is chosen. Handlers
//! never check it.

use super::{KernelSyscallRuntime, SECCOMP_MODE_DISABLED, SECCOMP_MODE_STRICT};
use crate::log_info;
use core::sync::atomic::{AtomicU64, Ordering};
use rusnux_linux_compat::errno::Errno;
use rusnux_net::netlink::NETLINK_KOBJECT_UEVENT;
use super::seccomp::{
    seccomp_ret_action, seccomp_ret_data, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};

static SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);

/// Number of syscalls entered since boot.
pub(crate) fn syscall_count() -> u64 {
    SYSCALL_COUNT.load(Ordering::Relaxed)
}

const SIGKILL: u32 = 9;
const SIGSYS: u32 = 31;
/// Largest `errno` that `SECCOMP_RET_ERRNO` can return.
const MAX_ERRNO: u32 = 4095;

/// What the entry code must do with a syscall once `seccomp` has seen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SyscallEntry {
    /// Run the handler.
    Run,
    /// Do not run the handler; return this value in `x0`.
    Skip(isize),
    /// Do not run the handler; the process dies with this signal.
    Kill(u32),
}

impl KernelSyscallRuntime {
    /// Counts the call and applies the `seccomp` verdict. Every syscall passes
    /// through here exactly once before it is dispatched.
    pub(crate) fn enter_syscall(&mut self, nr: usize, args: [usize; 6]) -> SyscallEntry {
        SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
        if self.seccomp.mode == SECCOMP_MODE_DISABLED {
            return SyscallEntry::Run;
        }
        let verdict = self.evaluate_seccomp(nr, args);
        let entry = match seccomp_ret_action(verdict) {
            SECCOMP_RET_ALLOW => return SyscallEntry::Run,
            SECCOMP_RET_LOG => {
                log_info!("seccomp", "pid={} syscall={} logged", self.pid, nr);
                return SyscallEntry::Run;
            }
            SECCOMP_RET_ERRNO => {
                let errno = seccomp_ret_data(verdict).min(MAX_ERRNO);
                SyscallEntry::Skip(-(errno as isize))
            }
            SECCOMP_RET_TRAP => {
                self.force_signal(SIGSYS);
                // The registers are rolled back: `x0` keeps the first argument.
                SyscallEntry::Skip(args[0] as isize)
            }
            // No tracer or notification listener can be attached.
            SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => {
                SyscallEntry::Skip(Errno::ENOSYS.as_isize())
            }
            // KILL_PROCESS, KILL_THREAD (processes have a single thread) and
            // unknown actions. Strict mode kills with SIGKILL.
            _ => {
                let sig = if self.seccomp.mode == SECCOMP_MODE_STRICT {
                    SIGKILL
                } else {
                    SIGSYS
                };
                self.exit_status = Some(128 + sig as i32);
                SyscallEntry::Kill(sig)
            }
        };
        self.seccomp.denials = self.seccomp.denials.saturating_add(1);
        entry
    }

    pub(super) fn leave_syscall(&mut self) {
        self.deliver_uevents();
    }

    /// Broadcasts queued device events to `NETLINK_KOBJECT_UEVENT` listeners.
    fn deliver_uevents(&mut self) {
        let msgs = crate::device::take_uevents();
        if msgs.is_empty() {
            return;
        }
        let mut netlink = crate::socket::NETLINK_SOCKS.lock();
        for msg in msgs {
            netlink.broadcast(NETLINK_KOBJECT_UEVENT, 1, &msg);
        }
    }
}
