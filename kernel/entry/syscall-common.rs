//! Shared entry and exit hooks for ordinary calls and EL0 frame replacement.

use super::{KernelSyscallRuntime, SECCOMP_MODE_DISABLED};
use rusnux_arch_aarch64::usermode;
use rusnux_linux_compat::dispatch::SyscallTraceEvent;
use rusnux_linux_compat::errno::Errno;
use rusnux_net::netlink::NETLINK_KOBJECT_UEVENT;
use rusnux_security::seccomp::{
    seccomp_ret_action, seccomp_ret_data, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};

impl KernelSyscallRuntime {
    pub(super) fn enter_syscall(&mut self, event: SyscallTraceEvent) {
        self.syscall_count = self.syscall_count.saturating_add(1);
        self.seccomp_blocked = None;
        if self.seccomp_mode != SECCOMP_MODE_DISABLED {
            let verdict = self.evaluate_seccomp(event.nr, event.args);
            match seccomp_ret_action(verdict) {
                SECCOMP_RET_ALLOW | SECCOMP_RET_LOG => {}
                SECCOMP_RET_ERRNO => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    let code = seccomp_ret_data(verdict) as i32;
                    self.seccomp_blocked = Some(Errno::from_code(code).unwrap_or(Errno::EPERM));
                }
                SECCOMP_RET_TRAP => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::EPERM);
                }
                SECCOMP_RET_TRACE | SECCOMP_RET_USER_NOTIF => {
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.seccomp_blocked = Some(Errno::ENOSYS);
                }
                _ => {
                    // Covers SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, and fail-closed errors.
                    self.seccomp_denials = self.seccomp_denials.saturating_add(1);
                    self.exit_status = Some(128 + 31);
                    self.seccomp_blocked = Some(Errno::EPERM);
                    if self.unwind_on_exit && usermode::is_user_mode_active() {
                        // SAFETY: `is_user_mode_active()` is true, so an active
                        // `enter_user_mode` frame exists on this CPU to unwind.
                        unsafe { usermode::exit_user_mode(128 + 31) };
                    }
                }
            }
        }
    }

    pub(super) fn leave_syscall(&mut self, _event: SyscallTraceEvent) {
        self.seccomp_blocked = None;
        self.deliver_uevents();
    }

    /// Broadcasts queued device events to `NETLINK_KOBJECT_UEVENT` listeners.
    fn deliver_uevents(&mut self) {
        for msg in crate::device::take_uevents() {
            self.netlink_socks
                .broadcast(NETLINK_KOBJECT_UEVENT, 1, &msg);
        }
    }

    /// Apply normal syscall entry policy before replacing the exception frame.
    pub fn check_process_call(&mut self, nr: usize, args: [usize; 6]) -> Result<(), Errno> {
        self.enter_syscall(SyscallTraceEvent {
            nr,
            name: rusnux_linux_compat::syscall_nr::syscall_name(nr),
            args,
            ret: None,
        });
        self.seccomp_guard()
    }
}
