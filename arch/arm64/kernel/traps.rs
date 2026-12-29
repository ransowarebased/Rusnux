//! ARM64 exception handlers bound to the kernel syscall runtime.

use crate::RUNTIME;
use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::usermode;
use rusnux_kernel_core::kprintln;
use rusnux_linux_compat::dispatch::dispatch_syscall;

use crate::{platform, watchdog};

pub(super) fn on_irq(frame: &mut TrapFrame, src: ExceptionSource) {
    if platform::on_phone() {
        watchdog::on_irq(frame, src);
    }
}

pub(super) fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    kprintln!(
        "[EXC] SYNC {:?}: ec=0x{:02x} iss=0x{:06x} elr=0x{:016x} far=0x{:016x} spsr=0x{:x} sp0=0x{:016x}",
        src,
        frame.ec(),
        frame.iss(),
        frame.elr,
        frame.far,
        frame.spsr,
        frame.sp_el0
    );
    kprintln!(
        "[EXC] x0=0x{:x} x1=0x{:x} x2=0x{:x} x3=0x{:x} x4=0x{:x} x5=0x{:x} x8=0x{:x} lr=0x{:x}",
        frame.x[0],
        frame.x[1],
        frame.x[2],
        frame.x[3],
        frame.x[4],
        frame.x[5],
        frame.x[8],
        frame.x[30]
    );
    kprintln!(
        "[EXC] x6=0x{:x} x7=0x{:x} fp=0x{:x}",
        frame.x[6],
        frame.x[7],
        frame.x[29]
    );
    if usermode::is_user_mode_active() {
        if platform::on_phone() {
            watchdog::sync_fault();
        } else if crate::userspace::child_fault(frame) {
            return;
        }
        // SAFETY: `is_user_mode_active()` guarantees a prior `enter_user_mode` call saved
        // a valid EL1 return frame to unwind into on synchronous fault from EL0.
        unsafe { usermode::exit_user_mode(-1) };
    }
    platform::fatal()
}

pub(super) fn on_serror_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    kprintln!(
        "[EXC] SERROR {:?}: esr=0x{:016x} elr=0x{:016x} far=0x{:016x}",
        src,
        frame.esr,
        frame.elr,
        frame.far
    );
    platform::fatal()
}

pub(super) fn on_svc(frame: &mut TrapFrame) -> isize {
    let nr = frame.svc_nr();
    let args = frame.svc_args();

    let sc_idx = platform::on_phone().then(watchdog::before_syscall);

    let ret = {
        let mut guard = RUNTIME.lock();
        let Some(ref mut rt) = *guard else {
            return rusnux_linux_compat::errno::Errno::ENOSYS.as_isize();
        };
        // Defer the assembly unwind until both spinlocks have been released.
        let unwind = rt.unwind_on_exit;
        rt.unwind_on_exit = false;
        let r =
            crate::userspace::syscall(frame, rt).unwrap_or_else(|| dispatch_syscall(rt, nr, args));
        rt.unwind_on_exit = unwind;
        if let Some(status) = rt.exit_status {
            drop(guard);
            // SAFETY: The active EL0 process requested exit and all runtime locks are released.
            unsafe { usermode::exit_user_mode(status) };
        }
        if rt.trace_enabled {
            rt.record_syscall_trace(nr, args, r);
        }
        drop(guard);
        r
    };

    if let Some(idx) = sc_idx {
        watchdog::after_syscall(idx);
    }

    ret
}
