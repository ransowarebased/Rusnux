use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::{boot::park_cpu, usermode};
use rusnux_kernel_core::kprintln;
use rusnux_linux_compat::dispatch::dispatch_syscall;

use super::{board, wait_ms_polling_usb, RUNTIME};

pub(super) fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    kprintln!(
        "[EXC] SYNC {:?}: ec=0x{:02x} iss=0x{:06x} elr=0x{:016x} far=0x{:016x}",
        src,
        frame.ec(),
        frame.iss(),
        frame.elr,
        frame.far
    );
    if usermode::is_user_mode_active() {
        // SAFETY: `is_user_mode_active()` guarantees a prior `enter_user_mode` call saved
        // a valid EL1 return frame to unwind into on synchronous fault from EL0.
        unsafe { usermode::exit_user_mode(-1) };
    }
    board::flush_persistent_logs();
    if board::AUTO_RESET_AFTER_SECONDS.is_some() {
        wait_ms_polling_usb(2000);
        board::emergency_reset();
    }
    park_cpu();
}

pub(super) fn on_serror_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    kprintln!(
        "[EXC] SERROR {:?}: esr=0x{:016x} elr=0x{:016x} far=0x{:016x}",
        src,
        frame.esr,
        frame.elr,
        frame.far
    );
    board::flush_persistent_logs();
    if board::AUTO_RESET_AFTER_SECONDS.is_some() {
        wait_ms_polling_usb(2000);
        board::emergency_reset();
    }
    park_cpu();
}

pub(super) fn on_svc(frame: &mut TrapFrame) -> isize {
    let mut guard = RUNTIME.lock();
    let Some(ref mut rt) = *guard else {
        return rusnux_linux_compat::errno::Errno::ENOSYS.as_isize();
    };
    dispatch_syscall(rt, frame.svc_nr(), frame.svc_args())
}
