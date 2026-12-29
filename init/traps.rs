#[cfg(feature = "board-sm6125-ginkgo")]
use core::sync::atomic::{AtomicU64, AtomicUsize};
use core::sync::atomic::{AtomicU8, Ordering};

use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::{boot::park_cpu, usermode};
#[cfg(feature = "board-sm6125-ginkgo")]
use rusnux_arch_aarch64::timer;
use rusnux_kernel_core::kprintln;
use rusnux_linux_compat::dispatch::dispatch_syscall;

use super::{board, wait_ms_polling_usb, RUNTIME};

/// Hard cap on EL0 syscalls during early bring-up so a busy loop always unwinds cleanly.
#[cfg(feature = "board-sm6125-ginkgo")]
const MAX_EL0_SYSCALLS: usize = 512;
/// Periodic virtual timer watchdog tick interval (250 ms).
#[cfg(feature = "board-sm6125-ginkgo")]
const WATCHDOG_TICK_MS: u64 = 250;

/// Abort reasons recorded before unwinding EL0 back to EL1.
#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) const ABORT_NONE: u8 = 0;
pub(super) const ABORT_SYNC_FAULT: u8 = 1;
#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) const ABORT_SYSCALL_CAP: u8 = 2;
#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) const ABORT_TIMER_TIMEOUT: u8 = 3;
#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) const ABORT_BUTTON: u8 = 4;

#[cfg(feature = "board-sm6125-ginkgo")]
static HARD_RESET_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "board-sm6125-ginkgo")]
static EL0_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
#[cfg(feature = "board-sm6125-ginkgo")]
static EL0_SYSCALL_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(feature = "board-sm6125-ginkgo")]
static EL0_ABORT_REASON: AtomicU8 = AtomicU8::new(ABORT_NONE);
#[cfg(not(feature = "board-sm6125-ginkgo"))]
static EL0_ABORT_REASON: AtomicU8 = AtomicU8::new(0);

#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) fn arm_hard_reset_watchdog(timeout_secs: u64) {
    let freq = timer::frequency_hz();
    if freq == 0 {
        return;
    }
    let deadline = timer::ticks().saturating_add(freq.saturating_mul(timeout_secs));
    HARD_RESET_DEADLINE_TICKS.store(deadline, Ordering::Release);
    timer::arm_virtual_timer_ms(WATCHDOG_TICK_MS);
}

#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) fn begin_el0_watchdog(timeout_secs: u64) {
    EL0_SYSCALL_COUNT.store(0, Ordering::Release);
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    let freq = timer::frequency_hz();
    if freq != 0 {
        let deadline = timer::ticks().saturating_add(freq.saturating_mul(timeout_secs));
        EL0_DEADLINE_TICKS.store(deadline, Ordering::Release);
        timer::arm_virtual_timer_ms(WATCHDOG_TICK_MS);
    } else {
        EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    }
}

#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) fn end_el0_watchdog() -> u8 {
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.load(Ordering::Acquire)
}

#[cfg(feature = "board-sm6125-ginkgo")]
pub(super) fn abort_reason_str(reason: u8) -> &'static str {
    match reason {
        ABORT_NONE => "none",
        ABORT_SYNC_FAULT => "sync_fault",
        ABORT_SYSCALL_CAP => "syscall_cap",
        ABORT_TIMER_TIMEOUT => "timer_timeout",
        ABORT_BUTTON => "button",
        _ => "unknown",
    }
}

pub(super) fn on_irq(_frame: &mut TrapFrame, _src: ExceptionSource) {
    #[cfg(feature = "board-sm6125-ginkgo")]
    {
        use rusnux_arch_aarch64::gic::InterruptController;
        let gic = board::interrupt_controller();
        let intid = gic.acknowledge_irq();
        if intid == rusnux_arch_aarch64::gic::SPURIOUS_IRQ_ID {
            return;
        }
        if intid == timer::VIRTUAL_TIMER_PPI {
            timer::ack_virtual_timer();
            timer::arm_virtual_timer_ms(WATCHDOG_TICK_MS);
        }
        // Complete EOI BEFORE any unwind/reset so GICv3 never leaves PPI 27 active in ICC_AP1R.
        gic.end_of_irq(intid);

        if intid != timer::VIRTUAL_TIMER_PPI {
            return;
        }
        // Lock-free hardware button check (never takes RUNTIME or USB_DBG locks inside IRQ).
        if board::read_buttons().any_pressed() {
            EL0_ABORT_REASON.store(ABORT_BUTTON, Ordering::Release);
            board::emergency_reset();
        }
        let now = timer::ticks();
        let el0_dl = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
        if usermode::is_user_mode_active() && el0_dl != 0 && now >= el0_dl {
            EL0_DEADLINE_TICKS.store(0, Ordering::Release);
            EL0_ABORT_REASON.store(ABORT_TIMER_TIMEOUT, Ordering::Release);
            // SAFETY: `RUNTIME` and `USB_DBG` locks are not held when IRQ preempts EL0;
            // `exit_user_mode` atomically clears `USER_ACTIVE` and restores the EL1 frame.
            unsafe { usermode::exit_user_mode(-3) };
        }
        let hard_dl = HARD_RESET_DEADLINE_TICKS.load(Ordering::Acquire);
        if hard_dl != 0 && now >= hard_dl {
            board::emergency_reset();
        }
    }
}

pub(super) fn on_sync_exception(frame: &mut TrapFrame, src: ExceptionSource) {
    kprintln!(
        "[EXC] SYNC {:?}: ec=0x{:02x} iss=0x{:06x} elr=0x{:016x} far=0x{:016x} sp0=0x{:016x}",
        src,
        frame.ec(),
        frame.iss(),
        frame.elr,
        frame.far,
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
        EL0_ABORT_REASON.store(ABORT_SYNC_FAULT, Ordering::Release);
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
    let nr = frame.svc_nr();
    let args = frame.svc_args();

    #[cfg(feature = "board-sm6125-ginkgo")]
    let sc_idx = {
        let idx = EL0_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
        let el0_dl = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
        if el0_dl != 0 && timer::ticks() >= el0_dl {
            EL0_ABORT_REASON.store(ABORT_TIMER_TIMEOUT, Ordering::Release);
            // SAFETY: No locks held here; unwinds EL0 back to `run_real_el0_init`.
            unsafe { usermode::exit_user_mode(-3) };
        }
        if idx >= MAX_EL0_SYSCALLS {
            EL0_ABORT_REASON.store(ABORT_SYSCALL_CAP, Ordering::Release);
            // SAFETY: No locks held here; unwinds EL0 back to `run_real_el0_init`.
            unsafe { usermode::exit_user_mode(-2) };
        }
        idx
    };

    let ret = {
        let mut guard = RUNTIME.lock();
        let Some(ref mut rt) = *guard else {
            return rusnux_linux_compat::errno::Errno::ENOSYS.as_isize();
        };
        let r = dispatch_syscall(rt, nr, args);
        if rt.trace_enabled {
            rt.record_syscall_trace(nr, args, r);
        }
        drop(guard);
        r
    };

    // Periodically pump USB CDC-ACM and poll physical buttons after dropping RUNTIME lock.
    #[cfg(feature = "board-sm6125-ginkgo")]
    if (sc_idx & 0x0f) == 0 {
        board::poll_usb_console();
        if board::read_buttons().any_pressed() {
            EL0_ABORT_REASON.store(ABORT_BUTTON, Ordering::Release);
            board::emergency_reset();
        }
    }

    ret
}
