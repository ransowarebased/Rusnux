//! EL0 boot watchdog and lock-free timer diagnostics for the block-root path.

use crate::board;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::{sysregs, timer, usermode};

/// Hard cap on EL0 syscalls during early bring-up so a busy loop always unwinds cleanly.
const MAX_EL0_SYSCALLS: usize = 512;
/// Periodic timer watchdog tick interval (250 ms).
const WATCHDOG_TICK_MS: u64 = 250;
/// Threshold in ms below which consecutive timer IRQs are considered part of an IRQ storm.
const STORM_DELTA_MS: u64 = 20;
/// Number of consecutive rapid ticks before aborting EL0.
const STORM_CONSEC_LIMIT: usize = 3;
/// Minimum interval in ms between lock-free reset input polls inside `on_irq`.
const IRQ_BTN_POLL_MS: u64 = 100;

/// Abort reasons recorded before unwinding EL0 back to EL1.
pub(super) const ABORT_NONE: u8 = 0;
pub(super) const ABORT_SYNC_FAULT: u8 = 1;
pub(super) const ABORT_SYSCALL_CAP: u8 = 2;
pub(super) const ABORT_TIMER_TIMEOUT: u8 = 3;
pub(super) const ABORT_BUTTON: u8 = 4;
pub(super) const ABORT_TIMER_STORM: u8 = 5;

/// Lock-free snapshot of an EL0 trap frame captured on watchdog timeout or storm abort.
#[derive(Clone, Copy, Debug)]
pub(super) struct El0FaultSnapshot {
    pub elr: u64,
    pub far: u64,
    pub esr: u64,
    pub spsr: u64,
    pub sp_el0: u64,
    pub x: [u64; 9], // x0..x8
    pub fp: u64,     // x29
    pub lr: u64,     // x30
}

/// Lock-free diagnostic captured on the first watchdog IRQ tick.
#[derive(Clone, Copy, Debug)]
pub(super) struct TimerStormDiag {
    pub intid: u32,
    pub ctl_pre: u64,
    pub ctl_post: u64,
    pub tval: u64,
    pub cval: u64,
    pub count: u64,
    pub ispendr0: u32,
    pub rapid_count: usize,
    pub switched_to_phys: bool,
}

static HARD_RESET_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
static EL0_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
static EL0_SYSCALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static IRQ_TICK_COUNT: AtomicUsize = AtomicUsize::new(0);
static ACTIVE_TIMER_PPI: AtomicU32 = AtomicU32::new(timer::VIRTUAL_TIMER_PPI);
static LAST_IRQ_TICK: AtomicU64 = AtomicU64::new(0);
static LAST_BTN_POLL_TICK: AtomicU64 = AtomicU64::new(0);
static STORM_CONSEC: AtomicUsize = AtomicUsize::new(0);
static STORM_RAPID_TOTAL: AtomicUsize = AtomicUsize::new(0);
static SWITCHED_TO_PHYS: AtomicBool = AtomicBool::new(false);
static EL0_ABORT_REASON: AtomicU8 = AtomicU8::new(ABORT_NONE);

// Lock-free first-tick timer diagnostic capture.
static FIRST_TICK_CAPTURED: AtomicBool = AtomicBool::new(false);
static FIRST_TICK_INTID: AtomicU32 = AtomicU32::new(0);
static FIRST_TICK_ISPENDR0: AtomicU32 = AtomicU32::new(0);
static FIRST_TICK_CTL_PRE: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_CTL_POST: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_TVAL: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_CVAL: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_COUNT: AtomicU64 = AtomicU64::new(0);

// Lock-free atomic slots for capturing the preempted EL0 TrapFrame inside `on_irq`.
// Indices: 0=elr, 1=far, 2=esr, 3=spsr, 4=sp_el0, 5..14=x0..x8, 14=fp, 15=lr.
static TIMEOUT_FRAME_VALID: AtomicBool = AtomicBool::new(false);
static TIMEOUT_FRAME_REGS: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];

fn save_timeout_frame_lockfree(frame: &TrapFrame) {
    TIMEOUT_FRAME_REGS[0].store(frame.elr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[1].store(frame.far, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[2].store(frame.esr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[3].store(frame.spsr, Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[4].store(frame.sp_el0, Ordering::Relaxed);
    for i in 0..9 {
        TIMEOUT_FRAME_REGS[5 + i].store(frame.x[i], Ordering::Relaxed);
    }
    TIMEOUT_FRAME_REGS[14].store(frame.x[29], Ordering::Relaxed);
    TIMEOUT_FRAME_REGS[15].store(frame.x[30], Ordering::Relaxed);
    TIMEOUT_FRAME_VALID.store(true, Ordering::Release);
}

pub(super) fn take_el0_timeout_frame() -> Option<El0FaultSnapshot> {
    if !TIMEOUT_FRAME_VALID.swap(false, Ordering::AcqRel) {
        return None;
    }
    let mut x = [0u64; 9];
    for (i, slot) in x.iter_mut().enumerate() {
        *slot = TIMEOUT_FRAME_REGS[5 + i].load(Ordering::Relaxed);
    }
    Some(El0FaultSnapshot {
        elr: TIMEOUT_FRAME_REGS[0].load(Ordering::Relaxed),
        far: TIMEOUT_FRAME_REGS[1].load(Ordering::Relaxed),
        esr: TIMEOUT_FRAME_REGS[2].load(Ordering::Relaxed),
        spsr: TIMEOUT_FRAME_REGS[3].load(Ordering::Relaxed),
        sp_el0: TIMEOUT_FRAME_REGS[4].load(Ordering::Relaxed),
        x,
        fp: TIMEOUT_FRAME_REGS[14].load(Ordering::Relaxed),
        lr: TIMEOUT_FRAME_REGS[15].load(Ordering::Relaxed),
    })
}

pub(super) fn take_timer_storm_diag() -> Option<TimerStormDiag> {
    if !FIRST_TICK_CAPTURED.load(Ordering::Acquire) {
        return None;
    }
    Some(TimerStormDiag {
        intid: FIRST_TICK_INTID.load(Ordering::Relaxed),
        ctl_pre: FIRST_TICK_CTL_PRE.load(Ordering::Relaxed),
        ctl_post: FIRST_TICK_CTL_POST.load(Ordering::Relaxed),
        tval: FIRST_TICK_TVAL.load(Ordering::Relaxed),
        cval: FIRST_TICK_CVAL.load(Ordering::Relaxed),
        count: FIRST_TICK_COUNT.load(Ordering::Relaxed),
        ispendr0: FIRST_TICK_ISPENDR0.load(Ordering::Relaxed),
        rapid_count: STORM_RAPID_TOTAL.load(Ordering::Relaxed),
        switched_to_phys: SWITCHED_TO_PHYS.load(Ordering::Relaxed),
    })
}

pub(super) fn irq_tick_count() -> usize {
    IRQ_TICK_COUNT.load(Ordering::Acquire)
}

pub(super) fn active_timer_ppi() -> u32 {
    ACTIVE_TIMER_PPI.load(Ordering::Acquire)
}

pub(super) fn set_hard_reset_deadline(timeout_secs: u64) {
    let freq = timer::frequency_hz();
    if freq == 0 {
        return;
    }
    let deadline = timer::ticks().saturating_add(freq.saturating_mul(timeout_secs));
    HARD_RESET_DEADLINE_TICKS.store(deadline, Ordering::Release);
}

pub(super) fn begin_el0_watchdog(timeout_secs: u64) {
    use rusnux_arch_aarch64::gic::InterruptController;
    EL0_SYSCALL_COUNT.store(0, Ordering::Release);
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    STORM_CONSEC.store(0, Ordering::Release);
    STORM_RAPID_TOTAL.store(0, Ordering::Release);
    SWITCHED_TO_PHYS.store(false, Ordering::Release);
    FIRST_TICK_CAPTURED.store(false, Ordering::Release);
    TIMEOUT_FRAME_VALID.store(false, Ordering::Release);
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    LAST_IRQ_TICK.store(0, Ordering::Release);
    LAST_BTN_POLL_TICK.store(0, Ordering::Release);
    ACTIVE_TIMER_PPI.store(timer::VIRTUAL_TIMER_PPI, Ordering::Release);

    let gic = board::interrupt_controller();
    gic.disable_irq(timer::PHYSICAL_TIMER_PPI);
    timer::disable_physical_timer();
    gic.disable_irq(timer::VIRTUAL_TIMER_PPI);
    timer::ack_virtual_timer();
    let _ = timer::arm_virtual_timer_cval_ms(WATCHDOG_TICK_MS);
    gic.clear_ppi_pending(timer::VIRTUAL_TIMER_PPI);
    gic.set_priority(timer::VIRTUAL_TIMER_PPI, 0x80);
    gic.enable_irq(timer::VIRTUAL_TIMER_PPI);

    let freq = timer::frequency_hz();
    if freq != 0 {
        let now = timer::ticks();
        let deadline = now.saturating_add(freq.saturating_mul(timeout_secs));
        EL0_DEADLINE_TICKS.store(deadline, Ordering::Release);
    } else {
        EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    }
}

pub(super) fn end_el0_watchdog() -> u8 {
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.load(Ordering::Acquire)
}

pub(super) fn abort_reason_str(reason: u8) -> &'static str {
    match reason {
        ABORT_NONE => "none",
        ABORT_SYNC_FAULT => "sync_fault",
        ABORT_SYSCALL_CAP => "syscall_cap",
        ABORT_TIMER_TIMEOUT => "timer_timeout",
        ABORT_BUTTON => "button",
        ABORT_TIMER_STORM => "timer_storm",
        _ => "unknown",
    }
}

pub(super) fn on_irq(frame: &mut TrapFrame, _src: ExceptionSource) {
    use rusnux_arch_aarch64::gic::InterruptController;
    let gic = board::interrupt_controller();
    let intid = gic.acknowledge_irq();
    if intid == rusnux_arch_aarch64::gic::SPURIOUS_IRQ_ID {
        return;
    }
    let is_virt = intid == timer::VIRTUAL_TIMER_PPI;
    let is_phys = intid == timer::PHYSICAL_TIMER_PPI;
    if !is_virt && !is_phys {
        gic.end_of_irq(intid);
        return;
    }

    let now = timer::ticks();
    IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed);

    let ctl_pre = if is_virt {
        let d = timer::virtual_timer_diag();
        timer::ack_virtual_timer();
        d.ctl
    } else {
        let d = timer::physical_timer_diag();
        timer::ack_physical_timer();
        d.ctl
    };
    sysregs::dsb_sy();
    sysregs::isb();

    let capture_first = !FIRST_TICK_CAPTURED.load(Ordering::Relaxed);
    let ispendr0 = if capture_first {
        gic.read_ppi_pending()
    } else {
        0
    };

    // Re-arm using CVAL (mask -> write CVAL -> isb -> unmask -> dsb/isb -> poll !ISTATUS).
    let rearmed_ok = if is_virt {
        timer::arm_virtual_timer_cval_ms(WATCHDOG_TICK_MS)
    } else {
        timer::arm_physical_timer_cval_ms(WATCHDOG_TICK_MS)
    };
    let post_diag = if is_virt {
        timer::virtual_timer_diag()
    } else {
        timer::physical_timer_diag()
    };
    if capture_first {
        FIRST_TICK_INTID.store(intid, Ordering::Relaxed);
        FIRST_TICK_ISPENDR0.store(ispendr0, Ordering::Relaxed);
        FIRST_TICK_CTL_PRE.store(ctl_pre, Ordering::Relaxed);
        FIRST_TICK_CTL_POST.store(post_diag.ctl, Ordering::Relaxed);
        FIRST_TICK_TVAL.store(post_diag.tval, Ordering::Relaxed);
        FIRST_TICK_CVAL.store(post_diag.cval, Ordering::Relaxed);
        FIRST_TICK_COUNT.store(post_diag.count, Ordering::Relaxed);
        FIRST_TICK_CAPTURED.store(true, Ordering::Release);
    }

    gic.clear_ppi_pending(intid);
    // Complete EOI (includes ISB) BEFORE any unwind/reset so GICv3 clears ICC_AP1R.
    gic.end_of_irq(intid);

    // Storm detection: consecutive ticks arriving < 20 ms apart (or failed re-arm).
    let prev_tick = LAST_IRQ_TICK.swap(now, Ordering::Relaxed);
    let rapid_delta = timer::us_to_ticks(STORM_DELTA_MS * 1_000);
    let is_rapid = !rearmed_ok || (prev_tick != 0 && now.wrapping_sub(prev_tick) < rapid_delta);
    if is_rapid {
        STORM_RAPID_TOTAL.fetch_add(1, Ordering::Relaxed);
        let consec = STORM_CONSEC.fetch_add(1, Ordering::Relaxed) + 1;
        if consec >= STORM_CONSEC_LIMIT {
            STORM_CONSEC.store(0, Ordering::Relaxed);
            // NEVER switch off PPI 27 to an unverified timer while leaving EL0 running:
            // fail fast straight back to EL1 and AUTO-RESET!
            timer::disable_virtual_timer();
            timer::disable_physical_timer();
            gic.disable_irq(timer::VIRTUAL_TIMER_PPI);
            gic.disable_irq(timer::PHYSICAL_TIMER_PPI);
            gic.clear_ppi_pending(timer::VIRTUAL_TIMER_PPI);
            gic.clear_ppi_pending(timer::PHYSICAL_TIMER_PPI);
            if usermode::is_user_mode_active() {
                save_timeout_frame_lockfree(frame);
                EL0_DEADLINE_TICKS.store(0, Ordering::Release);
                EL0_ABORT_REASON.store(ABORT_TIMER_STORM, Ordering::Release);
                // SAFETY: No locks held in IRQ; `exit_user_mode` unwinds EL0 cleanly.
                unsafe { usermode::exit_user_mode(-4) };
            }
            return;
        }
    } else {
        STORM_CONSEC.store(0, Ordering::Relaxed);
    }

    // Throttled lock-free hardware button check (at most once per 100 ms).
    let btn_interval = timer::us_to_ticks(IRQ_BTN_POLL_MS * 1_000);
    let prev_btn = LAST_BTN_POLL_TICK.load(Ordering::Relaxed);
    if prev_btn == 0 || now.wrapping_sub(prev_btn) >= btn_interval {
        LAST_BTN_POLL_TICK.store(now, Ordering::Relaxed);
        if board::boot::reset_requested() {
            EL0_ABORT_REASON.store(ABORT_BUTTON, Ordering::Release);
            board::emergency_reset();
        }
    }

    let el0_dl = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
    if usermode::is_user_mode_active() && el0_dl != 0 && now >= el0_dl {
        save_timeout_frame_lockfree(frame);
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

pub(super) fn sync_fault() {
    EL0_ABORT_REASON.store(ABORT_SYNC_FAULT, Ordering::Release);
}

pub(super) fn before_syscall() -> usize {
    let idx = EL0_SYSCALL_COUNT.fetch_add(1, Ordering::Relaxed);
    let el0_dl = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
    if el0_dl != 0 && timer::ticks() >= el0_dl {
        EL0_ABORT_REASON.store(ABORT_TIMER_TIMEOUT, Ordering::Release);
        // SAFETY: No locks held here; unwinds EL0 back to the init process caller.
        unsafe { usermode::exit_user_mode(-3) };
    }
    if idx >= MAX_EL0_SYSCALLS {
        EL0_ABORT_REASON.store(ABORT_SYSCALL_CAP, Ordering::Release);
        // SAFETY: No locks held here; unwinds EL0 back to the init process caller.
        unsafe { usermode::exit_user_mode(-2) };
    }
    idx
}

pub(super) fn after_syscall(sc_idx: usize) {
    if (sc_idx & 0x0f) == 0 {
        board::boot::poll_console();
        if board::boot::reset_requested() {
            EL0_ABORT_REASON.store(ABORT_BUTTON, Ordering::Release);
            board::emergency_reset();
        }
    }
}
