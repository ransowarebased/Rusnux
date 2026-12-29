//! EL0 boot watchdog and lock-free timer diagnostics for the block-root path.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use rusnux_arch_aarch64::exceptions::{ExceptionSource, TrapFrame};
use rusnux_arch_aarch64::{sysregs, timer, usermode};
use rusnux_arch_aarch64::{GicV2, GicV3, InterruptController, Once};

/// Version-neutral interrupt controller handle supporting both GICv2 and GICv3.
#[derive(Clone, Copy, Debug)]
pub(super) enum Gic {
    V2(GicV2),
    V3(GicV3),
}

impl Gic {
    fn read_ppi_pending(&self) -> u32 {
        match self {
            Self::V2(g) => g.read_ppi_pending(),
            Self::V3(g) => g.read_ppi_pending(),
        }
    }

    fn clear_ppi_pending(&self, intid: u32) {
        match self {
            Self::V2(g) => g.clear_ppi_pending(intid),
            Self::V3(g) => g.clear_ppi_pending(intid),
        }
    }
}

impl InterruptController for Gic {
    fn init_distributor(&self) {
        match self {
            Self::V2(g) => g.init_distributor(),
            Self::V3(g) => g.init_distributor(),
        }
    }

    fn init_cpu_interface(&self) {
        match self {
            Self::V2(g) => g.init_cpu_interface(),
            Self::V3(g) => g.init_cpu_interface(),
        }
    }

    fn enable_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.enable_irq(intid),
            Self::V3(g) => g.enable_irq(intid),
        }
    }

    fn disable_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.disable_irq(intid),
            Self::V3(g) => g.disable_irq(intid),
        }
    }

    fn set_priority(&self, intid: u32, priority: u8) {
        match self {
            Self::V2(g) => g.set_priority(intid, priority),
            Self::V3(g) => g.set_priority(intid, priority),
        }
    }

    fn set_trigger(&self, intid: u32, mode: rusnux_arch_aarch64::TriggerMode) {
        match self {
            Self::V2(g) => g.set_trigger(intid, mode),
            Self::V3(g) => g.set_trigger(intid, mode),
        }
    }

    fn set_target_cpu(&self, intid: u32, target: u64) {
        match self {
            Self::V2(g) => g.set_target_cpu(intid, target),
            Self::V3(g) => g.set_target_cpu(intid, target),
        }
    }

    fn acknowledge_irq(&self) -> u32 {
        match self {
            Self::V2(g) => g.acknowledge_irq(),
            Self::V3(g) => g.acknowledge_irq(),
        }
    }

    fn end_of_irq(&self, intid: u32) {
        match self {
            Self::V2(g) => g.end_of_irq(intid),
            Self::V3(g) => g.end_of_irq(intid),
        }
    }

    fn send_sgi(&self, intid: u8, target_list: u16, aff1: u8) {
        match self {
            Self::V2(g) => g.send_sgi(intid, target_list, aff1),
            Self::V3(g) => g.send_sgi(intid, target_list, aff1),
        }
    }
}

/// Hard cap on EL0 syscalls during early bring-up so a busy loop always unwinds cleanly.
const MAX_EL0_SYSCALLS: usize = 512;
/// Periodic timer watchdog tick interval (250 ms).
const WATCHDOG_TICK_MS: u64 = 250;
const PROBE_TICK_MS: u64 = 25;
/// Default preemptive EL0 scheduler tick interval (10 ms).
pub(super) const DEFAULT_PREEMPT_TICK_MS: u64 = 10;

struct Route {
    gic: Gic,
    ppi: u32,
}
static ROUTE: Once<Route> = Once::new();
static PROBING: AtomicBool = AtomicBool::new(false);
static VERIFIED: AtomicBool = AtomicBool::new(false);
static PREEMPT_MODE: AtomicBool = AtomicBool::new(false);
static PREEMPT_TICK_INTERVAL_MS: AtomicU64 = AtomicU64::new(DEFAULT_PREEMPT_TICK_MS);

/// Abort reasons recorded before unwinding EL0 back to EL1.
pub(super) const ABORT_NONE: u8 = 0;
pub(super) const ABORT_SYNC_FAULT: u8 = 1;
pub(super) const ABORT_SYSCALL_CAP: u8 = 2;
pub(super) const ABORT_TIMER_TIMEOUT: u8 = 3;
pub(super) const ABORT_TIMER_STORM: u8 = 5;
pub(super) const ABORT_GUARD_UNAVAILABLE: u8 = 6;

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
}

static EL0_DEADLINE_TICKS: AtomicU64 = AtomicU64::new(0);
static EL0_SYSCALL_COUNT: AtomicUsize = AtomicUsize::new(0);
static IRQ_TICK_COUNT: AtomicUsize = AtomicUsize::new(0);
static STORM_RAPID_TOTAL: AtomicUsize = AtomicUsize::new(0);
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
    })
}

pub(super) fn irq_tick_count() -> usize {
    IRQ_TICK_COUNT.load(Ordering::Acquire)
}

fn stop(route: &Route) {
    timer::disable_virtual_timer();
    route.gic.disable_irq(route.ppi);
    route.gic.clear_ppi_pending(route.ppi);
    sysregs::dsb_sy();
    sysregs::isb();
}

fn arm(route: &Route, ms: u64) -> bool {
    stop(route);
    route.gic.set_priority(route.ppi, 0x80);
    if !timer::arm_virtual_timer_cval_ms(ms) {
        stop(route);
        return false;
    }
    route.gic.enable_irq(route.ppi);
    sysregs::dsb_sy();
    sysregs::isb();
    if route.gic.read_ppi_pending() & (1 << route.ppi) != 0 || sysregs::read_cntv_ctl_el0() & 7 != 1
    {
        stop(route);
        return false;
    }
    true
}

/// Exercise the live EL1 vector twice, including EOI and re-arm, before
/// trusting this route to preempt EL0. An absent interrupt must time out.
pub(super) fn probe(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    let saved = sysregs::disable_irq();
    let route = ROUTE.call_once(|| Route { gic, ppi: vt });
    VERIFIED.store(false, Ordering::Release);
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    PROBING.store(true, Ordering::Release);
    let armed = arm(route, PROBE_TICK_MS);
    if armed {
        let start = timer::ticks();
        let budget = timer::us_to_ticks(300_000);
        sysregs::enable_irq();
        for _ in 0..10_000_000 {
            if irq_tick_count() >= 2
                || EL0_ABORT_REASON.load(Ordering::Acquire) != ABORT_NONE
                || timer::ticks().wrapping_sub(start) >= budget
            {
                break;
            }
            core::hint::spin_loop();
        }
        sysregs::disable_irq();
    }
    stop(route);
    PROBING.store(false, Ordering::Release);
    let ok =
        armed && irq_tick_count() == 2 && EL0_ABORT_REASON.load(Ordering::Acquire) == ABORT_NONE;
    VERIFIED.store(ok, Ordering::Release);
    sysregs::restore_daif(saved);
    ok
}

pub(super) fn begin_el0_watchdog(timeout_ms: u64) -> bool {
    let Some(route) = ROUTE.get() else {
        return false;
    };
    if !VERIFIED.load(Ordering::Acquire) {
        return false;
    }
    EL0_SYSCALL_COUNT.store(0, Ordering::Release);
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    STORM_RAPID_TOTAL.store(0, Ordering::Release);
    FIRST_TICK_CAPTURED.store(false, Ordering::Release);
    TIMEOUT_FRAME_VALID.store(false, Ordering::Release);
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    if !arm(route, WATCHDOG_TICK_MS) {
        return false;
    }
    let deadline = timer::ticks().saturating_add(timer::us_to_ticks(timeout_ms * 1000));
    EL0_DEADLINE_TICKS.store(deadline, Ordering::Release);
    true
}

pub(super) fn end_el0_watchdog() -> u8 {
    if let Some(route) = ROUTE.get() {
        stop(route);
    }
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.load(Ordering::Acquire)
}

/// Registers the interrupt controller and timer PPI pair used for preemptive EL0 ticks.
///
/// Separate from [`probe`] so generic interactive EL0 execution works on both GICv2 and
/// GICv3 without altering the recovery watchdog storm/timeout semantics.
pub(super) fn init_preempt_route(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    if timer::frequency_hz() == 0 {
        return false;
    }
    let _ = ROUTE.call_once(|| Route { gic, ppi: vt });
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    true
}

/// Arms periodic virtual timer ticks for preemptive EL0 scheduling.
pub(super) fn begin_el0_preempt(tick_ms: u64) -> bool {
    let Some(route) = ROUTE.get() else {
        return false;
    };
    let interval = tick_ms.max(1);
    PREEMPT_TICK_INTERVAL_MS.store(interval, Ordering::Release);
    EL0_DEADLINE_TICKS.store(0, Ordering::Release);
    EL0_ABORT_REASON.store(ABORT_NONE, Ordering::Release);
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    PROBING.store(false, Ordering::Release);
    PREEMPT_MODE.store(true, Ordering::Release);
    if !arm(route, interval) {
        PREEMPT_MODE.store(false, Ordering::Release);
        return false;
    }
    true
}

/// Stops preemptive EL0 timer ticks and disables preempt mode.
pub(super) fn end_el0_preempt() {
    PREEMPT_MODE.store(false, Ordering::Release);
    if let Some(route) = ROUTE.get() {
        stop(route);
    }
}

pub(super) fn abort_reason_str(reason: u8) -> &'static str {
    match reason {
        ABORT_NONE => "none",
        ABORT_SYNC_FAULT => "sync_fault",
        ABORT_SYSCALL_CAP => "syscall_cap",
        ABORT_TIMER_TIMEOUT => "timer_timeout",
        ABORT_TIMER_STORM => "timer_storm",
        ABORT_GUARD_UNAVAILABLE => "guard_unavailable",
        _ => "unknown",
    }
}

pub(super) fn on_irq(frame: &mut TrapFrame, src: ExceptionSource) {
    let Some(route) = ROUTE.get() else { return };
    let gic = route.gic;
    let intid = gic.acknowledge_irq();
    // Special INTIDs are not acknowledged interrupts and require no EOI.
    if intid >= 1020 {
        // A spurious IRQ must not starve the bounded EL1 probe loop.
        if PROBING.load(Ordering::Acquire) {
            frame.spsr |= sysregs::daif::I;
            EL0_ABORT_REASON.store(ABORT_TIMER_STORM, Ordering::Release);
        }
        return;
    }
    if PREEMPT_MODE.load(Ordering::Acquire) {
        let from_user = src == ExceptionSource::Lower64Irq && usermode::is_user_mode_active();
        let ctl_pre = sysregs::read_cntv_ctl_el0();
        let valid = intid == route.ppi && ctl_pre & 7 == 5;
        if !valid {
            // Avoid re-delivering an unowned level interrupt, without triggering a storm abort.
            gic.disable_irq(intid);
            if intid == route.ppi {
                timer::ack_virtual_timer();
            }
            gic.clear_ppi_pending(intid);
            sysregs::dsb_sy();
            gic.end_of_irq(intid);
            return;
        }
        timer::ack_virtual_timer();
        IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed);
        let interval = PREEMPT_TICK_INTERVAL_MS.load(Ordering::Relaxed).max(1);
        if !timer::arm_virtual_timer_cval_ms(interval) {
            stop(route);
            gic.end_of_irq(intid);
            return;
        }
        gic.clear_ppi_pending(route.ppi);
        sysregs::dsb_sy();
        gic.end_of_irq(intid);
        if from_user {
            rusnux_kernel_core::task::on_timer_tick(frame);
        }
        return;
    }
    let probing = PROBING.load(Ordering::Acquire);
    let from_user = src == ExceptionSource::Lower64Irq && usermode::is_user_mode_active();
    let ctl_pre = sysregs::read_cntv_ctl_el0();
    let valid = intid == route.ppi && ctl_pre & 7 == 5;
    if !valid {
        // EOI alone immediately re-delivers an unowned level interrupt.
        gic.disable_irq(intid);
        STORM_RAPID_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    timer::ack_virtual_timer();
    let count = if valid {
        IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        0
    };
    let deadline = EL0_DEADLINE_TICKS.load(Ordering::Acquire);
    let expired = !probing && (deadline == 0 || timer::ticks() >= deadline);
    let mut reason = ABORT_NONE;
    if !valid || (!probing && !from_user) {
        reason = ABORT_TIMER_STORM;
    } else if expired {
        reason = ABORT_TIMER_TIMEOUT;
    } else if !probing || count < 2 {
        let ms = if probing {
            PROBE_TICK_MS
        } else {
            WATCHDOG_TICK_MS
        };
        if !timer::arm_virtual_timer_cval_ms(ms) {
            reason = ABORT_TIMER_STORM;
        }
    }
    if !probing && !FIRST_TICK_CAPTURED.load(Ordering::Relaxed) {
        let post_diag = timer::virtual_timer_diag();
        let ispendr0 = gic.read_ppi_pending();
        FIRST_TICK_INTID.store(intid, Ordering::Relaxed);
        FIRST_TICK_ISPENDR0.store(ispendr0, Ordering::Relaxed);
        FIRST_TICK_CTL_PRE.store(ctl_pre, Ordering::Relaxed);
        FIRST_TICK_CTL_POST.store(post_diag.ctl, Ordering::Relaxed);
        FIRST_TICK_TVAL.store(post_diag.tval, Ordering::Relaxed);
        FIRST_TICK_CVAL.store(post_diag.cval, Ordering::Relaxed);
        FIRST_TICK_COUNT.store(post_diag.count, Ordering::Relaxed);
        FIRST_TICK_CAPTURED.store(true, Ordering::Release);
    }

    if reason != ABORT_NONE || (probing && count >= 2) {
        stop(route);
    } else {
        gic.clear_ppi_pending(route.ppi);
    }
    sysregs::dsb_sy();
    gic.end_of_irq(intid);
    if reason != ABORT_NONE {
        EL0_ABORT_REASON.store(reason, Ordering::Release);
        if probing {
            frame.spsr |= sysregs::daif::I;
        }
        if from_user {
            save_timeout_frame_lockfree(frame);
            // SAFETY: Lower EL vector only, EOI complete, no locks held.
            unsafe {
                usermode::exit_user_mode(if reason == ABORT_TIMER_TIMEOUT {
                    -3
                } else {
                    -4
                })
            };
        }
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
    // The dispatch finished and released its locks. IRQ ticks alone never count.
    crate::recovery::progress();
    if (sc_idx & 0x0f) == 0 {
        crate::platform::poll_console();
    }
}
