//! Timer PPI routing, controller acknowledgement, EOI and first-tick diagnostics.
use crate::exceptions::{ExceptionSource, TrapFrame};
use crate::{arch_timer, barrier, irqflags, timer, usermode, Gic, InterruptController, Once};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const PROBE_TICK_MS: u64 = 25;

/// Callbacks supplied by the kernel tick and watchdog subsystems.
pub struct IrqHooks {
    /// Returns the active periodic EL0 scheduler tick interval, if running.
    pub interval_ms: fn() -> Option<u64>,
    /// Invoked on a valid periodic EL0 scheduler tick taken from user mode.
    pub on_preempt_tick: fn(&mut TrapFrame),
    /// Returns whether the watchdog has already recorded an abort reason.
    pub aborted: fn() -> bool,
    /// Clears any recorded watchdog abort reason prior to probing.
    pub clear_abort: fn(),
    /// Records a watchdog timer-storm abort (e.g. spurious IRQ during probe).
    pub timer_storm: fn(),
    /// Evaluates a watchdog tick and returns an abort code (`0` = continue).
    pub check_tick: fn(valid: bool, from_user: bool, probing: bool) -> u8,
    /// Handles a non-zero watchdog abort after EOI.
    pub abort_tick: fn(frame: &mut TrapFrame, reason: u8, probing: bool, from_user: bool),
    /// Watchdog timer re-arm interval in milliseconds.
    pub watchdog_tick_ms: u64,
    /// Abort code representing normal continuation.
    pub abort_none: u8,
    /// Abort code representing a timer storm.
    pub abort_timer_storm: u8,
}

static HOOKS: AtomicPtr<IrqHooks> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable IRQ tick and watchdog hook table.
pub fn register_hooks(hooks: &'static IrqHooks) {
    HOOKS.store(core::ptr::from_ref(hooks).cast_mut(), Ordering::Release);
}

#[inline]
fn hooks() -> Option<&'static IrqHooks> {
    let ptr = HOOKS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register_hooks` accepts only `'static` immutable `IrqHooks` tables.
        Some(unsafe { &*ptr })
    }
}

struct Route {
    gic: Gic,
    ppi: u32,
}
static ROUTE: Once<Route> = Once::new();
static PROBING: AtomicBool = AtomicBool::new(false);
static VERIFIED: AtomicBool = AtomicBool::new(false);

/// Lock-free diagnostic captured on the first watchdog IRQ tick.
#[derive(Clone, Copy, Debug)]
pub struct TimerStormDiag {
    /// Interrupt ID delivered on the first tick.
    pub intid: u32,
    /// `CNTV_CTL_EL0` before acknowledging the interrupt.
    pub ctl_pre: u64,
    /// `CNTV_CTL_EL0` after re-arming the timer.
    pub ctl_post: u64,
    /// `CNTV_TVAL_EL0` snapshot after re-arm.
    pub tval: u64,
    /// `CNTV_CVAL_EL0` snapshot after re-arm.
    pub cval: u64,
    /// `CNTVCT_EL0` counter snapshot after re-arm.
    pub count: u64,
    /// Pending PPI bitmap after re-arm.
    pub ispendr0: u32,
    /// Count of unexpected/unowned interrupts masked during the run.
    pub rapid_count: usize,
}

static IRQ_TICK_COUNT: AtomicUsize = AtomicUsize::new(0);
static STORM_RAPID_TOTAL: AtomicUsize = AtomicUsize::new(0);
static FIRST_TICK_CAPTURED: AtomicBool = AtomicBool::new(false);
static FIRST_TICK_INTID: AtomicU32 = AtomicU32::new(0);
static FIRST_TICK_ISPENDR0: AtomicU32 = AtomicU32::new(0);
static FIRST_TICK_CTL_PRE: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_CTL_POST: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_TVAL: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_CVAL: AtomicU64 = AtomicU64::new(0);
static FIRST_TICK_COUNT: AtomicU64 = AtomicU64::new(0);

/// Returns the captured first-tick timer diagnostic, if recorded.
pub fn take_timer_storm_diag() -> Option<TimerStormDiag> {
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

/// Returns the number of valid virtual timer IRQ ticks observed since the last start.
pub fn irq_tick_count() -> usize {
    IRQ_TICK_COUNT.load(Ordering::Acquire)
}

fn stop(route: &Route) {
    timer::disable_virtual_timer();
    route.gic.disable_irq(route.ppi);
    route.gic.clear_ppi_pending(route.ppi);
    barrier::dsb_sy();
    barrier::isb();
}

fn arm(route: &Route, ms: u64) -> bool {
    stop(route);
    route.gic.set_priority(route.ppi, 0x80);
    if !timer::arm_virtual_timer_cval_ms(ms) {
        stop(route);
        return false;
    }
    route.gic.enable_irq(route.ppi);
    barrier::dsb_sy();
    barrier::isb();
    if route.gic.read_ppi_pending() & (1 << route.ppi) != 0
        || arch_timer::read_cntv_ctl_el0() & 7 != 1
    {
        stop(route);
        return false;
    }
    true
}

/// Exercise the live EL1 vector twice, including EOI and re-arm, before
/// trusting this route to preempt EL0. An absent interrupt must time out.
pub fn probe(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    let saved = irqflags::disable_irq();
    let route = ROUTE.call_once(|| Route { gic, ppi: vt });
    VERIFIED.store(false, Ordering::Release);
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    if let Some(h) = hooks() {
        (h.clear_abort)();
    }
    PROBING.store(true, Ordering::Release);
    let armed = arm(route, PROBE_TICK_MS);
    if armed {
        let start = timer::ticks();
        let budget = timer::us_to_ticks(300_000);
        irqflags::enable_irq();
        for _ in 0..10_000_000 {
            let aborted = hooks().is_some_and(|h| (h.aborted)());
            if irq_tick_count() >= 2 || aborted || timer::ticks().wrapping_sub(start) >= budget {
                break;
            }
            core::hint::spin_loop();
        }
        irqflags::disable_irq();
    }
    stop(route);
    PROBING.store(false, Ordering::Release);
    let aborted = hooks().is_some_and(|h| (h.aborted)());
    let ok = armed && irq_tick_count() == 2 && !aborted;
    VERIFIED.store(ok, Ordering::Release);
    irqflags::restore_daif(saved);
    ok
}

/// Returns `true` if [`probe`] succeeded and a route is installed.
pub fn verified() -> bool {
    VERIFIED.load(Ordering::Acquire) && ROUTE.get().is_some()
}

/// Arms the watchdog timer tick route with period `ms`.
pub fn start_watchdog(ms: u64) -> bool {
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    STORM_RAPID_TOTAL.store(0, Ordering::Release);
    FIRST_TICK_CAPTURED.store(false, Ordering::Release);
    ROUTE.get().is_some_and(|route| arm(route, ms))
}

/// Arms the periodic EL0 scheduler tick route with period `interval` ms.
pub fn start_periodic(interval: u64) -> bool {
    IRQ_TICK_COUNT.store(0, Ordering::Release);
    PROBING.store(false, Ordering::Release);
    ROUTE.get().is_some_and(|route| arm(route, interval))
}

/// Disables the virtual timer and masks its PPI on the active route.
pub fn stop_timer() {
    if let Some(route) = ROUTE.get() {
        stop(route);
    }
}

/// Waits in the kernel for `us` microseconds. IRQs stay masked in EL1, so this
/// polls the counter.
pub fn idle_us(us: u64) {
    timer::delay_us(us);
}

/// Registers the interrupt controller and timer PPI pair used for preemptive EL0 ticks.
pub fn init_preempt_route(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    if timer::frequency_hz() == 0 {
        return false;
    }
    let _ = ROUTE.call_once(|| Route { gic, ppi: vt });
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    true
}

/// Primary EL1/EL0 IRQ dispatch handler registered with `exceptions::register_irq_handler`.
pub fn on_irq(frame: &mut TrapFrame, src: ExceptionSource) {
    let Some(route) = ROUTE.get() else { return };
    let gic = route.gic;
    let intid = gic.acknowledge_irq();
    // Special INTIDs are not acknowledged interrupts and require no EOI.
    if intid >= 1020 {
        // A spurious IRQ must not starve the bounded EL1 probe loop.
        if PROBING.load(Ordering::Acquire) {
            frame.spsr |= irqflags::daif::I;
            if let Some(h) = hooks() {
                (h.timer_storm)();
            }
        }
        return;
    }

    let h = hooks();
    let interval = h.and_then(|h| (h.interval_ms)());
    let from_user = src == ExceptionSource::Lower64Irq && usermode::is_user_mode_active();
    let ctl_pre = arch_timer::read_cntv_ctl_el0();
    let valid = intid == route.ppi && ctl_pre & 7 == 5;
    if let Some(interval) = interval {
        if !valid {
            // Avoid re-delivering an unowned level interrupt, without triggering a storm abort.
            gic.disable_irq(intid);
            if intid == route.ppi {
                timer::ack_virtual_timer();
            }
            gic.clear_ppi_pending(intid);
            barrier::dsb_sy();
            gic.end_of_irq(intid);
            return;
        }
        timer::ack_virtual_timer();
        IRQ_TICK_COUNT.fetch_add(1, Ordering::Relaxed);
        if !timer::arm_virtual_timer_cval_ms(interval) {
            stop(route);
            gic.end_of_irq(intid);
            return;
        }
        gic.clear_ppi_pending(route.ppi);
        barrier::dsb_sy();
        gic.end_of_irq(intid);
        if from_user {
            if let Some(h) = h {
                (h.on_preempt_tick)(frame);
            }
        }
        return;
    }
    let probing = PROBING.load(Ordering::Acquire);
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

    let abort_none = h.map_or(0, |h| h.abort_none);
    let abort_storm = h.map_or(5, |h| h.abort_timer_storm);
    let mut reason = h.map_or(abort_none, |h| (h.check_tick)(valid, from_user, probing));
    if reason == abort_none && (!probing || count < 2) {
        let ms = if probing {
            PROBE_TICK_MS
        } else {
            h.map_or(250, |h| h.watchdog_tick_ms)
        };
        if !timer::arm_virtual_timer_cval_ms(ms) {
            reason = abort_storm;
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

    if reason != abort_none || (probing && count >= 2) {
        stop(route);
    } else {
        gic.clear_ppi_pending(route.ppi);
    }
    barrier::dsb_sy();
    gic.end_of_irq(intid);
    if reason != abort_none {
        if let Some(h) = h {
            (h.abort_tick)(frame, reason, probing, from_user);
        }
    }
}
