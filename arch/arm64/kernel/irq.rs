//! Timer PPI routing, SGI/IPI dispatch, controller acknowledgement, EOI and
//! per-CPU first-tick diagnostics.
use crate::exceptions::{ExceptionSource, TrapFrame};
use crate::{arch_timer, barrier, irqflags, smp, timer, usermode, Gic, InterruptController, Once};
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

const PROBE_TICK_MS: u64 = 25;
const MIN_ONESHOT_IDLE_US: u64 = 200;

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

static IRQ_TICK_COUNT: [AtomicUsize; smp::MAX_CPUS] =
    [const { AtomicUsize::new(0) }; smp::MAX_CPUS];
static IDLE_TIMER_ARMED: [AtomicBool; smp::MAX_CPUS] =
    [const { AtomicBool::new(false) }; smp::MAX_CPUS];
static IPI_WOKEN: [AtomicBool; smp::MAX_CPUS] =
    [const { AtomicBool::new(false) }; smp::MAX_CPUS];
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

/// Returns the number of valid virtual timer IRQ ticks observed on the calling CPU
/// since the last timer start.
pub fn irq_tick_count() -> usize {
    IRQ_TICK_COUNT[smp::cpu_id()].load(Ordering::Acquire)
}

fn stop(route: &Route) {
    IDLE_TIMER_ARMED[smp::cpu_id()].store(false, Ordering::Release);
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

fn arm_oneshot_us(route: &Route, us: u64) -> bool {
    if timer::frequency_hz() == 0 {
        return false;
    }
    arch_timer::write_cntv_ctl_el0(0b11); // ENABLE | IMASK
    barrier::isb();
    let delta = timer::us_to_ticks(us).max(1);
    let target = timer::ticks().saturating_add(delta);
    arch_timer::write_cntv_cval_el0(target);
    barrier::isb();
    arch_timer::write_cntv_ctl_el0(0b01); // ENABLE
    route.gic.set_priority(route.ppi, 0x80);
    route.gic.enable_irq(route.ppi);
    barrier::dsb_sy();
    barrier::isb();
    true
}

/// Exercise the live EL1 vector twice, including EOI and re-arm, before
/// trusting this route to preempt EL0. An absent interrupt must time out.
pub fn probe(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    let saved = irqflags::disable_irq();
    smp::register_ipi_controller(gic);
    let route = ROUTE.call_once(|| Route { gic, ppi: vt });
    VERIFIED.store(false, Ordering::Release);
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    IRQ_TICK_COUNT[smp::cpu_id()].store(0, Ordering::Release);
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

/// Arms the watchdog timer tick route with period `ms` on the calling CPU.
pub fn start_watchdog(ms: u64) -> bool {
    IRQ_TICK_COUNT[smp::cpu_id()].store(0, Ordering::Release);
    STORM_RAPID_TOTAL.store(0, Ordering::Release);
    FIRST_TICK_CAPTURED.store(false, Ordering::Release);
    ROUTE.get().is_some_and(|route| arm(route, ms))
}

/// Arms the periodic EL0 scheduler tick route with period `interval` ms on the calling CPU.
pub fn start_periodic(interval: u64) -> bool {
    let cpu = smp::cpu_id();
    IRQ_TICK_COUNT[cpu].store(0, Ordering::Release);
    if cpu == 0 {
        PROBING.store(false, Ordering::Release);
    }
    ROUTE.get().is_some_and(|route| arm(route, interval))
}

/// Disables the virtual timer and masks its PPI on the calling CPU.
pub fn stop_timer() {
    if let Some(route) = ROUTE.get() {
        stop(route);
    }
}

/// Waits in the kernel for at most `us` microseconds, waking early on SGI IPIs
/// whenever this CPU's GIC interface is ready and watchdog mode is inactive.
pub fn idle_us(us: u64) {
    if us == 0 {
        return;
    }
    let cpu = smp::cpu_id();
    let Some(route) = ROUTE.get() else {
        timer::delay_us(us);
        return;
    };
    if !smp::is_cpu_ipi_ready(cpu) || (cpu == 0 && PROBING.load(Ordering::Acquire)) {
        timer::delay_us(us);
        return;
    }
    let timer_running = (arch_timer::read_cntv_ctl_el0() & 1) != 0;
    let periodic_mode = hooks().and_then(|h| (h.interval_ms)()).is_some();
    if timer_running && !periodic_mode {
        // Watchdog mode treats EL1 timer IRQs as a storm; keep IRQs masked.
        timer::delay_us(us);
        return;
    }

    let saved = irqflags::disable_irq();
    IPI_WOKEN[cpu].store(false, Ordering::Release);
    if !timer_running && us >= MIN_ONESHOT_IDLE_US && arm_oneshot_us(route, us) {
        IDLE_TIMER_ARMED[cpu].store(true, Ordering::Release);
        // WFI wakes on any pending GIC IRQ even while DAIF.I is masked (zero lost-wakeup window).
        barrier::dsb_sy();
        barrier::wfi();
        irqflags::enable_irq();
        barrier::isb();
        irqflags::disable_irq();
        if IDLE_TIMER_ARMED[cpu].swap(false, Ordering::AcqRel) {
            stop(route);
        }
        irqflags::restore_daif(saved);
        return;
    }

    let start = timer::ticks();
    let wait_ticks = timer::us_to_ticks(us);
    irqflags::enable_irq();
    while timer::ticks().wrapping_sub(start) < wait_ticks {
        if IPI_WOKEN[cpu].swap(false, Ordering::AcqRel) {
            break;
        }
        core::hint::spin_loop();
    }
    irqflags::restore_daif(saved);
}

/// Registers the interrupt controller and timer PPI pair used for IPIs and preemptive EL0 ticks.
pub fn init_preempt_route(gic: Gic, (vt, pt): (u32, u32)) -> bool {
    smp::register_ipi_controller(gic);
    if timer::frequency_hz() == 0 {
        return false;
    }
    let _ = ROUTE.call_once(|| Route { gic, ppi: vt });
    timer::disable_physical_timer();
    gic.disable_irq(pt);
    gic.clear_ppi_pending(pt);
    true
}

fn handle_sgi(gic: Gic, sgi: u8, eoi_token: u32, frame: &mut TrapFrame, from_user: bool) {
    let cpu = smp::cpu_id();
    IPI_WOKEN[cpu].store(true, Ordering::Release);
    // Complete EOI before any non-local unwind or reschedule hook.
    gic.end_of_irq_token(eoi_token);
    match sgi {
        smp::IPI_CALL_FUNC => {
            smp::handle_call_func_ipi(cpu);
        }
        smp::IPI_RESCHEDULE => {
            let _ = smp::invoke_registered_ipi_handler(sgi, cpu);
            if from_user {
                if let Some(h) = hooks() {
                    (h.on_preempt_tick)(frame);
                }
            }
        }
        smp::IPI_STOP => {
            let _ = smp::invoke_registered_ipi_handler(sgi, cpu);
            if from_user {
                // SAFETY: EOI completed above; lower-EL frame active on this CPU.
                unsafe { usermode::exit_user_mode(0) };
            }
        }
        _ => {
            let _ = smp::invoke_registered_ipi_handler(sgi, cpu);
        }
    }
}

struct IrqEvent<'a> {
    route: &'a Route,
    intid: u32,
    eoi_token: u32,
    ctl_pre: u64,
    valid: bool,
    from_user: bool,
}

fn handle_periodic_tick(
    ev: &IrqEvent<'_>,
    interval: u64,
    h: Option<&'static IrqHooks>,
    frame: &mut TrapFrame,
) {
    let gic = ev.route.gic;
    if !ev.valid {
        // Avoid re-delivering an unowned level interrupt, without triggering a storm abort.
        gic.disable_irq(ev.intid);
        if ev.intid == ev.route.ppi {
            timer::ack_virtual_timer();
        }
        gic.clear_ppi_pending(ev.intid);
        barrier::dsb_sy();
        gic.end_of_irq_token(ev.eoi_token);
        return;
    }
    timer::ack_virtual_timer();
    IRQ_TICK_COUNT[smp::cpu_id()].fetch_add(1, Ordering::Relaxed);
    smp::record_tick_on_current_cpu();
    if !timer::arm_virtual_timer_cval_ms(interval) {
        stop(ev.route);
        gic.end_of_irq_token(ev.eoi_token);
        return;
    }
    gic.clear_ppi_pending(ev.route.ppi);
    barrier::dsb_sy();
    gic.end_of_irq_token(ev.eoi_token);
    if ev.from_user {
        if let Some(h) = h {
            (h.on_preempt_tick)(frame);
        }
    }
}

fn capture_first_tick_diag(gic: Gic, intid: u32, ctl_pre: u64) {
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

fn handle_watchdog_tick(
    ev: &IrqEvent<'_>,
    h: Option<&'static IrqHooks>,
    frame: &mut TrapFrame,
) {
    let gic = ev.route.gic;
    let probing = smp::cpu_id() == 0 && PROBING.load(Ordering::Acquire);
    if !ev.valid {
        // EOI alone immediately re-delivers an unowned level interrupt.
        gic.disable_irq(ev.intid);
        STORM_RAPID_TOTAL.fetch_add(1, Ordering::Relaxed);
    }
    timer::ack_virtual_timer();
    let count = if ev.valid {
        smp::record_tick_on_current_cpu();
        IRQ_TICK_COUNT[smp::cpu_id()].fetch_add(1, Ordering::Relaxed) + 1
    } else {
        0
    };

    let abort_none = h.map_or(0, |h| h.abort_none);
    let abort_storm = h.map_or(5, |h| h.abort_timer_storm);
    let mut reason = h.map_or(abort_none, |h| (h.check_tick)(ev.valid, ev.from_user, probing));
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
        capture_first_tick_diag(gic, ev.intid, ev.ctl_pre);
    }

    if reason != abort_none || (probing && count >= 2) {
        stop(ev.route);
    } else {
        gic.clear_ppi_pending(ev.route.ppi);
    }
    barrier::dsb_sy();
    gic.end_of_irq_token(ev.eoi_token);
    if reason != abort_none {
        if let Some(h) = h {
            (h.abort_tick)(frame, reason, probing, ev.from_user);
        }
    }
}

/// Primary EL1/EL0 IRQ dispatch handler registered with `exceptions::register_irq_handler`.
pub fn on_irq(frame: &mut TrapFrame, src: ExceptionSource) {
    let Some(route) = ROUTE.get() else { return };
    let gic = route.gic;
    let (intid, eoi_token) = gic.acknowledge();
    // Special INTIDs are not acknowledged interrupts and require no EOI.
    if intid >= 1020 {
        // A spurious IRQ must not starve the bounded EL1 probe loop.
        if smp::cpu_id() == 0 && PROBING.load(Ordering::Acquire) {
            frame.spsr |= irqflags::daif::I;
            if let Some(h) = hooks() {
                (h.timer_storm)();
            }
        }
        return;
    }

    smp::record_irq_on_current_cpu();
    let from_user = src == ExceptionSource::Lower64Irq && usermode::is_user_mode_active();
    if intid < 16 {
        handle_sgi(gic, intid as u8, eoi_token, frame, from_user);
        return;
    }

    let cpu = smp::cpu_id();
    if intid == route.ppi && IDLE_TIMER_ARMED[cpu].swap(false, Ordering::AcqRel) {
        stop(route);
        gic.end_of_irq_token(eoi_token);
        return;
    }

    let h = hooks();
    let ctl_pre = arch_timer::read_cntv_ctl_el0();
    let ev = IrqEvent {
        route,
        intid,
        eoi_token,
        ctl_pre,
        valid: intid == route.ppi && ctl_pre & 7 == 5,
        from_user,
    };
    if let Some(interval) = h.and_then(|h| (h.interval_ms)()) {
        handle_periodic_tick(&ev, interval, h, frame);
        return;
    }
    handle_watchdog_tick(&ev, h, frame);
}
