//! ARMv8-A Generic Timer driver (`CNTFRQ_EL0`, `CNTVCT_EL0`, `CNTV_*_EL0`).

#![no_std]

use rusnux_asm::{arch_timer, barrier};

/// Standard GIC PPI ID for the EL1 Virtual Timer (`arm,armv8-timer`).
pub const VIRTUAL_TIMER_PPI: u32 = 27;
/// Standard GIC PPI ID for the Non-secure EL1 Physical Timer.
pub const PHYSICAL_TIMER_PPI: u32 = 30;

const CNTV_CTL_ENABLE: u64 = 1 << 0;
const CNTV_CTL_IMASK: u64 = 1 << 1;
const CNTV_CTL_ISTATUS: u64 = 1 << 2;

/// Snapshot of Generic Timer control/compare/counter registers for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerDiag {
    /// `CNTV_CTL_EL0` / `CNTP_CTL_EL0`.
    pub ctl: u64,
    /// `CNTV_TVAL_EL0` / `CNTP_TVAL_EL0`.
    pub tval: u64,
    /// `CNTV_CVAL_EL0` / `CNTP_CVAL_EL0`.
    pub cval: u64,
    /// `CNTVCT_EL0` / `CNTPCT_EL0`.
    pub count: u64,
}

/// Returns the timer counter frequency in Hz (`CNTFRQ_EL0`).
#[inline(always)]
pub fn frequency_hz() -> u64 {
    arch_timer::read_cntfrq_el0()
}

/// Reads the monotonic virtual counter (`CNTVCT_EL0`).
#[inline(always)]
pub fn ticks() -> u64 {
    barrier::isb();
    arch_timer::read_cntvct_el0()
}

/// Reads the monotonic physical counter (`CNTPCT_EL0`).
#[inline(always)]
pub fn physical_ticks() -> u64 {
    barrier::isb();
    arch_timer::read_cntpct_el0()
}

/// Converts raw counter ticks to nanoseconds using 128-bit arithmetic.
#[inline]
pub fn ticks_to_ns(ticks: u64) -> u64 {
    let freq = frequency_hz();
    if freq == 0 {
        return 0;
    }
    ((u128::from(ticks) * 1_000_000_000u128) / u128::from(freq)) as u64
}

/// Converts microseconds to counter ticks.
#[inline]
pub fn us_to_ticks(us: u64) -> u64 {
    let freq = frequency_hz();
    ((u128::from(us) * u128::from(freq)) / 1_000_000u128) as u64
}

/// Monotonic uptime in nanoseconds since counter zero.
#[inline]
pub fn uptime_ns() -> u64 {
    ticks_to_ns(ticks())
}

/// Monotonic uptime in microseconds since counter zero.
#[inline]
pub fn uptime_us() -> u64 {
    uptime_ns() / 1_000
}

/// Monotonic uptime in milliseconds since counter zero.
#[inline]
pub fn uptime_ms() -> u64 {
    uptime_ns() / 1_000_000
}

/// Arms the virtual timer to fire after `delta_ticks` ticks.
#[inline]
pub fn arm_virtual_timer_ticks(delta_ticks: u32) {
    arch_timer::write_cntv_tval_el0(u64::from(delta_ticks));
    arch_timer::write_cntv_ctl_el0(CNTV_CTL_ENABLE);
    barrier::isb();
}

/// Arms the virtual timer to fire after `us` microseconds.
#[inline]
pub fn arm_virtual_timer_us(us: u64) {
    let t = us_to_ticks(us).min(i32::MAX as u64) as u32;
    arm_virtual_timer_ticks(t.max(1));
}

/// Arms the virtual timer to fire after `ms` milliseconds.
#[inline]
pub fn arm_virtual_timer_ms(ms: u64) {
    arm_virtual_timer_us(ms.saturating_mul(1_000));
}

/// True if the virtual timer interrupt condition is currently asserted.
#[inline]
pub fn virtual_timer_pending() -> bool {
    (arch_timer::read_cntv_ctl_el0() & CNTV_CTL_ISTATUS) != 0
}

/// Masks/acknowledges the virtual timer until re-armed.
#[inline]
pub fn ack_virtual_timer() {
    arch_timer::write_cntv_ctl_el0(CNTV_CTL_ENABLE | CNTV_CTL_IMASK);
    barrier::isb();
}

/// Disables the virtual timer completely.
#[inline]
pub fn disable_virtual_timer() {
    arch_timer::write_cntv_ctl_el0(0);
    barrier::isb();
}

/// Captures a snapshot of the EL1 virtual timer registers (`CNTV_*_EL0` + `CNTVCT_EL0`).
#[inline]
pub fn virtual_timer_diag() -> TimerDiag {
    barrier::isb();
    TimerDiag {
        ctl: arch_timer::read_cntv_ctl_el0(),
        tval: arch_timer::read_cntv_tval_el0(),
        cval: arch_timer::read_cntv_cval_el0(),
        count: arch_timer::read_cntvct_el0(),
    }
}

/// Arms the EL1 virtual timer using absolute `CNTV_CVAL_EL0` for `ms` milliseconds
/// from now, polling briefly until `ISTATUS` clears.
///
/// Returns `true` if `virtual_timer_pending()` cleared within the bounded spin.
#[inline]
pub fn arm_virtual_timer_cval_ms(ms: u64) -> bool {
    let freq = frequency_hz();
    if freq == 0 {
        return false;
    }
    arch_timer::write_cntv_ctl_el0(CNTV_CTL_ENABLE | CNTV_CTL_IMASK);
    barrier::isb();
    let delta = us_to_ticks(ms.saturating_mul(1_000)).max(1);
    let target = ticks().saturating_add(delta);
    arch_timer::write_cntv_cval_el0(target);
    barrier::isb();
    arch_timer::write_cntv_ctl_el0(CNTV_CTL_ENABLE);
    barrier::dsb_sy();
    barrier::isb();
    for _ in 0..200 {
        if !virtual_timer_pending() {
            return true;
        }
        core::hint::spin_loop();
    }
    !virtual_timer_pending()
}

/// True if the Non-secure EL1 physical timer interrupt condition is asserted.
#[inline]
pub fn physical_timer_pending() -> bool {
    (arch_timer::read_cntp_ctl_el0() & CNTV_CTL_ISTATUS) != 0
}

/// Masks/acknowledges the Non-secure EL1 physical timer until re-armed.
#[inline]
pub fn ack_physical_timer() {
    arch_timer::write_cntp_ctl_el0(CNTV_CTL_ENABLE | CNTV_CTL_IMASK);
    barrier::isb();
}

/// Disables the Non-secure EL1 physical timer completely.
#[inline]
pub fn disable_physical_timer() {
    arch_timer::write_cntp_ctl_el0(0);
    barrier::isb();
}

/// Captures a snapshot of the EL1 physical timer registers (`CNTP_*_EL0` + `CNTPCT_EL0`).
#[inline]
pub fn physical_timer_diag() -> TimerDiag {
    barrier::isb();
    TimerDiag {
        ctl: arch_timer::read_cntp_ctl_el0(),
        tval: arch_timer::read_cntp_tval_el0(),
        cval: arch_timer::read_cntp_cval_el0(),
        count: arch_timer::read_cntpct_el0(),
    }
}

/// Arms the Non-secure EL1 physical timer using absolute `CNTP_CVAL_EL0` for `ms`
/// milliseconds from now, polling briefly until `ISTATUS` clears.
///
/// Returns `true` if `physical_timer_pending()` cleared within the bounded spin.
#[inline]
pub fn arm_physical_timer_cval_ms(ms: u64) -> bool {
    let freq = frequency_hz();
    if freq == 0 {
        return false;
    }
    arch_timer::write_cntp_ctl_el0(CNTV_CTL_ENABLE | CNTV_CTL_IMASK);
    barrier::isb();
    let delta = us_to_ticks(ms.saturating_mul(1_000)).max(1);
    let target = physical_ticks().saturating_add(delta);
    arch_timer::write_cntp_cval_el0(target);
    barrier::isb();
    arch_timer::write_cntp_ctl_el0(CNTV_CTL_ENABLE);
    barrier::dsb_sy();
    barrier::isb();
    for _ in 0..200 {
        if !physical_timer_pending() {
            return true;
        }
        core::hint::spin_loop();
    }
    !physical_timer_pending()
}

/// Busy-waits for approximately `us` microseconds.
pub fn delay_us(us: u64) {
    let freq = frequency_hz();
    if freq == 0 {
        return;
    }
    let delta = us_to_ticks(us);
    let start = ticks();
    while ticks().wrapping_sub(start) < delta {
        core::hint::spin_loop();
    }
}

/// Busy-waits for approximately `ms` milliseconds.
pub fn delay_ms(ms: u64) {
    delay_us(ms.saturating_mul(1_000));
}
