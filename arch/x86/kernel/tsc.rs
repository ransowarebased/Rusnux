//! TSC-backed timer (Linux `arch/x86/kernel/tsc.c`).
//!
//! [`rdtsc`] and [`ticks`] read the time-stamp counter on bare-metal/UEFI and
//! return `0` on host builds. No frequency is hardcoded: wall-clock conversions
//! and delays stay inactive until [`set_frequency_hz`] gets a calibrated value
//! (UEFI stall, PIT, HPET or ACPI PM timer).

use core::sync::atomic::{AtomicU64, Ordering};

/// Virtual timer interrupt ID constant (retained for `rusnux-arch` parity).
pub const VIRTUAL_TIMER_PPI: u32 = 27;
/// Physical timer interrupt ID constant (retained for `rusnux-arch` parity).
pub const PHYSICAL_TIMER_PPI: u32 = 30;

static TSC_FREQ_HZ: AtomicU64 = AtomicU64::new(0);
static TSC_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Timer register snapshot for diagnostics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimerDiag {
    /// Control register value.
    pub ctl: u64,
    /// Countdown value.
    pub tval: u64,
    /// Compare value.
    pub cval: u64,
    /// Counter value.
    pub count: u64,
}

/// Reads the x86-64 time-stamp counter (`RDTSC`).
///
/// Returns `0` on host builds.
#[inline(always)]
pub fn rdtsc() -> u64 {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    // SAFETY: `RDTSC` is valid at ring 0 on all x86-64 CPUs (`CR4.TSD` clear).
    unsafe {
        core::arch::x86_64::_rdtsc()
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    0
}

/// Records the runtime-calibrated TSC frequency in Hz and anchors
/// [`uptime_ns`] / [`uptime_us`] / [`uptime_ms`] at the current reading.
///
/// Passing `0` clears calibration so time conversions safely return `0`.
pub fn set_frequency_hz(hz: u64) {
    if hz == 0 {
        TSC_FREQ_HZ.store(0, Ordering::Release);
        TSC_EPOCH.store(0, Ordering::Release);
    } else {
        TSC_EPOCH.store(rdtsc(), Ordering::Release);
        TSC_FREQ_HZ.store(hz, Ordering::Release);
    }
}

/// Calibrated TSC frequency in Hz (`0` until [`set_frequency_hz`] is called).
#[inline(always)]
pub fn frequency_hz() -> u64 {
    TSC_FREQ_HZ.load(Ordering::Acquire)
}

/// Monotonic counter ticks (`RDTSC` on bare-metal/UEFI; `0` on host builds).
#[inline(always)]
pub fn ticks() -> u64 {
    rdtsc()
}

/// Physical counter ticks (same source as [`ticks`] on x86-64).
#[inline(always)]
pub fn physical_ticks() -> u64 {
    rdtsc()
}

const fn ticks_to_ns_at(ticks: u64, freq_hz: u64) -> u64 {
    if freq_hz == 0 {
        return 0;
    }
    let ns = (ticks as u128) * 1_000_000_000u128 / (freq_hz as u128);
    if ns > u64::MAX as u128 {
        u64::MAX
    } else {
        ns as u64
    }
}

const fn us_to_ticks_at(us: u64, freq_hz: u64) -> u64 {
    if freq_hz == 0 {
        return 0;
    }
    let t = (us as u128) * (freq_hz as u128) / 1_000_000u128;
    if t > u64::MAX as u128 {
        u64::MAX
    } else {
        t as u64
    }
}

/// Converts ticks to nanoseconds (`0` when uncalibrated).
#[inline(always)]
pub fn ticks_to_ns(ticks: u64) -> u64 {
    ticks_to_ns_at(ticks, frequency_hz())
}

/// Converts microseconds to ticks (`0` when uncalibrated).
#[inline(always)]
pub fn us_to_ticks(us: u64) -> u64 {
    us_to_ticks_at(us, frequency_hz())
}

/// Monotonic uptime in nanoseconds since [`set_frequency_hz`] (`0` when uncalibrated).
#[inline(always)]
pub fn uptime_ns() -> u64 {
    let freq = frequency_hz();
    if freq == 0 {
        return 0;
    }
    let epoch = TSC_EPOCH.load(Ordering::Acquire);
    ticks_to_ns_at(rdtsc().wrapping_sub(epoch), freq)
}

/// Monotonic uptime in microseconds since [`set_frequency_hz`] (`0` when uncalibrated).
#[inline(always)]
pub fn uptime_us() -> u64 {
    uptime_ns() / 1_000
}

/// Monotonic uptime in milliseconds since [`set_frequency_hz`] (`0` when uncalibrated).
#[inline(always)]
pub fn uptime_ms() -> u64 {
    uptime_ns() / 1_000_000
}

/// Busy-waits for `us` microseconds using `RDTSC` (no-op when uncalibrated).
#[inline]
pub fn delay_us(us: u64) {
    let target = us_to_ticks(us);
    if target == 0 {
        return;
    }
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < target {
        crate::barrier::cpu_relax();
    }
}

/// Busy-waits for `ms` milliseconds using `RDTSC` (no-op when uncalibrated).
#[inline]
pub fn delay_ms(ms: u64) {
    delay_us(ms.saturating_mul(1_000));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uncalibrated_conversions_are_zero() {
        assert_eq!(ticks_to_ns_at(1_000_000, 0), 0);
        assert_eq!(us_to_ticks_at(500, 0), 0);
        set_frequency_hz(0);
        assert_eq!(frequency_hz(), 0);
        assert_eq!(uptime_ns(), 0);
        assert_eq!(uptime_us(), 0);
        assert_eq!(uptime_ms(), 0);
        delay_us(10);
        delay_ms(1);
    }

    #[test]
    fn conversion_math_and_saturation() {
        // 2 GHz TSC: 2_000_000 ticks = 1 ms = 1_000_000 ns.
        assert_eq!(ticks_to_ns_at(2_000_000, 2_000_000_000), 1_000_000);
        assert_eq!(us_to_ticks_at(1_000, 2_000_000_000), 2_000_000);
        // Very low frequency saturates cleanly instead of truncating.
        assert_eq!(ticks_to_ns_at(u64::MAX, 1), u64::MAX);
        assert_eq!(us_to_ticks_at(u64::MAX, 2_000_000_000), u64::MAX);
    }
}
