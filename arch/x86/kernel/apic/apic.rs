//! Local APIC in xAPIC mode and its timer (Linux `arch/x86/kernel/apic/apic.c`).
//!
//! [`setup_boot_apic_clock`] masks the legacy 8259 PICs, enables the local APIC
//! and calibrates its timer against the TSC. The timer stays stopped until
//! [`irq`](crate::irq) arms it. x2APIC mode is not supported.
// Hosted builds keep only the arithmetic, which their tests exercise.
#![cfg_attr(
    not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))),
    allow(dead_code)
)]

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// IDT vector of the APIC timer.
pub const LOCAL_TIMER_VECTOR: u8 = 48;
/// IDT vector of spurious APIC interrupts.
pub const SPURIOUS_APIC_VECTOR: u8 = 255;

/// `IA32_APIC_BASE`: x2APIC mode enabled.
const APICBASE_X2APIC: u64 = 1 << 10;
/// `IA32_APIC_BASE`: APIC globally enabled.
const APICBASE_ENABLE: u64 = 1 << 11;
const APICBASE_ADDR_MASK: u64 = 0xffff_f000;

const APIC_EOI: usize = 0xb0;
const APIC_SPIV: usize = 0xf0;
const APIC_SPIV_APIC_ENABLED: u32 = 0x100;
const APIC_LVTT: usize = 0x320;
const APIC_LVT_MASKED: u32 = 0x1_0000;
const APIC_LVT_TIMER_PERIODIC: u32 = 0x2_0000;
const APIC_TMICT: usize = 0x380;
const APIC_TMCCT: usize = 0x390;
const APIC_TDCR: usize = 0x3e0;
const APIC_TDR_DIV_16: u32 = 3;

/// Length of the calibration window.
const CALIBRATION_MS: u32 = 10;
/// Fewer timer counts in the window than this mean the timer is not running.
const MIN_CALIBRATION_COUNT: u32 = 100;

/// Address of the EOI register, read by the timer entry in `entry_64.rs`.
#[no_mangle]
static RUSNUX_X86_APIC_EOI: AtomicUsize = AtomicUsize::new(0);
/// Register page; zero until the timer is calibrated.
static APIC_MMIO: AtomicUsize = AtomicUsize::new(0);
static TICKS_PER_MS: AtomicU32 = AtomicU32::new(0);

/// Register page address for an `IA32_APIC_BASE` value: `None` unless the APIC
/// is enabled in xAPIC mode with its page below 4 GiB.
pub const fn decode_xapic_base(apicbase: u64) -> Option<usize> {
    if apicbase >> 32 != 0 || apicbase & (APICBASE_ENABLE | APICBASE_X2APIC) != APICBASE_ENABLE {
        return None;
    }
    Some((apicbase & APICBASE_ADDR_MASK) as usize)
}

/// TSC ticks in the calibration window: `None` if `tsc_hz` is too low to time it.
const fn calibration_window(tsc_hz: u64) -> Option<u64> {
    match tsc_hz / (1000 / CALIBRATION_MS as u64) {
        0 => None,
        ticks => Some(ticks),
    }
}

/// Timer counts per millisecond, from the counts `elapsed` over the calibration
/// window. `u32::MAX` means the countdown ran out.
const fn calibrate_ticks_per_ms(elapsed: u32) -> Option<u32> {
    if elapsed < MIN_CALIBRATION_COUNT || elapsed == u32::MAX {
        return None;
    }
    Some(elapsed / CALIBRATION_MS)
}

/// Initial count for a period of `ms`: `None` if it is zero or does not fit the
/// 32-bit register.
const fn timer_initial_count(ticks_per_ms: u32, ms: u64) -> Option<u32> {
    match (ticks_per_ms as u64).checked_mul(ms) {
        Some(count) if count != 0 && count <= u32::MAX as u64 => Some(count as u32),
        _ => None,
    }
}

/// Physical address of this CPU's xAPIC register page (`None` on host builds).
pub fn xapic_base() -> Option<usize> {
    #[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
    {
        // SAFETY: Ring-0 code; `IA32_APIC_BASE` exists on every x86-64 CPU.
        decode_xapic_base(unsafe { crate::msr::rdmsr(crate::msr_index::MSR_IA32_APICBASE) })
    }
    #[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
    None
}

/// Returns whether [`setup_boot_apic_clock`] calibrated the timer.
pub fn timer_calibrated() -> bool {
    TICKS_PER_MS.load(Ordering::Acquire) != 0
}

/// Masks the 8259 PICs, enables the local APIC and calibrates its timer against
/// a TSC running at `tsc_hz`. The timer is left stopped.
///
/// Returns `false` if `tsc_hz` is zero, xAPIC mode is inactive or the timer
/// does not count.
///
/// # Safety
/// Must run at ring 0 on the sole CPU with interrupts masked. The IDT must hold
/// gates for [`LOCAL_TIMER_VECTOR`] and [`SPURIOUS_APIC_VECTOR`], and the xAPIC
/// page must stay identity-mapped uncached in every address space used later.
#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub unsafe fn setup_boot_apic_clock(tsc_hz: u64) -> bool {
    use crate::io::outb;
    use crate::timer::rdtsc;

    let (Some(window), Some(base)) = (calibration_window(tsc_hz), xapic_base()) else {
        return false;
    };
    let register = |offset: usize| (base + offset) as *mut u32;
    // SAFETY: Ring 0 with interrupts masked owns the PICs, and the caller keeps
    // the register page mapped.
    let elapsed = unsafe {
        outb(0x21, 0xff);
        outb(0xa1, 0xff);
        RUSNUX_X86_APIC_EOI.store(base + APIC_EOI, Ordering::Release);
        register(APIC_SPIV)
            .write_volatile(APIC_SPIV_APIC_ENABLED | u32::from(SPURIOUS_APIC_VECTOR));
        register(APIC_LVTT).write_volatile(APIC_LVT_MASKED | u32::from(LOCAL_TIMER_VECTOR));
        register(APIC_TDCR).write_volatile(APIC_TDR_DIV_16);
        register(APIC_TMICT).write_volatile(u32::MAX);
        let start = rdtsc();
        while rdtsc().wrapping_sub(start) < window {
            crate::barrier::cpu_relax();
        }
        let elapsed = u32::MAX - register(APIC_TMCCT).read_volatile();
        register(APIC_TMICT).write_volatile(0);
        elapsed
    };
    let Some(ticks_per_ms) = calibrate_ticks_per_ms(elapsed) else {
        return false;
    };
    APIC_MMIO.store(base, Ordering::Release);
    TICKS_PER_MS.store(ticks_per_ms, Ordering::Release);
    true
}

/// Host stub: there is no APIC to set up.
///
/// # Safety
/// No-op on hosted builds.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
pub unsafe fn setup_boot_apic_clock(_tsc_hz: u64) -> bool {
    false
}

fn write(base: usize, offset: usize, value: u32) {
    // SAFETY: `APIC_MMIO` is non-zero only after `setup_boot_apic_clock`, whose
    // caller keeps the register page mapped.
    unsafe { ((base + offset) as *mut u32).write_volatile(value) };
}

/// Starts the timer with a period of `ms`, restarting a running one. Returns
/// `false`, leaving the timer as it was, if it is uncalibrated or `ms` is out of
/// range.
pub(crate) fn arm_periodic(ms: u64) -> bool {
    let base = APIC_MMIO.load(Ordering::Acquire);
    let Some(count) = timer_initial_count(TICKS_PER_MS.load(Ordering::Acquire), ms) else {
        return false;
    };
    if base == 0 {
        return false;
    }
    write(
        base,
        APIC_LVTT,
        APIC_LVT_TIMER_PERIODIC | u32::from(LOCAL_TIMER_VECTOR),
    );
    write(base, APIC_TMICT, count);
    true
}

/// Masks and stops the timer. An interrupt already pending is still delivered
/// when interrupts are next enabled.
pub(crate) fn stop_timer() {
    let base = APIC_MMIO.load(Ordering::Acquire);
    if base != 0 {
        write(
            base,
            APIC_LVTT,
            APIC_LVT_MASKED | u32::from(LOCAL_TIMER_VECTOR),
        );
        write(base, APIC_TMICT, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xapic_base_needs_enabled_xapic_mode_below_4gib() {
        // Reset value on the boot CPU: enabled, BSP flag set.
        assert_eq!(decode_xapic_base(0xfee0_0900), Some(0xfee0_0000));
        assert_eq!(decode_xapic_base(0xfee0_0800), Some(0xfee0_0000));
        // Disabled, x2APIC, x2APIC bit alone and a base above 4 GiB.
        assert_eq!(decode_xapic_base(0xfee0_0100), None);
        assert_eq!(decode_xapic_base(0xfee0_0d00), None);
        assert_eq!(decode_xapic_base(0xfee0_0500), None);
        assert_eq!(decode_xapic_base(0x1_fee0_0900), None);
        assert_eq!(decode_xapic_base(0), None);
    }

    #[test]
    fn calibration_arithmetic() {
        assert_eq!(calibration_window(2_000_000_000), Some(20_000_000));
        assert_eq!(calibration_window(100), Some(1));
        assert_eq!(calibration_window(99), None);
        assert_eq!(calibration_window(0), None);

        // A 62.5 MHz timer counts 625_000 times in 10 ms.
        assert_eq!(calibrate_ticks_per_ms(625_000), Some(62_500));
        assert_eq!(calibrate_ticks_per_ms(MIN_CALIBRATION_COUNT), Some(10));
        assert_eq!(calibrate_ticks_per_ms(MIN_CALIBRATION_COUNT - 1), None);
        assert_eq!(calibrate_ticks_per_ms(0), None);
        assert_eq!(calibrate_ticks_per_ms(u32::MAX), None);
    }

    #[test]
    fn initial_count_rejects_zero_and_overflow() {
        assert_eq!(timer_initial_count(62_500, 10), Some(625_000));
        assert_eq!(timer_initial_count(1, u64::from(u32::MAX)), Some(u32::MAX));
        assert_eq!(timer_initial_count(1, u64::from(u32::MAX) + 1), None);
        assert_eq!(timer_initial_count(62_500, u64::MAX), None);
        assert_eq!(timer_initial_count(0, 10), None);
        assert_eq!(timer_initial_count(62_500, 0), None);
    }

    #[test]
    fn host_has_no_apic() {
        assert_eq!(xapic_base(), None);
        // SAFETY: The hosted stub touches no hardware.
        assert!(!unsafe { setup_boot_apic_clock(2_000_000_000) });
        assert!(!timer_calibrated());
        assert!(!arm_periodic(10));
        stop_timer();
    }
}
