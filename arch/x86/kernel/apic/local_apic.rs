//! Local APIC and its timer (Linux `arch/x86/kernel/apic/apic.c`).
//!
//! [`setup_boot_apic_clock`] masks the legacy 8259 PICs, enables the local APIC,
//! in x2APIC mode if the CPU has it, and calibrates the APIC timer against the
//! TSC. The timer stays stopped until [`irq`](crate::irq) arms it.

use super::ApicMode;

/// IDT vector of the APIC timer.
pub const LOCAL_TIMER_VECTOR: u8 = 48;
/// IDT vector of the reschedule IPI.
pub const IPI_RESCHEDULE_VECTOR: u8 = 49;
/// IDT vector of the single-CPU function-call IPI.
pub const IPI_CALL_FUNC_VECTOR: u8 = 50;
/// IDT vector of the stop-userspace IPI.
pub const IPI_STOP_VECTOR: u8 = 51;
/// IDT vector of spurious APIC interrupts.
pub const SPURIOUS_APIC_VECTOR: u8 = 255;

/// Timer arithmetic, apart from the hardware so that hosted tests can run it.
#[cfg(any(
    test,
    all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))
))]
mod timing {
    /// Length of the calibration window.
    const CALIBRATION_MS: u32 = 10;
    /// Fewer timer counts in the window than this mean the timer is not running.
    pub(super) const MIN_CALIBRATION_COUNT: u32 = 100;

    /// TSC ticks in the calibration window: `None` if `tsc_hz` is too low to
    /// time it.
    pub(super) const fn calibration_window(tsc_hz: u64) -> Option<u64> {
        match tsc_hz / (1000 / CALIBRATION_MS as u64) {
            0 => None,
            ticks => Some(ticks),
        }
    }

    /// Timer counts per millisecond, from the counts `elapsed` over the
    /// calibration window. `u32::MAX` means the countdown ran out.
    pub(super) const fn calibrate_ticks_per_ms(elapsed: u32) -> Option<u32> {
        if elapsed < MIN_CALIBRATION_COUNT || elapsed == u32::MAX {
            return None;
        }
        Some(elapsed / CALIBRATION_MS)
    }

    /// Initial count for a wait of `us` microseconds: `None` if it is zero or
    /// does not fit the 32-bit register.
    pub(super) const fn timer_initial_count(ticks_per_ms: u32, us: u64) -> Option<u32> {
        match (ticks_per_ms as u64).checked_mul(us) {
            Some(n) if n >= 1_000 && n / 1_000 <= u32::MAX as u64 => Some((n / 1_000) as u32),
            _ => None,
        }
    }
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
mod imp {
    use super::{
        timing::{calibrate_ticks_per_ms, calibration_window, timer_initial_count},
        ApicMode, LOCAL_TIMER_VECTOR, SPURIOUS_APIC_VECTOR,
    };
    use crate::apicdef::*;
    use crate::kernel::apic::{apic_flat_64, probe_64::select_mode, x2apic_phys};
    use crate::msr::rdmsr;
    use crate::msr_index::MSR_IA32_APICBASE;
    use crate::{io::outb, processor, timer::rdtsc, Once};

    struct Apic {
        mode: ApicMode,
        ticks_per_ms: u32,
    }

    /// Set once the timer is calibrated.
    static APIC: Once<Apic> = Once::new();

    impl ApicMode {
        /// # Safety
        /// The APIC must be in this mode, and an xAPIC page must be mapped.
        unsafe fn write(self, reg: u32, value: u32) {
            // SAFETY: Forwarded caller contract.
            unsafe {
                match self {
                    Self::Xapic(base) => apic_flat_64::write(base, reg, value),
                    Self::X2apic => x2apic_phys::write(reg, value),
                }
            }
        }

        /// # Safety
        /// As for [`Self::write`].
        unsafe fn read(self, reg: u32) -> u32 {
            // SAFETY: Forwarded caller contract.
            unsafe {
                match self {
                    Self::Xapic(base) => apic_flat_64::read(base, reg),
                    Self::X2apic => x2apic_phys::read(reg),
                }
            }
        }
    }

    impl Apic {
        fn write(&self, reg: u32, value: u32) {
            // SAFETY: `APIC` is set only after `setup_boot_apic_clock` entered
            // `mode`, and its caller keeps an xAPIC page mapped.
            unsafe { self.mode.write(reg, value) };
        }

        fn arm(&self, us: u64) -> bool {
            let Some(count) = timer_initial_count(self.ticks_per_ms, us) else {
                return false;
            };
            self.write(APIC_LVTT, u32::from(LOCAL_TIMER_VECTOR));
            self.write(APIC_TMICT, count);
            true
        }
    }

    fn detect_mode() -> Option<ApicMode> {
        // SAFETY: Ring-0 code; `IA32_APIC_BASE` exists on every x86-64 CPU.
        select_mode(unsafe { rdmsr(MSR_IA32_APICBASE) }, processor::has_x2apic())
    }

    /// Physical address of the xAPIC register page, which must be mapped, or
    /// `None` if the APIC is used in x2APIC mode or not at all.
    pub fn xapic_page() -> Option<usize> {
        match detect_mode() {
            Some(ApicMode::Xapic(base)) => Some(base),
            _ => None,
        }
    }

    /// Masks the 8259 PICs, enables the local APIC and calibrates its timer
    /// against a TSC running at `tsc_hz`. The timer is left stopped.
    ///
    /// Returns the mode in use, or `None` if `tsc_hz` is too low, no mode is
    /// usable or the timer does not count.
    ///
    /// # Safety
    /// Must run once at ring 0 on the sole CPU with interrupts masked. The IDT
    /// must hold gates for [`LOCAL_TIMER_VECTOR`] and [`SPURIOUS_APIC_VECTOR`].
    /// The [`xapic_page`], if any, must stay identity-mapped uncached in every
    /// address space used later.
    pub unsafe fn setup_boot_apic_clock(tsc_hz: u64) -> Option<ApicMode> {
        let window = calibration_window(tsc_hz)?;
        let mode = detect_mode()?;
        // SAFETY: Ring 0 with interrupts masked owns the PICs and the APIC, and
        // the caller keeps the register page mapped.
        let elapsed = unsafe {
            outb(0x21, 0xff);
            outb(0xa1, 0xff);
            if mode == ApicMode::X2apic {
                x2apic_phys::enable();
            }
            mode.write(
                APIC_SPIV,
                APIC_SPIV_APIC_ENABLED | u32::from(SPURIOUS_APIC_VECTOR),
            );
            mode.write(APIC_LVTT, APIC_LVT_MASKED | u32::from(LOCAL_TIMER_VECTOR));
            mode.write(APIC_TDCR, APIC_TDR_DIV_16);
            mode.write(APIC_TMICT, u32::MAX);
            let start = rdtsc();
            while rdtsc().wrapping_sub(start) < window {
                crate::barrier::cpu_relax();
            }
            let elapsed = u32::MAX - mode.read(APIC_TMCCT);
            mode.write(APIC_TMICT, 0);
            elapsed
        };
        let ticks_per_ms = calibrate_ticks_per_ms(elapsed)?;
        APIC.call_once(|| Apic { mode, ticks_per_ms });
        Some(mode)
    }

    /// Enables the local APIC on a secondary CPU (AP), matching the mode and
    /// timer divider calibrated by the BSP, with the LVT timer masked.
    ///
    /// # Safety
    /// Must run once on the calling AP at ring 0 with interrupts masked after
    /// [`setup_boot_apic_clock`] succeeded on the BSP and the AP's IDT is loaded.
    pub unsafe fn setup_secondary_apic() -> bool {
        let Some(apic) = APIC.get() else {
            return false;
        };
        // SAFETY: Ring 0 on this AP with interrupts masked; BSP already validated mode.
        unsafe {
            if apic.mode == ApicMode::X2apic {
                x2apic_phys::enable();
            }
            apic.mode.write(
                APIC_SPIV,
                APIC_SPIV_APIC_ENABLED | u32::from(SPURIOUS_APIC_VECTOR),
            );
            apic.mode
                .write(APIC_LVTT, APIC_LVT_MASKED | u32::from(LOCAL_TIMER_VECTOR));
            apic.mode.write(APIC_TDCR, APIC_TDR_DIV_16);
            apic.mode.write(APIC_TMICT, 0);
        }
        true
    }

    /// Reads the calling CPU's Local APIC ID from hardware.
    pub fn current_apic_id() -> u32 {
        match APIC.get() {
            Some(apic) => match apic.mode {
                // SAFETY: `APIC` was initialized in x2APIC mode.
                ApicMode::X2apic => unsafe { x2apic_phys::read(APIC_ID) },
                // SAFETY: `APIC` was initialized in xAPIC mode with mapped MMIO page.
                ApicMode::Xapic(base) => unsafe { apic_flat_64::read(base, APIC_ID) >> 24 },
            },
            None => processor::initial_apic_id(),
        }
    }

    fn send_icr(apic_id: u32, icr_low: u32, has_dest: bool) -> bool {
        let Some(apic) = APIC.get() else {
            return false;
        };
        match apic.mode {
            ApicMode::X2apic => {
                // SAFETY: `APIC` is active in x2APIC mode.
                unsafe { x2apic_phys::write_icr(if has_dest { apic_id } else { 0 }, icr_low) };
                true
            }
            ApicMode::Xapic(base) => {
                // SAFETY: `APIC` is active in xAPIC mode with mapped MMIO page.
                unsafe { apic_flat_64::write_icr(base, apic_id, icr_low, has_dest) }
            }
        }
    }

    /// Sends an INIT IPI to `apic_id` (supporting both x2APIC and xAPIC).
    pub fn send_init_ipi(apic_id: u32) -> bool {
        let Some(apic) = APIC.get() else {
            return false;
        };
        match apic.mode {
            ApicMode::X2apic => {
                // Intel SDM Vol 3A Table 10-4: x2APIC INIT assert (edge, level=1).
                send_icr(apic_id, APIC_DM_INIT | APIC_INT_ASSERT, true)
            }
            ApicMode::Xapic(_) => {
                let ok = send_icr(
                    apic_id,
                    APIC_DM_INIT | APIC_INT_LEVELTRIG | APIC_INT_ASSERT,
                    true,
                );
                if ok {
                    crate::timer::delay_us(200);
                    let _ = send_icr(apic_id, APIC_DM_INIT | APIC_INT_LEVELTRIG, true);
                }
                ok
            }
        }
    }

    /// Sends a Start-Up IPI (SIPI) to `apic_id` starting at real-mode page `start_page` (`pa >> 12`).
    pub fn send_startup_ipi(apic_id: u32, start_page: u8) -> bool {
        send_icr(apic_id, APIC_DM_STARTUP | u32::from(start_page), true)
    }

    /// Sends a fixed-delivery IPI with IDT `vector` to `apic_id`.
    pub fn send_ipi_vector(apic_id: u32, vector: u8) -> bool {
        send_icr(apic_id, APIC_DM_FIXED | u32::from(vector), true)
    }

    /// Broadcasts a fixed-delivery IPI with IDT `vector` to all CPUs except self.
    pub fn broadcast_ipi_vector_others(vector: u8) -> bool {
        send_icr(0, APIC_DEST_ALLBUT | APIC_DM_FIXED | u32::from(vector), false)
    }

    /// Acknowledges the interrupt being handled.
    pub(crate) fn eoi() {
        if let Some(apic) = APIC.get() {
            apic.write(APIC_EOI, 0);
        }
    }

    /// Sets the timer to interrupt once, `us` microseconds from now, replacing
    /// what it was set to. Returns `false`, leaving it as it was, if it is
    /// uncalibrated or `us` is out of range.
    pub(crate) fn arm_oneshot(us: u64) -> bool {
        APIC.get().is_some_and(|a| a.arm(us))
    }

    /// Masks and stops the timer. An interrupt already pending is still
    /// delivered when interrupts are next enabled.
    pub(crate) fn stop_timer() {
        if let Some(apic) = APIC.get() {
            apic.write(APIC_LVTT, APIC_LVT_MASKED | u32::from(LOCAL_TIMER_VECTOR));
            apic.write(APIC_TMICT, 0);
        }
    }
}

/// Hosted stubs: there is no APIC.
#[cfg(not(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi"))))]
mod imp {
    use super::ApicMode;

    /// Always `None`.
    pub fn xapic_page() -> Option<usize> {
        None
    }

    /// Always `None`.
    ///
    /// # Safety
    /// No-op on hosted builds.
    pub unsafe fn setup_boot_apic_clock(_tsc_hz: u64) -> Option<ApicMode> {
        None
    }

    /// Always `false`.
    ///
    /// # Safety
    /// No-op on hosted builds.
    pub unsafe fn setup_secondary_apic() -> bool {
        false
    }

    /// Always `0` on hosted builds.
    pub fn current_apic_id() -> u32 {
        0
    }

    /// Always `false` on hosted builds.
    pub fn send_init_ipi(_apic_id: u32) -> bool {
        false
    }

    /// Always `false` on hosted builds.
    pub fn send_startup_ipi(_apic_id: u32, _start_page: u8) -> bool {
        false
    }

    /// Always `false` on hosted builds.
    pub fn send_ipi_vector(_apic_id: u32, _vector: u8) -> bool {
        false
    }

    /// Always `false` on hosted builds.
    pub fn broadcast_ipi_vector_others(_vector: u8) -> bool {
        false
    }

    pub(crate) fn arm_oneshot(_us: u64) -> bool {
        false
    }

    pub(crate) fn stop_timer() {}
}

#[cfg(all(target_arch = "x86_64", any(target_os = "none", target_os = "uefi")))]
pub(crate) use imp::eoi;
pub(crate) use imp::{arm_oneshot, stop_timer};
pub use imp::{
    broadcast_ipi_vector_others, current_apic_id, send_init_ipi, send_ipi_vector,
    send_startup_ipi, setup_boot_apic_clock, setup_secondary_apic, xapic_page,
};

#[cfg(test)]
mod tests {
    use super::timing::*;
    use super::*;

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
        let max = u64::from(u32::MAX);
        assert_eq!(timer_initial_count(62_500, 10_000), Some(625_000));
        assert_eq!(timer_initial_count(62_500, 50), Some(3_125));
        assert_eq!(timer_initial_count(1_000, max), Some(u32::MAX));
        assert_eq!(timer_initial_count(1_000, max + 1), None);
        assert_eq!(timer_initial_count(62_500, u64::MAX), None);
        assert_eq!(timer_initial_count(10, 99), None);
        assert_eq!(timer_initial_count(0, 10_000), None);
        assert_eq!(timer_initial_count(62_500, 0), None);
    }

    #[test]
    fn host_has_no_apic() {
        assert_eq!(xapic_page(), None);
        // SAFETY: The hosted stub touches no hardware.
        assert_eq!(unsafe { setup_boot_apic_clock(2_000_000_000) }, None);
        assert!(!arm_oneshot(1_000));
        stop_timer();
    }
}
