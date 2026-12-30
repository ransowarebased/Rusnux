#![no_std]
//! Destructive reset scenarios selected explicitly by boot parameters.
use rusnux_arch_aarch64::{irqflags, timer};
use rusnux_kernel_core::watchdog::{heartbeat, progress, TIMEOUT_MS};
use rusnux_kernel_core::{log_info, log_warn, platform_ops, reboot};

/// Keep the software watchdog alive without reloading the hardware under test.
pub fn test_hardware() -> ! {
    log_info!("recovery", "WDT test: bite 3s, PSCI fallback 6s");
    platform_ops::arm_hw_watchdog(2, 3);
    for _ in 0..6 {
        heartbeat();
        platform_ops::wait_ms(1000);
    }
    log_warn!("recovery", "WDT did not reset, using PSCI");
    reboot::emergency_restart();
}

/// Verify sustained progress after the boot CPU has enabled its cache,
/// then deliberately stop the heartbeat to exercise the same supervisor.
pub fn test_heartbeat(seconds: u64) -> ! {
    let supervised = platform_ops::info().supervised_boot;
    for elapsed in 0..seconds {
        progress();
        if supervised {
            log_info!("recovery", "heartbeat {}/{}s", elapsed, seconds);
        }
        platform_ops::wait_ms(1000);
    }
    log_info!("recovery", "heartbeat healthy for {}s", seconds);
    test_reset()
}

/// Test with IRQs masked and no boot CPU services. Keep a bounded PSCI
/// fallback in case firmware refuses a reset originating from a secondary.
pub fn test_reset() -> ! {
    irqflags::disable_all_exceptions();
    log_info!(
        "recovery",
        "reset test: primary stopped, IRQ masked, heartbeat timeout 3s"
    );
    progress();
    timer::delay_ms(TIMEOUT_MS + 2_000);
    log_warn!("recovery", "FAILED secondary reset, primary fallback");
    reboot::emergency_restart();
}
