//! Emergency reset requests from physical keys or a stalled boot CPU.
use crate::platform_ops;
use rusnux_arch_aarch64::psci_ctl;
use rusnux_arch_aarch64::smp::BootSignal;
use rusnux_arch_aarch64::timer;

static KEYS_ENABLED: BootSignal = BootSignal::new();
static KEYS_READY: BootSignal = BootSignal::new();

/// Reset without acquiring locks, even when the primary CPU has stopped.
pub fn emergency_restart() -> ! {
    platform_ops::try_emergency_reset();
    psci_ctl::reset_client().system_reset()
}

/// Terminal panic handler that attempts lock-free recording before resetting.
#[cold]
pub fn panic_reboot(info: &core::panic::PanicInfo<'_>) -> ! {
    rusnux_arch_aarch64::irqflags::disable_all_exceptions();
    // Never invoke a panic payload's Display implementation or block on
    // the console. Only static messages are usable in arbitrary fault context.
    let message = info.message().as_str().unwrap_or("fatal kernel error");
    platform_ops::try_record_panic(message);
    psci_ctl::reset_client().system_reset()
}

/// Dedicated CPU for emergency keys. Polling never feeds the progress watchdog.
pub fn monitor_buttons() -> ! {
    while KEYS_ENABLED.load() == 0 {
        core::hint::spin_loop();
    }
    loop {
        if let Some(pressed) = platform_ops::reset_requested() {
            if pressed {
                emergency_restart();
            }
            KEYS_READY.publish(timer::ticks());
        }
        timer::delay_ms(25);
    }
}

/// Returns `true` when the button observer CPU heartbeat is advancing.
pub fn buttons_ready() -> bool {
    KEYS_READY.advancing()
}

/// Enables the dedicated button observer CPU and waits for readiness.
pub fn enable_buttons() -> bool {
    KEYS_ENABLED.publish(1);
    buttons_ready()
}
