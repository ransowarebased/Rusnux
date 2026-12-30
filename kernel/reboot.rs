//! Emergency reset requests from physical keys or a stalled boot CPU.
use crate::platform;
use rusnux_arch_aarch64::smp::BootSignal;
use rusnux_arch_aarch64::timer;

static KEYS_ENABLED: BootSignal = BootSignal::new();
static KEYS_READY: BootSignal = BootSignal::new();

/// Reset without acquiring locks, even when the primary CPU has stopped.
pub(super) fn emergency_restart() -> ! {
    platform::try_emergency_reset();
    crate::psci::reset_client().system_reset()
}

/// Terminal panic handler that attempts lock-free recording before resetting.
#[cold]
pub(super) fn panic_reboot(info: &core::panic::PanicInfo<'_>) -> ! {
    rusnux_arch_aarch64::irqflags::disable_all_exceptions();
    // Never invoke a panic payload's Display implementation or block on
    // the console. Only static messages are usable in arbitrary fault context.
    let message = info.message().as_str().unwrap_or("fatal kernel error");
    platform::try_record_panic(message);
    crate::psci::reset_client().system_reset()
}

/// Dedicated CPU for emergency keys. Polling never feeds the progress watchdog.
pub(super) fn monitor_buttons() -> ! {
    while KEYS_ENABLED.load() == 0 {
        core::hint::spin_loop();
    }
    loop {
        if let Some(pressed) = platform::reset_requested() {
            if pressed {
                emergency_restart();
            }
            KEYS_READY.publish(timer::ticks());
        }
        timer::delay_ms(25);
    }
}

pub(super) fn buttons_ready() -> bool {
    KEYS_READY.advancing()
}

pub(super) fn enable_buttons() -> bool {
    KEYS_ENABLED.publish(1);
    buttons_ready()
}
