//! Poll the platform reset keys independently of the progress watchdog.
use crate::{platform_ops, reboot::emergency_restart};
use rusnux_arch::smp::BootSignal;
use rusnux_arch::timer;

static KEYS_ENABLED: BootSignal = BootSignal::new();
static KEYS_READY: BootSignal = BootSignal::new();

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
