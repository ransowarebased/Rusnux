//! Polls the platform reset keys independently of the progress watchdog
//! (Linux `drivers/input/keyreset.c`).

use rusnux_arch::smp::BootSignal;
use rusnux_arch::timer;

static KEYS_ENABLED: BootSignal = BootSignal::new();
static KEYS_READY: BootSignal = BootSignal::new();

/// Dedicated CPU for emergency keys. `reset_requested` returns `None` while the
/// keys cannot be read. Polling never feeds the progress watchdog.
pub fn monitor(reset_requested: fn() -> Option<bool>, restart: fn() -> !) -> ! {
    while KEYS_ENABLED.load() == 0 {
        core::hint::spin_loop();
    }
    loop {
        if let Some(pressed) = reset_requested() {
            if pressed {
                restart();
            }
            KEYS_READY.publish(timer::ticks());
        }
        timer::delay_ms(25);
    }
}

/// Returns `true` when the button observer CPU heartbeat is advancing.
pub fn ready() -> bool {
    KEYS_READY.advancing()
}

/// Enables the dedicated button observer CPU and waits for readiness.
pub fn enable() -> bool {
    KEYS_ENABLED.publish(1);
    ready()
}
