//! Emergency and panic reset paths.
use crate::platform_ops;
use rusnux_arch::power;
use rusnux_drv_input::keyreset;

pub use rusnux_drv_input::keyreset::{enable as enable_buttons, ready as buttons_ready};

/// Dedicated CPU for the emergency reset keys.
pub fn monitor_buttons() -> ! {
    keyreset::monitor(platform_ops::reset_requested, emergency_restart)
}

/// Reset without acquiring locks, even when the primary CPU has stopped.
pub fn emergency_restart() -> ! {
    platform_ops::try_emergency_reset();
    power::system_reset()
}

/// Terminal panic handler that attempts lock-free recording before resetting.
#[cold]
pub fn panic_reboot(info: &core::panic::PanicInfo<'_>) -> ! {
    rusnux_arch::irqflags::disable_all_exceptions();
    // Never invoke a panic payload's Display implementation or block on
    // the console. Only static messages are usable in arbitrary fault context.
    let message = info.message().as_str().unwrap_or("fatal kernel error");
    platform_ops::try_record_panic(message);
    power::system_reset()
}
