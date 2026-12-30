//! Generic platform capability flags and boot-time operation hooks.
//!
//! Keeps core kernel, memory, watchdog, and reboot modules independent of
//! board-selection code and optional board crates.

use core::sync::atomic::{AtomicPtr, Ordering};

/// Static description of platform capabilities and early boot policy.
#[derive(Clone, Copy, Debug, Default)]
pub struct PlatformInfo {
    /// Platform requires early MMU, hardware watchdog, and supervisor CPU before console init.
    pub supervised_boot: bool,
    /// Boot CPU is the sole owner of the syscall runtime during EL0 SVC handling.
    pub sole_runtime_owner: bool,
    /// Run the stuck-loop EL0 timeout probe during self-test (`b .`).
    pub probe_el0_timeout: bool,
    /// Route recoverable EL0 faults to the userspace child runner.
    pub route_child_faults: bool,
    /// Platform exposes a polled hardware reset-button observer CPU.
    pub has_button_observer: bool,
    /// Optional automatic warm-reset countdown (seconds) after diagnostics complete.
    pub auto_reset_seconds: Option<u64>,
    /// Contiguous RAM window `(base, size)` used by identity-mapped user runners.
    pub ram_window: Option<(usize, usize)>,
    /// Enable the short heartbeat test option (`rusnux.heartbeat-test=short`).
    pub allow_short_heartbeat: bool,
    /// Expect an external initramfs passed via firmware DT `/chosen`.
    pub load_initrd: bool,
}

/// Callback table registered by the active platform selector at boot.
pub struct PlatformOps {
    /// Returns static platform capability flags.
    pub info: fn() -> PlatformInfo,
    /// Returns target CPU MPIDRs for early SMP recovery bring-up.
    pub cpu_mpidrs: fn() -> &'static [u64],
    /// Services the early console transport (lock-free or bounded poll).
    pub poll_console: fn(),
    /// Reloads the platform hardware watchdog, if present.
    pub pet_hw_watchdog: fn(),
    /// Arms the platform hardware watchdog, if present.
    pub arm_hw_watchdog: fn(bark_secs: u32, bite_secs: u32),
    /// Waits for `ms` milliseconds while keeping console and recovery paths alive.
    pub wait_ms: fn(ms: u64),
    /// Checks whether a hardware emergency reset button is pressed.
    pub reset_requested: fn() -> Option<bool>,
    /// Invokes a platform-specific emergency reset when available.
    pub try_emergency_reset: fn(),
    /// Records a panic marker without waiting on console locks (may reset).
    pub try_record_panic: fn(message: &str),
    /// Notifies the platform layer that the early kernel MMU is now active.
    pub notify_mmu_enabled: fn(),
    /// Iterates MMIO ranges `(base, size)` to identity-map.
    pub for_each_mmio: fn(&mut dyn FnMut(usize, usize)),
    /// Iterates reserved non-cacheable ranges `(base, size)` to identity-map.
    pub for_each_non_cacheable: fn(&mut dyn FnMut(usize, usize)),
}

static OPS: AtomicPtr<PlatformOps> = AtomicPtr::new(core::ptr::null_mut());

/// Installs the immutable platform operation table for the lifetime of the kernel.
pub fn register(ops: &'static PlatformOps) {
    OPS.store(core::ptr::from_ref(ops).cast_mut(), Ordering::Release);
}

fn ops() -> Option<&'static PlatformOps> {
    let ptr = OPS.load(Ordering::Acquire);
    if ptr.is_null() {
        None
    } else {
        // SAFETY: `register` accepts only `'static` references to immutable `PlatformOps`.
        Some(unsafe { &*ptr })
    }
}

/// Returns static platform capabilities for the bound machine.
pub fn info() -> PlatformInfo {
    ops().map_or_else(PlatformInfo::default, |o| (o.info)())
}

/// Returns target CPU MPIDRs for early SMP recovery bring-up.
pub fn cpu_mpidrs() -> &'static [u64] {
    ops().map_or(&[], |o| (o.cpu_mpidrs)())
}

/// Services the early console transport, if a platform is registered.
pub fn poll_console() {
    if let Some(o) = ops() {
        (o.poll_console)();
    }
}

/// Reloads the platform hardware watchdog, if present.
pub fn pet_hw_watchdog() {
    if let Some(o) = ops() {
        (o.pet_hw_watchdog)();
    }
}

/// Arms the platform hardware watchdog, if present.
pub fn arm_hw_watchdog(bark_secs: u32, bite_secs: u32) {
    if let Some(o) = ops() {
        (o.arm_hw_watchdog)(bark_secs, bite_secs);
    }
}

/// Waits for `ms` milliseconds while keeping console and recovery paths alive.
pub fn wait_ms(ms: u64) {
    if let Some(o) = ops() {
        (o.wait_ms)(ms);
    } else {
        rusnux_arch_aarch64::timer::delay_ms(ms);
    }
}

/// Checks whether a hardware emergency reset button is pressed.
pub fn reset_requested() -> Option<bool> {
    ops().and_then(|o| (o.reset_requested)())
}

/// Invokes a platform-specific emergency reset when available.
pub fn try_emergency_reset() {
    if let Some(o) = ops() {
        (o.try_emergency_reset)();
    }
}

/// Records a panic marker without waiting on console locks (may reset on some platforms).
pub fn try_record_panic(message: &str) {
    if let Some(o) = ops() {
        (o.try_record_panic)(message);
    }
}

/// Notifies the platform layer that the early kernel MMU is now active.
pub fn notify_mmu_enabled() {
    if let Some(o) = ops() {
        (o.notify_mmu_enabled)();
    }
}

/// Iterates MMIO ranges `(base, size)` to identity-map.
pub fn for_each_mmio(mut f: impl FnMut(usize, usize)) {
    if let Some(o) = ops() {
        (o.for_each_mmio)(&mut f);
    }
}

/// Iterates reserved non-cacheable ranges `(base, size)` to identity-map.
pub fn for_each_non_cacheable(mut f: impl FnMut(usize, usize)) {
    if let Some(o) = ops() {
        (o.for_each_non_cacheable)(&mut f);
    }
}
