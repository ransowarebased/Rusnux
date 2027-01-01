//! Early boot resources for the static EL0 self-test on virt.

/// MMIO covering the GIC and PL011.
pub const MMIO: &[(usize, usize)] = &[(super::GICD_BASE, 0x0800_0000)];
/// Identity window for the kernel, heap, test backing pages and DTB.
pub const RAM_WINDOW: (usize, usize) = (super::RAM_BASE, 0x4000_0000);
/// Multi-core SMP bring-up is driven from firmware `/cpus/cpu*` nodes on virt.
pub const SMP: bool = true;

/// Additional reserved RAM outside the firmware map.
pub fn reserved_memory() -> impl Iterator<Item = (usize, usize)> {
    super::reserved_regions()
        .iter()
        .map(|&(base, size, _)| (base, size))
}

/// No hardware watchdog is needed for the QEMU test.
pub fn early_init() {}

/// No watchdog state to report.
pub fn report_early_devices() {}

/// No polled inputs or reset deadline on virt.
pub fn init_devices() -> Option<u64> {
    None
}

/// Wait with the architectural timer.
pub fn wait_ms(ms: u64) {
    rusnux_arch_aarch64::timer::delay_ms(ms);
}
