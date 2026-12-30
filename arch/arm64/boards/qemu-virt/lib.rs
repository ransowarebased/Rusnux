#![no_std]

//! QEMU `virt` board support package (`cortex-a53` / `cortex-a72`).
//!
//! Hardware addresses match QEMU's standard `virt` machine layout:
//! - RAM: `0x4000_0000` (kernel `Image` loaded at `0x4008_0000`)
//! - PL011 UART0: `0x0900_0000`
//! - GICv2: `GICD = 0x0800_0000`, `GICC = 0x0801_0000`
//! - PSCI conduit: `hvc`

pub mod boot;

use rusnux_arch_aarch64::gic::{GicV2, InterruptController};
use rusnux_arch_aarch64::psci::{Conduit, PsciClient};
use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_drivers::amba_pl011::{Pl011Uart, QEMU_VIRT_PL011_BASE};
use rusnux_drv_console::ConsoleDriver;
use rusnux_kernel_core::console;

/// Short identifier for this board support package.
pub const BOARD_NAME: &str = "qemu-virt";
/// Base physical address of guest RAM on QEMU `virt`.
pub const RAM_BASE: usize = 0x4000_0000;
/// Default RAM size (512 MiB) used when no DTB `/memory` override is applied.
pub const DEFAULT_RAM_SIZE: usize = 512 * 1024 * 1024;
/// Default physical load address for the kernel `Image` (512 KiB into RAM).
pub const KERNEL_LOAD_BASE: usize = 0x4008_0000;

/// GICv2 Distributor (`GICD`) MMIO base address on QEMU `virt`.
pub const GICD_BASE: usize = 0x0800_0000;
/// GICv2 CPU Interface (`GICC`) MMIO base address on QEMU `virt`.
pub const GICC_BASE: usize = 0x0801_0000;
/// PL011 UART0 MMIO base address on QEMU `virt`.
pub const UART0_BASE: usize = QEMU_VIRT_PL011_BASE;

/// Generic timer virtual PPI on QEMU `virt`.
pub const TIMER_PPI_VIRTUAL: u32 = 27;

/// Automatically power off QEMU after boot self-tests complete.
pub const AUTO_POWEROFF_AFTER_SELFTEST: bool = true;
/// QEMU virt powers off immediately instead of rebooting.
pub const AUTO_RESET_AFTER_SECONDS: Option<u64> = None;

/// Returns the auto-reset countdown duration (`None` on QEMU virt).
pub fn auto_reset_seconds() -> Option<u64> {
    AUTO_RESET_AFTER_SECONDS
}

static UART0: IrqSafeSpinLock<Pl011Uart> = IrqSafeSpinLock::new(
    // SAFETY: `UART0_BASE` (`0x0900_0000`) is QEMU `virt`'s fixed PL011 UART0 MMIO
    // region, mapped as device memory at EL1, and serialized by `IrqSafeSpinLock`.
    unsafe { Pl011Uart::new(UART0_BASE) },
);

fn uart_write_str(s: &str) {
    UART0.lock().write_str(s);
}

/// Initializes early PL011 serial console and registers it with `rusnux-kernel-core`.
pub fn init_console() {
    {
        let mut uart = UART0.lock();
        let _ = uart.init();
    }
    console::register_write_fn(uart_write_str);
    console::register_read_fn(|| UART0.lock().read_byte());
}

/// Bind the console to the enabled PL011 described by the live tree.
///
/// # Safety
/// The supplied base must be the boot CPU's mapped PL011 aperture.
pub unsafe fn bind_console(base: usize) {
    // SAFETY: The caller validated this PL011 window before the first UART access.
    *UART0.lock() = unsafe { Pl011Uart::new(base) };
    init_console();
}

/// Returns the QEMU `virt` GICv2 interrupt controller handle.
pub fn interrupt_controller() -> GicV2 {
    // SAFETY: `GICD_BASE` (`0x0800_0000`) and `GICC_BASE` (`0x0801_0000`) are
    // QEMU `virt`'s fixed, aligned, device-mapped GICv2 MMIO frames.
    unsafe { GicV2::new(GICD_BASE, GICC_BASE) }
}

/// Initializes GICv2 distributor and boot CPU interface.
pub fn init_irq() -> GicV2 {
    let gic = interrupt_controller();
    gic.init_distributor();
    gic.init_cpu_interface();
    gic
}

/// Returns the PSCI client (`hvc` conduit by default on QEMU `virt`).
pub fn psci_client(dtb_method: Option<&str>) -> PsciClient {
    dtb_method
        .and_then(PsciClient::from_method_str)
        .unwrap_or_else(|| PsciClient::new(Conduit::Hvc))
}

/// Write a short panic marker without waiting for the console or FIFO.
pub fn try_record_panic(message: &str) {
    if let Some(mut uart) = UART0.try_lock() {
        for byte in b"[PANIC] "
            .iter()
            .copied()
            .chain(message.bytes().take(128))
            .chain(core::iter::once(b'\n'))
        {
            if uart.is_tx_full() {
                break;
            }
            uart.write_byte(byte);
        }
    }
}

/// Emergency reset fallback (uses PSCI SYSTEM_RESET over HVC on QEMU virt).
pub fn emergency_reset() -> ! {
    PsciClient::new(Conduit::Hvc).system_reset()
}

/// Flushes persistent crash/console buffers (no-op on QEMU virt).
pub fn flush_persistent_logs() {}

/// Usable RAM ranges `(base, size)` for PMM seeding.
pub fn ram_regions() -> &'static [(usize, usize)] {
    &[(RAM_BASE, DEFAULT_RAM_SIZE)]
}

/// Enables board storage controller clocks (no-op on QEMU virt).
pub fn enable_sdcc1_clocks() {}

/// Returns target CPU MPIDRs for SMP bring-up.
pub fn cpu_mpidrs() -> &'static [u64] {
    &[0, 1, 2, 3, 4, 5, 6, 7]
}

/// Reserved ranges `(base, size, label)` excluded from PMM allocation.
pub fn reserved_regions() -> &'static [(usize, usize, &'static str)] {
    &[]
}
