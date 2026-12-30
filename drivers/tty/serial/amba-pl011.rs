//! ARM PrimeCell PL011 UART driver (ARM DDI 0183).
//!
//! Probes `compatible = "arm,pl011"` from the device tree and owns the global
//! polled console singleton.

use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicBool, Ordering};

use rusnux_arch_aarch64::IrqSafeSpinLock;
use rusnux_drv_console::{ConsoleDriver, ConsoleError};
use rusnux_kernel_core::console;
use rusnux_kernel_core::fdt::address::Device;

use crate::platform::{checked_mmio, InitcallLevel, PlatformDriver, ProbeContext};

/// Fallback board-config MMIO base address for standard virtual PL011 UART0 (QEMU `virt`).
pub const QEMU_VIRT_PL011_BASE: usize = 0x0900_0000;

/// Fallback board-config reference clock (24 MHz) for standard virtual PL011 UART0 (QEMU `virt`).
pub const QEMU_VIRT_PL011_CLK_HZ: u32 = 24_000_000;

static PL011_BOUND: AtomicBool = AtomicBool::new(false);
static PL011_CONSOLE: IrqSafeSpinLock<Option<Pl011Uart>> = IrqSafeSpinLock::new(None);

fn pl011_write_str(s: &str) {
    if let Some(uart) = PL011_CONSOLE.lock().as_mut() {
        uart.write_str(s);
    }
}

fn pl011_read_byte() -> Option<u8> {
    PL011_CONSOLE.lock().as_mut()?.read_byte()
}

/// Probes the first valid `arm,pl011` DT node and binds the global polled console.
pub fn dt_probe(dev: Device<'_, '_>, _ctx: &ProbeContext) -> Result<(), i32> {
    let range = dev
        .reg(0)
        .filter(|r| r.base.is_multiple_of(4096))
        .and_then(|r| checked_mmio(r, 4096))
        .ok_or(-19)?;
    if PL011_BOUND.swap(true, Ordering::AcqRel) {
        return Err(-16);
    }
    // SAFETY: `dt_probe` validated the 4 KiB-aligned `arm,pl011` MMIO window.
    unsafe { bind_console(range.base as usize) };
    Ok(())
}

/// Platform driver descriptor for `arm,pl011`.
pub static PLATFORM_DRIVER: PlatformDriver = PlatformDriver {
    name: "amba-pl011",
    of_match_table: &["arm,pl011"],
    level: InitcallLevel::Device,
    probe: dt_probe,
};

/// Binds the global PL011 console to `base`, initializes it, and registers it with `console`.
///
/// # Safety
/// The supplied base must be the boot CPU's mapped PL011 aperture.
pub unsafe fn bind_console(base: usize) {
    // SAFETY: Caller guarantees `base` is a valid, mapped PL011 MMIO aperture.
    let mut uart = unsafe { Pl011Uart::new(base) };
    let _ = uart.init();
    *PL011_CONSOLE.lock() = Some(uart);
    console::register_write_fn(pl011_write_str);
    console::register_read_fn(pl011_read_byte);
}

/// Writes a short panic marker without waiting for the console lock or FIFO space.
pub fn try_record_panic(message: &str) {
    if let Some(mut guard) = PL011_CONSOLE.try_lock() {
        let Some(uart) = guard.as_mut() else {
            return;
        };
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

// PL011 register offsets (ARM DDI 0183).
const REG_DR: usize = 0x00;
const REG_RSR_ECR: usize = 0x04;
const REG_FR: usize = 0x18;
const REG_IBRD: usize = 0x24;
const REG_FBRD: usize = 0x28;
const REG_LCR_H: usize = 0x2C;
const REG_CR: usize = 0x30;
const REG_IFLS: usize = 0x34;
const REG_IMSC: usize = 0x38;
const REG_ICR: usize = 0x44;
const REG_DMACR: usize = 0x48;

// Flag Register (FR) bits.
const FR_BUSY: u32 = 1 << 3;
const FR_RXFE: u32 = 1 << 4;
const FR_TXFF: u32 = 1 << 5;

// Line Control Register (LCR_H) bits.
const LCR_H_FEN: u32 = 1 << 4;
const LCR_H_WLEN_8: u32 = 0b11 << 5;

// Control Register (CR) bits.
const CR_UARTEN: u32 = 1 << 0;
const CR_TXE: u32 = 1 << 8;
const CR_RXE: u32 = 1 << 9;

// Interrupt Clear Register (ICR): clear all 11 interrupt sources.
const ICR_ALL: u32 = 0x07FF;

/// Polled handle for an ARM PrimeCell PL011 UART MMIO register block.
pub struct Pl011Uart {
    base: usize,
    clock_hz: u32,
    baud_rate: u32,
}

impl Pl011Uart {
    /// Create a PL011 handle with the fallback 24 MHz reference clock and 115200 baud.
    ///
    /// Prefer [`Self::with_clock_and_baud`] when the board clock is supplied by DT/config.
    ///
    /// # Safety
    /// `base` must be the valid, mapped, 4-byte-aligned MMIO base address of an ARM PrimeCell
    /// PL011 register block (covering at least `0x00..=0x48`), with no conflicting unsynchronized
    /// accesses while this handle is used.
    pub const unsafe fn new(base: usize) -> Self {
        Self {
            base,
            clock_hz: QEMU_VIRT_PL011_CLK_HZ,
            baud_rate: 115_200,
        }
    }

    /// Create a PL011 handle with an explicit reference clock frequency (Hz) and baud rate.
    ///
    /// # Safety
    /// `base` must be the valid, mapped, 4-byte-aligned MMIO base address of an ARM PrimeCell
    /// PL011 register block (covering at least `0x00..=0x48`), with no conflicting unsynchronized
    /// accesses while this handle is used.
    pub const unsafe fn with_clock_and_baud(base: usize, clock_hz: u32, baud_rate: u32) -> Self {
        Self {
            base,
            clock_hz,
            baud_rate,
        }
    }

    /// Returns the configured PL011 MMIO base address.
    pub const fn base(&self) -> usize {
        self.base
    }

    #[inline]
    fn read_reg(&self, offset: usize) -> u32 {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `base` points to a valid,
        // mapped, 4-byte-aligned PL011 MMIO region and all callers pass valid register offsets.
        unsafe { read_volatile((self.base + offset) as *const u32) }
    }

    #[inline]
    fn write_reg(&self, offset: usize, val: u32) {
        // SAFETY: Upheld by the `unsafe fn` constructor contract: `base` points to a valid,
        // mapped, 4-byte-aligned PL011 MMIO region, callers pass valid register offsets, and
        // no unsynchronized access aliases this register.
        unsafe { write_volatile((self.base + offset) as *mut u32, val) }
    }

    /// Compute `(ibrd, fbrd)` for the configured clock and baud rate.
    /// Formula from PL011 TRM: divider = clock_hz / (16 * baud).
    pub fn compute_dividers(clock_hz: u32, baud_rate: u32) -> Result<(u16, u8), ConsoleError> {
        if clock_hz == 0 || baud_rate == 0 {
            return Err(ConsoleError::InvalidConfig);
        }
        // Fixed-point with 6 fractional bits (rounded to nearest).
        let divisor = 16u64 * u64::from(baud_rate);
        let scaled = ((u64::from(clock_hz) * 64) + (divisor / 2)) / divisor;
        let ibrd = scaled >> 6;
        let fbrd = scaled & 0x3F;
        if ibrd == 0 || ibrd > u64::from(u16::MAX) {
            return Err(ConsoleError::InvalidConfig);
        }
        Ok((ibrd as u16, fbrd as u8))
    }

    /// Reconfigure baud rate and line format (8N1, FIFO enabled).
    pub fn init_with_baud(&mut self, clock_hz: u32, baud_rate: u32) -> Result<(), ConsoleError> {
        let (ibrd, fbrd) = Self::compute_dividers(clock_hz, baud_rate)?;
        self.clock_hz = clock_hz;
        self.baud_rate = baud_rate;

        // Disable UART and mask interrupts before changing dividers.
        self.write_reg(REG_CR, 0);
        self.write_reg(REG_IMSC, 0);
        self.write_reg(REG_DMACR, 0);
        self.write_reg(REG_ICR, ICR_ALL);
        self.write_reg(REG_RSR_ECR, 0);

        self.write_reg(REG_IBRD, u32::from(ibrd));
        self.write_reg(REG_FBRD, u32::from(fbrd));
        self.write_reg(REG_IFLS, 0);
        self.write_reg(REG_LCR_H, LCR_H_WLEN_8 | LCR_H_FEN);
        self.write_reg(REG_CR, CR_UARTEN | CR_TXE | CR_RXE);
        Ok(())
    }

    /// Returns `true` when the transmit FIFO is full (`FR.TXFF`).
    pub fn is_tx_full(&self) -> bool {
        (self.read_reg(REG_FR) & FR_TXFF) != 0
    }

    /// Returns `true` when the receive FIFO is empty (`FR.RXFE`).
    pub fn is_rx_empty(&self) -> bool {
        (self.read_reg(REG_FR) & FR_RXFE) != 0
    }

    /// Returns `true` while the UART is actively transmitting (`FR.BUSY`).
    pub fn is_busy(&self) -> bool {
        (self.read_reg(REG_FR) & FR_BUSY) != 0
    }
}

impl ConsoleDriver for Pl011Uart {
    fn init(&mut self) -> Result<(), ConsoleError> {
        self.init_with_baud(self.clock_hz, self.baud_rate)
    }

    fn write_byte(&mut self, byte: u8) {
        while self.is_tx_full() {
            core::hint::spin_loop();
        }
        self.write_reg(REG_DR, u32::from(byte));
    }

    fn read_byte(&mut self) -> Option<u8> {
        if self.is_rx_empty() {
            None
        } else {
            Some((self.read_reg(REG_DR) & 0xFF) as u8)
        }
    }

    fn flush(&mut self) {
        while self.is_busy() {
            core::hint::spin_loop();
        }
    }
}
