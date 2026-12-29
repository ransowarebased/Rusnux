#![no_std]
//! Generic serial console trait and UART backends.
//!
//! NOTE(wave2): `ramoops` is temporarily re-exported from `fs/pstore/ramoops.rs`
//! until board callers migrate to a dedicated pstore crate.

pub mod pl011;
pub mod qcom_geni;
#[path = "../../../fs/pstore/ramoops.rs"]
pub mod ramoops;

use core::fmt;

pub use pl011::{Pl011Uart, QEMU_VIRT_PL011_BASE};
pub use qcom_geni::{GeniUartConfig, QcomGeniUart};
pub use ramoops::{RamoopsConsole, RamoopsHeader, RAMOOPS_CONSOLE_SIG};

/// Error codes returned by polled serial and console drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleError {
    /// The console device has not been initialized yet.
    NotInitialized,
    /// A polled wait for hardware readiness or FIFO space timed out.
    Timeout,
    /// Invalid base address, clock frequency, baud rate, or buffer size.
    InvalidConfig,
    /// A caller-supplied buffer was too small for the requested operation.
    BufferTooSmall,
    /// The underlying console hardware reported a fault.
    HardwareError,
}

/// Platform-agnostic polled serial/console driver contract.
pub trait ConsoleDriver {
    /// Initializes the console hardware or backing buffer.
    fn init(&mut self) -> Result<(), ConsoleError>;
    /// Transmits a single byte, blocking until the backend accepts it.
    fn write_byte(&mut self, byte: u8);
    /// Writes a UTF-8 string, translating `\n` to `\r\n` by default.
    fn write_str(&mut self, s: &str) {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
    }
    /// Reads one received byte if available without blocking.
    fn read_byte(&mut self) -> Option<u8>;
    /// Waits until all queued output has been transmitted or persisted.
    fn flush(&mut self);
}

/// Adapter exposing any `ConsoleDriver` as a `core::fmt::Write` sink.
pub struct ConsoleWriter<'a, D: ConsoleDriver + ?Sized> {
    inner: &'a mut D,
}

impl<'a, D: ConsoleDriver + ?Sized> ConsoleWriter<'a, D> {
    /// Wraps a mutable reference to `inner` for formatted output.
    pub fn new(inner: &'a mut D) -> Self {
        Self { inner }
    }
}

impl<D: ConsoleDriver + ?Sized> fmt::Write for ConsoleWriter<'_, D> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.inner.write_str(s);
        Ok(())
    }
}
