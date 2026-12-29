//! Global kernel console trait and formatting helpers.

use core::fmt;

use rusnux_arch_aarch64::IrqSafeSpinLock;

/// Low-level character console interface implemented by UART/framebuffer drivers.
pub trait Console: Send {
    /// Transmits a single raw byte to the console device.
    fn write_byte(&mut self, byte: u8);

    /// Writes a UTF-8 string, expanding `\n` to `\r\n` for serial terminals.
    fn write_str(&mut self, s: &str) {
        for &b in s.as_bytes() {
            if b == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(b);
        }
    }

    /// Attempts a non-blocking read of one byte, returning `None` if no input is ready.
    fn read_byte(&mut self) -> Option<u8> {
        None
    }

    /// Flushes any buffered console output to the underlying hardware.
    fn flush(&mut self) {}
}

struct ConsoleSlot {
    raw: Option<*mut dyn Console>,
    fn_write: Option<fn(&str)>,
    fn_read: Option<fn() -> Option<u8>>,
}

// SAFETY: Access to `raw` is serialized by `CONSOLE` (`IrqSafeSpinLock`), and
// `register` requires a `'static` unique reference to a `Send` console.
unsafe impl Send for ConsoleSlot {}

static CONSOLE: IrqSafeSpinLock<ConsoleSlot> = IrqSafeSpinLock::new(ConsoleSlot {
    raw: None,
    fn_write: None,
    fn_read: None,
});

/// Registers a `'static` [`Console`] implementation as the active boot console.
pub fn register(console: &'static mut dyn Console) {
    let mut slot = CONSOLE.lock();
    slot.raw = Some(core::ptr::from_mut::<dyn Console>(console));
}

/// Registers a simple string-output callback (useful when wrapping drivers
/// owned by a board singleton).
pub fn register_write_fn(f: fn(&str)) {
    let mut slot = CONSOLE.lock();
    slot.fn_write = Some(f);
}

/// Writes a UTF-8 string to the active console, if registered.
pub fn write_str(s: &str) {
    let slot = CONSOLE.lock();
    if let Some(ptr) = slot.raw {
        // SAFETY: `ptr` came from a `'static mut dyn Console` passed to `register`,
        // and `CONSOLE` is held exclusively for the duration of this call.
        unsafe { (*ptr).write_str(s) };
    } else if let Some(f) = slot.fn_write {
        f(s);
    }
}

/// Writes a single byte to the active console, if registered.
pub fn write_byte(b: u8) {
    let slot = CONSOLE.lock();
    if let Some(ptr) = slot.raw {
        // SAFETY: `ptr` came from a `'static mut dyn Console` passed to `register`,
        // and `CONSOLE` is held exclusively for the duration of this call.
        unsafe { (*ptr).write_byte(b) };
    }
}

/// Register an input callback for a board-owned UART.
pub fn register_read_fn(f: fn() -> Option<u8>) {
    CONSOLE.lock().fn_read = Some(f);
}

/// Attempts a non-blocking read from the active console.
pub fn read_byte() -> Option<u8> {
    let slot = CONSOLE.lock();
    if let Some(ptr) = slot.raw {
        // SAFETY: `ptr` came from a `'static mut dyn Console` passed to `register`,
        // and `CONSOLE` is held exclusively for the duration of this call.
        unsafe { (*ptr).read_byte() }
    } else {
        slot.fn_read.and_then(|f| f())
    }
}

/// Flushes the active console, if registered.
pub fn flush() {
    let slot = CONSOLE.lock();
    if let Some(ptr) = slot.raw {
        // SAFETY: `ptr` came from a `'static mut dyn Console` passed to `register`,
        // and `CONSOLE` is held exclusively for the duration of this call.
        unsafe { (*ptr).flush() };
    }
}

/// Zero-sized `core::fmt::Write` adapter targeting the global console.
pub struct ConsoleWriter;

impl fmt::Write for ConsoleWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

/// Prints formatted arguments directly to the active console.
pub fn print_args(args: fmt::Arguments<'_>) {
    let _ = fmt::Write::write_fmt(&mut ConsoleWriter, args);
}

/// Prints formatted arguments to the active console without a trailing newline.
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        $crate::console::print_args(core::format_args!($($arg)*));
    }};
}

/// Prints formatted arguments to the active console followed by a newline.
#[macro_export]
macro_rules! kprintln {
    () => {{
        $crate::console::write_str("\n");
    }};
    ($($arg:tt)*) => {{
        $crate::console::print_args(core::format_args!($($arg)*));
        $crate::console::write_str("\n");
    }};
}
