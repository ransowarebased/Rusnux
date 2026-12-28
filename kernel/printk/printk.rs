//! Multi-sink kernel logger with level filtering and an in-memory ring buffer
//! suitable for `ramoops` / `dmesg` inspection.

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use rusnux_arch_aarch64::IrqSafeSpinLock;

/// Maximum number of concurrent log sinks (e.g., UART + ramoops + fbcon).
pub const MAX_LOG_SINKS: usize = 4;
/// In-memory log ring buffer capacity (16 KiB).
pub const LOG_RING_SIZE: usize = 16 * 1024;
/// Maximum formatted length of a single log record before truncation.
pub const MAX_LOG_LINE: usize = 512;

/// Kernel log severity levels.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// Logging disabled; no records are emitted.
    Off = 0,
    /// Unrecoverable or critical errors.
    Error = 1,
    /// Recoverable anomalies and degraded-state warnings.
    Warn = 2,
    /// Normal operational milestones and boot messages.
    Info = 3,
    /// Detailed diagnostic messages for subsystem bring-up.
    Debug = 4,
    /// High-volume trace output for fine-grained debugging.
    Trace = 5,
}

impl LogLevel {
    /// Returns the fixed three-letter tag emitted in formatted log lines.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Error => "ERR",
            Self::Warn => "WRN",
            Self::Info => "INF",
            Self::Debug => "DBG",
            Self::Trace => "TRC",
        }
    }

    /// Converts a raw `u8` severity value to a [`LogLevel`], mapping unknown values to [`LogLevel::Off`].
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Error,
            2 => Self::Warn,
            3 => Self::Info,
            4 => Self::Debug,
            5 => Self::Trace,
            _ => Self::Off,
        }
    }
}

/// Output destination for kernel log records.
pub trait LogSink: Send {
    /// Writes a formatted UTF-8 log record slice to this sink.
    fn write_bytes(&mut self, bytes: &[u8]);
    /// Flushes any buffered output held by this sink.
    fn flush(&mut self) {}
}

struct RingBuffer {
    buf: [u8; LOG_RING_SIZE],
    head: usize,
    len: usize,
}

impl RingBuffer {
    const fn new() -> Self {
        Self {
            buf: [0; LOG_RING_SIZE],
            head: 0,
            len: 0,
        }
    }

    fn push_bytes(&mut self, data: &[u8]) {
        for &b in data {
            self.buf[self.head] = b;
            self.head = (self.head + 1) % LOG_RING_SIZE;
            if self.len < LOG_RING_SIZE {
                self.len += 1;
            }
        }
    }

    fn copy_out(&self, out: &mut [u8]) -> usize {
        let count = self.len.min(out.len());
        let start = (self.head + LOG_RING_SIZE - self.len) % LOG_RING_SIZE;
        for i in 0..count {
            out[i] = self.buf[(start + i) % LOG_RING_SIZE];
        }
        count
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

struct LogState {
    sinks: [Option<*mut dyn LogSink>; MAX_LOG_SINKS],
    ring: RingBuffer,
}

// SAFETY: Access to `sinks` is serialized by `LOG_STATE` (`IrqSafeSpinLock`), and
// `register_sink` requires a `'static` unique reference to a `Send` sink.
unsafe impl Send for LogState {}

static LOG_STATE: IrqSafeSpinLock<LogState> = IrqSafeSpinLock::new(LogState {
    sinks: [None; MAX_LOG_SINKS],
    ring: RingBuffer::new(),
});

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);
static CONSOLE_FALLBACK: AtomicBool = AtomicBool::new(true);

/// Sets the global minimum severity level emitted.
pub fn set_level(level: LogLevel) {
    LOG_LEVEL.store(level as u8, Ordering::Release);
}

/// Gets the global minimum severity level.
pub fn level() -> LogLevel {
    LogLevel::from_u8(LOG_LEVEL.load(Ordering::Acquire))
}

/// Controls whether records are also forwarded to [`crate::console`] when no
/// explicit [`LogSink`] is registered.
pub fn set_console_fallback(enabled: bool) {
    CONSOLE_FALLBACK.store(enabled, Ordering::Release);
}

/// Registers a `'static` [`LogSink`]. Returns `false` if all sink slots are full.
pub fn register_sink(sink: &'static mut dyn LogSink) -> bool {
    let mut state = LOG_STATE.lock();
    for slot in state.sinks.iter_mut() {
        if slot.is_none() {
            *slot = Some(core::ptr::from_mut::<dyn LogSink>(sink));
            return true;
        }
    }
    false
}

/// Copies recent log bytes from the ring buffer into `out`.
pub fn read_ring(out: &mut [u8]) -> usize {
    let state = LOG_STATE.lock();
    state.ring.copy_out(out)
}

/// Number of valid bytes currently retained in the ring buffer.
pub fn ring_len() -> usize {
    LOG_STATE.lock().ring.len
}

/// Clears the ring buffer.
pub fn clear_ring() {
    LOG_STATE.lock().ring.clear();
}

struct StackLineBuf {
    buf: [u8; MAX_LOG_LINE],
    pos: usize,
}

impl StackLineBuf {
    const fn new() -> Self {
        Self {
            buf: [0; MAX_LOG_LINE],
            pos: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }
}

impl Write for StackLineBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

/// Formats and dispatches a log record to the ring buffer and all registered sinks.
pub fn log_fmt(lvl: LogLevel, target: &str, args: fmt::Arguments<'_>) {
    if lvl == LogLevel::Off || lvl > level() {
        return;
    }

    let ts_ms = rusnux_arch_aarch64::timer::uptime_ms();
    let mut line = StackLineBuf::new();
    let _ = write!(line, "[{:6}.{:03}] {} {}: ", ts_ms / 1000, ts_ms % 1000, lvl.as_str(), target);
    let _ = line.write_fmt(args);
    let _ = line.write_str("\n");
    let bytes = line.as_bytes();

    let mut had_sink = false;
    {
        let mut state = LOG_STATE.lock();
        state.ring.push_bytes(bytes);
        for slot in state.sinks.iter() {
            if let Some(ptr) = *slot {
                had_sink = true;
                // SAFETY: `ptr` came from a `'static mut dyn LogSink` passed to
                // `register_sink`, and `LOG_STATE` is held exclusively here.
                unsafe { (*ptr).write_bytes(bytes) };
            }
        }
    }

    if !had_sink && CONSOLE_FALLBACK.load(Ordering::Acquire) {
        if let Ok(s) = core::str::from_utf8(bytes) {
            crate::console::write_str(s);
        }
    }
}

/// Emits a formatted error-level log record for `target`.
#[macro_export]
macro_rules! log_error {
    ($target:expr, $($arg:tt)*) => {
        $crate::log::log_fmt($crate::log::LogLevel::Error, $target, core::format_args!($($arg)*))
    };
}

/// Emits a formatted warning-level log record for `target`.
#[macro_export]
macro_rules! log_warn {
    ($target:expr, $($arg:tt)*) => {
        $crate::log::log_fmt($crate::log::LogLevel::Warn, $target, core::format_args!($($arg)*))
    };
}

/// Emits a formatted info-level log record for `target`.
#[macro_export]
macro_rules! log_info {
    ($target:expr, $($arg:tt)*) => {
        $crate::log::log_fmt($crate::log::LogLevel::Info, $target, core::format_args!($($arg)*))
    };
}

/// Emits a formatted debug-level log record for `target`.
#[macro_export]
macro_rules! log_debug {
    ($target:expr, $($arg:tt)*) => {
        $crate::log::log_fmt($crate::log::LogLevel::Debug, $target, core::format_args!($($arg)*))
    };
}

/// Emits a formatted trace-level log record for `target`.
#[macro_export]
macro_rules! log_trace {
    ($target:expr, $($arg:tt)*) => {
        $crate::log::log_fmt($crate::log::LogLevel::Trace, $target, core::format_args!($($arg)*))
    };
}
