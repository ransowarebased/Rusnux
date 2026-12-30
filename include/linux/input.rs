//! Shared error codes for input, touchscreen, sensor, and haptic drivers.

/// Errors returned by input, touchscreen, sensor, and vibrator drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// Driver or backing hardware has not been initialized.
    NotInitialized,
    /// Underlying I2C, SPI, or SPMI bus transfer failed.
    BusError,
    /// Fixed-capacity event queue has no room for additional events.
    QueueFull,
    /// Touch controller variant is not supported by the driver.
    UnsupportedVariant,
    /// Caller supplied an invalid buffer length, register range, or parameter.
    InvalidParameter,
}
