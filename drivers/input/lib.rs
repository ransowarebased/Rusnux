#![no_std]
//! Input devices, touch controllers, sensors and haptic feedback.

pub mod evdev;
#[path = "../iio/sensors.rs"]
pub mod sensors;
#[path = "touchscreen/touch.rs"]
pub mod touch;
#[path = "misc/qti-haptics.rs"]
pub mod vibrator;

pub use evdev::{
    AbsCode, InputEvent, InputEventQueue, InputEventType, KeyCode, SynCode,
};
pub use sensors::{
    selftest_sensors, AccelConfig, AccelSampleMg, Accelerometer, AmbientLightSensor,
    GenericAccelI2c, GenericProxAlsI2c, I2cRegOps, LuxReading, ProxAlsConfig, ProximitySensor,
    ProximityState,
};
pub use touch::{
    emit_mt_events, parse_focaltech_ft8xxx_frame, parse_goodix_gt9xx_frame,
    parse_novatek_nvt_frame, selftest_touch, TouchController, TouchDescriptor, TouchPoint,
    TouchState, TouchVariant,
};
pub use vibrator::{
    selftest_vibrator, HapticEffect, SoftwareVibrator, Vibrator, VibratorBackend, VibratorDesc,
    VibratorHw,
};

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
