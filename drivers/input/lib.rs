#![no_std]
//! Input devices, touch controllers, sensors and haptic feedback.

pub mod evdev;
#[path = "keyboard/gpio_keys.rs"]
pub mod gpio_keys;
pub mod sensors;
#[path = "touchscreen/touch.rs"]
pub mod touch;
pub mod vibrator;

pub use evdev::{
    AbsCode, InputEvent, InputEventQueue, InputEventType, KeyCode, SynCode,
};
pub use gpio_keys::{selftest_gpio_keys, GpioKeyDesc, GpioKeyState, GpioKeys, KeySource, GINKGO_GPIO_KEYS};
pub use sensors::{
    selftest_sensors, AccelConfig, AccelSampleMg, Accelerometer, AmbientLightSensor,
    GenericAccelI2c, GenericProxAlsI2c, I2cRegOps, LuxReading, ProxAlsConfig, ProximitySensor,
    ProximityState,
};
pub use touch::{
    emit_mt_events, parse_focaltech_ft8xxx_frame, parse_goodix_gt9xx_frame,
    parse_novatek_nvt_frame, selftest_touch, TouchController, TouchDescriptor, TouchPoint,
    TouchState, TouchVariant, GINKGO_TOUCH_VARIANTS,
};
pub use vibrator::{
    selftest_vibrator, HapticEffect, SoftwareVibrator, Vibrator, VibratorBackend, VibratorDesc,
    VibratorHw, GINKGO_VIBRATOR_DEFAULT,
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
