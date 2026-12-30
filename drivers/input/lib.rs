#![no_std]
//! Input devices, touch controllers, sensors and haptic feedback.

pub mod evdev;
pub mod keyreset;
pub mod misc;
pub use rusnux_iio as sensors;
pub use rusnux_linux::input::InputError;
pub mod touchscreen;

pub use misc as vibrator;
pub use touchscreen as touch;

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
