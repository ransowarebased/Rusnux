//! Generic Real-Time Clock (RTC) interface and drivers.

mod class;

pub use class::{selftest_rtc, DateTime, QcomPmicRtc, RtcDriver, RtcProfile, SoftRtc};
