//! Generic Real-Time Clock (RTC) trait, leap-year `DateTime` codec, `SoftRtc`, and
//! Qualcomm PMIC RTC profile/reader.

use crate::{BusError, SpmiBus};

/// Calendar date and time in UTC (proleptic Gregorian calendar).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    /// Full Gregorian year (e.g. `2026`).
    pub year: u16,
    /// Month of the year (`1..=12`).
    pub month: u8,
    /// Day of the month (`1..=31`).
    pub day: u8,
    /// Hour of the day (`0..=23`).
    pub hour: u8,
    /// Minute of the hour (`0..=59`).
    pub minute: u8,
    /// Second of the minute (`0..=59`).
    pub second: u8,
}

impl DateTime {
    /// Returns `true` if `year` is a Gregorian leap year.
    pub const fn is_leap_year(year: u16) -> bool {
        (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
    }

    /// Returns the number of days in `month` (`1..=12`) for `year`, or `0` if invalid.
    pub const fn days_in_month(year: u16, month: u8) -> u8 {
        match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 => {
                if Self::is_leap_year(year) {
                    29
                } else {
                    28
                }
            }
            _ => 0,
        }
    }

    /// Convert a Unix epoch timestamp (seconds since `1970-01-01T00:00:00Z`) to `DateTime`.
    /// Uses Howard Hinnant's exact civil-from-days algorithm (proleptic Gregorian, leap-year safe).
    pub const fn from_unix_secs(secs: u64) -> Self {
        // `u64::MAX / 86_400` (~2.13e14) is strictly less than `i64::MAX`, so this never wraps.
        let mut days = (secs / 86_400).cast_signed();
        let sod = secs % 86_400;
        let hour = (sod / 3600) as u8;
        let minute = ((sod % 3600) / 60) as u8;
        let second = (sod % 60) as u8;

        days += 719_468;
        let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
        // `days - era * 146_097` is mathematically bounded to `[0, 146_096]`.
        let doe = (days - era * 146_097).cast_unsigned(); // [0, 146096]
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        // `yoe` is bounded to `[0, 399]`, so `cast_signed` never wraps.
        let y = yoe.cast_signed() + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        let mp = (5 * doy + 2) / 153; // [0, 11]
        let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
        let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
        // `secs >= 0` implies `year >= 1970`; wrap-truncate only beyond year 65535.
        let year = (y + if m <= 2 { 1 } else { 0 }).cast_unsigned() as u16;

        Self {
            year,
            month: m as u8,
            day: d as u8,
            hour,
            minute,
            second,
        }
    }

    /// Convert a valid UTC `DateTime` (`>= 1970-01-01`) back to Unix epoch seconds.
    pub const fn to_unix_secs(&self) -> Option<u64> {
        if self.year < 1970
            || self.month < 1
            || self.month > 12
            || self.day < 1
            || self.day > Self::days_in_month(self.year, self.month)
            || self.hour > 23
            || self.minute > 59
            || self.second > 59
        {
            return None;
        }
        let y = self.year as i64 - if self.month <= 2 { 1 } else { 0 };
        let era = if y >= 0 { y } else { y - 399 } / 400;
        // `y - era * 400` is mathematically bounded to `[0, 399]`.
        let yoe = (y - era * 400).cast_unsigned(); // [0, 399]
        let m = self.month as u64;
        let mp = if m > 2 { m - 3 } else { m + 9 };
        let doy = (153 * mp + 2) / 5 + (self.day as u64) - 1; // [0, 365]
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
        // `doe` is bounded to `[0, 146_096]`, so `cast_signed` never wraps.
        let days = era * 146_097 + doe.cast_signed() - 719_468;
        if days < 0 {
            return None;
        }
        Some(
            days.cast_unsigned() * 86_400
                + (self.hour as u64) * 3600
                + (self.minute as u64) * 60
                + (self.second as u64),
        )
    }
}

/// Platform-agnostic RTC driver trait.
pub trait RtcDriver {
    /// Returns the current time as seconds since `1970-01-01T00:00:00Z`.
    fn read_epoch_secs(&self) -> Result<u64, BusError>;
    /// Returns the current UTC calendar date and time derived from [`Self::read_epoch_secs`].
    fn read_datetime(&self) -> Result<DateTime, BusError> {
        Ok(DateTime::from_unix_secs(self.read_epoch_secs()?))
    }
}

/// Software RTC backed by a base Unix epoch plus caller-supplied uptime seconds.
pub struct SoftRtc {
    base_epoch: u64,
    uptime_secs: u64,
}

impl SoftRtc {
    /// Creates a software RTC initialized to `base_epoch` with zero elapsed uptime.
    pub const fn new(base_epoch: u64) -> Self {
        Self {
            base_epoch,
            uptime_secs: 0,
        }
    }

    /// Updates the base Unix epoch timestamp in seconds.
    pub fn set_base_epoch(&mut self, epoch: u64) {
        self.base_epoch = epoch;
    }

    /// Sets the elapsed uptime offset in seconds.
    pub fn set_uptime_secs(&mut self, uptime_secs: u64) {
        self.uptime_secs = uptime_secs;
    }

    /// Advances the uptime offset by `delta` seconds, saturating on overflow.
    pub fn advance_secs(&mut self, delta: u64) {
        self.uptime_secs = self.uptime_secs.saturating_add(delta);
    }
}

impl RtcDriver for SoftRtc {
    fn read_epoch_secs(&self) -> Result<u64, BusError> {
        Ok(self.base_epoch.saturating_add(self.uptime_secs))
    }
}

/// Typed SPMI PMIC RTC peripheral profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtcProfile {
    /// Profile identifier string.
    pub name: &'static str,
    /// SPMI slave identifier hosting the RTC peripheral.
    pub sid: u8,
    /// 16-bit SPMI peripheral base address.
    pub base_addr: u16,
    /// Offset of the lowest epoch read-data register (`RDATA0`).
    pub rdata0_offset: u8,
}

impl RtcProfile {
    /// Placeholder PM6125 RTC profile for SM6125 (`ginkgo`).
    // TODO(re): verify on SM6125 — confirm PM6125 RTC SID, peripheral base,
    // and RDATA0 register offset from stock_boot/dtb and qpnp-rtc driver.
    pub const fn pm6125_stub() -> Self {
        Self {
            name: "pm6125-rtc",
            sid: 0,
            base_addr: 0x6000,
            rdata0_offset: 0x48,
        }
    }
}

/// Read-only Qualcomm SPMI PMIC RTC reader over a generic [`SpmiBus`] (4-byte little-endian epoch register).
pub struct QcomPmicRtc<'a> {
    spmi: &'a dyn SpmiBus,
    profile: RtcProfile,
    apid: u16,
}

impl<'a> QcomPmicRtc<'a> {
    /// Creates a read-only PMIC RTC driver backed by `spmi` at channel `apid`.
    pub const fn new(spmi: &'a dyn SpmiBus, profile: RtcProfile, apid: u16) -> Self {
        Self {
            spmi,
            profile,
            apid,
        }
    }

    /// Returns the RTC peripheral register profile used by this reader.
    pub const fn profile(&self) -> RtcProfile {
        self.profile
    }
}

impl RtcDriver for QcomPmicRtc<'_> {
    fn read_epoch_secs(&self) -> Result<u64, BusError> {
        let mut raw = [0u8; 4];
        self.spmi
            .read_bytes(self.apid, self.profile.rdata0_offset, &mut raw)?;
        Ok(u64::from(u32::from_le_bytes(raw)))
    }
}

/// Pure in-memory self-test verifying epoch 0 (`1970-01-01`), leap day (`2024-02-29`),
/// `2026-12-26`, and `SoftRtc`.
pub fn selftest_rtc() -> bool {
    let cases = [
        (
            0u64,
            DateTime {
                year: 1970,
                month: 1,
                day: 1,
                hour: 0,
                minute: 0,
                second: 0,
            },
        ),
        (
            1_709_164_800u64,
            DateTime {
                year: 2024,
                month: 2,
                day: 29,
                hour: 0,
                minute: 0,
                second: 0,
            },
        ),
        (
            1_798_243_200u64,
            DateTime {
                year: 2026,
                month: 12,
                day: 26,
                hour: 0,
                minute: 0,
                second: 0,
            },
        ),
    ];

    for (epoch, expected) in cases {
        let dt = DateTime::from_unix_secs(epoch);
        if dt != expected || dt.to_unix_secs() != Some(epoch) {
            return false;
        }
    }

    // Reject invalid non-leap Feb 29.
    let bad = DateTime {
        year: 2025,
        month: 2,
        day: 29,
        hour: 0,
        minute: 0,
        second: 0,
    };
    if bad.to_unix_secs().is_some() {
        return false;
    }

    let mut rtc = SoftRtc::new(1_709_164_800);
    rtc.advance_secs(3661);
    matches!(
        rtc.read_datetime(),
        Ok(DateTime {
            year: 2024,
            month: 2,
            day: 29,
            hour: 1,
            minute: 1,
            second: 1,
        })
    )
}
