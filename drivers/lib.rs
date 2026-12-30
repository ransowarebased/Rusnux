#![no_std]
//! Hardware drivers and generic bus, clock, reset, power, RTC, shared-memory,
//! and SPMI interfaces, laid out like the Linux `drivers/` tree.

use core::fmt::Write;

use rusnux_kernel_core::fdt::Fdt;

mod base;
pub mod clk;
mod i2c;
mod input {
    pub(crate) mod keyboard;
}
mod mmc {
    pub(crate) mod host {
        pub mod sdhci_msm;
    }
}
mod phy;
mod power;
pub mod rtc;
mod soc {
    pub(crate) mod qcom {
        pub mod smem;
    }
}
pub mod spmi;
mod tty {
    pub(crate) mod serial;
}
mod usb {
    pub(crate) mod dwc3 {
        pub mod dwc3_qcom;
    }
}
mod video {
    pub(crate) mod fbdev;
}
mod watchdog;

pub use base::platform;
pub use clk::qcom::gcc_sm6125;
pub use i2c::qcom_geni_i2c;
pub use input::keyboard::gpio_keys;
pub use mmc::host::sdhci_msm;
pub use phy::phy_qcom_qusb2;
pub use power::msm_poweroff;
pub use power::supply as power_supply;
pub use soc::qcom::smem;
pub use spmi::spmi_pmic_arb;
pub use tty::serial::{amba_pl011, qcom_geni_serial};
pub use usb::dwc3::dwc3_qcom;
pub use video::fbdev::{fbcon, simplefb};
pub use watchdog::qcom_wdt;

pub use clk::{ClockController, ClockDesc, ClockTableProfile, ResetController, ResetDesc};
pub use gcc_sm6125::{trinket_gcc_profile, GccSm6125, SM6125_CLOCKS};
pub use power_supply::{
    selftest_power_supply, BatterySnapshot, BatteryStatus, ChargerType, PowerSupplyDriver,
    PowerSupplyProfile, QcomPmi632FuelGauge, SoftBattery,
};
pub use qcom_geni_i2c::{GeniI2cConfig, QcomGeniI2c};
pub use rtc::{selftest_rtc, DateTime, QcomPmicRtc, RtcDriver, RtcProfile, SoftRtc};
pub use smem::{
    QcomSmem, SmemHost, SmemItemRef, SmemPartitionHeader, SmemTocEntry, SmemTocHeader,
    SM6125_SMEM_BASE, SMEM_ITEM_AARM_PARTITION_TABLE, SMEM_ITEM_APPS_BOOT_MODE,
    SMEM_ITEM_BOARD_INFO_LOCATION, SMEM_ITEM_VERSION_INFO, SMEM_PTABLE_MAGIC, SMEM_TOC_MAGIC,
};
pub use spmi::SpmiBus;
pub use spmi_pmic_arb::{
    selftest_spmi, PmicRegulator, QcomSpmiArb, SpmiArbProfile, SpmiChannelDesc, SpmiPmicId,
    SpmiProbeReport, PMIC_ARB_APID_MAP_V5_BASE, PMIC_ARB_CMD, PMIC_ARB_CORE_VERSION,
    PMIC_ARB_RDATA0, PMIC_ARB_RDATA1, PMIC_ARB_REG_CHNL_V5_BASE, PMIC_ARB_STATUS, PMIC_ARB_WDATA0,
    PMIC_ARB_WDATA1, SM6125_SPMI_CORE_SIZE, SM6125_SPMI_MAX_APIDS,
};

pub use rusnux_linux::bus::{BusError, I2cBus, SpiBus};

/// Registered platform drivers probed from the firmware DT in [`platform::INITCALL_LEVELS`] order.
pub const PLATFORM_DRIVERS: &[&platform::PlatformDriver] = &[
    // Core providers
    &gcc_sm6125::PLATFORM_DRIVER,
    // Subsystem buses
    &spmi_pmic_arb::PLATFORM_DRIVER,
    // Device drivers
    &amba_pl011::PLATFORM_DRIVER,
    &qcom_geni_serial::PLATFORM_DRIVER,
    &qcom_wdt::PLATFORM_DRIVER,
    &msm_poweroff::PLATFORM_DRIVER,
    &gpio_keys::PLATFORM_DRIVER,
    &phy_qcom_qusb2::PLATFORM_DRIVER,
    // Late consumers
    &dwc3_qcom::PLATFORM_DRIVER,
    &sdhci_msm::PLATFORM_DRIVER,
];

/// Vendor wakeup interrupt-controller compatibles chained to the primary GIC.
const WAKE_PARENT_COMPATIBLES: &[&str] = &["qcom,mpm-gic"];

/// Probes all registered platform drivers against `tree` in initcall order.
///
/// Also records any `/reserved-memory/cont_splash_region` reservation for `simplefb`.
/// Performs no hardware register accesses during discovery.
pub fn probe_dt_drivers(tree: &Fdt<'_>) -> usize {
    tree.devices(|dev| {
        let _ = simplefb::dt_probe_reserved(dev);
    });
    platform::probe_all_with_wake_compats(tree, PLATFORM_DRIVERS, WAKE_PARENT_COMPATIBLES)
}

/// Fixed-capacity stack formatting buffer shared by early-boot drivers (zero heap allocation).
pub struct StackBuf<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> StackBuf<N> {
    /// Creates an empty formatting buffer.
    pub const fn new() -> Self {
        Self {
            bytes: [0u8; N],
            len: 0,
        }
    }

    /// Returns the formatted UTF-8 contents written so far.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl<const N: usize> Default for StackBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Write for StackBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let avail = N.saturating_sub(self.len);
        let copy = s.len().min(avail);
        self.bytes[self.len..self.len + copy].copy_from_slice(&s.as_bytes()[..copy]);
        self.len += copy;
        Ok(())
    }
}
