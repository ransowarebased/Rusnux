#![no_std]
//! Hardware drivers and generic bus, clock, reset, power, RTC, shared-memory,
//! and SPMI interfaces, laid out like the Linux `drivers/` tree.

use core::fmt::Write;

use rusnux_kernel_core::fdt::Fdt;

#[path = "tty/serial/amba-pl011.rs"]
pub mod amba_pl011;
#[path = "clk/clk.rs"]
pub mod clk;
#[path = "usb/dwc3/dwc3-qcom.rs"]
pub mod dwc3_qcom;
#[path = "video/fbdev/core/fbcon.rs"]
pub mod fbcon;
#[path = "clk/qcom/gcc-sm6125.rs"]
pub mod gcc_sm6125;
#[path = "input/keyboard/gpio_keys.rs"]
pub mod gpio_keys;
#[path = "power/reset/msm-poweroff.rs"]
pub mod msm_poweroff;
#[path = "phy/qualcomm/phy-qcom-qusb2.rs"]
pub mod phy_qcom_qusb2;
#[path = "base/platform.rs"]
pub mod platform;
#[path = "power/supply/power_supply_core.rs"]
pub mod power_supply;
#[path = "i2c/busses/i2c-qcom-geni.rs"]
pub mod qcom_geni_i2c;
#[path = "tty/serial/qcom_geni_serial.rs"]
pub mod qcom_geni_serial;
#[path = "watchdog/qcom-wdt.rs"]
pub mod qcom_wdt;
#[path = "rtc/class.rs"]
pub mod rtc;
#[path = "mmc/host/sdhci-msm.rs"]
pub mod sdhci_msm;
#[path = "video/fbdev/simplefb.rs"]
pub mod simplefb;
#[path = "soc/qcom/smem.rs"]
pub mod smem;
#[path = "spmi/spmi.rs"]
pub mod spmi;
#[path = "spmi/spmi-pmic-arb.rs"]
pub mod spmi_pmic_arb;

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

/// Errors returned by bus, clock, power, RTC, shared memory, and SPMI drivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusError {
    /// Controller or peripheral has not been initialized or has a zero MMIO base.
    NotInitialized,
    /// Polling a hardware status register exceeded the iteration limit.
    Timeout,
    /// Target device did not acknowledge an I2C address or data byte.
    Nack,
    /// Bus protocol error or loss of arbitration during a transfer.
    ArbitrationLost,
    /// Supplied device address, register offset, or transfer length is invalid.
    InvalidAddress,
    /// Header magic value did not match the expected signature.
    InvalidMagic,
    /// Requested descriptor, partition, or item was not present.
    NotFound,
    /// Operation is not implemented or supported for this descriptor or hardware.
    Unsupported,
    /// Provided buffer or mapped region is smaller than required.
    BufferTooSmall,
    /// Controller reported a transfer failure, denial, or dropped transaction.
    HardwareError,
}

/// Generic 7-bit/10-bit I2C controller interface.
pub trait I2cBus {
    /// Writes `data` to the target at `addr`.
    fn write(&mut self, addr: u16, data: &[u8]) -> Result<(), BusError>;
    /// Reads `buf.len()` bytes from the target at `addr` into `buf`.
    fn read(&mut self, addr: u16, buf: &mut [u8]) -> Result<(), BusError>;
    /// Writes `write_buf` and then reads `read_buf.len()` bytes from `addr` in a combined transaction.
    fn write_read(&mut self, addr: u16, write_buf: &[u8], read_buf: &mut [u8])
        -> Result<(), BusError>;
}

/// Generic full-duplex SPI controller interface.
pub trait SpiBus {
    /// Performs a full-duplex transfer, transmitting `tx` and storing received bytes in `rx`.
    fn transfer(&mut self, tx: &[u8], rx: &mut [u8]) -> Result<(), BusError>;
    /// Transmits `tx` while discarding received bytes.
    fn write(&mut self, tx: &[u8]) -> Result<(), BusError> {
        let mut dummy = [0u8; 0];
        self.transfer(tx, &mut dummy)
    }
    /// Receives bytes into `rx` while transmitting no payload bytes.
    fn read(&mut self, rx: &mut [u8]) -> Result<(), BusError> {
        self.transfer(&[], rx)
    }
}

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
