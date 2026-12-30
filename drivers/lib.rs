#![no_std]
//! Hardware drivers, laid out like the Linux `drivers/` tree.

use core::fmt::Write;

use rusnux_kernel_core::fdt::Fdt;

#[path = "tty/serial/amba-pl011.rs"]
pub mod amba_pl011;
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
#[path = "tty/serial/qcom_geni_serial.rs"]
pub mod qcom_geni_serial;
#[path = "watchdog/qcom-wdt.rs"]
pub mod qcom_wdt;
#[path = "mmc/host/sdhci-msm.rs"]
pub mod sdhci_msm;
#[path = "video/fbdev/simplefb.rs"]
pub mod simplefb;
#[path = "spmi/spmi-pmic-arb.rs"]
pub mod spmi_pmic_arb;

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
