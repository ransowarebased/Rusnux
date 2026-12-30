#![no_std]
//! Hardware drivers, laid out like the Linux `drivers/` tree.

#[path = "clk/qcom/gcc-sm6125.rs"]
pub mod gcc_sm6125;
#[path = "input/keyboard/gpio_keys.rs"]
pub mod gpio_keys;
#[path = "mmc/host/sdhci-msm.rs"]
pub mod sdhci_msm;
#[path = "phy/qualcomm/phy-qcom-qusb2.rs"]
pub mod phy_qcom_qusb2;
#[path = "spmi/spmi-pmic-arb.rs"]
pub mod spmi_pmic_arb;
#[path = "tty/serial/amba-pl011.rs"]
pub mod amba_pl011;
#[path = "tty/serial/qcom_geni_serial.rs"]
pub mod qcom_geni_serial;
#[path = "usb/dwc3/dwc3-qcom.rs"]
pub mod dwc3_qcom;
#[path = "video/fbdev/core/fbcon.rs"]
pub mod fbcon;
#[path = "video/fbdev/simplefb.rs"]
pub mod simplefb;
