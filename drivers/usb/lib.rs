#![no_std]
//! Generic `#![no_std]` USB Device Controller & Live Debug Console (`rusnux-drv-usb`).
//!
//! Zero Linux code dependency and fully multi-OEM (bases/IRQs come from DT/board
//! profiles — works on Qualcomm `snps,dwc3`, Samsung Exynos `snps,dwc3`, etc.).
//!
//! Layout:
//! - `dwc3/`: Synopsys DesignWare DWC3 core (`core`, `regs`, `trb`, `ep0`) and
//!   the Qualcomm `dwc3-qcom` wrapper
//! - `../phy/qualcomm/`: USB PHY drivers (`qusb2`)
//! - `gadget/function/`: USB gadget functions (`f_acm` CDC-ACM descriptors)

#[path = "dwc3/core.rs"]
pub mod dwc3;
#[path = "dwc3/dwc3-qcom.rs"]
pub mod dwc3_qcom;
pub mod gadget;
#[path = "../phy/qualcomm/phy-qcom-qusb2.rs"]
pub mod qusb2;

// Compatibility re-exports so existing callers (`rusnux_drv_usb::*`) work unchanged.
pub use gadget::cdc;

pub use dwc3::{
    selftest_usb, DmaCacheOps, Dwc3Controller, Dwc3Diag, Dwc3Error, Dwc3Event, Dwc3Glue,
    Dwc3GlueOps, Dwc3Profile, Dwc3Trb, UsbPhy, DWC3_GSNPSID_DWC3_MASK, TX_LOG_CAPACITY,
};
pub use gadget::{
    build_config_desc, encode_string_desc, encode_string_desc_with_serial, CdcAcmState,
    UsbDeviceDesc, UsbSetupPacket, DEFAULT_LINE_CODING, RUSNUX_USB_PID, RUSNUX_USB_VID,
    USB_CONFIG_DESC_LEN, USB_CONFIG_DESC_TEMPLATE, USB_DEVICE_DESC_BYTES, USB_DEVICE_DESC_LEN,
};
pub use dwc3_qcom::{QscratchOps, QscratchProfile, SM6125_QSCRATCH_OPS};
pub use qusb2::{init_qusb2_phy, Qusb2PhyProfile, SM6125_QUSB2_INIT_SEQ};

/// Generic USB device controller interface for kernel console / debug transports.
pub trait UsbDeviceController {
    /// Safely probes hardware ID before touching reset/config registers.
    fn probe(&self) -> Result<u32, Dwc3Error>;
    /// Writes bytes to the bulk IN debug endpoint (non-blocking, drops if disconnected/busy).
    fn write_bulk_in(&mut self, data: &[u8]) -> Result<usize, Dwc3Error>;
    /// Reads available bytes from the bulk OUT debug endpoint.
    fn read_bulk_out(&mut self, out: &mut [u8]) -> Result<usize, Dwc3Error>;
    /// Services pending USB controller events (call from polling loop or IRQ).
    fn poll_events(&mut self) -> usize;
    /// Returns true if the host PC has enumerated & configured the debug interface.
    fn is_configured(&self) -> bool;
}
