#![no_std]
//! Generic `#![no_std]` USB Device Controller & Live Debug Console (`rusnux-drv-usb`).
//!
//! Zero Linux code dependency and fully multi-OEM (bases/IRQs come from DT/board
//! profiles — works on Qualcomm `snps,dwc3`, Samsung Exynos `snps,dwc3`, etc.).
//!
//! Layout:
//! - `dwc3/`: Synopsys DesignWare DWC3 core (`regs`, `trb`, `ep0`, `selftest`)
//! - `glue/`: SoC-specific controller wrappers (`qcom_qscratch`, future `exynos`, etc.)
//! - `phy/`:  USB PHY drivers (`qusb2`)
//! - `gadget/`: USB gadget protocols (`cdc` CDC-ACM descriptors, `dbg_proto` `"LKDB"`)

pub mod dwc3;
pub mod gadget;
pub mod glue;
pub mod phy;

// Compatibility re-exports so existing callers (`rusnux_drv_usb::*`) work unchanged.
pub use gadget::{cdc, dbg_proto};
pub use phy::qusb2;

pub use dwc3::{
    selftest_usb, DmaCacheOps, Dwc3Controller, Dwc3Diag, Dwc3Error, Dwc3Event, Dwc3Glue,
    Dwc3GlueOps, Dwc3Profile, Dwc3Trb, UsbPhy, DWC3_GSNPSID_DWC3_MASK, TX_LOG_CAPACITY,
};
pub use gadget::{
    build_config_desc, encode_string_desc, encode_string_desc_with_serial, CdcAcmState,
    DbgFrameHeader, DbgFrameType, UsbDeviceDesc, UsbSetupPacket, DBG_MAGIC, DEFAULT_LINE_CODING,
    RUSNUX_USB_PID, RUSNUX_USB_VID, USB_CONFIG_DESC_LEN, USB_CONFIG_DESC_TEMPLATE,
    USB_DEVICE_DESC_BYTES, USB_DEVICE_DESC_LEN,
};
pub use glue::{QscratchOps, QscratchProfile, SM6125_QSCRATCH_OPS};
pub use phy::{init_qusb2_phy, Qusb2PhyProfile, SM6125_QUSB2_INIT_SEQ};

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
