//! USB gadget function protocols (CDC-ACM serial console & LKDB framing).

pub mod cdc;
pub mod dbg_proto;

pub use cdc::{
    build_config_desc, encode_string_desc, encode_string_desc_with_serial, CdcAcmState,
    UsbDeviceDesc, UsbSetupPacket, DEFAULT_LINE_CODING, RUSNUX_USB_PID, RUSNUX_USB_VID,
    USB_CONFIG_DESC_LEN, USB_CONFIG_DESC_TEMPLATE, USB_DEVICE_DESC_BYTES, USB_DEVICE_DESC_LEN,
};
pub use dbg_proto::{DbgFrameHeader, DbgFrameType, DBG_MAGIC};
