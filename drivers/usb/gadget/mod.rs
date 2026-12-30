//! USB gadget function protocols (CDC-ACM serial console).

pub mod function;

pub use function::f_acm as cdc;

pub use cdc::{
    build_config_desc, encode_string_desc, encode_string_desc_with_serial, CdcAcmState,
    UsbDeviceDesc, UsbSetupPacket, DEFAULT_LINE_CODING, RUSNUX_USB_PID, RUSNUX_USB_VID,
    USB_CONFIG_DESC_LEN, USB_CONFIG_DESC_TEMPLATE, USB_DEVICE_DESC_BYTES, USB_DEVICE_DESC_LEN,
};
