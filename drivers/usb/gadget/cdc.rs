//! USB 2.0 CDC-ACM serial descriptors & EP0 setup request state machine.
//!
//! Produces spec-compliant USB 2.0 CDC-ACM descriptors so Windows 10/11
//! `usbser.sys` automatically enumerates a native `COMx` port with zero custom
//! INF or Zadig installation.

/// USB standard request: `GET_STATUS` (`0x00`).
pub const USB_REQ_GET_STATUS: u8 = 0x00;
/// USB standard request: `CLEAR_FEATURE` (`0x01`).
pub const USB_REQ_CLEAR_FEATURE: u8 = 0x01;
/// USB standard request: `SET_FEATURE` (`0x03`).
pub const USB_REQ_SET_FEATURE: u8 = 0x03;
/// USB standard request: `SET_ADDRESS` (`0x05`).
pub const USB_REQ_SET_ADDRESS: u8 = 0x05;
/// USB standard request: `GET_DESCRIPTOR` (`0x06`).
pub const USB_REQ_GET_DESCRIPTOR: u8 = 0x06;
/// USB standard request: `GET_CONFIGURATION` (`0x08`).
pub const USB_REQ_GET_CONFIGURATION: u8 = 0x08;
/// USB standard request: `SET_CONFIGURATION` (`0x09`).
pub const USB_REQ_SET_CONFIGURATION: u8 = 0x09;
/// USB standard request: `GET_INTERFACE` (`0x0A`).
pub const USB_REQ_GET_INTERFACE: u8 = 0x0A;
/// USB standard request: `SET_INTERFACE` (`0x0B`).
pub const USB_REQ_SET_INTERFACE: u8 = 0x0B;

/// `bmRequestType` mask selecting the request type field (bits `[6:5]`).
pub const USB_REQ_TYPE_MASK: u8 = 0x60;
/// `bmRequestType` type value for standard USB requests (`0x00`).
pub const USB_REQ_TYPE_STANDARD: u8 = 0x00;
/// `bmRequestType` type value for class-specific requests (`0x20`).
pub const USB_REQ_TYPE_CLASS: u8 = 0x20;
/// `bmRequestType` direction bit indicating device-to-host (`IN`, bit 7).
pub const USB_REQ_DIR_IN: u8 = 0x80;

/// CDC class request: `SET_LINE_CODING` (`0x20`).
pub const CDC_REQ_SET_LINE_CODING: u8 = 0x20;
/// CDC class request: `GET_LINE_CODING` (`0x21`).
pub const CDC_REQ_GET_LINE_CODING: u8 = 0x21;
/// CDC class request: `SET_CONTROL_LINE_STATE` (`0x22`).
pub const CDC_REQ_SET_CONTROL_LINE_STATE: u8 = 0x22;

/// USB descriptor type: `DEVICE` (`0x01`).
pub const USB_DESC_DEVICE: u8 = 0x01;
/// USB descriptor type: `CONFIGURATION` (`0x02`).
pub const USB_DESC_CONFIGURATION: u8 = 0x02;
/// USB descriptor type: `STRING` (`0x03`).
pub const USB_DESC_STRING: u8 = 0x03;
/// USB descriptor type: `INTERFACE` (`0x04`).
pub const USB_DESC_INTERFACE: u8 = 0x04;
/// USB descriptor type: `ENDPOINT` (`0x05`).
pub const USB_DESC_ENDPOINT: u8 = 0x05;

/// Default USB Vendor ID for Rusnux CDC-ACM debug serial console.
pub const RUSNUX_USB_VID: u16 = 0x1D6B; // Linux Foundation gadget test VID
/// Default USB Product ID for Rusnux CDC-ACM debug serial console.
pub const RUSNUX_USB_PID: u16 = 0x0104; // Multifunction Composite / Serial

/// Exact USB 2.0 Device Descriptor length in bytes.
pub const USB_DEVICE_DESC_LEN: usize = 18;
/// Exact USB 2.0 CDC-ACM Configuration Descriptor total length in bytes:
/// 9 (Config) + 9 (IF0) + 5 (Header) + 5 (CallMgmt) + 4 (ACM) + 5 (Union)
/// + 7 (EP2 IN Int) + 9 (IF1) + 7 (EP1 OUT Bulk) + 7 (EP1 IN Bulk) = 67.
pub const USB_CONFIG_DESC_LEN: usize = 67;

/// Offset of EP1 OUT Bulk `wMaxPacketSize` field inside the 67-byte config descriptor.
pub const CFG_EP1_OUT_MAXPKT_OFF: usize = 57;
/// Offset of EP1 IN Bulk `wMaxPacketSize` field inside the 67-byte config descriptor.
pub const CFG_EP1_IN_MAXPKT_OFF: usize = 64;

/// Endpoint address for bulk OUT data (`EP1 OUT`, `0x01`).
pub const EP_BULK_OUT_ADDR: u8 = 0x01;
/// Endpoint address for bulk IN data (`EP1 IN`, `0x81`).
pub const EP_BULK_IN_ADDR: u8 = 0x81;
/// Endpoint address for interrupt IN notifications (`EP2 IN`, `0x82`).
pub const EP_INT_IN_ADDR: u8 = 0x82;

/// Maximum packet size for control endpoint EP0 (64 bytes).
pub const USB_MAXPKT_EP0: u16 = 64;
/// Maximum packet size for USB 2.0 High-Speed bulk endpoints (512 bytes).
pub const USB_MAXPKT_BULK_HS: u16 = 512;
/// Maximum packet size for USB 2.0 Full-Speed bulk endpoints (64 bytes).
pub const USB_MAXPKT_BULK_FS: u16 = 64;
/// Maximum packet size for the CDC-ACM interrupt notification endpoint (8 bytes).
pub const USB_MAXPKT_INT_NOTIFY: u16 = 8;

/// Standard 18-byte USB 2.0 Device Descriptor for CDC-ACM (`usbser.sys` auto-bind).
pub const USB_DEVICE_DESC_BYTES: [u8; USB_DEVICE_DESC_LEN] = [
    18,                          // bLength
    USB_DESC_DEVICE,             // bDescriptorType (DEVICE)
    0x00, 0x02,                  // bcdUSB = 0x0200 (USB 2.0)
    0x02,                        // bDeviceClass = 0x02 (CDC Communications)
    0x00,                        // bDeviceSubClass
    0x00,                        // bDeviceProtocol
    USB_MAXPKT_EP0 as u8,        // bMaxPacketSize0 = 64
    (RUSNUX_USB_VID & 0xFF) as u8,
    (RUSNUX_USB_VID >> 8) as u8,  // idVendor = 0x1D6B
    (RUSNUX_USB_PID & 0xFF) as u8,
    (RUSNUX_USB_PID >> 8) as u8,  // idProduct = 0x0104
    0x00, 0x01,                  // bcdDevice = 0x0100
    1,                           // iManufacturer
    2,                           // iProduct
    3,                           // iSerialNumber
    1,                           // bNumConfigurations
];

/// Base 67-byte USB 2.0 CDC-ACM Configuration Descriptor (High-Speed 512B bulk default).
pub const USB_CONFIG_DESC_TEMPLATE: [u8; USB_CONFIG_DESC_LEN] = [
    // Configuration Descriptor (9 B)
    0x09, USB_DESC_CONFIGURATION,
    (USB_CONFIG_DESC_LEN & 0xFF) as u8,
    (USB_CONFIG_DESC_LEN >> 8) as u8, // wTotalLength = 67
    0x02,                        // bNumInterfaces = 2
    0x01,                        // bConfigurationValue = 1
    0x00,                        // iConfiguration = 0
    0x80,                        // bmAttributes = Bus-powered
    0xFA,                        // bMaxPower = 500 mA (250 * 2 mA)

    // Interface 0: CDC Communications / ACM (9 B)
    0x09, USB_DESC_INTERFACE,
    0x00,                        // bInterfaceNumber = 0
    0x00,                        // bAlternateSetting = 0
    0x01,                        // bNumEndpoints = 1 (EP2 IN Interrupt)
    0x02,                        // bInterfaceClass = CDC Communication
    0x02,                        // bInterfaceSubClass = Abstract Control Model (ACM)
    0x01,                        // bInterfaceProtocol = Common AT commands (V.250)
    0x00,                        // iInterface = 0

    // Header Functional Descriptor (5 B)
    0x05, 0x24, 0x00, 0x10, 0x01,

    // Call Management Functional Descriptor (5 B)
    0x05, 0x24, 0x01, 0x00, 0x01,

    // ACM Functional Descriptor (4 B)
    0x04, 0x24, 0x02, 0x02,

    // Union Functional Descriptor (5 B)
    0x05, 0x24, 0x06, 0x00, 0x01,

    // Endpoint 2 IN Interrupt Notification (7 B)
    0x07, USB_DESC_ENDPOINT,
    EP_INT_IN_ADDR,              // 0x82
    0x03,                        // Interrupt
    0x08, 0x00,                  // wMaxPacketSize = 8
    0x10,                        // bInterval = 16

    // Interface 1: CDC Data (9 B)
    0x09, USB_DESC_INTERFACE,
    0x01,                        // bInterfaceNumber = 1
    0x00,                        // bAlternateSetting = 0
    0x02,                        // bNumEndpoints = 2 (EP1 OUT + EP1 IN)
    0x0A,                        // bInterfaceClass = CDC Data
    0x00,                        // bInterfaceSubClass = 0
    0x00,                        // bInterfaceProtocol = 0
    0x00,                        // iInterface = 0

    // Endpoint 1 OUT Bulk (7 B) — offset 53; wMaxPacketSize at [57..59]
    0x07, USB_DESC_ENDPOINT,
    EP_BULK_OUT_ADDR,            // 0x01
    0x02,                        // Bulk
    0x00, 0x02,                  // wMaxPacketSize = 512 (patched to 64 for FS)
    0x00,                        // bInterval = 0

    // Endpoint 1 IN Bulk (7 B) — offset 60; wMaxPacketSize at [64..66]
    0x07, USB_DESC_ENDPOINT,
    EP_BULK_IN_ADDR,             // 0x81
    0x02,                        // Bulk
    0x00, 0x02,                  // wMaxPacketSize = 512 (patched to 64 for FS)
    0x00,                        // bInterval = 0
];

/// Default CDC-ACM `LINE_CODING` payload (7 B): `115200 8N1`.
pub const DEFAULT_LINE_CODING: [u8; 7] = [
    0x00, 0xC2, 0x01, 0x00, // dwDTERate = 115200 (LE)
    0x00,                   // bCharFormat = 0 (1 stop bit)
    0x00,                   // bParityType = 0 (None)
    0x08,                   // bDataBits = 8
];

/// Manufacturer string descriptor text (index 1).
pub const STR_MANUFACTURER: &str = "Rusnux";
/// Product string descriptor text (index 2).
pub const STR_PRODUCT: &str = "Rusnux USB Console";
/// Default serial number string descriptor text (index 3).
pub const STR_SERIAL: &str = "rusnux-001";

/// Writes the 67-byte CDC-ACM configuration descriptor into `out`, dynamically
/// patching EP1 OUT/IN Bulk `wMaxPacketSize` for High-Speed (512) or Full-Speed (64).
pub fn build_config_desc(high_speed: bool, out: &mut [u8; USB_CONFIG_DESC_LEN]) {
    *out = USB_CONFIG_DESC_TEMPLATE;
    let mps = if high_speed {
        USB_MAXPKT_BULK_HS
    } else {
        USB_MAXPKT_BULK_FS
    };
    let le = mps.to_le_bytes();
    out[CFG_EP1_OUT_MAXPKT_OFF] = le[0];
    out[CFG_EP1_OUT_MAXPKT_OFF + 1] = le[1];
    out[CFG_EP1_IN_MAXPKT_OFF] = le[0];
    out[CFG_EP1_IN_MAXPKT_OFF + 1] = le[1];
}

/// Encodes a USB UTF-16LE string descriptor for `index` (`0` = LANGID `0x0409`,
/// `1` = manufacturer, `2` = product, `3` = serial) using [`STR_SERIAL`].
/// Returns the descriptor byte length, or `None` for unknown indices / tiny buffers.
pub fn encode_string_desc(index: u8, out: &mut [u8]) -> Option<usize> {
    encode_string_desc_with_serial(index, STR_SERIAL, out)
}

/// Encodes a USB UTF-16LE string descriptor for `index` using a caller-supplied
/// `serial` string for index `3`.
/// Returns the descriptor byte length, or `None` for unknown indices / tiny buffers.
pub fn encode_string_desc_with_serial(index: u8, serial: &str, out: &mut [u8]) -> Option<usize> {
    if index == 0 {
        if out.len() < 4 {
            return None;
        }
        out[0] = 4;
        out[1] = USB_DESC_STRING;
        out[2] = 0x09;
        out[3] = 0x04; // en-US (0x0409)
        return Some(4);
    }

    let s = match index {
        1 => STR_MANUFACTURER,
        2 => STR_PRODUCT,
        3 => serial,
        _ => return None,
    };
    let total = 2 + s.len() * 2;
    if total > out.len() || total > 255 {
        return None;
    }
    out[0] = total as u8;
    out[1] = USB_DESC_STRING;
    let mut pos = 2;
    for b in s.bytes() {
        out[pos] = b;
        out[pos + 1] = 0;
        pos += 2;
    }
    Some(total)
}

/// Standard 8-byte USB EP0 `SETUP` packet.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UsbSetupPacket {
    /// Request characteristics (direction, type, recipient).
    pub bm_request_type: u8,
    /// Specific request identifier.
    pub b_request: u8,
    /// Request-specific value parameter (little-endian).
    pub w_value: u16,
    /// Request-specific index or offset parameter (little-endian).
    pub w_index: u16,
    /// Number of bytes to transfer during the data stage (little-endian).
    pub w_length: u16,
}

impl UsbSetupPacket {
    /// Parses an 8-byte little-endian `SETUP` packet from `bytes`, returning
    /// `None` if `bytes.len() < 8`.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        Some(Self {
            bm_request_type: bytes[0],
            b_request: bytes[1],
            w_value: u16::from_le_bytes([bytes[2], bytes[3]]),
            w_index: u16::from_le_bytes([bytes[4], bytes[5]]),
            w_length: u16::from_le_bytes([bytes[6], bytes[7]]),
        })
    }

    /// Returns `true` if the data stage direction is device-to-host (`IN`).
    #[inline]
    pub const fn is_in(&self) -> bool {
        (self.bm_request_type & USB_REQ_DIR_IN) != 0
    }

    /// Returns the masked request type field (`bm_request_type & USB_REQ_TYPE_MASK`).
    #[inline]
    pub const fn req_type(&self) -> u8 {
        self.bm_request_type & USB_REQ_TYPE_MASK
    }

    /// Returns the descriptor type byte from `w_value` (high byte).
    #[inline]
    pub const fn desc_type(&self) -> u8 {
        (self.w_value >> 8) as u8
    }

    /// Returns the descriptor index byte from `w_value` (low byte).
    #[inline]
    pub const fn desc_index(&self) -> u8 {
        (self.w_value & 0xFF) as u8
    }
}

/// Standard 18-byte USB Device Descriptor struct.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbDeviceDesc {
    /// Size of this descriptor in bytes (`18`).
    pub b_length: u8,
    /// Descriptor type ([`USB_DESC_DEVICE`]).
    pub b_descriptor_type: u8,
    /// USB specification release number in BCD (`0x0200` for USB 2.0).
    pub bcd_usb: u16,
    /// Device class code (`0x02` for CDC Communications).
    pub b_device_class: u8,
    /// Device subclass code.
    pub b_device_sub_class: u8,
    /// Device protocol code.
    pub b_device_protocol: u8,
    /// Maximum packet size for endpoint 0 (`64`).
    pub b_max_packet_size0: u8,
    /// Vendor ID (assigned by USB-IF).
    pub id_vendor: u16,
    /// Product ID (assigned by manufacturer).
    pub id_product: u16,
    /// Device release number in BCD.
    pub bcd_device: u16,
    /// Index of the manufacturer string descriptor.
    pub i_manufacturer: u8,
    /// Index of the product string descriptor.
    pub i_product: u8,
    /// Index of the serial number string descriptor.
    pub i_serial_number: u8,
    /// Number of possible configurations.
    pub b_num_configurations: u8,
}

impl UsbDeviceDesc {
    /// Constructs the default Rusnux USB 2.0 CDC-ACM device descriptor.
    pub const fn rusnux_cdc_acm() -> Self {
        Self {
            b_length: 18,
            b_descriptor_type: USB_DESC_DEVICE,
            bcd_usb: 0x0200,
            b_device_class: 0x02, // CDC Communications
            b_device_sub_class: 0x00,
            b_device_protocol: 0x00,
            b_max_packet_size0: 64,
            id_vendor: RUSNUX_USB_VID,
            id_product: RUSNUX_USB_PID,
            bcd_device: 0x0100,
            i_manufacturer: 1,
            i_product: 2,
            i_serial_number: 3,
            b_num_configurations: 1,
        }
    }

    /// Serializes the device descriptor to its 18-byte little-endian wire format.
    pub const fn to_bytes(&self) -> [u8; USB_DEVICE_DESC_LEN] {
        [
            self.b_length,
            self.b_descriptor_type,
            (self.bcd_usb & 0xFF) as u8,
            (self.bcd_usb >> 8) as u8,
            self.b_device_class,
            self.b_device_sub_class,
            self.b_device_protocol,
            self.b_max_packet_size0,
            (self.id_vendor & 0xFF) as u8,
            (self.id_vendor >> 8) as u8,
            (self.id_product & 0xFF) as u8,
            (self.id_product >> 8) as u8,
            (self.bcd_device & 0xFF) as u8,
            (self.bcd_device >> 8) as u8,
            self.i_manufacturer,
            self.i_product,
            self.i_serial_number,
            self.b_num_configurations,
        ]
    }
}

/// CDC-ACM enumeration state tracker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdcAcmState {
    /// Assigned 7-bit USB device address (`0` when unaddressed).
    pub address: u8,
    /// Active USB configuration value (`0` when unconfigured, `1` when active).
    pub configuration: u8,
    /// Host Data Terminal Ready (`DTR`) control-line state.
    pub dtr_asserted: bool,
    /// Host Request To Send (`RTS`) control-line state.
    pub rts_asserted: bool,
    /// Host-requested baud rate extracted from `SET_LINE_CODING`.
    pub baud_rate: u32,
    /// Raw 7-byte CDC-ACM `LINE_CODING` payload.
    pub line_coding: [u8; 7],
}

impl CdcAcmState {
    /// Creates a reset CDC-ACM state with [`DEFAULT_LINE_CODING`] (`115200 8N1`).
    pub const fn new() -> Self {
        Self {
            address: 0,
            configuration: 0,
            dtr_asserted: false,
            rts_asserted: false,
            baud_rate: 115_200,
            line_coding: DEFAULT_LINE_CODING,
        }
    }

    /// Clears address, configuration, and DTR/RTS state on bus reset or disconnect.
    pub fn reset(&mut self) {
        self.address = 0;
        self.configuration = 0;
        self.dtr_asserted = false;
        self.rts_asserted = false;
    }

    /// Updates [`Self::line_coding`] and [`Self::baud_rate`] from a 7-byte payload.
    pub fn set_line_coding(&mut self, data: &[u8]) {
        if data.len() >= 7 {
            self.line_coding.copy_from_slice(&data[..7]);
            self.baud_rate = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        }
    }

    /// Updates tracked state for a standard or CDC class `SETUP` request,
    /// returning `false` if the request is unsupported or invalid.
    pub fn handle_setup(&mut self, setup: UsbSetupPacket) -> bool {
        match setup.b_request {
            USB_REQ_SET_ADDRESS => {
                self.address = (setup.w_value & 0x7F) as u8;
                true
            }
            USB_REQ_SET_CONFIGURATION => {
                let cfg = (setup.w_value & 0xFF) as u8;
                if cfg <= 1 {
                    self.configuration = cfg;
                    true
                } else {
                    false
                }
            }
            CDC_REQ_SET_CONTROL_LINE_STATE => {
                self.dtr_asserted = (setup.w_value & 1) != 0;
                self.rts_asserted = (setup.w_value & 2) != 0;
                true
            }
            CDC_REQ_SET_LINE_CODING
            | CDC_REQ_GET_LINE_CODING
            | USB_REQ_GET_DESCRIPTOR
            | USB_REQ_GET_STATUS
            | USB_REQ_GET_CONFIGURATION
            | USB_REQ_GET_INTERFACE
            | USB_REQ_SET_INTERFACE
            | USB_REQ_CLEAR_FEATURE => true,
            _ => false,
        }
    }
}

impl Default for CdcAcmState {
    fn default() -> Self {
        Self::new()
    }
}
