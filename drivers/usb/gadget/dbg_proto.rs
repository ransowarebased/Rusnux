//! Framed binary/text protocol (`"LKDB"`) for streaming kernel logs and
//! framebuffer snapshots over USB bulk / CDC-ACM serial to `tools/read-usb-log.py`.

/// Four-byte framing magic prefix (`"LKDB"`).
pub const DBG_MAGIC: [u8; 4] = *b"LKDB";

/// Payload type tag encoded in [`DbgFrameHeader::frame_type`].
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DbgFrameType {
    /// UTF-8 kernel log line(s).
    Log = 1,
    /// Framebuffer geometry metadata `(width: u32, height: u32, stride: u32, format: u32)`.
    FbInfo = 2,
    /// Raw horizontal framebuffer band `(y_start: u32, rows: u32, pixels...)`.
    FbBand = 3,
    /// Heartbeat / countdown before automatic reboot.
    ResetNotice = 4,
}

/// Wire header (12 bytes, little-endian) preceding every `"LKDB"` frame payload.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DbgFrameHeader {
    /// Framing magic bytes (always [`DBG_MAGIC`]).
    pub magic: [u8; 4],
    /// Frame kind corresponding to a [`DbgFrameType`] discriminant.
    pub frame_type: u16,
    /// Reserved alignment padding (written as `0`).
    pub reserved: u16,
    /// Length of the following payload in bytes.
    pub payload_len: u32,
}

impl DbgFrameHeader {
    /// Encoded header size in bytes.
    pub const SIZE: usize = 12;

    /// Creates a new header with [`DBG_MAGIC`] and `reserved` zeroed.
    pub const fn new(frame_type: DbgFrameType, payload_len: u32) -> Self {
        Self {
            magic: DBG_MAGIC,
            frame_type: frame_type as u16,
            reserved: 0,
            payload_len,
        }
    }

    /// Serializes this header into `out` in little-endian byte order.
    pub fn encode(&self, out: &mut [u8; Self::SIZE]) {
        out[0..4].copy_from_slice(&self.magic);
        out[4..6].copy_from_slice(&self.frame_type.to_le_bytes());
        out[6..8].copy_from_slice(&self.reserved.to_le_bytes());
        out[8..12].copy_from_slice(&self.payload_len.to_le_bytes());
    }
}
