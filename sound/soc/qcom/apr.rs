//! Qualcomm APR (Asynchronous Packet Router) packet header codec (`apr_dlkm`).

/// Size in bytes of a standard APR packet header.
pub const APR_HDR_SIZE: usize = 20;
/// Supported APR packet header protocol version.
pub const APR_PKT_VER: u8 = 0;

/// APR header fields (`struct apr_hdr`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AprHeader {
    /// Packed message type, header size (in 32-bit words), and protocol version bits.
    pub hdr_field: u16,
    /// Total APR packet size in bytes, including this header.
    pub pkt_size: u16,
    /// Source service identifier.
    pub src_svc: u8,
    /// Source processor domain identifier.
    pub src_domain: u8,
    /// Source logical port identifier.
    pub src_port: u16,
    /// Destination service identifier.
    pub dest_svc: u8,
    /// Destination processor domain identifier.
    pub dest_domain: u8,
    /// Destination logical port identifier.
    pub dest_port: u16,
    /// Caller-supplied transaction correlation token.
    pub token: u32,
    /// Service command or event opcode.
    pub opcode: u32,
}

/// Errors produced when encoding or decoding APR packet headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AprError {
    /// Provided buffer is shorter than [`APR_HDR_SIZE`].
    BufferTooSmall,
    /// Packet size field is smaller than [`APR_HDR_SIZE`] or exceeds the buffer length.
    InvalidPacketSize,
}

impl AprHeader {
    /// Packs `msg_type` (2 bits), `hdr_size_words` (4 bits), and `version` (4 bits) into `hdr_field`.
    pub fn make_hdr_field(msg_type: u8, hdr_size_words: u8, version: u8) -> u16 {
        ((u16::from(msg_type) & 0x3) << 8)
            | ((u16::from(hdr_size_words) & 0xf) << 4)
            | (u16::from(version) & 0xf)
    }

    /// Encodes this APR header in little-endian wire format into `out`, returning [`APR_HDR_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, AprError> {
        if out.len() < APR_HDR_SIZE {
            return Err(AprError::BufferTooSmall);
        }
        out[0..2].copy_from_slice(&self.hdr_field.to_le_bytes());
        out[2..4].copy_from_slice(&self.pkt_size.to_le_bytes());
        out[4] = self.src_svc;
        out[5] = self.src_domain;
        out[6..8].copy_from_slice(&self.src_port.to_le_bytes());
        out[8] = self.dest_svc;
        out[9] = self.dest_domain;
        out[10..12].copy_from_slice(&self.dest_port.to_le_bytes());
        out[12..16].copy_from_slice(&self.token.to_le_bytes());
        out[16..20].copy_from_slice(&self.opcode.to_le_bytes());
        Ok(APR_HDR_SIZE)
    }

    /// Decodes an APR header from `bytes`, returning the header and payload slice.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), AprError> {
        if bytes.len() < APR_HDR_SIZE {
            return Err(AprError::BufferTooSmall);
        }
        let pkt_size = u16::from_le_bytes([bytes[2], bytes[3]]) as usize;
        if pkt_size < APR_HDR_SIZE || pkt_size > bytes.len() {
            return Err(AprError::InvalidPacketSize);
        }
        let hdr = Self {
            hdr_field: u16::from_le_bytes([bytes[0], bytes[1]]),
            pkt_size: pkt_size as u16,
            src_svc: bytes[4],
            src_domain: bytes[5],
            src_port: u16::from_le_bytes([bytes[6], bytes[7]]),
            dest_svc: bytes[8],
            dest_domain: bytes[9],
            dest_port: u16::from_le_bytes([bytes[10], bytes[11]]),
            token: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            opcode: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        };
        Ok((hdr, &bytes[APR_HDR_SIZE..pkt_size]))
    }
}
