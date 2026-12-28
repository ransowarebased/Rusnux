//! Qualcomm `QMUX` / `QMI` header encoder & decoder for modem/RIL IPC.

/// QMUX interface type byte identifying QMI traffic.
pub const QMUX_IF_TYPE_QMI: u8 = 0x01;
/// Size in bytes of a QMUX framing header.
pub const QMUX_HEADER_SIZE: usize = 6;
/// Size in bytes of a standard non-CTL QMI service message header.
pub const QMI_HEADER_SIZE: usize = 7;
/// Size in bytes of a QMI control service (`QMI_CTL`) message header.
pub const QMI_CTL_HEADER_SIZE: usize = 6;

/// QMI message type / control flags.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmiCtlFlags {
    /// Request message sent from client to service.
    Request = 0x00,
    /// Response message returned by service for a request.
    Response = 0x02,
    /// Unsolicited indication sent from service to client.
    Indication = 0x04,
}

/// Errors produced when encoding or decoding QMUX/QMI headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QmiError {
    /// Provided slice is shorter than the required header size.
    BufferTooSmall,
    /// QMUX interface type byte does not equal [`QMUX_IF_TYPE_QMI`].
    InvalidIfType,
    /// Encoded length field is smaller than the header or exceeds the buffer.
    InvalidLength,
}

/// 6-byte `QMUX` framing header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QmuxHeader {
    /// Interface type byte (expected to be [`QMUX_IF_TYPE_QMI`]).
    pub if_type: u8,
    /// Frame length in bytes excluding the `if_type` byte.
    pub length: u16,
    /// Sender/control flags byte.
    pub ctl_flags: u8,
    /// Target QMI service type identifier.
    pub service_type: u8,
    /// QMI client identifier within the service.
    pub client_id: u8,
}

impl QmuxHeader {
    /// Encodes this QMUX header into the start of `out`, returning [`QMUX_HEADER_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QmiError> {
        if out.len() < QMUX_HEADER_SIZE {
            return Err(QmiError::BufferTooSmall);
        }
        out[0] = self.if_type;
        out[1..3].copy_from_slice(&self.length.to_le_bytes());
        out[3] = self.ctl_flags;
        out[4] = self.service_type;
        out[5] = self.client_id;
        Ok(QMUX_HEADER_SIZE)
    }

    /// Decodes a QMUX header from `bytes`, returning the header and payload slice.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), QmiError> {
        if bytes.len() < QMUX_HEADER_SIZE {
            return Err(QmiError::BufferTooSmall);
        }
        let if_type = bytes[0];
        if if_type != QMUX_IF_TYPE_QMI {
            return Err(QmiError::InvalidIfType);
        }
        let length = u16::from_le_bytes([bytes[1], bytes[2]]);
        let total = 1usize + (length as usize);
        if total < QMUX_HEADER_SIZE || total > bytes.len() {
            return Err(QmiError::InvalidLength);
        }
        Ok((
            Self {
                if_type,
                length,
                ctl_flags: bytes[3],
                service_type: bytes[4],
                client_id: bytes[5],
            },
            &bytes[QMUX_HEADER_SIZE..total],
        ))
    }
}

/// 7-byte standard QMI service message header (non-CTL).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QmiHeader {
    /// Service control flags byte encoding the message type (`Request`/`Response`/`Indication`).
    pub svc_ctl_flags: u8,
    /// Transaction identifier matching requests and responses.
    pub txn_id: u16,
    /// Service-specific message identifier.
    pub msg_id: u16,
    /// Payload length in bytes following this header.
    pub msg_len: u16,
}

impl QmiHeader {
    /// Constructs a new standard QMI service header from typed control flags.
    pub const fn new(flags: QmiCtlFlags, txn_id: u16, msg_id: u16, msg_len: u16) -> Self {
        Self {
            svc_ctl_flags: flags as u8,
            txn_id,
            msg_id,
            msg_len,
        }
    }

    /// Encodes this QMI header into the start of `out`, returning [`QMI_HEADER_SIZE`].
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, QmiError> {
        if out.len() < QMI_HEADER_SIZE {
            return Err(QmiError::BufferTooSmall);
        }
        out[0] = self.svc_ctl_flags;
        out[1..3].copy_from_slice(&self.txn_id.to_le_bytes());
        out[3..5].copy_from_slice(&self.msg_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.msg_len.to_le_bytes());
        Ok(QMI_HEADER_SIZE)
    }

    /// Decodes a QMI header from `bytes`, returning the header and message payload slice.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), QmiError> {
        if bytes.len() < QMI_HEADER_SIZE {
            return Err(QmiError::BufferTooSmall);
        }
        let msg_len = u16::from_le_bytes([bytes[5], bytes[6]]);
        let end = QMI_HEADER_SIZE + msg_len as usize;
        if end > bytes.len() {
            return Err(QmiError::InvalidLength);
        }
        Ok((
            Self {
                svc_ctl_flags: bytes[0],
                txn_id: u16::from_le_bytes([bytes[1], bytes[2]]),
                msg_id: u16::from_le_bytes([bytes[3], bytes[4]]),
                msg_len,
            },
            &bytes[QMI_HEADER_SIZE..end],
        ))
    }
}
