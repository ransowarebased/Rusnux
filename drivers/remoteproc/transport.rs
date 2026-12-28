//! GLINK channel & SMD packet framing descriptors and RIL bridge trait.

/// Lifecycle state of a Qualcomm GLINK logical channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GlinkChannelState {
    /// Channel is closed and inactive.
    Closed,
    /// Local open request has been initiated; awaiting remote acknowledgement.
    Opening,
    /// Channel is open and ready for bidirectional transfers.
    Open,
    /// Remote peer has closed the channel.
    RemoteClosed,
}

/// Descriptor tracking a single Qualcomm GLINK channel endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlinkChannel {
    /// Null-free channel name string advertised over GLINK.
    pub name: &'static str,
    /// Local channel identifier.
    pub lcid: u16,
    /// Remote channel identifier learned on open confirmation.
    pub rcid: u16,
    /// Current channel lifecycle state.
    pub state: GlinkChannelState,
    /// Number of queued transmit intents.
    pub tx_intents: u16,
    /// Number of queued receive intents.
    pub rx_intents: u16,
}

impl GlinkChannel {
    /// Creates a closed GLINK channel descriptor with the given `name` and local ID `lcid`.
    pub const fn new(name: &'static str, lcid: u16) -> Self {
        Self {
            name,
            lcid,
            rcid: 0,
            state: GlinkChannelState::Closed,
            tx_intents: 0,
            rx_intents: 0,
        }
    }

    /// Transitions the channel into [`GlinkChannelState::Opening`].
    pub fn open(&mut self) {
        self.state = GlinkChannelState::Opening;
    }

    /// Records the remote channel ID `rcid` and transitions to [`GlinkChannelState::Open`].
    pub fn confirm_open(&mut self, rcid: u16) {
        self.rcid = rcid;
        self.state = GlinkChannelState::Open;
    }

    /// Transitions the channel into [`GlinkChannelState::Closed`].
    pub fn close(&mut self) {
        self.state = GlinkChannelState::Closed;
    }
}

/// Qualcomm SMD (Shared Memory Driver) 20-byte packet header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmdPacketHeader {
    /// Payload length in bytes following this header.
    pub length: u32,
    /// Reserved protocol words (zero-initialized).
    pub reserved: [u32; 4],
}

impl SmdPacketHeader {
    /// Size of [`SmdPacketHeader`] in bytes (20).
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Creates a new packet header with the specified `payload_len` and zeroed reserved words.
    pub const fn new(payload_len: u32) -> Self {
        Self {
            length: payload_len,
            reserved: [0; 4],
        }
    }
}

/// Errors reported by [`RilBridge`] frame exchange operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RilError {
    /// Modem subsystem is not booted or has crashed.
    SubsystemOffline,
    /// Underlying transport channel is closed.
    ChannelClosed,
    /// Caller buffer is too small to hold the received frame.
    BufferTooSmall,
    /// No frame is currently available without blocking.
    WouldBlock,
    /// Transport or QMI framing error occurred.
    ProtocolError,
}

/// Bridge trait connecting modem QMI/GLINK transport to Android RIL userspace.
pub trait RilBridge {
    /// Returns `true` if the modem subsystem is online and ready for QMI traffic.
    fn is_modem_ready(&self) -> bool;
    /// Sends a raw QMI `frame` addressed to `service_id`.
    fn send_qmi_frame(&mut self, service_id: u8, frame: &[u8]) -> Result<(), RilError>;
    /// Receives the next available QMI frame into `out`, returning `(service_id, bytes_written)`.
    fn recv_qmi_frame(&mut self, out: &mut [u8]) -> Result<(u8, usize), RilError>;
}
