//! Core fixed-capacity packet buffer (`NetBuf`) and [`NetDevice`] trait.

/// Default Ethernet payload MTU in bytes.
pub const DEFAULT_MTU: usize = 1500;
/// Default backing capacity for [`NetBuf`] in bytes.
pub const MAX_PACKET_SIZE: usize = 2048;

/// Error codes returned by [`NetBuf`] and [`NetDevice`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Destination buffer or remaining headroom/tailroom is insufficient.
    BufferTooSmall,
    /// Requested length exceeds the available packet bytes.
    InvalidLength,
    /// Network interface link is currently down.
    LinkDown,
    /// Transmit or receive queue has reached capacity.
    QueueFull,
    /// Operation cannot complete immediately without blocking.
    WouldBlock,
    /// Requested operation is unsupported by the device.
    NotSupported,
}

/// Zero-allocation packet buffer with headroom for protocol headers.
pub struct NetBuf<const N: usize = MAX_PACKET_SIZE> {
    data: [u8; N],
    head: usize,
    tail: usize,
}

impl<const N: usize> Default for NetBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> NetBuf<N> {
    /// Creates an empty packet buffer with zero reserved headroom.
    pub const fn new() -> Self {
        Self {
            data: [0; N],
            head: 0,
            tail: 0,
        }
    }

    /// Creates an empty packet buffer with `headroom` bytes reserved at the front (clamped to `N`).
    pub const fn with_headroom(headroom: usize) -> Self {
        let h = if headroom <= N { headroom } else { N };
        Self {
            data: [0; N],
            head: h,
            tail: h,
        }
    }

    /// Returns the number of active payload bytes currently stored.
    pub const fn len(&self) -> usize {
        self.tail - self.head
    }

    /// Returns `true` when the buffer contains no payload bytes.
    pub const fn is_empty(&self) -> bool {
        self.head == self.tail
    }

    /// Returns an immutable view of the active packet payload.
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.head..self.tail]
    }

    /// Returns a mutable view of the active packet payload.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[self.head..self.tail]
    }

    /// Appends `bytes` at the tail of the packet if tailroom permits.
    pub fn append(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        if self.tail + bytes.len() > N {
            return Err(NetError::BufferTooSmall);
        }
        self.data[self.tail..self.tail + bytes.len()].copy_from_slice(bytes);
        self.tail += bytes.len();
        Ok(())
    }

    /// Prepends `bytes` immediately before `head` if headroom permits.
    pub fn prepend(&mut self, bytes: &[u8]) -> Result<(), NetError> {
        if bytes.len() > self.head {
            return Err(NetError::BufferTooSmall);
        }
        let new_head = self.head - bytes.len();
        self.data[new_head..self.head].copy_from_slice(bytes);
        self.head = new_head;
        Ok(())
    }

    /// Advances `head` by `count` bytes and returns the consumed prefix slice.
    pub fn consume(&mut self, count: usize) -> Result<&[u8], NetError> {
        if count > self.len() {
            return Err(NetError::InvalidLength);
        }
        let start = self.head;
        self.head += count;
        Ok(&self.data[start..self.head])
    }

    /// Clears the buffer and resets both cursors to `headroom.min(N)`.
    pub fn reset(&mut self, headroom: usize) {
        let h = headroom.min(N);
        self.head = h;
        self.tail = h;
    }
}

/// Platform-agnostic network device interface.
pub trait NetDevice {
    /// Returns the interface name (for example, `"wlan0"`).
    fn name(&self) -> &str;
    /// Returns the device's 6-byte hardware MAC address.
    fn mac_addr(&self) -> [u8; 6];
    /// Returns the maximum transmission unit in bytes (defaults to [`DEFAULT_MTU`]).
    fn mtu(&self) -> usize {
        DEFAULT_MTU
    }
    /// Returns `true` when carrier link state is up.
    fn is_link_up(&self) -> bool;
    /// Enqueues or transmits one link-layer `frame`.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), NetError>;
    /// Copies the next received frame into `out`, returning its length in bytes.
    fn receive(&mut self, out: &mut [u8]) -> Result<usize, NetError>;
}
